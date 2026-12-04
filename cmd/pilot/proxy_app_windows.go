//go:build windows && xrayproxy

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

//go:embed web/proxy.html
var proxyPage []byte

//go:embed web/proxy.js
var proxyScript []byte

type proxyApp struct {
	mu                              sync.Mutex
	settings                        proxySettings
	path, settingsPath, restorePath string
	bridge                          *proxyBridge
	message                         string
	nextRefresh, nextRecovery       time.Time
	probeCheck                      func(*transportProbe, context.Context) bool
}

func readProxyData(path string, value any) error {
	encrypted, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	raw, err := secretData(encrypted, false)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, value)
}

func (a *proxyApp) save(next proxySettings) error {
	if err := saveSettings(a.settingsPath, next); err != nil {
		return err
	}
	a.settings = next
	return nil
}

func (a *proxyApp) refresh(ctx context.Context, source string) error {
	sub, err := fetchSubscription(ctx, source)
	if err != nil {
		return err
	}
	if len(sub.Nodes) == 0 {
		return errors.New("Подписка не содержит серверов VLESS")
	}
	next := a.settings
	next.Source, next.Subscription = source, sub
	next.Subscription.Groups, next.Subscription.Choices = nil, nil
	return a.save(next)
}

func (a *proxyApp) choose(ctx context.Context, policy proxyPolicy, skip *proxyBackend) (*proxyBackend, error) {
	nodes := rankProxyNodes(ctx, a.settings.Subscription)
	indexes := make([]int, 0, len(nodes))
	fallback := -1
	for i, node := range nodes {
		if skip != nil && nodeID(skip.node.node) == nodeID(node.node) && skip.node.ips[0] == node.ips[0] {
			fallback = i
			continue
		}
		indexes = append(indexes, i)
	}
	attempt, cancel := context.WithCancel(ctx)
	defer cancel()
	candidates := make([]*proxyBackend, len(nodes))
	results := parallelNodeChecks(attempt, indexes, func(i int) nodeCheck {
		candidate, _ := prepareProxyBackend(attempt, a.path, nodes[i], policy, a.probeCheck)
		candidates[i] = candidate
		return nodeCheck{index: i, ok: candidate != nil}
	})
	var selected *proxyBackend
	for result := range results {
		if !result.ok {
			continue
		}
		candidate := candidates[result.index]
		if selected == nil && ctx.Err() == nil && candidate.process.alive() {
			selected = candidate
			cancel()
		} else {
			candidate.process.stop()
		}
	}
	if selected != nil {
		return selected, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if fallback >= 0 {
		return prepareProxyBackend(ctx, a.path, nodes[fallback], policy, a.probeCheck)
	}
	return nil, errors.New("Нет серверов VLESS с подтверждённым HTTPS")
}

func (a *proxyApp) enable(ctx context.Context) error {
	if a.bridge != nil {
		return nil
	}
	candidate, err := a.choose(ctx, a.settings.Policy, nil)
	if err != nil {
		return err
	}
	if err := restoreWindowsProxy(a.restorePath); err != nil {
		candidate.process.stop()
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		candidate.process.stop()
		return err
	}
	bridge := &proxyBridge{listener: listener}
	bridge.active.Store(candidate)
	go bridge.serve()
	if err := enableWindowsProxy(a.restorePath, listener.Addr().String()); err != nil {
		listener.Close()
		candidate.process.stop()
		return err
	}
	a.bridge = bridge
	return nil
}

func (a *proxyApp) disable() error {
	if err := restoreWindowsProxy(a.restorePath); err != nil {
		return err
	}
	if a.bridge != nil {
		a.bridge.listener.Close()
		if backend := a.bridge.active.Swap(nil); backend != nil {
			backend.process.stop()
		}
		a.bridge = nil
	}
	return nil
}

func (a *proxyApp) applyPolicy(ctx context.Context, policy proxyPolicy) error {
	validation := policy
	validation.Enabled = true
	if _, err := validation.routingRules(); err != nil {
		return err
	}
	node, err := uriOutbound("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443")
	if err != nil {
		return err
	}
	probe := &transportProbe{port: 10881, password: "validation"}
	config, err := proxyConfig(resolvedNode{node: node, ips: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, validation, probe, 10882)
	if err != nil {
		return err
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(check, a.path, "run", "-test", "-c", "stdin:")
	configureChild(cmd)
	cmd.Stdin = bytes.NewReader(config)
	if err := cmd.Run(); err != nil {
		return errors.New("Xray отклонил правила. Проверьте выражения и имена категорий geosite/geoip")
	}
	var candidate *proxyBackend
	if a.bridge != nil {
		current := a.bridge.active.Load()
		candidate, err = prepareProxyBackend(ctx, a.path, current.node, policy, a.probeCheck)
		if err != nil {
			return err
		}
	}
	next := a.settings
	next.Policy = policy
	if err := a.save(next); err != nil {
		if candidate != nil {
			candidate.process.stop()
		}
		return err
	}
	if candidate != nil {
		a.bridge.active.Swap(candidate).process.stop()
	}
	return nil
}

func (a *proxyApp) monitor(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if !a.mu.TryLock() {
				continue
			}
			if ctx.Err() == nil {
				a.check(ctx, now)
			}
			a.mu.Unlock()
		}
	}
}

func (a *proxyApp) check(ctx context.Context, now time.Time) {
	if a.settings.Source != "" && now.After(a.nextRefresh) {
		a.nextRefresh = now.Add(time.Hour)
		if err := a.refresh(ctx, a.settings.Source); err != nil {
			a.message = err.Error()
		}
	}
	if a.bridge == nil {
		return
	}
	current := a.bridge.active.Load()
	if current.process.alive() && !current.process.health.Load().confirmedFailure() {
		return
	}
	if now.Before(a.nextRecovery) {
		return
	}
	a.nextRecovery = now.Add(15 * time.Second)
	search, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	candidate, err := a.choose(search, a.settings.Policy, current)
	if err != nil {
		a.message = err.Error()
		return
	}
	a.bridge.active.Swap(candidate).process.stop()
	a.message = "Переключено на " + serverAddress(candidate.node.node)
}

type proxyRequest struct {
	Action string
	Source string
	Policy proxyPolicy
}

func (a *proxyApp) handle(w http.ResponseWriter, r *http.Request, ctx context.Context) {
	if !a.mu.TryLock() {
		_ = json.NewEncoder(w).Encode(map[string]any{"Busy": true})
		return
	}
	defer a.mu.Unlock()
	if ctx.Err() != nil {
		http.Error(w, "Закрытие приложения", http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodPost {
		var request proxyRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&request); err != nil {
			http.Error(w, "Некорректный запрос", http.StatusBadRequest)
			return
		}
		work, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		var err error
		a.message = ""
		switch request.Action {
		case "refresh":
			err = a.refresh(work, strings.TrimSpace(request.Source))
			if err == nil {
				a.nextRefresh = time.Now().Add(time.Hour)
			}
		case "enable":
			err = a.enable(work)
		case "disable":
			err = a.disable()
		case "policy":
			err = a.applyPolicy(work, request.Policy)
		default:
			http.Error(w, "Неизвестная команда", http.StatusBadRequest)
			return
		}
		if err != nil {
			a.message = err.Error()
		}
	}
	server := ""
	ready := false
	if a.bridge != nil {
		active := a.bridge.active.Load()
		server = serverAddress(active.node.node)
		ready = active.process.alive() && !active.process.health.Load().confirmedFailure()
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"Enabled": a.bridge != nil, "Ready": ready, "Server": server, "Source": a.settings.Source,
		"Nodes": len(a.settings.Subscription.Nodes), "Policy": a.settings.Policy, "Message": a.message,
	})
}

func runProxyApp() error {
	name, _ := windows.UTF16PtrFromString("Local\\Xray-Proxy-Application")
	mutex, err := windows.CreateMutex(nil, false, name)
	if mutex != 0 {
		defer windows.CloseHandle(mutex)
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return errors.New("Xray Proxy уже запущен")
	}
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	folder := filepath.Join(base, "Xray-Proxy")
	a := &proxyApp{
		path: filepath.Join(filepath.Dir(executable), "xray.exe"), settingsPath: filepath.Join(folder, "settings.dpapi"),
		restorePath: filepath.Join(folder, "system-proxy.dpapi"), settings: proxySettings{Policy: proxyPolicy{Default: "proxy"}},
		nextRefresh: time.Now().Add(time.Hour), probeCheck: (*transportProbe).checkConnection,
	}
	if err := restoreWindowsProxy(a.restorePath); err != nil {
		return fmt.Errorf("восстановление системного прокси: %w", err)
	}
	if err := readProxyData(a.settingsPath, &a.settings); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	sdk, err := os.MkdirTemp("", "Xray-Proxy-WebView2-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(sdk)
	if err := copyVerifiedWebViewSDK(filepath.Join(filepath.Dir(executable), "webview2"), sdk); err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	token := hex.EncodeToString(key[:])
	host := listener.Addr().String()
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.Query().Get("key") == token:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(proxyPage)
		case r.Method == http.MethodGet && r.URL.Path == "/proxy.js":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			_, _ = w.Write(proxyScript)
		case r.URL.Path == "/api" && (r.Method == http.MethodGet || r.Method == http.MethodPost) &&
			subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Proxy-Key")), []byte(token)) == 1:
			w.Header().Set("Content-Type", "application/json")
			a.handle(w, r, ctx)
		default:
			http.NotFound(w, r)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	frontend, diagnostic, err := launchNative("http://"+host+"/?key="+token, executable, sdk, false, true)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- frontend.Wait() }()
	go a.monitor(ctx)
	var frontendErr error
	select {
	case frontendErr = <-done:
		if frontendErr != nil && diagnostic.Len() != 0 {
			frontendErr = fmt.Errorf("WebView2: %s", diagnostic.String())
		}
	case <-ctx.Done():
		_ = frontend.Process.Kill()
		<-done
	}
	cancel()
	a.mu.Lock()
	defer a.mu.Unlock()
	return errors.Join(frontendErr, a.disable())
}

func main() {
	if err := runProxyApp(); err != nil {
		notifyWindows("Xray Proxy: " + err.Error())
	}
}
