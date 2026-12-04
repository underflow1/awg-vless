//go:build windows && xrayproxy

package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProxyClientFailoverAndLocalRoutes(t *testing.T) {
	path, err := filepath.Abs("../../release/xray.exe")
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	health := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer health.Close()
	const id = "2700125e-631a-4b39-b8f3-8c80e70b1a48"
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	sub := Subscription{}
	for range 2 {
		port, err := newTransportProbe()
		if err != nil {
			t.Fatal(err)
		}
		port.releasePort()
		raw := fmt.Appendf(nil, `{
            "inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":%q}],"decryption":"none"}}],
            "outbounds":[{"protocol":"blackhole","tag":"blocked"},{"protocol":"freedom","tag":"test","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1"],"port":"%d"}]}}],
            "routing":{"rules":[{"type":"field","port":%d,"outboundTag":"test"}]}
        }`, port.port, id, health.Listener.Addr().(*net.TCPAddr).Port, health.Listener.Addr().(*net.TCPAddr).Port)
		process, err := startXray(path, raw, port)
		if err != nil {
			t.Fatal(err)
		}
		defer process.stop()
		node, err := uriOutbound("vless://" + id + "@" + port.address())
		if err != nil {
			t.Fatal(err)
		}
		sub.Nodes = append(sub.Nodes, node)
	}
	policy := proxyPolicy{Default: "proxy", Enabled: true, Rules: "direct ip:127.0.0.1"}
	directory := t.TempDir()
	a := &proxyApp{path: path, settingsPath: filepath.Join(directory, "settings.dpapi"),
		restorePath: filepath.Join(directory, "system.dpapi"), settings: proxySettings{Subscription: sub, Policy: policy},
		probeCheck: func(p *transportProbe, ctx context.Context) bool {
			err := p.checkURL(ctx, health.URL, health.Listener.Addr().String(), health.Client().Transport.(*http.Transport).TLSClientConfig)
			return err == nil
		},
	}
	first, err := a.choose(ctx, policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		first.process.stop()
		t.Fatal(err)
	}
	a.bridge = &proxyBridge{listener: listener}
	a.bridge.active.Store(first)
	go a.bridge.serve()
	defer a.disable()
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: listener.Addr().String()}), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	expectDirect := func() {
		t.Helper()
		response, err := client.Get(target.URL)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			t.Fatalf("direct route returned %s", response.Status)
		}
	}
	expectDirect()
	first.process.stop()
	a.check(ctx, time.Now())
	replacement := a.bridge.active.Load()
	if replacement == first || !replacement.process.alive() || nodeID(replacement.node.node) == nodeID(first.node.node) {
		t.Fatal("failed over to no distinct working VLESS server")
	}
	expectDirect()
	policy.Enabled = false
	_, dpapiErr := secretData([]byte("Xray Proxy test"), true)
	if dpapiErr == nil {
		if err := a.applyPolicy(ctx, policy); err != nil {
			t.Fatal(err)
		}
	} else {
		backend, err := prepareProxyBackend(ctx, path, replacement.node, policy, a.probeCheck)
		if err != nil {
			t.Fatal(err)
		}
		a.bridge.active.Swap(backend).process.stop()
	}
	response, err := client.Get(target.URL)
	if err == nil {
		response.Body.Close()
		if response.StatusCode == http.StatusNoContent {
			t.Fatal("disabled policy still routes traffic directly")
		}
	}
	if dpapiErr != nil {
		t.Logf("Data plane verified. DPAPI persistence unavailable for this Windows account: %v", dpapiErr)
		return
	}
	if err := a.refresh(ctx, "vless://"+id+"@127.0.0.1:443"); err != nil {
		t.Fatal(err)
	}
	var stored proxySettings
	if err := readProxyData(a.settingsPath, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Policy != policy {
		t.Fatalf("subscription refresh replaced policy: %+v", stored.Policy)
	}
	if _, err := os.Stat(a.restorePath); !os.IsNotExist(err) {
		t.Fatalf("test altered system proxy: %v", err)
	}
}

func TestProxyClientWindowsProxyRead(t *testing.T) {
	if _, err := readWindowsProxy(); err != nil {
		t.Fatal(err)
	}
}

func TestProxyClientWindowsProxyRoundTrip(t *testing.T) {
	if os.Getenv("XRAY_PROXY_TEST_WININET") != "1" {
		t.Skip("WinINet round trip briefly changes the current user's proxy")
	}
	before, err := readWindowsProxy()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	path := filepath.Join(t.TempDir(), "system-proxy.dpapi")
	defer func() {
		if err := restoreWindowsProxy(path); err != nil {
			t.Error(err)
		}
	}()
	endpoint := listener.Addr().String()
	if err := enableWindowsProxy(path, endpoint); err != nil {
		t.Fatal(err)
	}
	applied, err := readWindowsProxy()
	if err != nil {
		t.Fatal(err)
	}
	if applied.Server != endpoint || applied.Flags&2 == 0 {
		t.Fatal("Windows did not apply the loopback proxy")
	}
	if err := restoreWindowsProxy(path); err != nil {
		t.Fatal(err)
	}
	after, err := readWindowsProxy()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatal("Windows proxy settings differ after restoration")
	}
}
