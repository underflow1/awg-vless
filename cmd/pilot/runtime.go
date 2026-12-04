//go:build windows || darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const localEndpoint = "127.0.0.1:51820"
const activeServerCheckInterval = 10 * time.Second
const latencySampleInterval = time.Second
const latencySampleTimeout = 2 * time.Second
const chartHistory = 2 * time.Minute

type counts struct {
	Received  uint64
	Sent      uint64
	Handshake int64
}

type xrayProcess struct {
	cmd            *exec.Cmd
	done           chan struct{}
	udp            *net.UDPConn
	health         atomic.Pointer[serverHealth]
	cancelHealth   context.CancelFunc
	reportedHealth string
	latencyMu      sync.Mutex
	latency        []latencySample
	metrics        string
	lastTraffic    trafficSample
	probe          *transportProbe
}

type serverHealth struct {
	millis      int64
	failedSince time.Time
	checkedAt   time.Time
}

func (h *serverHealth) confirmedFailure() bool {
	return h != nil && !h.failedSince.IsZero() && h.checkedAt.Sub(h.failedSince) >= serverFailureWindow
}

func (p *xrayProcess) recordHealth(millis int64, started time.Time) {
	checkedAt := time.Now()
	for {
		before := p.health.Load()
		if millis == 0 && before != nil && before.checkedAt.After(started) {
			return
		}
		next := &serverHealth{millis: millis, checkedAt: checkedAt}
		if millis == 0 {
			next.failedSince = checkedAt
			if before != nil && !before.failedSince.IsZero() {
				next.failedSince = before.failedSince
			}
		}
		if p.health.CompareAndSwap(before, next) {
			return
		}
	}
}

func (p *xrayProcess) watchHealth(probe *transportProbe, check func(*transportProbe, context.Context) bool) {
	p.probe = probe
	ctx, cancel := context.WithCancel(context.Background())
	p.cancelHealth = cancel
	go p.watchLatency(ctx, probe, check)
	go func() {
		defer cancel()
		ticker := time.NewTicker(activeServerCheckInterval)
		defer ticker.Stop()
		for {
			started := time.Now()
			p.recordHealth(measureHealth(ctx, probe, check), started)
			select {
			case <-ctx.Done():
				return
			case <-p.done:
				return
			case <-ticker.C:
			}
		}
	}()
}

type latencySample struct {
	At     int64
	Millis int64
}

// Chart samples have their own deadline and never contribute to failover.
func (p *xrayProcess) watchLatency(ctx context.Context, probe *transportProbe, check func(*transportProbe, context.Context) bool) {
	ticker := time.NewTicker(latencySampleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.done:
			return
		case <-ticker.C:
			started := time.Now()
			attempt, cancel := context.WithTimeout(ctx, latencySampleTimeout)
			millis := measureHealth(attempt, probe, check)
			cancel()
			if ctx.Err() != nil || !p.alive() {
				return
			}
			p.latencyMu.Lock()
			cutoff := started.Add(-chartHistory).UnixMilli()
			for len(p.latency) > 0 && p.latency[0].At <= cutoff {
				p.latency = p.latency[1:]
			}
			p.latency = append(p.latency, latencySample{At: started.UnixMilli(), Millis: millis})
			p.latencyMu.Unlock()
		}
	}
}

func (p *xrayProcess) latencyHistory() []latencySample {
	p.latencyMu.Lock()
	defer p.latencyMu.Unlock()
	return append([]latencySample(nil), p.latency...)
}

func saveSettings(path string, s any) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	encrypted, err := secretData(raw, true)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".settings-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(encrypted); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return replaceFile(f.Name(), path)
}

func readSettings(path string) (Settings, error) {
	s := Settings{AutoRefresh: true, Hours: 1, Selected: -1}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	decrypted, err := secretData(raw, false)
	if err != nil {
		return s, err
	}
	err = json.Unmarshal(decrypted, &s)
	return s, err
}

func (t *tunnel) rekey() error {
	return t.device.IpcSet("replace_peers=true\n" + t.cfg.UAPI + "endpoint=" + localEndpoint + "\n")
}
func (t *tunnel) status() counts {
	var result counts
	raw, err := t.device.IpcGet()
	if err != nil {
		return result
	}
	for _, line := range strings.Split(raw, "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "rx_bytes":
			result.Received, _ = strconv.ParseUint(value, 10, 64)
		case "tx_bytes":
			result.Sent, _ = strconv.ParseUint(value, 10, 64)
		case "last_handshake_time_sec":
			result.Handshake, _ = strconv.ParseInt(value, 10, 64)
		}
	}
	return result
}
func resolveNodes(ctx context.Context, subscription Subscription, choice Choice) []resolvedNode {
	found := make([]resolvedNode, len(choice.Nodes))
	var group sync.WaitGroup
	for job := 0; job < min(6, len(choice.Nodes)); job++ {
		group.Add(1)
		go func(offset int) {
			defer group.Done()
			for i := offset; i < len(choice.Nodes); i += min(6, len(choice.Nodes)) {
				if ctx.Err() != nil {
					return
				}
				index := choice.Nodes[i]
				if index < 0 || index >= len(subscription.Nodes) {
					continue
				}
				found[i], _ = resolveNode(ctx, subscription.Nodes[index])
			}
		}(job)
	}
	group.Wait()
	ready := found[:0]
	for _, node := range found {
		if len(node.ips) != 0 {
			ready = append(ready, node)
		}
	}
	return ready
}

var transportDNSCache sync.Map // host -> []netip.Addr, successful lookups in this process only

func resolveNode(parent context.Context, node Node) (resolvedNode, error) {
	return resolveNodeWithLookup(parent, node, transportLookup)
}

func resolveNodeWithLookup(parent context.Context, node Node, lookup func(context.Context, string, string) ([]netip.Addr, error)) (resolvedNode, error) {
	result := resolvedNode{node: node}
	server := obj(arr(obj(node.Outbound["settings"])["vnext"])[0])
	host := str(server["address"])
	if ip, err := netip.ParseAddr(host); err == nil {
		result.ips = []netip.Addr{ip.Unmap()}
		return result, nil
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	ips, err := lookup(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		// Profile DNS may itself depend on the failed tunnel. Keep known
		// VLESS endpoints usable while recovering the underlying transport.
		cached, ok := transportDNSCache.Load(host)
		if !ok {
			return result, errors.New("DNS не разрешил имя VLESS")
		}
		ips = cached.([]netip.Addr)
	} else {
		transportDNSCache.Store(host, append([]netip.Addr(nil), ips...))
	}
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			result.ips = append(result.ips, ip.Unmap())
		}
	}
	for _, ip := range ips {
		if !ip.Unmap().Is4() {
			result.ips = append(result.ips, ip.Unmap())
		}
	}
	if len(result.ips) == 0 {
		return result, errors.New("у VLESS нет доступного IP")
	}
	return result, nil
}

func startXray(path string, data []byte, ready *transportProbe) (*xrayProcess, error) {
	return startXrayContext(context.Background(), path, data, ready)
}

func startXrayContext(parent context.Context, path string, data []byte, ready *transportProbe) (*xrayProcess, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	check := exec.CommandContext(ctx, path, "run", "-test", "-c", "stdin:")
	configureChild(check)
	check.Stdin = bytes.NewReader(data)
	if err := check.Run(); err != nil {
		return nil, errors.New("Xray отклонил конфигурацию выбранного узла")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, err := runXray(path, data)
	if err != nil {
		return nil, err
	}
	if ready != nil {
		if ready.waitUntilReady(ctx, p.done) && p.alive() {
			return p, nil
		}
		p.stop()
		return nil, errors.New("Xray не открыл порт проверки. Проверьте порт 51820")
	}
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-p.done:
		return nil, errors.New("Xray завершился при запуске. Проверьте порт 51820")
	case <-ctx.Done():
		p.stop()
		return nil, ctx.Err()
	case <-timer.C:
		return p, nil
	}
}

func probeXray(ctx context.Context, path string, node resolvedNode, check func(*transportProbe, context.Context) bool) bool {
	probe, err := newTransportProbe()
	if err != nil {
		return false
	}
	raw, err := buildXrayConfig(node, nil, probe, "")
	probe.releasePort()
	if err != nil || ctx.Err() != nil {
		return false
	}
	process, err := runXray(path, raw)
	if err != nil {
		return false
	}
	defer process.stop()
	return probe.waitUntilReady(ctx, process.done) && check(probe, ctx) && process.alive()
}

func selectXray(path string, nodes []resolvedNode, candidates []int, check func(*transportProbe, context.Context) bool, activate func(int) bool) bool {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	passed := parallelNodeChecks(ctx, candidates, func(i int) nodeCheck {
		return nodeCheck{index: i, ok: probeXray(ctx, path, nodes[i], check)}
	})
	selected := false
	for result := range passed {
		if !selected && result.ok && activate(result.index) {
			selected = true
			cancel()
		}
	}
	return selected
}

type nodeCheck struct {
	index  int
	ok     bool
	millis int64
	node   resolvedNode
}

func pingServer(ctx context.Context, node resolvedNode) int64 {
	server := obj(arr(obj(node.node.Outbound["settings"])["vnext"])[0])
	port := uint16(server["port"].(float64))
	address := netip.AddrPortFrom(node.ips[0], port)
	dialer := net.Dialer{Timeout: latencySampleTimeout}
	started := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", address.String())
	if err != nil {
		return 0
	}
	_ = conn.Close()
	return max(1, time.Since(started).Milliseconds())
}

func parallelNodeChecks(ctx context.Context, candidates []int, check func(int) nodeCheck) <-chan nodeCheck {
	// Bound concurrent checks for large subscriptions, including those that start Xray.
	const maxConcurrentProbes = 16
	jobs := make(chan int, len(candidates))
	for _, i := range candidates {
		jobs <- i
	}
	close(jobs)
	results := make(chan nodeCheck, len(candidates))
	var workers sync.WaitGroup
	for range min(maxConcurrentProbes, len(candidates)) {
		workers.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				results <- check(i)
			}
		})
	}
	go func() {
		workers.Wait()
		close(results)
	}()
	return results
}

func (p *xrayProcess) stop() {
	if p == nil {
		return
	}
	if p.cancelHealth != nil {
		p.cancelHealth()
	}
	if p.udp != nil {
		_ = p.udp.Close()
	}
	_ = p.cmd.Process.Kill()
	<-p.done
}

func (p *xrayProcess) alive() bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}
