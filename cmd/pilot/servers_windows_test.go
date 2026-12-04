package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestServerMembershipAndRanking(t *testing.T) {
	outbound := func(tag, user string) string {
		return fmt.Sprintf(`{"tag":%q,"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":%q}]}]}}`, tag, user)
	}
	body := fmt.Sprintf(`[
		{"remarks":"First","outbounds":[%s,%s,%s,%s],"routing":{"balancers":[
			{"selector":["primary"]},{"selector":["secondary"]}]}},
		{"remarks":"Second","outbounds":[%s]}
	]`, outbound("primary-1", "a"), outbound("primary-2", "a"), outbound("secondary", "b"), outbound("standalone", "c"), outbound("third", "a"))
	sub, err := parseSubscription([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(sub.Choices) != 2 || !slices.Equal(sub.Choices[0].Nodes, []int{0, 1}) || !slices.Equal(sub.Choices[1].Nodes, []int{4}) {
		t.Fatalf("unexpected grouped choices: %+v", sub.Choices)
	}
	unique, groups := uniqueServers(sub)
	if !slices.Equal(unique, []int{0, 2, 3}) {
		t.Fatalf("unique indices = %v", unique)
	}
	if groups[nodeID(sub.Nodes[0])] != 2 || groups[nodeID(sub.Nodes[2])] != 1 || groups[nodeID(sub.Nodes[3])] != 0 {
		t.Fatal("duplicate entries in the same group must count as one group")
	}
	ranked := []rankedServer{{index: 0, groups: 10, millis: 90}, {index: 1, groups: 1, millis: 40}, {index: 2, groups: 2, millis: 40}}
	slices.SortFunc(ranked, compareRankedServers)
	if ranked[0].index != 2 || ranked[1].index != 1 || ranked[2].index != 0 {
		t.Fatalf("ranked servers = %+v", ranked)
	}
}

func TestAllServersModeFailsOverWhileXrayIsAlive(t *testing.T) {
	if _, err := secretData([]byte("local test"), true); err != nil {
		t.Skipf("Windows account cannot use DPAPI: %v", err)
	}
	path, err := filepath.Abs("../../release/xray.exe")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	listen := func() net.Listener {
		t.Helper()
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		return listener
	}
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(destination.Close)
	target := destination.Listener.Addr().String()
	targetPort := destination.Listener.Addr().(*net.TCPAddr).Port
	reserved := listen()
	backendAddress := reserved.Addr().String()
	backendPort := reserved.Addr().(*net.TCPAddr).Port
	_ = reserved.Close()
	const id = "2700125e-631a-4b39-b8f3-8c80e70b1a48"
	raw := fmt.Appendf(nil, `{
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":%q}],"decryption":"none"}}],
		"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1"],"port":"%d"}]}}]
	}`, backendPort, id, targetPort)
	backend, err := startXray(path, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(backend.stop)
	front := func(initialDelay time.Duration) (net.Listener, *atomic.Int32, *atomic.Int64) {
		listener := listen()
		count := new(atomic.Int32)
		delay := new(atomic.Int64)
		delay.Store(int64(initialDelay))
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				count.Add(1)
				go func() {
					defer conn.Close()
					time.Sleep(time.Duration(delay.Load()))
					upstream, err := net.Dial("tcp4", backendAddress)
					if err != nil {
						return
					}
					defer upstream.Close()
					go func() {
						_, _ = io.Copy(upstream, conn)
						_ = upstream.(*net.TCPConn).CloseWrite()
					}()
					_, _ = io.Copy(conn, upstream)
				}()
			}
		}()
		return listener, count, delay
	}
	fast, fastChecks, fastDelay := front(0)
	slow, slowChecks, _ := front(1200 * time.Millisecond)
	dead := listen()
	_ = dead.Close()
	outbound := func(tag string, listener net.Listener) string {
		return fmt.Sprintf(`{"tag":%q,"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":%q,"encryption":"none","flow":""}]}]},"streamSettings":{"network":"tcp","security":"none"}}`,
			tag, listener.Addr().(*net.TCPAddr).Port, id)
	}
	source := fmt.Sprintf(`[
		{"remarks":"First","outbounds":[%s,%s,%s],"routing":{"balancers":[{"selector":["fast","dead"]},{"selector":["slow"]}]}},
		{"remarks":"Second","outbounds":[%s,%s]}
	]`, outbound("fast", fast), outbound("slow", slow), outbound("dead", dead), outbound("slow-alias", slow), outbound("slow-copy", slow))
	sub, err := parseSubscription([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	settings := Settings{URL: "https://test.invalid/subscription", Subscription: sub, Choice: "First", Selected: -1}
	m := &manager{settings: settings, file: filepath.Join(t.TempDir(), "settings.dpapi"), xrayPath: path}
	t.Cleanup(func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.stopServerScan()
		m.stopServerLatency()
		m.stopActive()
	})
	tlsConfig := destination.Client().Transport.(*http.Transport).TLSClientConfig
	m.serverScan.check = func(p *transportProbe, ctx context.Context) bool {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return p.checkURL(ctx, destination.URL, target, tlsConfig) == nil
	}
	apply := func(a action) {
		t.Helper()
		m.mu.Lock()
		defer m.mu.Unlock()
		if err := m.apply(a); err != nil {
			t.Fatal(err)
		}
	}
	state := func() status {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.state()
	}
	wait := func(predicate func(status) bool) status {
		t.Helper()
		deadline := time.Now().Add(serverFailureWindow + 2*activeServerCheckInterval)
		for time.Now().Before(deadline) {
			m.mu.Lock()
			m.monitor(time.Now())
			m.mu.Unlock()
			current := state()
			if predicate(current) {
				return current
			}
			time.Sleep(50 * time.Millisecond)
		}
		current := state()
		t.Fatalf("unexpected state: scanning=%v ready=%v active=%s servers=%+v events=%v",
			current.ServerScan, current.Ready, current.ActiveNode, current.RankedServers, current.Events)
		return status{}
	}
	apply(action{Action: "server-mode", Enabled: true})
	apply(action{Action: "transport", Enabled: true, ID: -1})
	early := wait(func(s status) bool { return s.Ready })
	if early.ActiveServer != fast.Addr().String() && early.ActiveServer != slow.Addr().String() {
		t.Fatalf("Xray selected a server without a working endpoint: %s", early.ActiveServer)
	}
	m.mu.Lock()
	earlyProxy := m.proxy
	m.mu.Unlock()
	initial := wait(func(s status) bool {
		return s.LatencyRanked && len(s.RankedServers) == 3 && s.RankedServers[0].Millis > 0 && !s.ServerScan
	})
	var fastID, slowID string
	for _, r := range initial.RankedServers {
		if r.Name == fast.Addr().String() {
			fastID = r.ID
		}
		if r.Name == slow.Addr().String() {
			slowID = r.ID
		}
	}
	if fastID == "" || slowID == "" || m.proxy != earlyProxy {
		t.Fatal("initial HTTPS ranking or connection incorrect")
	}
	apply(action{Action: "transport", Enabled: true, Node: fastID, ID: -1})
	apply(action{Action: "transport", Enabled: false})
	checksBeforeStart := fastChecks.Load()
	apply(action{Action: "transport", Enabled: true, ID: -1})
	manual := wait(func(s status) bool { return s.Ready && s.ActiveNode == fastID && s.ActiveLatency > 0 })
	if manual.ServerScan || len(manual.RankedServers) != 3 || fastChecks.Load() <= checksBeforeStart {
		t.Fatalf("manual restart did not use the previously selected server: fast=%d slow=%d",
			fastChecks.Load(), slowChecks.Load())
	}
	apply(action{Action: "transport", Enabled: true, Node: slowID, ID: -1})
	if s := state(); !s.Ready || s.ActiveNode != slowID || s.ServerScan || s.LastAutoSwitch != nil {
		t.Fatal("manual selection did not switch the running transport to the requested server")
	}
	apply(action{Action: "transport", Enabled: false})
	apply(action{Action: "transport", Enabled: true, Node: fastID, ID: -1})
	if s := state(); !s.Ready || s.ActiveNode != fastID || s.ServerScan {
		t.Fatal("manual selection did not start the stopped transport on the requested server")
	}
	fastDelay.Store(int64(1700 * time.Millisecond))
	m.mu.Lock()
	selectedProxy := m.proxy
	m.mu.Unlock()
	wait(func(s status) bool { return s.ActiveLatency >= 1500 })
	if state().ActiveNode != fastID || m.proxy != selectedProxy {
		t.Fatal("latency alone replaced a healthy server")
	}
	fastDelay.Store(int64(8 * time.Second))
	failedOver := wait(func(s status) bool { return s.ActiveNode == slowID && s.LastAutoSwitch != nil })
	if !strings.Contains(failedOver.LastAutoSwitch.Reason, "HTTPS") {
		t.Fatal("failover reason missing")
	}
	m.mu.Lock()
	err = m.apply(action{Action: "transport", Enabled: true, Node: fastID, ID: -1})
	m.mu.Unlock()
	if err == nil || state().ActiveNode != slowID {
		t.Fatal("a reachable TCP port without an HTTPS response must not replace the active Xray")
	}

	link := func(listener net.Listener, label string) string {
		return "vless://" + id + "@127.0.0.1:" + strconv.Itoa(listener.Addr().(*net.TCPAddr).Port) + "?security=none&type=tcp#" + label
	}
	apply(action{Action: "subscription", Value: link(dead, "Unavailable")})
	unavailable := wait(func(s status) bool { return !s.ServerScan })
	if !unavailable.Ready || unavailable.ActiveNode != slowID || len(unavailable.RankedServers) > 1 {
		t.Fatal("a changed subscription must preserve a live connection even when it no longer lists that node")
	}
	m.mu.Lock()
	m.proxy.stop()
	m.monitor(time.Now())
	startedRecovery := m.serverScan.cancel != nil
	m.mu.Unlock()
	if !startedRecovery {
		t.Fatal("a stopped Xray process must start recovery without the failure window")
	}
	apply(action{Action: "subscription", Value: link(slow, "Healthy")})
	wait(func(s status) bool { return s.Ready && s.ActiveNode == slowID && !s.ServerScan })
	apply(action{Action: "subscription"})
	if state().ServerScan {
		t.Fatal("unchanged subscription triggered a full scan")
	}
	apply(action{Action: "transport", Enabled: false})
	apply(action{Action: "server-mode", Enabled: false})
	grouped := state()
	if grouped.AllServers || grouped.Transport || grouped.ServerScan || len(grouped.ChoiceDetails) != 1 || grouped.ChoiceDetails[0].Name != "Healthy" {
		t.Fatalf("failed to return to grouped mode: %+v", grouped.ChoiceDetails)
	}
	apply(action{Action: "transport", Value: "Healthy", Enabled: true, ID: -1})
	grouped = wait(func(s status) bool { return s.Ready && s.ActiveNode == slowID && s.ActiveLatency > 0 })
	if grouped.ActiveServer != slow.Addr().String() || grouped.ActiveNoReply {
		t.Fatalf("grouped mode did not show the live server and its latency: %s at %d ms", grouped.ActiveServer, grouped.ActiveLatency)
	}

	replacement, _, _ := front(0)
	updated, err := parseSubscription([]byte(link(replacement, "Healthy")))
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	groupedProxy := m.proxy
	err = m.applySubscription(m.settings.URL, updated)
	keptProxy := m.proxy == groupedProxy
	m.mu.Unlock()
	if err != nil || !keptProxy || state().ActiveNode != slowID {
		t.Fatalf("refresh of an active group restarted Xray: kept = %v, err = %v", keptProxy, err)
	}
	m.mu.Lock()
	m.recoverGroupedServer(time.Now(), tunnelConfig{}, "AmneziaWG: подтверждённый сбой")
	m.mu.Unlock()
	if got := state(); !got.Ready || got.ActiveServer != replacement.Addr().String() || got.LastAutoSwitch == nil ||
		got.LastAutoSwitch.From != slow.Addr().String() || got.LastAutoSwitch.To != got.ActiveServer ||
		got.LastAutoSwitch.Reason != "AmneziaWG: подтверждённый сбой" {
		t.Fatalf("group recovery did not activate the available backup: ready=%v server=%s", got.Ready, got.ActiveServer)
	}
}

func TestICMPStatusFollowsLatestAttempt(t *testing.T) {
	m := manager{dataOK: true}
	first := time.Now()
	m.recordICMP(first, true)
	if m.wgICMP.Status != "reply" || m.wgICMP.At != first.UnixMilli() {
		t.Fatalf("missing successful ICMP result: %+v", m.wgICMP)
	}
	failure := first.Add(time.Second)
	m.recordICMP(failure, false)
	m.recordICMP(first, true)
	if m.wgICMP.Status != "no-reply" || m.wgICMP.At != failure.UnixMilli() || !m.dataOK {
		t.Fatalf("latest unanswered ICMP must show even after earlier confirmation: %+v", m.wgICMP)
	}
}

func TestLatencySamplesDoNotChangeRecoveryHealth(t *testing.T) {
	p := &xrayProcess{done: make(chan struct{})}
	health := &serverHealth{millis: 140, checkedAt: time.Now()}
	p.health.Store(health)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	checks := 0
	go p.watchLatency(ctx, &transportProbe{}, func(*transportProbe, context.Context) bool {
		checks++
		return checks > 1
	})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		samples := p.latencyHistory()
		if len(samples) >= 2 {
			if samples[0].Millis != 0 || samples[1].Millis <= 0 ||
				samples[1].At-samples[0].At < 750 || p.health.Load() != health {
				t.Fatalf("latency samples or health changed unexpectedly: %+v, %+v", samples, p.health.Load())
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("missing live chart samples")
}

func TestRecoveryRejectsAnotherConfigurationOfTheCurrentEndpoint(t *testing.T) {
	first, err := uriOutbound("vless://2700125e-631a-4b39-b8f3-8c80e70b1a48@127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	second, err := uriOutbound("vless://5500125e-631a-4b39-b8f3-8c80e70b1a48@127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	p := &xrayProcess{done: make(chan struct{})}
	now := time.Now()
	p.health.Store(&serverHealth{failedSince: now.Add(-serverFailureWindow), checkedAt: now})
	m := &manager{proxy: p, transportOn: true, nodes: []resolvedNode{{node: first}, {node: second}}}
	m.serverScan.connect = true
	m.serverScan.recovery = &serverRecovery{proxy: p, id: nodeID(first), address: serverAddress(first)}
	ranked := []rankedServer{{node: resolvedNode{node: second}, millis: 100}}
	if nodeID(first) == nodeID(second) ||
		!m.verifyRecovery(context.Background(), ranked, func(*transportProbe, context.Context) bool { return false }) {
		t.Fatal("recovery ignored a distinct configuration of the current endpoint")
	}
	m.recoverGroupedServer(now, tunnelConfig{}, "confirmed failure")
	if m.proxy != p || len(m.events) != 0 {
		t.Fatal("group recovery tried to reopen the current endpoint")
	}
}

func TestFailureWindowAndIndependentTargets(t *testing.T) {
	first := time.Now().Add(-time.Minute)
	h := &serverHealth{failedSince: first, checkedAt: first.Add(serverFailureWindow - time.Nanosecond)}
	if h.confirmedFailure() {
		t.Fatal("confirmed a failure before 30 seconds")
	}
	h.checkedAt = first.Add(serverFailureWindow)
	if !h.confirmedFailure() {
		t.Fatal("did not confirm sustained failure at 30 seconds")
	}
	p := &xrayProcess{}
	p.health.Store(h)
	p.recordHealth(45, time.Now())
	p.recordHealth(0, time.Now())
	if current := p.health.Load(); current.confirmedFailure() || !current.failedSince.After(first) {
		t.Fatal("a successful round must reset the window before a subsequent failure")
	}
	fail := func(context.Context) bool { return false }
	pass := func(context.Context) bool { return true }
	if !anyProbe(context.Background(), fail, pass) || anyProbe(context.Background(), fail, fail) {
		t.Fatal("the secondary target must be able to confirm connectivity independently")
	}
}

func TestRecoveryKeepsCurrentProcessAfterFinalPositiveCheck(t *testing.T) {
	backup, err := uriOutbound("vless://2700125e-631a-4b39-b8f3-8c80e70b1a48@127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	active := &xrayProcess{done: make(chan struct{}), probe: &transportProbe{}}
	active.health.Store(&serverHealth{failedSince: now.Add(-serverFailureWindow), checkedAt: now})
	m := &manager{proxy: active, transportOn: true}
	m.serverScan.connect = true
	m.serverScan.recovery = &serverRecovery{proxy: active, id: "old"}
	results := []rankedServer{{node: resolvedNode{node: backup}, millis: 15}}
	ready := m.verifyRecovery(context.Background(), results, func(*transportProbe, context.Context) bool { return true })
	m.finishServerScan(context.Background(), results)
	if ready || m.proxy != active || active.health.Load().confirmedFailure() || len(m.serverScan.rows) != 1 {
		t.Fatal("the final successful check should keep the same process and publish the new list")
	}
}

func TestTunnelRecoveryRequiresTheSameFailureWindow(t *testing.T) {
	proxy := &xrayProcess{done: make(chan struct{})}
	wg := &tunnel{}
	since := time.Now().Add(-serverFailureWindow)
	m := manager{proxy: proxy, tunnel: wg, wgFailureSince: since}
	recovery := &serverRecovery{proxy: proxy, wg: wg, wgSince: since}
	if !m.recoveryStillNeeded(recovery) {
		t.Fatal("the original failure is still under confirmation")
	}
	m.wgFailureSince = time.Now()
	if m.recoveryStillNeeded(recovery) {
		t.Fatal("a new failure must establish its own confirmation window")
	}
}

func TestAutoRefreshWaitsForFreshSubscriptionAndDownloadsWithoutHoldingManager(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		if conn, err := listener.Accept(); err == nil {
			accepted <- conn
		}
	}()
	now := time.Now()
	updated := now.Add(-59 * time.Minute)
	m := &manager{
		settings:    Settings{URL: "https://" + listener.Addr().String(), AutoRefresh: true, Updated: updated},
		nextRefresh: updated.Add(time.Hour),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.autoRefreshSubscription(ctx, now)
	if m.refreshing {
		t.Fatal("attempted to refresh a subscription younger than one hour")
	}
	m.autoRefreshSubscription(ctx, now.Add(time.Minute))
	select {
	case conn := <-accepted:
		defer conn.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("due subscription download did not start")
	}
	if !m.mu.TryLock() {
		t.Fatal("subscription download blocked access to the application state")
	}
	defer m.mu.Unlock()
	if !m.refreshing {
		t.Fatal("expected the TLS connection to still be waiting for a response")
	}
}
