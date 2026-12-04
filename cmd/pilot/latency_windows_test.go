package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"

	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

func TestQualityRankingPublishedAfterFullCycle(t *testing.T) {
	var ids []string
	targets := map[string]resolvedNode{}
	now := time.Now()
	s := &serverLatencyMonitor{historyByID: map[string][]qualityWave{}}
	m := &manager{}
	for i := range 3 {
		node, err := uriOutbound(fmt.Sprintf("vless://2700125e-631a-4b39-b8f3-8c80e70b1a48@127.0.0.1:%d?security=none&type=tcp", 2000+i))
		if err != nil {
			t.Fatal(err)
		}
		id := nodeID(node)
		ids = append(ids, id)
		targets[id] = resolvedNode{node: node, ips: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
		s.indices = append(s.indices, i)
	}
	s.servers = ids
	active, fast, failed := ids[0], ids[1], ids[2]
	m.addQuality(s, active, qualityBatch{waves: []qualityWave{{now, 4, 3, 300}}})
	m.addQuality(s, fast, qualityBatch{waves: []qualityWave{{now.Add(-3 * time.Minute), 4, 0, 0}, {now, 4, 4, 200}}})
	m.addQuality(s, failed, qualityBatch{waves: []qualityWave{{now, 4, 0, 0}}})
	completed := map[string]resolvedNode{fast: targets[fast]}
	if qualityCycleReady(targets, completed, active, s.checkedAt[active], time.Time{}) || len(m.serverScan.rows) != 0 {
		t.Fatal("published ranking before every reserve returned")
	}
	completed[failed] = targets[failed]
	if !qualityCycleReady(targets, completed, active, s.checkedAt[active], time.Time{}) {
		t.Fatal("completed cycle was not recognized")
	}
	m.publishQualityRanking(s, targets, time.Now())
	rows := m.serverScan.rows
	if !slices.EqualFunc(rows, []string{fast, active, failed}, func(row serverView, id string) bool { return row.ID == id }) {
		t.Fatalf("server ranking order: %+v", rows)
	}
	for i, want := range []float64{100, 75, 0} {
		if rows[i].Success == nil || *rows[i].Success != want || rows[i].CheckedAt == 0 {
			t.Fatalf("row %d does not show success %v and a separate check time: %+v", i, want, rows[i])
		}
	}
	m.addQuality(s, active, qualityBatch{waves: []qualityWave{{now, 4, 4, 40}}})
	if *m.serverScan.rows[1].Success != 75 {
		t.Fatal("an individual probe changed the published ranking")
	}
}

func TestLatencyAdvantageRequiresComparableTenMinuteHistory(t *testing.T) {
	now := time.Now()
	samples := func(millis int64) []qualityWave {
		var waves []qualityWave
		for minute := 10; minute >= 0; minute-- {
			at := now.Add(-time.Duration(minute)*time.Minute - 15*time.Second)
			waves = append(waves, qualityWave{at: at, sent: 100, ok: 100, millis: millis * 100})
		}
		return waves
	}
	active := samples(20)
	for _, name := range []string{"sustained", "only nine minutes", "missing minute", "slower in one minute", "less than 1.6 times faster", "worse success"} {
		t.Run(name, func(t *testing.T) {
			candidate := samples(12)
			switch name {
			case "only nine minutes":
				candidate = candidate[1:]
			case "missing minute":
				candidate = slices.Delete(candidate, 5, 6)
			case "slower in one minute":
				candidate[5].millis = 2100
			case "less than 1.6 times faster":
				candidate = samples(15)
			case "worse success":
				for i := range candidate {
					candidate[i].ok, candidate[i].millis = 97, 97*12
				}
			}
			a, b, qualified := sustainedLatencyAdvantage(active, candidate, now)
			if qualified != (name == "sustained") {
				t.Fatalf("qualified = %t at %d → %d ms, %.1f%% → %.1f%%", qualified, a.millis, b.millis, a.success, b.success)
			}
		})
	}
}

func TestLatencyWindowSwitchesXrayWithoutRekeyingAmneziaWG(t *testing.T) {
	path, err := filepath.Abs("../../release/xray.exe")
	if err != nil {
		t.Fatal(err)
	}
	relay, err := newUDPRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.public.Close() })
	client, remote := newPacketTUN(), newPacketTUN()
	clientWG := device.NewDevice(client, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	remoteWG := device.NewDevice(remote, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(clientWG.Close)
	t.Cleanup(remoteWG.Close)
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	remoteKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	err = remoteWG.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=0\npublic_key=%x\nallowed_ip=10.55.0.1/32\n",
		remoteKey.Bytes(), clientKey.PublicKey().Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err := remoteWG.Up(); err != nil {
		t.Fatal(err)
	}
	remoteState, err := remoteWG.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	remotePort := wgField(remoteState, "listen_port")
	if remotePort == "" || remotePort == "0" {
		t.Fatal("remote AmneziaWG did not open UDP")
	}
	profile := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.55.0.1/32\n[Peer]\nPublicKey=%s\nAllowedIPs=10.55.0.2/32\nEndpoint=127.0.0.1:%s\n",
		base64.StdEncoding.EncodeToString(clientKey.Bytes()), base64.StdEncoding.EncodeToString(remoteKey.PublicKey().Bytes()), remotePort)
	cfg, err := parseProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := clientWG.IpcSet(cfg.UAPI + "endpoint=" + relay.public.LocalAddr().String() + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := clientWG.Up(); err != nil {
		t.Fatal(err)
	}
	wg := &tunnel{device: clientWG, cfg: cfg}

	var httpsRequests atomic.Int32
	https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpsRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(https.Close)
	tlsConfig := https.Client().Transport.(*http.Transport).TLSClientConfig
	check := func(p *transportProbe, ctx context.Context) bool {
		return p.checkURL(ctx, https.URL, https.Listener.Addr().String(), tlsConfig) == nil
	}
	candidatePorts := make([]*net.TCPListener, 3)
	for i := range candidatePorts {
		candidatePorts[i], err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer candidatePorts[i].Close()
	}
	const user = "2700125e-631a-4b39-b8f3-8c80e70b1a48"
	var targets = make(map[string]resolvedNode)
	var sub Subscription
	var serverInbounds []string
	for i, listener := range candidatePorts {
		port := listener.Addr().(*net.TCPAddr).Port
		node, err := uriOutbound("vless://" + user + "@" + listener.Addr().String() + "?security=none&type=tcp")
		if err != nil {
			t.Fatal(err)
		}
		sub.Nodes = append(sub.Nodes, node)
		targets[nodeID(node)] = resolvedNode{node: node, ips: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
		if i < 2 {
			serverInbounds = append(serverInbounds, fmt.Sprintf(
				`{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":%q}],"decryption":"none"}}`, port, user))
		}
		_ = listener.Close()
	}
	backendConfig := fmt.Appendf(nil, `{
		"inbounds":[%s],
		"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1"],"port":"%d,%s"}]}}]
	}`, strings.Join(serverInbounds, ","), https.Listener.Addr().(*net.TCPAddr).Port, remotePort)
	backend, err := startXray(path, backendConfig, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(backend.stop)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	indices, groups := uniqueServers(sub)
	watch := &serverLatencyMonitor{indices: indices, groups: groups, historyByID: map[string][]qualityWave{}}
	for _, node := range sub.Nodes {
		watch.servers = append(watch.servers, nodeID(node))
	}
	m := &manager{
		settings: Settings{AllServers: true, Subscription: sub, Profiles: []Profile{{Text: profile}}},
		xrayPath: path, transportOn: true, vpnOn: true, relay: relay, serverLatency: watch,
	}
	m.serverScan.check = check
	first, second := watch.servers[0], watch.servers[1]
	if err := m.activateRankedServer(cfg, targets[first]); err != nil {
		t.Fatal(err)
	}
	m.tunnel = wg
	initialProxy := m.proxy
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.stopActive()
	}()
	exchange := func(from, to *packetTUN, reverse bool, label string) {
		t.Helper()
		packet := testIPPacket(reverse, label)
		from.input <- packet
		select {
		case got := <-to.output:
			if !bytes.Equal(got, packet) {
				t.Fatalf("%s: received %x, want %x", label, got, packet)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no AmneziaWG packet", label)
		}
	}
	exchange(client, remote, false, "before switch")
	exchange(remote, client, true, "before switch reply")
	before := wg.status()
	remoteState, _ = remoteWG.IpcGet()
	previousEndpoint := wgField(remoteState, "endpoint")
	if before.Handshake == 0 || previousEndpoint == "" {
		t.Fatal("test requires an established AmneziaWG session")
	}

	wait := func(check func() bool) {
		t.Helper()
		until := time.Now().Add(12 * time.Second)
		for time.Now().Before(until) {
			m.mu.Lock()
			ok := check()
			m.mu.Unlock()
			if ok {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("timed out waiting for handoff")
	}
	sites := []string{"https://one.test", "https://two.test"}
	seed := func() {
		now := time.Now()
		for _, key := range []string{first, second} {
			ok := 5
			if key == first {
				ok = 2
			}
			watch.historyByID[key] = []qualityWave{{now.Add(-time.Minute), 5, ok, 100}, {now, 5, ok, 100}}
		}
	}
	seed()
	start := func(allow, byLatency bool) {
		p, err := startProxy(ctx, path, cfg, targets[second])
		if err != nil {
			t.Fatal(err)
		}
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		probe := func(p *transportProbe, c context.Context) bool {
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-c.Done():
				return false
			case <-release:
			}
			if byLatency && p == initialProxy.probe {
				select {
				case <-c.Done():
					return false
				case <-time.After(500 * time.Millisecond):
				}
			}
			return allow && (byLatency || p != initialProxy.probe) && check(p, c)
		}
		watch.busy = true
		go m.confirmQuality(ctx, watch, reserveResult{id: second, active: initialProxy, node: targets[second], proxy: p, byLatency: byLatency}, sites, probe)
		<-started
		exchange(client, remote, false, "during preparation")
		close(release)
		wait(func() bool { return !watch.busy })
	}
	start(false, false)
	if m.proxy != initialProxy {
		t.Fatal("unverified candidate replaced working Xray")
	}
	now := time.Now()
	watch.activeProxy, watch.activeSince = initialProxy, now.Add(-11*time.Minute)
	for id, millis := range map[string]int64{first: 450, second: 35} {
		watch.historyByID[id] = nil
		for minute := 10; minute >= 0; minute-- {
			at := now.Add(-time.Duration(minute)*time.Minute - 15*time.Second)
			watch.historyByID[id] = append(watch.historyByID[id], qualityWave{at, 10, 10, millis * 10})
		}
	}
	start(true, true)
	if m.proxy == initialProxy || m.tunnel != wg {
		t.Fatal("verified handoff failed")
	}
	switched := m.lastAutoSwitch
	if switched == nil || !strings.Contains(switched.Reason, "HTTPS за 10 мин") {
		t.Fatal("switch reason missing")
	}
	select {
	case <-initialProxy.done:
	case <-time.After(4 * time.Second):
		t.Fatal("old Xray still running")
	}
	exchange(remote, client, true, "after switch without an outgoing packet")
	exchange(client, remote, false, "after switch")
	after := wg.status()
	remoteState, _ = remoteWG.IpcGet()
	if after.Handshake != before.Handshake || after.Sent <= before.Sent || after.Received <= before.Received ||
		wgField(remoteState, "endpoint") == previousEndpoint {
		t.Fatalf("the established session did not roam to the new Xray: before=%+v after=%+v", before, after)
	}
	// Model a sustained failure of HTTPS on the active Xray while the port and AWG still carry traffic.
	recoveryStarted, allowRecovery := make(chan struct{}, 1), make(chan struct{})
	m.mu.Lock()
	failedProxy := m.proxy
	now = time.Now()
	failedProxy.health.Store(&serverHealth{failedSince: now.Add(-serverFailureWindow), checkedAt: now})
	m.lastRouteCheck = now
	// Both Xray nodes use loopback, already excluded from the planned routes. The test TUN is in memory.
	m.settings.Profiles[0].Text = strings.Replace(profile, "AllowedIPs=10.55.0.2/32", "AllowedIPs=127.0.0.1/32", 1)
	m.serverScan.check = func(p *transportProbe, ctx context.Context) bool {
		if p == failedProxy.probe {
			return false
		}
		select {
		case recoveryStarted <- struct{}{}:
		default:
		}
		select {
		case <-allowRecovery:
			return check(p, ctx)
		case <-ctx.Done():
			return false
		}
	}
	m.recoverServer(now, "HTTPS", nil)
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.stopServerScan()
	}()
	select {
	case <-recoveryStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("HTTPS failure with an active AmneziaWG tunnel did not prepare a backup")
	}
	wait(func() bool { return m.proxy == failedProxy && m.tunnel == wg && m.serverScan.recovery != nil })
	exchange(client, remote, false, "during HTTPS failover preparation")
	exchange(remote, client, true, "during HTTPS failover preparation reply")
	close(allowRecovery)
	wait(func() bool {
		return m.proxy != failedProxy && m.tunnel == wg && nodeID(m.nodes[m.index].node) == first && m.serverScan.cancel == nil
	})
	m.mu.Lock()
	recovered := m.state().LastAutoSwitch
	m.mu.Unlock()
	if recovered == nil || recovered.At < switched.At || recovered.From != switched.To || recovered.To != switched.From ||
		!strings.Contains(recovered.Reason, "HTTPS") {
		t.Fatalf("HTTPS recovery missing from state: %+v", recovered)
	}
	exchange(remote, client, true, "after HTTPS failover")
	if wg.status().Handshake != before.Handshake {
		t.Fatal("HTTPS failover replaced the established AmneziaWG session")
	}

	// A stopped process can start a fresh scan before the regular checks confirm failure.
	m.mu.Lock()
	m.settings.Subscription.Nodes = sub.Nodes[1:2]
	m.serverScan.check = check
	m.proxy.stop()
	m.monitor(time.Now())
	m.mu.Unlock()
	wait(func() bool {
		return m.proxy.alive() && m.serverScan.cancel == nil && nodeID(m.nodes[m.index].node) == second
	})
	m.mu.Lock()
	restarted := m.state().LastAutoSwitch
	m.mu.Unlock()
	if restarted == nil || restarted.At < recovered.At || restarted.From != recovered.To || restarted.To != recovered.From ||
		restarted.Reason != xrayStoppedReason {
		t.Fatalf("Xray process recovery missing from state: %+v", restarted)
	}
}

func wgField(state, key string) string {
	for line := range strings.SplitSeq(state, "\n") {
		if k, value, ok := strings.Cut(line, "="); ok && k == key {
			return value
		}
	}
	return ""
}

func slicesContainEvent(events []string, text string) bool {
	return strings.Contains(strings.Join(events, "\n"), text)
}

type packetTUN struct {
	input, output chan []byte
	events        chan tun.Event
	done          chan struct{}
	once          sync.Once
}

func newPacketTUN() *packetTUN {
	return &packetTUN{
		input: make(chan []byte, 8), output: make(chan []byte, 8),
		events: make(chan tun.Event), done: make(chan struct{}),
	}
}

func (t *packetTUN) File() *os.File        { return nil }
func (t *packetTUN) MTU() (int, error)     { return 1280, nil }
func (t *packetTUN) Name() (string, error) { return "memory", nil }
func (t *packetTUN) Events() <-chan tun.Event {
	return t.events
}
func (t *packetTUN) BatchSize() int { return 1 }

func (t *packetTUN) Close() error {
	t.once.Do(func() {
		close(t.done)
		close(t.events)
	})
	return nil
}

func (t *packetTUN) Read(buffers [][]byte, sizes []int, offset int) (int, error) {
	select {
	case packet := <-t.input:
		sizes[0] = copy(buffers[0][offset:], packet)
		return 1, nil
	case <-t.done:
		return 0, os.ErrClosed
	}
}

func (t *packetTUN) Write(buffers [][]byte, offset int) (int, error) {
	for i, buf := range buffers {
		select {
		case t.output <- bytes.Clone(buf[offset:]):
		case <-t.done:
			return i, os.ErrClosed
		}
	}
	return len(buffers), nil
}

func testIPPacket(reverse bool, label string) []byte {
	packet := make([]byte, 20+len(label))
	packet[0], packet[8], packet[9] = 0x45, 64, 253
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	src, dst := byte(1), byte(2)
	if reverse {
		src, dst = dst, src
	}
	copy(packet[12:20], []byte{10, 55, 0, src, 10, 55, 0, dst})
	copy(packet[20:], label)
	return packet
}
