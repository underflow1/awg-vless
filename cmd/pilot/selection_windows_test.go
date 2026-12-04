package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func TestRouteReconciliationUsesInstalledWindowsEntries(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	loopback := slices.IndexFunc(interfaces, func(iface net.Interface) bool {
		return iface.Flags&net.FlagLoopback != 0
	})
	if loopback < 0 {
		t.Fatal("Windows has no loopback interface")
	}
	luid, err := winipcfg.LUIDFromIndex(uint32(interfaces[loopback].Index))
	if err != nil {
		t.Fatal(err)
	}
	tun := tunnel{luid: luid}
	throughTunnel, err := tun.routesTo("127.0.0.1")
	if err != nil || !throughTunnel {
		t.Fatalf("Windows did not select the expected route: through=%v, err=%v", throughTunnel, err)
	}
	table, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range table {
		if route.InterfaceLUID == luid && route.NextHop.Addr().IsUnspecified() {
			tun.routes = append(tun.routes, route.DestinationPrefix.Prefix())
		}
	}
	if len(tun.routes) == 0 {
		t.Fatal("Windows returned no installed loopback routes")
	}
	if err := tun.replaceRoutes(tun.routes); err != nil {
		t.Fatalf("reapplying the existing Windows table should succeed without creating routes: %v", err)
	}

	missing := tunnel{luid: ^winipcfg.LUID(0), routes: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/32")}}
	if err := missing.replaceRoutes(missing.routes); err == nil {
		t.Fatal("reported success for a cached route absent from the Windows table")
	}
}

func TestTunnelRoutesFollowProfileWithServerBypass(t *testing.T) {
	profileRoute := netip.MustParsePrefix("203.0.113.0/24")
	bypass := netip.MustParseAddr("203.0.113.3")
	m := manager{nodes: []resolvedNode{{ips: []netip.Addr{bypass}}}}
	cfg := tunnelConfig{
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.98.0.4/32")},
		Routes:    []netip.Prefix{profileRoute},
	}
	routes, err := m.planRoutes(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ordinary := netip.MustParseAddr("203.0.113.25")
	contains := func(ip netip.Addr) bool {
		return slices.ContainsFunc(routes, func(prefix netip.Prefix) bool { return prefix.Contains(ip) })
	}
	if !contains(ordinary) || contains(bypass) {
		t.Fatalf("expected an AllowedIPs destination through the tunnel and a direct VLESS route, got %v", routes)
	}
}

func TestSelectXraySkipsBrokenAndStalledNodes(t *testing.T) {
	path, err := filepath.Abs(filepath.Join("..", "..", "release", "xray.exe"))
	if err != nil {
		t.Fatal(err)
	}
	listen := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	slow := listen()
	slowReached := make(chan struct{})
	slowClosed := make(chan struct{})
	go func() {
		conn, err := slow.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		close(slowReached)
		_, _ = io.Copy(io.Discard, conn)
		close(slowClosed)
	}()
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-slowReached:
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(destination.Close)
	const id = "2700125e-631a-4b39-b8f3-8c80e70b1a48"
	server := listen()
	serverAddr := server.Addr().String()
	serverPort := server.Addr().(*net.TCPAddr).Port
	_ = server.Close()
	destinationPort := destination.Listener.Addr().(*net.TCPAddr).Port
	serverConfig := fmt.Appendf(nil, `{
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":%q}],"decryption":"none"}}],
		"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1"],"port":"%d"}]}}]
	}`, serverPort, id, destinationPort)
	process, err := startXray(path, serverConfig, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(process.stop)
	makeNode := func(addr string) resolvedNode {
		node, err := uriOutbound("vless://" + id + "@" + addr + "?security=none&type=tcp")
		if err != nil {
			t.Fatal(err)
		}
		return resolvedNode{node: node, ips: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	}
	broken := makeNode(serverAddr)
	obj(broken.node.Outbound["streamSettings"])["network"] = "invalid"
	nodes := []resolvedNode{broken, makeNode(slow.Addr().String()), makeNode(serverAddr), makeNode(serverAddr)}
	tlsConfig := destination.Client().Transport.(*http.Transport).TLSClientConfig
	check := func(p *transportProbe, ctx context.Context) bool {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := p.checkURL(ctx, destination.URL, destination.Listener.Addr().String(), tlsConfig); err != nil {
			t.Log(err)
			return false
		}
		return true
	}
	var accepted []int
	selected := selectXray(path, nodes, []int{0, 1, 2, 3}, check, func(i int) bool {
		accepted = append(accepted, i)
		if len(accepted) == 1 {
			return false // A verified node can still fail to start the production transport.
		}
		select {
		case <-slowClosed:
			t.Error("the stalled node completed before a working node was selected")
		default:
		}
		return true
	})
	slices.Sort(accepted)
	if !selected || !slices.Equal(accepted, []int{2, 3}) {
		t.Fatalf("selected=%v, healthy candidates attempted=%v, want [2 3]", selected, accepted)
	}
	select {
	case <-slowClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("the stalled probe process did not close its connection")
	}
	if selectXray(path, nodes, []int{0}, check, func(int) bool {
		t.Error("attempted to activate a broken node")
		return true
	}) {
		t.Fatal("selected a node when every check failed")
	}
	t.Run("production traffic counters", func(t *testing.T) {
		probe, err := newTransportProbe()
		if err != nil {
			t.Fatal(err)
		}
		defer probe.releasePort()
		metrics := listen()
		address := metrics.Addr().String()
		raw, err := buildXrayConfig(nodes[2], nil, probe, address)
		if err != nil {
			t.Fatal(err)
		}
		probe.releasePort()
		_ = metrics.Close()
		active, err := startXray(path, raw, probe)
		if err != nil {
			t.Fatal(err)
		}
		defer active.stop()
		active.metrics = address
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if !probe.waitUntilReady(ctx, active.done) || !check(probe, ctx) {
			t.Fatal("production SOCKS probe did not pass HTTPS")
		}
		if sample := active.sampleTraffic(); sample.Received == 0 || sample.Sent == 0 {
			t.Fatalf("expected Xray to report traffic in both directions, got %+v", sample)
		}
	})
}

func TestNextCandidatesTriesOtherNodesBeforeRetry(t *testing.T) {
	m := manager{nodes: make([]resolvedNode, 4), triedNodes: []bool{false, true, true, false}, index: 2}
	if got := m.nextCandidates(); !slices.Equal(got, []int{3, 0}) {
		t.Fatalf("remaining candidates = %v, want [3 0]", got)
	}
	m.triedNodes[3], m.triedNodes[0] = true, true
	if got := m.nextCandidates(); !slices.Equal(got, []int{3, 0, 1, 2}) {
		t.Fatalf("candidates after exhausting the group = %v, want [3 0 1 2]", got)
	}
}
