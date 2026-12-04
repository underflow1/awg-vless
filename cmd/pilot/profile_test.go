package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestTransportRecoveryWhenProfileDNSIsUnavailable(t *testing.T) {
	node, err := uriOutbound("vless://2700125e-631a-4b39-b8f3-8c80e70b1a48@dns-recovery.example:443?security=tls&type=tcp")
	if err != nil {
		t.Fatal(err)
	}
	defer transportDNSCache.Delete("dns-recovery.example")
	ip := netip.MustParseAddr("198.51.100.42")
	working := func(context.Context, string, string) ([]netip.Addr, error) { return []netip.Addr{ip}, nil }
	broken := func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("tunnel DNS unavailable")
	}
	if _, err := resolveNodeWithLookup(context.Background(), node, broken); err == nil {
		t.Fatal("an unknown server must not get an invented fallback address")
	}
	if _, err := resolveNodeWithLookup(context.Background(), node, working); err != nil {
		t.Fatal(err)
	}
	recovered, err := resolveNodeWithLookup(context.Background(), node, broken)
	if err != nil || !slices.Equal(recovered.ips, []netip.Addr{ip}) {
		t.Fatal("known transport endpoint was lost when VPN DNS stopped answering")
	}
}

func testProfile(iface, peer string) string {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	return "[Interface]\nPrivateKey = " + key + "\nAddress = 10.98.0.4/32\n" + iface +
		"\n[Peer]\nPublicKey = " + key + "\nEndpoint = wg.example.org:52283\nAllowedIPs = 0.0.0.0/0\n" + peer
}

func TestProfileDNSAndListenPort(t *testing.T) {
	cfg, err := parseProfile(testProfile("DNS = 10.98.0.1, 1.1.1.1, 2606:4700:4700::1111, corp.example\nListenPort = 12345", "PersistentKeepalive = off"))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{netip.MustParseAddr("10.98.0.1"), netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}
	if !slices.Equal(cfg.DNS, want) || !slices.Equal(cfg.DNSSearch, []string{"corp.example"}) {
		t.Fatalf("DNS configuration lost: %v / %v", cfg.DNS, cfg.DNSSearch)
	}
	if !strings.Contains(cfg.UAPI, "listen_port=12345\n") || !strings.Contains(cfg.UAPI, "persistent_keepalive_interval=0\n") || strings.Contains(cfg.UAPI, "dns") {
		t.Fatal("OS DNS and AWG protocol settings were not separated correctly")
	}
	for _, value := range []string{"", ",", "1.1.1.1,", "999.1.1.1", "0.0.0.0", "bad domain", "bad:address", "fe80::1%12"} {
		if _, err := parseProfile(testProfile("DNS = "+value, "")); err == nil {
			t.Errorf("invalid DNS %q was accepted", value)
		}
	}
}

func TestProfileFieldOrderAndCompatibility(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	profile := "[interface]\nAddress=10.98.0.4\nPrivateKey=" + key + "\nHeaderProtectionKey=\nRandomTrailers=1\nDisableCookies=0\nI1=\n" +
		"[peer]\nAllowedIPs=8.8.8.8, 2001:db8::1\nPersistentKeepalive=(off)\nPresharedKey=" + key + "\nEndpoint=wg.example.org:1234\nPublicKey=" + key
	cfg, err := parseProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addresses[0].String() != "10.98.0.4/32" || cfg.Routes[0].String() != "8.8.8.8/32" || cfg.Routes[1].String() != "2001:db8::1/128" {
		t.Fatal("bare IPs did not become host prefixes")
	}
	public := strings.Index(cfg.UAPI, "public_key=")
	for _, field := range []string{"allowed_ip=", "preshared_key=", "persistent_keepalive_interval="} {
		if strings.Index(cfg.UAPI, field) < public {
			t.Fatalf("%s emitted before public_key", field)
		}
	}
	for _, bad := range []string{testProfile("PublicKey="+key, ""), testProfile("", "DNS=1.1.1.1"), testProfile("ListenPort=51820", ""), testProfile("ListenPort=65536", ""), testProfile("Table=123", "")} {
		if _, err := parseProfile(bad); err == nil {
			t.Fatal("unsupported or misplaced parameter was silently accepted")
		}
	}
}

func TestProfileDNSRoutesSurviveLocalExclusions(t *testing.T) {
	cfg, err := parseProfile(testProfile("DNS=1.1.1.1, 192.168.1.53", ""))
	if err != nil {
		t.Fatal(err)
	}
	excluded := []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32"), netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("192.168.2.53/32")}
	plan, err := profileRoutePlan(cfg, excluded)
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"1.1.1.1": true, "192.168.1.53": true, "192.168.1.54": false, "192.168.2.53": false, "8.8.8.8": true} {
		if got := slices.ContainsFunc(plan, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(ip)) }); got != want {
			t.Errorf("route for %s: got %v, want %v", ip, got, want)
		}
	}
	// An explicitly routed DNS must survive periodic route recalculation too.
	again, err := profileRoutePlan(cfg, append(excluded, netip.MustParsePrefix("192.168.1.53/32")))
	if err != nil || !slices.Equal(plan, again) {
		t.Fatal("DNS route changed on reconfiguration")
	}
	cfg.Routes = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	plan, err = profileRoutePlan(cfg, excluded)
	if err != nil || slices.ContainsFunc(plan, func(p netip.Prefix) bool { return p.Contains(cfg.DNS[0]) }) {
		t.Fatal("DNS outside AllowedIPs must not gain an unauthorized tunnel route")
	}
}

func TestProfileTableOff(t *testing.T) {
	for _, value := range []string{"auto", "main", "off"} {
		cfg, err := parseProfile(testProfile("Table="+value+"\nDNS=1.1.1.1", ""))
		if err != nil {
			t.Fatal(err)
		}
		plan, err := profileRoutePlan(cfg, nil)
		if err != nil || (len(plan) == 0) != (value == "off") {
			t.Fatalf("Table=%s produced %v, %v", value, plan, err)
		}
	}
}
