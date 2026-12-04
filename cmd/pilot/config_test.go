package main

import (
	"context"
	"encoding/base64"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestImportAndBuildTransport(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	original := "\uFEFF[Interface]\r\nPrivateKey = " + key + "\r\nAddress = 10.98.0.4/32\r\nDNS = 1.1.1.1\r\nMTU = 1280\r\n[Peer]\r\nPublicKey = " + key + "\r\nAllowedIPs = 0.0.0.0/0\r\nEndpoint = wg.example.org:52283\r\n"
	cfg, err := parseProfile(original)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Endpoint != "wg.example.org" || cfg.Port != 52283 || strings.Contains(cfg.UAPI, "endpoint=") || strings.Contains(cfg.UAPI, "dns") {
		t.Fatal("AWG endpoint or UAPI does not match pilot policy")
	}
	simple := "vless://2700125e-631a-4b39-b8f3-8c80e70b1a48@vless.example.org:443?security=tls&type=tcp#Test"
	subscription, err := parseSubscription([]byte(base64.StdEncoding.EncodeToString([]byte(simple))))
	if err != nil {
		t.Fatal(err)
	}
	node := resolvedNode{node: subscription.Nodes[0], ips: []netip.Addr{netip.MustParseAddr("198.51.100.12")}}
	data, err := xrayConfig(node, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"wg.example.org", "127.0.0.1", "198.51.100.12", "vless.example.org"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("Xray config missing %s", want)
		}
	}
}

func TestRoutePlanKeepsDNSAndLANOutside(t *testing.T) {
	plan := routePlan([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, []netip.Prefix{
		netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("1.1.1.1/32"), netip.MustParsePrefix("198.51.100.12/32"), netip.MustParsePrefix("fe80::/10"),
	})
	cases := map[string]bool{"8.8.8.8": true, "1.1.1.1": false, "192.168.1.4": false, "198.51.100.12": false, "fe80::1": false, "2001:db8::1": true}
	for address, want := range cases {
		found := false
		for _, p := range plan {
			if p.Contains(netip.MustParseAddr(address)) {
				found = true
				break
			}
		}
		if found != want {
			t.Errorf("unexpected route for %s", address)
		}
	}
}

func TestProviderProfileWithXray(t *testing.T) {
	fixture := os.Getenv("AWG_TEST_SUBSCRIPTION")
	path := os.Getenv("AWG_TEST_XRAY")
	if fixture == "" || path == "" {
		t.Skip("live-provider fixture and local Xray are optional")
	}
	b, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := parseSubscription(b)
	if err != nil {
		t.Fatal(err)
	}
	var group Choice
	for _, choice := range sub.Choices {
		if strings.EqualFold(choice.Name, "Самый Быстрый АВТО") {
			group = choice
		}
	}
	if len(group.Nodes) != 4 {
		t.Fatal("expected three candidate VLESS nodes and one fallback")
	}
	for i, index := range group.Nodes {
		instance := resolvedNode{node: sub.Nodes[index], ips: []netip.Addr{netip.MustParseAddr("192.0.2.42")}}
		raw, err := xrayConfig(instance, tunnelConfig{Endpoint: "wg.example.org", Port: 52283}, &transportProbe{port: 52545, password: "local-test"})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(path, "run", "-test", "-c", "stdin:")
		cmd.Stdin = strings.NewReader(string(raw))
		if err := cmd.Run(); err != nil {
			t.Fatalf("Xray rejected candidate %d: %v", i+1, err)
		}
	}
	if probe, profile := os.Getenv("AWG_TEST_PROBE"), os.Getenv("AWG_TEST_PROFILE"); probe != "" && profile != "" {
		node := sub.Nodes[group.Nodes[2]]
		server := obj(arr(obj(node.Outbound["settings"])["vnext"])[0])
		addrs, err := net.LookupIP(str(server["address"]))
		if err != nil {
			t.Fatal("probe DNS lookup failed")
		}
		var ip netip.Addr
		for _, candidate := range addrs {
			if addr, ok := netip.AddrFromSlice(candidate.To4()); ok {
				ip = addr
				break
			}
		}
		if !ip.IsValid() {
			t.Fatal("probe did not find IPv4")
		}
		diagnostic, err := newTransportProbe()
		if err != nil {
			t.Fatal(err)
		}
		profileData, err := os.ReadFile(profile)
		if err != nil {
			t.Fatal(err)
		}
		tunnel, err := parseProfile(string(profileData))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := xrayConfig(resolvedNode{node: node, ips: []netip.Addr{ip}}, tunnel, diagnostic)
		diagnostic.releasePort()
		if err != nil {
			t.Fatal(err)
		}
		serverCmd := exec.Command(path, "run", "-c", "stdin:")
		serverCmd.Stdin = strings.NewReader(string(raw))
		if err := serverCmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = serverCmd.Process.Kill(); _ = serverCmd.Wait() }()
		time.Sleep(600 * time.Millisecond)
		transportOK := make(chan bool, 1)
		go func() { transportOK <- diagnostic.check(context.Background()) }()
		probeCmd := exec.Command(probe, profile, "127.0.0.1:51820", "8.8.8.8")
		out, err := probeCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("probe failed: %v, %s", err, out)
		}
		t.Logf("%s", out)
		if !<-transportOK {
			t.Fatal("independent VLESS HTTPS probe did not answer")
		}
		t.Log("VLESS HTTPS probe returned HTTP 204")
	}
}
