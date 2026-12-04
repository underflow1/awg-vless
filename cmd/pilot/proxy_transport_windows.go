//go:build windows && xrayproxy

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

type proxyPolicy struct {
	Enabled bool
	Rules   string
	Default string
}

type proxySettings struct {
	Source       string
	Subscription Subscription
	Policy       proxyPolicy
}

func (policy proxyPolicy) routingRules() ([]any, error) {
	rules := []any{map[string]any{"type": "field", "inboundTag": []string{"health"}, "outboundTag": "selected"}}
	if policy.Default != "proxy" && policy.Default != "direct" {
		return nil, errors.New("Выберите маршрут по умолчанию")
	}
	for i, line := range strings.Split(policy.Rules, "\n") {
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		if len(parts) != 2 || (parts[0] != "proxy" && parts[0] != "direct") {
			return nil, fmt.Errorf("Строка %d: укажите proxy или direct и условие Xray", i+1)
		}
		kind, value, found := strings.Cut(parts[1], ":")
		field := "domain"
		switch kind {
		case "domain", "full", "keyword", "regexp", "geosite":
		case "ip":
			field = "ip"
			parts[1] = value
		case "geoip":
			field = "ip"
		default:
			found = false
		}
		if !found || value == "" {
			return nil, fmt.Errorf("Строка %d: некорректное условие Xray", i+1)
		}
		if policy.Enabled {
			rules = append(rules, map[string]any{"type": "field", field: []string{parts[1]}, "outboundTag": proxyOutboundTag(parts[0])})
		}
	}
	fallback := "selected"
	if policy.Enabled {
		fallback = proxyOutboundTag(policy.Default)
	}
	return append(rules, map[string]any{"type": "field", "inboundTag": []string{"system-proxy"}, "outboundTag": fallback}), nil
}

func proxyOutboundTag(action string) string {
	if action == "direct" {
		return "direct"
	}
	return "selected"
}

func proxyConfig(node resolvedNode, policy proxyPolicy, probe *transportProbe, port int) ([]byte, error) {
	outbound, err := xrayOutbound(node)
	if err != nil {
		return nil, err
	}
	rules, err := policy.routingRules()
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "error"},
		"inbounds": []any{probe.inbound("health"), map[string]any{
			"tag": "system-proxy", "listen": "127.0.0.1", "port": port, "protocol": "http",
		}},
		"outbounds": []any{outbound, map[string]any{"tag": "direct", "protocol": "freedom"}},
		"routing":   map[string]any{"domainStrategy": "AsIs", "rules": rules},
	})
}

type proxyBackend struct {
	process *xrayProcess
	address string
	node    resolvedNode
}

type proxyBridge struct {
	listener net.Listener
	active   atomic.Pointer[proxyBackend]
}

func (p *proxyBridge) serve() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			return
		}
		go p.forward(conn)
	}
}

func (p *proxyBridge) forward(client net.Conn) {
	defer client.Close()
	target := p.active.Load()
	if target == nil {
		return
	}
	backend, err := net.DialTimeout("tcp4", target.address, time.Second)
	if err != nil {
		return
	}
	defer backend.Close()
	go func() {
		_, _ = io.Copy(backend, client)
		_ = backend.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(client, backend)
}

func prepareProxyBackend(ctx context.Context, path string, node resolvedNode, policy proxyPolicy, probeCheck func(*transportProbe, context.Context) bool) (*proxyBackend, error) {
	probe, err := newTransportProbe()
	if err != nil {
		return nil, err
	}
	defer probe.releasePort()
	web, err := newTransportProbe()
	if err != nil {
		return nil, err
	}
	defer web.releasePort()
	config, err := proxyConfig(node, policy, probe, web.port)
	if err != nil {
		return nil, err
	}
	probe.releasePort()
	web.releasePort()
	process, err := startXrayContext(ctx, path, config, probe)
	if err != nil {
		return nil, err
	}
	check, cancel := context.WithTimeout(ctx, activeServerCheckInterval)
	defer cancel()
	millis := measureHealth(check, probe, probeCheck)
	if millis == 0 || !process.alive() || !web.waitUntilReady(check, process.done) {
		process.stop()
		return nil, errors.New("HTTPS через сервер Xray не подтверждён")
	}
	process.recordHealth(millis, time.Now())
	process.watchHealth(probe, probeCheck)
	return &proxyBackend{process: process, address: web.address(), node: node}, nil
}

func rankProxyNodes(ctx context.Context, sub Subscription) []resolvedNode {
	indexes := make([]int, len(sub.Nodes))
	for i := range indexes {
		indexes[i] = i
	}
	nodes := make([]resolvedNode, len(indexes))
	results := parallelNodeChecks(ctx, indexes, func(i int) nodeCheck {
		node, err := resolveNode(ctx, sub.Nodes[i])
		if err != nil {
			return nodeCheck{index: i}
		}
		nodes[i] = node
		return nodeCheck{index: i, millis: pingServer(ctx, node)}
	})
	var ranked []nodeCheck
	for result := range results {
		if result.millis > 0 {
			ranked = append(ranked, result)
		}
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].millis == ranked[j].millis {
			return ranked[i].index < ranked[j].index
		}
		return ranked[i].millis < ranked[j].millis
	})
	output := make([]resolvedNode, 0, len(ranked))
	for _, result := range ranked {
		output = append(output, nodes[result.index])
	}
	return output
}
