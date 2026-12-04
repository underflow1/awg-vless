package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/net/proxy"
)

type transportProbe struct {
	port     int
	password string
	listener net.Listener
}

func measureHealth(ctx context.Context, probe *transportProbe, check func(*transportProbe, context.Context) bool) int64 {
	started := time.Now()
	if !check(probe, ctx) {
		return 0
	}
	return max(1, time.Since(started).Milliseconds())
}

func newTransportProbe() (*transportProbe, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return &transportProbe{port: port, password: hex.EncodeToString(key[:]), listener: listener}, nil
}

func (p *transportProbe) releasePort() {
	if p.listener != nil {
		_ = p.listener.Close()
		p.listener = nil
	}
}

func (p *transportProbe) address() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(p.port))
}

func (p *transportProbe) inbound(tag string) map[string]any {
	return map[string]any{
		"listen": "127.0.0.1", "port": p.port, "protocol": "socks", "tag": tag,
		"settings": map[string]any{"auth": "password", "users": []any{map[string]any{"user": "health", "pass": p.password}}},
	}
}

func (p *transportProbe) waitUntilReady(ctx context.Context, processDone <-chan struct{}) bool {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	dialer := net.Dialer{Timeout: 100 * time.Millisecond}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		conn, err := dialer.DialContext(ctx, "tcp4", p.address())
		if err == nil {
			_ = conn.Close()
			return true
		}
		select {
		case <-processDone:
			return false
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

func (p *transportProbe) check(ctx context.Context) bool {
	return p.checkHTTPS(ctx, "www.gstatic.com", "/generate_204", http.StatusNoContent)
}

func (p *transportProbe) checkConnection(ctx context.Context) bool {
	return anyProbe(ctx, func(ctx context.Context) bool {
		return p.checkHTTPS(ctx, "detectportal.firefox.com", "/success.txt", http.StatusOK)
	}, func(ctx context.Context) bool {
		return p.checkHTTPS(ctx, "www.cloudflare.com", "/cdn-cgi/trace", http.StatusOK)
	})
}

func anyProbe(ctx context.Context, checks ...func(context.Context) bool) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan bool, len(checks))
	for _, check := range checks {
		go func() { results <- check(ctx) }()
	}
	for range checks {
		select {
		case <-ctx.Done():
			return false
		case ok := <-results:
			if ok {
				return true
			}
		}
	}
	return false
}

func (p *transportProbe) checkHTTPS(ctx context.Context, host, path string, status int) bool {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return false
	}
	return p.checkURLStatus(ctx, "https://"+host+path, net.JoinHostPort(ips[0].String(), "443"), nil, status) == nil
}

func (p *transportProbe) checkURL(ctx context.Context, url, address string, tlsConfig *tls.Config) error {
	return p.checkURLStatus(ctx, url, address, tlsConfig, http.StatusNoContent)
}

func (p *transportProbe) checkURLStatus(ctx context.Context, url, address string, tlsConfig *tls.Config, status int) error {
	dialer, err := proxy.SOCKS5("tcp", p.address(), &proxy.Auth{User: "health", Password: p.password}, proxy.Direct)
	if err != nil {
		return err
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   tlsConfig,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.(proxy.ContextDialer).DialContext(ctx, network, address)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if (status == 0 && (response.StatusCode < 200 || response.StatusCode >= 300)) ||
		(status != 0 && response.StatusCode != status) {
		return fmt.Errorf("unexpected probe HTTP status: %d", response.StatusCode)
	}
	return nil
}
