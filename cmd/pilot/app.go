//go:build windows || darwin

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

const xrayStoppedReason = "Процесс Xray остановился"

type autoSwitch struct {
	At     int64
	From   string
	To     string
	Reason string
}

type icmpResult struct {
	At     int64
	Status string
	Detail string `json:",omitempty"`
}

type manager struct {
	logDay            string
	mu                sync.Mutex
	settings          Settings
	file              string
	xrayPath          string
	proxy             *xrayProcess
	relay             *udpRelay
	tunnel            *tunnel
	killSwitch        killSwitchControl
	transportOn       bool
	vpnOn             bool
	nodes             []resolvedNode
	triedNodes        []bool
	index             int
	attempt           time.Time
	lastProbe         time.Time
	lastRouteCheck    time.Time
	wgFailureSince    time.Time
	nextRefresh       time.Time
	groupRecoveryAt   time.Time
	refreshing        bool
	failures          int
	traffic           []trafficSample
	previewChoice     string
	previewCancel     context.CancelFunc
	previewResults    map[int]nodeCheck
	serverScan        serverScan
	serverLatency     *serverLatencyMonitor
	lastAutoSwitch    *autoSwitch
	wgICMP            icmpResult
	receivedAtSwitch  uint64
	notice            string
	refreshNotice     string
	events            []string
	vlessStatus       string
	wgStatus          string
	reportedHandshake bool
	reportedSend      bool
	reportedReceive   bool
	dataOK            bool
}

func (m *manager) event(format string, args ...any) {
	now := time.Now()
	entry := now.Format("2006-01-02 15:04:05 -07:00") + "  " + fmt.Sprintf(format, args...)
	if m.file != "" {
		dir := filepath.Join(filepath.Dir(m.file), "logs")
		day := now.Format("2006-01-02")
		if os.MkdirAll(dir, 0700) == nil {
			if day != m.logDay {
				entries, _ := os.ReadDir(dir)
				for _, e := range entries {
					date, err := time.ParseInLocation("2006-01-02.log", e.Name(), now.Location())
					if err == nil && date.Before(now.AddDate(0, 0, -14)) {
						_ = os.Remove(filepath.Join(dir, e.Name()))
					}
				}
				m.logDay = day
			}
			if f, err := os.OpenFile(filepath.Join(dir, day+".log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
				_, _ = fmt.Fprintln(f, entry)
				_ = f.Close()
			}
		}
	}
	if len(m.events) >= 80 {
		m.events = m.events[1:]
	}
	m.events = append(m.events, entry)
}

func (m *manager) selectedServer() resolvedNode {
	if m.index >= 0 && m.index < len(m.nodes) {
		return m.nodes[m.index]
	}
	return resolvedNode{}
}

func (m *manager) recordAutoSwitch(from, to resolvedNode, reason string) {
	if reason == "" || len(from.ips) == 0 || len(to.ips) == 0 ||
		(from.ips[0] == to.ips[0] && nodeID(from.node) == nodeID(to.node)) {
		return
	}
	m.lastAutoSwitch = &autoSwitch{
		At: time.Now().UnixMilli(), From: serverAddress(from.node), To: serverAddress(to.node), Reason: reason,
	}
}

func (m *manager) rememberNode() {
	if m.settings.AllServers {
		clear(m.serverScan.wgFailed)
		return
	}
	if m.index < 0 || m.index >= len(m.nodes) {
		return
	}
	clear(m.triedNodes)
	m.triedNodes[m.index] = true
	id := nodeID(m.nodes[m.index].node)
	if m.settings.LastGood[m.settings.Choice] == id {
		return
	}
	next := m.settings
	cache := make(map[string]string, len(next.LastGood)+1)
	for k, v := range next.LastGood {
		cache[k] = v
	}
	cache[next.Choice] = id
	next.LastGood = cache
	if err := m.save(next); err == nil {
		m.event("Рабочий узел сохранён для следующего подключения")
	}
}

func (m *manager) save(s Settings) error {
	if err := saveSettings(m.file, s); err != nil {
		return fmt.Errorf("сохранение настроек: %w", err)
	}
	m.settings = s
	return nil
}

func (m *manager) rememberRun() error {
	if !m.settings.RememberState {
		return nil
	}
	next := m.settings
	next.SavedTransport, next.SavedVPN = m.transportOn, m.vpnOn
	if next.SavedTransport == m.settings.SavedTransport && next.SavedVPN == m.settings.SavedVPN {
		return nil
	}
	return m.save(next)
}

func (m *manager) restoreRun() {
	if !m.settings.RememberState || !m.settings.SavedTransport {
		return
	}
	m.transportOn, m.vpnOn = true, m.settings.SavedVPN
	if err := m.reconnect(); err != nil {
		m.notice = "Восстановление после запуска: " + err.Error()
		m.event("%s", m.notice)
		if m.killSwitchActive() {
			return
		}
		if m.vpnOn {
			m.vpnOn = false
			if m.reconnect() == nil {
				return
			}
		}
		m.transportOn = false
	}
}

func (m *manager) selection() (tunnelConfig, Choice, error) {
	s := m.settings
	choice, err := s.target()
	if err != nil {
		return tunnelConfig{}, Choice{}, err
	}
	if s.Selected < 0 || s.Selected >= len(s.Profiles) {
		if !m.vpnOn {
			return tunnelConfig{}, choice, nil
		}
		return tunnelConfig{}, Choice{}, errors.New("импортируйте и выберите файл туннеля")
	}
	cfg, err := parseProfile(s.Profiles[s.Selected].Text)
	if err != nil {
		return cfg, Choice{}, err
	}
	return cfg, choice, nil
}

func (m *manager) transportEndpoints() []netip.AddrPort {
	var out []netip.AddrPort
	var monitored []resolvedNode
	if m.serverLatency != nil {
		monitored = m.serverLatency.resolved
	}
	for _, nodes := range [][]resolvedNode{m.nodes, m.serverScan.resolved, m.serverScan.pendingResolved, monitored} {
		for _, node := range nodes {
			if len(node.ips) == 0 {
				continue
			}
			_, port, err := net.SplitHostPort(serverAddress(node.node))
			if err != nil {
				continue
			}
			ep, e := netip.ParseAddrPort(net.JoinHostPort(node.ips[0].String(), port))
			if e == nil {
				out = append(out, ep)
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.AddrPort) int { return a.Compare(b) })
	return slices.Compact(out)
}
func (m *manager) exclusions() ([]netip.Prefix, error) {
	routes, err := localExclusions(m.tunnel)
	if err != nil {
		return nil, err
	}
	var monitored []resolvedNode
	if m.serverLatency != nil {
		monitored = m.serverLatency.resolved
	}
	for _, nodes := range [][]resolvedNode{m.nodes, m.serverScan.resolved, m.serverScan.pendingResolved, monitored} {
		for _, node := range nodes {
			for _, ip := range node.ips {
				routes = append(routes, netip.PrefixFrom(ip, ip.BitLen()))
			}
		}
	}
	return routes, nil
}

func (m *manager) planRoutes(cfg tunnelConfig) ([]netip.Prefix, error) {
	if cfg.TableOff {
		return nil, nil
	}
	bypass, err := m.exclusions()
	if err != nil {
		return nil, fmt.Errorf("чтение системных маршрутов и DNS: %w", err)
	}
	// A DNS server explicitly selected by the profile must not be excluded
	// merely because it was also configured on a local adapter.
	var monitored []resolvedNode
	if m.serverLatency != nil {
		monitored = m.serverLatency.resolved
	}
	for _, dns := range cfg.DNS {
		for _, nodes := range [][]resolvedNode{m.nodes, m.serverScan.resolved, m.serverScan.pendingResolved, monitored} {
			for _, node := range nodes {
				if slices.Contains(node.ips, dns) {
					return nil, fmt.Errorf("DNS %s совпадает с адресом транспорта VLESS", dns)
				}
			}
		}
	}
	return profileRoutePlan(cfg, bypass)
}

func profileRoutePlan(cfg tunnelConfig, bypass []netip.Prefix) ([]netip.Prefix, error) {
	if cfg.TableOff {
		return nil, nil
	}
	var dnsRoutes []netip.Prefix
	for _, dns := range cfg.DNS {
		if !dns.IsLoopback() && !dns.IsLinkLocalUnicast() {
			dnsRoutes = append(dnsRoutes, netip.PrefixFrom(dns, dns.BitLen()))
		}
	}
	bypass = routePlan(bypass, dnsRoutes)
	wanted := make([]netip.Prefix, 0, len(cfg.Routes))
	for _, route := range cfg.Routes {
		for _, address := range cfg.Addresses {
			if route.Addr().Is4() == address.Addr().Is4() {
				wanted = append(wanted, route)
				break
			}
		}
	}
	plan := routePlan(wanted, bypass)
	if len(plan) == 0 {
		return nil, errors.New("нет доступных маршрутов через VPN для AllowedIPs профиля")
	}
	return plan, nil
}

func (m *manager) openTunnel(cfg tunnelConfig) error {
	plan, err := m.planRoutes(cfg)
	if err != nil {
		return err
	}
	t, err := startTunnel(cfg, cfg.MTU, plan)
	if err != nil {
		return err
	}
	if m.killSwitchActive() {
		if err := m.killSwitch.Enable(t); err != nil {
			t.close()
			return fmt.Errorf("kill switch: не удалось разрешить новый туннель: %w", err)
		}
	}
	m.tunnel = t
	m.wgICMP = icmpResult{}
	m.attempt = time.Now()
	m.lastRouteCheck, m.lastProbe = time.Time{}, time.Time{}
	m.wgFailureSince = time.Time{}
	m.failures, m.dataOK, m.receivedAtSwitch = 0, false, 0
	m.wgStatus = "Ждём рукопожатие"
	m.event("AmneziaWG запущен, установлено маршрутов: %d", len(plan))
	if len(cfg.DNS) > 0 {
		m.event("AmneziaWG: применены DNS профиля %v", cfg.DNS)
	}
	return nil
}

func (m *manager) stopActive() {
	if m.tunnel != nil {
		m.tunnel.close()
		m.tunnel = nil
	}
	if m.proxy != nil {
		m.proxy.stop()
		m.proxy = nil
	}
	if m.relay != nil {
		_ = m.relay.public.Close()
		m.relay = nil
	}
}

func (m *manager) reconnect() error {
	return m.reconnectTransport(false)
}

func (m *manager) reconnectTransport(keepTunnel bool) error {
	if err := m.armKillSwitch(); err != nil {
		return err
	}
	if m.settings.AllServers && m.transportOn {
		return m.reconnectAllServers(keepTunnel)
	}
	if !keepTunnel || !m.transportOn {
		m.stopActive()
	}
	if !m.transportOn {
		m.serverScan.connect = false
	}
	m.nodes = nil
	m.triedNodes = nil
	m.failures = 0
	if !m.transportOn {
		return nil
	}
	cfg, choice, err := m.selection()
	if err != nil {
		return err
	}
	m.event("%s: кандидатов в группе: %d", choice.Name, len(choice.Nodes))
	m.vlessStatus = "Подготовка узлов"
	m.nodes = resolveNodes(context.Background(), m.settings.Subscription, choice)
	if len(m.nodes) == 0 {
		m.event("DNS не вернул адреса узлов VLESS")
		return errors.New("нет адресов VLESS для подключения")
	}
	if err := m.armKillSwitch(); err != nil {
		return err
	}
	if len(m.nodes) < len(choice.Nodes) {
		m.event("Доступно после DNS: %d из %d", len(m.nodes), len(choice.Nodes))
	}
	if keepTunnel && m.tunnel != nil {
		plan, err := m.planRoutes(cfg)
		if err != nil {
			return err
		}
		if err := m.tunnel.replaceRoutes(plan); err != nil {
			return err
		}
	}
	m.index = -1
	m.triedNodes = make([]bool, len(m.nodes))
	for i, node := range m.nodes {
		if nodeID(node.node) == m.settings.LastGood[choice.Name] {
			m.index = i - 1
			break
		}
	}
	if err := m.cycle(cfg, len(choice.Nodes) > 1); err != nil {
		return err
	}
	if m.vpnOn && m.tunnel == nil {
		if err := m.openTunnel(cfg); err != nil {
			m.stopActive()
			return err
		}
	}
	return nil
}

func (m *manager) refreshGroupedNodes() error {
	_, choice, err := m.selection()
	if err != nil {
		return err
	}
	previous := m.nodes
	active := previous[m.index]
	id := nodeID(active.node)
	nodes := resolveNodes(context.Background(), m.settings.Subscription, choice)
	index := slices.IndexFunc(nodes, func(node resolvedNode) bool { return nodeID(node.node) == id })
	if index < 0 {
		index = len(nodes)
		nodes = append(nodes, active)
	} else {
		nodes[index] = active
	}
	m.nodes = nodes
	if err := m.updateServerRoutes(); err != nil {
		m.nodes = previous
		return err
	}
	m.index = index
	m.triedNodes = make([]bool, len(nodes))
	m.triedNodes[index] = true
	return nil
}

func (m *manager) cycle(cfg tunnelConfig, auto bool) error {
	m.stopPreview()
	if m.proxy != nil {
		m.stopServerProxy()
	}
	m.attempt = time.Now()
	m.lastProbe = time.Time{}
	m.failures = 0
	if m.tunnel == nil {
		m.reportedHandshake = false
		m.reportedSend = false
		m.reportedReceive = false
		m.receivedAtSwitch = 0
	}
	m.dataOK = false
	candidates := m.nextCandidates()
	if auto {
		m.event("VLESS: параллельная HTTPS-проверка, кандидатов: %d", len(candidates))
		selected := selectXray(m.xrayPath, m.nodes, candidates, m.serverCheck(), func(i int) bool {
			return m.activateNode(cfg, i)
		})
		if selected {
			m.vlessStatus = "HTTPS через VLESS прошёл"
			m.event("VLESS: узел %d из %d первым прошёл HTTPS-проверку", m.index+1, len(m.nodes))
		} else if m.vpnOn {
			m.event("VLESS: HTTPS не подтверждён. Проверяем доступность AmneziaWG по UDP")
			for _, i := range candidates {
				if !m.triedNodes[i] && m.activateNode(cfg, i) {
					m.vlessStatus = "HTTPS не подтверждён · проверяем AmneziaWG"
					break
				}
			}
		}
		if m.proxy == nil {
			m.event("VLESS: группа не прошла проверку")
			return errors.New("не удалось подключиться к узлам группы VLESS")
		}
	} else if !m.activateNode(cfg, candidates[0]) {
		return errors.New("выбранный узел не запустился в Xray")
	} else {
		m.vlessStatus = "Xray запущен · проверяем HTTPS"
	}
	m.attempt = time.Now()
	if m.tunnel != nil {
		m.receivedAtSwitch = m.tunnel.status().Received
		m.wgStatus = "Проверяем передачу после смены Xray"
		m.event("AmneziaWG: туннель и маршруты сохранены")
	}
	return nil
}

func (m *manager) nextCandidates() []int {
	candidates := make([]int, 0, len(m.nodes))
	for offset := 1; offset <= len(m.nodes); offset++ {
		i := (m.index + offset) % len(m.nodes)
		if !m.triedNodes[i] {
			candidates = append(candidates, i)
		}
	}
	if len(candidates) == 0 {
		clear(m.triedNodes)
		for offset := 1; offset <= len(m.nodes); offset++ {
			candidates = append(candidates, (m.index+offset)%len(m.nodes))
		}
	}
	return candidates
}

func (m *manager) activateNode(cfg tunnelConfig, i int) bool {
	m.triedNodes[i] = true
	p, err := startProxy(context.Background(), m.xrayPath, cfg, m.nodes[i])
	if err == nil {
		err = m.installProxy(p)
	}
	if err != nil {
		p.stop()
		m.event("VLESS: не удалось запустить узел %d из %d: %v", i+1, len(m.nodes), err)
		return false
	}
	m.index = i
	return true
}

func startProxy(ctx context.Context, path string, cfg tunnelConfig, node resolvedNode) (*xrayProcess, error) {
	diagnostic, err := newTransportProbe()
	if err != nil {
		return nil, err
	}
	defer diagnostic.releasePort()
	metrics, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer metrics.Close()
	metricsAddress := metrics.Addr().String()
	var profile *tunnelConfig
	var listener *net.UDPConn
	var backend *net.UDPAddr
	var port int
	if cfg.Port != 0 {
		profile = &cfg
		listener, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		defer listener.Close()
		backend = listener.LocalAddr().(*net.UDPAddr)
		port = backend.Port
	}
	iface := ""
	if !node.ips[0].IsLoopback() {
		iface, err = baseInterface(node.ips[0])
		if err != nil {
			return nil, err
		}
	}
	raw, err := buildBoundConfig(node, profile, diagnostic, metricsAddress, port, iface)
	if err != nil {
		return nil, err
	}
	if listener != nil {
		_ = listener.Close()
	}
	_ = metrics.Close()
	diagnostic.releasePort()
	p, err := startXrayContext(ctx, path, raw, diagnostic)
	if err != nil {
		return nil, err
	}
	if backend != nil {
		p.udp, err = net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, backend)
		if err != nil {
			p.stop()
			return nil, err
		}
	}
	p.metrics, p.probe = metricsAddress, diagnostic
	return p, nil
}

func (m *manager) installProxy(p *xrayProcess) error {
	if p.udp != nil && m.relay == nil {
		relay, err := newUDPRelay(localEndpoint)
		if err != nil {
			return fmt.Errorf("открытие UDP-порта 51820: %w", err)
		}
		m.relay = relay
	}
	old := m.proxy
	if m.relay != nil {
		m.relay.use(p.udp)
	}
	m.proxy = p
	m.wgICMP = icmpResult{}
	if !m.settings.AllServers {
		p.watchHealth(p.probe, m.serverCheck())
	}
	if old != nil {
		if m.tunnel != nil && p.udp != nil && old.udp != nil {
			m.tunnel.device.SendKeepalivesToPeersWithCurrentKeypair()
			// Receive replies to already forwarded datagrams while new traffic uses p.
			time.AfterFunc(time.Second, old.stop)
		} else {
			old.stop()
		}
	}
	return nil
}

func (m *manager) probeAddress() string {
	if m.tunnel == nil {
		return ""
	}
	for _, address := range []string{"8.8.8.8", "1.1.1.1"} {
		ip := netip.MustParseAddr(address)
		for _, r := range m.tunnel.routes {
			if r.Contains(ip) {
				return address
			}
		}
	}
	return ""
}

func (m *manager) tunnelProbeTargets() ([]string, error) {
	var targets []string
	var routeErr error
	for _, address := range []string{"8.8.8.8", "1.1.1.1", "9.9.9.9"} {
		ip := netip.MustParseAddr(address)
		planned := false
		for _, route := range m.tunnel.routes {
			if route.Contains(ip) {
				planned = true
				break
			}
		}
		if !planned {
			continue
		}
		through, err := m.tunnel.routesTo(address)
		if err != nil {
			routeErr = err
		} else if !through {
			routeErr = fmt.Errorf("маршрут до %s проходит мимо адаптера", address)
		} else {
			targets = append(targets, address)
		}
	}
	return targets, routeErr
}

func pingTunnelTargets(ctx context.Context, targets []string) bool {
	checks := make([]func(context.Context) bool, 0, len(targets))
	for _, address := range targets {
		checks = append(checks, func(ctx context.Context) bool { return pingContext(ctx, address) })
	}
	return anyProbe(ctx, checks...)
}

func (m *manager) recordICMP(started time.Time, replied bool) {
	at := started.UnixMilli()
	if at < m.wgICMP.At {
		return
	}
	status := "no-reply"
	if replied {
		status = "reply"
	}
	m.wgICMP = icmpResult{At: at, Status: status}
}

func (m *manager) monitor(now time.Time) {
	if !m.transportOn {
		return
	}
	var health *serverHealth
	if m.proxy.alive() {
		health = m.proxy.health.Load()
		if health != nil {
			label := "HTTPS-проверка не ответила"
			if health.millis > 0 {
				label = "HTTPS через VLESS прошёл"
			}
			if m.proxy.reportedHealth != label {
				m.proxy.reportedHealth = label
				m.vlessStatus = label
				m.event("VLESS: %s", label)
			}
		}
	}
	if m.settings.AllServers {
		if m.proxy == nil {
			if m.serverScan.cancel == nil && now.Sub(m.attempt) >= 15*time.Second {
				m.attempt = now
				m.scanServers(true)
			}
			return
		}
		if !m.proxy.alive() {
			m.recoverServer(now, xrayStoppedReason, nil)
			return
		}
		if m.serverLatency == nil && health.confirmedFailure() {
			m.recoverServer(now, "VLESS: HTTPS-проверки не ответили в течение 30 с", nil)
		}
	} else if len(m.nodes) == 0 || (m.vpnOn && m.tunnel == nil) {
		if now.Sub(m.attempt) >= 15*time.Second {
			m.attempt = now
			if err := m.reconnect(); err != nil {
				m.notice = err.Error()
			} else {
				m.notice = ""
			}
		}
		return
	}
	cfg, choice, err := m.selection()
	if err != nil {
		return
	}
	reason := ""
	if !m.proxy.alive() {
		reason = xrayStoppedReason
	}
	if m.settings.AllServers && reason == "" && m.vpnOn && m.tunnel == nil && now.Sub(m.attempt) >= 15*time.Second {
		m.ensureAllServersTunnel(cfg)
	}
	if m.tunnel != nil && reason == "" {
		if now.Sub(m.lastRouteCheck) >= 4*time.Second {
			m.lastRouteCheck = now
			if err := m.tunnel.replaceRoutes(m.tunnel.routes); err != nil {
				m.lastRouteCheck = time.Time{}
				m.reportRouteProblem(err)
				return
			}
		}
		status := m.tunnel.status()
		elapsed := now.Sub(m.attempt)
		target := m.probeAddress()
		if status.Sent != 0 && !m.reportedSend {
			m.reportedSend = true
			m.event("AmneziaWG: отправлены UDP-пакеты через localhost (%d Б)", status.Sent)
		}
		if status.Received != 0 && !m.reportedReceive {
			m.reportedReceive = true
			m.event("AmneziaWG: приняты первые байты (%d Б)", status.Received)
		}
		if status.Handshake != 0 && !m.reportedHandshake {
			m.reportedHandshake = true
			m.wgStatus = "Рукопожатие AmneziaWG установлено"
			m.event("AmneziaWG: получено рукопожатие через %.1f с", elapsed.Seconds())
		}
		interval := 4 * time.Second
		if m.dataOK {
			interval = 8 * time.Second
		}
		if target == "" {
			m.wgICMP = icmpResult{Status: "no-target"}
		} else if now.Sub(m.lastProbe) >= interval {
			m.lastProbe = now
			var targets []string
			var err error
			if m.settings.AllServers {
				targets, err = m.tunnelProbeTargets()
			} else {
				var throughTunnel bool
				throughTunnel, err = m.tunnel.routesTo(target)
				if throughTunnel {
					targets = []string{target}
				} else if err == nil {
					err = fmt.Errorf("маршрут до %s проходит мимо адаптера", target)
				}
			}
			if err != nil && len(targets) == 0 {
				m.reportRouteProblem(err)
				return
			}
			probeStarted := time.Now()
			replied := pingTunnelTargets(context.Background(), targets)
			m.recordICMP(probeStarted, replied)
			if replied && m.tunnel.status().Handshake != 0 {
				m.wgFailureSince = time.Time{}
				if !m.dataOK {
					m.dataOK = true
					m.wgStatus = "ICMP через AmneziaWG подтверждён"
					m.event("AmneziaWG: получен ICMP-ответ через %.1f с", time.Since(m.attempt).Seconds())
					m.rememberNode()
				}
				m.failures = 0
				if m.serverScan.recovery == nil {
					m.notice = ""
				}
			} else {
				m.failures++
				if m.settings.AllServers {
					if len(targets) < 2 {
						m.wgFailureSince = time.Time{}
					} else if m.wgFailureSince.IsZero() {
						m.wgFailureSince = now
					} else if now.Sub(m.wgFailureSince) >= serverFailureWindow {
						m.recoverServer(now, "AmneziaWG: несколько целей не ответили через туннель в течение 30 с", m.tunnel)
					}
				} else if m.failures <= 3 {
					m.event("AmneziaWG: нет ответа от %s, попытка %d", target, m.failures)
				}
			}
		}
		if status.Handshake != 0 && status.Received > m.receivedAtSwitch+92 && !m.dataOK {
			if target == "" || m.wgStatus == "Рукопожатие AmneziaWG установлено" || m.wgStatus == "Проверяем передачу после смены Xray" {
				m.wgStatus = "Есть входящий трафик AmneziaWG"
			}
			if target == "" {
				m.dataOK = true
				m.event("AmneziaWG: есть входящий трафик после рукопожатия")
				m.rememberNode()
			}
		}
		if m.settings.AllServers {
			if target == "" {
				m.wgFailureSince = time.Time{}
			}
		} else if status.Handshake == 0 && elapsed > 14*time.Second && (target != "" || status.Sent > 0) {
			reason = "AmneziaWG: нет рукопожатия за 14 с"
		} else if status.Handshake != 0 {
			if elapsed >= 14*time.Second && now.Sub(time.Unix(status.Handshake, 0)) > 3*time.Minute && (!m.dataOK || m.failures > 0) {
				reason = "AmneziaWG: рукопожатие устарело"
			}
			if m.failures >= 3 && elapsed >= 14*time.Second {
				reason = "AmneziaWG: три проверки ICMP без ответа"
			}
		}
	}
	if reason != "" && now.Sub(m.attempt) >= 5*time.Second {
		if m.proxy.alive() {
			m.recoverGroupedServer(now, cfg, reason)
			return
		}
		m.event("%s. Следующая попытка.", reason)
		m.notice = "Переподключение транспорта"
		previous := m.selectedServer()
		if err := m.cycle(cfg, len(choice.Nodes) > 1); err != nil {
			m.notice = err.Error()
			m.event("%v", err)
		} else {
			m.notice = ""
			m.recordAutoSwitch(previous, m.selectedServer(), reason)
		}
	}
}

func (m *manager) recoverGroupedServer(now time.Time, cfg tunnelConfig, reason string) {
	if now.Before(m.groupRecoveryAt) || m.index < 0 || m.index >= len(m.nodes) {
		return
	}
	previous := m.selectedServer()
	active := serverAddress(previous.node)
	candidates := make([]int, 0, len(m.nodes)-1)
	for i, node := range m.nodes {
		if !strings.EqualFold(active, serverAddress(node.node)) {
			candidates = append(candidates, i)
		}
	}
	if len(candidates) == 0 {
		return
	}
	m.event("%s. Проверяем запасные серверы.", reason)
	if !selectXray(m.xrayPath, m.nodes, candidates, m.serverCheck(), func(i int) bool {
		return m.activateNode(cfg, i)
	}) {
		m.groupRecoveryAt = time.Now().Add(activeServerCheckInterval)
		return
	}
	m.attempt = time.Now()
	m.groupRecoveryAt = time.Time{}
	m.lastProbe, m.failures, m.dataOK = time.Time{}, 0, false
	m.vlessStatus = "HTTPS через VLESS прошёл"
	m.recordAutoSwitch(previous, m.selectedServer(), reason)
	m.event("VLESS: переключились с %s на %s после подтверждённого сбоя", active, serverAddress(m.nodes[m.index].node))
	if m.tunnel != nil {
		m.receivedAtSwitch = m.tunnel.status().Received
		m.wgStatus = "Проверяем передачу после смены Xray"
	}
}

func (m *manager) reportRouteProblem(err error) {
	m.dataOK = false
	m.wgFailureSince = time.Time{}
	m.wgICMP = icmpResult{At: time.Now().UnixMilli(), Status: "route-error", Detail: err.Error()}
	label := "AmneziaWG: " + err.Error()
	if m.wgStatus != label {
		m.receivedAtSwitch = m.tunnel.status().Received
		m.wgStatus = label
		m.event("%s", label)
	}
}

func fetchSubscription(ctx context.Context, source string) (Subscription, error) {
	if strings.HasPrefix(source, "vless://") {
		return parseSubscription([]byte(source))
	}
	u, err := url.Parse(source)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return Subscription{}, errors.New("нужна HTTPS-ссылка на подписку или ссылка vless://")
	}
	jar, _ := cookiejar.New(nil)
	client := http.Client{
		Jar:     jar,
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, u.Host) || req.URL.User != nil {
				return errors.New("перенаправление подписки на другой адрес")
			}
			return nil
		},
		Transport: &http.Transport{TLSHandshakeTimeout: 6 * time.Second},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return Subscription{}, errors.New("некорректная ссылка подписки")
	}
	req.Header.Set("User-Agent", "INCY/3.9.1")
	resp, err := client.Do(req)
	if err != nil {
		return Subscription{}, errors.New("не удалось скачать подписку по HTTPS")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return Subscription{}, fmt.Errorf("сервер подписки вернул HTTP %d", resp.StatusCode)
	}
	const limit = 4 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit {
		return Subscription{}, errors.New("не удалось прочитать ответ подписки")
	}
	return parseSubscription(body)
}

func (m *manager) refresh(source string) error {
	source = strings.TrimSpace(source)
	if source == "" {
		source = m.settings.URL
	}
	if source == "" {
		return errors.New("вставьте ссылку на подписку")
	}
	updated, err := fetchSubscription(context.Background(), source)
	if err != nil {
		return err
	}
	return m.applySubscription(source, updated)
}

func (m *manager) applySubscription(source string, updated Subscription) error {
	s := m.settings
	if !s.AllServers && len(updated.Choices) == 0 {
		return errors.New("подписка не содержит поддерживаемых узлов VLESS в группах")
	}
	s.URL = source
	s.Updated = time.Now()
	changed := !reflect.DeepEqual(s.Subscription, updated)
	s.Subscription = updated
	exists := false
	for _, choice := range updated.Choices {
		if choice.Name == s.Choice {
			exists = true
			break
		}
	}
	if !exists && !s.AllServers && m.transportOn && source == m.settings.URL {
		return errors.New("выбранный пункт исчез из обновления. Пока используется предыдущая подписка")
	}
	if !exists {
		s.Choice = ""
		s.PinnedNode = ""
	} else if s.PinnedNode != "" {
		grouped := s
		grouped.AllServers = false
		if _, err := grouped.target(); err != nil {
			if !s.AllServers {
				return errors.New("выбранный сервер исчез из обновления. Пока используется предыдущая подписка")
			}
			s.PinnedNode = ""
		}
	}
	before := m.settings
	if err := m.save(s); err != nil {
		return err
	}
	if changed {
		m.stopPreview()
		m.previewChoice, m.previewResults = "", nil
	}
	if changed && s.AllServers {
		if m.serverScan.last.ips != nil && !m.hasServer(nodeID(m.serverScan.last.node)) {
			m.serverScan.last = resolvedNode{}
		}
		m.stopServerScan()
		m.stopServerLatency()
		clear(m.serverScan.wgFailed)
		m.scanServers(m.transportOn && !m.proxy.alive())
	} else if changed && m.transportOn {
		if s.Choice == "" {
			m.stopActive()
			m.transportOn = false
			m.vpnOn = false
		} else {
			keepActive := source == before.URL && m.proxy.alive() && m.index >= 0 && m.index < len(m.nodes)
			var err error
			if keepActive {
				err = m.refreshGroupedNodes()
			} else {
				err = m.reconnectTransport(m.tunnel != nil)
			}
			if err != nil {
				if saveErr := m.save(before); saveErr != nil {
					return fmt.Errorf("новая подписка не запустилась. Не удалось сохранить предыдущие настройки: %w", saveErr)
				}
				if !keepActive {
					_ = m.reconnectTransport(m.tunnel != nil)
				}
				return fmt.Errorf("обновление не применилось: %w", err)
			}
		}
	}
	m.nextRefresh = time.Now().Add(time.Duration(s.Hours) * time.Hour)
	m.refreshNotice = ""
	return nil
}

func (m *manager) autoRefreshSubscription(ctx context.Context, now time.Time) {
	s := m.settings
	if m.refreshing || !s.AutoRefresh || s.URL == "" || now.Before(m.nextRefresh) {
		return
	}
	m.refreshing = true
	scheduled := m.nextRefresh
	go func() {
		updated, err := fetchSubscription(ctx, s.URL)
		m.mu.Lock()
		defer m.mu.Unlock()
		m.refreshing = false
		if ctx.Err() != nil || !m.settings.AutoRefresh || m.settings.URL != s.URL ||
			!m.settings.Updated.Equal(s.Updated) || !m.nextRefresh.Equal(scheduled) {
			return
		}
		if err == nil {
			err = m.applySubscription(s.URL, updated)
		}
		if err != nil {
			m.refreshNotice = err.Error()
			m.nextRefresh = time.Now().Add(5 * time.Minute)
		}
	}()
}

type action struct {
	Action  string
	Value   string
	Name    string
	Node    string
	ID      int
	Hours   int
	Enabled bool
}

func (m *manager) apply(a action) error {
	s := m.settings
	switch a.Action {
	case "quality-settings":
		urls := strings.Fields(a.Value)
		if err := validateQuality(a.ID, urls); err != nil {
			return err
		}
		s.ProbeSlots, s.ProbeURLs = a.ID, urls
		if err := m.save(s); err != nil {
			return err
		}
		m.stopServerLatency()
		m.serverScan.rows = slices.Clone(m.serverScan.rows)
		for i := range m.serverScan.rows {
			row := &m.serverScan.rows[i]
			row.Status, row.Millis, row.Success, row.CheckedAt = "Сбор статистики", 0, nil, 0
		}
		m.startServerLatency()
		return nil
	case "preview":
		if s.AllServers {
			return nil
		}
		return m.preview(a.Value)
	case "server-mode":
		return m.setServerMode(a.Enabled)
	case "remember-state":
		s.RememberState = a.Enabled
		return m.save(s)
	case "kill-switch":
		return m.setKillSwitch(a.Enabled)
	case "subscription":
		return m.refresh(a.Value)
	case "schedule":
		if a.Hours < 1 || a.Hours > 168 {
			return errors.New("интервал должен быть от 1 до 168 часов")
		}
		s.AutoRefresh = a.Enabled
		s.Hours = a.Hours
		m.nextRefresh = time.Now().Add(time.Duration(a.Hours) * time.Hour)
		return m.save(s)
	case "choice":
		if err := chooseTarget(&s, a); err != nil {
			return err
		}
	case "import":
		if len(s.Profiles) >= 100 {
			return errors.New("достигнут предел в 100 профилей")
		}
		if _, err := parseProfile(a.Value); err != nil {
			return err
		}
		name := strings.TrimSpace(a.Name)
		if name == "" {
			name = "Туннель"
		}
		if len(name) > 260 {
			return errors.New("слишком длинное имя туннеля")
		}
		used := make(map[string]bool)
		for _, profile := range s.Profiles {
			used[strings.ToLower(profile.Name)] = true
		}
		base := name
		for n := 2; used[strings.ToLower(name)]; n++ {
			name = fmt.Sprintf("%s (%d)", base, n)
		}
		s.Profiles = append(append([]Profile(nil), s.Profiles...), Profile{Name: name, Text: a.Value})
		if s.Selected < 0 {
			s.Selected = 0
		}
		return m.save(s)
	case "edit":
		if a.ID < 0 || a.ID >= len(s.Profiles) {
			return errors.New("туннель не найден")
		}
		if _, err := parseProfile(a.Value); err != nil {
			return err
		}
		name := strings.TrimSpace(a.Name)
		if name == "" || len(name) > 260 {
			return errors.New("укажите имя туннеля")
		}
		for i, profile := range s.Profiles {
			if i != a.ID && strings.EqualFold(profile.Name, name) {
				return errors.New("туннель с таким именем уже существует")
			}
		}
		previous := s.Profiles[a.ID]
		s.Profiles = append([]Profile(nil), s.Profiles...)
		s.Profiles[a.ID] = Profile{Name: name, Text: a.Value}
		if s.Selected != a.ID || !m.transportOn || previous.Text == a.Value {
			return m.save(s)
		}

	case "select":
		if a.ID < 0 || a.ID >= len(s.Profiles) {
			return errors.New("туннель не найден")
		}
		s.Selected = a.ID
	case "activate":
		if a.ID < 0 || a.ID >= len(s.Profiles) {
			return errors.New("туннель не найден")
		}
		if err := chooseTarget(&s, a); err != nil {
			return err
		}
		if m.settings.Selected == a.ID && m.vpnOn && m.tunnel != nil && s.Choice == m.settings.Choice && s.PinnedNode == m.settings.PinnedNode {
			return nil
		}
		before := m.settings
		previousTransport, previousVPN := m.transportOn, m.vpnOn
		s.Selected = a.ID
		if err := m.save(s); err != nil {
			return err
		}
		m.transportOn = true
		m.vpnOn = true
		m.attempt = time.Now()
		if err := m.reconnect(); err != nil {
			m.transportOn = previousTransport
			m.vpnOn = previousVPN
			if saveErr := m.save(before); saveErr != nil {
				return fmt.Errorf("не удалось восстановить предыдущие настройки: %w", saveErr)
			}
			_ = m.reconnect()
			return err
		}
		return nil
	case "transport":
		if s.AllServers && a.Enabled && a.Node != "" {
			return m.chooseRankedServer(a.Node, a.ID)
		}
		before := m.settings
		if a.Enabled {
			if err := chooseTarget(&s, a); err != nil {
				return err
			}
			if !m.vpnOn && a.ID >= 0 && a.ID < len(s.Profiles) {
				s.Selected = a.ID
			}
		}
		previousTransport, previousVPN := m.transportOn, m.vpnOn
		changed := !reflect.DeepEqual(s, before)
		if a.Enabled == m.transportOn && !changed && (!a.Enabled || m.proxy.alive()) {
			return nil
		}
		if changed {
			if err := m.save(s); err != nil {
				return err
			}
		}
		keepTunnel := a.Enabled && m.tunnel != nil
		m.transportOn = a.Enabled
		if !a.Enabled {
			m.vpnOn = false
		}
		m.attempt = time.Now()
		if err := m.reconnectTransport(keepTunnel); err != nil {
			m.transportOn = previousTransport
			m.vpnOn = previousVPN
			if changed {
				if saveErr := m.save(before); saveErr != nil {
					return fmt.Errorf("не удалось восстановить предыдущие настройки: %w", saveErr)
				}
			}
			_ = m.reconnectTransport(keepTunnel)
			return err
		}
		return nil
	case "vpn":
		if a.Enabled {
			return m.apply(action{Action: "activate", ID: s.Selected})
		}
		m.vpnOn = false
		if m.tunnel != nil {
			m.tunnel.close()
			m.tunnel = nil
		}
		return m.releaseKillSwitch()
	default:
		return errors.New("неизвестное действие")
	}
	if reflect.DeepEqual(s, m.settings) {
		return nil
	}
	before := m.settings
	if err := m.save(s); err != nil {
		return err
	}
	if m.transportOn {
		if err := m.reconnect(); err != nil {
			if saveErr := m.save(before); saveErr != nil {
				return fmt.Errorf("не удалось сохранить предыдущие настройки: %w", saveErr)
			}
			_ = m.reconnect()
			return err
		}
	}
	return nil
}

type status struct {
	ProbeSlots          int
	ProbeURLs           []string
	HasSubscription     bool
	AllServers          bool
	ServerScan          bool
	RankedServers       []serverView
	LatencyRanked       bool
	ServerRankingAt     int64
	ServerCycleSeconds  int
	ActiveCheckSeconds  int
	Choices             []string
	ChoiceDetails       []choiceView
	PinnedNode          string
	ActiveNode          string
	ActiveServer        string
	ActiveLatency       int64
	ActiveNoReply       bool
	LastAutoSwitch      *autoSwitch
	RememberState       bool
	KillSwitch          bool
	KillSwitchAvailable bool
	KillSwitchActive    bool
	Traffic             []trafficSample
	Latency             []latencySample
	Choice              string
	Profiles            []string
	Selected            int
	Transport           bool
	VPN                 bool
	Ready               bool
	Handshake           bool
	DataOK              bool
	ActiveProfile       string
	Counters            counts
	AutoRefresh         bool
	Hours               int
	Updated             string
	Notice              string
	RefreshNotice       string
	Routes              int
	VLESSStatus         string
	WGStatus            string
	WGICMP              icmpResult
	Events              []string
	NodePosition        string
	Elapsed             int
}

func (m *manager) state() status {
	s := m.settings
	result := status{
		HasSubscription: s.URL != "", Choice: s.Choice, Selected: s.Selected, Transport: m.transportOn, VPN: m.vpnOn,
		Ready: m.proxy.alive(), AutoRefresh: s.AutoRefresh, Hours: s.Hours,
		PinnedNode: s.PinnedNode, RememberState: s.RememberState, Traffic: m.traffic,
		KillSwitch: s.KillSwitch, KillSwitchAvailable: m.killSwitch != nil, KillSwitchActive: m.killSwitchActive(),
		Notice: m.notice, RefreshNotice: m.refreshNotice, LastAutoSwitch: m.lastAutoSwitch,
	}
	result.ProbeSlots, result.ProbeURLs = s.qualitySettings()
	result.ActiveCheckSeconds = int(activeServerCheckInterval / time.Second)
	result.AllServers = s.AllServers
	if s.AllServers {
		result.ServerScan = m.serverScan.cancel != nil
		result.RankedServers = m.serverScan.rows
		if m.serverLatency != nil {
			result.ServerRankingAt = m.serverLatency.rankedAt
			result.ServerCycleSeconds = int(m.serverLatency.cycleTime.Round(time.Second) / time.Second)
			result.LatencyRanked = result.ServerRankingAt != 0
		}
	} else {
		result.ChoiceDetails = m.choicesView()
	}
	result.Events = append([]string(nil), m.events...)
	if result.Transport {
		result.VLESSStatus = m.vlessStatus
		if result.ServerScan && !result.Ready {
			result.VLESSStatus = "Проверка серверов…"
		}
	}
	if result.Ready {
		result.NodePosition = fmt.Sprintf("%d / %d", m.index+1, len(m.nodes))
		if m.index >= 0 && m.index < len(m.nodes) {
			node := m.nodes[m.index].node
			result.ActiveNode = nodeID(node)
			result.ActiveServer = serverAddress(node)
			result.Latency = m.proxy.latencyHistory()
			if health := m.proxy.health.Load(); health != nil {
				result.ActiveLatency, result.ActiveNoReply = health.millis, !health.failedSince.IsZero()
			}
		}
	}
	if m.vpnOn {
		result.WGStatus = m.wgStatus
		result.Elapsed = int(time.Since(m.attempt).Seconds())
	}
	if !s.Updated.IsZero() {
		result.Updated = s.Updated.Local().Format("02.01.2006 15:04")
	}
	for _, choice := range s.Subscription.Choices {
		result.Choices = append(result.Choices, choice.Name)
	}
	for _, profile := range s.Profiles {
		result.Profiles = append(result.Profiles, profile.Name)
	}
	if m.tunnel != nil {
		if s.Selected >= 0 && s.Selected < len(s.Profiles) {
			result.ActiveProfile = s.Profiles[s.Selected].Name
		}
		result.Counters = m.tunnel.status()
		result.Handshake = result.Counters.Handshake != 0
		result.WGICMP = m.wgICMP
		result.DataOK = m.dataOK
		result.Routes = len(m.tunnel.routes)
	}
	return result
}

func runApp(m *manager, ui *desktopUI, frontendLaunch func(string) (*exec.Cmd, *bytes.Buffer, error), notify func(string)) {
	if m.settings.Hours < 1 {
		m.settings.Hours = 1
	}
	m.nextRefresh = m.settings.Updated.Add(time.Duration(m.settings.Hours) * time.Hour)

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		listener.Close()
		return
	}
	key := hex.EncodeToString(nonce[:])
	host := listener.Addr().String()
	address := "http://" + host + "/" + key + "/"
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, terminationSignal)
	defer stop()
	go func() { _ = ui.updateStartup(ctx, "read") }()

	initialState := m.state()
	if m.settings.RememberState && m.settings.SavedTransport {
		initialState.Transport = true
		initialState.VLESSStatus = "Подключаемся…"
	}
	initialJSON, _ := json.Marshal(initialState)
	restored := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host || !strings.HasPrefix(r.URL.Path, "/"+key+"/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		route := strings.TrimPrefix(r.URL.Path, "/"+key+"/")
		switch route {
		case "ui", "journal", "style.css", "app.js":
			serveDesktopAsset(w, r, route)
		case "startup", "layout":
			if r.Header.Get("X-AWG-Control") != "1" {
				http.NotFound(w, r)
				return
			}
			if route == "startup" {
				ui.serveStartup(w, r)
			} else {
				ui.serveLayout(w, r)
			}
		case "api":
			if r.Header.Get("X-AWG-Control") != "1" {
				http.NotFound(w, r)
				return
			}
			if r.Method == http.MethodGet {
				select {
				case <-restored:
				default:
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(initialJSON)
					return
				}
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if r.Method == "POST" {
				var a action
				if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&a); err != nil {
					http.Error(w, "неверный запрос", 400)
					return
				}
				if a.Action == "profile" {
					if a.ID < 0 || a.ID >= len(m.settings.Profiles) {
						http.Error(w, "туннель не найден", 400)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(m.settings.Profiles[a.ID])
					return
				}
				if a.Action == "quit" {
					w.WriteHeader(204)
					stop()
					return
				}
				if err := m.apply(a); err != nil {
					http.Error(w, err.Error(), 400)
					return
				}
				m.notice = ""
			} else if r.Method != "GET" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(m.state())
		default:
			http.NotFound(w, r)
		}
	})
	srv := http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second}
	go func() { _ = srv.Serve(listener) }()
	frontend, nativeDiagnostic, err := frontendLaunch(address + "ui")
	if err != nil {
		_ = srv.Close()
		notify("Не удалось открыть интерфейс: " + err.Error())
		return
	}
	go func() {
		m.mu.Lock()
		if ctx.Err() == nil {
			m.restoreRun()
			if m.settings.AllServers {
				m.scanServers(false)
			}
		}
		close(restored)
		m.mu.Unlock()
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tick.C:
				m.mu.Lock()
				if ctx.Err() != nil {
					m.mu.Unlock()
					return
				}
				m.sampleTraffic(now)
				m.autoRefreshSubscription(ctx, now)
				m.monitor(now)
				m.mu.Unlock()
			}
		}
	}()
	var nativeDone chan error
	if frontend != nil {
		nativeDone = make(chan error, 1)
		go func() { nativeDone <- frontend.Wait() }()
	}
	var frontendError string
	select {
	case err := <-nativeDone:
		if err != nil {
			details := strings.TrimSpace(nativeDiagnostic.String())
			if len([]rune(details)) > 400 {
				details = string([]rune(details)[:400])
			}
			frontendError = "Окно AWG + VLESS завершилось с ошибкой."
			if details != "" {
				frontendError += "\n\n" + details
			}
		}
		stop()
	case <-ctx.Done():
		if frontend != nil {
			_ = frontend.Process.Kill()
			<-nativeDone
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	m.mu.Lock()
	m.stopPreview()
	m.stopServerScan()
	m.stopServerLatency()
	if frontendError == "" {
		if err := m.rememberRun(); err != nil {
			frontendError = err.Error()
		}
	}
	m.stopActive()
	if frontendError == "" {
		if err := m.releaseKillSwitch(); err != nil {
			frontendError = err.Error()
		}
	}
	m.mu.Unlock()
	if frontendError != "" {
		notify(frontendError)
	}
}
