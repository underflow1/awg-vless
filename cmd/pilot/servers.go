//go:build windows || darwin

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"time"
)

const serverFailureWindow = 30 * time.Second

type serverRecovery struct {
	proxy   *xrayProcess
	wg      *tunnel
	wgSince time.Time
	id      string
	address string
	reason  string
}

func (r *serverRecovery) isCurrentNode(node Node) bool {
	return nodeID(node) == r.id
}

type serverScan struct {
	cancel          context.CancelFunc
	connect         bool
	nextRecovery    time.Time
	recovery        *serverRecovery
	resolved        []resolvedNode
	pendingResolved []resolvedNode
	rows            []serverView
	ranked          []rankedServer
	last            resolvedNode
	wgFailed        map[string]bool
	check           func(*transportProbe, context.Context) bool
}

type rankedServer struct {
	index  int
	groups int
	millis int64
	node   resolvedNode
}

func uniqueServers(sub Subscription) ([]int, map[string]int) {
	ids := make([]string, len(sub.Nodes))
	unique := make([]int, 0, len(sub.Nodes))
	groups := make(map[string]int, len(sub.Nodes))
	for i, node := range sub.Nodes {
		id := nodeID(node)
		ids[i] = id
		if _, seen := groups[id]; !seen {
			unique = append(unique, i)
			groups[id] = 0
		}
	}
	count := func(members []int) {
		seen := make(map[string]bool, len(members))
		for _, i := range members {
			if i >= 0 && i < len(ids) && !seen[ids[i]] {
				seen[ids[i]] = true
				groups[ids[i]]++
			}
		}
	}
	if sub.Groups == nil {
		for _, group := range sub.Choices {
			count(group.Nodes)
		}
	} else {
		for _, group := range sub.Groups {
			count(group)
		}
	}
	return unique, groups
}

func compareRankedServers(a, b rankedServer) int {
	return cmp.Or(cmp.Compare(a.millis, b.millis), cmp.Compare(b.groups, a.groups), cmp.Compare(a.index, b.index))
}

func (m *manager) serverCheck() func(*transportProbe, context.Context) bool {
	if m.serverScan.check != nil {
		return m.serverScan.check
	}
	if m.settings.AllServers {
		_, sites := m.settings.qualitySettings()
		return func(p *transportProbe, ctx context.Context) bool {
			attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			results := make(chan bool, len(sites))
			for _, raw := range sites {
				go func() { results <- p.qualityURL(attempt, raw) }()
			}
			success := 0
			for range sites {
				select {
				case ok := <-results:
					if ok {
						success++
						if success >= 2 {
							return true
						}
					}
				case <-attempt.Done():
					return false
				}
			}
			return false
		}
	}
	return (*transportProbe).checkConnection
}

func (m *manager) setServerMode(all bool) error {
	s := m.settings
	if s.AllServers == all {
		return nil
	}
	s.AllServers = all
	if !all && m.transportOn {
		if _, err := s.target(); err != nil && len(s.Subscription.Choices) > 0 {
			s.Choice, s.PinnedNode = s.Subscription.Choices[0].Name, ""
		}
	}
	if err := m.save(s); err != nil {
		return err
	}
	if all {
		if m.proxy != nil && m.proxy.cancelHealth != nil {
			m.proxy.cancelHealth()
		}
		m.stopPreview()
		m.previewChoice, m.previewResults = "", nil
		m.scanServers(m.transportOn && !m.proxy.alive())
		return nil
	}
	m.stopServerScan()
	m.stopServerLatency()
	m.serverScan.rows, m.serverScan.resolved, m.serverScan.ranked, m.serverScan.wgFailed = nil, nil, nil, nil
	m.serverScan.last = resolvedNode{}
	if !m.transportOn {
		return nil
	}
	if _, err := s.target(); err != nil {
		m.transportOn, m.vpnOn = false, false
		m.stopActive()
		return nil
	}
	if err := m.reconnectTransport(m.tunnel != nil); err != nil {
		m.event("%v", err)
		m.vlessStatus = err.Error()
	}
	return nil
}

func (m *manager) stopServerScan() {
	if m.serverScan.cancel != nil {
		m.serverScan.cancel()
		m.serverScan.cancel = nil
	}
	m.serverScan.connect = false
	m.serverScan.recovery = nil
	m.serverScan.pendingResolved = nil
}

func (m *manager) scanServers(connect bool) {
	s := m.settings
	if len(s.Subscription.Nodes) == 0 {
		return
	}
	m.serverScan.connect = m.serverScan.connect || connect
	if m.serverScan.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.serverScan.cancel = cancel
	if connect {
		m.event("VLESS: проверяем серверы")
	}
	go m.runServerScan(ctx, s.Subscription, m.serverCheck())
	m.startServerLatency()
}

func (m *manager) prepareServerProbe(ctx context.Context, node resolvedNode) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil {
		return false
	}
	resolved := m.serverScan.pendingResolved
	m.serverScan.pendingResolved = append(resolved, node)
	if err := m.armKillSwitch(); err != nil {
		m.serverScan.pendingResolved = resolved
		m.event("%v", err)
		return false
	}
	if m.tunnel != nil && slices.ContainsFunc(m.tunnel.routes, func(route netip.Prefix) bool {
		return slices.ContainsFunc(node.ips, route.Contains)
	}) {
		if err := m.updateServerRoutes(); err != nil {
			m.serverScan.pendingResolved = resolved
			m.event("VLESS: не удалось вывести адрес проверки из туннеля: %v", err)
			return false
		}
	}
	return true
}

func (m *manager) runServerScan(ctx context.Context, sub Subscription, check func(*transportProbe, context.Context) bool) {
	unique, groups := uniqueServers(sub)
	m.mu.Lock()
	preferred := m.settings.LastAllServer
	m.mu.Unlock()
	var ranked []rankedServer
	attempted := map[string]bool{}
	if preferred != "" {
		if j := slices.IndexFunc(unique, func(i int) bool { return nodeID(sub.Nodes[i]) == preferred }); j > 0 {
			unique[0], unique[j] = unique[j], unique[0]
		}
	}
	for _, i := range unique {
		if ctx.Err() != nil {
			return
		}
		node, err := resolveNode(ctx, sub.Nodes[i])
		if err != nil || !m.prepareServerProbe(ctx, node) {
			continue
		}
		ranked = append(ranked, rankedServer{i, groups[nodeID(node.node)], 0, node})
		m.connectScannedServer(ctx, ranked, check, attempted, false)
	}
	m.connectScannedServer(ctx, ranked, check, attempted, true)
	m.finishServerScan(ctx, ranked)
}

func (m *manager) connectScannedServer(ctx context.Context, ranked []rankedServer, check func(*transportProbe, context.Context) bool, attempted map[string]bool, complete bool) {
	m.mu.Lock()
	recovery := m.serverScan.recovery
	if ctx.Err() != nil || !m.transportOn || !m.serverScan.connect || (recovery != nil && !complete) {
		m.mu.Unlock()
		return
	}
	current, wg, profile := m.proxy, m.tunnel, m.settings.Selected
	previous := m.selectedServer()
	switchReason := ""
	if recovery != nil {
		switchReason = recovery.reason
	} else if !current.alive() {
		switchReason = xrayStoppedReason
	}
	cfg, _, err := m.selection()
	m.mu.Unlock()
	if err != nil || (recovery != nil && !m.verifyRecovery(ctx, ranked, check)) {
		return
	}
	slices.SortFunc(ranked, compareRankedServers)
	for _, server := range ranked {
		id := nodeID(server.node.node)
		m.mu.Lock()
		valid := func() bool {
			return ctx.Err() == nil && m.transportOn && m.serverScan.connect && m.proxy == current &&
				m.tunnel == wg && m.settings.Selected == profile && m.serverScan.recovery == recovery &&
				(recovery == nil || m.recoveryStillNeeded(recovery))
		}
		if !valid() {
			m.mu.Unlock()
			return
		}
		skip := attempted[id] || m.serverScan.wgFailed[id] || (recovery != nil && recovery.isCurrentNode(server.node.node))
		m.mu.Unlock()
		if skip {
			continue
		}
		attempted[id] = true
		p, millis, err := prepareProxy(ctx, m.xrayPath, cfg, server.node, check)
		m.mu.Lock()
		if !valid() {
			m.mu.Unlock()
			p.stop()
			return
		}
		if err == nil {
			err = m.installRankedServer(cfg, server.node, p, millis)
		}
		if err == nil {
			m.serverScan.connect = false
			m.recordAutoSwitch(previous, server.node, switchReason)
			if recovery != nil {
				m.event("VLESS: переключились с %s на %s после подтверждённого сбоя", recovery.address, serverAddress(server.node.node))
			}
			m.mu.Unlock()
			return
		}
		m.event("VLESS: не удалось подготовить Xray для %s: %v", serverAddress(server.node.node), err)
		m.mu.Unlock()
		p.stop()
	}
}

func (m *manager) finishServerScan(ctx context.Context, ranked []rankedServer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	slices.SortFunc(ranked, compareRankedServers)
	if m.serverLatency == nil || m.serverLatency.rankedAt == 0 {
		m.setServerRanking(ranked)
	}
	if m.serverScan.recovery != nil && m.serverScan.connect {
		m.serverScan.nextRecovery = time.Now().Add(activeServerCheckInterval)
		m.notice = "Нет подтверждённого рабочего выхода · проверяем резерв"
	} else if m.transportOn && m.serverScan.connect && !m.proxy.alive() {
		m.stopServerProxy()
		m.attempt = time.Now()
		m.notice = "Не удалось подтвердить HTTPS через серверы VLESS"
		m.vlessStatus = "Xray не подключён"
		m.event("%s", m.notice)
	}
	m.serverScan.resolved = m.serverScan.pendingResolved
	m.stopServerScan()
	if err := m.updateServerRoutes(); err != nil {
		m.event("AmneziaWG: не удалось обновить обходные маршруты: %v", err)
	}
}

func (m *manager) setServerRanking(ranked []rankedServer) {
	m.serverScan.ranked = slices.Clone(ranked)
	rows := make([]serverView, 0, len(ranked))
	for _, result := range ranked {
		rows = append(rows, serverView{
			ID: nodeID(result.node.node), Name: serverAddress(result.node.node), Status: "Доступен", Millis: result.millis,
		})
	}
	for i := range rows {
		if rows[i].Millis == 0 {
			rows[i].Status = "Сбор статистики"
		}
	}
	m.serverScan.rows = rows
}

func (m *manager) recoveryStillNeeded(recovery *serverRecovery) bool {
	if !recovery.proxy.alive() {
		return true
	}
	if recovery.wg != nil {
		return m.tunnel == recovery.wg && !m.wgFailureSince.IsZero() && m.wgFailureSince.Equal(recovery.wgSince)
	}
	return recovery.proxy.health.Load().confirmedFailure()
}

func (m *manager) verifyRecovery(ctx context.Context, ranked []rankedServer, check func(*transportProbe, context.Context) bool) bool {
	m.mu.Lock()
	recovery := m.serverScan.recovery
	if ctx.Err() != nil || recovery == nil || !m.transportOn || !m.serverScan.connect ||
		m.proxy != recovery.proxy || !m.recoveryStillNeeded(recovery) ||
		!slices.ContainsFunc(ranked, func(server rankedServer) bool {
			id := nodeID(server.node.node)
			return !recovery.isCurrentNode(server.node.node) && !m.serverScan.wgFailed[id]
		}) {
		m.mu.Unlock()
		return false
	}
	if !recovery.proxy.alive() {
		m.mu.Unlock()
		return true
	}
	var targets []string
	if recovery.wg != nil {
		targets, _ = m.tunnelProbeTargets()
	}
	m.mu.Unlock()
	if recovery.wg != nil {
		if len(targets) < 2 {
			return false
		}
		started := time.Now()
		replied := pingTunnelTargets(ctx, targets)
		m.mu.Lock()
		if m.tunnel == recovery.wg && m.proxy == recovery.proxy {
			if ctx.Err() == nil && m.serverScan.recovery == recovery {
				m.recordICMP(started, replied)
			}
			if replied {
				m.wgFailureSince = time.Time{}
				clear(m.serverScan.wgFailed)
			}
		}
		m.mu.Unlock()
		return !replied
	}
	started := time.Now()
	millis := measureHealth(ctx, recovery.proxy.probe, check)
	if millis > 0 {
		recovery.proxy.recordHealth(millis, started)
	}
	return millis == 0
}

func (m *manager) chooseRankedServer(id string, profile int) error {
	i := slices.IndexFunc(m.serverScan.ranked, func(server rankedServer) bool { return nodeID(server.node.node) == id })
	if i < 0 || !m.hasServer(id) {
		return errors.New("сервер больше не доступен в списке. Выберите другой")
	}
	server := m.serverScan.ranked[i]
	before := m.settings
	changed := !m.vpnOn && profile >= 0 && profile < len(before.Profiles) && profile != before.Selected
	if changed {
		next := before
		next.Selected = profile
		if err := m.save(next); err != nil {
			return err
		}
	}
	previous := m.serverScan.last
	wasOn := m.transportOn
	cfg, _, err := m.selection()
	if err == nil {
		m.transportOn = true
		err = m.activateRankedServer(cfg, server.node)
	}
	if err != nil {
		m.transportOn = wasOn
		if changed {
			if saveErr := m.save(before); saveErr != nil {
				err = errors.Join(err, saveErr)
			}
		}
		if wasOn && !m.proxy.alive() && len(previous.ips) > 0 {
			previousCfg, _, configErr := m.selection()
			if configErr == nil {
				if restoreErr := m.activateRankedServer(previousCfg, previous); restoreErr != nil {
					err = errors.Join(err, restoreErr)
				}
			}
		}
		return err
	}
	delete(m.serverScan.wgFailed, id)
	m.serverScan.connect = false
	return nil
}

func (m *manager) reconnectAllServers(keepTunnel bool) error {
	cfg, _, err := m.selection()
	if err != nil {
		return err
	}
	if !keepTunnel {
		m.stopActive()
		m.nodes, m.index = nil, -1
	}
	if m.vpnOn && m.tunnel == nil {
		m.wgStatus = "Ждём подключения Xray"
	}
	clear(m.serverScan.wgFailed)
	last := m.serverScan.last
	if len(last.ips) > 0 && m.hasServer(nodeID(last.node)) {
		if err := m.activateRankedServer(cfg, last); err == nil {
			m.serverScan.connect = false
			return nil
		} else {
			m.event("%v", err)
		}
	}
	m.attempt = time.Now()
	m.scanServers(true)
	return nil
}

func (m *manager) hasServer(id string) bool {
	return slices.ContainsFunc(m.settings.Subscription.Nodes, func(node Node) bool { return nodeID(node) == id })
}

func (m *manager) updateServerRoutes() error {
	if err := m.armKillSwitch(); err != nil {
		return err
	}
	if m.tunnel == nil {
		return nil
	}
	cfg, _, err := m.selection()
	if err != nil {
		return err
	}
	plan, err := m.planRoutes(cfg)
	if err != nil {
		return err
	}
	return m.tunnel.replaceRoutes(plan)
}

func (m *manager) activateRankedServer(cfg tunnelConfig, node resolvedNode) error {
	if m.proxy.alive() && m.index >= 0 && m.index < len(m.nodes) {
		old := m.nodes[m.index]
		if old.ips[0] == node.ips[0] && nodeID(old.node) == nodeID(node.node) {
			m.serverScan.last = node
			m.ensureAllServersTunnel(cfg)
			return nil
		}
	}
	previous := m.nodes
	m.nodes = append(m.nodes, node)
	if err := m.updateServerRoutes(); err != nil {
		m.nodes = previous
		return err
	}
	p, millis, err := prepareProxy(context.Background(), m.xrayPath, cfg, node, m.serverCheck())
	if err == nil {
		err = m.installRankedServer(cfg, node, p, millis)
	}
	if err != nil {
		p.stop()
		m.nodes = previous
		return fmt.Errorf("не удалось подготовить Xray для %s: %w", serverAddress(node.node), errors.Join(err, m.updateServerRoutes()))
	}
	return nil
}

func prepareProxy(ctx context.Context, path string, cfg tunnelConfig, node resolvedNode, check func(*transportProbe, context.Context) bool) (*xrayProcess, int64, error) {
	p, err := startProxy(ctx, path, cfg, node)
	if err != nil {
		return nil, 0, err
	}
	attempt, cancel := context.WithTimeout(ctx, activeServerCheckInterval)
	millis := measureHealth(attempt, p.probe, check)
	cancel()
	if millis == 0 || !p.alive() || ctx.Err() != nil {
		p.stop()
		return nil, 0, errors.New("HTTPS через новый Xray не подтверждён")
	}
	return p, millis, nil
}

func (m *manager) installRankedServer(cfg tunnelConfig, node resolvedNode, p *xrayProcess, millis int64) error {
	if !p.alive() {
		return errors.New("новый Xray завершился до переключения")
	}
	if err := m.installProxy(p); err != nil {
		return err
	}
	m.setRankedServer(node, millis)
	if m.file != "" && m.settings.LastAllServer != nodeID(node.node) {
		s := m.settings
		s.LastAllServer = nodeID(node.node)
		if err := m.save(s); err != nil {
			m.event("%v", err)
		}
	}
	m.attempt = time.Now()
	m.wgFailureSince = time.Time{}
	m.serverScan.nextRecovery = time.Time{}
	m.lastProbe, m.lastRouteCheck = time.Time{}, time.Time{}
	m.failures, m.dataOK = 0, false
	m.notice = ""
	m.event("VLESS: выбран сервер %s · HTTPS %d мс", serverAddress(node.node), millis)
	if m.tunnel != nil {
		m.receivedAtSwitch = m.tunnel.status().Received
		m.wgStatus = "Проверяем передачу после смены Xray"
	}
	m.ensureAllServersTunnel(cfg)
	return nil
}

func (m *manager) setRankedServer(node resolvedNode, millis int64) {
	m.nodes, m.index = []resolvedNode{node}, 0
	m.triedNodes = []bool{true}
	m.serverScan.last = node
	m.vlessStatus = "Xray запущен · проверяем HTTPS"
	if millis > 0 {
		m.proxy.health.CompareAndSwap(nil, &serverHealth{millis: millis})
		m.vlessStatus = "HTTPS через VLESS прошёл"
	}
}

func (m *manager) ensureAllServersTunnel(cfg tunnelConfig) {
	if !m.vpnOn || m.tunnel != nil {
		return
	}
	m.attempt = time.Now()
	m.reportedHandshake, m.reportedSend, m.reportedReceive = false, false, false
	if err := m.openTunnel(cfg); err != nil {
		m.wgStatus = err.Error()
		m.event("AmneziaWG: %v", err)
	}
}

func (m *manager) stopServerProxy() {
	if m.relay != nil {
		m.relay.use(nil)
	}
	m.proxy.stop()
	m.proxy = nil
	m.wgICMP = icmpResult{}
	if m.tunnel != nil {
		m.dataOK = false
		m.wgStatus = "Ждём восстановления Xray"
	}
}

func (m *manager) recoverServer(now time.Time, reason string, wg *tunnel) {
	if m.proxy.alive() && (m.serverScan.recovery != nil || now.Before(m.serverScan.nextRecovery)) {
		return
	}
	m.event("%s. Проверяем запасные серверы.", reason)
	m.notice = "Выбираем доступный сервер"
	m.stopServerScan()
	if m.proxy.alive() && m.index >= 0 && m.index < len(m.nodes) {
		node := m.nodes[m.index].node
		id := nodeID(node)
		m.serverScan.recovery = &serverRecovery{
			proxy: m.proxy, wg: wg, wgSince: m.wgFailureSince, id: id, address: serverAddress(node), reason: reason,
		}
		if wg != nil {
			if m.serverScan.wgFailed == nil {
				m.serverScan.wgFailed = make(map[string]bool)
			}
			m.serverScan.wgFailed[id] = true
		}
	} else {
		m.stopServerProxy()
		m.attempt = now
	}
	m.scanServers(true)
}
