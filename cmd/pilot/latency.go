//go:build windows || darwin

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	latencyDNSRefresh   = 30 * time.Second
	latencySwitchWindow = 10 * time.Minute
	latencySwitchBucket = time.Minute
	latencySwitchRatio  = 1.6
)

type serverLatencyMonitor struct {
	cancel      context.CancelFunc
	servers     []string
	indices     []int
	groups      map[string]int
	resolved    []resolvedNode
	rankedAt    int64
	historyByID map[string][]qualityWave
	cycleTime   time.Duration
	checkedAt   map[string]time.Time
	busy        bool
	verifying   string
	errors      map[string]string
	lastSummary time.Time
	activeProxy *xrayProcess
	activeSince time.Time
}
type qualityWave struct {
	at       time.Time
	sent, ok int
	millis   int64
}
type qualityScore struct {
	success float64
	millis  int64
	span    time.Duration
	last    time.Time
}

const defaultProbeSlots = 8

var defaultURLs = []string{
	"https://www.cloudflare.com/cdn-cgi/trace",
	"https://www.google.com/generate_204",
	"https://www.apple.com/library/test/success.html",
	"https://detectportal.firefox.com/success.txt",
}

func (s Settings) qualitySettings() (int, []string) {
	n := s.ProbeSlots
	if n < 1 || n > 30 {
		n = defaultProbeSlots
	}
	if len(s.ProbeURLs) == 0 {
		return n, defaultURLs
	}
	return n, s.ProbeURLs
}
func validateQuality(n int, targets []string) error {
	if n < 1 || n > 30 || len(targets) < 2 || len(targets) > 20 {
		return errors.New("укажите 1–30 слотов и 2–20 разных HTTPS-адресов")
	}
	hosts := map[string]bool{}
	for _, raw := range targets {
		u, e := url.Parse(raw)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || hosts[strings.ToLower(u.Hostname())] {
			return errors.New("нужны HTTPS-адреса разных сайтов без учётных данных")
		}
		hosts[strings.ToLower(u.Hostname())] = true
	}
	return nil
}
func (m *manager) startServerLatency() {
	sub := m.settings.Subscription
	if m.serverLatency != nil || !m.settings.AllServers || len(sub.Nodes) == 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	indices, groups := uniqueServers(sub)
	mon := &serverLatencyMonitor{cancel: cancel, indices: indices, groups: groups, historyByID: map[string][]qualityWave{}}
	for _, i := range indices {
		mon.servers = append(mon.servers, nodeID(sub.Nodes[i]))
	}
	m.serverLatency = mon
	n, sites := m.settings.qualitySettings()
	go m.runQuality(ctx, mon, sub, n, sites, m.serverScan.check)
}
func (m *manager) stopServerLatency() {
	if m.serverLatency != nil {
		m.serverLatency.cancel()
		m.serverLatency = nil
	}
}
func summarize(waves []qualityWave, now time.Time) qualityScore {
	var q qualityScore
	var sent, ok, total float64
	var first time.Time
	for _, w := range waves {
		age := now.Sub(w.at)
		if age > chartHistory {
			continue
		}
		weight := math.Exp2(-age.Seconds() / 60)
		sent += weight * float64(w.sent)
		ok += weight * float64(w.ok)
		total += weight * float64(w.millis)
		if first.IsZero() || w.at.Before(first) {
			first = w.at
		}
		if w.at.After(q.last) {
			q.last = w.at
		}
	}
	if sent > 0 {
		q.success = 100 * ok / sent
		q.span = q.last.Sub(first)
	}
	if ok > 0 {
		q.millis = int64(math.Round(total / ok))
	}
	return q
}

type qualityBatch struct {
	waves []qualityWave
	sites int
}

func (p *transportProbe) qualityURL(ctx context.Context, raw string) bool {
	u, _ := url.Parse(raw)
	address := u.Host
	if u.Port() == "" {
		address = net.JoinHostPort(u.Hostname(), "443")
	}
	return p.checkURLStatus(ctx, raw, address, nil, 0) == nil
}
func probeBatch(ctx context.Context, p *transportProbe, sites []string, check func(*transportProbe, context.Context) bool) qualityBatch {
	type reply struct {
		wave, site int
		ms         int64
	}
	replies := make(chan reply, len(sites)*3)
	seen := map[int]bool{}
	b := qualityBatch{waves: make([]qualityWave, 3)}
	start := time.Now()
	for wave := range 3 {
		if wave > 0 {
			select {
			case <-ctx.Done():
				return qualityBatch{}
			case <-time.After(time.Until(start.Add(time.Duration(wave) * time.Second))):
			}
		}
		b.waves[wave] = qualityWave{at: time.Now(), sent: len(sites)}
		for i, raw := range sites {
			go func() {
				attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				t := time.Now()
				var ok bool
				if check != nil {
					ok = check(p, attempt)
				} else {
					ok = p.qualityURL(attempt, raw)
				}
				var ms int64
				if ok {
					ms = max(1, time.Since(t).Milliseconds())
				}
				replies <- reply{wave, i, ms}
			}()
		}
	}
	for range len(sites) * 3 {
		select {
		case <-ctx.Done():
			return qualityBatch{}
		case r := <-replies:
			if r.ms > 0 {
				b.waves[r.wave].ok++
				b.waves[r.wave].millis += r.ms
				seen[r.site] = true
			}
		}
	}
	b.sites = len(seen)
	return b
}

type reserveResult struct {
	id        string
	node      resolvedNode
	proxy     *xrayProcess
	batch     qualityBatch
	err       error
	profile   int
	active    *xrayProcess
	byLatency bool
}

func (m *manager) runQuality(ctx context.Context, s *serverLatencyMonitor, sub Subscription, slots int, sites []string, check func(*transportProbe, context.Context) bool) {
	updates := make(chan map[string]resolvedNode)
	go m.refreshLatencyTargets(ctx, s, sub, updates)
	go m.activeQuality(ctx, s, sites, check)
	queue := slices.Clone(s.servers)
	flight := map[string]bool{}
	done := make(chan reserveResult)
	var targets map[string]resolvedNode
	completed := map[string]resolvedNode{}
	var cycleStart time.Time
	var lastActiveCheck time.Time
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		m.mu.Lock()
		active := m.proxy
		activeID := ""
		if active.alive() {
			activeID = nodeID(m.selectedServer().node)
		}
		cfg, _, cfgErr := m.selection()
		profile := m.settings.Selected
		verifying := s.verifying
		now := time.Now()
		if !cycleStart.IsZero() && qualityCycleReady(targets, completed, activeID, s.checkedAt[activeID], lastActiveCheck) {
			s.cycleTime = now.Sub(cycleStart)
			m.publishQualityRanking(s, targets, now)
			lastActiveCheck = s.checkedAt[activeID]
			clear(completed)
			cycleStart = now
		}
		m.mu.Unlock()
		for attempts := len(queue); attempts > 0 && len(flight) < slots && cfgErr == nil; attempts-- {
			id := queue[0]
			queue = queue[1:]
			node, ok := targets[id]
			if !ok || flight[id] || id == activeID || id == verifying {
				queue = append(queue, id)
				continue
			}
			flight[id] = true
			go func() {
				p, err := startProxy(ctx, m.xrayPath, cfg, node)
				r := reserveResult{id: id, node: node, proxy: p, err: err, profile: profile, active: active}
				if err == nil {
					r.batch = probeBatch(ctx, p.probe, sites, check)
				}
				select {
				case done <- r:
				case <-ctx.Done():
					p.stop()
				}
			}()
		}
		select {
		case <-ctx.Done():
			return
		case refreshed := <-updates:
			m.mu.Lock()
			for id, previous := range targets {
				if current, ok := refreshed[id]; !ok || !slices.Equal(previous.ips, current.ips) {
					delete(s.historyByID, id)
					delete(s.checkedAt, id)
					delete(completed, id)
				}
			}
			targets = refreshed
			m.mu.Unlock()
			if cycleStart.IsZero() {
				cycleStart = time.Now()
			}
		case <-tick.C:
		case r := <-done:
			delete(flight, r.id)
			queue = append(queue, r.id)
			m.mu.Lock()
			if ctx.Err() == nil && m.serverLatency == s {
				target, exists := targets[r.id]
				if exists && slices.Equal(target.ips, r.node.ips) && r.profile == m.settings.Selected {
					completed[r.id] = r.node
					if r.err != nil {
						m.qualityError(s, r.id, r.err)
					} else {
						m.addQuality(s, r.id, r.batch)
						if r.active == m.proxy && !s.busy && m.transportOn && m.serverScan.recovery == nil && r.proxy.alive() {
							byQuality := m.shouldPromote(s, r.id)
							if !byQuality {
								_, _, r.byLatency = m.latencyPromotion(s, r.id, time.Now())
							}
							if byQuality || r.byLatency {
								s.busy = true
								s.verifying = r.id
								go m.confirmQuality(ctx, s, r, sites, check)
								r.proxy = nil
							}
						}
					}
				}
			}
			m.mu.Unlock()
			r.proxy.stop()
		}
	}
}
func qualityCycleReady(targets, completed map[string]resolvedNode, activeID string, activeCheck, lastActiveCheck time.Time) bool {
	if len(targets) == 0 {
		return false
	}
	if _, activeInRanking := targets[activeID]; activeInRanking && activeCheck.IsZero() {
		return false
	}
	if len(targets) == 1 && activeID != "" {
		if _, activeOnly := targets[activeID]; activeOnly {
			return activeCheck.After(lastActiveCheck)
		}
	}
	for id, target := range targets {
		if id == activeID {
			continue
		}
		if result, ok := completed[id]; !ok || !slices.Equal(result.ips, target.ips) {
			return false
		}
	}
	return true
}

func (m *manager) qualityError(s *serverLatencyMonitor, id string, err error) {
	if s.errors == nil {
		s.errors = map[string]string{}
	}
	if s.errors[id] != err.Error() {
		m.event("VLESS: проверка %s: %v", id[:8], err)
	}
	s.errors[id] = err.Error()
	m.markQualityCheck(s, id, time.Now())
}
func (m *manager) activeQuality(ctx context.Context, s *serverLatencyMonitor, sites []string, check func(*transportProbe, context.Context) bool) {
	var last time.Time
	var previous *xrayProcess
	for ctx.Err() == nil {
		m.mu.Lock()
		p := m.proxy
		node := m.selectedServer()
		if s.activeProxy != p {
			s.activeProxy, s.activeSince = p, time.Now()
		}
		m.mu.Unlock()
		if p.alive() && (previous != p || time.Since(last) >= activeServerCheckInterval) {
			last = time.Now()
			previous = p
			b := probeBatch(ctx, p.probe, sites, check)
			m.mu.Lock()
			if m.proxy == p && m.serverLatency == s && len(b.waves) > 0 {
				m.addQuality(s, nodeID(node.node), b)
				q := summarize(b.waves, time.Now())
				p.recordHealth(q.millis, last)
				p.latencyMu.Lock()
				p.latency = append(p.latency, latencySample{last.UnixMilli(), q.millis})
				p.latency = slices.DeleteFunc(p.latency, func(v latencySample) bool { return v.At < time.Now().Add(-chartHistory).UnixMilli() })
				p.latencyMu.Unlock()
				if b.sites == 0 {
					m.notice = "Нет подтверждённого рабочего выхода · проверяем резерв"
				} else if m.notice == "Нет подтверждённого рабочего выхода · проверяем резерв" {
					m.notice = ""
				}
			}
			m.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}
func (m *manager) addQuality(s *serverLatencyMonitor, id string, b qualityBatch) {
	now := time.Now()
	m.markQualityCheck(s, id, now)
	delete(s.errors, id)
	waves := append(s.historyByID[id], b.waves...)
	s.historyByID[id] = slices.DeleteFunc(waves, func(w qualityWave) bool { return now.Sub(w.at) > latencySwitchWindow+latencySwitchBucket })
}

func (m *manager) markQualityCheck(s *serverLatencyMonitor, id string, now time.Time) {
	if s.checkedAt == nil {
		s.checkedAt = map[string]time.Time{}
	}
	s.checkedAt[id] = now
}

func (m *manager) publishQualityRanking(s *serverLatencyMonitor, targets map[string]resolvedNode, now time.Time) {
	ranked := make([]rankedServer, 0, len(targets))
	scores := map[string]qualityScore{}
	for j, id := range s.servers {
		node, ok := targets[id]
		if !ok {
			continue
		}
		q := summarize(s.historyByID[id], now)
		scores[id] = q
		ranked = append(ranked, rankedServer{s.indices[j], s.groups[id], q.millis, node})
	}
	slices.SortStableFunc(ranked, func(a, b rankedServer) int {
		x, y := scores[nodeID(a.node.node)], scores[nodeID(b.node.node)]
		return cmp.Or(
			cmp.Compare(missingQuality(x), missingQuality(y)),
			cmp.Compare(math.Round(y.success*10), math.Round(x.success*10)),
			cmp.Compare(latencyOrder(a.millis), latencyOrder(b.millis)),
		)
	})
	m.setServerRanking(ranked)
	s.rankedAt = now.UnixMilli()
	for i := range m.serverScan.rows {
		row := &m.serverScan.rows[i]
		q := scores[row.ID]
		row.Status = ""
		if checkedAt := s.checkedAt[row.ID]; !checkedAt.IsZero() {
			row.CheckedAt = checkedAt.UnixMilli()
		}
		if s.errors[row.ID] != "" {
			row.Status = "Ошибка проверки"
		}
		if !q.last.IsZero() {
			success := math.Round(q.success*10) / 10
			row.Success = &success
		}
	}
	if s.lastSummary.IsZero() {
		s.lastSummary = now
	}
	if now.Sub(s.lastSummary) >= chartHistory {
		s.lastSummary = now
		for _, r := range m.serverScan.rows {
			m.event("HTTPS: %s · %s · %d мс", r.Name, r.Status, r.Millis)
		}
	}
}

func missingQuality(score qualityScore) int {
	if score.last.IsZero() {
		return 1
	}
	return 0
}

func latencyOrder(millis int64) int64 {
	if millis == 0 {
		return math.MaxInt64
	}
	return millis
}
func (m *manager) shouldPromote(s *serverLatencyMonitor, id string) bool {
	if !m.proxy.alive() || len(m.selectedServer().ips) == 0 {
		return false
	}
	active := nodeID(m.selectedServer().node)
	if id == active {
		return false
	}
	now := time.Now()
	a := summarize(s.historyByID[active], now)
	b := summarize(s.historyByID[id], now)
	if b.millis == 0 || a.last.IsZero() {
		return false
	}
	if h := m.proxy.health.Load(); h != nil && h.millis == 0 {
		return true
	}
	for other, w := range s.historyByID {
		if other != id && other != active {
			q := summarize(w, now)
			if q.span >= 30*time.Second && q.millis > 0 && (q.success > b.success || q.success == b.success && q.millis < b.millis) {
				return false
			}
		}
	}
	return a.span >= 30*time.Second && b.span >= 30*time.Second && a.success < 90 && b.success-a.success >= 10
}

type latencyTotals struct {
	sent, ok int
	millis   int64
}

func (t *latencyTotals) add(w qualityWave) {
	t.sent += w.sent
	t.ok += w.ok
	t.millis += w.millis
}

func (t latencyTotals) score() qualityScore {
	var q qualityScore
	if t.sent > 0 {
		q.success = 100 * float64(t.ok) / float64(t.sent)
	}
	if t.ok > 0 {
		q.millis = max(1, int64(math.Round(float64(t.millis)/float64(t.ok))))
	}
	return q
}

func comparableLatency(a, b qualityScore, ratio float64) bool {
	return a.millis > 0 && b.millis > 0 && a.success >= 90 && b.success >= 90 &&
		math.Abs(a.success-b.success) <= 1 && float64(b.millis)*ratio <= float64(a.millis)
}

func tenMinuteLatency(waves []qualityWave, now time.Time) (qualityScore, [latencySwitchWindow / latencySwitchBucket]latencyTotals, bool) {
	var total latencyTotals
	var buckets [latencySwitchWindow / latencySwitchBucket]latencyTotals
	coveredStart := false
	for _, w := range waves {
		age := now.Sub(w.at)
		switch {
		case age >= latencySwitchWindow && age <= latencySwitchWindow+latencySwitchBucket:
			coveredStart = true
		case age >= 0 && age < latencySwitchWindow:
			buckets[age/latencySwitchBucket].add(w)
			total.add(w)
		}
	}
	return total.score(), buckets, coveredStart
}

func sustainedLatencyAdvantage(active, candidate []qualityWave, now time.Time) (qualityScore, qualityScore, bool) {
	a, activeBuckets, aCovered := tenMinuteLatency(active, now)
	b, candidateBuckets, bCovered := tenMinuteLatency(candidate, now)
	if !aCovered || !bCovered || !comparableLatency(a, b, latencySwitchRatio) {
		return a, b, false
	}
	for i := range activeBuckets {
		current, reserve := activeBuckets[i].score(), candidateBuckets[i].score()
		if reserve.millis <= 0 || current.millis <= reserve.millis {
			return a, b, false
		}
	}
	return a, b, true
}

func (m *manager) latencyPromotion(s *serverLatencyMonitor, id string, now time.Time) (qualityScore, qualityScore, bool) {
	if !m.proxy.alive() || m.proxy != s.activeProxy || now.Sub(s.activeSince) < latencySwitchWindow {
		return qualityScore{}, qualityScore{}, false
	}
	active := nodeID(m.selectedServer().node)
	if id == active {
		return qualityScore{}, qualityScore{}, false
	}
	return sustainedLatencyAdvantage(s.historyByID[active], s.historyByID[id], now)
}

func (m *manager) confirmQuality(ctx context.Context, s *serverLatencyMonitor, r reserveResult, sites []string, check func(*transportProbe, context.Context) bool) {
	defer func() { r.proxy.stop(); m.mu.Lock(); s.busy = false; s.verifying = ""; m.mu.Unlock() }()
	candidate := make(chan qualityBatch, 1)
	go func() { candidate <- probeBatch(ctx, r.proxy.probe, sites, check) }()
	current := probeBatch(ctx, r.active.probe, sites, check)
	b := <-candidate
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil || m.serverLatency != s || m.proxy != r.active || !m.transportOn || m.settings.Selected != r.profile || m.serverScan.recovery != nil {
		return
	}
	previous := m.selectedServer()
	id := nodeID(previous.node)
	m.addQuality(s, id, current)
	m.addQuality(s, r.id, b)
	now := time.Now()
	currentCheck := summarize(current.waves, now)
	candidateCheck := summarize(b.waves, now)
	r.active.recordHealth(currentCheck.millis, now)
	if b.sites < 2 || !r.proxy.alive() {
		return
	}
	a := summarize(s.historyByID[id], now)
	q := summarize(s.historyByID[r.id], now)
	reason := fmt.Sprintf("HTTPS %.0f%% (%d мс) → %.0f%% (%d мс)", a.success, a.millis, q.success, q.millis)
	if r.byLatency {
		previousScore, candidateScore, sustained := m.latencyPromotion(s, r.id, now)
		if !sustained || !comparableLatency(currentCheck, candidateCheck, latencySwitchRatio) {
			return
		}
		reason = fmt.Sprintf("HTTPS за 10 мин: %d → %d мс (%.1f%% → %.1f%%)", previousScore.millis, candidateScore.millis, previousScore.success, candidateScore.success)
	} else if !m.shouldPromote(s, r.id) {
		return
	}
	cfg, _, err := m.selection()
	if err != nil {
		return
	}
	if err = m.installRankedServer(cfg, r.node, r.proxy, q.millis); err != nil {
		m.event("VLESS: %v", err)
		return
	}
	r.proxy = nil
	m.recordAutoSwitch(previous, r.node, reason)
	m.event("VLESS: %s → %s · %s", serverAddress(previous.node), serverAddress(r.node.node), reason)
}
func (m *manager) refreshLatencyTargets(ctx context.Context, monitor *serverLatencyMonitor, sub Subscription, updates chan<- map[string]resolvedNode) {
	ticker := time.NewTicker(latencyDNSRefresh)
	defer ticker.Stop()
	var previous []resolvedNode
	for {
		nodes := resolveNodes(ctx, sub, Choice{Nodes: monitor.indices})
		unchanged := slices.EqualFunc(previous, nodes, func(a, b resolvedNode) bool {
			return nodeID(a.node) == nodeID(b.node) && slices.Equal(a.ips, b.ips)
		})
		if ctx.Err() != nil {
			return
		}
		if !unchanged {
			if m.prepareLatencyRoutes(ctx, monitor, nodes) {
				next := make(map[string]resolvedNode, len(nodes))
				for _, node := range nodes {
					next[nodeID(node.node)] = node
				}
				select {
				case <-ctx.Done():
					return
				case updates <- next:
					previous = nodes
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *manager) prepareLatencyRoutes(ctx context.Context, monitor *serverLatencyMonitor, nodes []resolvedNode) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil || m.serverLatency != monitor {
		return false
	}
	old := monitor.resolved
	monitor.resolved = nodes
	if err := m.armKillSwitch(); err != nil {
		monitor.resolved = old
		m.event("%v", err)
		return false
	}
	if m.tunnel != nil && slices.ContainsFunc(nodes, func(node resolvedNode) bool {
		return slices.ContainsFunc(m.tunnel.routes, func(route netip.Prefix) bool {
			return slices.ContainsFunc(node.ips, route.Contains)
		})
	}) {
		if err := m.updateServerRoutes(); err != nil {
			monitor.resolved = old
			m.event("VLESS: не удалось подготовить маршруты мониторинга: %v", err)
			return false
		}
	}
	return true
}
