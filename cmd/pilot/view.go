//go:build windows || darwin

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

type serverView struct {
	ID        string
	Name      string
	Status    string
	Millis    int64
	Success   *float64
	CheckedAt int64
}

type choiceView struct {
	Name  string
	Nodes []serverView
}

func (s Settings) target() (Choice, error) {
	if s.AllServers {
		if len(s.Subscription.Nodes) == 0 {
			return Choice{}, errors.New("загрузите подписку")
		}
		return Choice{}, nil
	}
	for _, choice := range s.Subscription.Choices {
		if choice.Name != s.Choice {
			continue
		}
		if s.PinnedNode == "" {
			return choice, nil
		}
		for _, i := range choice.Nodes {
			if i >= 0 && i < len(s.Subscription.Nodes) && nodeID(s.Subscription.Nodes[i]) == s.PinnedNode {
				return Choice{Name: choice.Name, Nodes: []int{i}}, nil
			}
		}
		return Choice{}, errors.New("выбранный сервер исчез из подписки")
	}
	return Choice{}, errors.New("выберите сервер или группу из подписки")
}

func chooseTarget(s *Settings, a action) error {
	if !s.AllServers && a.Value != "" {
		s.Choice, s.PinnedNode = a.Value, a.Node
	}
	_, err := s.target()
	return err
}

func nodeDisplayName(node Node, choice Choice) string {
	if node.Name != "" && (len(choice.Nodes) == 1 || node.Name != choice.Name) {
		return node.Name
	}
	return serverAddress(node)
}

func serverAddress(node Node) string {
	server := obj(arr(obj(node.Outbound["settings"])["vnext"])[0])
	return fmt.Sprintf("%s:%v", server["address"], server["port"])
}

func (m *manager) choicesView() []choiceView {
	var choices []choiceView
	for _, choice := range m.settings.Subscription.Choices {
		entry := choiceView{Name: choice.Name}
		for _, i := range choice.Nodes {
			if i < 0 || i >= len(m.settings.Subscription.Nodes) {
				continue
			}
			node := m.settings.Subscription.Nodes[i]
			row := serverView{ID: nodeID(node), Name: nodeDisplayName(node, choice)}
			if choice.Name == m.previewChoice {
				if result, ok := m.previewResults[i]; ok {
					row.Status = "Нет ответа"
					if result.ok {
						row.Status, row.Millis = "Доступен", result.millis
					}
				} else if m.previewCancel != nil {
					row.Status = "Проверка…"
				}
			}
			entry.Nodes = append(entry.Nodes, row)
		}
		choices = append(choices, entry)
	}
	return choices
}

func (m *manager) stopPreview() {
	if m.previewCancel != nil {
		m.previewCancel()
		m.previewCancel = nil
	}
}

func (m *manager) preview(name string) error {
	s := m.settings
	s.Choice, s.PinnedNode = name, ""
	choice, err := s.target()
	if err != nil {
		return err
	}
	m.stopPreview()
	ctx, cancel := context.WithCancel(context.Background())
	m.previewChoice, m.previewCancel = name, cancel
	m.previewResults = make(map[int]nodeCheck)
	check := m.serverCheck()
	results := parallelNodeChecks(ctx, choice.Nodes, func(i int) nodeCheck {
		result := nodeCheck{index: i}
		if i >= 0 && i < len(s.Subscription.Nodes) {
			node, err := resolveNode(ctx, s.Subscription.Nodes[i])
			if err == nil {
				result.ok = probeXray(ctx, m.xrayPath, node, func(p *transportProbe, ctx context.Context) bool {
					result.millis = measureHealth(ctx, p, check)
					return result.millis > 0
				})
			}
		}
		return result
	})
	go func() {
		defer cancel()
		for result := range results {
			m.mu.Lock()
			if ctx.Err() == nil {
				m.previewResults[result.index] = result
			}
			m.mu.Unlock()
		}
		m.mu.Lock()
		if ctx.Err() == nil {
			m.previewCancel = nil
		}
		m.mu.Unlock()
	}()
	return nil
}

type trafficSample struct {
	At       int64
	Received uint64
	Sent     uint64
}

var metricsClient = &http.Client{Timeout: 350 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}}

func (p *xrayProcess) sampleTraffic() trafficSample {
	if !p.alive() || p.metrics == "" {
		return trafficSample{}
	}
	response, err := metricsClient.Get("http://" + p.metrics + "/debug/vars")
	if err != nil {
		return trafficSample{}
	}
	defer response.Body.Close()
	var stats struct {
		Stats struct {
			Outbound map[string]struct{ Uplink, Downlink uint64 }
		}
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 256<<10)).Decode(&stats) != nil {
		return trafficSample{}
	}
	node, ok := stats.Stats.Outbound["selected"]
	if !ok {
		return trafficSample{}
	}
	delta := trafficSample{}
	if node.Downlink >= p.lastTraffic.Received && node.Uplink >= p.lastTraffic.Sent {
		delta.Received = node.Downlink - p.lastTraffic.Received
		delta.Sent = node.Uplink - p.lastTraffic.Sent
	}
	p.lastTraffic = trafficSample{Received: node.Downlink, Sent: node.Uplink}
	return delta
}

func (m *manager) sampleTraffic(now time.Time) {
	sample := m.proxy.sampleTraffic()
	sample.At = now.UnixMilli()
	m.traffic = append(m.traffic, sample)
	for len(m.traffic) > 0 && m.traffic[0].At < now.Add(-chartHistory).UnixMilli() {
		m.traffic = m.traffic[1:]
	}
}
