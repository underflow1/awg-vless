package main

import (
	"bytes"
	"errors"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeKillSwitch struct {
	active                  bool
	enables, disables       int
	failEnable, failDisable bool
}

func (g *fakeKillSwitch) Active() bool { return g.active }
func (g *fakeKillSwitch) Enable(*tunnel) error {
	g.enables++
	if g.failEnable {
		return errors.New("test enable failed")
	}
	g.active = true
	return nil
}
func (g *fakeKillSwitch) Disable() error {
	g.disables++
	if g.failDisable {
		return errors.New("test disable failed")
	}
	g.active = false
	return nil
}

func TestKillSwitchFollowsVPNIntent(t *testing.T) {
	g := &fakeKillSwitch{}
	m := &manager{killSwitch: g, settings: Settings{KillSwitch: true}, transportOn: true}
	if err := m.armKillSwitch(); err != nil || g.active {
		t.Fatal("transport alone must not arm protection")
	}
	m.vpnOn = true
	// There is deliberately no profile/server: connection fails after arming.
	if err := m.reconnect(); err == nil {
		t.Fatal("expected invalid connection to fail")
	}
	if !g.active {
		t.Fatal("failed connection removed protection")
	}
	m.wgICMP = icmpResult{Status: "no-reply"}
	m.stopActive() // transport/tunnel teardown during automatic recovery
	if !g.active || g.disables != 0 {
		t.Fatal("recovery teardown disarmed protection")
	}
	if err := m.apply(action{Action: "vpn", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if g.active || m.vpnOn || g.disables != 1 {
		t.Fatal("manual VPN disconnect did not release protection")
	}
}

func TestKillSwitchFailureIsNotReportedAsSuccess(t *testing.T) {
	g := &fakeKillSwitch{failEnable: true}
	m := &manager{killSwitch: g, settings: Settings{KillSwitch: true}, vpnOn: true}
	if err := m.armKillSwitch(); err == nil || g.active {
		t.Fatal("failed WFP install reported protection")
	}
	g.active, g.failDisable = true, true
	if err := m.apply(action{Action: "vpn", Enabled: false}); err == nil || !g.active || !m.state().KillSwitchActive {
		t.Fatal("failed cleanup concealed a remaining firewall block")
	}
}

func TestKillSwitchNormalExitAndFrontendCrash(t *testing.T) {
	for _, crash := range []bool{false, true} {
		t.Run(map[bool]string{false: "normal-exit", true: "frontend-crash"}[crash], func(t *testing.T) {
			dir := t.TempDir()
			guard := &fakeKillSwitch{active: true}
			m := &manager{killSwitch: guard, settings: Settings{KillSwitch: true, Selected: -1}, file: filepath.Join(dir, "settings")}
			address := make(chan string, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				runApp(m, &desktopUI{layoutDir: dir}, func(url string) (*exec.Cmd, *bytes.Buffer, error) {
					address <- url
					if !crash {
						return nil, nil, nil
					}
					cmd, diagnostic := nativeCommand("exit 1")
					return cmd, diagnostic, cmd.Start()
				}, func(string) {})
			}()
			var url string
			select {
			case url = <-address:
			case <-time.After(5 * time.Second):
				t.Fatal("no frontend")
			}
			if !crash {
				request, _ := http.NewRequest("POST", strings.TrimSuffix(url, "ui")+"api", strings.NewReader(`{"Action":"quit"}`))
				request.Header.Set("X-AWG-Control", "1")
				response, err := (&http.Client{Timeout: 5 * time.Second}).Do(request)
				if err != nil {
					t.Fatal(err)
				}
				response.Body.Close()
			}
			select {
			case <-done:
			case <-time.After(8 * time.Second):
				t.Fatal("app did not stop")
			}
			if guard.active != crash {
				t.Fatalf("protection after crash=%v: %v", crash, guard.active)
			}
		})
	}
}
