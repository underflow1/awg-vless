package main

import (
	"errors"
	"fmt"
)

// Protection follows the user's VPN intent, not handshake/ping success or the
// lifetime of a particular tunnel. Only explicit user actions disarm it.
type killSwitchControl interface {
	Enable(*tunnel) error
	Disable() error
	Active() bool
}

func (m *manager) killSwitchActive() bool { return m.killSwitch != nil && m.killSwitch.Active() }

func (m *manager) armKillSwitch() error {
	if !m.settings.KillSwitch || !m.vpnOn {
		return nil
	}
	if m.killSwitch == nil {
		return fmt.Errorf("kill switch доступен только в Windows")
	}
	if err := m.killSwitch.Enable(m.tunnel); err != nil {
		return fmt.Errorf("не удалось включить kill switch: %w", err)
	}
	return nil
}

func (m *manager) releaseKillSwitch() error {
	if !m.killSwitchActive() {
		return nil
	}
	if err := m.killSwitch.Disable(); err != nil {
		return fmt.Errorf("kill switch остался включён: %w", err)
	}
	m.event("Kill switch: блокировка снята")
	return nil
}

func (m *manager) setKillSwitch(enabled bool) error {
	if m.killSwitch == nil {
		return fmt.Errorf("kill switch доступен только в Windows")
	}
	before := m.settings
	wasActive := m.killSwitchActive()
	if enabled && m.vpnOn {
		if err := m.killSwitch.Enable(m.tunnel); err != nil {
			return fmt.Errorf("не удалось включить kill switch: %w", err)
		}
	} else if !enabled {
		if err := m.releaseKillSwitch(); err != nil {
			return err
		}
	}
	next := before
	next.KillSwitch = enabled
	if err := m.save(next); err != nil {
		if wasActive {
			err = errors.Join(err, m.killSwitch.Enable(m.tunnel))
		} else {
			err = errors.Join(err, m.killSwitch.Disable())
		}
		return err
	}
	if enabled {
		m.event("Kill switch включён: защита действует при включённой AmneziaWG")
	}
	return nil
}
