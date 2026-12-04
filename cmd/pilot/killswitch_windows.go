package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"

	"strconv"
	"sync/atomic"
	"time"

	"awg-vless/internal/wfp"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

var protectedTransportDNS atomic.Pointer[[]netip.Addr]

type windowsKillSwitch struct {
	exe, xray string
	endpoints func() []netip.AddrPort
	permits   []wfp.ProgramEndpoint
	active    bool
	luid      uint64
	protected []netip.Prefix
	selected  func() ([]netip.Prefix, error)
}

func newWindowsKillSwitch(xray string, selected func() ([]netip.Prefix, error), endpoints func() []netip.AddrPort) (*windowsKillSwitch, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	active, err := wfp.Active()
	if err != nil {
		return nil, err
	}
	guard := &windowsKillSwitch{exe: exe, xray: xray, endpoints: endpoints, active: active, selected: selected}
	return guard, nil
}

func (g *windowsKillSwitch) Active() bool { return g.active }

func (g *windowsKillSwitch) Enable(t *tunnel) error {
	var luid uint64
	if t != nil {
		luid = uint64(t.luid)
	}
	protected, err := g.selected()
	if err != nil {
		return err
	}
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagDefault)
	if err != nil {
		return err
	}
	var dns []netip.Addr
	for _, adapter := range adapters {
		if adapter.FriendlyName() == adapterName || adapter.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		for server := adapter.FirstDNSServerAddress; server != nil; server = server.Next {
			if ip, ok := netip.AddrFromSlice(server.Address.IP()); ok && !ip.IsUnspecified() && !ip.IsMulticast() {
				ip = ip.Unmap()
				if ip.Is6() && netip.MustParsePrefix("fec0::/10").Contains(ip) {
					continue
				}
				if ip.IsLinkLocalUnicast() {
					ip = ip.WithZone(strconv.FormatUint(uint64(adapter.IfIndex), 10))
				}
				if !slices.Contains(dns, ip) {
					dns = append(dns, ip)
				}
			}
		}
	}
	var permits []wfp.ProgramEndpoint
	for _, ep := range g.endpoints() {
		permits = append(permits, wfp.ProgramEndpoint{Path: g.xray, Address: ep})
	}
	for _, ip := range dns {
		permits = append(permits, wfp.ProgramEndpoint{Path: g.exe, Address: netip.AddrPortFrom(ip.WithZone(""), 53)})
	}
	if g.active && g.protected != nil && g.luid == luid && slices.Equal(g.protected, protected) && slices.Equal(g.permits, permits) {
		return nil
	}
	if err = wfp.Apply(permits, luid, protected); err != nil {
		return err
	}
	g.permits = permits
	g.active, g.luid, g.protected = true, luid, protected
	protectedTransportDNS.Store(&dns)
	return nil
}

func (g *windowsKillSwitch) Disable() error {
	if err := wfp.Disable(); err != nil {
		return err
	}
	g.active = false
	g.protected = nil
	protectedTransportDNS.Store(nil)
	return nil
}

// DNS for transport recovery is issued by our permitted process, rather than
// opening the Windows DNS service to queries from every application.
func transportLookup(ctx context.Context, network, host string) ([]netip.Addr, error) {
	servers := protectedTransportDNS.Load()
	if servers == nil {
		return net.DefaultResolver.LookupNetIP(ctx, network, host)
	}
	var last error
	for _, ip := range *servers {
		resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), "53"))
		}}
		attempt, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		ips, err := resolver.LookupNetIP(attempt, network, host)
		cancel()
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		last = err
	}
	if last == nil {
		last = errors.New("нет системного DNS для восстановления транспорта")
	}
	return nil, last
}
