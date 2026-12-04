package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const adapterName = "AWG-VLESS"

var terminationSignal = os.Interrupt

func configureChild(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}

type tunnel struct {
	device    *device.Device
	luid      winipcfg.LUID
	routes    []netip.Prefix
	addresses []netip.Prefix
	cfg       tunnelConfig
	dnsSet    bool
}

func secretData(data []byte, encrypt bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("пустые настройки")
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, 1, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, 1, &out)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return bytes.Clone(unsafe.Slice(out.Data, int(out.Size))), nil
}

func replaceFile(source, path string) error {
	src, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(src, dst, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func localExclusions(t *tunnel) ([]netip.Prefix, error) {
	var active winipcfg.LUID
	if t != nil {
		active = t.luid
	}
	ips, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	routes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/3"), netip.MustParsePrefix("::/127"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
	}
	for _, iface := range ips {
		if iface.Name == adapterName || iface.Flags&net.FlagUp == 0 {
			continue
		}
		items, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			prefix, err := netip.ParsePrefix(item.String())
			if err == nil {
				routes = append(routes, prefix.Masked())
			}
		}
	}
	table, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	for _, route := range table {
		if active != 0 && route.InterfaceLUID == active {
			continue
		}
		prefix := route.DestinationPrefix.Prefix()
		if prefix.IsValid() && prefix.Bits() > 0 && (prefix.Addr().IsPrivate() || prefix.Addr().IsLinkLocalUnicast()) {
			routes = append(routes, prefix.Masked())
		}
	}
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagDefault)
	if err != nil {
		return nil, err
	}
	for _, adapter := range adapters {
		if adapter.LUID == active {
			continue
		}
		for dns := adapter.FirstDNSServerAddress; dns != nil; dns = dns.Next {
			if ip, ok := netip.AddrFromSlice(dns.Address.IP()); ok {
				ip = ip.Unmap()
				routes = append(routes, netip.PrefixFrom(ip, ip.BitLen()))
			}
		}
	}
	return routes, nil
}

func (t *tunnel) close() {
	if t.dnsSet {
		_ = t.luid.FlushDNS(windows.AF_INET)
		_ = t.luid.FlushDNS(windows.AF_INET6)
	}
	for _, route := range t.routes {
		_ = t.luid.DeleteRoute(route, zeroIP(route.Addr()))
	}
	for _, address := range t.addresses {
		_ = t.luid.DeleteIPAddress(address)
	}
	t.device.Close()
}
func zeroIP(address netip.Addr) netip.Addr {
	if address.Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}
func (t *tunnel) replaceRoutes(wanted []netip.Prefix) error {
	table, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return fmt.Errorf("чтение маршрутов Windows: %w", err)
	}
	have, next := make(map[netip.Prefix]bool), make(map[netip.Prefix]bool)
	for _, row := range table {
		if row.InterfaceLUID == t.luid && row.NextHop.Addr().IsUnspecified() {
			have[row.DestinationPrefix.Prefix()] = true
		}
	}
	for _, r := range wanted {
		next[r] = true
	}
	var added, removed []netip.Prefix
	for _, r := range wanted {
		if have[r] {
			continue
		}
		if err := t.luid.AddRoute(r, zeroIP(r.Addr()), 0); err != nil {
			for _, a := range added {
				_ = t.luid.DeleteRoute(a, zeroIP(a.Addr()))
			}
			return fmt.Errorf("добавление маршрута %s: %w", r, err)
		}
		added = append(added, r)
	}
	for _, r := range t.routes {
		if next[r] || !have[r] {
			continue
		}
		if err := t.luid.DeleteRoute(r, zeroIP(r.Addr())); err != nil {
			for _, d := range removed {
				_ = t.luid.AddRoute(d, zeroIP(d.Addr()), 0)
			}
			for _, a := range added {
				_ = t.luid.DeleteRoute(a, zeroIP(a.Addr()))
			}
			return fmt.Errorf("удаление маршрута %s: %w", r, err)
		}
		removed = append(removed, r)
	}
	t.routes = wanted
	return nil
}

func (t *tunnel) routesTo(address string) (bool, error) {
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() {
		return false, fmt.Errorf("некорректный адрес проверки маршрута %s", address)
	}
	iface, err := t.luid.Interface()
	if err != nil {
		return false, err
	}
	var index uint32
	err = windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: ip.As4()}, &index)
	return err == nil && index == iface.InterfaceIndex, err
}

func startTunnel(cfg tunnelConfig, mtu int, routes []netip.Prefix) (*tunnel, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, i := range ifaces {
		if strings.EqualFold(i.Name, adapterName) {
			return nil, errors.New("интерфейс AWG-VLESS уже существует")
		}
	}
	raw, err := tun.CreateTUN(adapterName, mtu)
	if err != nil {
		return nil, fmt.Errorf("создание адаптера Wintun: %w", err)
	}
	native := raw.(*tun.NativeTun)
	t := &tunnel{device: device.NewDevice(native, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, "")), luid: winipcfg.LUID(native.LUID()), cfg: cfg}
	ok := false
	defer func() {
		if !ok {
			t.close()
		}
	}()
	if err := t.rekey(); err != nil {
		return nil, errors.New("ядро AmneziaWG отклонило параметры туннеля")
	}
	if err := t.device.Up(); err != nil {
		return nil, fmt.Errorf("запуск AmneziaWG: %w", err)
	}
	ipv4, ipv6 := false, false
	for _, address := range cfg.Addresses {
		if address.Addr().Is4() {
			ipv4 = true
		} else {
			ipv6 = true
		}
	}
	for _, family := range []struct {
		present bool
		id      winipcfg.AddressFamily
	}{{ipv4, windows.AF_INET}, {ipv6, windows.AF_INET6}} {
		if !family.present {
			continue
		}
		info, err := t.luid.IPInterface(family.id)
		if err != nil {
			return nil, err
		}
		info.NLMTU = uint32(mtu)
		info.UseAutomaticMetric = false
		info.Metric = 0
		if err := info.Set(); err != nil {
			return nil, err
		}
	}
	for _, address := range cfg.Addresses {
		if err := t.luid.AddIPAddress(address); err != nil {
			return nil, fmt.Errorf("назначение IP туннеля: %w", err)
		}
		t.addresses = append(t.addresses, address)
	}
	for _, route := range routes {
		if err := t.luid.AddRoute(route, zeroIP(route.Addr()), 0); err != nil {
			return nil, fmt.Errorf("добавление маршрута %s: %w", route, err)
		}
		t.routes = append(t.routes, route)
	}
	if len(cfg.DNS) > 0 || len(cfg.DNSSearch) > 0 {
		t.dnsSet = true // Also clean up if the second family fails.
		for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
			if err := t.luid.SetDNS(family, cfg.DNS, cfg.DNSSearch); err != nil {
				return nil, fmt.Errorf("назначение DNS туннеля: %w", err)
			}
		}
	}
	ok = true
	return t, nil
}

func managedJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

func runXray(path string, data []byte) (*xrayProcess, error) {
	job, err := managedJob()
	if err != nil {
		return nil, fmt.Errorf("контроль процесса Xray: %w", err)
	}
	cmd := exec.Command(path, "run", "-c", "stdin:")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	child, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, child)
		windows.CloseHandle(child)
	}
	if err != nil {
		windows.CloseHandle(job)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("контроль процесса Xray: %w", err)
	}
	p := &xrayProcess{cmd: cmd, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); windows.CloseHandle(job); close(p.done) }()
	return p, nil
}

func pingContext(ctx context.Context, target string) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", "PING.EXE"), "-n", "1", "-w", "1300", target)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	b, err := cmd.Output()
	return err == nil && bytes.Contains(bytes.ToUpper(b), []byte("TTL="))
}

func baseInterface(ip netip.Addr) (string, error) {
	family := winipcfg.AddressFamily(windows.AF_INET)
	if ip.Is6() {
		family = windows.AF_INET6
	}
	routes, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return "", err
	}
	best := uint64(1) << 63
	name := ""
	for _, r := range routes {
		if r.DestinationPrefix.Prefix().Bits() != 0 {
			continue
		}
		iface, e := net.InterfaceByIndex(int(r.InterfaceIndex))
		if e != nil || iface.Name == adapterName || iface.Flags&net.FlagUp == 0 {
			continue
		}
		row, e := r.InterfaceLUID.IPInterface(family)
		if e != nil {
			continue
		}
		metric := uint64(r.Metric) + uint64(row.Metric)
		if metric < best {
			best = metric
			name = iface.Name
		}
	}
	if name == "" {
		return "", errors.New("нет базового шлюза для Xray")
	}
	return name, nil
}
