package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

type tunnel struct {
	device *device.Device
	name   string
	routes []netip.Prefix
	cfg    tunnelConfig
	dns    *macDNS
}

// scutil owns a temporary dynamic-store entry. Closing stdin (including when
// this app exits unexpectedly) releases the resolver without editing the
// persistent DNS settings of Wi-Fi or Ethernet.
type macDNS struct {
	cmd   *exec.Cmd
	input io.WriteCloser
	done  chan struct{}
}

func (d *macDNS) close() {
	if d == nil {
		return
	}
	_ = d.input.Close()
	select {
	case <-d.done:
	case <-time.After(4 * time.Second):
		_ = d.cmd.Process.Kill()
		<-d.done
	}
}

func startMacDNS(name string, cfg tunnelConfig) (*macDNS, error) {
	if len(cfg.DNS) == 0 && len(cfg.DNSSearch) == 0 {
		return nil, nil
	}
	key := fmt.Sprintf("State:/Network/Service/AWG-VLESS-%d-%s/DNS", os.Getpid(), name)
	var script strings.Builder
	script.WriteString("open\nd.init\n")
	if len(cfg.DNS) > 0 {
		script.WriteString("d.add ServerAddresses *")
		for _, ip := range cfg.DNS {
			fmt.Fprintf(&script, " %s", ip)
		}
		script.WriteString("\nd.add SupplementalMatchDomains * \"\"\nd.add SupplementalMatchDomainsNoSearch # 1\nd.add SearchOrder # 1\n")
	}
	if len(cfg.DNSSearch) > 0 {
		fmt.Fprintf(&script, "d.add SearchDomains * %s\n", strings.Join(cfg.DNSSearch, " "))
	}
	fmt.Fprintf(&script, "add %s temporary\n", key)
	cmd := exec.Command("/usr/sbin/scutil")
	configureChild(cmd)
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		_ = input.Close()
		return nil, err
	}
	d := &macDNS{cmd: cmd, input: input, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(d.done) }()
	if _, err = io.WriteString(input, script.String()); err == nil {
		_, err = networkCommand("/usr/sbin/scutil", "-w", key, "-t", "3")
	}
	if err != nil {
		d.close()
		return nil, fmt.Errorf("назначение DNS туннеля: %w", err)
	}
	return d, nil
}

func secretData(data []byte, _ bool) ([]byte, error) {
	// Both settings and layout are kept in a root-only directory on macOS.
	return data, nil
}

func replaceFile(source, path string) error { return os.Rename(source, path) }

func configureChild(cmd *exec.Cmd) {
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
}

func macCommand(ctx context.Context, path string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	configureChild(cmd)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w: %s", path, strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return output, nil
}

func networkCommand(path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return macCommand(ctx, path, args...)
}

func localExclusions(active *tunnel) ([]netip.Prefix, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	routes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/3"), netip.MustParsePrefix("::/127"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || (active != nil && iface.Name == active.name) {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			return nil, err
		}
		for _, address := range addresses {
			if p, err := netip.ParsePrefix(address.String()); err == nil {
				routes = append(routes, p.Masked())
			}
		}
	}
	for _, family := range []string{"inet", "inet6"} {
		table, err := networkCommand("/usr/sbin/netstat", "-rn", "-f", family)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(table), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 || (active != nil && fields[3] == active.name) {
				continue
			}
			p, err := parseMacRoute(fields[0], family)
			if err == nil && p.Bits() > 0 && (p.Addr().IsPrivate() || p.Addr().IsLinkLocalUnicast()) {
				routes = append(routes, p.Masked())
			}
		}
	}
	dns, err := networkCommand("/usr/sbin/scutil", "--dns")
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(dns), "\n") {
		label, value, ok := strings.Cut(strings.TrimSpace(line), " : ")
		if !ok || !strings.HasPrefix(label, "nameserver[") {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(value))
		if err == nil {
			ip = ip.WithZone("").Unmap()
			routes = append(routes, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return routes, nil
}

func parseMacRoute(value, family string) (netip.Prefix, error) {
	address, bits, hasBits := strings.Cut(value, "/")
	address, _, _ = strings.Cut(address, "%")
	if family == "inet" {
		octets := strings.Split(address, ".")
		if len(octets) < 4 && !hasBits {
			bits, hasBits = strconv.Itoa(len(octets)*8), true
		}
		for len(octets) < 4 {
			octets = append(octets, "0")
		}
		address = strings.Join(octets, ".")
	}
	if hasBits {
		return netip.ParsePrefix(address + "/" + bits)
	}
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

func (t *tunnel) route(action string, prefix netip.Prefix) error {
	family := "-inet"
	if prefix.Addr().Is6() {
		family = "-inet6"
	}
	_, err := networkCommand("/sbin/route", "-n", action, family, "-net", prefix.String(), "-interface", t.name)
	return err
}

func (t *tunnel) close() {
	t.dns.close()
	for _, prefix := range t.routes {
		_ = t.route("delete", prefix)
	}
	t.device.Close()
}

func (t *tunnel) replaceRoutes(wanted []netip.Prefix) error {
	previous, next := make(map[netip.Prefix]bool), make(map[netip.Prefix]bool)
	for _, prefix := range t.routes {
		previous[prefix] = true
	}
	var added, removed []netip.Prefix
	rollback := func() {
		for _, prefix := range removed {
			_ = t.route("add", prefix)
		}
		for _, prefix := range added {
			_ = t.route("delete", prefix)
		}
	}
	for _, prefix := range wanted {
		next[prefix] = true
		if previous[prefix] {
			continue
		}
		if err := t.route("add", prefix); err != nil {
			rollback()
			return err
		}
		added = append(added, prefix)
	}
	for _, prefix := range t.routes {
		if next[prefix] {
			continue
		}
		if err := t.route("delete", prefix); err != nil {
			rollback()
			return err
		}
		removed = append(removed, prefix)
	}
	t.routes = wanted
	return nil
}

func (t *tunnel) routesTo(address string) (bool, error) {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return false, err
	}
	family := "-inet"
	if ip.Is6() {
		family = "-inet6"
	}
	output, err := networkCommand("/sbin/route", "-n", "get", family, address)
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(output), "\n") {
		if field, value, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && field == "interface" {
			return strings.TrimSpace(value) == t.name, nil
		}
	}
	return false, fmt.Errorf("route lookup returned no interface for %s", address)
}

func startTunnel(cfg tunnelConfig, mtu int, routes []netip.Prefix) (*tunnel, error) {
	raw, err := tun.CreateTUN("utun", mtu)
	if err != nil {
		return nil, err
	}
	name, err := raw.Name()
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	t := &tunnel{device: device.NewDevice(raw, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, "")), name: name, cfg: cfg}
	ready := false
	defer func() {
		if !ready {
			t.close()
		}
	}()
	if err := t.rekey(); err != nil {
		return nil, err
	}
	if err := t.device.Up(); err != nil {
		return nil, err
	}
	for _, address := range cfg.Addresses {
		ip := address.Addr().String()
		args := []string{name, "inet", ip, ip, "netmask", "255.255.255.255", "alias"}
		if address.Addr().Is6() {
			args = []string{name, "inet6", ip, "prefixlen", "128", "alias"}
		}
		if _, err := networkCommand("/sbin/ifconfig", args...); err != nil {
			return nil, err
		}
	}
	if _, err := networkCommand("/sbin/ifconfig", name, "up"); err != nil {
		return nil, err
	}
	if err := t.replaceRoutes(routes); err != nil {
		return nil, err
	}
	if t.dns, err = startMacDNS(name, cfg); err != nil {
		return nil, err
	}
	ready = true
	return t, nil
}

func runXray(path string, data []byte) (*xrayProcess, error) {
	cmd := exec.Command(path, "run", "-c", "stdin:")
	configureChild(cmd)
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &xrayProcess{cmd: cmd, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(p.done) }()
	return p, nil
}

func pingContext(ctx context.Context, target string) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	path := "/sbin/ping"
	if ip, err := netip.ParseAddr(target); err == nil && ip.Is6() {
		path = "/sbin/ping6"
	}
	_, err := macCommand(ctx, path, "-n", "-c", "1", target)
	return err == nil
}

func baseInterface(ip netip.Addr) (string, error) {
	family := "-inet"
	if ip.Is6() {
		family = "-inet6"
	}
	out, err := networkCommand("/sbin/route", "-n", "get", family, "default")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "interface:" {
			return fields[1], nil
		}
	}
	return "", fmt.Errorf("нет базового шлюза для Xray")
}
