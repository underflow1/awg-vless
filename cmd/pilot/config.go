package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Profile struct {
	Name string
	Text string
}

type Settings struct {
	ProbeSlots     int
	ProbeURLs      []string
	LastAllServer  string
	AllServers     bool
	RememberState  bool
	KillSwitch     bool
	SavedTransport bool
	SavedVPN       bool
	PinnedNode     string
	LastGood       map[string]string
	Updated        time.Time
	URL            string
	AutoRefresh    bool
	Hours          int
	Choice         string
	Profiles       []Profile
	Selected       int
	Subscription   Subscription
}

type Subscription struct {
	Nodes   []Node
	Choices []Choice
	Groups  [][]int
}

type Node struct {
	Name     string
	Outbound map[string]any
}

type Choice struct {
	Name  string
	Nodes []int
}

type tunnelConfig struct {
	MTU       int
	Endpoint  string
	Port      int
	Addresses []netip.Prefix
	Routes    []netip.Prefix
	DNS       []netip.Addr
	DNSSearch []string
	TableOff  bool
	UAPI      string
}

func parseProfile(text string) (tunnelConfig, error) {
	result := tunnelConfig{MTU: 1280}
	var ifaceUAPI, peerUAPI strings.Builder
	var publicKey string
	section := ""
	peers := 0
	havePrivate, havePublic := false, false
	scanner := bufio.NewScanner(strings.NewReader(strings.TrimPrefix(text, "\uFEFF")))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		if strings.EqualFold(line, "[Interface]") || strings.EqualFold(line, "[Peer]") {
			section = strings.ToLower(line)
			if section == "[peer]" {
				peers++
				if peers != 1 {
					return result, errors.New("поддерживается один Peer на туннель")
				}
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return result, errors.New("неверная строка конфигурации")
		}
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		peerField := key == "publickey" || key == "presharedkey" || key == "allowedips" || key == "endpoint" || key == "persistentkeepalive"
		if peerField != (section == "[peer]") {
			return result, fmt.Errorf("параметр %s находится не в своей секции", key)
		}
		uapi := &ifaceUAPI
		if peerField {
			uapi = &peerUAPI
		}
		if value == "" {
			switch key {
			case "headerprotectionkey", "contentpaddingaddition", "rekeyaftertime", "rekeytimeout", "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts", "randomtrailers", "disablecookies", "i1", "i2", "i3", "i4", "i5":
				continue
			default:
				return result, fmt.Errorf("пустое значение %s", key)
			}
		}
		switch key {
		case "privatekey", "publickey", "presharedkey", "headerprotectionkey":
			decoded, err := base64.StdEncoding.DecodeString(value)
			if err != nil || len(decoded) != 32 {
				return result, fmt.Errorf("неверное значение %s", key)
			}
			names := map[string]string{"privatekey": "private_key", "publickey": "public_key", "presharedkey": "preshared_key", "headerprotectionkey": "header_protection_key"}
			if key == "privatekey" {
				havePrivate = true
			}
			if key == "publickey" {
				havePublic = true
				publicKey = hex.EncodeToString(decoded)
				continue
			}
			fmt.Fprintf(uapi, "%s=%s\n", names[key], hex.EncodeToString(decoded))
		case "address", "allowedips":
			for _, item := range strings.Split(value, ",") {
				item = strings.TrimSpace(item)
				prefix, err := netip.ParsePrefix(item)
				if ip, ipErr := netip.ParseAddr(item); ipErr == nil && ip.Zone() == "" {
					ip = ip.Unmap()
					prefix, err = netip.PrefixFrom(ip, ip.BitLen()), nil
				}
				if err != nil {
					return result, fmt.Errorf("неверный CIDR в %s", key)
				}
				if key == "address" {
					result.Addresses = append(result.Addresses, prefix)
				}
				if key == "allowedips" {
					result.Routes = append(result.Routes, prefix.Masked())
					fmt.Fprintf(uapi, "allowed_ip=%s\n", prefix.Masked())
				}
			}
		case "endpoint":
			host, port, err := net.SplitHostPort(value)
			n, portErr := strconv.Atoi(port)
			if err != nil || portErr != nil || n < 1 || n > 65535 || host == "" {
				return result, errors.New("в Endpoint нужны адрес и порт")
			}
			result.Endpoint, result.Port = host, n
		case "mtu":
			mtu, err := strconv.Atoi(value)
			if err != nil || mtu < 576 || mtu > 9000 {
				return result, errors.New("некорректный MTU")
			}
			result.MTU = mtu
		case "dns":
			for _, item := range strings.Split(value, ",") {
				item = strings.TrimSpace(item)
				if ip, err := netip.ParseAddr(item); err == nil && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast() {
					result.DNS = append(result.DNS, ip.Unmap())
				} else if validDNSSearch(item) {
					result.DNSSearch = append(result.DNSSearch, item)
				} else {
					return result, fmt.Errorf("неверный адрес или поисковый домен DNS: %s", item)
				}
			}
		case "listenport":
			port, err := strconv.ParseUint(value, 10, 16)
			if err != nil {
				return result, errors.New("неверный ListenPort")
			}
			if port == 51820 {
				return result, errors.New("ListenPort 51820 занят внутренним транспортом VLESS; укажите другой порт или 0")
			}
			fmt.Fprintf(uapi, "listen_port=%d\n", port)
		case "table":
			switch strings.ToLower(value) {
			case "off":
				result.TableOff = true
			case "auto", "main":
				result.TableOff = false
			default:
				return result, errors.New("поддерживаются Table = auto, main или off; отдельные таблицы маршрутизации недоступны")
			}
		case "preup", "postup", "predown", "postdown":
			return result, errors.New("команды PreUp/PostUp и PreDown/PostDown не поддерживаются")
		default:
			names := map[string]string{
				"persistentkeepalive": "persistent_keepalive_interval", "contentpaddingaddition": "content_padding_addition",
				"randomtrailers": "random_trailers", "disablecookies": "disable_cookies", "rekeyaftertime": "rekey_after_time",
				"rekeytimeout": "rekey_timeout", "rejectaftertime": "reject_after_time", "keepalivetimeout": "keepalive_timeout",
				"maxhandshakeattempts": "max_handshake_attempts",
				"jc":                   "jc", "jmin": "jmin", "jmax": "jmax", "s1": "s1", "s2": "s2", "s3": "s3", "s4": "s4",
				"h1": "h1", "h2": "h2", "h3": "h3", "h4": "h4", "i1": "i1", "i2": "i2", "i3": "i3", "i4": "i4", "i5": "i5",
			}
			name, supported := names[key]
			if !supported {
				return result, fmt.Errorf("параметр %s не поддерживается", key)
			}
			if name == "random_trailers" || name == "disable_cookies" {
				switch strings.ToLower(value) {
				case "on", "true", "1":
					value = "true"
				case "off", "false", "0":
					value = "false"
				default:
					return result, fmt.Errorf("неверное значение %s", key)
				}
			}
			if key == "persistentkeepalive" && (strings.EqualFold(value, "off") || strings.EqualFold(value, "(off)")) {
				value = "0"
			}
			fmt.Fprintf(uapi, "%s=%s\n", name, value)
		}
	}
	if err := scanner.Err(); err != nil {
		return result, err
	}
	if !havePrivate || !havePublic || result.Endpoint == "" || len(result.Addresses) == 0 || len(result.Routes) == 0 {
		return result, errors.New("нужны ключи, Address, AllowedIPs и Endpoint")
	}
	result.UAPI = ifaceUAPI.String() + "public_key=" + publicKey + "\n" + peerUAPI.String()
	return result, nil
}

func validDNSSearch(value string) bool {
	value = strings.TrimSuffix(value, ".")
	if value == "" || len(value) > 253 || strings.Trim(value, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
				return false
			}
		}
	}
	return true
}

func obj(v any) map[string]any { result, _ := v.(map[string]any); return result }
func arr(v any) []any          { result, _ := v.([]any); return result }
func str(v any) string         { result, _ := v.(string); return result }

func cleanOutbound(input map[string]any) (Node, error) {
	if str(input["protocol"]) != "vless" {
		return Node{}, errors.New("требуется VLESS")
	}
	servers := arr(obj(input["settings"])["vnext"])
	if len(servers) != 1 {
		return Node{}, errors.New("поддерживается один адрес VLESS на узел")
	}
	server := obj(servers[0])
	users := arr(server["users"])
	port, ok := server["port"].(float64)
	if !ok || port < 1 || port > 65535 || port != float64(int(port)) || str(server["address"]) == "" || len(users) != 1 || str(obj(users[0])["id"]) == "" {
		return Node{}, errors.New("неверные параметры сервера VLESS")
	}
	source := obj(input["streamSettings"])
	network, security := str(source["network"]), str(source["security"])
	if network == "" {
		network = "tcp"
	}
	switch network {
	case "tcp", "raw", "grpc", "ws", "xhttp", "httpupgrade":
	default:
		return Node{}, errors.New("транспорт VLESS не поддерживается")
	}
	switch security {
	case "", "none", "tls", "reality":
	default:
		return Node{}, errors.New("защита VLESS не поддерживается")
	}
	stream := map[string]any{"network": network}
	if security != "" {
		stream["security"] = security
	}
	for _, k := range []string{"tcpSettings", "rawSettings", "grpcSettings", "wsSettings", "xhttpSettings", "httpupgradeSettings", "tlsSettings", "realitySettings"} {
		if value := obj(source[k]); value != nil {
			safe := make(map[string]any)
			for key, item := range value {
				switch key {
				case "allowInsecure", "keyLog", "masterKeyLog", "certificates", "downloadSettings", "extra":
					continue
				}
				safe[key] = item
			}
			stream[k] = safe
		}
	}
	return Node{Outbound: map[string]any{"protocol": "vless", "tag": "selected", "settings": map[string]any{"vnext": servers}, "streamSettings": stream}}, nil
}

func uriOutbound(line string) (Node, error) {
	u, err := url.Parse(line)
	if err != nil || u.Scheme != "vless" || u.User == nil || u.Hostname() == "" {
		return Node{}, errors.New("неверная ссылка VLESS")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return Node{}, errors.New("нет порта VLESS")
	}
	q := u.Query()
	network := q.Get("type")
	if network == "" {
		network = "tcp"
	}
	if network == "splithttp" {
		network = "xhttp"
	}
	stream := map[string]any{"network": network, "security": q.Get("security")}
	if q.Get("security") == "reality" {
		stream["realitySettings"] = map[string]any{"serverName": q.Get("sni"), "fingerprint": q.Get("fp"), "password": q.Get("pbk"), "shortId": q.Get("sid"), "spiderX": q.Get("spx")}
	}
	if q.Get("security") == "tls" {
		sni := q.Get("sni")
		if sni == "" {
			sni = u.Hostname()
		}
		tls := map[string]any{"serverName": sni, "fingerprint": q.Get("fp")}
		if alpn := q.Get("alpn"); alpn != "" {
			tls["alpn"] = strings.Split(alpn, ",")
		}
		stream["tlsSettings"] = tls
	}
	switch network {
	case "grpc":
		stream["grpcSettings"] = map[string]any{"serviceName": q.Get("serviceName"), "authority": q.Get("authority"), "multiMode": q.Get("mode") == "multi"}
	case "ws":
		stream["wsSettings"] = map[string]any{"path": q.Get("path"), "host": q.Get("host")}
	case "xhttp":
		stream["xhttpSettings"] = map[string]any{"path": q.Get("path"), "host": q.Get("host"), "mode": q.Get("mode")}
	case "httpupgrade":
		stream["httpupgradeSettings"] = map[string]any{"path": q.Get("path"), "host": q.Get("host")}
	}
	encryption := q.Get("encryption")
	if encryption == "" {
		encryption = "none"
	}
	user := map[string]any{"id": u.User.Username(), "encryption": encryption, "flow": q.Get("flow")}
	server := map[string]any{"address": u.Hostname(), "port": float64(port), "users": []any{user}}
	node, err := cleanOutbound(map[string]any{"protocol": "vless", "streamSettings": stream, "settings": map[string]any{"vnext": []any{server}}})
	if err != nil {
		return Node{}, err
	}
	node.Name = u.Fragment
	if node.Name == "" {
		node.Name = u.Hostname()
	}
	return node, nil
}

func parseSubscription(body []byte) (Subscription, error) {
	sub := Subscription{Groups: [][]int{}}
	text := strings.TrimSpace(strings.TrimPrefix(string(body), "\uFEFF"))
	var decoded any
	if json.Unmarshal([]byte(text), &decoded) != nil {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(strings.Join(strings.Fields(text), "")); err == nil {
				text = string(b)
				break
			}
		}
		_ = json.Unmarshal([]byte(text), &decoded)
	}
	if decoded != nil {
		configs := arr(decoded)
		if single := obj(decoded); single != nil {
			configs = []any{single}
		}
		for _, config := range configs {
			c := obj(config)
			name := str(c["remarks"])
			if name == "" {
				name = str(c["name"])
			}
			if name == "" {
				name = fmt.Sprintf("Профиль %d", len(sub.Choices)+1)
			}
			first := len(sub.Nodes)
			var tags []string
			for _, original := range arr(c["outbounds"]) {
				entry := obj(original)
				node, err := cleanOutbound(entry)
				if err != nil {
					continue
				}
				node.Name = name
				sub.Nodes = append(sub.Nodes, node)
				tags = append(tags, str(entry["tag"]))
			}
			balancers := arr(obj(c["routing"])["balancers"])
			if len(balancers) == 0 {
				balancers = []any{nil}
			}
			for i, balancer := range balancers {
				members := groupMembers(first, tags, obj(balancer))
				if len(members) == 0 {
					continue
				}
				sub.Groups = append(sub.Groups, members)
				if i == 0 {
					sub.Choices = append(sub.Choices, Choice{Name: name, Nodes: members})
				}
			}
		}
	} else {
		for _, line := range strings.Split(text, "\n") {
			node, err := uriOutbound(strings.TrimSpace(line))
			if err != nil {
				continue
			}
			sub.Choices = append(sub.Choices, Choice{Name: node.Name, Nodes: []int{len(sub.Nodes)}})
			sub.Nodes = append(sub.Nodes, node)
		}
		if len(sub.Nodes) > 1 {
			auto := Choice{Name: "Авто"}
			for n := range sub.Nodes {
				auto.Nodes = append(auto.Nodes, n)
			}
			sub.Choices = append([]Choice{auto}, sub.Choices...)
		}
	}
	if len(sub.Nodes) == 0 {
		return sub, errors.New("подписка не содержит поддерживаемых узлов VLESS")
	}
	seen := make(map[string]int)
	for i := range sub.Choices {
		name := sub.Choices[i].Name
		seen[name]++
		if seen[name] > 1 {
			sub.Choices[i].Name = fmt.Sprintf("%s (%d)", name, seen[name])
		}
	}
	return sub, nil
}

func groupMembers(first int, tags []string, balancer map[string]any) []int {
	selectors := arr(balancer["selector"])
	fallback := str(balancer["fallbackTag"])
	fallbackIndex := -1
	var members []int
	for i, tag := range tags {
		if tag != "" && tag == fallback {
			fallbackIndex = first + i
			continue
		}
		if len(selectors) == 0 {
			members = append(members, first+i)
			continue
		}
		for _, selector := range selectors {
			if prefix := str(selector); prefix != "" && strings.HasPrefix(tag, prefix) {
				members = append(members, first+i)
				break
			}
		}
	}
	if fallbackIndex >= 0 {
		members = append(members, fallbackIndex)
	}
	return members
}

func subtract(route, excluded netip.Prefix) []netip.Prefix {
	if !route.Overlaps(excluded) {
		return []netip.Prefix{route}
	}
	if excluded.Bits() <= route.Bits() {
		return nil
	}
	bits := route.Bits() + 1
	raw := route.Addr().AsSlice()
	bit := bits - 1
	first := netip.PrefixFrom(route.Addr(), bits)
	raw[bit/8] |= 1 << (7 - bit%8)
	secondAddress, _ := netip.AddrFromSlice(raw)
	second := netip.PrefixFrom(secondAddress, bits)
	return append(subtract(first, excluded), subtract(second, excluded)...)
}

func routePlan(routes, excluded []netip.Prefix) []netip.Prefix {
	var plan []netip.Prefix
	seen := make(map[netip.Prefix]bool)
	for _, wanted := range routes {
		candidates := []netip.Prefix{wanted.Masked()}
		for _, bypass := range excluded {
			next := make([]netip.Prefix, 0, len(candidates))
			for _, candidate := range candidates {
				next = append(next, subtract(candidate, bypass)...)
			}
			candidates = next
		}
		for _, route := range candidates {
			if !seen[route] {
				plan = append(plan, route)
				seen[route] = true
			}
		}
	}
	return plan
}

type resolvedNode struct {
	node Node
	ips  []netip.Addr
}

func nodeID(node Node) string {
	raw, _ := json.Marshal(node.Outbound)
	id := sha256.Sum256(raw)
	return hex.EncodeToString(id[:])
}

func xrayConfig(node resolvedNode, cfg tunnelConfig, probe *transportProbe) ([]byte, error) {
	return buildXrayConfig(node, &cfg, probe, "")
}

func buildXrayConfig(node resolvedNode, cfg *tunnelConfig, probe *transportProbe, metrics string) ([]byte, error) {
	return buildXrayConfigAt(node, cfg, probe, metrics, 51820)
}

func buildXrayConfigAt(node resolvedNode, cfg *tunnelConfig, probe *transportProbe, metrics string, port int) ([]byte, error) {
	return buildBoundConfig(node, cfg, probe, metrics, port, "")
}
func buildBoundConfig(node resolvedNode, cfg *tunnelConfig, probe *transportProbe, metrics string, port int, iface string) ([]byte, error) {
	outbound, err := xrayOutbound(node)
	if err != nil {
		return nil, err
	}
	if iface != "" {
		stream := obj(outbound["streamSettings"])
		if stream == nil {
			stream = map[string]any{}
			outbound["streamSettings"] = stream
		}
		sock := obj(stream["sockopt"])
		if sock == nil {
			sock = map[string]any{}
			stream["sockopt"] = sock
		}
		sock["interface"] = iface
	}
	inbounds := make([]any, 0, 2)
	if cfg != nil {
		inbounds = append(inbounds, map[string]any{
			"tag": "awg", "listen": "127.0.0.1", "port": port, "protocol": "tunnel",
			"settings": map[string]any{"allowedNetwork": "udp", "rewriteAddress": cfg.Endpoint, "rewritePort": cfg.Port},
		})
	}
	if probe != nil {
		inbounds = append(inbounds, probe.inbound("health"))
	}
	config := map[string]any{
		"log": map[string]any{"loglevel": "error"}, "inbounds": inbounds, "outbounds": []any{outbound},
	}
	if metrics != "" {
		config["metrics"] = map[string]any{"listen": metrics}
		config["stats"] = map[string]any{}
		config["policy"] = map[string]any{"system": map[string]bool{"statsOutboundUplink": true, "statsOutboundDownlink": true}}
	}
	return json.Marshal(config)
}

func xrayOutbound(node resolvedNode) (map[string]any, error) {
	raw, err := json.Marshal(node.node.Outbound)
	if err != nil {
		return nil, err
	}
	var outbound map[string]any
	if err := json.Unmarshal(raw, &outbound); err != nil {
		return nil, err
	}
	server := obj(arr(obj(outbound["settings"])["vnext"])[0])
	host := str(server["address"])
	stream := obj(outbound["streamSettings"])
	if str(stream["security"]) == "tls" {
		tls := obj(stream["tlsSettings"])
		if tls == nil {
			tls = map[string]any{}
			stream["tlsSettings"] = tls
		}
		if str(tls["serverName"]) == "" {
			tls["serverName"] = host
		}
	}
	if str(stream["network"]) == "grpc" {
		grpc := obj(stream["grpcSettings"])
		if grpc == nil {
			grpc = map[string]any{}
			stream["grpcSettings"] = grpc
		}
		if str(grpc["authority"]) == "" {
			grpc["authority"] = host
		}
	}
	server["address"] = node.ips[0].String()
	return outbound, nil
}
