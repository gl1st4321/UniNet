package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var hostLabel = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func validServer(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func loopbackHost(host string) bool {
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

func ports(value string) ([]string, int, error) {
	first := 0
	var result []string
	for _, entry := range strings.Split(value, ",") {
		lo, hi, ranged := strings.Cut(strings.TrimSpace(entry), "-")
		if !ranged {
			lo, hi, ranged = strings.Cut(lo, ":")
		}
		if !ranged {
			hi = lo
		}
		a, errA := strconv.Atoi(lo)
		b, errB := strconv.Atoi(hi)
		if errA != nil || errB != nil || a < 1 || b > 65535 || a > b || len(result) >= 32 {
			return nil, 0, errors.New("некорректный диапазон портов")
		}
		if first == 0 {
			first = a
		}
		result = append(result, fmt.Sprintf("%d:%d", a, b))
	}
	return result, first, nil
}

func parseExtraURI(raw, scheme string) (profile, map[string]any, error) {
	var blank profile
	// Hysteria share links may put port hopping directly in the authority.
	var authorityPorts []string
	candidate := raw
	if scheme == "hysteria2" || scheme == "hy2" {
		body, fragment, hasFragment := strings.Cut(strings.TrimPrefix(raw, scheme+"://"), "#")
		head, tail, _ := strings.Cut(body, "?")
		hostPort := head
		if i := strings.LastIndex(head, "@"); i >= 0 {
			hostPort = head[i+1:]
		}
		authority, suffix, _ := strings.Cut(hostPort, "/")
		if i := strings.LastIndex(authority, ":"); i >= 0 && strings.ContainsAny(authority[i+1:], ",-") && !strings.Contains(authority[i+1:], "#") {
			var first int
			var err error
			authorityPorts, first, err = ports(authority[i+1:])
			if err != nil {
				return blank, nil, err
			}
			candidate = scheme + "://" + strings.TrimSuffix(head, hostPort) + authority[:i+1] + strconv.Itoa(first)
			if suffix != "" {
				candidate += "/" + suffix
			}
			if tail != "" {
				candidate += "?" + tail
			}
			if hasFragment {
				candidate += "#" + fragment
			}
		}
	}
	u, err := url.Parse(candidate)
	if err != nil || !validServer(u.Hostname()) || u.Path != "" && u.Path != "/" {
		return blank, nil, errors.New("некорректный адрес прокси или сервера")
	}
	q := u.Query()
	port, _ := strconv.Atoi(u.Port())
	if len(authorityPorts) == 0 && (scheme == "hysteria2" || scheme == "hy2") && q.Get("mport") != "" {
		var first int
		authorityPorts, first, err = ports(q.Get("mport"))
		if err != nil {
			return blank, nil, err
		}
		if port == 0 {
			port = first
		}
	}
	if port == 0 && u.Port() == "" && (scheme == "hysteria2" || scheme == "hy2") {
		port = 443
	}
	if port < 1 || port > 65535 {
		return blank, nil, errors.New("укажите порт от 1 до 65535")
	}
	host := u.Hostname()
	config := map[string]any{"tag": "proxy", "type": scheme, "server": host, "server_port": port}
	user, password := "", ""
	if u.User != nil {
		user = u.User.Username()
		password, _ = u.User.Password()
	}
	tls := map[string]any{"enabled": true, "server_name": host}
	if sni := q.Get("sni"); sni != "" {
		if !validServer(sni) {
			return blank, nil, errors.New("некорректное имя TLS")
		}
		tls["server_name"] = sni
	}
	if insecure := q.Get("insecure"); insecure != "" || q.Has("allow_insecure") {
		value := insecure
		if value == "" {
			value = q.Get("allow_insecure")
		}
		enabled, err := strconv.ParseBool(value)
		if err != nil {
			return blank, nil, errors.New("некорректный параметр TLS insecure")
		}
		tls["insecure"] = enabled
	}
	if alpn := q.Get("alpn"); alpn != "" {
		tls["alpn"] = strings.Split(alpn, ",")
	}
	switch scheme {
	case "socks", "socks5", "http", "https":
		if scheme == "socks" || scheme == "socks5" {
			config["type"] = "socks"
			config["version"] = "5"
		} else {
			config["type"] = "http"
		}
		if u.User != nil {
			if user == "" {
				return blank, nil, errors.New("не указан логин прокси")
			}
			config["username"] = user
			config["password"] = password
		}
		if scheme == "https" {
			config["tls"] = tls
		}
	case "hysteria2", "hy2":
		scheme = "hysteria2"
		config["type"] = scheme
		if user == "" {
			return blank, nil, errors.New("не указан пароль Hysteria2")
		}
		if _, ok := u.User.Password(); ok {
			user += ":" + password
		}
		config["password"], config["tls"] = user, tls
		if len(authorityPorts) > 0 {
			delete(config, "server_port")
			config["server_ports"] = authorityPorts
		}
		if mode := q.Get("obfs"); mode != "" {
			if mode != "salamander" || q.Get("obfs-password") == "" {
				return blank, nil, errors.New("некорректная настройка обфускации Hysteria2")
			}
			config["obfs"] = map[string]any{"type": "salamander", "password": q.Get("obfs-password")}
		}
		for arg, key := range map[string]string{"upmbps": "up_mbps", "downmbps": "down_mbps"} {
			if v := q.Get(arg); v != "" {
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 || n > 1000000 {
					return blank, nil, errors.New("некорректная скорость Hysteria2")
				}
				config[key] = n
			}
		}
	case "tuic":
		if !uuidPattern.MatchString(user) || password == "" {
			return blank, nil, errors.New("укажите UUID и пароль TUIC")
		}
		config["uuid"], config["password"], config["tls"] = user, password, tls
		for _, key := range []string{"congestion_control", "udp_relay_mode"} {
			if v := q.Get(key); v != "" {
				if key == "congestion_control" && v != "cubic" && v != "new_reno" && v != "bbr" || key == "udp_relay_mode" && v != "native" && v != "quic" {
					return blank, nil, errors.New("некорректный режим TUIC")
				}
				config[key] = v
			}
		}
	case "wireguard":
		peer := map[string]any{"address": host, "port": float64(port), "public_key": q.Get("public_key"), "allowed_ips": strings.Split(q.Get("allowed_ips"), ",")}
		if q.Get("allowed_ips") == "" {
			peer["allowed_ips"] = []string{"0.0.0.0/0", "::/0"}
		}
		if key := q.Get("pre_shared_key"); key != "" {
			peer["pre_shared_key"] = key
		}
		config = map[string]any{"type": "wireguard", "tag": u.Fragment, "private_key": user, "address": strings.Split(q.Get("address"), ","), "peers": []any{peer}}
		// Run the same validation, including the key lengths, as imported JSON.
		data, _ := json.Marshal(config)
		p, out, err := parseJSONOutbound(data)
		if err != nil {
			return blank, nil, err
		}
		p.Raw = raw
		return p, out, nil
	}
	return finishedProfile(raw, u.Fragment, scheme, host, port), config, nil
}

func keysAllowed(values map[string]any, allowed string) bool {
	for key := range values {
		if !strings.Contains(" "+allowed+" ", " "+key+" ") {
			return false
		}
	}
	return true
}

func jsonPort(v any) int {
	n, ok := v.(float64)
	if !ok || n < 1 || n > 65535 || n != float64(int(n)) {
		return 0
	}
	return int(n)
}

func jsonStrings(value any) ([]string, bool) {
	items, ok := value.([]any)
	if !ok || len(items) == 0 || len(items) > 64 {
		return nil, false
	}
	result := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok || s == "" || strings.ContainsAny(s, "\r\n\x00") {
			return nil, false
		}
		result = append(result, s)
	}
	return result, true
}

func validTLS(value any, required bool) bool {
	if value == nil {
		return !required
	}
	data, ok := value.(map[string]any)
	if !ok || !keysAllowed(data, "enabled server_name insecure alpn utls reality disable_sni min_version max_version") {
		return false
	}
	for _, field := range []string{"enabled", "insecure", "disable_sni"} {
		if v, exists := data[field]; exists {
			if _, ok := v.(bool); !ok {
				return false
			}
		}
	}
	if required && data["enabled"] != true {
		return false
	}
	if v, ok := data["server_name"]; ok {
		s, ok := v.(string)
		if !ok || s != "" && !validServer(s) {
			return false
		}
	}
	if v, ok := data["alpn"]; ok {
		if _, ok := jsonStrings(v); !ok {
			return false
		}
	}
	for _, key := range []string{"min_version", "max_version"} {
		if v, ok := data[key]; ok {
			version, ok := v.(string)
			if !ok || version != "" && version != "1.0" && version != "1.1" && version != "1.2" && version != "1.3" {
				return false
			}
		}
	}
	for key, allow := range map[string]string{"utls": "enabled fingerprint", "reality": "enabled public_key short_id"} {
		if v, ok := data[key]; ok {
			m, ok := v.(map[string]any)
			if !ok || !keysAllowed(m, allow) {
				return false
			}
			for k, item := range m {
				if k == "enabled" {
					if _, ok := item.(bool); !ok {
						return false
					}
				} else if _, ok := item.(string); !ok {
					return false
				}
			}
		}
	}
	return true
}

func validTransport(v any) bool {
	if v == nil {
		return true
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	typ, _ := m["type"].(string)
	allowed := map[string]string{"ws": "type path headers max_early_data early_data_header_name", "grpc": "type service_name", "httpupgrade": "type host path headers", "http": "type host path method headers", "quic": "type"}
	if allowed[typ] == "" || !keysAllowed(m, allowed[typ]) {
		return false
	}
	for _, key := range []string{"path", "method", "service_name", "early_data_header_name"} {
		if v, ok := m[key]; ok {
			s, ok := v.(string)
			if !ok || len(s) > 2048 || strings.ContainsAny(s, "\r\n\x00") {
				return false
			}
		}
	}
	if v, ok := m["host"]; ok {
		if host, ok := v.(string); ok {
			if len(host) > 253 || strings.ContainsAny(host, "\r\n\x00") {
				return false
			}
		} else if _, ok := jsonStrings(v); !ok || typ != "http" {
			return false
		}
	}
	if v, ok := m["max_early_data"]; ok && !validJSONInt(v, 0, 65535) {
		return false
	}
	if v, ok := m["headers"]; ok {
		h, ok := v.(map[string]any)
		if !ok || len(h) > 20 {
			return false
		}
		for name, value := range h {
			if strings.ContainsAny(name, "\r\n:") {
				return false
			}
			if s, ok := value.(string); ok {
				if strings.ContainsAny(s, "\r\n") {
					return false
				}
			} else if _, ok := jsonStrings(value); !ok {
				return false
			}
		}
	}
	return true
}

func parseJSONOutbound(raw []byte) (profile, map[string]any, error) {
	var out map[string]any
	if len(raw) > 32768 || json.Unmarshal(raw, &out) != nil {
		return profile{}, nil, errors.New("некорректный JSON профиля")
	}
	typ, _ := out["type"].(string)
	name, _ := out["tag"].(string)
	errInvalid := errors.New("поля JSON профиля не поддерживаются или некорректны")
	if typ == "wireguard" {
		if out["peers"] == nil && out["server"] != nil {
			if !keysAllowed(out, "type tag local_address private_key server server_port peer_public_key pre_shared_key reserved mtu") {
				return profile{}, nil, errInvalid
			}
			peer := map[string]any{"address": out["server"], "port": out["server_port"], "public_key": out["peer_public_key"], "allowed_ips": []any{"0.0.0.0/0", "::/0"}}
			for _, key := range []string{"pre_shared_key", "reserved"} {
				if out[key] != nil {
					peer[key] = out[key]
				}
			}
			legacy := out
			out = map[string]any{"type": "wireguard", "tag": name, "address": legacy["local_address"], "private_key": legacy["private_key"], "peers": []any{peer}}
			if legacy["mtu"] != nil {
				out["mtu"] = legacy["mtu"]
			}
		}
		host, port, ok := wireguardFields(out)
		if !ok {
			return profile{}, nil, errInvalid
		}
		out["tag"] = "proxy"
		return finishedProfile(string(raw), name, typ, host, port), out, nil
	}
	allowed := map[string]string{
		"vless": "uuid flow packet_encoding transport", "vmess": "uuid security alter_id packet_encoding transport global_padding authenticated_length",
		"trojan": "password transport", "shadowsocks": "method password", "hysteria2": "password obfs up_mbps down_mbps server_ports hop_interval hop_interval_max",
		"tuic": "uuid password congestion_control udp_relay_mode heartbeat zero_rtt_handshake udp_over_stream", "socks": "version username password", "http": "username password",
	}
	fields, ok := allowed[typ]
	host, _ := out["server"].(string)
	port := jsonPort(out["server_port"])
	if !ok || !validServer(host) || !keysAllowed(out, "type tag server server_port tls network "+fields) || !validTLS(out["tls"], typ == "tuic" || typ == "hysteria2") || !validTransport(out["transport"]) {
		return profile{}, nil, errInvalid
	}
	if ranges, exists := out["server_ports"]; exists {
		entries, ok := jsonStrings(ranges)
		if !ok {
			return profile{}, nil, errInvalid
		}
		parsed, first, err := ports(strings.Join(entries, ","))
		if err != nil {
			return profile{}, nil, errInvalid
		}
		out["server_ports"] = parsed
		delete(out, "server_port")
		port = first
	}
	if port == 0 {
		return profile{}, nil, errInvalid
	}
	if !validOutboundScalars(out) {
		return profile{}, nil, errInvalid
	}
	if typ == "tuic" || typ == "vless" || typ == "vmess" {
		id, _ := out["uuid"].(string)
		if !uuidPattern.MatchString(id) {
			return profile{}, nil, errInvalid
		}
	}
	if typ == "tuic" || typ == "trojan" || typ == "shadowsocks" || typ == "hysteria2" {
		s, _ := out["password"].(string)
		if s == "" {
			return profile{}, nil, errInvalid
		}
	}
	if val, exists := out["obfs"]; exists {
		m, ok := val.(map[string]any)
		if !ok || !keysAllowed(m, "type password") || m["type"] != "salamander" {
			return profile{}, nil, errInvalid
		}
		if p, _ := m["password"].(string); p == "" {
			return profile{}, nil, errInvalid
		}
	}
	out["tag"] = "proxy"
	return finishedProfile(string(raw), name, typ, host, port), out, nil
}

func validJSONInt(value any, min, max int) bool {
	n, ok := value.(float64)
	return ok && n >= float64(min) && n <= float64(max) && n == float64(int(n))
}

func validOutboundScalars(out map[string]any) bool {
	for _, key := range []string{"tag", "flow", "packet_encoding", "security", "method", "version", "username", "password", "hop_interval", "hop_interval_max", "heartbeat"} {
		if val, ok := out[key]; ok {
			s, ok := val.(string)
			if !ok || len(s) > 8192 || strings.ContainsAny(s, "\r\n\x00") {
				return false
			}
		}
	}
	for _, key := range []string{"global_padding", "authenticated_length", "zero_rtt_handshake", "udp_over_stream"} {
		if v, ok := out[key]; ok {
			if _, ok := v.(bool); !ok {
				return false
			}
		}
	}
	for _, key := range []string{"alter_id", "up_mbps", "down_mbps"} {
		if v, ok := out[key]; ok && !validJSONInt(v, 0, 1000000) {
			return false
		}
	}
	if v, ok := out["network"]; ok && v != "tcp" && v != "udp" {
		return false
	}
	if v, ok := out["congestion_control"]; ok && v != "cubic" && v != "new_reno" && v != "bbr" {
		return false
	}
	if v, ok := out["udp_relay_mode"]; ok && v != "native" && v != "quic" {
		return false
	}
	if out["type"] == "shadowsocks" && out["method"] == nil {
		return false
	}
	return true
}

func wireguardFields(out map[string]any) (string, int, bool) {
	if !keysAllowed(out, "type tag address private_key peers mtu system") || out["system"] != nil && out["system"] != false || !wireguardKey(out["private_key"]) || !validPrefixes(out["address"]) {
		return "", 0, false
	}
	peers, ok := out["peers"].([]any)
	if !ok || len(peers) != 1 {
		return "", 0, false
	}
	peer, ok := peers[0].(map[string]any)
	if !ok || !keysAllowed(peer, "address port public_key pre_shared_key allowed_ips persistent_keepalive_interval reserved") || !wireguardKey(peer["public_key"]) || !validPrefixes(peer["allowed_ips"]) {
		return "", 0, false
	}
	if peer["pre_shared_key"] != nil && !wireguardKey(peer["pre_shared_key"]) {
		return "", 0, false
	}
	if v, ok := out["mtu"]; ok && !validJSONInt(v, 576, 9000) {
		return "", 0, false
	}
	if v, ok := peer["persistent_keepalive_interval"]; ok && !validJSONInt(v, 0, 65535) {
		return "", 0, false
	}
	if v, ok := peer["reserved"]; ok {
		list, ok := v.([]any)
		if !ok || len(list) != 3 {
			return "", 0, false
		}
		for _, n := range list {
			if !validJSONInt(n, 0, 255) {
				return "", 0, false
			}
		}
	}
	host, _ := peer["address"].(string)
	port := jsonPort(peer["port"])
	return host, port, validServer(host) && port > 0
}

func wireguardKey(v any) bool {
	s, _ := v.(string)
	key, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(key) == 32
}

func validPrefixes(v any) bool {
	list, ok := jsonStrings(v)
	if !ok {
		return false
	}
	for _, s := range list {
		if _, err := netip.ParsePrefix(s); err != nil {
			return false
		}
	}
	return true
}

func loadJSONProfiles(value string) ([]profile, error) {
	var envelope struct {
		Outbounds []json.RawMessage
		Endpoints []json.RawMessage
	}
	var entries []json.RawMessage
	if strings.HasPrefix(value, "[") {
		_ = json.Unmarshal([]byte(value), &entries)
	} else if json.Unmarshal([]byte(value), &envelope) == nil {
		entries = append(envelope.Outbounds, envelope.Endpoints...)
		if len(entries) == 0 {
			entries = []json.RawMessage{[]byte(value)}
		}
	}
	var results []profile
	for _, entry := range entries {
		if p, _, err := parseJSONOutbound(entry); err == nil {
			results = append(results, p)
		} else {
			results = append(results, amneziaXrayProfiles(entry, 100-len(results))...)
		}
		if len(results) == 100 {
			break
		}
	}
	if len(results) == 0 {
		return nil, errors.New("в JSON нет поддерживаемых серверов sing-box или XRay VLESS Reality")
	}
	return results, nil
}

func parseWireGuardINI(value string) (profile, map[string]any, error) {
	var zero profile
	failure := errors.New("некорректный WireGuard .conf. Нужны одна секция Interface и один Peer без системных команд")
	if len(value) > 32768 {
		return zero, nil, failure
	}
	iface, peer := map[string]string{}, map[string]string{}
	var section map[string]string
	sections := map[string]bool{}
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		switch line {
		case "":
			continue
		case "[Interface]", "[Peer]":
			if sections[line] {
				return zero, nil, failure
			}
			sections[line] = true
			section = iface
			if line == "[Peer]" {
				section = peer
			}
			continue
		}
		key, field, ok := strings.Cut(line, "=")
		if section == nil || !ok {
			return zero, nil, failure
		}
		key = strings.TrimSpace(key)
		if _, exists := section[key]; exists {
			return zero, nil, failure
		}
		section[key] = strings.TrimSpace(field)
	}
	for k := range iface {
		if !strings.Contains(" PrivateKey Address DNS MTU ", " "+k+" ") {
			return zero, nil, failure
		}
	}
	for k := range peer {
		if !strings.Contains(" PublicKey PresharedKey AllowedIPs Endpoint PersistentKeepalive ", " "+k+" ") {
			return zero, nil, failure
		}
	}
	host, portText, err := net.SplitHostPort(peer["Endpoint"])
	port, parseErr := strconv.Atoi(portText)
	if err != nil || parseErr != nil || port < 1 || port > 65535 {
		return zero, nil, failure
	}
	split := func(s string) []string {
		items := strings.Split(s, ",")
		for i := range items {
			items[i] = strings.TrimSpace(items[i])
		}
		return items
	}
	node := map[string]any{"address": host, "port": port, "public_key": peer["PublicKey"], "allowed_ips": split(peer["AllowedIPs"])}
	if v := peer["PresharedKey"]; v != "" {
		node["pre_shared_key"] = v
	}
	if v := peer["PersistentKeepalive"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 65535 {
			return zero, nil, failure
		}
		node["persistent_keepalive_interval"] = n
	}
	config := map[string]any{"type": "wireguard", "tag": "WireGuard · " + host, "private_key": iface["PrivateKey"], "address": split(iface["Address"]), "peers": []any{node}}
	if v := iface["MTU"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 576 || n > 9000 {
			return zero, nil, failure
		}
		config["mtu"] = n
	}
	data, _ := json.Marshal(config)
	return parseJSONOutbound(data)
}
