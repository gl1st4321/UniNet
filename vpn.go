package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

type routing struct {
	Mode           string            `json:"mode"`
	Apps           []string          `json:"apps"`
	DisabledApps   []string          `json:"disabledApps,omitempty"`
	ZapretDirect   bool              `json:"zapretDirect,omitempty"`
	TelegramDirect bool              `json:"telegramDirect,omitempty"`
	AppRoutes      map[string]string `json:"appRoutes,omitempty"`
	DirectRU       bool              `json:"directRU,omitempty"`
	AIProxy        bool              `json:"aiProxy,omitempty"`
	GamesDirect    bool              `json:"gamesDirect,omitempty"`
	TwitchProxy    bool              `json:"twitchProxy,omitempty"`
	RobloxProxy    bool              `json:"robloxProxy,omitempty"`
	RuTrackerProxy bool              `json:"ruTrackerProxy,omitempty"`
	DomainRoutes   map[string]string `json:"domainRoutes,omitempty"`
	AutoGames      bool              `json:"-"`
}

type profile struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Scheme         string `json:"scheme"`
	Endpoint       string `json:"endpoint"`
	Raw            string `json:"raw,omitempty"`
	SubscriptionID string `json:"subscriptionId,omitempty"`
	PingMS         int64  `json:"pingMsHttps,omitempty"`
}

var exeName = regexp.MustCompile(`(?i)^[\pL\pN _.-]{1,100}\.exe$`)
var domainPattern = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func validateRouting(value routing) error {
	if value.Mode != "selected" && value.Mode != "excluded" && value.Mode != "all" {
		return errors.New("неизвестный режим маршрутизации")
	}
	if len(value.Apps) > 100 {
		return errors.New("максимум 100 приложений")
	}
	for _, app := range value.Apps {
		if !exeName.MatchString(filepath.Base(app)) || (filepath.Base(app) != app && !filepath.IsAbs(app)) || len(app) > 300 {
			return fmt.Errorf("некорректное имя приложения: %s", app)
		}
	}
	if len(value.DisabledApps) > len(value.Apps) {
		return errors.New("некорректный список отключённых правил")
	}
	for _, app := range value.DisabledApps {
		if !slices.Contains(value.Apps, app) {
			return errors.New("отключённое правило отсутствует в списке приложений")
		}
	}
	for app, route := range value.AppRoutes {
		if !slices.Contains(value.Apps, app) || route != "direct" && route != "zapret" && route != "vpn" {
			return errors.New("некорректный маршрут приложения")
		}
	}
	if len(value.DomainRoutes) > 100 {
		return errors.New("максимум 100 пользовательских доменов")
	}
	for domain, route := range value.DomainRoutes {
		if len(domain) > 253 || !domainPattern.MatchString(domain) || route != "direct" && route != "vpn" {
			return errors.New("укажите домен без URL и направление direct или vpn")
		}
	}
	return nil
}

func loadProfiles(value string) ([]profile, error) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "[Interface]") {
		p, _, err := parseWireGuardINI(value)
		if err != nil {
			return nil, err
		}
		return []profile{p}, nil
	}
	if !strings.Contains(value, "://") {
		if decoded, err := decodeBase64(value); err == nil {
			value = string(decoded)
		}
	}
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "{") || strings.HasPrefix(value, "[") {
		return loadJSONProfiles(value)
	}
	var profiles []profile
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		info, _, err := parseProfile(line)
		if err == nil {
			profiles = append(profiles, info)
		} else if strings.Count(strings.TrimSpace(value), "\n") == 0 {
			return nil, err
		}
		if len(profiles) >= 100 {
			break
		}
	}
	if len(profiles) == 0 {
		return nil, errors.New("подписка не содержит поддерживаемых профилей")
	}
	return profiles, nil
}

func parseProfile(raw string) (profile, map[string]any, error) {
	if strings.HasPrefix(raw, "[Interface]") {
		return parseWireGuardINI(raw)
	}
	if strings.HasPrefix(raw, "{") {
		return parseJSONOutbound([]byte(raw))
	}
	scheme, body, ok := strings.Cut(raw, "://")
	if !ok || len(raw) > 8192 {
		return profile{}, nil, errors.New("вставьте ключ или HTTPS-ссылку подписки")
	}
	var server, name, transport string
	var port int
	out := map[string]any{"type": scheme, "tag": "proxy"}
	tls := map[string]any{}
	params := make(url.Values)
	switch scheme {
	case "socks", "socks5", "http", "https", "hysteria2", "hy2", "tuic", "wireguard":
		return parseExtraURI(raw, scheme)
	case "vmess":
		decoded, err := decodeBase64(body)
		if err != nil {
			return profile{}, nil, err
		}
		var fields map[string]any
		if json.Unmarshal(decoded, &fields) != nil {
			return profile{}, nil, errors.New("некорректный ключ VMess")
		}
		str := func(key string) string {
			value, ok := fields[key]
			if !ok || value == nil {
				return ""
			}
			return fmt.Sprint(value)
		}
		server, name, transport = str("add"), str("ps"), str("net")
		port, _ = strconv.Atoi(str("port"))
		out["uuid"] = str("id")
		out["security"] = "auto"
		if aid, _ := strconv.Atoi(str("aid")); aid > 0 {
			out["alter_id"] = aid
		}
		params.Set("host", str("host"))
		params.Set("path", str("path"))
		params.Set("serviceName", str("path"))
		if str("tls") == "tls" {
			tls["enabled"] = true
			tls["server_name"] = str("sni")
		}
	case "vless", "trojan", "ss":
		if scheme == "ss" && !strings.Contains(strings.SplitN(body, "#", 2)[0], "@") {
			encoded, fragment, _ := strings.Cut(body, "#")
			decoded, err := decodeBase64(encoded)
			if err != nil {
				return profile{}, nil, err
			}
			credentials, endpoint, ok := strings.Cut(string(decoded), "@")
			if !ok {
				return profile{}, nil, errors.New("некорректный ключ Shadowsocks")
			}
			body = url.User(credentials).String() + "@" + endpoint
			if fragment != "" {
				body += "#" + fragment
			}
		}
		u, err := url.Parse(scheme + "://" + body)
		if err != nil || u.User == nil {
			return profile{}, nil, errors.New("некорректный адрес или ключ")
		}
		server, name, params = u.Hostname(), u.Fragment, u.Query()
		port, _ = strconv.Atoi(u.Port())
		transport = params.Get("type")
		if scheme == "ss" {
			out["type"] = "shadowsocks"
			if params.Get("plugin") != "" {
				return profile{}, nil, errors.New("плагин Shadowsocks из ключа не поддерживается")
			}
			method := u.User.Username()
			password, present := u.User.Password()
			if !present {
				if decoded, err := decodeBase64(method); err == nil {
					method = string(decoded)
				}
				method, password, present = strings.Cut(method, ":")
			}
			if !present || method == "" || password == "" {
				return profile{}, nil, errors.New("некорректный пароль Shadowsocks")
			}
			out["method"], out["password"] = method, password
		} else {
			if scheme == "vless" {
				out["uuid"] = u.User.Username()
				if flow := params.Get("flow"); flow != "" {
					out["flow"] = flow
				}
			} else {
				out["password"] = u.User.Username()
			}
			security := params.Get("security")
			if security == "tls" || security == "reality" || (scheme == "trojan" && security == "") {
				tls["enabled"] = true
				tls["server_name"] = params.Get("sni")
				if fp := params.Get("fp"); fp != "" || security == "reality" {
					if fp == "" {
						fp = "chrome"
					}
					tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
				}
				if security == "reality" {
					tls["reality"] = map[string]any{"enabled": true, "public_key": params.Get("pbk"), "short_id": params.Get("sid")}
				}
			} else if security != "" && security != "none" {
				return profile{}, nil, errors.New("неподдерживаемый режим TLS")
			}
		}
	default:
		return profile{}, nil, errors.New("формат ключа не поддерживается")
	}
	if !validServer(server) || port < 1 || port > 65535 {
		return profile{}, nil, errors.New("в ключе отсутствует корректный сервер или порт")
	}
	if (scheme == "vless" || scheme == "vmess") && out["uuid"] == "" || scheme == "trojan" && out["password"] == "" {
		return profile{}, nil, errors.New("в ключе отсутствуют данные авторизации")
	}
	out["server"], out["server_port"] = server, port
	if tls["enabled"] == true {
		if tls["server_name"] == "" {
			tls["server_name"] = server
		}
		if alpn := params.Get("alpn"); alpn != "" {
			tls["alpn"] = strings.Split(alpn, ",")
		}
		out["tls"] = tls
	}
	switch transport {
	case "", "tcp", "raw":
	case "ws":
		path := params.Get("path")
		if path == "" {
			path = "/"
		}
		ws := map[string]any{"type": "ws", "path": path}
		if host := params.Get("host"); host != "" {
			ws["headers"] = map[string]string{"Host": host}
		}
		out["transport"] = ws
	case "grpc":
		out["transport"] = map[string]any{"type": "grpc", "service_name": params.Get("serviceName")}
	case "httpupgrade":
		out["transport"] = map[string]any{"type": transport, "host": params.Get("host"), "path": params.Get("path")}
	default:
		return profile{}, nil, errors.New("транспорт ключа не поддерживается: " + transport)
	}
	return finishedProfile(raw, name, scheme, server, port), out, nil
}

func finishedProfile(raw, name, scheme, server string, port int) profile {
	endpoint := net.JoinHostPort(server, strconv.Itoa(port))
	if name == "" {
		name = endpoint
	}
	hash := sha256.Sum256([]byte(raw))
	return profile{ID: hex.EncodeToString(hash[:12]), Name: name, Scheme: scheme, Endpoint: endpoint, Raw: raw}
}

func hasVPNTargets(rules routing) bool {
	if rules.Mode != "selected" || len(rules.Apps) != 0 || rules.AIProxy || rules.TwitchProxy || rules.RobloxProxy || rules.RuTrackerProxy {
		return true
	}
	for _, route := range rules.DomainRoutes {
		if route == "vpn" {
			return true
		}
	}
	return false
}

func vpnConfig(p profile, rules routing) ([]byte, error) {
	if err := validateRouting(rules); err != nil {
		return nil, err
	}
	if !hasVPNTargets(rules) {
		return nil, errors.New("выберите приложение или правило сайта для VPN во вкладке «Маршруты»")
	}
	_, proxy, err := parseProfile(p.Raw)
	if err != nil {
		return nil, err
	}
	var list []map[string]any
	if proxy["type"] == "socks" || proxy["type"] == "http" {
		list = append(list, map[string]any{"inbound": "tun", "process_name": []string{"Happ.exe", "happ.exe", "xray.exe", "v2ray.exe", "v2rayN.exe", "Hiddify.exe", "nekobox.exe", "nekoray.exe", "Cloudflare WARP.exe", "warp-svc.exe"}, "action": "route", "outbound": "direct"})
	}
	list = append(list,
		map[string]any{"inbound": "local-proxy", "action": "route", "outbound": "proxy"},
		map[string]any{"ip_is_private": true, "action": "route", "outbound": "direct"},
	)
	final := "proxy"
	if rules.Mode == "all" && rules.ZapretDirect {
		list = append(list, map[string]any{"process_name": []string{"Discord.exe", "DiscordCanary.exe", "DiscordPTB.exe", "winws.exe", "winws2.exe"}, "action": "route", "outbound": "direct"})
	}
	if rules.Mode == "all" && rules.TelegramDirect {
		list = append(list, map[string]any{"process_name": []string{"Telegram.exe", "TgWsProxy_windows.exe"}, "action": "route", "outbound": "direct"})
	}
	if rules.Mode == "all" && rules.ZapretDirect || rules.DirectRU || rules.AIProxy || rules.TwitchProxy || rules.RobloxProxy || rules.RuTrackerProxy || len(rules.DomainRoutes) != 0 {
		list = append(list,
			map[string]any{"inbound": "tun", "port": []int{80, 443}, "action": "sniff", "sniffer": []string{"tls", "http", "quic"}, "timeout": "250ms"},
		)
	}
	domainRoute := func(domains []string, out string) {
		list = append(list, map[string]any{"domain_suffix": domains, "action": "route", "outbound": out})
	}
	if rules.TwitchProxy {
		list = append(list, map[string]any{"domain": []string{"usher.ttvnw.net", "gql.twitch.tv"}, "action": "route", "outbound": "proxy"})
		domainRoute([]string{"twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "twitchsvc.net"}, "direct")
	}
	if rules.RobloxProxy {
		list = append(list, map[string]any{"domain": []string{robloxThumbHost, robloxImageHost}, "action": "route", "outbound": "proxy"})
	}
	if rules.RuTrackerProxy {
		domainRoute([]string{ruTrackerHost}, "proxy")
	}
	domains := make([]string, 0, len(rules.DomainRoutes))
	for domain := range rules.DomainRoutes {
		domains = append(domains, domain)
	}
	sort.Slice(domains, func(i, j int) bool {
		if len(domains[i]) != len(domains[j]) {
			return len(domains[i]) > len(domains[j])
		}
		return domains[i] < domains[j]
	})
	for _, domain := range domains {
		out := rules.DomainRoutes[domain]
		if out == "vpn" {
			out = "proxy"
		}
		domainRoute([]string{domain}, out)
	}
	if rules.Mode == "all" && rules.ZapretDirect {
		domainRoute([]string{"youtube.com", "youtube-nocookie.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtubei.googleapis.com", "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"}, "direct")
	}
	if rules.DirectRU {
		domainRoute([]string{".ru", ".xn--p1ai"}, "direct")
	}
	if rules.AIProxy {
		domainRoute(aiDomains, "proxy")
	}
	for _, target := range []string{"direct", "proxy"} {
		var apps []string
		for _, app := range rules.Apps {
			route := rules.AppRoutes[app]
			if target == "proxy" && route == "vpn" || target == "direct" && (route == "direct" || route == "zapret") {
				apps = append(apps, app)
			}
		}
		list = append(list, processRoutes(apps, target)...)
	}
	if rules.AutoGames || rules.GamesDirect {
		list = append(list, map[string]any{"process_name": []string{"steam.exe", "steamwebhelper.exe", "cs2.exe"}, "action": "route", "outbound": "direct"})
	}
	if rules.Mode != "all" {
		out := "direct"
		if rules.Mode == "selected" {
			final, out = "direct", "proxy"
		}
		var apps []string
		for _, app := range rules.Apps {
			if slices.Contains(rules.DisabledApps, app) || rules.AppRoutes[app] != "" {
				continue
			}
			apps = append(apps, app)
		}
		list = append(list, processRoutes(apps, out)...)
	}
	config := map[string]any{
		"log": map[string]string{"level": "warn"},
		"inbounds": []map[string]any{
			{"type": "tun", "tag": "tun", "interface_name": "UniNet", "address": []string{"172.28.87.1/30", "fd00:554e:494e:4554::1/126"}, "auto_route": true, "dns_mode": "disabled", "stack": "system"},
			{"type": "mixed", "tag": "local-proxy", "listen": "127.0.0.1", "listen_port": 17891},
		},
		"outbounds": []map[string]any{proxy, {"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"auto_detect_interface": true, "rules": list, "final": final},
	}
	if proxy["type"] == "wireguard" {
		config["endpoints"] = []map[string]any{proxy}
		config["outbounds"] = []map[string]any{{"type": "direct", "tag": "direct"}}
	}
	return json.MarshalIndent(config, "", "  ")
}

func processRoutes(apps []string, outbound string) []map[string]any {
	var names, paths []string
	for _, app := range apps {
		if filepath.IsAbs(app) {
			paths = append(paths, app)
		} else {
			names = append(names, app)
		}
	}
	var rules []map[string]any
	if len(names) != 0 {
		rules = append(rules, map[string]any{"process_name": names, "action": "route", "outbound": outbound})
	}
	if len(paths) != 0 {
		rules = append(rules, map[string]any{"process_path": paths, "action": "route", "outbound": outbound})
	}
	return rules
}
