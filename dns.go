package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const dohURL = "https://dns.dns-ai.ru/dns-query"
const dohAIBackup = "https://cf.dns-ai.ru/dns-query"
const dohAdGuard = "https://dns.adguard-dns.com/dns-query"
const dohMullvad = "https://adblock.dns.mullvad.net/dns-query"
const dohCloudflare = "https://cloudflare-dns.com/dns-query"
const dohQuad9 = "https://dns.quad9.net/dns-query"
const dnsLocal = "127.0.0.1:53"
const dnsPolicy = "UniNet DNS AI v1"

var aiDomains = []string{"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com",
	"claude.ai", "anthropic.com", "gemini.google.com", "generativelanguage.googleapis.com",
	"aistudio.google.com", "cursor.com", "cursor.sh", "grok.com"}

var dohClient = &http.Client{
	Timeout: 6 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second},
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
}

func testLocalDNS(ctx context.Context, domain string) bool {
	question := new(dns.Msg).SetQuestion(domain, dns.TypeA)
	client := dns.Client{Timeout: 7 * time.Second, Net: "tcp"}
	answer, _, err := client.ExchangeContext(ctx, question, dnsLocal)
	return err == nil && answer.Rcode == dns.RcodeSuccess && len(answer.Answer) > 0
}

type dnsSettings struct {
	Profile string   `json:"profile"`
	Domains []string `json:"domains"`
	Backup  bool     `json:"backup"`
}

type resolver struct {
	udp, tcp   *dns.Server
	client     *http.Client
	cloudflare bool
}

func exchangeDoH(ctx context.Context, message *dns.Msg) (*dns.Msg, error) {
	return exchangeDoHAt(ctx, dohClient, dohURL, message)
}

func exchangeDoHAt(ctx context.Context, client *http.Client, endpoint string, message *dns.Msg) (*dns.Msg, error) {
	data, err := message.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DNS-AI вернул HTTP %d", resp.StatusCode)
	}
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	var reply dns.Msg
	if err := reply.Unpack(answer); err != nil {
		return nil, err
	}
	if reply.Id != message.Id || !reply.Response {
		return nil, errors.New("некорректный ответ DNS-AI")
	}
	if len(reply.Question) != len(message.Question) {
		return nil, errors.New("ответ DoH содержит другой запрос")
	}
	for i, question := range reply.Question {
		expected := message.Question[i]
		if !strings.EqualFold(question.Name, expected.Name) || question.Qtype != expected.Qtype || question.Qclass != expected.Qclass {
			return nil, errors.New("ответ DoH содержит другой запрос")
		}
	}
	return &reply, nil
}

func normalizeDNSSettings(settings dnsSettings) (dnsSettings, error) {
	switch settings.Profile {
	case "ai", "adblock", "all":
	default:
		return dnsSettings{}, errors.New("неизвестный профиль DNS")
	}
	if len(settings.Domains) > 100 {
		return dnsSettings{}, errors.New("максимум 100 доменов DNS AI")
	}
	clean := make([]string, 0, len(settings.Domains))
	for _, domain := range settings.Domains {
		domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
		if len(domain) > 253 || !domainPattern.MatchString(domain) {
			return dnsSettings{}, fmt.Errorf("некорректный домен DNS: %s", domain)
		}
		if !slices.Contains(clean, domain) {
			clean = append(clean, domain)
		}
	}
	settings.Domains = clean
	return settings, nil
}

func (s dnsSettings) endpoints(isAI bool) []string {
	if s.Profile == "roblox" {
		return []string{dohCloudflare, dohQuad9}
	}
	if s.Profile == "cloudflare" {
		return []string{dohCloudflare}
	}
	primary, backup := dohURL, dohAIBackup
	if !isAI {
		switch s.Profile {
		case "adblock":
			primary, backup = dohAdGuard, dohMullvad
		case "all":
			primary, backup = dohCloudflare, dohQuad9
		default:
			return nil
		}
	}
	if s.Backup {
		return []string{primary, backup}
	}
	return []string{primary}
}

func isAIDomain(name string, domains []string) bool {
	for _, domain := range domains {
		if name == domain || strings.HasSuffix(name, "."+domain) {
			return true
		}
	}
	return false
}

func newBootstrapDoH(ctx context.Context, settings dnsSettings) *http.Client {
	pinned := map[string][]string{}
	endpoints := append(settings.endpoints(true), settings.endpoints(false)...)
	for _, endpoint := range endpoints {
		u, _ := url.Parse(endpoint)
		host := u.Hostname()
		if _, attempted := pinned[host]; attempted {
			continue
		}
		pinned[host] = nil
		resolveCtx, cancel := context.WithTimeout(ctx, 1250*time.Millisecond)
		addresses, _ := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
		cancel()
		for _, ip := range addresses {
			pinned[host] = append(pinned[host], ip.IP.String())
		}
	}
	transport := &http.Transport{MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			dialer := net.Dialer{Timeout: 1250 * time.Millisecond}
			for _, ip := range pinned[host] {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
				if err == nil {
					return conn, nil
				}
			}
			return nil, errors.New("адрес DoH недоступен")
		},
	}
	return &http.Client{Timeout: 3 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func exchangeDoHWithFallback(ctx context.Context, client *http.Client, endpoints []string, q *dns.Msg) (*dns.Msg, error) {
	var result error
	for _, endpoint := range endpoints {
		answer, err := exchangeDoHAt(ctx, client, endpoint, q)
		if err == nil && answer.Rcode != dns.RcodeServerFailure && answer.Rcode != dns.RcodeRefused {
			return answer, nil
		}
		if err != nil {
			result = err
		} else {
			result = errors.New("DoH-сервер отклонил запрос")
		}
	}
	if result == nil {
		result = errors.New("DoH не настроен для этого домена")
	}
	return nil, result
}

func startDNS(ctx, lifetime context.Context, root string, settings dnsSettings) (*resolver, error) {
	address := dnsLocal
	nameServer := "127.0.0.1"
	policy, markerName := dnsPolicy, "dns-policy"
	roblox := settings.Profile == "roblox"
	if roblox {
		address, nameServer = "127.0.0.2:53", "127.0.0.2"
		policy, markerName = robloxDNSPolicy, robloxDNSMarker
	}
	client := newBootstrapDoH(ctx, settings)
	running := false
	defer func() {
		if !running {
			client.CloseIdleConnections()
		}
	}()
	query := new(dns.Msg)
	query.SetQuestion("chatgpt.com.", dns.TypeA)
	ai := true
	if settings.Profile != "ai" {
		query.SetQuestion("example.com.", dns.TypeA)
		ai = false
	}
	if roblox {
		query.SetQuestion(robloxImageHost+".", dns.TypeA)
	}
	reply, err := exchangeDoHWithFallback(ctx, client, settings.endpoints(ai), query)
	if err != nil {
		return nil, err
	}
	if reply.Rcode != dns.RcodeSuccess || len(reply.Answer) == 0 {
		return nil, errors.New("DoH не разрешил проверочный домен " + query.Question[0].Name)
	}
	udp, err := net.ListenPacket("udp4", address)
	if err != nil {
		return nil, fmt.Errorf("локальный порт DNS занят: %w", err)
	}
	tcp, err := net.Listen("tcp4", address)
	if err != nil {
		udp.Close()
		return nil, err
	}
	slots := make(chan struct{}, 24)
	domains := append(slices.Clone(aiDomains), settings.Domains...)
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if len(q.Question) != 1 || q.Opcode != dns.OpcodeQuery {
			_ = w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeFormatError))
			return
		}
		name := strings.TrimSuffix(strings.ToLower(q.Question[0].Name), ".")
		if roblox && name != robloxThumbHost && name != robloxImageHost {
			_ = w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeRefused))
			return
		}
		endpoints := settings.endpoints(isAIDomain(name, domains))
		if len(endpoints) == 0 {
			_ = w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeRefused))
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			_ = w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeServerFailure))
			return
		}
		answer, err := exchangeDoHWithFallback(lifetime, client, endpoints, q)
		if err != nil {
			answer = new(dns.Msg).SetRcode(q, dns.RcodeServerFailure)
		}
		if w.LocalAddr().Network() == "udp" {
			size := 512
			if opt := q.IsEdns0(); opt != nil && opt.UDPSize() > 512 {
				size = int(opt.UDPSize())
			}
			answer.Truncate(size)
		}
		_ = w.WriteMsg(answer)
	})
	r := &resolver{
		udp:        &dns.Server{PacketConn: udp, Handler: handler},
		tcp:        &dns.Server{Listener: tcp, Handler: handler},
		client:     client,
		cloudflare: settings.Profile == "cloudflare",
	}
	go r.udp.ActivateAndServe()
	go r.tcp.ActivateAndServe()
	marker := filepath.Join(root, markerName)
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		r.close()
		return nil, err
	}
	namespaces := make([]string, 0, 2*len(domains))
	for _, domain := range domains {
		namespaces = append(namespaces, "'"+domain+"'", "'."+domain+"'")
	}
	if settings.Profile != "ai" {
		namespaces = []string{"'.'"}
	}
	if roblox {
		namespaces = []string{"'" + robloxThumbHost + "'", "'" + robloxImageHost + "'"}
	}
	if err := runPowerShell(ctx, "Add-DnsClientNrptRule -Namespace @("+strings.Join(namespaces, ",")+
		") -NameServers '"+nameServer+"' -DisplayName '"+policy+"' -Comment '"+policy+"'; Clear-DnsClientCache"); err != nil {
		_ = removeDNSPolicy(root, markerName, policy)
		r.close()
		return nil, err
	}
	running = true
	return r, nil
}

func (r *resolver) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = r.udp.ShutdownContext(ctx)
	_ = r.tcp.ShutdownContext(ctx)
	r.client.CloseIdleConnections()
}

func removeDNS(root string) error {
	return removeDNSPolicy(root, "dns-policy", dnsPolicy)
}

func removeDNSPolicy(root, markerName, policy string) error {
	marker := filepath.Join(root, markerName)
	if _, err := os.Stat(marker); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if err := runPowerShell(ctx, "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq '"+policy+
		"' } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }; Clear-DnsClientCache"); err != nil {
		return err
	}
	return os.Remove(marker)
}

func (e *engine) setDNSSettings(next dnsSettings) error {
	next, err := normalizeDNSSettings(next)
	if err != nil {
		return err
	}
	old := e.prefs.DNSSettings
	if old.Profile == next.Profile && old.Backup == next.Backup && slices.Equal(old.Domains, next.Domains) {
		return nil
	}
	running := e.resolver != nil && !e.resolver.cloudflare
	if running {
		if err := e.stopDNS(); err != nil {
			return err
		}
	}
	e.prefs.DNSSettings = &next
	restore := func(cause error) error {
		e.prefs.DNSSettings = old
		if running {
			if err := e.stopDNS(); err != nil {
				return errors.Join(cause, err)
			}
			return errors.Join(cause, e.toggle("dns", true))
		}
		return cause
	}
	if running {
		if err := e.toggle("dns", true); err != nil {
			return restore(err)
		}
	}
	if err := e.save(); err != nil {
		return restore(err)
	}
	return nil
}
