package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestVPNConfiguration(t *testing.T) {
	vmess := base64.RawStdEncoding.EncodeToString([]byte(`{"add":"example.org","port":"443","id":"a7f84024-46d9-46cf-ad53-46a6bb44ca9a","net":"ws","path":"/socket","tls":"tls","ps":"Test"}`))
	credentials := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:test"))
	keys := map[string]string{
		"vless":     "vless://a7f84024-46d9-46cf-ad53-46a6bb44ca9a@example.org:443?security=tls&type=grpc&serviceName=test",
		"vmess":     "vmess://" + vmess,
		"ss":        "ss://" + credentials + "@example.org:443#Test",
		"trojan":    "trojan://test@example.org:443?security=tls#Test",
		"socks":     "socks://user:secret@example.org:443#Test",
		"http":      "http://user:secret@example.org:443#Test",
		"hysteria2": "hy2://secret@example.org:443?mport=443,8443-8445&obfs=salamander&obfs-password=sample&sni=example.org#Test",
		"tuic":      "tuic://a7f84024-46d9-46cf-ad53-46a6bb44ca9a:secret@example.org:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3#Test",
	}
	for scheme, key := range keys {
		t.Run(scheme, func(t *testing.T) {
			p, _, err := parseProfile(key)
			if err != nil || p.Scheme != scheme || p.Endpoint != "example.org:443" {
				t.Fatalf("unexpected profile %v: %v", p.Scheme, err)
			}
			data, err := vpnConfig(p, routing{Mode: "selected", Apps: []string{`C:\Apps\Firefox\firefox.exe`, "Cursor.exe"}})
			if err != nil {
				t.Fatal(err)
			}
			if bin := os.Getenv("UNINET_TEST_SING_BOX"); bin != "" {
				path := filepath.Join(t.TempDir(), "config.json")
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				if output, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
					t.Fatalf("sing-box rejected configuration: %v\n%s", err, output)
				}
			}
		})
	}
}

func TestProfileHTTPSLatencyRoutes(t *testing.T) {
	bin := os.Getenv("UNINET_TEST_SING_BOX")
	if bin == "" {
		t.Skip("set UNINET_TEST_SING_BOX for the HTTPS latency test")
	}
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(45 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unavailable.Close()
	_, rejected, err := parseProfile(unavailable.URL)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	data, err := profileProbeConfig([]map[string]any{{"type": "direct"}, rejected}, port, "test-password")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "probe.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	proc, err := startWorker(ctx, dir, bin, filepath.Join(dir, "probe.log"), "run", "-c", path)
	if err != nil {
		t.Fatal(err)
	}
	defer proc.close()
	if err := waitPort(ctx, proc, address, 4*time.Second); err != nil {
		log, _ := os.ReadFile(filepath.Join(dir, "probe.log"))
		t.Fatalf("probe did not start: %v\n%s", err, log)
	}
	for _, user := range []string{"1", "2"} {
		proxy := &url.URL{Scheme: "http", Host: address, User: url.UserPassword(user, "test-password")}
		transport := target.Client().Transport.(*http.Transport).Clone()
		transport.Proxy = http.ProxyURL(proxy)
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		delay := profileRequestLatency(ctx, client, target.URL)
		transport.CloseIdleConnections()
		if user == "1" && delay < 45 || user == "2" && delay != -1 {
			t.Errorf("route %s returned unexpected delay: %d", user, delay)
		}
	}
}

func TestSingBoxJSONAndWireGuard(t *testing.T) {
	wireKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	peerSecret := make([]byte, 32)
	peerSecret[0] = 7
	peerKey := base64.StdEncoding.EncodeToString(peerSecret)
	variants := []string{
		`{"outbounds":[{"type":"vless","tag":"Example","server":"example.org","server_port":443,"uuid":"a7f84024-46d9-46cf-ad53-46a6bb44ca9a","tls":{"enabled":true,"server_name":"example.org"}}]}`,
		"[Interface]\nPrivateKey = " + wireKey + "\nAddress = 10.14.0.2/32\n[Peer]\nPublicKey = " + peerKey + "\nEndpoint = 192.0.2.2:51820\nAllowedIPs = 0.0.0.0/0",
	}
	for i, value := range variants {
		p, err := loadProfiles(value)
		if err != nil || len(p) != 1 {
			t.Fatalf("config %d: %v", i, err)
		}
		config, err := vpnConfig(p[0], routing{Mode: "all"})
		if err != nil {
			t.Fatal(err)
		}
		if bin := os.Getenv("UNINET_TEST_SING_BOX"); bin != "" {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, config, 0600); err != nil {
				t.Fatal(err)
			}
			if output, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
				t.Fatalf("sing-box rejected config %d: %v\n%s", i, err, output)
			}
		}
	}
	for _, raw := range []string{
		`{"type":"http","server":"example.org","server_port":80,"detour":"unexpected"}`,
		`{"type":"http","server":"example.org","server_port":65536}`,
		`{"type":"http","server":"example.org","server_port":443,"tls":{"enabled":true,"certificate_path":"C:/private.pem"}}`,
	} {
		if _, err := loadProfiles(raw); err == nil {
			t.Fatal("accepted unsupported JSON options")
		}
	}
}

func TestExternalProxyTransport(t *testing.T) {
	bin := os.Getenv("UNINET_TEST_SING_BOX")
	if bin == "" {
		t.Skip("set UNINET_TEST_SING_BOX to run an actual local proxy exchange")
	}
	target := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		target <- r.Host
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	p, _, err := parseProfile(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	data, err := vpnConfig(p, routing{Mode: "all"})
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	config["inbounds"] = []map[string]any{{"type": "mixed", "tag": "local-proxy", "listen": "127.0.0.1", "listen_port": port}}
	data, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	proc, err := startWorker(ctx, dir, bin, "", "run", "-c", path)
	if err != nil {
		t.Fatal(err)
	}
	defer proc.close()
	if err := waitPort(ctx, proc, address, 4*time.Second); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT 192.0.2.7:443 HTTP/1.1\r\nHost: 192.0.2.7:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("external HTTP proxy failed: %q %v", line, err)
	}
	select {
	case value := <-target:
		if value != "192.0.2.7:443" {
			t.Fatalf("unexpected proxy target %q", value)
		}
	case <-ctx.Done():
		t.Fatal("the external proxy did not receive CONNECT")
	}
}

func TestOfficialTelegramRelease(t *testing.T) {
	bin := os.Getenv("UNINET_TEST_TELEGRAM")
	if bin == "" {
		t.Skip("set UNINET_TEST_TELEGRAM to the official Windows executable")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := newEngine(ctx, t.TempDir())
	defer e.close()
	e.prefs.Versions["telegram"] = "vtest"
	dir := e.componentDir("telegram", "vtest")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.Create(filepath.Join(dir, sources["telegram"].file))
	if err != nil {
		t.Fatal(err)
	}
	_, copyErr := io.Copy(dst, src)
	closeErr := dst.Close()
	if copyErr != nil || closeErr != nil {
		t.Fatalf("copy Telegram executable: %v %v", copyErr, closeErr)
	}
	if portOpen(ctx, "127.0.0.1:1443") {
		t.Skip("port 1443 is already in use")
	}
	info, err := e.handle(request{Action: "toggle", Module: "telegram", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if !info.Modules["telegram"] || info.TelegramLink == "" {
		t.Fatal("running proxy or Telegram link missing")
	}
	if _, err := e.handle(request{Action: "toggle", Module: "telegram", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if portOpen(ctx, "127.0.0.1:1443") {
		t.Fatal("proxy still listening after stop")
	}
}

func TestOfficialDNSAI(t *testing.T) {
	if os.Getenv("UNINET_TEST_DNS_AI") == "" {
		t.Skip("set UNINET_TEST_DNS_AI to test the provider without touching network settings")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	query := new(dns.Msg).SetQuestion("chatgpt.com.", dns.TypeA)
	answer, err := exchangeDoH(ctx, query)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Rcode != dns.RcodeSuccess || len(answer.Answer) == 0 {
		t.Fatal("provider did not return an address")
	}
}

func TestOfficialZapretStrategies(t *testing.T) {
	dir := os.Getenv("UNINET_TEST_ZAPRET")
	if dir == "" {
		t.Skip("set UNINET_TEST_ZAPRET to a Flowseal release directory")
	}
	candidates := strategies(dir)
	if len(candidates) == 0 {
		t.Fatal("official release contains no strategies")
	}
	for _, candidate := range candidates {
		t.Run(candidate, func(t *testing.T) {
			executable, _, err := zapretCommand(dir, filepath.Join(dir, "lists"), candidate, zapretSettings{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(dir, "bin", executable)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
