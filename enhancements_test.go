package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestCloudflareCountry(t *testing.T) {
	for body, want := range map[string]string{
		"ip=192.0.2.1\r\nloc=NL\r\n":   "NL",
		"colo=AMS\nloc=\nip=192.0.2.1": "",
		"loc=NLD":                      "",
	} {
		if got := traceCountry(body); got != want {
			t.Errorf("traceCountry(%q) = %q, want %q", body, got, want)
		}
	}
}

func TestTwitchPreset(t *testing.T) {
	profile, _, err := parseProfile("trojan://test@example.org:443?security=tls")
	if err != nil {
		t.Fatal(err)
	}
	data, err := vpnConfig(profile, routing{Mode: "selected", TwitchProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Route struct {
			Final string
			Rules []struct {
				Domain   []string
				Suffix   []string `json:"domain_suffix"`
				Outbound string
			}
		}
	}
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	api, cdn := -1, -1
	for i, rule := range config.Route.Rules {
		if rule.Outbound == "proxy" && slices.Equal(rule.Domain, []string{"usher.ttvnw.net", "gql.twitch.tv"}) {
			api = i
		}
		if rule.Outbound == "direct" && slices.Contains(rule.Suffix, "ttvnw.net") {
			cdn = i
		}
	}
	if api < 0 || cdn <= api || config.Route.Final != "direct" {
		t.Fatalf("unexpected Twitch route order api=%d cdn=%d final=%q", api, cdn, config.Route.Final)
	}
	if bin := os.Getenv("UNINET_TEST_SING_BOX"); bin != "" {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
			t.Fatalf("sing-box rejected Twitch config: %v\n%s", err, output)
		}
	}
}

func TestRobloxPreset(t *testing.T) {
	profile, _, err := parseProfile("trojan://test@example.org:443?security=tls")
	if err != nil {
		t.Fatal(err)
	}
	data, err := vpnConfig(profile, routing{Mode: "selected", RobloxProxy: true, RuTrackerProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Route struct {
			Final string
			Rules []struct {
				Domain, Sniffer []string
				Suffix          []string `json:"domain_suffix"`
				Outbound        string
			}
		}
	}
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	var sniffed, routed, tracker bool
	for _, rule := range config.Route.Rules {
		sniffed = sniffed || slices.Contains(rule.Sniffer, "quic")
		if rule.Outbound == "proxy" && slices.Equal(rule.Domain, []string{robloxThumbHost, robloxImageHost}) {
			routed = sniffed
		}
		if rule.Outbound == "proxy" && slices.Equal(rule.Suffix, []string{ruTrackerHost}) {
			tracker = sniffed
		}
	}
	if !routed || !tracker || config.Route.Final != "direct" {
		t.Fatal("site routes must follow sniffing, while unrelated traffic stays direct")
	}
	if bin := os.Getenv("UNINET_TEST_SING_BOX"); bin != "" {
		path := filepath.Join(t.TempDir(), "roblox.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
			t.Fatalf("sing-box rejected Roblox routing: %v\n%s", err, output)
		}
	}
}

type testRobloxTransport func(*http.Request) (*http.Response, error)

func (f testRobloxTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRobloxImageProbe(t *testing.T) {
	for _, host := range []string{robloxImageHost, "unrelated.example"} {
		var imageRequests int
		client := &http.Client{Transport: testRobloxTransport(func(r *http.Request) (*http.Response, error) {
			body := `{"data":[{"state":"Completed","imageUrl":"https://` + host + `/public.png"}]}`
			if r.URL.Hostname() != robloxThumbHost {
				imageRequests++
				body = "\x89PNG\r\n\x1a\n"
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		if _, ok := probeRobloxImage(context.Background(), client); ok != (host == robloxImageHost) {
			t.Fatalf("unexpected result for image host %s", host)
		}
		if host != robloxImageHost && imageRequests != 0 {
			t.Fatal("followed a preview URL outside the Roblox CDN")
		}
	}
}

func TestDNSProfilesAndFallback(t *testing.T) {
	settings, err := normalizeDNSSettings(dnsSettings{Profile: "adblock", Domains: []string{" Example.com. ", "example.com"}, Backup: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(settings.Domains, []string{"example.com"}) ||
		!slices.Equal(settings.endpoints(true), []string{dohURL, dohAIBackup}) ||
		!slices.Equal(settings.endpoints(false), []string{dohAdGuard, dohMullvad}) ||
		!isAIDomain("a.example.com", settings.Domains) || isAIDomain("fakeexample.com", settings.Domains) {
		t.Fatalf("incorrect DNS profile: %+v", settings)
	}
	if _, err := normalizeDNSSettings(dnsSettings{Profile: "ai", Domains: []string{"https://example.com"}}); err == nil {
		t.Fatal("accepted a URL as a DNS domain")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		var query dns.Msg
		if err := query.Unpack(data); err != nil {
			http.Error(w, "invalid query", http.StatusBadRequest)
			return
		}
		reply := new(dns.Msg).SetReply(&query)
		if r.URL.Path == "/primary" {
			reply.Question[0].Name = "wrong.example."
		}
		wire, _ := reply.Pack()
		_, _ = w.Write(wire)
	}))
	defer server.Close()
	query := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	endpoints := []string{server.URL + "/primary", server.URL + "/backup"}
	if _, err := exchangeDoHWithFallback(context.Background(), server.Client(), endpoints[:1], query); err == nil {
		t.Fatal("accepted a DNS answer to another question")
	}
	if _, err := exchangeDoHWithFallback(context.Background(), server.Client(), endpoints, query); err != nil {
		t.Fatal(err)
	}
}

func TestQuickStrategiesAndLegacyClassification(t *testing.T) {
	candidates := []string{"general.bat", "general (ALT).bat", "general (ALT2).bat", "general (ALT3).bat", "general (ALT4).bat", "general (ALT5).bat"}
	if got := quickStrategies(candidates, candidates[5]); len(got) != 5 || got[0] != candidates[5] || !slices.Contains(got, candidates[0]) {
		t.Fatalf("quick strategies: %v", got)
	}
	root := `C:\ProgramData\UniNet\data`
	if _, ok := classifyLegacy("own", `C:\ProgramData\UniNet\data\components\winws.exe`, root); ok {
		t.Fatal("included a UniNet binary")
	}
	if item, ok := classifyLegacy("old", `"C:\Tools\Old Zapret\winws.exe" --filter`, root); !ok || item.Shared || item.Path != `C:\Tools\Old Zapret\winws.exe` {
		t.Fatalf("old service: %+v, %v", item, ok)
	}
	if item, ok := classifyLegacy("shared", `\??\C:\Windows\System32\drivers\WinDivert64.sys`, root); !ok || !item.Shared {
		t.Fatalf("shared driver became removable: %+v, %v", item, ok)
	}
}

func TestGuidesHTML(t *testing.T) {
	html, err := (&App{}).GuidesHTML()
	if err != nil || !strings.Contains(html, "<h2 id=") || !strings.Contains(html, "Twitch 1080p") {
		t.Fatalf("guides not rendered: %v", err)
	}
}

func TestHappDecoderImport(t *testing.T) {
	const key = "trojan://test@example.org:443?security=tls"
	cipher := "happ://crypt5/example"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/activate", "/relay":
			if r.URL.Path == "/relay" {
				w.Header().Set("x-relay-crypt5-provider", "test-provider")
			}
			w.Header().Set("Location", cipher)
			w.WriteHeader(http.StatusFound)
		default:
			if r.UserAgent() == "UniNet/0.1" {
				_, _ = io.WriteString(w, "<html>Try compatible client</html>")
				return
			}
			_, _ = io.WriteString(w, key)
		}
	}))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var calls int
	decode := func(_ context.Context, link string) (string, error) {
		calls++
		if link != cipher {
			t.Fatalf("decoder received unexpected link: %q", link)
		}
		return server.URL + "/sub", nil
	}
	for _, source := range []string{cipher, server.URL + "/activate"} {
		value, meta, err := resolveWithDecoder(context.Background(), client, source, decode)
		if err != nil || value != key || meta == nil || meta.URL != server.URL+"/sub" {
			t.Fatalf("decoded import failed: %v / %v", meta != nil, err)
		}
	}
	if calls != 2 {
		t.Fatalf("hpwnr called %d times for two imports", calls)
	}
	if _, _, err := resolveWithDecoder(context.Background(), client, server.URL+"/relay", decode); err != errHappRelay {
		t.Fatalf("provider relay was accepted: %v", err)
	}
	if err := validateDecodedSubscription("https://example.org/sub#Name?InstallID=device"); err != errHappProvider {
		t.Fatalf("install-limited link was accepted: %v", err)
	}
}

func TestOfficialHappDecoder(t *testing.T) {
	path := os.Getenv("UNINET_TEST_HPWNR")
	if path == "" {
		t.Skip("set UNINET_TEST_HPWNR to the official Windows executable")
	}
	if !hasHpwnr(path) {
		t.Fatal("unexpected hpwnr executable digest")
	}
	const sample = "https://example.org/test-subscription"
	cipher, err := exec.Command(path, sample, "crypt5").Output()
	if err != nil {
		t.Fatal(err)
	}
	value, err := runHappDecoder(context.Background(), path, strings.TrimSpace(string(cipher)))
	if err != nil || value != sample {
		t.Fatalf("synthetic link round-trip failed: %v", err)
	}
}

func TestCancelStalledSubscription(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	app := &App{importID: "current-import", importStop: cancel}
	done := make(chan error, 1)
	stages := make(chan string, 1)
	go func() {
		_, _, err := resolveSubscriptionProgress(ctx, server.Client(), server.URL, nil, func(stage string) {
			stages <- stage
		})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("subscription request did not start")
	}
	if stage := <-stages; !strings.Contains(stage, "поставщика") {
		t.Fatalf("missing provider progress: %q", stage)
	}
	app.CancelImport("older-import")
	if ctx.Err() != nil {
		t.Fatal("canceling an older import stopped the current one")
	}
	app.CancelImport("current-import")
	select {
	case err := <-done:
		if err == nil || ctx.Err() != context.Canceled {
			t.Fatalf("stalled request after cancel: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel did not interrupt the stalled network request")
	}
}

func TestRouteApplicationIcon(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := base64.StdEncoding.DecodeString((&App{}).RouteApplicationIcon(exe))
	if err != nil {
		t.Fatal(err)
	}
	icon, err := png.Decode(bytes.NewReader(data))
	if err != nil || icon.Bounds().Dx() != 32 || icon.Bounds().Dy() != 32 {
		t.Fatalf("unable to read embedded Windows icon: %v", err)
	}
}

func TestCloudflareModes(t *testing.T) {
	settings := dnsSettings{Profile: "cloudflare"}
	for _, ai := range []bool{true, false} {
		if !slices.Equal(settings.endpoints(ai), []string{dohCloudflare}) {
			t.Fatalf("Cloudflare DNS should resolve every domain through Cloudflare")
		}
	}
	for output, want := range map[string]string{
		"Status update: Connected\r\n": "connected",
		"Status update: Disconnected":  "disconnected",
		"Reason: Not connected":        "unknown",
	} {
		if got := warpState(output); got != want {
			t.Errorf("warpState(%q) = %q, want %q", output, got, want)
		}
	}
}

func TestAmneziaXrayConfig(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	input := `{"inbounds":[{"port":8080}],"outbounds":[{"protocol":"vless",
	 "settings":{"vnext":[{"address":"example.org","port":443,"users":[{"id":"a7f84024-46d9-46cf-ad53-46a6bb44ca9a","encryption":"none","flow":"xtls-rprx-vision"}]}]},
	 "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"example.org","publicKey":"` + key + `","shortId":"aabb","fingerprint":"chrome"}}}]}`
	profiles, err := loadProfiles(input)
	if err != nil || len(profiles) != 1 || profiles[0].Endpoint != "example.org:443" {
		t.Fatalf("unexpected Amnezia profile: %v", err)
	}
	if strings.Contains(profiles[0].Raw, "8080") {
		t.Fatal("import copied a local XRay listener")
	}
	config, err := vpnConfig(profiles[0], routing{Mode: "all"})
	if err != nil {
		t.Fatal(err)
	}
	if bin := os.Getenv("UNINET_TEST_SING_BOX"); bin != "" {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, config, 0600); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
			t.Fatalf("sing-box rejected Amnezia config: %v\n%s", err, output)
		}
	}
}

func TestLocalProxyConfig(t *testing.T) {
	data, err := localProxyConfig("test-password")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"listen":"127.0.0.1"`, `"listen_port":10809`, `"type":"mixed"`, `"password":"test-password"`} {
		if !bytes.Contains(data, []byte(field)) {
			t.Fatalf("missing local proxy setting %s", field)
		}
	}
	if bin := os.Getenv("UNINET_TEST_SING_BOX"); bin != "" {
		path := filepath.Join(t.TempDir(), "proxy.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
			t.Fatalf("sing-box rejected the local proxy config: %v\n%s", err, output)
		}
	}
}

func TestLocalProxyAuthenticated(t *testing.T) {
	bin := os.Getenv("UNINET_TEST_SING_BOX")
	if bin == "" {
		t.Skip("set UNINET_TEST_SING_BOX for the local proxy integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if portOpen(ctx, localProxyAddress) {
		t.Skip("local proxy port is already occupied")
	}
	dir := t.TempDir()
	data, err := localProxyConfig("test-password")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "proxy.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	proc, err := startWorker(ctx, dir, bin, filepath.Join(dir, "proxy.log"), "run", "-c", path)
	if err != nil {
		t.Fatal(err)
	}
	defer proc.close()
	if err := waitPort(ctx, proc, localProxyAddress, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "local test")
	}))
	defer target.Close()
	for address, want := range map[string]int{
		"http://" + localProxyAddress:                      http.StatusProxyAuthRequired,
		"http://uninet:test-password@" + localProxyAddress: http.StatusOK,
	} {
		endpoint, _ := url.Parse(address)
		transport := &http.Transport{Proxy: http.ProxyURL(endpoint)}
		client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
		res, err := client.Get(target.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		transport.CloseIdleConnections()
		if res.StatusCode != want {
			t.Errorf("proxy returned %d, want %d", res.StatusCode, want)
		}
	}
}
