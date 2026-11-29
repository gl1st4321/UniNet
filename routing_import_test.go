package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
)

const testVPNKey = "vless://a7f84024-46d9-46cf-ad53-46a6bb44ca9a@example.org:443?security=tls"

func TestSubscriptionRedirects(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wrapper":
			w.Header().Set("Location", "happ://add/"+url.PathEscape("https://"+r.Host+"/subscription"))
			w.WriteHeader(http.StatusFound)
		case "/subscription":
			_, _ = w.Write([]byte(testVPNKey))
		case "/encrypted":
			w.Header().Set("Location", "happ://crypt5/opaque")
			w.WriteHeader(http.StatusFound)
		case "/encrypted-header":
			w.Header().Set("X-Relay-Crypt5-Provider", "provider")
			_, _ = w.Write([]byte(testVPNKey))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = subscriptionClient.CheckRedirect
	got, err := resolveSubscription(context.Background(), client, server.URL+"/wrapper")
	if err != nil || got != testVPNKey {
		t.Fatalf("expected a usable subscription, got %v", err)
	}
	if _, err := resolveSubscription(context.Background(), client, server.URL+"/encrypted"); !errors.Is(err, errEncryptedSubscription) {
		t.Fatalf("expected encrypted subscription guidance, got %v", err)
	}
	if _, err := resolveSubscription(context.Background(), client, server.URL+"/encrypted-header"); !errors.Is(err, errHappRelay) {
		t.Fatal("encrypted provider header not detected")
	}
}

func TestSubscriptionFallbackMetadataAndRefresh(t *testing.T) {
	var newer atomic.Bool
	var attempts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		switch r.UserAgent() {
		case "UniNet/0.1":
			_, _ = w.Write([]byte("<html>choose client</html>"))
			return
		case "sing-box":
			w.WriteHeader(http.StatusNotAcceptable)
			return
		case "v2rayN/6.60":
		default:
			t.Errorf("unexpected user agent %q", r.UserAgent())
		}
		w.Header().Set("profile-title", "base64:"+base64.StdEncoding.EncodeToString([]byte("Тестовая подписка")))
		w.Header().Set("subscription-userinfo", "upload=100; download=900; total=1200; expire=2000000000")
		w.Header().Set("profile-update-interval", "6")
		w.Header().Set("profile-web-page-url", "https://example.org/account")
		key := testVPNKey
		if newer.Load() {
			key = "vless://bcd84024-46d9-46cf-ad53-46a6bb44ca9a@next.example.org:443?security=tls"
		}
		_, _ = w.Write([]byte(key + "#Stable"))
	}))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = subscriptionClient.CheckRedirect
	address := server.URL + "/list?token=test-private-value"
	raw, meta, err := resolveSubscriptionDetails(context.Background(), client, address)
	if err != nil || meta == nil || meta.Name != "Тестовая подписка" || meta.UpdateHours != 6 || meta.Upload != 100 || meta.Download != 900 || meta.Total != 1200 || meta.Expire != 2000000000 || attempts.Load() != 3 {
		t.Fatalf("fallback or metadata failed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := newEngine(ctx, t.TempDir())
	defer e.close()
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.saveSubscription(address, raw, *meta); err != nil {
		t.Fatal(err)
	}
	original := e.prefs.Subscriptions[0]
	if err := e.importProfiles("socks://127.0.0.1:10808#Separate"); err != nil {
		t.Fatal(err)
	}
	disk, err := os.ReadFile(e.prefsPath())
	if err != nil || bytes.Contains(disk, []byte("test-private-value")) {
		t.Fatal("saved URL should be encrypted")
	}
	view := e.publish("")
	if len(view.Subscriptions[0].ProtectedURL) != 0 || view.Profiles[0].Raw != "" {
		t.Fatal("private data in UI state")
	}
	newer.Store(true)
	if err := e.refreshOneSubscription(original, client); err != nil {
		t.Fatal(err)
	}
	if len(e.prefs.Profiles) != 2 || e.activeProfile().Endpoint != "next.example.org:443" || e.prefs.Profiles[0].Name != "Separate" {
		t.Fatal("refresh disturbed other profiles or failed to preserve active selection")
	}
	if err := e.deleteSubscription(original.ID); err != nil {
		t.Fatal(err)
	}
	if len(e.prefs.Subscriptions) != 0 || len(e.prefs.Profiles) != 1 || e.activeProfile().Name != "Separate" {
		t.Fatal("delete affected unrelated profiles")
	}
}

func TestLocalProxyLoopGuard(t *testing.T) {
	p, _, err := parseProfile("socks://127.0.0.1:10808#Happ")
	if err != nil {
		t.Fatal(err)
	}
	data, err := vpnConfig(p, routing{Mode: "all"})
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Route struct {
			Rules []struct {
				Outbound string
				Names    []string `json:"process_name"`
			}
		}
	}
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	if len(config.Route.Rules) == 0 || config.Route.Rules[0].Outbound != "direct" {
		t.Fatal("loop guard must be the first routing rule")
	}
	for _, name := range []string{"Happ.exe", "xray.exe", "warp-svc.exe"} {
		if !slices.Contains(config.Route.Rules[0].Names, name) {
			t.Fatalf("missing bypass for %s", name)
		}
	}
}

func TestApplicationAndModuleRoutes(t *testing.T) {
	p, _, err := parseProfile(testVPNKey)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := vpnConfig(p, routing{Mode: "selected", Apps: []string{"Firefox.exe", "Steam.exe"}, DisabledApps: []string{"Steam.exe"}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(selected, []byte("Firefox.exe")) || bytes.Contains(selected, []byte("Steam.exe")) {
		t.Fatal("only enabled applications should have an explicit proxy rule")
	}
	full, err := vpnConfig(p, routing{Mode: "all", ZapretDirect: true, TelegramDirect: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range []string{"googlevideo.com", "discord.media", "TgWsProxy_windows.exe", "Telegram.exe"} {
		if !bytes.Contains(full, []byte(match)) {
			t.Fatalf("missing bypass for %s", match)
		}
	}
	if bin := os.Getenv("UNINET_TEST_SING_BOX"); bin != "" {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, full, 0600); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
			t.Fatalf("sing-box rejected bypass routes: %v\n%s", err, output)
		}
	}
}
