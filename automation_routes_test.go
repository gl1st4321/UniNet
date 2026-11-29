package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestAutopilotDetection(t *testing.T) {
	flags := autopilotSettings{Enabled: true, Zapret: true, Telegram: true, Games: true}
	routes := map[string]string{`C:\Apps\Firefox.exe`: "zapret"}
	for _, input := range []struct {
		path                    string
		zapret, telegram, games bool
	}{
		{`C:\Apps\Firefox.exe`, true, false, false},
		{`C:\Another\Firefox.exe`, false, false, false},
		{`C:\Games\cs2.exe`, false, false, true},
		{`C:\Apps\Telegram.exe`, false, true, false},
		{`C:\Apps\DiscordCanary.exe`, true, false, false},
	} {
		a, b, c := triggerDemand(flags, routes, []string{input.path})
		if a != input.zapret || b != input.telegram || c != input.games {
			t.Fatalf("unexpected detection for %s", input.path)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	paths, err := runningAppPaths(owner.User.Sid, map[string]bool{strings.ToLower(filepath.Base(exe)): true})
	if err != nil || len(paths) == 0 {
		t.Fatalf("current process not found for current Windows user: %v", err)
	}
}

func TestMatrixDomainsAndGamingRules(t *testing.T) {
	p, _, err := parseProfile(testVPNKey)
	if err != nil {
		t.Fatal(err)
	}
	data, err := vpnConfig(p, routing{
		Mode: "selected", Apps: []string{"Firefox.exe", "Spotify.exe"}, AppRoutes: map[string]string{"Firefox.exe": "zapret", "Spotify.exe": "vpn"},
		AutoGames: true, DirectRU: true, AIProxy: true, DomainRoutes: map[string]string{"auth.example.org": "vpn"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"Firefox.exe", "Spotify.exe", "steam.exe", ".xn--p1ai", "chatgpt.com", "auth.example.org"} {
		if !bytes.Contains(data, []byte(marker)) {
			t.Fatalf("missing route for %s", marker)
		}
	}
	if bin := os.Getenv("UNINET_TEST_SING_BOX"); bin != "" {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
			t.Fatalf("sing-box rejected new routes: %v\n%s", err, output)
		}
	}
}
