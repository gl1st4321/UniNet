package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestZapretSettingsFilesAndPorts(t *testing.T) {
	dir := t.TempDir()
	lists := filepath.Join(dir, "lists")
	if err := os.Mkdir(lists, 0700); err != nil {
		t.Fatal(err)
	}
	seed := map[string]string{
		filepath.Join(lists, "list-general.txt"):     "original.example\n",
		filepath.Join(lists, "ipset-all.txt"):        ipsetNone,
		filepath.Join(lists, "ipset-all.txt.backup"): "192.0.2.0/24\n",
		filepath.Join(dir, "general.bat"):            `start "zapret" /min "%BIN%winws.exe" --wf-tcp=443,%GameFilterTCP% --wf-udp=443,%GameFilterUDP% --hostlist="%LISTS%list-general.txt"`,
	}
	for path, text := range seed {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	options := zapretSettings{
		zapretOptions: zapretOptions{Game: "udp", IPSet: "loaded"},
		Overrides:     map[string]string{"list-general.txt": "edited.example\n"},
	}
	for _, mode := range []string{"loaded", "none", "any"} {
		options.IPSet = mode
		effective, err := prepareZapretLists(dir, options)
		if err != nil {
			t.Fatal(err)
		}
		read := func(name string) string {
			text, err := os.ReadFile(filepath.Join(effective, name))
			if err != nil {
				t.Fatal(err)
			}
			return string(text)
		}
		expected := map[string]string{"loaded": "192.0.2.0/24\n", "none": ipsetNone, "any": ""}
		if actual := read("ipset-all.txt"); actual != expected[mode] {
			t.Fatalf("wrong IPSet for %s: %q", mode, actual)
		}
		if actual := read("list-general.txt"); actual != options.Overrides["list-general.txt"] {
			t.Fatalf("overridden list not copied: %q", actual)
		}
		executable, args, err := zapretCommand(dir, effective, "general.bat", options)
		if err != nil {
			t.Fatal(err)
		}
		if executable != "winws.exe" {
			t.Fatalf("wrong legacy executable: %q", executable)
		}
		if !slices.Contains(args, "--wf-tcp=443,12") || !slices.Contains(args, "--wf-udp=443,1024-65535") {
			t.Fatalf("wrong Game Filter ports: %s", strings.Join(args, " "))
		}
	}
	options.Overrides["list-general-user.txt"] = "my-domain.example\n"
	for _, enabled := range []bool{true, false} {
		options.RuTracker = enabled
		options.SpotifyCovers = enabled
		effective, err := prepareZapretLists(dir, options)
		if err != nil {
			t.Fatal(err)
		}
		text, err := os.ReadFile(filepath.Join(effective, "list-general-user.txt"))
		if err != nil || strings.Contains(string(text), ruTrackerHost) != enabled ||
			strings.Contains(string(text), spotifyCoverHost) != enabled || !strings.Contains(string(text), "my-domain.example") {
			t.Fatalf("incorrect managed list for enabled=%v: %q, %v", enabled, text, err)
		}
	}
	options.SpotifyCovers = true
	options.Overrides["list-general-user.txt"] = "I.SCDN.CO\r\n"
	effective, err := prepareZapretLists(dir, options)
	if err != nil {
		t.Fatal(err)
	}
	userList, err := os.ReadFile(filepath.Join(effective, "list-general-user.txt"))
	if err != nil || string(userList) != options.Overrides["list-general-user.txt"] {
		t.Fatalf("existing Spotify entry was changed: %q, %v", userList, err)
	}
	original, err := os.ReadFile(filepath.Join(lists, "list-general.txt"))
	if err != nil || string(original) != seed[filepath.Join(lists, "list-general.txt")] {
		t.Fatalf("the downloaded list was altered: %v", err)
	}
}

func TestZapret2CommandKeepsStrategyBlocks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "with spaces")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	strategy := `start "zapret" /min "%BIN%winws2.exe" --wf-tcp-out=443,%GameFilterTCP% %YoutubeWSOptions% ^

--lua-init=@"%LUA%base.lua" ^
%YoutubeWSProfile% ^

--hostlist="%LISTS%list-general.txt"
exit /b
`
	service := `if not exist "%YoutubeWSFile%" set "YoutubeWSRequestedMode=test"
call :youtube_ws_mode test "--lua-desync=example" "--blob=example:0x00"
set "YoutubeWSOptions=--lua-init=@"..\lua\test.lua""
set "YoutubeWSProfile=--name=Example %YoutubeWSActions% --new"
`
	for file, content := range map[string]string{"general.bat": strategy, "service.bat": service} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	lists := filepath.Join(dir, "uninet-lists")
	executable, args, err := zapretCommand(dir, lists, "general.bat", zapretSettings{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"--wf-tcp-out=443,12", `--lua-init=@..\lua\test.lua`, "--blob=example:0x00",
		"--lua-init=@" + filepath.Join(dir, "lua", "base.lua"),
		"--name=Example", "--lua-desync=example", "--new",
		"--hostlist=" + filepath.Join(lists, "list-general.txt"),
	}
	if executable != "winws2.exe" || !slices.Equal(args, want) {
		t.Fatalf("got %q %q, want winws2.exe %q", executable, args, want)
	}
}

func TestZapretListsSkipUnchangedWrites(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "lists"), 0700); err != nil {
		t.Fatal(err)
	}
	settings := (zapretSettings{}).withDefaults()
	lists, err := prepareZapretLists(dir, settings)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(lists, "list-general-user.txt")
	stamp := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareZapretLists(dir, settings); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(stamp) {
		t.Fatalf("unchanged list was rewritten: %v", info.ModTime())
	}
}
