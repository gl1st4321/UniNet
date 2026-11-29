package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
		args, err := zapretArguments(dir, effective, "general.bat", options)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(args, "--wf-tcp=443,12") || !slices.Contains(args, "--wf-udp=443,1024-65535") {
			t.Fatalf("wrong Game Filter ports: %s", strings.Join(args, " "))
		}
	}
	options.Overrides["list-general-user.txt"] = "my-domain.example\n"
	for _, enabled := range []bool{true, false} {
		options.RuTracker = enabled
		effective, err := prepareZapretLists(dir, options)
		if err != nil {
			t.Fatal(err)
		}
		text, err := os.ReadFile(filepath.Join(effective, "list-general-user.txt"))
		if err != nil || strings.Contains(string(text), ruTrackerHost) != enabled || !strings.Contains(string(text), "my-domain.example") {
			t.Fatalf("incorrect managed RuTracker list for enabled=%v: %q, %v", enabled, text, err)
		}
	}
	original, err := os.ReadFile(filepath.Join(lists, "list-general.txt"))
	if err != nil || string(original) != seed[filepath.Join(lists, "list-general.txt")] {
		t.Fatalf("the downloaded list was altered: %v", err)
	}
}
