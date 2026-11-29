package main

import (
	"io/fs"
	"strings"
	"testing"
)

func TestQuickHotkeyBinding(t *testing.T) {
	binding, err := parseQuickBinding("alt + ctrl + shift + u")
	if err != nil || binding.label != defaultQuickHotkey || binding.key != 'U' || binding.mods != 7 {
		t.Fatalf("unexpected binding: %+v, %v", binding, err)
	}
	binding, err = parseQuickBinding("Win+F3")
	if err != nil || binding.key != 0x72 || binding.mods != 8 {
		t.Fatalf("unexpected function key: %+v, %v", binding, err)
	}
	for _, value := range []string{"Shift+A", "Ctrl+Ctrl+U", "Ctrl+", "Alt+F40"} {
		if _, err := parseQuickBinding(value); err == nil {
			t.Errorf("accepted invalid shortcut %q", value)
		}
	}
}

func TestQuickPanelHasSeparateIndex(t *testing.T) {
	assets, err := fs.Sub(embedded, "frontend")
	if err != nil {
		t.Fatal(err)
	}
	page, err := fs.ReadFile(quickAssets{assets}, "index.html")
	if err != nil || !strings.Contains(string(page), "quick.js") || strings.Contains(string(page), "/app.js") {
		t.Fatalf("quick panel index was not selected: %v", err)
	}
}
