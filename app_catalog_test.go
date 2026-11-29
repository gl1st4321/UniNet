package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestRouteCatalog(t *testing.T) {
	index := make(applicationIndex)
	index.add(`C:\Apps\browser.exe`, "Browser")
	index.add(`c:\apps\BROWSER.EXE`, "Duplicate")
	index.add(`C:\Apps\not-a-program.txt`, "")
	index.add(`browser.exe`, "Relative")
	if list := index.sorted(); len(list) != 1 || list[0].Name != "Browser" {
		t.Fatalf("unexpected normalized index: %v", list)
	}

	catalog, err := (&App{}).ListRouteApplications()
	if err != nil {
		t.Fatal(err)
	}
	all := make(map[string]bool)
	for _, app := range catalog.All {
		key := strings.ToLower(app.Path)
		if all[key] || !filepath.IsAbs(app.Path) || !strings.EqualFold(filepath.Ext(app.Path), ".exe") {
			t.Fatalf("duplicate or invalid catalog entry: %q", app.Path)
		}
		all[key] = true
	}
	for _, app := range catalog.Open {
		if !all[strings.ToLower(app.Path)] {
			t.Fatalf("open app missing from the full catalog: %q", app.Path)
		}
	}
	t.Logf("Windows catalog: %d open, %d total", len(catalog.Open), len(catalog.All))
}
