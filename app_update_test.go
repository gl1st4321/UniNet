package main

import (
	"strings"
	"testing"
)

func TestAppUpdateAsset(t *testing.T) {
	asset := releaseAsset{
		Name:   "UniNet-Setup-0.1.20.exe",
		URL:    "https://github.com/gl1st4321/UniNet/releases/download/v0.1.20/UniNet-Setup-0.1.20.exe",
		Digest: "sha256:" + strings.Repeat("ab", 32),
	}
	for _, test := range []struct {
		name, current, tag string
		mutate             func(*releaseAsset)
		wantAsset, wantErr bool
	}{
		{name: "newer", current: "0.1.9", tag: "v0.1.20", wantAsset: true},
		{name: "installed", current: "0.1.20", tag: "v0.1.20"},
		{name: "downgrade", current: "0.2.0", tag: "v0.1.20"},
		{name: "prerelease", current: "0.1.18", tag: "v0.1.20-rc.1", wantErr: true},
		{name: "wrong location", current: "0.1.18", tag: "v0.1.20", mutate: func(a *releaseAsset) { a.URL += "?other" }, wantErr: true},
		{name: "missing checksum", current: "0.1.18", tag: "v0.1.20", mutate: func(a *releaseAsset) { a.Digest = "" }, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := asset
			if test.mutate != nil {
				test.mutate(&candidate)
			}
			got, err := appUpdateAsset(test.current, release{Tag: test.tag, Assets: []releaseAsset{candidate}})
			if (err != nil) != test.wantErr || (got == asset) != test.wantAsset {
				t.Fatalf("appUpdateAsset returned %v, %v", got, err)
			}
		})
	}
}
