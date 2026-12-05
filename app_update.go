package main

import (
	_ "embed"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/mod/semver"
	"golang.org/x/sys/windows"
)

//go:embed VERSION
var appVersionFile string

const appReleaseRepo = "gl1st4321/UniNet"

var appReleaseTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
var appVersion = strings.TrimSpace(appVersionFile)

type appUpdateInfo struct {
	Current string `json:"current"`
	Version string `json:"version,omitempty"`
}

func appUpdateAsset(current string, info release) (releaseAsset, error) {
	if !appReleaseTag.MatchString(info.Tag) || !semver.IsValid(info.Tag) {
		return releaseAsset{}, errors.New("не удалось прочитать версию релиза UniNet")
	}
	if semver.Compare(info.Tag, "v"+current) <= 0 {
		return releaseAsset{}, nil
	}
	name := "UniNet-Setup-" + strings.TrimPrefix(info.Tag, "v") + ".exe"
	url := "https://github.com/" + appReleaseRepo + "/releases/download/" + info.Tag + "/" + name
	for _, asset := range info.Assets {
		if asset.Name == name && asset.URL == url && strings.HasPrefix(asset.Digest, "sha256:") {
			digest, err := hex.DecodeString(strings.TrimPrefix(asset.Digest, "sha256:"))
			if err == nil && len(digest) == 32 {
				return asset, nil
			}
		}
	}
	return releaseAsset{}, errors.New("в релизе UniNet нет установщика с контрольной суммой SHA-256")
}

func (a *App) CheckAppUpdate() (appUpdateInfo, error) {
	result := appUpdateInfo{Current: appVersion}
	if a.quick == nil || !a.updateMu.TryLock() {
		return result, errors.New("проверка обновления уже выполняется или недоступна")
	}
	defer a.updateMu.Unlock()
	info, err := latest(a.ctx, source{repo: appReleaseRepo})
	if err != nil {
		return result, err
	}
	asset, err := appUpdateAsset(appVersion, info)
	if err != nil {
		return result, err
	}
	a.updateAsset = asset
	if asset.Name != "" {
		result.Version = strings.TrimPrefix(info.Tag, "v")
	}
	return result, nil
}

func (a *App) InstallAppUpdate() error {
	if a.quick == nil || !a.updateMu.TryLock() {
		return errors.New("обновление уже выполняется или недоступно")
	}
	defer a.updateMu.Unlock()
	asset := a.updateAsset
	if asset.Name == "" {
		return errors.New("сначала проверьте наличие обновления")
	}
	dir, err := os.MkdirTemp("", "UniNet-update-")
	if err != nil {
		return err
	}
	started := false
	defer func() {
		if !started {
			_ = os.RemoveAll(dir)
		}
	}()
	path := filepath.Join(dir, asset.Name)
	if err := download(a.ctx, asset.URL, strings.TrimPrefix(asset.Digest, "sha256:"), path); err != nil {
		return err
	}
	if err := a.ctx.Err(); err != nil {
		return err
	}
	executable, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	verb := windows.StringToUTF16Ptr("runas")
	if err := windows.ShellExecute(0, verb, executable, nil, nil, windows.SW_SHOWNORMAL); err != nil {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return errors.New("запуск установщика отменён")
		}
		return err
	}
	started = true
	a.updateAsset = releaseAsset{}
	a.trayExiting.Store(true)
	runtime.Quit(a.ctx)
	return nil
}
