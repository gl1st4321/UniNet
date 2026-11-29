package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
)

const warpWindowsGuide = "https://developers.cloudflare.com/warp-client/get-started/windows/"

func cloudflareFile(name string) string {
	root := os.Getenv("ProgramFiles")
	if root == "" {
		return ""
	}
	path := filepath.Join(root, "Cloudflare", "Cloudflare WARP", name)
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
		return path
	}
	return ""
}

func warpCommand(path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = filepath.Dir(path)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.WaitDelay = time.Second
	output, err := cmd.Output()
	return string(output), err
}

func warpState(output string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(strings.ToLower(line))
		line = strings.TrimSpace(strings.TrimPrefix(line, "status update:"))
		switch line {
		case "connected", "disconnected", "connecting", "disconnecting":
			return line
		}
	}
	return "unknown"
}

func (*App) WarpStatus() string {
	path := cloudflareFile("warp-cli.exe")
	if path == "" {
		if cloudflareFile("Cloudflare WARP.exe") != "" {
			return "external"
		}
		return "missing"
	}
	output, err := warpCommand(path, "status")
	if err != nil {
		return "external"
	}
	return warpState(output)
}

func (a *App) OpenWarp() error {
	path := cloudflareFile("Cloudflare WARP.exe")
	if path == "" {
		runtime.BrowserOpenURL(a.ctx, warpWindowsGuide)
		return nil
	}
	target, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, nil, target, nil, nil, windows.SW_SHOWNORMAL)
}

func (a *App) ToggleWarp(on bool) (string, error) {
	path := cloudflareFile("warp-cli.exe")
	if path == "" {
		return a.WarpStatus(), errors.New("откройте официальный клиент WARP")
	}
	action := "disconnect"
	if on {
		state, err := a.Call(request{Action: "state"})
		if err != nil {
			return "", err
		}
		if state.Modules["vpn"] || state.ExternalMode {
			return "", errors.New("отключите другой VPN перед подключением WARP")
		}
		if state.Modules["dns"] || state.Modules["cloudflare"] {
			return "", errors.New("отключите текущий DNS-модуль перед подключением WARP")
		}
		action = "connect"
	}
	if _, err := warpCommand(path, action); err != nil {
		return "", errors.New("WARP не принял команду. Проверьте настройку в официальном клиенте")
	}
	return a.WarpStatus(), nil
}
