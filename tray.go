package main

import (
	"context"
	"errors"
	"runtime"
	"time"

	"fyne.io/systray"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const trayRegistryKey = `Software\UniNet`
const closeToTray uint32 = 1
const startInTray uint32 = 2

type trayPreferences struct {
	HideOnClose bool `json:"hideOnClose"`
	StartHidden bool `json:"startHidden"`
}

func readTrayFlags() uint32 {
	key, err := registry.OpenKey(registry.CURRENT_USER, trayRegistryKey, registry.QUERY_VALUE)
	if err != nil {
		return closeToTray
	}
	defer key.Close()
	flags, _, err := key.GetIntegerValue("Tray")
	if err != nil {
		return closeToTray
	}
	return uint32(flags)
}

func (a *App) TrayPreferences() trayPreferences {
	flags := a.trayFlags.Load()
	return trayPreferences{HideOnClose: flags&closeToTray != 0, StartHidden: flags&startInTray != 0}
}

func (a *App) SetTrayPreferences(next trayPreferences) error {
	var flags uint32
	if next.HideOnClose {
		flags |= closeToTray
	}
	if next.StartHidden {
		flags |= startInTray
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, trayRegistryKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if err := key.SetDWordValue("Tray", flags); err != nil {
		return err
	}
	a.trayFlags.Store(flags)
	return nil
}

func (a *App) hideToTray(ctx context.Context) bool {
	if a.trayExiting.Load() || !a.trayReady.Load() || !a.TrayPreferences().HideOnClose {
		return false
	}
	wruntime.WindowHide(ctx)
	return true
}

func (a *App) showFromTray() {
	if a.trayReady.Load() && !a.trayExiting.Load() {
		wruntime.WindowShow(a.ctx)
		wruntime.WindowUnminimise(a.ctx)
	}
}

func (a *App) startTray(ctx context.Context) {
	a.trayOnce.Do(func() {
		if a.quick != nil {
			go a.quick.run()
		}
		icon, err := embedded.ReadFile("frontend/uninet.ico")
		if err != nil {
			if a.TrayPreferences().StartHidden {
				wruntime.WindowShow(ctx)
			}
			return
		}
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			systray.SetOnTapped(func() { go a.showFromTray() })
			systray.Run(func() {
				systray.SetIcon(icon)
				systray.SetTooltip("UniNet")
				a.trayReady.Store(true)
				a.trayMenu(ctx)
			}, func() { a.trayReady.Store(false) })
		}()
	})
}

func (a *App) shutdownTray(_ context.Context) {
	a.trayExiting.Store(true)
	if a.quick != nil {
		a.quick.close()
	}
	if a.trayReady.Load() {
		systray.Quit()
	}
}

func (a *App) trayMenu(ctx context.Context) {
	open := systray.AddMenuItem("Открыть UniNet", "")
	status := systray.AddMenuItem("Проверяем службу…", "")
	status.Disable()
	master := systray.AddMenuItem("Включить всё", "Переключить выбранный набор модулей")
	systray.AddSeparator()
	vpn := systray.AddMenuItemCheckbox("VPN UniNet", "", false)
	zapret := systray.AddMenuItemCheckbox("Zapret", "", false)
	tg := systray.AddMenuItemCheckbox("TG WS Proxy", "", false)
	dns := systray.AddMenuItemCheckbox("DNS AI", "", false)
	systray.AddSeparator()
	exit := systray.AddMenuItem("Выход", "Закрыть окно и значок UniNet")
	modules := map[string]*systray.MenuItem{"vpn": vpn, "zapret": zapret, "telegram": tg, "dns": dns}
	refresh := time.NewTicker(7 * time.Second)
	defer refresh.Stop()
	type update struct {
		state state
		err   error
	}
	updates := make(chan update, 1)
	var fetching bool
	var last state
	var actionErr error
	var lastLabel string
	var lastMasterOn, lastMasterEnabled bool
	checked := make(map[string]bool)
	enabled := make(map[string]bool)
	send := func(action request) {
		if fetching {
			return
		}
		fetching = true
		go func() {
			if action.Action != "tray-state" {
				_, err := a.Call(action)
				s, readErr := a.Call(request{Action: "tray-state"})
				updates <- update{s, errors.Join(err, readErr)}
			} else {
				s, err := a.Call(action)
				updates <- update{s, err}
			}
		}()
	}
	toggle := func(id string) { send(request{Action: "toggle", Module: id, Enabled: !last.Modules[id]}) }
	send(request{Action: "tray-state"})
	for {
		select {
		case <-ctx.Done():
			return
		case <-open.ClickedCh:
			a.showFromTray()
		case <-exit.ClickedCh:
			a.trayExiting.Store(true)
			wruntime.Quit(ctx)
			return
		case <-refresh.C:
			send(request{Action: "tray-state"})
		case <-vpn.ClickedCh:
			toggle("vpn")
		case <-zapret.ClickedCh:
			toggle("zapret")
		case <-tg.ClickedCh:
			toggle("telegram")
		case <-dns.ClickedCh:
			toggle("dns")
		case <-master.ClickedCh:
			send(request{Action: "master", Enabled: !masterIsOn(last)})
		case result := <-updates:
			fetching = false
			last, actionErr = result.state, result.err
			label := "Служба UniNet подключена"
			if last.Modules == nil {
				label = "Служба UniNet недоступна"
			} else if last.Busy != "" {
				label = last.Busy
			} else if actionErr != nil {
				label = "Операция не завершена · откройте UniNet"
			}
			first := lastLabel == ""
			if lastLabel != label {
				lastLabel = label
				status.SetTitle(label)
				systray.SetTooltip("UniNet · " + label)
			}
			if on := masterIsOn(last); first || on != lastMasterOn {
				lastMasterOn = on
				if on {
					master.SetTitle("Выключить всё")
				} else {
					master.SetTitle("Включить всё")
				}
			}
			masterEnabled := last.Modules != nil && last.Busy == ""
			if first || masterEnabled != lastMasterEnabled {
				lastMasterEnabled = masterEnabled
				setTrayEnabled(master, masterEnabled)
			}
			for id, item := range modules {
				if on := last.Modules[id]; first || on != checked[id] {
					checked[id] = on
					if on {
						item.Check()
					} else {
						item.Uncheck()
					}
				}
				if on := masterEnabled && (id != "vpn" || !last.ExternalMode); first || on != enabled[id] {
					enabled[id] = on
					setTrayEnabled(item, on)
				}
			}
		}
	}
}

func masterIsOn(s state) bool {
	if len(s.MasterModules) == 0 {
		return false
	}
	for _, id := range s.MasterModules {
		if !s.Modules[id] {
			return false
		}
	}
	return true
}

func setTrayEnabled(item *systray.MenuItem, enabled bool) {
	if enabled {
		item.Enable()
	} else {
		item.Disable()
	}
}

func (a *App) OpenDefenderSettings() error {
	verb, _ := windows.UTF16PtrFromString("open")
	target, _ := windows.UTF16PtrFromString("windowsdefender://threatsettings")
	if err := windows.ShellExecute(0, verb, target, nil, nil, windows.SW_SHOWNORMAL); err == nil {
		return nil
	}
	target, _ = windows.UTF16PtrFromString("ms-settings:windowsdefender")
	return windows.ShellExecute(0, verb, target, nil, nil, windows.SW_SHOWNORMAL)
}
