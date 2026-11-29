package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type autopilotSettings struct {
	Enabled  bool `json:"enabled"`
	Zapret   bool `json:"zapret"`
	Telegram bool `json:"telegram"`
	Games    bool `json:"games"`
}

type autopilotState struct {
	Settings      autopilotSettings `json:"settings"`
	Zapret        bool              `json:"zapret"`
	Telegram      bool              `json:"telegram"`
	Games         bool              `json:"games"`
	WaitingZapret bool              `json:"waitingZapret"`
}

type autopilotRuntime struct {
	user          *windows.SID
	owned         map[string]bool
	suppressed    map[string]bool
	retry         map[string]time.Time
	games         bool
	waitingZapret bool
}

func newAutopilot(root string) autopilotRuntime {
	owner, _ := os.ReadFile(filepath.Join(root, "owner"))
	sid, _ := windows.StringToSid(strings.TrimSpace(string(owner)))
	return autopilotRuntime{
		user: sid, owned: map[string]bool{}, suppressed: map[string]bool{}, retry: map[string]time.Time{},
	}
}

func (a autopilotSettings) gameRoutes() bool { return a.Enabled && a.Games }

func (e *engine) setAutopilot(next autopilotSettings) error {
	old := e.prefs.Autopilot
	if old != nil && *old == next {
		return nil
	}
	e.prefs.Autopilot = &next
	restore := func() { e.prefs.Autopilot = old }
	var err error
	if old != nil && old.gameRoutes() != next.gameRoutes() && e.procs["vpn"].running() {
		err = e.reconfigureVPN(restore)
	} else if err = e.save(); err != nil {
		restore()
	}
	if err != nil {
		return err
	}
	if !next.Enabled {
		e.applyTrigger("zapret", false)
		e.applyTrigger("telegram", false)
		e.auto.games, e.auto.waitingZapret = false, false
	}
	return nil
}

func (e *engine) automaticModules() {
	settings := *e.prefs.Autopilot
	if !settings.Enabled {
		return
	}
	if e.auto.user == nil {
		return
	}
	wanted := map[string]bool{
		"discord.exe": true, "discordcanary.exe": true, "discordptb.exe": true,
		"robloxplayerbeta.exe": true, "telegram.exe": true, "steam.exe": true, "cs2.exe": true,
	}
	for app, route := range e.prefs.Routing.AppRoutes {
		if route == "zapret" {
			wanted[strings.ToLower(filepath.Base(app))] = true
		}
	}
	paths, err := runningAppPaths(e.auto.user, wanted)
	if err != nil {
		return
	}
	zapret, telegram, games := triggerDemand(settings, e.prefs.Routing.AppRoutes, paths)
	e.auto.games = games && e.procs["vpn"].running()
	e.auto.waitingZapret = zapret && e.prefs.Strategy == "" && !e.procs["zapret"].running()
	e.applyTrigger("zapret", zapret)
	e.applyTrigger("telegram", telegram)
}

func triggerDemand(settings autopilotSettings, routes map[string]string, paths []string) (zapret, telegram, games bool) {
	if !settings.Enabled {
		return
	}
	for _, path := range paths {
		name := strings.ToLower(filepath.Base(path))
		zapret = zapret || settings.Zapret && (name == "discord.exe" || name == "discordcanary.exe" || name == "discordptb.exe" || name == "robloxplayerbeta.exe")
		telegram = telegram || settings.Telegram && name == "telegram.exe"
		games = games || settings.Games && (name == "steam.exe" || name == "cs2.exe")
		if settings.Zapret && !zapret {
			for app, route := range routes {
				if route == "zapret" && (strings.EqualFold(app, path) || strings.EqualFold(app, name)) {
					zapret = true
					break
				}
			}
		}
	}
	return
}

func (e *engine) applyTrigger(name string, wanted bool) {
	if !wanted {
		if e.auto.owned[name] {
			e.stopWorker(name)
		}
		delete(e.auto.owned, name)
		delete(e.auto.suppressed, name)
		delete(e.auto.retry, name)
		return
	}
	if e.auto.suppressed[name] || e.procs[name].running() || time.Now().Before(e.auto.retry[name]) {
		return
	}
	if name == "zapret" && e.prefs.Strategy == "" {
		return
	}
	e.publish("Запуск " + name + " по автопилоту")
	if err := e.toggle(name, true); err != nil {
		e.auto.retry[name] = time.Now().Add(30 * time.Second)
		return
	}
	e.auto.owned[name] = true
}

func runningAppPaths(owner *windows.SID, wanted map[string]bool) ([]string, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	var paths []string
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		name := windows.UTF16ToString(entry.ExeFile[:])
		if !wanted[strings.ToLower(name)] {
			continue
		}
		handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.ProcessID)
		if err != nil {
			continue
		}
		if path := ownedProcessPath(handle, owner, name); path != "" {
			paths = append(paths, path)
		}
		windows.CloseHandle(handle)
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return paths, nil
}

func ownedProcessPath(handle windows.Handle, owner *windows.SID, name string) string {
	var token windows.Token
	if err := windows.OpenProcessToken(handle, windows.TOKEN_QUERY, &token); err != nil {
		return ""
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || !user.User.Sid.Equals(owner) {
		return ""
	}
	buffer := make([]uint16, 1024)
	size := uint32(len(buffer))
	if windows.QueryFullProcessImageName(handle, 0, &buffer[0], &size) == nil && size > 0 {
		return windows.UTF16ToString(buffer[:size])
	}
	return name
}
