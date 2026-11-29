package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unsafe"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type routeApplication struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type routeCatalog struct {
	Open []routeApplication `json:"open"`
	All  []routeApplication `json:"all"`
}

type applicationIndex map[string]routeApplication

func (index applicationIndex) add(path, name string) {
	path = filepath.Clean(strings.Trim(strings.TrimSpace(path), "\""))
	if !filepath.IsAbs(path) || strings.HasPrefix(path, `\\`) || !exeName.MatchString(filepath.Base(path)) || len(path) > 300 {
		return
	}
	key := strings.ToLower(path)
	if _, exists := index[key]; exists {
		return
	}
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}
	index[key] = routeApplication{Name: name, Path: path}
}

func (index applicationIndex) sorted() []routeApplication {
	result := make([]routeApplication, 0, len(index))
	for _, app := range index {
		result = append(result, app)
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := strings.ToLower(result[i].Name), strings.ToLower(result[j].Name)
		if a == b {
			return strings.ToLower(result[i].Path) < strings.ToLower(result[j].Path)
		}
		return a < b
	})
	return result
}

func (*App) ListRouteApplications() (routeCatalog, error) {
	owner, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return routeCatalog{}, err
	}
	scan := windowAppScan{owner: owner.User.Sid, seen: make(map[uint32]bool), index: make(applicationIndex)}
	if err := windows.EnumWindows(collectRouteWindow, unsafe.Pointer(&scan)); err != nil {
		return routeCatalog{}, err
	}
	installed := make(applicationIndex)
	addStartMenuApps(installed)
	addRegisteredApps(installed)
	for id, app := range scan.index {
		if registered, ok := installed[id]; ok {
			scan.index[id] = registered
		} else {
			installed[id] = app
		}
	}
	return routeCatalog{Open: scan.index.sorted(), All: installed.sorted()}, nil
}

type windowAppScan struct {
	owner *windows.SID
	seen  map[uint32]bool
	index applicationIndex
}

var (
	catalogUser32          = windows.NewLazySystemDLL("user32.dll")
	catalogDwm             = windows.NewLazySystemDLL("dwmapi.dll")
	catalogVisible         = catalogUser32.NewProc("IsWindowVisible")
	catalogWindow          = catalogUser32.NewProc("GetWindow")
	catalogTitleLength     = catalogUser32.NewProc("GetWindowTextLengthW")
	catalogWindowAttribute = catalogDwm.NewProc("DwmGetWindowAttribute")
	collectRouteWindow     = windows.NewCallback(visitRouteWindow)
)

func visitRouteWindow(window windows.HWND, parameter unsafe.Pointer) uintptr {
	scan := (*windowAppScan)(parameter)
	const gwOwner, dwmwaCloaked = 4, 14
	if visible, _, _ := catalogVisible.Call(uintptr(window)); visible == 0 {
		return 1
	}
	if owner, _, _ := catalogWindow.Call(uintptr(window), gwOwner); owner != 0 {
		return 1
	}
	if title, _, _ := catalogTitleLength.Call(uintptr(window)); title == 0 {
		return 1
	}
	var hidden uint32
	if result, _, _ := catalogWindowAttribute.Call(uintptr(window), dwmwaCloaked, uintptr(unsafe.Pointer(&hidden)), unsafe.Sizeof(hidden)); result == 0 && hidden != 0 {
		return 1
	}
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(window, &pid); err != nil || pid == 0 || pid == windows.GetCurrentProcessId() || scan.seen[pid] {
		return 1
	}
	scan.seen[pid] = true
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err == nil {
		defer windows.CloseHandle(process)
		scan.index.add(ownedProcessPath(process, scan.owner, ""), "")
	}
	return 1
}

func addStartMenuApps(index applicationIndex) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ole.CoInitializeEx(0, ole.COINIT_APARTMENTTHREADED); err != nil {
		var code *ole.OleError
		if !errors.As(err, &code) || code.Code() != 1 { // S_FALSE still requires uninitialization.
			return
		}
	}
	defer ole.CoUninitialize()
	object, err := oleutil.CreateObject("WScript.Shell")
	if err != nil {
		return
	}
	defer object.Release()
	shell, err := object.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return
	}
	defer shell.Release()
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_Programs, windows.FOLDERID_CommonPrograms} {
		root, err := windows.KnownFolderPath(id, 0)
		if err != nil {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, item fs.DirEntry, err error) error {
			if err == nil && !item.IsDir() && strings.EqualFold(filepath.Ext(path), ".lnk") {
				addShortcutApp(index, shell, path, strings.TrimSuffix(item.Name(), filepath.Ext(path)))
			}
			return nil
		})
	}
}

func addShortcutApp(index applicationIndex, shell *ole.IDispatch, path, name string) {
	value, err := oleutil.CallMethod(shell, "CreateShortcut", path)
	if err != nil {
		return
	}
	defer value.Clear()
	link := value.ToIDispatch()
	if link == nil {
		return
	}
	target, err := oleutil.GetProperty(link, "TargetPath")
	if err != nil {
		return
	}
	defer target.Clear()
	index.add(target.ToString(), name)
}

func addRegisteredApps(index applicationIndex) {
	const appPaths = `Software\Microsoft\Windows\CurrentVersion\App Paths`
	for _, hive := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
			root, err := registry.OpenKey(hive, appPaths, registry.READ|view)
			if err != nil {
				continue
			}
			names, _ := root.ReadSubKeyNames(-1)
			for _, name := range names {
				if key, err := registry.OpenKey(root, name, registry.QUERY_VALUE|view); err == nil {
					path, valueType, err := key.GetStringValue("")
					key.Close()
					if err == nil {
						if valueType == registry.EXPAND_SZ {
							path, _ = registry.ExpandString(path)
						}
						index.add(path, "")
					}
				}
			}
			root.Close()
		}
	}
	for key, app := range index {
		if item, err := os.Stat(app.Path); err != nil || item.IsDir() {
			delete(index, key)
		}
	}
}
