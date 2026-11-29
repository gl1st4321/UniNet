package main

import (
	"context"
	"io/fs"
	"unsafe"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
	win "golang.org/x/sys/windows"
)

const quickPanelTitle = "UniNet · Быстрое управление"

type quickAssets struct{ fs.FS }

func (a quickAssets) Open(name string) (fs.File, error) {
	if name == "index.html" {
		name = "quick.html"
	}
	return a.FS.Open(name)
}

func runQuickPanel() error {
	assets, err := fs.Sub(embedded, "frontend")
	if err != nil {
		return err
	}
	app := &App{}
	return wails.Run(&options.App{
		Title: quickPanelTitle, Width: 356, Height: 356,
		Frameless: true, DisableResize: true, AlwaysOnTop: true, StartHidden: true,
		BackgroundColour: options.NewRGB(23, 21, 31),
		AssetServer:      &assetserver.Options{Assets: quickAssets{assets}},
		Windows:          &windows.Options{Theme: windows.Dark},
		OnStartup:        app.startup,
		OnDomReady: func(ctx context.Context) {
			window := positionQuickPanel()
			wruntime.WindowShow(ctx)
			if window != 0 {
				catalogUser32.NewProc("SetForegroundWindow").Call(window)
			}
		},
		Bind: []interface{}{app},
	})
}

func positionQuickPanel() uintptr {
	title, _ := win.UTF16PtrFromString(quickPanelTitle)
	window, _, _ := catalogUser32.NewProc("FindWindowW").Call(0, uintptr(unsafe.Pointer(title)))
	if window == 0 {
		return 0
	}
	var pid uint32
	if _, err := win.GetWindowThreadProcessId(win.HWND(window), &pid); err != nil || pid != win.GetCurrentProcessId() {
		return 0
	}
	type rect struct{ left, top, right, bottom int32 }
	var bounds rect
	getRect := catalogUser32.NewProc("GetWindowRect")
	if ok, _, _ := getRect.Call(window, uintptr(unsafe.Pointer(&bounds))); ok == 0 {
		return window
	}
	var point struct{ x, y int32 }
	var monitor uintptr
	if ok, _, _ := catalogUser32.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&point))); ok != 0 {
		coordinates := uint64(uint32(point.x)) | uint64(uint32(point.y))<<32
		monitor, _, _ = catalogUser32.NewProc("MonitorFromPoint").Call(uintptr(coordinates), 2)
	}
	if monitor == 0 {
		monitor, _, _ = catalogUser32.NewProc("MonitorFromWindow").Call(window, 2)
	}
	info := struct {
		size          uint32
		monitor, work rect
		flags         uint32
	}{}
	info.size = uint32(unsafe.Sizeof(info))
	if ok, _, _ := catalogUser32.NewProc("GetMonitorInfoW").Call(monitor, uintptr(unsafe.Pointer(&info))); ok == 0 {
		return window
	}
	exStyleIndex := -20
	style, _, _ := catalogUser32.NewProc("GetWindowLongPtrW").Call(window, uintptr(exStyleIndex))
	catalogUser32.NewProc("SetWindowLongPtrW").Call(window, uintptr(exStyleIndex), (style|0x80)&^0x40000)
	width, height := bounds.right-bounds.left, bounds.bottom-bounds.top
	left := max(info.work.left, info.work.right-width-18)
	top := max(info.work.top, info.work.bottom-height-18)
	catalogUser32.NewProc("SetWindowPos").Call(window, 0, uintptr(left), uintptr(top), 0, 0, 0x0001|0x0004|0x0010|0x0020)
	return window
}
