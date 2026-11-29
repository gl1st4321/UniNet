package main

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shellIcons   = windows.NewLazySystemDLL("shell32.dll").NewProc("ExtractIconExW")
	gdiIcons     = windows.NewLazySystemDLL("gdi32.dll")
	iconDC       = gdiIcons.NewProc("CreateCompatibleDC")
	iconDeleteDC = gdiIcons.NewProc("DeleteDC")
	iconBitmap   = gdiIcons.NewProc("CreateDIBSection")
	iconSelect   = gdiIcons.NewProc("SelectObject")
	iconDelete   = gdiIcons.NewProc("DeleteObject")
	iconDraw     = catalogUser32.NewProc("DrawIconEx")
	iconDestroy  = catalogUser32.NewProc("DestroyIcon")
)

// RouteApplicationIcon renders the executable's Windows icon without starting it.
func (*App) RouteApplicationIcon(path string) string {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) || strings.HasPrefix(path, `\\`) || !exeName.MatchString(filepath.Base(path)) || len(path) > 300 {
		return ""
	}
	if file, err := os.Stat(path); err != nil || !file.Mode().IsRegular() {
		return ""
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var icon uintptr
	n, _, _ := shellIcons.Call(uintptr(unsafe.Pointer(name)), 0, uintptr(unsafe.Pointer(&icon)), 0, 1)
	if n != 1 || icon == 0 {
		return ""
	}
	defer iconDestroy.Call(icon)

	const size = 32
	type bitmapHeader struct {
		size                   uint32
		width, height          int32
		planes, depth          uint16
		compression, imageSize uint32
		xDensity, yDensity     int32
		used, important        uint32
	}
	header := bitmapHeader{size: 40, width: size, height: -size, planes: 1, depth: 32}
	dc, _, _ := iconDC.Call(0)
	if dc == 0 {
		return ""
	}
	defer iconDeleteDC.Call(dc)
	var pixels unsafe.Pointer
	bitmap, _, _ := iconBitmap.Call(dc, uintptr(unsafe.Pointer(&header)), 0, uintptr(unsafe.Pointer(&pixels)), 0, 0)
	if bitmap == 0 {
		return ""
	}
	defer iconDelete.Call(bitmap)
	old, _, _ := iconSelect.Call(dc, bitmap)
	defer iconSelect.Call(dc, old)
	if ok, _, _ := iconDraw.Call(dc, 0, 0, icon, size, size, 0, 0, 3); ok == 0 {
		return ""
	}
	src := unsafe.Slice((*byte)(pixels), size*size*4)
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	var hasAlpha bool
	for i := 0; i < len(src); i += 4 {
		img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = src[i+2], src[i+1], src[i], src[i+3]
		hasAlpha = hasAlpha || src[i+3] != 0
	}
	if !hasAlpha {
		for i := 0; i < len(src); i += 4 {
			if src[i]|src[i+1]|src[i+2] != 0 {
				img.Pix[i+3] = 255
			}
		}
	}
	var result bytes.Buffer
	if png.Encode(&result, img) != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(result.Bytes())
}
