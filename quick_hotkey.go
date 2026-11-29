package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const defaultQuickHotkey = "Ctrl+Shift+Alt+U"

const (
	wmGlobalHotkey = 0x0312
	wmQuickChange  = 0x8001
	wmQuickStop    = 0x8002
	modNoRepeat    = 0x4000
)

var (
	quickRegister   = catalogUser32.NewProc("RegisterHotKey")
	quickUnregister = catalogUser32.NewProc("UnregisterHotKey")
	quickGetMessage = catalogUser32.NewProc("GetMessageW")
	quickPeek       = catalogUser32.NewProc("PeekMessageW")
	quickPost       = catalogUser32.NewProc("PostThreadMessageW")
)

type quickBinding struct {
	label string
	mods  uintptr
	key   uintptr
}

func parseQuickBinding(value string) (quickBinding, error) {
	invalid := errors.New("используйте Ctrl, Alt или Win вместе с буквой, цифрой либо F1–F12. Можно добавить Shift")
	parts := strings.Split(strings.TrimSpace(value), "+")
	if len(parts) < 2 || len(parts) > 5 {
		return quickBinding{}, invalid
	}
	mods := map[string]uintptr{"CTRL": 2, "SHIFT": 4, "ALT": 1, "WIN": 8}
	var result quickBinding
	for _, part := range parts[:len(parts)-1] {
		bit := mods[strings.ToUpper(strings.TrimSpace(part))]
		if bit == 0 || result.mods&bit != 0 {
			return quickBinding{}, invalid
		}
		result.mods |= bit
	}
	if result.mods&(1|2|8) == 0 {
		return quickBinding{}, invalid
	}
	key := strings.ToUpper(strings.TrimSpace(parts[len(parts)-1]))
	if len(key) == 1 && ((key[0] >= 'A' && key[0] <= 'Z') || (key[0] >= '0' && key[0] <= '9')) {
		result.key = uintptr(key[0])
	} else if number, err := strconv.Atoi(strings.TrimPrefix(key, "F")); strings.HasPrefix(key, "F") && err == nil && number >= 1 && number <= 12 {
		key = "F" + strconv.Itoa(number)
		result.key = uintptr(0x70 + number - 1)
	} else {
		return quickBinding{}, invalid
	}
	var labels []string
	for _, name := range []string{"Ctrl", "Shift", "Alt", "Win"} {
		if result.mods&mods[strings.ToUpper(name)] != 0 {
			labels = append(labels, name)
		}
	}
	result.label = strings.Join(append(labels, key), "+")
	return result, nil
}

type quickHotkeyState struct {
	Binding string `json:"binding"`
	Active  bool   `json:"active"`
}

func savedQuickBinding() quickBinding {
	k, err := registry.OpenKey(registry.CURRENT_USER, trayRegistryKey, registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		if raw, _, err := k.GetStringValue("QuickHotkey"); err == nil {
			if binding, err := parseQuickBinding(raw); err == nil {
				return binding
			}
		}
	}
	binding, _ := parseQuickBinding(defaultQuickHotkey)
	return binding
}

func saveQuickBinding(binding string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, trayRegistryKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue("QuickHotkey", binding)
}

type quickChange struct {
	binding quickBinding
	result  chan error
}

type quickController struct {
	thread  atomic.Uint32
	closing atomic.Bool
	setMu   sync.Mutex
	status  atomic.Value
	changes chan quickChange
	done    chan struct{}
}

func newQuickController() *quickController {
	c := &quickController{changes: make(chan quickChange, 1), done: make(chan struct{})}
	c.status.Store(quickHotkeyState{Binding: savedQuickBinding().label})
	return c
}

func (a *App) QuickHotkey() quickHotkeyState {
	if a.quick == nil {
		return quickHotkeyState{Binding: savedQuickBinding().label}
	}
	return a.quick.status.Load().(quickHotkeyState)
}

func (a *App) SetQuickHotkey(raw string) error {
	binding, err := parseQuickBinding(raw)
	if err != nil {
		return err
	}
	c := a.quick
	if c == nil {
		return errors.New("горячая клавиша доступна в главном окне")
	}
	c.setMu.Lock()
	defer c.setMu.Unlock()
	thread := c.thread.Load()
	if thread == 0 || c.closing.Load() {
		return errors.New("горячая клавиша ещё недоступна")
	}
	change := quickChange{binding: binding, result: make(chan error, 1)}
	c.changes <- change
	if ok, _, err := quickPost.Call(uintptr(thread), wmQuickChange, 0, 0); ok == 0 {
		<-c.changes
		return err
	}
	select {
	case err := <-change.result:
		return err
	case <-c.done:
		return errors.New("UniNet завершает работу")
	}
}

func (c *quickController) close() {
	c.closing.Store(true)
	if thread := c.thread.Load(); thread != 0 {
		quickPost.Call(uintptr(thread), wmQuickStop, 0, 0)
	}
}

func (c *quickController) run() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(c.done)
	defer c.thread.Store(0)
	type winMessage struct {
		window         uintptr
		id             uint32
		wParam, lParam uintptr
		time           uint32
		x, y           int32
		private        uint32
	}
	var message winMessage
	quickPeek.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0, 0)
	current := savedQuickBinding()
	var active uintptr
	register := func(id uintptr, next quickBinding) bool {
		ok, _, _ := quickRegister.Call(0, id, next.mods|modNoRepeat, next.key)
		return ok != 0
	}
	if register(1, current) {
		active = 1
	}
	defer func() {
		if active != 0 {
			quickUnregister.Call(0, active)
		}
	}()
	c.status.Store(quickHotkeyState{Binding: current.label, Active: active != 0})
	c.thread.Store(windows.GetCurrentThreadId())
	var panel *worker
	defer func() { panel.close() }()
	for !c.closing.Load() {
		result, _, _ := quickGetMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
		if int32(result) <= 0 || message.id == wmQuickStop {
			return
		}
		switch message.id {
		case wmGlobalHotkey:
			if message.wParam != active {
				continue
			}
			if panel.running() {
				panel.close()
				panel = nil
			} else {
				panel.close()
				panel = nil
				if exe, err := os.Executable(); err == nil {
					panel, _ = startManagedProcess(context.Background(), filepath.Dir(exe), exe, "", true, "--quick-panel")
				}
			}
		case wmQuickChange:
			var change quickChange
			select {
			case change = <-c.changes:
			default:
				continue
			}
			if active != 0 && change.binding == current {
				change.result <- nil
				continue
			}
			id := uintptr(1)
			if active == 1 {
				id = 2
			}
			if !register(id, change.binding) {
				change.result <- errors.New("Windows не зарегистрировала сочетание. Попробуйте другое")
				continue
			}
			if err := saveQuickBinding(change.binding.label); err != nil {
				quickUnregister.Call(0, id)
				change.result <- err
				continue
			}
			if active != 0 {
				quickUnregister.Call(0, active)
			}
			active, current = id, change.binding
			c.status.Store(quickHotkeyState{Binding: current.label, Active: true})
			change.result <- nil
		}
	}
}
