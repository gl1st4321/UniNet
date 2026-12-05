package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "UniNet"
const pipeName = `\\.\pipe\UniNet.Service.v1`

type request struct {
	Action          string            `json:"action"`
	ImportID        string            `json:"importId,omitempty"`
	Module          string            `json:"module,omitempty"`
	Value           string            `json:"value,omitempty"`
	Enabled         bool              `json:"enabled,omitempty"`
	Routing         routing           `json:"routing,omitempty"`
	Zapret          zapretOptions     `json:"zapret,omitempty"`
	Text            string            `json:"text,omitempty"`
	Autopilot       autopilotSettings `json:"autopilot,omitempty"`
	Modules         []string          `json:"modules,omitempty"`
	Subscription    *subscription     `json:"subscription,omitempty"`
	SubscriptionURL string            `json:"subscriptionUrl,omitempty"`
	DNS             dnsSettings       `json:"dns,omitempty"`
}

type reply struct {
	State state  `json:"state"`
	Error string `json:"error,omitempty"`
}

type App struct {
	ctx         context.Context
	trayFlags   atomic.Uint32
	trayReady   atomic.Bool
	trayExiting atomic.Bool
	trayOnce    sync.Once
	quick       *quickController
	importMu    sync.Mutex
	importID    string
	importStop  context.CancelFunc
	updateMu    sync.Mutex
	updateAsset releaseAsset
}

func (a *App) startup(ctx context.Context) { a.ctx = ctx }

func (a *App) WindowAction(action string) bool {
	switch action {
	case "minimize":
		runtime.WindowMinimise(a.ctx)
	case "maximize":
		runtime.WindowToggleMaximise(a.ctx)
	case "close":
		if !a.hideToTray(a.ctx) {
			runtime.Quit(a.ctx)
		}
		return false
	}
	return runtime.WindowIsMaximised(a.ctx)
}

func (a *App) ChooseApplication() (string, error) {
	return runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title:   "Выберите приложение",
		Filters: []runtime.FileFilter{{DisplayName: "Приложения Windows", Pattern: "*.exe"}},
	})
}

func (a *App) OpenTelegram() error {
	result, err := a.Call(request{Action: "state"})
	if err != nil {
		return err
	}
	if result.TelegramLink == "" {
		return errors.New("сначала включите TG WS Proxy")
	}
	return startLink(result.TelegramLink)
}

func (a *App) OpenSubscriptionPage(address string) error {
	u := safeHTTPS(address)
	if u == nil {
		return errors.New("для открытия нужна HTTPS-ссылка поставщика")
	}
	runtime.BrowserOpenURL(a.ctx, u.String())
	return nil
}

const startupKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func legacyStartupCommand() bool {
	key, err := registry.OpenKey(registry.CURRENT_USER, startupKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	value, _, err := key.GetStringValue("UniNet")
	exe, exeErr := os.Executable()
	if err != nil || exeErr != nil {
		return false
	}
	args, err := windows.DecomposeCommandLine(value)
	return err == nil && len(args) == 1 && strings.EqualFold(filepath.Clean(args[0]), filepath.Clean(exe))
}

func (*App) StartupEnabled() (bool, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, startupKey, registry.QUERY_VALUE)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer key.Close()
	value, _, err := key.GetStringValue("UniNet")
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	return value != "", err
}

func (*App) SetStartup(enabled bool) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, startupKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if !enabled {
		err := key.DeleteValue("UniNet")
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return key.SetStringValue("UniNet", windows.ComposeCommandLine([]string{exe, "--startup"}))
}

func (a *App) Call(req request) (state, error) {
	if req.Action == "import" {
		return a.importVPN(req)
	}
	timeout := 15 * time.Minute
	if req.Action == "state" || req.Action == "tray-state" {
		timeout = 4 * time.Second
	}
	return callService(context.Background(), req, timeout)
}

func (a *App) CancelImport(id string) {
	a.importMu.Lock()
	defer a.importMu.Unlock()
	if a.importStop != nil && a.importID == id {
		a.importStop()
	}
}

func (a *App) importVPN(req request) (state, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	id := req.ImportID
	a.importMu.Lock()
	if a.importStop != nil {
		a.importMu.Unlock()
		cancel()
		return state{}, errors.New("предыдущий импорт ещё завершается")
	}
	a.importID, a.importStop = id, cancel
	a.importMu.Unlock()
	defer func() {
		cancel()
		a.importMu.Lock()
		a.importID, a.importStop = "", nil
		a.importMu.Unlock()
	}()
	progress := func(stage string) {
		if a.ctx != nil && id != "" && ctx.Err() == nil {
			runtime.EventsEmit(a.ctx, "uninet:import-progress", id, stage)
		}
	}
	readCtx, stopRead := context.WithTimeout(ctx, 15*time.Second)
	decoder := configuredHappDecoder()
	if decoder != nil {
		decode := decoder
		decoder = func(ctx context.Context, value string) (string, error) {
			progress("Расшифровываем ссылку через hpwnr…")
			return decode(ctx, value)
		}
	}
	value, meta, err := resolveSubscriptionProgress(readCtx, subscriptionClient, req.Value, decoder, progress)
	readErr := readCtx.Err()
	stopRead()
	if ctx.Err() == context.Canceled {
		return state{}, errors.New("импорт отменён")
	}
	if err != nil {
		if readErr == context.DeadlineExceeded {
			return state{}, errors.New("не удалось прочитать подписку за 15 секунд. Проверьте доступность поставщика и повторите")
		}
		return state{}, err
	}
	req.Value, req.ImportID = value, ""
	if meta != nil {
		req.SubscriptionURL = meta.URL
		req.Subscription = meta
	}
	progress("Сохраняем серверы в UniNet…")
	return callService(ctx, req, 15*time.Second)
}

func callService(ctx context.Context, req request, timeout time.Duration) (state, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := winio.DialPipeContext(dialCtx, pipeName)
	if err != nil {
		return state{}, errors.New("служба UniNet недоступна. Запустите установщик или проверьте службу Windows")
	}
	defer conn.Close()
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	if err := verifyServicePipe(conn); err != nil {
		return state{}, err
	}
	deadline := time.Now().Add(timeout)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	_ = conn.SetDeadline(deadline)
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return state{}, err
	}
	var result reply
	if err := json.NewDecoder(io.LimitReader(conn, 4<<20)).Decode(&result); err != nil {
		if req.Action == "import" && (ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded)) {
			return state{}, errors.New("служба UniNet не подтвердила импорт вовремя. Проверьте список серверов перед повтором")
		}
		return state{}, err
	}
	if result.Error != "" {
		return result.State, errors.New(result.Error)
	}
	return result.State, nil
}

func verifyServicePipe(conn net.Conn) error {
	untrusted := errors.New("подключение к службе UniNet не удалось подтвердить")
	raw, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return untrusted
	}
	var pipePID uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(raw.Fd()), &pipePID); err != nil {
		return untrusted
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return untrusted
	}
	defer windows.CloseServiceHandle(manager)
	name, _ := windows.UTF16PtrFromString(serviceName)
	handle, err := windows.OpenService(manager, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return untrusted
	}
	defer windows.CloseServiceHandle(handle)
	var status windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(handle, windows.SC_STATUS_PROCESS_INFO,
		(*byte)(unsafe.Pointer(&status)), uint32(unsafe.Sizeof(status)), &needed); err != nil ||
		status.CurrentState != windows.SERVICE_RUNNING || status.ProcessId != pipePID {
		return untrusted
	}
	return nil
}

func serviceDir() string {
	return filepath.Join(os.Getenv("ProgramFiles"), "UniNet", "data")
}

func installService() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	root := serviceDir()
	if !strings.EqualFold(filepath.Clean(filepath.Dir(exe)), filepath.Dir(root)) {
		return errors.New("install UniNet into Program Files using the installer")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(serviceName)
	if err == nil {
		defer service.Close()
		if err := stopService(service); err != nil {
			return err
		}
	} else if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		service, err = manager.CreateService(serviceName, exe, mgr.Config{
			DisplayName: "UniNet", Description: "UniNet network components",
			StartType: mgr.StartAutomatic,
		}, "--service")
		if err != nil {
			return err
		}
		defer service.Close()
	} else {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "owner"), []byte(user.User.Sid.String()), 0600); err != nil {
		return err
	}
	return service.Start()
}

func stopService(service *mgr.Service) error {
	status, err := service.Query()
	if err != nil || status.State == svc.Stopped {
		return err
	}
	if status.State != svc.StopPending {
		if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
	}
	for i := 0; i < 100; i++ {
		status, err := service.Query()
		if err != nil || status.State == svc.Stopped {
			return err
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("UniNet service did not stop")
}

func uninstallService() error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer service.Close()
	if err := stopService(service); err != nil {
		return err
	}
	if err := removeDNS(serviceDir()); err != nil {
		return err
	}
	if err := removeDNSPolicy(serviceDir(), robloxDNSMarker, robloxDNSPolicy); err != nil {
		return err
	}
	return service.Delete()
}

type daemon struct{}

func runService() error { return svc.Run(serviceName, daemon{}) }

func (daemon) Execute(_ []string, changes <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	root := serviceDir()
	owner, err := os.ReadFile(filepath.Join(root, "owner"))
	if err != nil {
		return true, 1
	}
	sid, err := windows.StringToSid(strings.TrimSpace(string(owner)))
	if err != nil {
		return true, 2
	}
	listener, err := winio.ListenPipe(pipeName, &winio.PipeConfig{
		SecurityDescriptor: fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;%s)", sid.String()),
	})
	if err != nil {
		return true, 3
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	engine := newEngine(ctx, root)
	go serve(listener, engine)
	current := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	status <- current
	for change := range changes {
		switch change.Cmd {
		case svc.Interrogate:
			status <- current
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending, WaitHint: 20000}
			cancel()
			_ = listener.Close()
			engine.close()
			return false, 0
		}
	}
	return false, 0
}

func serve(listener net.Listener, engine *engine) {
	slots := make(chan struct{}, 8)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
				var req request
				if err := json.NewDecoder(io.LimitReader(conn, 5<<20)).Decode(&req); err != nil {
					return
				}
				result, err := engine.handle(req)
				response := reply{State: result}
				if err != nil {
					response.Error = err.Error()
				}
				_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
				_ = json.NewEncoder(conn).Encode(response)
			}()
		default:
			_ = conn.Close()
		}
	}
}
