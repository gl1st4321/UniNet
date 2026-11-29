package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type worker struct {
	job  windows.Handle
	done chan struct{}
	err  error
}

func startWorker(ctx context.Context, dir, executable, logfile string, args ...string) (*worker, error) {
	return startManagedProcess(ctx, dir, executable, logfile, false, args...)
}

func startManagedProcess(ctx context.Context, dir, executable, logfile string, graphical bool, args ...string) (*worker, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	var log *os.File
	if logfile != "" {
		log, err = os.OpenFile(logfile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
		if err != nil {
			windows.CloseHandle(job)
			return nil, err
		}
		defer log.Close()
	}
	cmd := exec.Command(executable, args...)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: !graphical, CreationFlags: windows.CREATE_NO_WINDOW}
	if log != nil {
		cmd.Stdout, cmd.Stderr = log, log
	}
	if err := cmd.Start(); err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	handle, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, handle)
		windows.CloseHandle(handle)
	}
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		windows.CloseHandle(job)
		return nil, err
	}
	proc := &worker{job: job, done: make(chan struct{})}
	go func() { proc.err = cmd.Wait(); close(proc.done) }()
	return proc, nil
}

func (w *worker) close() {
	if w != nil {
		_ = windows.CloseHandle(w.job)
		<-w.done
	}
}

func (w *worker) running() bool {
	if w == nil {
		return false
	}
	select {
	case <-w.done:
		return false
	default:
		return true
	}
}

func (w *worker) warmup(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-w.done:
		return fmt.Errorf("процесс завершился при запуске: %v", w.err)
	case <-timer.C:
		return nil
	}
}

func runPowerShell(ctx context.Context, script string) error {
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; "+script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return errors.New("команда Windows не выполнена: " + strings.ToValidUTF8(strings.TrimSpace(string(out)), "�"))
	}
	return nil
}

func startLink(link string) error {
	if !strings.HasPrefix(link, "tg://proxy?") {
		return errors.New("некорректная ссылка Telegram")
	}
	target, err := windows.UTF16PtrFromString(link)
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("open")
	if err := windows.ShellExecute(0, verb, target, nil, nil, windows.SW_SHOWNORMAL); err == nil {
		return nil
	}

	candidates := []string{
		filepath.Join(os.Getenv("APPDATA"), "Telegram Desktop", "Telegram.exe"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs", "Telegram Desktop", "Telegram.exe"),
	}
	for _, executable := range candidates {
		if _, err := os.Stat(executable); err != nil {
			continue
		}
		cmd := exec.Command(executable, "--", link)
		if err := cmd.Start(); err != nil {
			continue
		}
		go cmd.Wait()
		return nil
	}
	return errors.New("Windows не смогла открыть Telegram Desktop. Скопируйте ссылку и откройте её в Telegram.")
}
