package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const hpwnrRelease = "https://github.com/Omegaplexx/hpwnr/releases/download/v1.0.2/hpwnr-windows-x64.exe"
const hpwnrDigest = "f5c76461634305e271ef094ccfa34f318838cfd5b497e9fb181eec3152179c03"
const hpwnrSize = 2022400

func hpwnrPath() (string, error) {
	root, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "UniNet", "tools", "hpwnr.exe"), nil
}

func validHpwnr(data []byte) bool {
	return len(data) == hpwnrSize && fmt.Sprintf("%x", sha256.Sum256(data)) == hpwnrDigest
}

func hasHpwnr(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, hpwnrSize+1))
	return err == nil && validHpwnr(data)
}

// InstallHappDecoder fetches an upstream release into the current user's cache.
// The Windows service never runs this executable.
func (*App) InstallHappDecoder() error {
	path, err := hpwnrPath()
	if err != nil {
		return err
	}
	if hasHpwnr(path) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, hpwnrRelease, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Transport: directTransport}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("не удалось скачать hpwnr с GitHub")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub вернул HTTP %d при загрузке hpwnr", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, hpwnrSize+1))
	if err != nil || !validHpwnr(data) {
		return errors.New("контрольная сумма hpwnr не совпала")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), "hpwnr-download-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func configuredHappDecoder() subscriptionDecoder {
	path, err := hpwnrPath()
	if err != nil || !hasHpwnr(path) {
		return nil
	}
	return func(ctx context.Context, link string) (string, error) {
		return runHappDecoder(ctx, path, link)
	}
}

type decoderOutput struct{ bytes.Buffer }

func (out *decoderOutput) Write(p []byte) (int, error) {
	if out.Len()+len(p) > maxSubscriptionBytes {
		return 0, errors.New("вывод hpwnr слишком большой")
	}
	return out.Buffer.Write(p)
}

func runHappDecoder(ctx context.Context, path, link string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, link)
	cmd.Dir = filepath.Dir(path)
	cmd.WaitDelay = time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	var output decoderOutput
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, exec.ErrWaitDelay) {
			return "", errors.New("hpwnr не завершил обработку вовремя")
		}
		return "", errors.New("hpwnr не смог прочитать эту ссылку Happ")
	}
	return strings.TrimSpace(output.String()), nil
}

func validateDecodedSubscription(value string) error {
	if u := safeHTTPS(value); u != nil {
		query := u.RawQuery + "&" + u.Fragment
		for _, part := range strings.FieldsFunc(query, func(c rune) bool { return c == '&' || c == '?' || c == '#' || c == ';' }) {
			key, _, _ := strings.Cut(part, "=")
			key, _ = url.QueryUnescape(key)
			switch strings.ToLower(key) {
			case "installid", "hwid", "deviceid", "providerid":
				return errHappProvider
			}
		}
		return nil
	}
	if _, err := loadProfiles(value); err == nil {
		return nil
	}
	return errors.New("hpwnr не вернул HTTPS-подписку или поддерживаемый ключ")
}
