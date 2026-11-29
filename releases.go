package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type source struct {
	repo  string
	asset *regexp.Regexp
	isZip bool
	file  string
}

var sources = map[string]source{
	"zapret":   {"Flowseal/zapret-discord-youtube", regexp.MustCompile(`(?i)^zapret-discord-youtube[^/]*\.zip$`), true, "service.bat"},
	"vpn":      {"SagerNet/sing-box", regexp.MustCompile(`(?i)^sing-box-[0-9.]+-windows-amd64\.zip$`), true, "sing-box.exe"},
	"telegram": {"Flowseal/tg-ws-proxy", regexp.MustCompile(`(?i)^TgWsProxy_windows\.exe$`), false, "TgWsProxy_windows.exe"},
}

type releaseAsset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
}

type release struct {
	Tag    string         `json:"tag_name"`
	Assets []releaseAsset `json:"assets"`
}

var safeVersion = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
var directTransport = &http.Transport{DisableKeepAlives: true}

func fetch(ctx context.Context, url string, timeout time.Duration) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "UniNet/0.1")
	client := &http.Client{Timeout: timeout, Transport: directTransport}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

func latest(ctx context.Context, src source) (release, error) {
	resp, err := fetch(ctx, "https://api.github.com/repos/"+src.repo+"/releases/latest", 20*time.Second)
	if err != nil {
		return release{}, err
	}
	defer resp.Body.Close()
	var info release
	err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&info)
	if err == nil && !safeVersion.MatchString(info.Tag) {
		err = errors.New("GitHub вернул некорректный тег релиза")
	}
	return info, err
}

func stageRelease(ctx context.Context, root, name string, src source, info release) (string, error) {
	dir := filepath.Join(root, "components", name, info.Tag)
	if _, err := os.Stat(filepath.Join(dir, src.file)); err == nil {
		return dir, nil
	}
	var asset releaseAsset
	for _, candidate := range info.Assets {
		if src.asset.MatchString(candidate.Name) {
			asset = candidate
			break
		}
	}
	expected := strings.TrimPrefix(asset.Digest, "sha256:")
	if _, err := hex.DecodeString(expected); err != nil || len(expected) != 64 ||
		asset.URL != "https://github.com/"+src.repo+"/releases/download/"+info.Tag+"/"+asset.Name {
		return "", errors.New("в официальном релизе нет подходящего файла с SHA-256")
	}
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	staging, err := os.MkdirTemp(parent, "download-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(staging)
	file := filepath.Join(staging, asset.Name)
	if err := download(ctx, asset.URL, expected, file); err != nil {
		return "", err
	}
	if src.isZip {
		if err := unzip(file, staging); err != nil {
			return "", err
		}
		_ = os.Remove(file)
	}
	if _, err := os.Stat(filepath.Join(staging, src.file)); err != nil {
		entries, _ := os.ReadDir(staging)
		for _, entry := range entries {
			nested := filepath.Join(staging, entry.Name())
			if entry.IsDir() {
				if _, err := os.Stat(filepath.Join(nested, src.file)); err == nil {
					return dir, os.Rename(nested, dir)
				}
			}
		}
		return "", errors.New("ожидаемый файл отсутствует в релизе")
	}
	return dir, os.Rename(staging, dir)
}

func download(ctx context.Context, url, expected, file string) error {
	resp, err := fetch(ctx, url, 3*time.Minute)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	dst, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	hash := sha256.New()
	const limit = 150 << 20
	size, err := io.Copy(io.MultiWriter(dst, hash), io.LimitReader(resp.Body, limit+1))
	closeErr := dst.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if size > limit || !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), expected) {
		return errors.New("контрольная сумма или размер файла не совпадает")
	}
	return nil
}

func unzip(filename, dir string) error {
	archive, err := zip.OpenReader(filename)
	if err != nil {
		return err
	}
	defer archive.Close()
	if len(archive.File) > 2000 {
		return errors.New("в архиве слишком много файлов")
	}
	var total uint64
	for _, entry := range archive.File {
		if !filepath.IsLocal(entry.Name) || strings.ContainsAny(entry.Name, `\:`) ||
			(!entry.Mode().IsRegular() && !entry.FileInfo().IsDir()) ||
			entry.UncompressedSize64 > 200<<20-total {
			return errors.New("недопустимый путь или размер файла в архиве")
		}
		total += entry.UncompressedSize64
		dest := filepath.Join(dir, filepath.FromSlash(entry.Name))
		if entry.FileInfo().IsDir() {
			if err := os.MkdirAll(dest, 0700); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			return err
		}
		if err := extract(entry, dest); err != nil {
			return err
		}
	}
	return nil
}

func extract(entry *zip.File, dest string) error {
	src, err := entry.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dst, src)
	return errors.Join(copyErr, dst.Close())
}

func decodeBase64(value string) ([]byte, error) {
	value = strings.Join(strings.Fields(value), "")
	for _, encoding := range []*base64.Encoding{base64.RawURLEncoding, base64.RawStdEncoding} {
		decoded, err := encoding.DecodeString(strings.TrimRight(value, "="))
		if err == nil {
			return decoded, nil
		}
	}
	return nil, errors.New("не удалось прочитать Base64")
}
