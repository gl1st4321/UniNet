package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const robloxThumbHost = "thumbnails.roblox.com"
const robloxImageHost = "tr.rbxcdn.com"
const robloxThumbURL = "https://" + robloxThumbHost + "/v1/users/avatar-headshot?userIds=1&size=48x48&format=Png&isCircular=false"
const robloxDNSPolicy = "UniNet Roblox Images v1"
const robloxDNSMarker = "dns-roblox-policy"

func (e *engine) startRobloxDNS() error {
	if e.robloxResolver != nil {
		return nil
	}
	if err := removeDNSPolicy(e.root, robloxDNSMarker, robloxDNSPolicy); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.ctx, 20*time.Second)
	defer cancel()
	resolver, err := startDNS(ctx, e.ctx, e.root, dnsSettings{Profile: "roblox"})
	e.robloxResolver = resolver
	return err
}

func (e *engine) stopRobloxDNS() error {
	if err := removeDNSPolicy(e.root, robloxDNSMarker, robloxDNSPolicy); err != nil {
		return err
	}
	if e.robloxResolver != nil {
		e.robloxResolver.close()
		e.robloxResolver = nil
	}
	return nil
}

func (e *engine) setRobloxImages(enabled bool) error {
	hadDNS := e.robloxResolver != nil
	rules := e.prefs.Routing
	rules.RobloxProxy = enabled
	if enabled {
		if err := e.startRobloxDNS(); err != nil {
			return err
		}
	} else if err := e.stopRobloxDNS(); err != nil {
		return err
	}
	if rules.RobloxProxy == e.prefs.Routing.RobloxProxy {
		return nil
	}
	if err := e.setSiteRoute(rules); err != nil {
		if enabled && !hadDNS {
			return errors.Join(err, e.stopRobloxDNS())
		}
		if !enabled && hadDNS {
			return errors.Join(err, e.startRobloxDNS())
		}
		return err
	}
	e.robloxChecks = nil
	return nil
}

func getRobloxResource(ctx context.Context, client *http.Client, address string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "UniNet/0.1")
	return client.Do(request)
}

func probeRobloxImage(ctx context.Context, client *http.Client) (string, bool) {
	res, err := getRobloxResource(ctx, client, robloxThumbURL)
	if err != nil {
		return "Сервис миниатюр недоступен", false
	}
	var payload struct {
		Data []struct {
			State    string
			ImageURL string
		}
	}
	decodeErr := json.NewDecoder(io.LimitReader(res.Body, 16<<10)).Decode(&payload)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || decodeErr != nil || len(payload.Data) == 0 || payload.Data[0].State != "Completed" {
		return "Сервис миниатюр не вернул готовое превью", false
	}
	image := safeHTTPS(payload.Data[0].ImageURL)
	if image == nil || !strings.EqualFold(image.Hostname(), robloxImageHost) || image.Port() != "" {
		return "Сервис вернул незнакомый адрес картинки", false
	}
	res, err = getRobloxResource(ctx, client, image.String())
	if err != nil {
		return "Миниатюра найдена, CDN недоступен", false
	}
	defer res.Body.Close()
	var prefix [512]byte
	n, err := io.ReadFull(res.Body, prefix[:])
	if res.StatusCode != http.StatusOK || (err != nil && !errors.Is(err, io.ErrUnexpectedEOF)) ||
		!strings.HasPrefix(http.DetectContentType(prefix[:n]), "image/") {
		return "CDN не вернул изображение", false
	}
	return "Тестовая картинка загружена", true
}

func checkRoblox(ctx context.Context, vpn bool) []check {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	systemClient := &http.Client{Transport: directTransport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	tests := []struct {
		name   string
		client *http.Client
	}{
		{"Системный маршрут", systemClient},
	}
	if vpn {
		tests = append(tests, struct {
			name   string
			client *http.Client
		}{"Через VPN UniNet", vpnProbeClient})
	}
	results := make([]check, 1+len(tests))
	var workers sync.WaitGroup
	workers.Add(1)
	go func() {
		defer workers.Done()
		dnsCtx, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		for _, host := range []string{robloxThumbHost, robloxImageHost} {
			if ips, err := net.DefaultResolver.LookupIPAddr(dnsCtx, host); err != nil || len(ips) == 0 {
				results[0] = check{"Системный DNS", "Нет адреса для " + host, false}
				return
			}
		}
		results[0] = check{"Системный DNS", "Оба адреса найдены", true}
	}()
	for i, test := range tests {
		workers.Add(1)
		go func() {
			defer workers.Done()
			message, ok := probeRobloxImage(ctx, test.client)
			results[i+1] = check{test.name, message, ok}
		}()
	}
	workers.Wait()
	return results
}
