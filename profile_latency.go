package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

const profileProbeURL = "https://www.cloudflare.com/cdn-cgi/trace"

func profileProbeConfig(outbounds []map[string]any, port int, password string) ([]byte, error) {
	users := make([]map[string]string, 0, len(outbounds))
	rules := make([]map[string]any, 0, len(outbounds))
	proxies := []map[string]any{{"type": "direct", "tag": "direct"}}
	var endpoints []map[string]any
	for i, outbound := range outbounds {
		tag := strconv.Itoa(i + 1)
		outbound["tag"] = "profile-" + tag
		if outbound["type"] == "wireguard" {
			endpoints = append(endpoints, outbound)
		} else {
			proxies = append(proxies, outbound)
		}
		users = append(users, map[string]string{"username": tag, "password": password})
		rules = append(rules, map[string]any{"auth_user": []string{tag}, "action": "route", "outbound": outbound["tag"]})
	}
	return json.Marshal(map[string]any{
		"log":       map[string]string{"level": "warn"},
		"inbounds":  []map[string]any{{"type": "mixed", "listen": "127.0.0.1", "listen_port": port, "users": users}},
		"route":     map[string]any{"auto_detect_interface": true, "rules": rules},
		"outbounds": proxies, "endpoints": endpoints,
	})
}

func profileRequestLatency(ctx context.Context, client *http.Client, endpoint string) int64 {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return -1
	}
	started := time.Now()
	response, err := client.Do(req)
	if err != nil {
		return -1
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return -1
	}
	return max(1, time.Since(started).Round(time.Millisecond).Milliseconds())
}

func (e *engine) measureProfileLatencies(indexes []int) error {
	var outbounds []map[string]any
	var selected []int
	measurements := make(map[int]int64, len(indexes))
	for _, i := range indexes {
		measurements[i] = -1
		if _, outbound, err := parseProfile(e.prefs.Profiles[i].Raw); err == nil {
			outbounds = append(outbounds, outbound)
			selected = append(selected, i)
		}
	}
	if len(outbounds) == 0 {
		return errors.New("нет поддерживаемых серверов для HTTPS-проверки")
	}
	dir, err := e.component("vpn")
	if err != nil {
		return err
	}
	var secret [16]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return err
	}
	password := hex.EncodeToString(secret[:])
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	data, configErr := profileProbeConfig(outbounds, port, password)
	_ = listener.Close()
	if configErr != nil {
		return configErr
	}
	config, err := os.CreateTemp(e.root, "vpn-probe-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(config.Name())
	_, err = config.Write(data)
	if err := errors.Join(err, config.Close()); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.ctx, 65*time.Second)
	defer cancel()
	executable := filepath.Join(dir, sources["vpn"].file)
	proc, err := startWorker(ctx, dir, executable, filepath.Join(e.root, "vpn-probe.log"), "run", "-c", config.Name())
	if err != nil {
		return err
	}
	defer proc.close()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if err := waitPort(ctx, proc, address, 4*time.Second); err != nil {
		return errors.New("не удалось запустить ядро для HTTPS-проверки серверов")
	}
	jobs := make(chan int, len(selected))
	results := make([]int64, len(selected))
	for i := range selected {
		jobs <- i
	}
	close(jobs)
	var workers sync.WaitGroup
	for range min(24, len(selected)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range jobs {
				proxy := &url.URL{Scheme: "http", Host: address, User: url.UserPassword(strconv.Itoa(i+1), password)}
				transport := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
				client := &http.Client{Transport: transport, Timeout: 4500 * time.Millisecond,
					CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				results[i] = profileRequestLatency(ctx, client, profileProbeURL)
				transport.CloseIdleConnections()
			}
		}()
	}
	workers.Wait()
	for i, index := range selected {
		measurements[index] = results[i]
	}
	for index, delay := range measurements {
		e.prefs.Profiles[index].PingMS = delay
	}
	return e.save()
}
