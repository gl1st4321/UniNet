package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

const localProxyAddress = "127.0.0.1:10809"

func localProxyConfig(password string) ([]byte, error) {
	type login struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	return json.Marshal(map[string]any{
		"log": map[string]string{"level": "warn"},
		"inbounds": []map[string]any{{
			"type": "mixed", "listen": "127.0.0.1", "listen_port": 10809,
			"users": []login{{Username: "uninet", Password: password}},
		}},
		"outbounds": []map[string]string{{"type": "direct", "tag": "direct"}},
	})
}

func (e *engine) startLocalProxy() error {
	if e.procs["proxy"].running() {
		return nil
	}
	e.stopWorker("proxy")
	if portOpen(e.ctx, localProxyAddress) {
		return errors.New("порт локального прокси 10809 занят")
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
	data, err := localProxyConfig(password)
	if err != nil {
		return err
	}
	file := filepath.Join(e.root, "local-proxy.json")
	if err := replaceFile(file, data); err != nil {
		return err
	}
	proc, err := startWorker(e.ctx, dir, filepath.Join(dir, sources["vpn"].file), filepath.Join(e.root, "local-proxy.log"), "run", "-c", file)
	if err == nil {
		err = waitPort(e.ctx, proc, localProxyAddress, 8*time.Second)
	}
	if err != nil {
		proc.close()
		_ = os.Remove(file)
		return err
	}
	e.procs["proxy"] = proc
	e.proxyURL = "socks5://uninet:" + password + "@" + localProxyAddress
	return nil
}
