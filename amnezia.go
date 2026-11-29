package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// ReadVPNConfig returns the contents of a file explicitly selected by the user.
func (a *App) ReadVPNConfig() (string, error) {
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title:   "Выберите клиентский файл VPN",
		Filters: []runtime.FileFilter{{DisplayName: "Клиентские файлы", Pattern: "*.json;*.conf;*.txt"}},
	})
	if err != nil || path == "" {
		return "", err
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxSubscriptionBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxSubscriptionBytes {
		return "", errors.New("файл VPN слишком большой")
	}
	return strings.TrimSpace(strings.TrimPrefix(string(data), "\ufeff")), nil
}

// amneziaXrayProfiles imports only the TCP Reality VLESS client settings.
// Server listeners, routing, logs and any local file references are ignored.
func amneziaXrayProfiles(raw json.RawMessage, limit int) []profile {
	var entry struct {
		Protocol string
		Settings struct {
			Vnext []struct {
				Address string
				Port    int
				Users   []struct{ ID, Flow, Encryption string }
			}
		}
		StreamSettings struct {
			Network, Security string
			RealitySettings   struct{ ServerName, Fingerprint, PublicKey, Password, ShortID string }
		}
	}
	if json.Unmarshal(raw, &entry) != nil || entry.Protocol != "vless" {
		return nil
	}
	stream := entry.StreamSettings
	if stream.Security != "reality" || (stream.Network != "" && stream.Network != "tcp" && stream.Network != "raw") {
		return nil
	}
	reality := stream.RealitySettings
	publicKey := reality.PublicKey
	if publicKey == "" {
		publicKey = reality.Password
	}
	if key, err := decodeBase64(publicKey); err != nil || len(key) != 32 || !validServer(reality.ServerName) {
		return nil
	}
	if reality.Fingerprint == "" {
		reality.Fingerprint = "chrome"
	}
	var profiles []profile
	for _, peer := range entry.Settings.Vnext {
		for _, user := range peer.Users {
			if user.Encryption != "" && user.Encryption != "none" {
				continue
			}
			out := map[string]any{
				"type": "vless", "tag": "Amnezia · " + peer.Address,
				"server": peer.Address, "server_port": peer.Port, "uuid": user.ID,
				"tls": map[string]any{"enabled": true, "server_name": reality.ServerName,
					"utls":    map[string]any{"enabled": true, "fingerprint": reality.Fingerprint},
					"reality": map[string]any{"enabled": true, "public_key": publicKey, "short_id": reality.ShortID}},
			}
			if user.Flow != "" {
				out["flow"] = user.Flow
			}
			data, err := json.Marshal(out)
			if err != nil {
				continue
			}
			if p, _, err := parseJSONOutbound(data); err == nil {
				profiles = append(profiles, p)
				if len(profiles) == limit {
					return profiles
				}
			}
		}
	}
	return profiles
}
