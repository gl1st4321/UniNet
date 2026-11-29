package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxSubscriptionBytes = 512 << 10

var errEncryptedSubscription = errors.New("Поставщик выдал зашифрованную подписку Happ. Запросите у него обычную HTTPS-подписку или ключ VLESS, VMess, Shadowsocks или Trojan для другого клиента.")
var errHappProvider = errors.New("Поставщик ограничил импорт этой ссылки Happ. Для UniNet нужна универсальная ссылка или отдельный ключ.")
var errHappRelay = errors.New("Поставщик вернул ссылку активации Happ вместо списка серверов.")
var errSubscriptionFormat = errors.New("поставщик не вернул открытую подписку поддерживаемого формата")

type subscription struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	URL          string    `json:"-"`
	ProtectedURL []byte    `json:"protectedUrl,omitempty"`
	UpdatedAt    time.Time `json:"updatedAt"`
	UpdateHours  int       `json:"updateHours,omitempty"`
	Upload       uint64    `json:"upload,omitempty"`
	Download     uint64    `json:"download,omitempty"`
	Total        uint64    `json:"total,omitempty"`
	Expire       int64     `json:"expire,omitempty"`
	HasUsage     bool      `json:"hasUsage,omitempty"`
	WebURL       string    `json:"webUrl,omitempty"`
	LastError    string    `json:"lastError,omitempty"`
	RetryAt      time.Time `json:"retryAt,omitempty"`
}

var subscriptionClient = &http.Client{
	Timeout: 12 * time.Second, Transport: directTransport,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func resolveSubscription(ctx context.Context, client *http.Client, input string) (string, error) {
	value, _, err := resolveSubscriptionDetails(ctx, client, input)
	return value, err
}

func resolveSubscriptionDetails(ctx context.Context, client *http.Client, input string) (string, *subscription, error) {
	return resolveWithDecoder(ctx, client, input, nil)
}

type subscriptionDecoder func(context.Context, string) (string, error)

func resolveWithDecoder(ctx context.Context, client *http.Client, input string, decode subscriptionDecoder) (string, *subscription, error) {
	return resolveSubscriptionProgress(ctx, client, input, decode, nil)
}

func resolveSubscriptionProgress(ctx context.Context, client *http.Client, input string, decode subscriptionDecoder, progress func(string)) (string, *subscription, error) {
	if decode != nil {
		original := decode
		decoded := make(map[string]string)
		decode = func(ctx context.Context, link string) (string, error) {
			if value, ok := decoded[link]; ok {
				return value, nil
			}
			value, err := original(ctx, link)
			if err == nil {
				decoded[link] = value
			}
			return value, err
		}
	}
	var last error
	for _, agent := range []string{"UniNet/0.1", "sing-box", "v2rayN/6.60", "HiddifyNext"} {
		value, meta, err := resolveSubscriptionAgent(ctx, client, input, agent, decode, progress)
		if !errors.Is(err, errSubscriptionFormat) {
			return value, meta, err
		}
		last = err
	}
	return "", nil, last
}

func encryptedLink(value string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(value)), "happ://crypt")
}

func safeHTTPS(value string) *url.URL {
	u, err := url.Parse(strings.TrimSpace(value))
	if err != nil || u.Scheme != "https" || u.User != nil || !validServer(u.Hostname()) || u.Opaque != "" {
		return nil
	}
	if v := u.Port(); v != "" {
		if port, err := strconv.Atoi(v); err != nil || port < 1 || port > 65535 {
			return nil
		}
	}
	return u
}

func isHTTPSProxy(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && (u.Path == "" || u.Path == "/") && u.Port() != "" && (u.User != nil || u.Query().Get("proxy") == "1")
}

func resolveSubscriptionAgent(ctx context.Context, client *http.Client, input, agent string, decode subscriptionDecoder, progress func(string)) (string, *subscription, error) {
	value := strings.TrimSpace(input)
	visited := map[string]bool{}
	var source string
	var metadata subscription
	for i := 0; i < 8; i++ {
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
		if len(value) > maxSubscriptionBytes {
			return "", nil, errors.New("подписка слишком большая")
		}
		if visited[value] {
			return "", nil, errors.New("поставщик вернул зацикленную ссылку")
		}
		visited[value] = true
		switch {
		case encryptedLink(value):
			if decode == nil {
				return "", nil, errEncryptedSubscription
			}
			decoded, err := decode(ctx, value)
			if err != nil {
				return "", nil, err
			}
			if err := validateDecodedSubscription(decoded); err != nil {
				return "", nil, err
			}
			value, source, metadata = decoded, "", subscription{}
		case strings.HasPrefix(value, "happ://add/"):
			inner := strings.TrimPrefix(value, "happ://add/")
			if !strings.Contains(inner, "://") {
				if decoded, err := url.PathUnescape(inner); err == nil {
					inner = decoded
				}
				if !strings.Contains(inner, "://") {
					if decoded, err := decodeBase64(inner); err == nil {
						inner = string(decoded)
					}
				}
			}
			value = strings.TrimSpace(inner)
		case strings.HasPrefix(value, "happ://"):
			return "", nil, errors.New("этот тип ссылки Happ не содержит открытой подписки")
		case strings.HasPrefix(value, "https://") && !strings.ContainsAny(value, "\r\n") && !isHTTPSProxy(value):
			if source == "" {
				source = value
			}
			if progress != nil {
				progress("Ждём ответа поставщика VPN…")
			}
			next, headers, err := readSubscription(ctx, client, value, agent)
			if errors.Is(err, errEncryptedSubscription) && decode != nil && encryptedLink(next) {
				value = next
				continue
			}
			if err != nil {
				return "", nil, err
			}
			metadata = mergeSubscriptionHeaders(metadata, headers)
			value = next
		default:
			if source == "" {
				return value, nil, nil
			}
			if _, err := loadProfiles(value); err != nil {
				return "", nil, errSubscriptionFormat
			}
			metadata.URL = source
			metadata.UpdatedAt = time.Now().UTC()
			if metadata.Name == "" {
				metadata.Name = safeHTTPS(source).Hostname()
			}
			return value, &metadata, nil
		}
	}
	return "", nil, errors.New("слишком много перенаправлений подписки")
}

func readSubscription(ctx context.Context, client *http.Client, address, agent string) (string, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil || safeHTTPS(address) == nil {
		return "", nil, errors.New("некорректная HTTPS-ссылка подписки")
	}
	req.Header.Set("User-Agent", agent)
	req.Header.Set("Accept", "text/plain, application/json, application/octet-stream, */*")
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return "", nil, errors.New("поставщик VPN не ответил вовремя")
		}
		return "", nil, errors.New("не удалось загрузить HTTPS-подписку")
	}
	defer resp.Body.Close()
	if strings.TrimSpace(resp.Header.Get("x-relay-crypt5-provider")) != "" {
		return "", nil, errHappRelay
	}
	if next := resp.Header.Get("Location"); encryptedLink(next) {
		return next, nil, errEncryptedSubscription
	}
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		next, err := resp.Location()
		if err != nil {
			return "", nil, errors.New("поставщик вернул некорректное перенаправление")
		}
		if next.Scheme == "http" {
			return "", nil, errors.New("поставщик перенаправил подписку на незащищённую HTTP-страницу")
		}
		return next.String(), resp.Header, nil
	case http.StatusOK:
	case http.StatusForbidden, http.StatusNotAcceptable:
		return "", nil, errSubscriptionFormat
	default:
		return "", nil, fmt.Errorf("поставщик подписки вернул HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionBytes+1))
	if errors.Is(err, context.DeadlineExceeded) {
		return "", nil, errors.New("поставщик VPN не завершил загрузку вовремя")
	}
	if err != nil || len(data) > maxSubscriptionBytes {
		return "", nil, errors.New("подписка слишком большая или недоступна")
	}
	value := strings.TrimSpace(strings.TrimPrefix(string(data), "\ufeff"))
	if strings.HasPrefix(value, "<") {
		return "", nil, errSubscriptionFormat
	}
	return value, resp.Header, nil
}

func mergeSubscriptionHeaders(s subscription, h http.Header) subscription {
	if title := strings.TrimSpace(h.Get("profile-title")); title != "" {
		if body, ok := strings.CutPrefix(title, "base64:"); ok {
			if decoded, err := decodeBase64(body); err == nil {
				title = string(decoded)
			} else {
				title = ""
			}
		}
		if title != "" && len(title) <= 160 && !strings.ContainsAny(title, "\r\n\x00") {
			s.Name = title
		}
	}
	if hours, err := strconv.Atoi(strings.TrimSpace(h.Get("profile-update-interval"))); err == nil && hours >= 0 && h.Get("profile-update-interval") != "" {
		s.UpdateHours = min(hours, 168)
	}
	for _, key := range []string{"profile-web-page-url", "support-url"} {
		if u := safeHTTPS(h.Get(key)); u != nil && len(u.String()) <= 2048 {
			s.WebURL = u.String()
			break
		}
	}
	for _, part := range strings.Split(h.Get("subscription-userinfo"), ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		if err != nil {
			continue
		}
		switch strings.TrimSpace(k) {
		case "upload":
			s.Upload, s.HasUsage = n, true
		case "download":
			s.Download, s.HasUsage = n, true
		case "total":
			s.Total, s.HasUsage = n, true
		case "expire":
			if n <= 253402300799 {
				s.Expire = int64(n)
			}
		}
	}
	return s
}
