package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func subscriptionID(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:12])
}

func protectSubscriptionURL(value string) ([]byte, error) {
	data := []byte(value)
	if len(data) == 0 {
		return nil, errors.New("пустой URL подписки")
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(out.Data))))
	return slices.Clone(unsafe.Slice(out.Data, out.Size)), nil
}

func subscriptionURL(s subscription) (string, error) {
	if len(s.ProtectedURL) == 0 {
		return "", errors.New("адрес подписки недоступен")
	}
	in := windows.DataBlob{Size: uint32(len(s.ProtectedURL)), Data: &s.ProtectedURL[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", errors.New("не удалось открыть сохранённый адрес подписки")
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(out.Data))))
	return string(unsafe.Slice(out.Data, out.Size)), nil
}

func (e *engine) saveSubscription(address, body string, meta subscription) error {
	u := safeHTTPS(address)
	if u == nil || len(address) > 4096 {
		return errors.New("некорректный адрес подписки")
	}
	imported, err := loadProfiles(body)
	if err != nil {
		return err
	}
	meta.ID = subscriptionID(address)
	if len(e.prefs.Subscriptions) >= 40 && !slices.ContainsFunc(e.prefs.Subscriptions, func(s subscription) bool { return s.ID == meta.ID }) {
		return errors.New("максимум 40 подписок")
	}
	meta.ProtectedURL, err = protectSubscriptionURL(address)
	if err != nil {
		return err
	}
	if meta.Name == "" || len(meta.Name) > 160 {
		meta.Name = u.Hostname()
	}
	meta.UpdatedAt = time.Now().UTC()
	meta.UpdateHours = max(0, min(168, meta.UpdateHours))
	meta.LastError = ""
	meta.RetryAt = time.Time{}
	meta.URL = ""
	if page := safeHTTPS(meta.WebURL); page != nil && (!strings.EqualFold(page.Host, u.Host) || page.Path != u.Path) {
		page.RawQuery, page.Fragment, page.ForceQuery = "", "", false
		meta.WebURL = page.String()
	} else {
		meta.WebURL = ""
	}
	return e.replaceSubscription(meta, imported)
}

func (e *engine) replaceSubscription(meta subscription, imported []profile) error {
	oldProfiles, oldSubs, oldActive := e.prefs.Profiles, e.prefs.Subscriptions, e.prefs.Active
	previous := e.activeProfile()
	next := make([]profile, 0, len(oldProfiles)+len(imported))
	for _, p := range oldProfiles {
		if p.SubscriptionID != meta.ID {
			next = append(next, p)
		}
	}
	first := len(next)
	known := map[string]bool{}
	for _, p := range oldProfiles {
		if p.SubscriptionID == meta.ID {
			known[p.ID] = true
		}
	}
	seen := map[string]bool{}
	for _, p := range imported {
		p.ID = subscriptionID(meta.ID + ":" + p.ID)
		if seen[p.ID] {
			continue
		}
		seen[p.ID] = true
		if len(next) >= 300 {
			break
		}
		p.SubscriptionID = meta.ID
		if known[p.ID] {
			idx := slices.IndexFunc(oldProfiles, func(past profile) bool { return past.ID == p.ID })
			p.PingMS = oldProfiles[idx].PingMS
		}
		next = append(next, p)
	}
	if len(next) == first {
		return errors.New("нет места для серверов подписки")
	}
	active := oldActive
	if previous.SubscriptionID == meta.ID {
		candidates := next[first:]
		active = candidates[0].ID
		for _, match := range []func(profile) bool{
			func(p profile) bool { return p.ID == oldActive },
			func(p profile) bool { return p.Name == previous.Name && p.Endpoint == previous.Endpoint },
			func(p profile) bool { return p.Name == previous.Name },
			func(p profile) bool { return p.Endpoint == previous.Endpoint },
		} {
			if idx := slices.IndexFunc(candidates, match); idx >= 0 {
				active = candidates[idx].ID
				break
			}
		}
	} else if active == "" {
		active = next[first].ID
	}
	subscriptions := slices.Clone(oldSubs)
	if idx := slices.IndexFunc(subscriptions, func(s subscription) bool { return s.ID == meta.ID }); idx >= 0 {
		subscriptions[idx] = meta
	} else {
		subscriptions = append(subscriptions, meta)
	}
	e.prefs.Profiles, e.prefs.Subscriptions, e.prefs.Active = next, subscriptions, active
	restore := func() { e.prefs.Profiles, e.prefs.Subscriptions, e.prefs.Active = oldProfiles, oldSubs, oldActive }
	if e.activeProfile().Raw != previous.Raw && e.procs["vpn"].running() {
		return e.reconfigureVPN(restore)
	}
	if err := e.save(); err != nil {
		restore()
		return err
	}
	return nil
}

func (e *engine) refreshSubscriptions(id string) error {
	batch, cancel := context.WithTimeout(e.ctx, 2*time.Minute)
	defer cancel()
	var failures []error
	found := false
	for _, s := range slices.Clone(e.prefs.Subscriptions) {
		if id != "" && s.ID != id {
			continue
		}
		found = true
		if batch.Err() != nil {
			failures = append(failures, errors.New("время обновления истекло"))
			break
		}
		if err := e.refreshOneSubscriptionContext(batch, s, subscriptionClient); err != nil {
			failures = append(failures, err)
		}
	}
	if !found {
		return errors.New("подписка не найдена")
	}
	return errors.Join(failures...)
}

func (e *engine) refreshOneSubscription(s subscription, client *http.Client) error {
	return e.refreshOneSubscriptionContext(e.ctx, s, client)
}

func (e *engine) refreshOneSubscriptionContext(parent context.Context, s subscription, client *http.Client) error {
	address, err := subscriptionURL(s)
	if err == nil {
		ctx, cancel := context.WithTimeout(parent, 35*time.Second)
		defer cancel()
		body, meta, fetchErr := resolveSubscriptionDetails(ctx, client, address)
		err = fetchErr
		if err == nil {
			if meta == nil {
				err = errors.New("адрес больше не отдаёт подписку")
			} else {
				err = e.saveSubscription(address, body, *meta)
			}
		}
	}
	if err != nil {
		i := slices.IndexFunc(e.prefs.Subscriptions, func(item subscription) bool { return item.ID == s.ID })
		if i >= 0 {
			e.prefs.Subscriptions[i].LastError = "Последнее обновление не удалось"
			e.prefs.Subscriptions[i].RetryAt = time.Now().Add(time.Hour).UTC()
			_ = e.save()
		}
	}
	return err
}

func (e *engine) automaticSubscriptions() {
	if !e.mu.TryLock() {
		return
	}
	defer e.mu.Unlock()
	now := time.Now()
	for _, s := range e.prefs.Subscriptions {
		if s.UpdateHours <= 0 || s.UpdateHours > 168 || s.RetryAt.After(now) || s.UpdatedAt.Add(time.Duration(s.UpdateHours)*time.Hour).After(now) {
			continue
		}
		e.publish("Обновление подписки")
		_ = e.refreshOneSubscription(s, subscriptionClient)
		e.publish("")
		return
	}
}

func (e *engine) deleteSubscription(id string) error {
	if id == "" || !slices.ContainsFunc(e.prefs.Subscriptions, func(s subscription) bool { return s.ID == id }) {
		return errors.New("подписка не найдена")
	}
	active := e.activeProfile()
	if active.SubscriptionID == id && e.procs["vpn"].running() {
		return errors.New("отключите VPN перед удалением активной подписки")
	}
	oldProfiles, oldSubs, oldActive := e.prefs.Profiles, e.prefs.Subscriptions, e.prefs.Active
	e.prefs.Subscriptions = slices.DeleteFunc(slices.Clone(oldSubs), func(s subscription) bool { return s.ID == id })
	e.prefs.Profiles = slices.DeleteFunc(slices.Clone(oldProfiles), func(p profile) bool { return p.SubscriptionID == id })
	if active.SubscriptionID == id {
		e.prefs.Active = ""
		if len(e.prefs.Profiles) > 0 {
			e.prefs.Active = e.prefs.Profiles[0].ID
		}
	}
	if err := e.save(); err != nil {
		e.prefs.Profiles, e.prefs.Subscriptions, e.prefs.Active = oldProfiles, oldSubs, oldActive
		return err
	}
	return nil
}

func (e *engine) pingProfiles(id string) error {
	var indexes []int
	for i, p := range e.prefs.Profiles {
		if id == "" || p.SubscriptionID == id {
			indexes = append(indexes, i)
		}
	}
	if len(indexes) == 0 {
		return errors.New("нет серверов для измерения")
	}
	return e.measureProfileLatencies(indexes)
}

func (e *engine) selectFastest(id string) error {
	var best profile
	for _, p := range e.prefs.Profiles {
		if (id == "" || p.SubscriptionID == id) && p.PingMS > 0 && (best.ID == "" || p.PingMS < best.PingMS) {
			best = p
		}
	}
	if best.ID == "" {
		return errors.New("нет успешных замеров HTTPS. Сначала измерьте задержку серверов")
	}
	return e.selectProfile(best.ID)
}
