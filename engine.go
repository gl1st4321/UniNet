package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type preferences struct {
	Profiles      []profile          `json:"profiles"`
	Active        string             `json:"active"`
	Routing       routing            `json:"routing"`
	Versions      map[string]string  `json:"versions"`
	Previous      string             `json:"previous"`
	Strategy      string             `json:"strategy"`
	Secret        string             `json:"secret"`
	AutoUpdate    bool               `json:"autoUpdate"`
	Zapret        zapretSettings     `json:"zapret"`
	Autopilot     *autopilotSettings `json:"autopilot,omitempty"`
	MasterModules []string           `json:"masterModules,omitempty"`
	Subscriptions []subscription     `json:"subscriptions,omitempty"`
	ExternalMode  bool               `json:"externalMode,omitempty"`
	DNSSettings   *dnsSettings       `json:"dnsSettings,omitempty"`
}

type state struct {
	Modules        map[string]bool   `json:"modules"`
	Versions       map[string]string `json:"versions"`
	Profiles       []profile         `json:"profiles"`
	Active         string            `json:"active"`
	Routing        routing           `json:"routing"`
	Strategy       string            `json:"strategy"`
	AutoUpdate     bool              `json:"autoUpdate"`
	Checks         []check           `json:"checks"`
	RobloxChecks   []check           `json:"robloxChecks,omitempty"`
	RobloxDNS      bool              `json:"robloxDns,omitempty"`
	TelegramLink   string            `json:"telegramLink,omitempty"`
	ProxyURL       string            `json:"proxyUrl,omitempty"`
	Busy           string            `json:"busy,omitempty"`
	PingMS         int64             `json:"pingMs,omitempty"`
	Country        string            `json:"country,omitempty"`
	DNSSettings    dnsSettings       `json:"dnsSettings"`
	Strategies     []string          `json:"strategies,omitempty"`
	ZapretProgress *strategyProgress `json:"zapretProgress,omitempty"`
	Conflicts      []legacyConflict  `json:"conflicts,omitempty"`
	Zapret         zapretOptions     `json:"zapret"`
	ZapretList     *zapretDocument   `json:"zapretList,omitempty"`
	Autopilot      autopilotState    `json:"autopilot"`
	MasterModules  []string          `json:"masterModules"`
	Subscriptions  []subscription    `json:"subscriptions"`
	ExternalMode   bool              `json:"externalMode,omitempty"`
}

type engine struct {
	ctx             context.Context
	root            string
	mu              sync.Mutex
	snapshot        atomic.Value
	prefs           preferences
	procs           map[string]*worker
	resolver        *resolver
	checks          []check
	robloxChecks    []check
	robloxResolver  *resolver
	pingMS          int64
	country         string
	proxyURL        string
	zapretProgress  *strategyProgress
	strategyVersion string
	strategyNames   []string
	conflicts       []legacyConflict
	auto            autopilotRuntime
}

func newEngine(ctx context.Context, root string) *engine {
	e := &engine{ctx: ctx, root: root, procs: map[string]*worker{}}
	e.prefs = preferences{AutoUpdate: true, Routing: routing{Mode: "selected"}, Versions: map[string]string{}}
	if data, err := os.ReadFile(e.prefsPath()); err == nil {
		var saved preferences
		if json.Unmarshal(data, &saved) == nil && saved.Versions != nil && validateRouting(saved.Routing) == nil {
			e.prefs = saved
		}
	}
	e.prefs.Zapret = e.prefs.Zapret.withDefaults()
	if e.prefs.Autopilot == nil {
		e.prefs.Autopilot = &autopilotSettings{Zapret: true, Telegram: true, Games: true}
	}
	if len(e.prefs.MasterModules) == 0 {
		e.prefs.MasterModules = []string{"zapret", "telegram"}
	}
	if e.prefs.DNSSettings == nil {
		e.prefs.DNSSettings = &dnsSettings{Profile: "ai", Backup: true}
	}
	e.auto = newAutopilot(root)
	e.publish("")
	go e.monitor()
	go e.monitorPing()
	return e
}

func (e *engine) prefsPath() string { return filepath.Join(e.root, "settings.json") }

func (e *engine) save() error {
	data, err := json.MarshalIndent(e.prefs, "", "  ")
	if err != nil {
		return err
	}
	return replaceFile(e.prefsPath(), data)
}

func replaceFile(path string, data []byte) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".write-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	_, writeErr := temp.Write(data)
	if err := errors.Join(writeErr, temp.Sync(), temp.Close()); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}

func (e *engine) publish(busy string) state {
	info := state{
		Modules: map[string]bool{
			"dns":        e.resolver != nil && !e.resolver.cloudflare,
			"cloudflare": e.resolver != nil && e.resolver.cloudflare,
			"proxy":      e.procs["proxy"].running(),
		},
		Versions: map[string]string{}, Profiles: []profile{}, Active: e.prefs.Active, Routing: e.prefs.Routing,
		Strategy: e.prefs.Strategy, AutoUpdate: e.prefs.AutoUpdate, Checks: slices.Clone(e.checks), Busy: busy,
		PingMS: e.pingMS, Zapret: e.prefs.Zapret.zapretOptions,
		Country:        e.country,
		RobloxChecks:   slices.Clone(e.robloxChecks),
		RobloxDNS:      e.robloxResolver != nil,
		DNSSettings:    *e.prefs.DNSSettings,
		ZapretProgress: e.zapretProgress,
		Conflicts:      slices.Clone(e.conflicts),
		Autopilot:      autopilotState{Settings: *e.prefs.Autopilot, Zapret: e.auto.owned["zapret"], Telegram: e.auto.owned["telegram"], Games: e.auto.games, WaitingZapret: e.auto.waitingZapret},
		MasterModules:  slices.Clone(e.prefs.MasterModules),
		ExternalMode:   e.prefs.ExternalMode,
		Subscriptions:  make([]subscription, 0, len(e.prefs.Subscriptions)),
	}
	info.DNSSettings.Domains = slices.Clone(info.DNSSettings.Domains)
	if version := e.prefs.Versions["zapret"]; version != e.strategyVersion {
		e.strategyVersion = version
		e.strategyNames = nil
		if safeVersion.MatchString(version) {
			e.strategyNames = strategies(e.componentDir("zapret", version))
		}
	}
	info.Strategies = slices.Clone(e.strategyNames)
	if info.Modules["proxy"] {
		info.ProxyURL = e.proxyURL
	}
	for _, s := range e.prefs.Subscriptions {
		s.URL, s.ProtectedURL, s.RetryAt = "", nil, time.Time{}
		info.Subscriptions = append(info.Subscriptions, s)
	}
	info.Routing.Apps = slices.Clone(info.Routing.Apps)
	info.Routing.DisabledApps = slices.Clone(info.Routing.DisabledApps)
	info.Routing.AppRoutes = maps.Clone(info.Routing.AppRoutes)
	info.Routing.DomainRoutes = maps.Clone(info.Routing.DomainRoutes)
	for name, version := range e.prefs.Versions {
		info.Versions[name] = version
	}
	for name := range sources {
		info.Modules[name] = e.procs[name].running()
	}
	for _, p := range e.prefs.Profiles {
		p.Raw = ""
		info.Profiles = append(info.Profiles, p)
	}
	if info.Modules["telegram"] {
		info.TelegramLink = "tg://proxy?server=127.0.0.1&port=1443&secret=" + e.prefs.Secret
	}
	e.snapshot.Store(info)
	return info
}

func (e *engine) monitor() {
	refresh := time.NewTicker(5 * time.Second)
	defer refresh.Stop()
	update := time.NewTicker(12 * time.Hour)
	defer update.Stop()
	subscriptions := time.NewTicker(time.Minute)
	defer subscriptions.Stop()
	initial := time.NewTimer(30 * time.Second)
	defer initial.Stop()
	e.mu.Lock()
	_ = removeDNS(e.root)
	if err := e.stopRobloxDNS(); err == nil && e.prefs.Routing.RobloxProxy {
		_ = e.startRobloxDNS()
	}
	e.publish("")
	e.mu.Unlock()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-refresh.C:
			if e.mu.TryLock() {
				changed := false
				for name, proc := range e.procs {
					if !proc.running() {
						e.stopWorker(name)
						changed = true
					}
				}
				if e.prefs.Autopilot.Enabled {
					e.automaticModules()
					changed = true
				}
				if changed {
					e.publish("")
				}
				e.mu.Unlock()
			}
		case <-update.C:
			e.automaticUpdate()
		case <-subscriptions.C:
			e.automaticSubscriptions()
		case <-initial.C:
			e.automaticUpdate()
		}
	}
}

var vpnProbeClient = &http.Client{
	Timeout: 7 * time.Second,
	Transport: &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "127.0.0.1:17891"}), DisableKeepAlives: true,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (e *engine) monitorPing() {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			if e.mu.TryLock() {
				proc := e.procs["vpn"]
				e.mu.Unlock()
				if proc.running() {
					e.measurePing(proc)
				}
			}
		}
	}
}

func probeVPN(ctx context.Context) (time.Duration, error) {
	return quickProbe(ctx, "https://www.cloudflare.com/cdn-cgi/trace", vpnProbeClient)
}

func traceCountry(body string) string {
	for _, line := range strings.Split(body, "\n") {
		value, ok := strings.CutPrefix(strings.TrimSpace(line), "loc=")
		if ok && len(value) == 2 && value != "XX" && value[0] >= 'A' && value[0] <= 'Z' && value[1] >= 'A' && value[1] <= 'Z' {
			return value
		}
	}
	return ""
}

func probeVPNLocation(ctx context.Context) (time.Duration, string, error) {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := vpnProbeClient.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, "", fmt.Errorf("Cloudflare вернул HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return elapsed, "", nil
	}
	return elapsed, traceCountry(string(body)), nil
}

func (e *engine) setVPNProbe(elapsed time.Duration, country string, err error) {
	e.pingMS, e.country = -1, ""
	if err == nil {
		e.pingMS, e.country = max(1, elapsed.Milliseconds()), country
	}
}

func (e *engine) measurePing(proc *worker) {
	elapsed, country, err := probeVPNLocation(e.ctx)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ctx.Err() != nil || e.procs["vpn"] != proc || !proc.running() {
		return
	}
	e.setVPNProbe(elapsed, country, err)
	e.publish("")
}

func (e *engine) automaticUpdate() {
	if !e.mu.TryLock() {
		return
	}
	defer e.mu.Unlock()
	if e.prefs.AutoUpdate && e.prefs.Strategy != "" && e.prefs.Versions["zapret"] != "" && !e.procs["vpn"].running() {
		e.publish("Автообновление Zapret")
		_ = e.updateZapret(false)
		e.publish("")
	}
}

func (e *engine) close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for name := range e.procs {
		e.stopWorker(name)
	}
	_ = e.stopDNS()
	_ = e.stopRobloxDNS()
}

func (e *engine) stopWorker(name string) {
	e.procs[name].close()
	delete(e.procs, name)
	if name == "vpn" {
		e.pingMS, e.country = 0, ""
		_ = os.Remove(filepath.Join(e.root, "vpn.json"))
	}
	if name == "proxy" {
		e.proxyURL = ""
		_ = os.Remove(filepath.Join(e.root, "local-proxy.json"))
	}
}

func (e *engine) stopDNS() error {
	if err := removeDNS(e.root); err != nil {
		return err
	}
	if e.resolver != nil {
		e.resolver.close()
		e.resolver = nil
	}
	return nil
}

func (e *engine) resetNetwork() error {
	old := e.prefs.Autopilot
	if old.Enabled {
		disabled := *old
		disabled.Enabled = false
		e.prefs.Autopilot = &disabled
		if err := e.save(); err != nil {
			e.prefs.Autopilot = old
			return err
		}
	}
	for name := range e.procs {
		e.stopWorker(name)
	}
	clear(e.auto.owned)
	clear(e.auto.suppressed)
	clear(e.auto.retry)
	e.auto.games, e.auto.waitingZapret = false, false
	ctx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	defer cancel()
	return errors.Join(e.stopDNS(), e.setRobloxImages(false), runPowerShell(ctx, "Clear-DnsClientCache"))
}

func (e *engine) handle(r request) (state, error) {
	if r.Action == "state" {
		return e.snapshot.Load().(state), nil
	}
	if r.Action == "tray-state" {
		info := e.snapshot.Load().(state)
		return state{Modules: info.Modules, Busy: info.Busy, MasterModules: info.MasterModules, ExternalMode: info.ExternalMode}, nil
	}
	if !e.mu.TryLock() {
		return e.snapshot.Load().(state), errors.New("дождитесь окончания текущей операции")
	}
	defer e.mu.Unlock()
	labels := map[string]string{"toggle": "Переключение модуля", "update": "Проверка обновления", "test": "Проверка стратегий Zapret", "import": "Импорт подписки", "routing": "Применение маршрутов", "bypass": "Применение прямого маршрута", "select": "Выбор сервера", "delete": "Удаление сервера", "rollback": "Откат Zapret", "diagnostics": "Проверка сети", "auto": "Сохранение настроек"}
	labels["zapret-options"] = "Применение настроек Zapret"
	labels["zapret-list"] = "Загрузка списка Zapret"
	labels["zapret-save-list"] = "Сохранение списка Zapret"
	labels["zapret-reset-list"] = "Восстановление списка Flowseal"
	labels["autopilot"] = "Настройка автопилота"
	labels["network-reset"] = "Остановка сетевых модулей UniNet"
	labels["master"] = "Переключение выбранных модулей"
	labels["master-options"] = "Сохранение набора модулей"
	labels["ping"] = "Измерение задержки VPN"
	labels["roblox-route"] = "Настройка маршрута картинок Roblox"
	labels["roblox-check"] = "Проверка картинок Roblox"
	labels["rutracker-vpn"] = "Настройка маршрута RuTracker"
	labels["rutracker-zapret"] = "Настройка списка Zapret для RuTracker"
	labels["zapret-strategies"] = "Чтение стратегий Zapret"
	labels["zapret-strategy"] = "Применение стратегии Zapret"
	labels["test-quick"] = "Быстрая проверка Zapret"
	labels["conflict-scan"] = "Поиск старых служб"
	labels["conflict-cleanup"] = "Чистка выбранных служб"
	labels["dns-settings"] = "Применение DNS-профиля"
	labels["refresh-subscription"] = "Обновление подписки"
	labels["delete-subscription"] = "Удаление подписки"
	labels["ping-profiles"] = "Измерение задержки серверов"
	labels["select-fastest"] = "Выбор самого быстрого сервера"
	labels["external-mode"] = "Переключение совместимости с внешним VPN"
	label, ok := labels[r.Action]
	if !ok {
		return e.snapshot.Load().(state), errors.New("неизвестная операция")
	}
	e.publish(label)
	var err error
	var list *zapretDocument
	switch r.Action {
	case "toggle":
		err = e.manualToggle(r.Module, r.Enabled)
	case "master":
		err = e.toggleMaster(r.Enabled)
	case "master-options":
		err = e.saveMaster(r.Modules)
	case "ping":
		if e.procs["vpn"].running() {
			e.setVPNProbe(probeVPNLocation(e.ctx))
		}
	case "zapret-strategies":
		_, err = e.component("zapret")
	case "zapret-strategy":
		err = e.selectZapretStrategy(r.Value)
	case "test-quick":
		err = e.updateZapretMode(true, true)
	case "conflict-scan":
		e.conflicts, err = scanLegacyConflicts(e.root)
	case "conflict-cleanup":
		err = e.cleanupConflicts(r.Modules, r.Enabled)
	case "dns-settings":
		err = e.setDNSSettings(r.DNS)
	case "autopilot":
		err = e.setAutopilot(r.Autopilot)
	case "network-reset":
		err = e.resetNetwork()
	case "update":
		err = e.updateZapret(false)
	case "test":
		err = e.updateZapret(true)
	case "rollback":
		err = e.rollbackZapret()
	case "diagnostics":
		e.diagnose()
	case "roblox-route":
		err = e.setRobloxImages(r.Enabled)
	case "rutracker-vpn":
		rules := e.prefs.Routing
		rules.RuTrackerProxy = r.Enabled
		err = e.setSiteRoute(rules)
	case "rutracker-zapret":
		next := e.prefs.Zapret
		next.RuTracker = r.Enabled
		err = e.applyZapretSettings(next)
	case "roblox-check":
		e.robloxChecks = checkRoblox(e.ctx, e.procs["vpn"].running())
	case "auto":
		previous := e.prefs.AutoUpdate
		e.prefs.AutoUpdate = r.Enabled
		if err = e.save(); err != nil {
			e.prefs.AutoUpdate = previous
		}
	case "import":
		if r.Subscription != nil && r.SubscriptionURL != "" {
			err = e.saveSubscription(r.SubscriptionURL, r.Value, *r.Subscription)
		} else {
			err = e.importProfiles(r.Value)
		}
	case "refresh-subscription":
		err = e.refreshSubscriptions(r.Value)
	case "delete-subscription":
		err = e.deleteSubscription(r.Value)
	case "ping-profiles":
		err = e.pingProfiles(r.Value)
	case "select-fastest":
		err = e.selectFastest(r.Value)
	case "external-mode":
		old := e.prefs.ExternalMode
		e.prefs.ExternalMode = r.Enabled
		if err = e.save(); err != nil {
			e.prefs.ExternalMode = old
		} else if r.Enabled {
			e.stopWorker("vpn")
		}
	case "routing":
		r.Routing.ZapretDirect = e.prefs.Routing.ZapretDirect
		r.Routing.TelegramDirect = e.prefs.Routing.TelegramDirect
		r.Routing.RobloxProxy = e.prefs.Routing.RobloxProxy
		r.Routing.RuTrackerProxy = e.prefs.Routing.RuTrackerProxy
		err = e.setRoute(r.Routing)
	case "bypass":
		rules := e.prefs.Routing
		switch r.Module {
		case "zapret":
			rules.ZapretDirect = r.Enabled
		case "telegram":
			rules.TelegramDirect = r.Enabled
		default:
			return e.publish(""), errors.New("неизвестный прямой маршрут")
		}
		err = e.setRoute(rules)
	case "select":
		err = e.selectProfile(r.Value)
	case "delete":
		err = e.deleteProfile(r.Value)
	case "zapret-options":
		next := e.prefs.Zapret
		r.Zapret.RuTracker = next.RuTracker
		next.zapretOptions = r.Zapret
		err = e.applyZapretSettings(next)
	case "zapret-list", "zapret-save-list", "zapret-reset-list":
		var doc zapretDocument
		if r.Action == "zapret-list" {
			doc, err = e.readZapretList(r.Value)
		} else {
			doc, err = e.editZapretList(r.Value, r.Text, r.Action == "zapret-reset-list")
		}
		if err == nil {
			list = &doc
		}
	}
	result := e.publish("")
	result.ZapretList = list
	return result, err
}

func (e *engine) component(name string) (string, error) {
	src := sources[name]
	if version := e.prefs.Versions[name]; safeVersion.MatchString(version) {
		dir := e.componentDir(name, version)
		if _, err := os.Stat(filepath.Join(dir, src.file)); err == nil {
			return dir, nil
		}
	}
	info, err := latest(e.ctx, src)
	if err != nil {
		return "", err
	}
	dir, err := stageRelease(e.ctx, e.root, name, src, info)
	if err != nil {
		return "", err
	}
	old := e.prefs.Versions[name]
	e.prefs.Versions[name] = info.Tag
	if err := e.save(); err != nil {
		e.prefs.Versions[name] = old
		return "", err
	}
	return dir, nil
}

func (e *engine) componentDir(name, version string) string {
	return filepath.Join(e.root, "components", name, version)
}

func (e *engine) toggle(name string, on bool) error {
	if name == "dns" || name == "cloudflare" {
		cloudflare := name == "cloudflare"
		if !on {
			if e.resolver != nil && e.resolver.cloudflare == cloudflare {
				return e.stopDNS()
			}
			return nil
		}
		if e.resolver != nil {
			if e.resolver.cloudflare == cloudflare {
				return nil
			}
			return errors.New("сначала отключите текущий DNS-модуль в обзоре")
		}
		if err := removeDNS(e.root); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(e.ctx, 20*time.Second)
		defer cancel()
		// DNS queries must use the service lifetime after the setup request ends.
		settings := *e.prefs.DNSSettings
		if cloudflare {
			settings = dnsSettings{Profile: "cloudflare"}
		}
		resolver, err := startDNS(ctx, e.ctx, e.root, settings)
		e.resolver = resolver
		return err
	}
	if name == "proxy" {
		if !on {
			e.stopWorker(name)
			return nil
		}
		return e.startLocalProxy()
	}
	if _, ok := sources[name]; !ok {
		return errors.New("неизвестный модуль")
	}
	if !on {
		e.stopWorker(name)
		return nil
	}
	if e.procs[name].running() {
		return nil
	}
	e.stopWorker(name)
	switch name {
	case "zapret":
		if e.prefs.Strategy == "" {
			if e.procs["vpn"].running() {
				return errors.New("отключите VPN перед первым тестом Zapret")
			}
			if err := e.updateZapret(true); err != nil {
				return err
			}
		}
		dir, err := e.component("zapret")
		if err != nil {
			return err
		}
		e.procs[name], err = e.launchZapret(dir, e.prefs.Strategy, filepath.Join(e.root, "zapret.log"))
		return err
	case "telegram":
		return e.startTelegram()
	case "vpn":
		return e.startVPN()
	}
	return nil
}

func (e *engine) updateZapret(force bool) error {
	return e.updateZapretMode(force, false)
}

func (e *engine) updateZapretMode(force, quick bool) error {
	if e.procs["vpn"].running() {
		return errors.New("отключите VPN, чтобы тест измерял прямой маршрут Zapret")
	}
	oldVersion, oldStrategy, oldPrevious := e.prefs.Versions["zapret"], e.prefs.Strategy, e.prefs.Previous
	info, err := latest(e.ctx, sources["zapret"])
	if err != nil {
		if !force || !safeVersion.MatchString(oldVersion) {
			return err
		}
		info.Tag = oldVersion
	}
	if info.Tag == oldVersion && !force && oldStrategy != "" {
		return nil
	}
	dir, err := stageRelease(e.ctx, e.root, "zapret", sources["zapret"], info)
	if err != nil {
		return err
	}
	wasRunning := e.procs["zapret"].running()
	e.stopWorker("zapret")
	log := filepath.Join(e.root, "zapret.log")
	restore := func(cause error) error {
		e.stopWorker("zapret")
		e.prefs.Versions["zapret"], e.prefs.Strategy, e.prefs.Previous = oldVersion, oldStrategy, oldPrevious
		if wasRunning && e.ctx.Err() == nil && oldVersion != "" && oldStrategy != "" {
			w, err := e.launchZapret(e.componentDir("zapret", oldVersion), oldStrategy, log)
			e.procs["zapret"] = w
			return errors.Join(cause, err)
		}
		return cause
	}
	defer func() { e.zapretProgress = nil }()
	strategy, checks, err := pickStrategy(e.ctx, dir, log, oldStrategy, e.prefs.Zapret, quick, func(progress strategyProgress) {
		e.zapretProgress = &progress
		e.publish("Проверка стратегий Zapret")
	})
	if err != nil {
		return restore(err)
	}
	if wasRunning {
		e.procs["zapret"], err = e.launchZapret(dir, strategy, log)
		if err != nil {
			return restore(err)
		}
	}
	if oldVersion != info.Tag && oldStrategy != "" {
		e.prefs.Previous = oldVersion + "|" + oldStrategy
	}
	e.prefs.Versions["zapret"], e.prefs.Strategy = info.Tag, strategy
	if err := e.save(); err != nil {
		return restore(err)
	}
	e.checks = checks
	return nil
}

func (e *engine) rollbackZapret() error {
	version, strategy, ok := splitPrevious(e.prefs.Previous)
	if !ok {
		return errors.New("предыдущая рабочая версия ещё не сохранена")
	}
	dir := e.componentDir("zapret", version)
	if !slices.Contains(strategies(dir), strategy) {
		return errors.New("стратегия предыдущей версии недоступна")
	}
	old, oldStrategy, previous := e.prefs.Versions["zapret"], e.prefs.Strategy, e.prefs.Previous
	wasRunning := e.procs["zapret"].running()
	log := filepath.Join(e.root, "zapret.log")
	restart := func(dir, strategy string) error {
		if !wasRunning {
			return nil
		}
		e.stopWorker("zapret")
		w, err := e.launchZapret(dir, strategy, log)
		e.procs["zapret"] = w
		return err
	}
	if err := restart(dir, strategy); err != nil {
		return errors.Join(err, restart(e.componentDir("zapret", old), oldStrategy))
	}
	e.prefs.Versions["zapret"], e.prefs.Strategy, e.prefs.Previous = version, strategy, old+"|"+oldStrategy
	if err := e.save(); err != nil {
		e.prefs.Versions["zapret"], e.prefs.Strategy, e.prefs.Previous = old, oldStrategy, previous
		return errors.Join(err, restart(e.componentDir("zapret", old), oldStrategy))
	}
	return nil
}

func (e *engine) startTelegram() error {
	dir, err := e.component("telegram")
	if err != nil {
		return err
	}
	configuration := filepath.Join(dir, "TgWsProxy_data")
	if err := os.MkdirAll(configuration, 0700); err != nil {
		return err
	}
	if e.prefs.Secret == "" {
		var secret [16]byte
		if _, err := rand.Read(secret[:]); err != nil {
			return err
		}
		e.prefs.Secret = hex.EncodeToString(secret[:])
		if err := e.save(); err != nil {
			e.prefs.Secret = ""
			return err
		}
	}
	if portOpen(e.ctx, "127.0.0.1:1443") {
		return errors.New("порт 1443 занят другим приложением")
	}
	config, err := json.Marshal(map[string]any{"host": "127.0.0.1", "port": 1443, "secret": e.prefs.Secret, "check_updates": false, "log_max_mb": 2, "pool_size": 2})
	if err != nil {
		return err
	}
	for _, file := range []string{".first_run_done_mtproto", ".ipv6_warned"} {
		if err := os.WriteFile(filepath.Join(configuration, file), nil, 0600); err != nil {
			return err
		}
	}
	if err := replaceFile(filepath.Join(configuration, "config.json"), config); err != nil {
		return err
	}
	proc, err := startWorker(e.ctx, dir, filepath.Join(dir, sources["telegram"].file), "", "--portable")
	if err != nil {
		return err
	}
	if err := waitPort(e.ctx, proc, "127.0.0.1:1443", 25*time.Second); err != nil {
		proc.close()
		return err
	}
	e.procs["telegram"] = proc
	return nil
}

func (e *engine) activeProfile() profile {
	for _, p := range e.prefs.Profiles {
		if p.ID == e.prefs.Active {
			return p
		}
	}
	return profile{}
}

func (e *engine) startVPN() error {
	if e.prefs.ExternalMode {
		return errors.New("выключите режим «Внешний VPN без TUN UniNet» во вкладке VPN")
	}
	p := e.activeProfile()
	if p.ID == "" {
		return errors.New("сначала импортируйте ключ и выберите сервер")
	}
	if _, out, err := parseProfile(p.Raw); err == nil && (out["type"] == "socks" || out["type"] == "http") {
		host, _, _ := net.SplitHostPort(p.Endpoint)
		if loopbackHost(host) && !portOpen(e.ctx, p.Endpoint) {
			return fmt.Errorf("локальный прокси %s не запущен. Включите Proxy-режим во внешнем клиенте и повторите подключение", p.Endpoint)
		}
	}
	rules := e.prefs.Routing
	rules.AutoGames = e.prefs.Autopilot.gameRoutes()
	data, err := vpnConfig(p, rules)
	if err != nil {
		return err
	}
	if portOpen(e.ctx, "127.0.0.1:17891") {
		return errors.New("локальный порт VPN занят")
	}
	dir, err := e.component("vpn")
	if err != nil {
		return err
	}
	file := filepath.Join(e.root, "vpn.json")
	if err := replaceFile(file, data); err != nil {
		return err
	}
	proc, err := startWorker(e.ctx, dir, filepath.Join(dir, sources["vpn"].file), filepath.Join(e.root, "vpn.log"), "run", "-c", file)
	if err != nil {
		_ = os.Remove(file)
		return err
	}
	if err := waitPort(e.ctx, proc, "127.0.0.1:17891", 12*time.Second); err == nil {
		err = proc.warmup(e.ctx, 900*time.Millisecond)
		if err == nil {
			e.procs["vpn"] = proc
			go e.measurePing(proc)
			return nil
		}
	} else {
		proc.close()
		_ = os.Remove(file)
		return err
	}
	proc.close()
	_ = os.Remove(file)
	return errors.New("ядро VPN завершилось при настройке TUN")
}

func (e *engine) importProfiles(raw string) error {
	imported, err := loadProfiles(raw)
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, p := range e.prefs.Profiles {
		known[p.ID] = true
	}
	old, active := slices.Clone(e.prefs.Profiles), e.prefs.Active
	for _, p := range imported {
		if len(e.prefs.Profiles) >= 300 {
			break
		}
		if !known[p.ID] {
			e.prefs.Profiles = append(e.prefs.Profiles, p)
			known[p.ID] = true
		}
	}
	if e.prefs.Active == "" && len(e.prefs.Profiles) > 0 {
		e.prefs.Active = e.prefs.Profiles[0].ID
	}
	if err := e.save(); err != nil {
		e.prefs.Profiles, e.prefs.Active = old, active
		return err
	}
	return nil
}

func (e *engine) setSiteRoute(rules routing) error {
	if hasVPNTargets(rules) || !e.procs["vpn"].running() {
		return e.setRoute(rules)
	}
	old := e.prefs.Routing
	e.prefs.Routing = rules
	if err := e.save(); err != nil {
		e.prefs.Routing = old
		return err
	}
	e.stopWorker("vpn")
	return nil
}

func (e *engine) setRoute(value routing) error {
	if err := validateRouting(value); err != nil {
		return err
	}
	old := e.prefs.Routing
	e.prefs.Routing = value
	return e.reconfigureVPN(func() { e.prefs.Routing = old })
}

func (e *engine) selectProfile(id string) error {
	if !slices.ContainsFunc(e.prefs.Profiles, func(p profile) bool { return p.ID == id }) {
		return errors.New("сервер не найден")
	}
	old := e.prefs.Active
	e.prefs.Active = id
	return e.reconfigureVPN(func() { e.prefs.Active = old })
}

func (e *engine) deleteProfile(id string) error {
	if id == e.prefs.Active && e.procs["vpn"].running() {
		return errors.New("отключите VPN перед удалением текущего сервера")
	}
	old, active := slices.Clone(e.prefs.Profiles), e.prefs.Active
	e.prefs.Profiles = slices.DeleteFunc(e.prefs.Profiles, func(p profile) bool { return p.ID == id })
	if e.prefs.Active == id {
		e.prefs.Active = ""
		if len(e.prefs.Profiles) > 0 {
			e.prefs.Active = e.prefs.Profiles[0].ID
		}
	}
	if err := e.save(); err != nil {
		e.prefs.Profiles, e.prefs.Active = old, active
		return err
	}
	return nil
}

func (e *engine) reconfigureVPN(restore func()) error {
	active := e.procs["vpn"].running()
	if active {
		e.stopWorker("vpn")
		if err := e.startVPN(); err != nil {
			restore()
			return errors.Join(err, e.startVPN())
		}
	}
	if err := e.save(); err != nil {
		restore()
		if active {
			e.stopWorker("vpn")
			return errors.Join(err, e.startVPN())
		}
		return err
	}
	return nil
}

func portOpen(ctx context.Context, address string) bool {
	dialer := net.Dialer{Timeout: 200 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func waitPort(ctx context.Context, proc *worker, address string, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return errors.New("модуль не открыл локальный порт " + address)
		case <-proc.done:
			return errors.New("процесс завершился до готовности: " + fmt.Sprint(proc.err))
		case <-ticker.C:
			if portOpen(ctx, address) {
				return nil
			}
		}
	}
}

func (e *engine) diagnose() {
	checks, _ := probeAll(e.ctx, []string{"Интернет", "YouTube", "Discord"},
		[]string{"https://www.cloudflare.com/", "https://www.youtube.com/", "https://discord.com/"}, probeClient)
	if e.procs["telegram"].running() {
		ok := portOpen(e.ctx, "127.0.0.1:1443")
		checks = append(checks, check{"TG WS Proxy", "Проверка локального порта 1443", ok})
	}
	if e.resolver != nil {
		title, domain := "DNS AI", "chatgpt.com."
		if e.resolver.cloudflare {
			title, domain = "Cloudflare 1.1.1.1", "example.com."
		}
		ok := testLocalDNS(e.ctx, domain)
		label := "Локальный резолвер не ответил"
		if ok {
			label = "Локальный резолвер ответил через DoH"
		}
		checks = append(checks, check{title, label, ok})
	}
	if e.procs["proxy"].running() {
		checks = append(checks, check{"Свой прокси", "Проверка локального порта 10809", portOpen(e.ctx, localProxyAddress)})
	}
	if e.procs["vpn"].running() {
		elapsed, err := probeVPN(e.ctx)
		label := "HTTPS через туннель недоступен"
		if err == nil {
			label = "HTTPS через туннель · " + strconv.FormatInt(elapsed.Milliseconds(), 10) + " мс"
		}
		checks = append(checks, check{"VPN UniNet", label, err == nil})
	}
	e.checks = checks
}
