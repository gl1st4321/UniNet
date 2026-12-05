package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

var startLine = regexp.MustCompile(`(?i)^\s*start\s+.*?"%BIN%(winws2?\.exe)"\s+(.+)$`)
var youtubeWSDefault = regexp.MustCompile(`(?im)^\s*if not exist "%YoutubeWSFile%" set "YoutubeWSRequestedMode=([a-z0-9-]+)"\s*$`)
var youtubeWSMode = regexp.MustCompile(`(?im)^\s*call :youtube_ws_mode ([a-z0-9-]+)(?: "([^"]*)")?(?: "([^"]*)")?\s*$`)
var youtubeWSTemplate = regexp.MustCompile(`(?im)^\s*set "(YoutubeWSOptions|YoutubeWSProfile)=(--[^\r\n]*)"\s*$`)
var targetLine = regexp.MustCompile(`^\s*\w+\s*=\s*"(https://[^"]+)"\s*$`)

func splitPrevious(value string) (string, string, bool) {
	version, strategy, ok := strings.Cut(value, "|")
	return version, strategy, ok && safeVersion.MatchString(version)
}

func strategies(dir string) []string {
	entries, _ := os.ReadDir(dir)
	var list []string
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		if !entry.IsDir() && strings.HasPrefix(name, "general") && strings.HasSuffix(name, ".bat") {
			list = append(list, entry.Name())
		}
	}
	sort.Strings(list)
	return list
}

func zapretCommand(dir, lists, name string, settings zapretSettings) (string, []string, error) {
	content, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return "", nil, err
	}
	var executable string
	var lines []string
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if line == "" {
			// Flowseal separates continued sections with blank lines.
			continue
		}
		if executable == "" {
			match := startLine.FindStringSubmatch(line)
			if match == nil {
				continue
			}
			executable, line = strings.ToLower(match[1]), match[2]
		}
		lines = append(lines, strings.TrimSpace(strings.TrimSuffix(line, "^")))
		if !strings.HasSuffix(line, "^") {
			break
		}
	}
	if len(lines) == 0 {
		return "", nil, errors.New("команда winws или winws2 не найдена в стратегии")
	}
	command := strings.Join(lines, " ")
	if executable == "winws2.exe" && strings.Contains(command, "%YoutubeWS") {
		options, profile, err := zapretYoutubeWS(dir)
		if err != nil {
			return "", nil, err
		}
		command = strings.NewReplacer("%YoutubeWSOptions%", options, "%YoutubeWSProfile%", profile).Replace(command)
	}
	tcp, udp := settings.gamePorts()
	expander := strings.NewReplacer(
		"%BIN%", filepath.Join(dir, "bin")+string(os.PathSeparator),
		"%LISTS%", lists+string(os.PathSeparator),
		"%LUA%", filepath.Join(dir, "lua")+string(os.PathSeparator),
		"%GameFilterTCP%", tcp, "%GameFilterUDP%", udp,
	)
	args, err := windows.DecomposeCommandLine(executable + " " + expander.Replace(command))
	if err != nil {
		return "", nil, err
	}
	if len(args) < 2 {
		return "", nil, errors.New("пустая стратегия")
	}
	for _, arg := range args[1:] {
		if !strings.HasPrefix(arg, "--") || strings.Contains(arg, "%") {
			return "", nil, errors.New("неподдерживаемый параметр стратегии")
		}
	}
	return executable, args[1:], nil
}

// Read the release's declarative defaults without executing service.bat.
func zapretYoutubeWS(dir string) (options, profile string, err error) {
	service, err := os.ReadFile(filepath.Join(dir, "service.bat"))
	if err != nil {
		return "", "", err
	}
	body := string(service)
	def := youtubeWSDefault.FindStringSubmatch(body)
	if def == nil {
		return "", "", errors.New("режим YouTube WS не найден в service.bat")
	}
	if strings.EqualFold(def[1], "disabled") {
		return "", "", nil
	}
	for _, mode := range youtubeWSMode.FindAllStringSubmatch(body, -1) {
		if !strings.EqualFold(mode[1], def[1]) {
			continue
		}
		for _, setting := range youtubeWSTemplate.FindAllStringSubmatch(body, -1) {
			switch strings.ToLower(setting[1]) {
			case "youtubewsoptions":
				options = strings.TrimSpace(setting[2] + " " + mode[3])
			case "youtubewsprofile":
				profile = strings.ReplaceAll(setting[2], "%YoutubeWSActions%", mode[2])
			}
		}
		if options != "" && profile != "" {
			return options, profile, nil
		}
		break
	}
	return "", "", errors.New("не удалось прочитать профиль YouTube WS из service.bat")
}

func (e *engine) launchZapret(dir, strategy, log string) (*worker, error) {
	lists, err := prepareZapretLists(dir, e.prefs.Zapret)
	if err != nil {
		return nil, err
	}
	return launchZapret(e.ctx, dir, lists, strategy, log, e.prefs.Zapret)
}

func launchZapret(ctx context.Context, dir, lists, strategy, log string, settings zapretSettings) (*worker, error) {
	executable, args, err := zapretCommand(dir, lists, strategy, settings)
	if err != nil {
		return nil, err
	}
	bin := filepath.Join(dir, "bin")
	w, err := startWorker(ctx, bin, filepath.Join(bin, executable), log, args...)
	if err != nil {
		return nil, err
	}
	if err := w.warmup(ctx, 500*time.Millisecond); err != nil {
		w.close()
		return nil, err
	}
	return w, nil
}

type check struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
	OK     bool   `json:"ok"`
}

func quickProbe(ctx context.Context, address string, client *http.Client) (time.Duration, error) {
	begin := time.Now()
	req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "UniNet/0.1")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 500 {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return time.Since(begin), nil
}

var probeClient = &http.Client{Timeout: 4 * time.Second, Transport: directTransport,
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
}

func probeAll(ctx context.Context, names, urls []string, client *http.Client) ([]check, time.Duration) {
	type answer struct {
		index   int
		entry   check
		elapsed time.Duration
	}
	result := make(chan answer, len(urls))
	for i, address := range urls {
		go func(i int, address string) {
			elapsed, err := quickProbe(ctx, address, client)
			label := "Нет ответа"
			if err == nil {
				label = fmt.Sprintf("HTTPS · %d мс", elapsed.Milliseconds())
			}
			result <- answer{i, check{names[i], label, err == nil}, elapsed}
		}(i, address)
	}
	list := make([]check, len(urls))
	var latency time.Duration
	for range urls {
		r := <-result
		list[r.index] = r.entry
		latency += r.elapsed
	}
	return list, latency
}

func strategyTargets(dir string) (names, urls []string) {
	targets, _ := os.ReadFile(filepath.Join(dir, "utils", "targets.txt"))
	for _, line := range strings.Split(string(targets), "\n") {
		match := targetLine.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		key := strings.TrimSpace(strings.SplitN(line, "=", 2)[0])
		if strings.HasPrefix(key, "Discord") || strings.HasPrefix(key, "YouTube") {
			names, urls = append(names, key), append(urls, match[1])
		}
		if len(urls) == 12 {
			break
		}
	}
	if len(urls) == 0 {
		return []string{"YouTube", "Discord"}, []string{"https://www.youtube.com/", "https://discord.com/"}
	}
	return names, urls
}

type strategyProgress struct {
	Current int    `json:"current"`
	Total   int    `json:"total"`
	Name    string `json:"name"`
}

func quickStrategies(candidates []string, preferred string) []string {
	result := make([]string, 0, 5)
	for _, name := range append([]string{preferred, "general.bat", "general (ALT).bat", "general (ALT3).bat", "general (ALT11).bat", "general (SIMPLE FAKE).bat"}, candidates...) {
		if slices.Contains(candidates, name) && !slices.Contains(result, name) {
			result = append(result, name)
			if len(result) == 5 {
				break
			}
		}
	}
	return result
}

func pickStrategy(ctx context.Context, dir, log, preferred string, settings zapretSettings, quick bool, progress func(strategyProgress)) (string, []check, error) {
	lists, err := prepareZapretLists(dir, settings)
	if err != nil {
		return "", nil, err
	}
	names, urls := strategyTargets(dir)
	candidates := strategies(dir)
	if quick {
		candidates = quickStrategies(candidates, preferred)
	}
	best, bestScore, bestLatency := "", 0, time.Duration(0)
	var checks []check
	for i, strategy := range candidates {
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
		progress(strategyProgress{Current: i + 1, Total: len(candidates), Name: strategy})
		proc, err := launchZapret(ctx, dir, lists, strategy, log, settings)
		if err != nil {
			continue
		}
		result, latency := probeAll(ctx, names, urls, probeClient)
		score := 0
		for _, check := range result {
			if check.OK {
				score++
			}
		}
		alive := proc.running()
		proc.close()
		if alive && score > 0 && (score > bestScore || score == bestScore && (strategy == preferred || best != preferred && latency < bestLatency)) {
			best, bestScore, bestLatency, checks = strategy, score, latency, result
		}
	}
	if best == "" {
		return "", nil, errors.New("ни одна стратегия не прошла проверку YouTube и Discord")
	}
	return best, checks, nil
}
