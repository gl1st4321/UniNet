package main

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

const maxZapretList = 768 << 10
const ipsetNone = "203.0.113.113/32\n"
const ruTrackerHost = "rutracker.org"
const spotifyCoverHost = "i.scdn.co"

var editableZapretLists = []string{
	"list-general.txt", "list-google.txt", "list-exclude.txt",
	"list-general-user.txt", "list-exclude-user.txt",
	"ipset-all.txt", "ipset-exclude.txt", "ipset-exclude-user.txt",
}

type zapretOptions struct {
	Game          string `json:"game"`
	IPSet         string `json:"ipset"`
	RuTracker     bool   `json:"ruTracker,omitempty"`
	SpotifyCovers bool   `json:"spotifyCovers,omitempty"`
}

type zapretSettings struct {
	zapretOptions
	Overrides map[string]string `json:"overrides,omitempty"`
}

type zapretDocument struct {
	Name   string `json:"name"`
	Text   string `json:"text"`
	Edited bool   `json:"edited"`
}

func validateZapretOptions(options zapretOptions) error {
	switch options.Game {
	case "disabled", "tcp", "udp", "all":
	default:
		return errors.New("неизвестный режим Game Filter")
	}
	switch options.IPSet {
	case "none", "loaded", "any":
	default:
		return errors.New("неизвестный режим IPSet")
	}
	return nil
}

func (s zapretSettings) withDefaults() zapretSettings {
	if s.Game == "" {
		s.Game = "disabled"
	}
	if s.IPSet == "" {
		s.IPSet = "none"
	}
	return s
}

func (s zapretSettings) gamePorts() (tcp, udp string) {
	tcp, udp = "12", "12"
	if s.Game == "all" || s.Game == "tcp" {
		tcp = "1024-65535"
	}
	if s.Game == "all" || s.Game == "udp" {
		udp = "1024-65535"
	}
	return tcp, udp
}

func baseZapretList(dir, name string) ([]byte, error) {
	path := filepath.Join(dir, "lists", name)
	content, err := os.ReadFile(path)
	if name == "ipset-all.txt" && (errors.Is(err, os.ErrNotExist) ||
		err == nil && (len(strings.TrimSpace(string(content))) == 0 || strings.TrimSpace(string(content)) == strings.TrimSpace(ipsetNone))) {
		return os.ReadFile(path + ".backup")
	}
	if errors.Is(err, os.ErrNotExist) && strings.HasSuffix(name, "-user.txt") {
		if strings.HasPrefix(name, "ipset-") {
			return []byte(ipsetNone), nil
		}
		return []byte("# UniNet\ndomain.example.abc\n"), nil
	}
	return content, err
}

func (s zapretSettings) readList(dir, name string) (zapretDocument, error) {
	if !slices.Contains(editableZapretLists, name) {
		return zapretDocument{}, errors.New("этот файл недоступен для редактирования")
	}
	doc := zapretDocument{Name: name}
	if text, ok := s.Overrides[name]; ok {
		doc.Text, doc.Edited = text, true
		return doc, nil
	}
	base, err := baseZapretList(dir, name)
	if err != nil {
		return zapretDocument{}, err
	}
	if len(base) > maxZapretList || !utf8.Valid(base) {
		return zapretDocument{}, errors.New("список слишком большой или записан в неподдерживаемой кодировке")
	}
	doc.Text = strings.TrimPrefix(string(base), "\ufeff")
	return doc, nil
}

func prepareZapretLists(dir string, s zapretSettings) (string, error) {
	lists := filepath.Join(dir, "uninet-lists")
	if err := os.MkdirAll(lists, 0700); err != nil {
		return "", err
	}
	entries, err := os.ReadDir(filepath.Join(dir, "lists"))
	if err != nil {
		return "", err
	}
	files := slices.Clone(editableZapretLists)
	for _, item := range entries {
		if !item.IsDir() && strings.HasSuffix(item.Name(), ".txt") && !slices.Contains(files, item.Name()) {
			files = append(files, item.Name())
		}
	}
	for _, file := range files {
		var content []byte
		switch {
		case file == "ipset-all.txt" && s.IPSet == "none":
			content = []byte(ipsetNone)
		case file == "ipset-all.txt" && s.IPSet == "any":
			content = nil
		default:
			if edited, ok := s.Overrides[file]; ok {
				content = []byte(edited)
			} else {
				content, err = baseZapretList(dir, file)
				if errors.Is(err, os.ErrNotExist) && file != "ipset-all.txt" {
					continue
				}
				if err != nil {
					return "", fmt.Errorf("%s: %w", file, err)
				}
			}
		}
		if file == "list-general-user.txt" {
			if s.RuTracker {
				content = addZapretHost(content, ruTrackerHost)
			}
			if s.SpotifyCovers {
				content = addZapretHost(content, spotifyCoverHost)
			}
		}
		path := filepath.Join(lists, file)
		if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, content) {
			continue
		}
		if err := replaceFile(path, content); err != nil {
			return "", err
		}
	}
	return lists, nil
}

func addZapretHost(content []byte, host string) []byte {
	for _, line := range bytes.Split(content, []byte("\n")) {
		if strings.EqualFold(strings.TrimSpace(string(line)), host) {
			return content
		}
	}
	if len(content) > 0 && content[len(content)-1] != '\n' {
		content = append(content, '\n')
	}
	return append(content, host+"\n"...)
}

func (e *engine) readZapretList(name string) (zapretDocument, error) {
	if !slices.Contains(editableZapretLists, name) {
		return zapretDocument{}, errors.New("неизвестный список Zapret")
	}
	dir, err := e.component("zapret")
	if err != nil {
		return zapretDocument{}, err
	}
	return e.prefs.Zapret.readList(dir, name)
}

func (e *engine) editZapretList(name, text string, reset bool) (zapretDocument, error) {
	current, err := e.readZapretList(name)
	if err != nil {
		return zapretDocument{}, err
	}
	if !reset && (len(text) > maxZapretList || strings.ContainsRune(text, 0) || !utf8.ValidString(text)) {
		return zapretDocument{}, errors.New("список должен быть текстом UTF-8 размером до 768 КиБ")
	}
	text = strings.TrimPrefix(strings.ReplaceAll(text, "\r\n", "\n"), "\ufeff")
	if !reset && (current.Edited && current.Text == text || !current.Edited && strings.ReplaceAll(current.Text, "\r\n", "\n") == text) ||
		reset && !current.Edited {
		return current, nil
	}
	next := e.prefs.Zapret
	next.Overrides = maps.Clone(next.Overrides)
	if next.Overrides == nil {
		next.Overrides = make(map[string]string)
	}
	if reset {
		delete(next.Overrides, name)
	} else {
		next.Overrides[name] = text
	}
	if err := e.applyZapretSettings(next); err != nil {
		return zapretDocument{}, err
	}
	return e.readZapretList(name)
}

func (e *engine) applyZapretSettings(next zapretSettings) error {
	if err := validateZapretOptions(next.zapretOptions); err != nil {
		return err
	}
	old := e.prefs.Zapret
	if old.zapretOptions == next.zapretOptions && maps.Equal(old.Overrides, next.Overrides) {
		return nil
	}
	running := e.procs["zapret"].running()
	dir := e.componentDir("zapret", e.prefs.Versions["zapret"])
	log := filepath.Join(e.root, "zapret.log")
	restart := func() error {
		e.stopWorker("zapret")
		proc, err := e.launchZapret(dir, e.prefs.Strategy, log)
		e.procs["zapret"] = proc
		return err
	}
	restore := func(cause error) error {
		e.prefs.Zapret = old
		if running && e.ctx.Err() == nil {
			return errors.Join(cause, restart())
		}
		return cause
	}
	e.prefs.Zapret = next
	if running {
		if err := restart(); err != nil {
			return restore(err)
		}
	}
	if err := e.save(); err != nil {
		return restore(err)
	}
	return nil
}

func (e *engine) selectZapretStrategy(name string) error {
	dir, err := e.component("zapret")
	if err != nil {
		return err
	}
	if !slices.Contains(strategies(dir), name) {
		return errors.New("выберите стратегию из установленной сборки Flowseal")
	}
	old, previous := e.prefs.Strategy, e.prefs.Previous
	if old == name {
		return nil
	}
	running := e.procs["zapret"].running()
	log := filepath.Join(e.root, "zapret.log")
	restart := func(strategy string) error {
		e.stopWorker("zapret")
		proc, err := e.launchZapret(dir, strategy, log)
		e.procs["zapret"] = proc
		return err
	}
	if running {
		if err := restart(name); err != nil {
			return errors.Join(err, restart(old))
		}
	}
	e.prefs.Strategy = name
	if old != "" {
		e.prefs.Previous = e.prefs.Versions["zapret"] + "|" + old
	}
	if err := e.save(); err != nil {
		e.prefs.Strategy, e.prefs.Previous = old, previous
		if running {
			return errors.Join(err, restart(old))
		}
		return err
	}
	return nil
}
