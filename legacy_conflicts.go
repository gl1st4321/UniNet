package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type legacyConflict struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Path        string `json:"path"`
	Running     bool   `json:"running"`
	Shared      bool   `json:"shared"`
}

func serviceBinary(command string) string {
	command = strings.TrimSpace(os.ExpandEnv(command))
	lower := strings.ToLower(command)
	end := -1
	for _, ext := range []string{".exe", ".sys"} {
		if i := strings.Index(lower, ext); i >= 0 && (end < 0 || i < end) {
			end = i + len(ext)
		}
	}
	if end < 0 {
		return ""
	}
	path := strings.Trim(command[:end], "\"")
	path = strings.TrimPrefix(path, `\??\`)
	if strings.HasPrefix(strings.ToLower(path), `\systemroot\`) {
		path = filepath.Join(os.Getenv("SystemRoot"), path[len(`\SystemRoot\`):])
	}
	return filepath.Clean(path)
}

func classifyLegacy(name, command, root string) (legacyConflict, bool) {
	if strings.EqualFold(name, serviceName) {
		return legacyConflict{}, false
	}
	path := serviceBinary(command)
	if path == "" {
		return legacyConflict{}, false
	}
	appRoot := strings.ToLower(filepath.Clean(filepath.Dir(root)))
	lowerPath := strings.ToLower(path)
	if lowerPath == appRoot || strings.HasPrefix(lowerPath, appRoot+string(filepath.Separator)) {
		return legacyConflict{}, false
	}
	file := strings.ToLower(filepath.Base(path))
	shared := strings.HasPrefix(file, "windivert") && strings.HasSuffix(file, ".sys")
	known := file == "goodbyedpi.exe" || file == "winws.exe" || file == "winws2.exe"
	if !shared && !known {
		return legacyConflict{}, false
	}
	if !shared && !filepath.IsAbs(path) {
		return legacyConflict{}, false
	}
	return legacyConflict{Name: name, Path: path, Shared: shared}, true
}

func scanLegacyConflicts(root string) ([]legacyConflict, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer manager.Disconnect()
	names, err := manager.ListServices()
	if err != nil {
		return nil, err
	}
	items := make([]legacyConflict, 0)
	for _, name := range names {
		s, err := manager.OpenService(name)
		if err != nil {
			continue
		}
		cfg, err := s.Config()
		if err == nil {
			if item, ok := classifyLegacy(name, cfg.BinaryPathName, root); ok {
				item.DisplayName = cfg.DisplayName
				if status, k := s.Query(); k == nil {
					item.Running = status.State != svc.Stopped
				}
				items = append(items, item)
			}
		}
		s.Close()
	}
	slices.SortFunc(items, func(a, b legacyConflict) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return items, nil
}

func (e *engine) cleanupConflicts(names []string, remove bool) error {
	if len(names) == 0 || len(names) > 30 {
		return errors.New("выберите от 1 до 30 служб из результатов проверки")
	}
	if e.procs["zapret"].running() {
		return errors.New("перед чисткой выключите Zapret в UniNet")
	}
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	var failures []error
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		selected := slices.IndexFunc(e.conflicts, func(item legacyConflict) bool { return item.Name == name && !item.Shared })
		if selected < 0 {
			failures = append(failures, errors.New("служба отсутствует в результатах проверки"))
			continue
		}
		if err := cleanupLegacyService(manager, e.conflicts[selected], e.root, remove); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", name, err))
		}
	}
	items, err := scanLegacyConflicts(e.root)
	if err == nil {
		e.conflicts = items
	}
	return errors.Join(append(failures, err)...)
}

func cleanupLegacyService(manager *mgr.Mgr, selected legacyConflict, root string, remove bool) error {
	s, err := manager.OpenService(selected.Name)
	if err != nil {
		return err
	}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return err
	}
	actual, ok := classifyLegacy(selected.Name, cfg.BinaryPathName, root)
	if !ok || actual.Shared || !strings.EqualFold(actual.Path, selected.Path) {
		return errors.New("сведения о службе изменились. Повторите проверку")
	}
	dependents, err := s.ListDependentServices(svc.AnyActivity)
	if err != nil {
		return err
	}
	if len(dependents) > 0 {
		return errors.New("от службы зависят другие службы Windows")
	}
	if err := stopService(s); err != nil {
		return err
	}
	if remove {
		return s.Delete()
	}
	return nil
}
