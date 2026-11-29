package main

import (
	"errors"
	"fmt"
	"slices"
)

var masterOrder = []string{"zapret", "telegram", "dns", "vpn"}
var masterTitles = map[string]string{"zapret": "Zapret", "telegram": "TG WS Proxy", "dns": "DNS AI", "vpn": "VPN UniNet"}

func (e *engine) manualToggle(module string, enabled bool) error {
	if err := e.toggle(module, enabled); err != nil {
		return err
	}
	if module == "zapret" || module == "telegram" {
		delete(e.auto.owned, module)
		e.auto.suppressed[module] = !enabled
	}
	return nil
}

func (e *engine) saveMaster(modules []string) error {
	if len(modules) == 0 || len(modules) > len(masterOrder) {
		return errors.New("выберите хотя бы один модуль")
	}
	var next []string
	for _, id := range masterOrder {
		if slices.Contains(modules, id) {
			next = append(next, id)
		}
	}
	if len(next) != len(modules) {
		return errors.New("некорректный список модулей")
	}
	before := e.prefs.MasterModules
	e.prefs.MasterModules = next
	if err := e.save(); err != nil {
		e.prefs.MasterModules = before
		return err
	}
	return nil
}

func (e *engine) toggleMaster(enabled bool) error {
	order := masterOrder
	if !enabled {
		order = append([]string(nil), masterOrder...)
		slices.Reverse(order)
	}
	var failures []error
	for _, id := range order {
		if slices.Contains(e.prefs.MasterModules, id) {
			if err := e.manualToggle(id, enabled); err != nil {
				failures = append(failures, fmt.Errorf("%s — %w", masterTitles[id], err))
			}
		}
	}
	return errors.Join(failures...)
}
