package ad

import (
	"errors"
	"slices"
	"strings"

	"github.com/rkislov/mayak/internal/localuser"
)

// LocalProtocol reports which managed targets support local portal users.
func LocalProtocol(protocol string) bool { return protocol == "ssh" || isDB(protocol) }

type LocalTarget struct {
	Protocol string `json:"protocol"`
	Control  bool   `json:"control"`
	ID       string `json:"id"`
	Name     string `json:"name"`
}

// Expose only current publication versions. Replacing the endpoint, account or
// secret invalidates the version even if the display name is reused.
func (m *Manager) LocalTargets() []LocalTarget {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []LocalTarget{}
	for _, p := range m.publications {
		if LocalProtocol(p.Protocol) {
			out = append(out, LocalTarget{Protocol: p.Protocol, Control: p.Control, ID: p.Instance, Name: p.Name})
		}
	}
	slices.SortFunc(out, func(a, b LocalTarget) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func (m *Manager) EditLocal(e localuser.Edit) error {
	if !m.work.TryLock() {
		return ErrBusy
	}
	defer m.work.Unlock()
	if m.Local == nil {
		return ErrHidden
	}
	if !e.Remove {
		targets := m.LocalTargets()
		for _, id := range e.Grants {
			if !slices.ContainsFunc(targets, func(t LocalTarget) bool { return id == t.ID }) {
				return errors.New("подключение изменилось. Обновите список пользователей")
			}
		}
	}
	return m.Local.Edit(e)
}

func (m *Manager) LocalInventory() Inventory {
	i := m.Inventory()
	i.Local = true
	i.Free = 0
	i.Destinations = slices.DeleteFunc(i.Destinations, func(s Spec) bool { return !LocalProtocol(s.Protocol) })
	for k, s := range i.Entries {
		if !LocalProtocol(s.Protocol) {
			delete(i.Entries, k)
		}
	}
	return i
}
