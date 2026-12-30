package ad

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testManager(t *testing.T) *Manager {
	t.Helper()
	// Keep the socket name below the Unix path limit, including on Darwin.
	dir, err := os.MkdirTemp("/tmp", "mayak-ad-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	c := catalog{
		StateDir:    dir,
		Connections: []connection{{"dc.lab.example:636", "reader@lab.example", "/private/ca", "/private/password"}},
		Desktops: []Desktop{
			{Scope{Protocol: "rdp", Target: "host:3389", User: "alice", Domain: "LAB"}, "Office", true, 0},
			{Scope{Protocol: "spice", Target: "console:5901"}, "Lab", false, 0},
		},
	}
	m, err := newManager(c, realm)
	if err != nil {
		t.Fatal(err)
	}
	g := newGraph()
	if err := g.add(group(1)); err != nil {
		t.Fatal(err)
	}
	g.names[guid(1)] = "Finance"
	if err := g.add(alice(dn(1))); err != nil {
		t.Fatal(err)
	}
	m.fetch = func(context.Context, connection, time.Duration) (*graph, error) { return g, nil }
	return m
}

func TestDirectoryDraftAndPersistence(t *testing.T) {
	m := testManager(t)
	ctx := t.Context()
	rdp, spice := m.cat.Desktops[0].Key(), m.cat.Desktops[1].Key()
	s := m.State().Settings
	if s.Enabled {
		t.Fatal("enabled before initial setup")
	}
	s.Enabled = true
	s.Rules[rdp] = map[string]string{guid(1): "control"}
	s.Rules[spice] = map[string]string{guid(1): "view"}
	snap, err := m.Preview(ctx, s)
	if err != nil || len(snap.Groups) != 1 || snap.Groups[0].Name != "Finance" ||
		snap.Counts[rdp] != (Counts{Control: 1}) || snap.Counts[spice] != (Counts{View: 1}) {
		t.Fatal(snap, err)
	}
	if len(m.State().Settings.Rules) != 0 || !m.State().Snapshot.Synced.IsZero() {
		t.Fatal("preview published the draft")
	}
	if err = m.Save(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err = m.Save(ctx, s); !errors.Is(err, ErrConflict) {
		t.Fatal("stale revision", err)
	}
	delete(s.Rules[rdp], guid(1))
	state := m.State()
	if state.Settings.Rules[rdp][guid(1)] != "control" {
		t.Fatal("saved rules are mutable")
	}
	b, err := json.Marshal(state)
	if err != nil || strings.Contains(string(b), "/private/") || strings.Contains(string(b), login) {
		t.Fatal("disclosed paths or user list", err)
	}
	info, err := os.Stat(m.path())
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	restarted, err := newManager(m.cat, realm)
	if err != nil {
		t.Fatal(err)
	}
	after := restarted.State()
	if after.Settings.Revision != state.Settings.Revision || after.Settings.Rules[spice][guid(1)] != "view" || after.Error == "" {
		t.Fatal("expected saved rules without a live grant after restart")
	}
}

func TestDirectoryRejectsInvalidEdits(t *testing.T) {
	m := testManager(t)
	ctx := t.Context()
	rdp, spice := m.cat.Desktops[0].Key(), m.cat.Desktops[1].Key()
	for _, edit := range []func(*Settings){
		func(s *Settings) { s.Server = "other.lab.example:636" },
		func(s *Settings) { s.Reader = "different@lab.example" },
		func(s *Settings) { s.Seconds = 4 },
		func(s *Settings) { s.Seconds = 901 },
		func(s *Settings) { s.Rules["unlisted"] = map[string]string{guid(1): "view"} },
		func(s *Settings) { s.Rules[spice] = map[string]string{guid(1): "control"} },
		func(s *Settings) { s.Rules[rdp] = map[string]string{guid(1): "admin"} },
		func(s *Settings) { s.Rules[rdp] = map[string]string{"Finance": "view"} },
		func(s *Settings) { s.Rules[rdp] = map[string]string{guid(2): "view"} },
	} {
		s := m.State().Settings
		s.Enabled = true
		edit(&s)
		if m.Save(ctx, s) == nil || m.State().Settings.Enabled {
			t.Fatalf("accepted invalid settings %+v", s)
		}
	}
	m.work.Lock()
	defer m.work.Unlock()
	if !errors.Is(m.Sync(ctx), ErrBusy) || !errors.Is(m.Save(ctx, m.State().Settings), ErrBusy) {
		t.Fatal("overlapping edit or sync")
	}
}

func TestDirectoryPolicyAndRevocation(t *testing.T) {
	m := testManager(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if m.Start(ctx) == nil {
		t.Fatal("replaced a live service")
	}
	client := func(scope Scope, domain string) func() (Decision, error) {
		get, err := PolicyClient(filepath.Join(m.cat.StateDir, "policy.sock"), scope, domain)
		if err != nil {
			t.Fatal(err)
		}
		return get
	}
	rdp, spice := m.cat.Desktops[0].Scope, m.cat.Desktops[1].Scope
	get := client(rdp, realm)
	if d, err := get(); err != nil || len(d.Grants) != 0 {
		t.Fatal(d, err)
	}
	s := m.State().Settings
	s.Enabled = true
	s.Rules[rdp.Key()] = map[string]string{guid(1): "control"}
	if err := m.Save(ctx, s); err != nil {
		t.Fatal(err)
	}
	if d, err := get(); err != nil || !d.Grants[login].Operator {
		t.Fatal(d, err)
	}
	if d, err := client(spice, realm)(); err != nil || len(d.Grants) != 0 {
		t.Fatal(d, err)
	}
	if _, err := client(rdp, "OTHER.EXAMPLE")(); err == nil {
		t.Fatal("wrong realm")
	}
	other := rdp
	other.User = "bob"
	if _, err := client(other, realm)(); err == nil {
		t.Fatal("wrong target identity")
	}
	good := m.fetch
	m.work.Lock()
	m.fetch = func(context.Context, connection, time.Duration) (*graph, error) { return nil, errors.New("offline") }
	m.work.Unlock()
	if _, err := m.Preview(ctx, m.State().Settings); err == nil {
		t.Fatal("offline preview")
	}
	if d, err := get(); err != nil || !d.Grants[login].Operator {
		t.Fatal("preview revoked access")
	}
	if m.Sync(ctx) == nil || m.State().Error == "" {
		t.Fatal("sync should fail")
	}
	if _, err := get(); err == nil {
		t.Fatal("published old grants after sync failure")
	}
	m.work.Lock()
	m.fetch = good
	m.work.Unlock()
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if d, err := get(); err != nil || !d.Grants[login].Operator {
		t.Fatal("access did not recover")
	}
	m.mu.Lock()
	m.state.Snapshot.Synced = time.Now().Add(-time.Hour)
	m.mu.Unlock()
	if _, err := get(); err == nil {
		t.Fatal("published stale grants")
	}
	s = m.State().Settings
	s.Enabled = false
	if err := m.Save(ctx, s); err != nil {
		t.Fatal(err)
	}
	if d, err := get(); err != nil || len(d.Grants) != 0 {
		t.Fatal("disabled policy", d, err)
	}
}
