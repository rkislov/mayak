package ad

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func publisherManager(t *testing.T) *Manager {
	t.Helper()
	base := testManager(t)
	c := base.cat
	key := filepath.Join(c.StateDir, "key")
	if err := os.WriteFile(key, bytes.Repeat([]byte{7}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	c.Desktops = nil
	c.Publisher = &Publisher{
		Binary: "/usr/bin/false", KeyFile: key, Ports: []int{9445, 9446},
		Destinations: []destination{
			{Protocol: "rdp", Target: "*.lab.example:3389", Control: true, CA: "/private/ca.pem"},
			{Protocol: "spice", Target: "localhost:5901", CA: "/private/ca.pem"},
		},
	}
	m, err := newManager(c, realm)
	if err != nil {
		t.Fatal(err)
	}
	m.fetch = base.fetch
	return m
}

func rdpSpec() Spec {
	return Spec{Scope: Scope{Protocol: "rdp", Target: "pc.lab.example:3389", User: "alice", Domain: "lab.example"}, Name: "RDP", Auth: "kerberos", Control: true}
}

func TestPublicationLifecycle(t *testing.T) {
	m := publisherManager(t)
	ctx := t.Context()
	v := Visitor{Principal: login, Authenticated: time.Now()}
	spec := rdpSpec()
	apply := func(e Edit) {
		t.Helper()
		e.Revision = m.Inventory().Revision
		if err := m.Edit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	password := "private-test-password"
	apply(Edit{Spec: spec, Secret: password})
	if a, _ := m.Cards(v); len(a) != 0 {
		t.Fatal("access before grant")
	}
	if err := m.Edit(ctx, Edit{Revision: "initial", Spec: spec}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	first := m.publications[spec.Key()]
	if first.Port != 9445 || first.Instance == "" {
		t.Fatal("missing port or instance")
	}
	s := m.State().Settings
	s.Enabled = true
	s.Rules[spec.Key()] = map[string]string{guid(1): "control"}
	if err := m.Save(ctx, s); err != nil {
		t.Fatal(err)
	}
	spec.Name = "Renamed"
	apply(Edit{Original: spec.Key(), Spec: spec})
	if m.publications[spec.Key()].Instance != first.Instance {
		t.Fatal("rename restarted viewer")
	}
	cards, id := m.Cards(v)
	if len(cards) != 1 || id != guid(1000) || cards[0].Name != "Renamed" || !cards[0].Control {
		t.Fatal(cards, id)
	}
	for _, value := range []any{cards, m.State(), m.Inventory()} {
		raw, err := json.Marshal(value)
		if err != nil || bytes.Contains(raw, []byte(password)) || strings.Contains(string(raw), "sealed") || strings.Contains(string(raw), "/private/") {
			t.Fatal("sensitive API response", err)
		}
	}
	disk, err := os.ReadFile(m.path())
	if err != nil || bytes.Contains(disk, []byte(password)) {
		t.Fatal("plaintext on disk", err)
	}
	restored, err := newManager(m.cat, realm)
	if err != nil {
		t.Fatal(err)
	}
	restored.fetch = m.fetch
	if a, _ := restored.Cards(v); len(a) != 0 {
		t.Fatal("trusted saved grants without AD sync")
	}
	if err := restored.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	m = restored
	if a, _ := m.Cards(v); len(a) != 1 || a[0] != cards[0] {
		t.Fatal(a)
	}
	spec.Control = false
	apply(Edit{Original: spec.Key(), Spec: spec})
	if a, _ := m.Cards(v); len(a) != 1 || a[0].Control || first.Instance == m.publications[spec.Key()].Instance {
		t.Fatal("failed downgrade")
	}
	changed := spec
	changed.Target = "other.lab.example:3389"
	if err := m.Edit(ctx, Edit{Revision: m.Inventory().Revision, Original: spec.Key(), Spec: changed}); err == nil {
		t.Fatal("secret followed a different endpoint")
	}
	apply(Edit{Original: spec.Key(), Spec: changed, Secret: "other"})
	if a, _ := m.Cards(v); len(a) > 0 || len(m.State().Settings.Rules) != 0 {
		t.Fatal("grant followed a different endpoint")
	}
	apply(Edit{Original: changed.Key(), Remove: true})
	if m.Inventory().Free != 2 || len(m.State().Desktops) != 0 {
		t.Fatal("removed publication remained")
	}
}

func TestPublicationFilteringAndLaunch(t *testing.T) {
	m := publisherManager(t)
	ctx := t.Context()
	rdp := rdpSpec()
	spice := Spec{Scope: Scope{Protocol: "spice", Target: "localhost:5901"}, Name: "Secret console", Mouse: "auto"}
	for _, spec := range []Spec{rdp, spice} {
		if err := m.Edit(ctx, Edit{Revision: m.Inventory().Revision, Spec: spec, Secret: "abc"}); err != nil {
			t.Fatal(err)
		}
	}
	s := m.State().Settings
	s.Enabled = true
	s.Rules[rdp.Key()] = map[string]string{guid(1): "view"}
	if err := m.Save(ctx, s); err != nil {
		t.Fatal(err)
	}
	b := Broker{Directory: m}
	now := time.Now()
	v := Visitor{Principal: login, Authenticated: now}
	a, _ := m.Cards(v)
	if len(a) != 1 || a[0].Protocol != "rdp" || a[0].Control {
		t.Fatal(a)
	}
	raw, _ := json.Marshal(a)
	for _, hidden := range []string{"Secret console", "spice", "3389", "alice", "pc.lab.example", "user", "domain", "target"} {
		if strings.Contains(string(raw), hidden) {
			t.Fatal("exposed target metadata", hidden)
		}
	}
	if _, err := b.Open(ctx, v, cardID(spice.Key())); !errors.Is(err, ErrHidden) {
		t.Fatal("direct request to hidden item", err)
	}
	for _, wrong := range []Visitor{
		{Principal: "other@LAB.EXAMPLE", Authenticated: now},
		{Principal: login, Authenticated: time.Unix(1, 0)},
		{Principal: login, Authenticated: now, ObjectID: guid(2)},
	} {
		if a, _ := m.Cards(wrong); len(a) != 0 {
			t.Fatal(wrong)
		}
		if _, err := b.Open(ctx, wrong, cardID(rdp.Key())); !errors.Is(err, ErrHidden) {
			t.Fatal("unauthorized launch")
		}
	}
	if _, err := b.Open(ctx, v, a[0].ID); !errors.Is(err, errStart) {
		t.Fatal("failed process exposed a port", err)
	}
	b.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	pub := m.publications[rdp.Key()]
	client, err := InstanceClient(filepath.Join(m.cat.StateDir, "policy.sock"), rdp.Scope, realm, pub.Instance)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := client(); err != nil || len(d.Grants) != 1 {
		t.Fatal(err)
	}
	if err := m.Edit(ctx, Edit{Revision: m.Inventory().Revision, Original: rdp.Key(), Spec: rdp, Secret: "replacement"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client(); err == nil {
		t.Fatal("outdated process retained rights")
	}
}

func TestRejectPublication(t *testing.T) {
	m := publisherManager(t)
	ctx := t.Context()
	if m.CheckPort(9445) == nil || m.CheckPort(9443) != nil {
		t.Fatal("port collision check")
	}
	for _, edit := range []func(*Edit){
		func(e *Edit) { e.Secret = "" },
		func(e *Edit) { e.Secret = "two\nlines" },
		func(e *Edit) { e.Spec.Target = "notlab.example:3389" },
		func(e *Edit) { e.Spec.Target = "pc.lab.example:22" },
		func(e *Edit) { e.Spec.Target = "127.0.0.1:3389" },
		func(e *Edit) { e.Spec.Auth = "unknown" },
		func(e *Edit) { e.Spec.User = "x@lab.example" },
		func(e *Edit) { e.Spec.Domain = "" },
		func(e *Edit) { e.Spec.Name = "\n" },
		func(e *Edit) { e.Spec.Mouse = "relative" },
		func(e *Edit) {
			e.Spec = Spec{Scope: Scope{Protocol: "spice", Target: "localhost:5901"}, Name: "test", Mouse: "absolute", Control: true}
		},
	} {
		e := Edit{Revision: "initial", Spec: rdpSpec(), Secret: "abc"}
		edit(&e)
		if err := m.Edit(ctx, e); err == nil {
			t.Fatal("accepted invalid publication")
		}
	}
	if err := m.Edit(ctx, Edit{Revision: "initial", Spec: rdpSpec(), Secret: "one"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.cat.Publisher.KeyFile, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newManager(m.cat, realm); err == nil {
		t.Fatal("ignored mismatched encryption key")
	}
}

func TestDifferentMembersSeeOnlyTheirOwnDesktop(t *testing.T) {
	m := publisherManager(t)
	ctx := t.Context()
	rdp := rdpSpec()
	spice := Spec{Scope: Scope{Protocol: "spice", Target: "localhost:5901"}, Name: "Lab", Mouse: "auto"}
	for _, d := range []Spec{rdp, spice} {
		if err := m.Edit(ctx, Edit{Revision: m.Inventory().Revision, Spec: d, Secret: "demo"}); err != nil {
			t.Fatal(err)
		}
	}
	g, err := m.fetch(ctx, connection{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.add(group(2)); err != nil {
		t.Fatal(err)
	}
	g.names[guid(2)] = "Lab"
	bob := alice(dn(2))
	bob.DN = dn(1001)
	for _, attr := range bob.Attributes {
		if attr.Name == "sAMAccountName" {
			attr.Values = []string{"bob"}
		}
	}
	if err := g.add(bob); err != nil {
		t.Fatal(err)
	}
	s := m.State().Settings
	s.Enabled = true
	s.Rules[rdp.Key()] = map[string]string{guid(1): "control"}
	s.Rules[spice.Key()] = map[string]string{guid(2): "view"}
	if err := m.Save(ctx, s); err != nil {
		t.Fatal(err)
	}
	b := Broker{Directory: m}
	for _, tc := range []struct {
		principal       string
		allowed, hidden Spec
	}{{login, rdp, spice}, {"bob@LAB.EXAMPLE", spice, rdp}} {
		v := Visitor{Principal: tc.principal, Authenticated: time.Now()}
		cards, _ := m.Cards(v)
		if len(cards) != 1 || cards[0].Name != tc.allowed.Name || cards[0].Control != tc.allowed.Control {
			t.Fatal(tc.principal, cards)
		}
		if _, _, err := b.lookup(v, cards[0].ID); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Open(ctx, v, cardID(tc.hidden.Key())); !errors.Is(err, ErrHidden) {
			t.Fatal("cross-user launch accepted", tc.principal)
		}
	}
}
