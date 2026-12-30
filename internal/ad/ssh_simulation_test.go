package ad

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/policy"
	"github.com/rkislov/mayak/internal/sshgate"
)

func TestSSHSimulationHistoricalGroups(t *testing.T) {
	b, v, _, edit := commandSessionFixture(t)
	m := b.Directory
	admin := Visitor{Principal: settingsManager}
	card := commandCard(t, m, v)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	session := &sshSession{visitor: v, id: card.ID, ctx: ctx, cancel: cancel, done: ctx.Done()}
	p, _, ok := session.bind(m)
	if !ok {
		t.Fatal("no grant")
	}
	target, err := b.sshTarget(session, p, session.destination, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"id -un", "uptime", "id --private-secret"} {
		event, _ := target.Policy.CheckCommand(line, false)
		if err := target.Audit(event); err != nil {
			t.Fatal(err)
		}
	}
	selection := SSHSelection{From: time.Now().Add(-time.Hour), Until: time.Now().Add(time.Hour), Targets: []string{p.Target}}
	edit.Servers[0].CommandRules[0].Allow = []string{"uptime"}
	edit.Servers[0].ChatApproval = true
	edit.Servers[0].Approval = []string{"uptime"}
	run := func(visitor Visitor) *SSHReport {
		t.Helper()
		r, err := b.SimulateSSH(t.Context(), visitor, edit, selection)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	before := m.sshSettings.Load()
	r := run(admin)
	if r.Summary.Total != 3 || r.Summary.NewDeny != 1 || r.Summary.NewAllow != 1 || r.Summary.Insufficient != 1 || r.Summary.Added["approval"] != 1 || r.Summary.Added["chat"] != 2 || r.Affected != 1 || !slices.Equal(r.Groups, []string{guid(2)}) || len(r.Examples) != 3 || r.Examples[0].Draft.Reason != "subject-deny" || r.Stale {
		t.Fatalf("report %#v", r)
	}
	if m.sshSettings.Load() != before || target.BeforeCommand() != nil || session.review != nil || ctx.Err() != nil {
		t.Fatal("live session or settings changed")
	}
	if session.rec.unfinished != nil {
		t.Fatal("created pending action")
	}
	raw, _ := json.Marshal(r)
	for _, secret := range []string{login, v.ObjectID, "private-secret", "fixture-password"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("report leaked an identifier or secret")
		}
	}
	if result := run(Visitor{Principal: "other@EXAMPLE.TEST"}); result.Restricted != 3 || len(result.Examples) > 0 {
		t.Fatal("policy manager gained playback")
	}
	events, _, err := b.SSHAuditEvents(admin, true, session.rec.base.Session, 0)
	if err != nil || len(events) != 4 || events[1].SSHFacts != nil {
		t.Fatal("journal changed or leaked facts", err)
	}
	b.finishSSH(session, nil)
	// Replacing membership must not substitute today's groups for the input.
	m.fetch = sshDirectoryFixture(alice(dn(3)))
	if err = m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	view, err := b.SSHConfiguration(settingsManager)
	if err != nil {
		t.Fatal(err)
	}
	edit.Revision = view.Revision
	after := run(admin)
	if after.Snapshot != r.Snapshot || after.Draft != r.Draft || after.Summary.NewDeny != 1 || after.Summary.NewAllow != 1 {
		t.Fatal("history changed after sync")
	}
	// The baseline can differ from what the journal originally recorded.
	saved, err := b.SaveSSHConfiguration(t.Context(), settingsManager, edit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.SimulateSSH(t.Context(), admin, edit, selection); !errors.Is(err, ErrConflict) {
		t.Fatal("stale draft accepted", err)
	}
	edit.Revision = saved.Revision
	now := run(admin)
	if now.Examples[0].Original != "allowed" || now.Examples[0].Baseline.Effect != policy.Deny || now.Summary.Unchanged != 2 {
		t.Fatal("confused history with current policy")
	}
	history, err := m.sshAudit.List(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range history {
		if e.Rule != "simulation" {
			continue
		}
		events, err = m.sshAudit.Read(e.Session, 0)
		if err != nil {
			t.Fatal(err)
		}
		msg := events[len(events)-1].Message
		if !strings.Contains(msg, now.Snapshot) || !strings.Contains(msg, now.Draft) || !strings.Contains(msg, now.Revision) || strings.Contains(msg, "id -un") {
			t.Fatal("invalid simulation audit")
		}
		return
	}
	t.Fatal("no report audit")
}

func TestSSHSimulationMissingAndPinned(t *testing.T) {
	m := &Manager{sshFactKey: []byte("test")}
	local := Visitor{Local: true, Principal: "local:admin", ObjectID: "first"}
	s := SSHServerPolicy{Policy: sshgate.Policy{Mode: "controlled", Allow: []string{"id", "uptime"}}}
	model := m.sshModel(s, nil, true)
	e := dbaudit.Event{Kind: "denied", Status: "denied", Rule: "approval-denied", Policy: "controlled-legacy", Data: []byte(`{"command":"id -un"}`)}
	f := commandInput(e)
	if model.evaluate(f).Effect != policy.Allow {
		t.Fatal("legacy global rule")
	}
	s.CommandRules = []SSHCommandRule{{Kind: "local", Subject: local.Principal, Allow: []string{"id"}}}
	pinned := m.sshModel(s, map[string]string{local.Principal: "first"}, true)
	if pinned.evaluate(f).Effect != policy.Unknown {
		t.Fatal("missing identity bypassed personal rule")
	}
	e.SSHFacts = m.sshFactsLocked(local)
	f = commandInput(e)
	if pinned.evaluate(f).Effect != policy.Allow {
		t.Fatal("pinned account rejected")
	}
	replaced := m.sshModel(s, map[string]string{local.Principal: "second"}, true)
	if replaced.evaluate(f).Effect != policy.Deny {
		t.Fatal("reused login gained permission")
	}
	s.RequireObserver = true
	s.Approval = []string{"id"}
	review := m.sshModel(s, map[string]string{local.Principal: "first"}, true)
	c := policy.Compare(f, pinned.evaluate, review.evaluate)
	if c.Change != policy.Obligations || !slices.Equal(c.Draft.Obligations, []string{"record", "observer", "approval"}) {
		t.Fatal(c)
	}
	e.Status = "guessed"
	if model.evaluate(commandInput(e)).Effect != policy.Unknown {
		t.Fatal("echo accepted")
	}
	e.Status = "denied"
	e.SSHFacts = []byte(`{"version":9}`)
	if model.evaluate(commandInput(e)).Effect != policy.Unknown {
		t.Fatal("unknown format accepted")
	}
}
