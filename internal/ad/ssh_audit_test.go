package ad

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/sshgate"
)

const sshReviewer = "local:reviewer"

func TestSSHAuditConfiguration(t *testing.T) {
	controlled := sshgate.Policy{Mode: "controlled", Allow: []string{"id"}}
	config := &SSHAuditConfig{Reviewers: []string{sshReviewer}, Policy: controlled}
	override := &sshgate.Policy{Mode: "interactive", Alert: []string{"uptime"}}
	dest := destination{Protocol: "ssh", Target: "shell.lab.example:22", SSHPolicy: override}
	pub := Publisher{SSHAudit: config, Destinations: []destination{dest}}
	if err := pub.validateSSHAudit(); err != nil {
		t.Fatal(err)
	}
	if pub.sshPolicy(dest).Mode != "interactive" || pub.sshPolicy(destination{}).Mode != "controlled" {
		t.Fatal("incorrect precedence of per-target policy")
	}
	if err := (&Publisher{}).validateSSHAudit(); err != nil {
		t.Fatal("legacy configuration rejected", err)
	}
	for name, invalid := range map[string]Publisher{
		"missing reviewer": {SSHAudit: &SSHAuditConfig{}},
		"empty reviewer":   {SSHAudit: &SSHAuditConfig{Reviewers: []string{sshReviewer, ""}}},
		"bad reviewer":     {SSHAudit: &SSHAuditConfig{Reviewers: []string{"admin\n"}}},
		"invalid default":  {SSHAudit: &SSHAuditConfig{Reviewers: []string{sshReviewer}, Policy: sshgate.Policy{Mode: "controlled"}}},
		"without audit":    {Destinations: []destination{dest}},
		"not SSH":          {SSHAudit: config, Destinations: []destination{{Protocol: "rdp", SSHPolicy: override}}},
		"unspecified mode": {SSHAudit: config, Destinations: []destination{{Protocol: "ssh", SSHPolicy: &sshgate.Policy{}}}},
		"bad override":     {SSHAudit: config, Destinations: []destination{{Protocol: "ssh", SSHPolicy: &sshgate.Policy{Mode: "interactive", Allow: []string{"id"}}}}},
		"duplicate target": {SSHAudit: config, Destinations: []destination{dest, {Protocol: "ssh", Target: strings.ToUpper(dest.Target)}}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := invalid.validateSSHAudit(); err == nil {
				t.Fatal("invalid SSH recording configuration accepted")
			}
		})
	}
}

// Consume a real browser admission up to the boundary before the network dial.
func sshAuditFixture(t *testing.T, full bool) (*Broker, *sshSession, publication, destination, string) {
	t.Helper()
	b, v, spec := sshBrokerFixture(t)
	pub := b.Directory.cat.Publisher
	if full {
		pub.SSHAudit = &SSHAuditConfig{Reviewers: []string{sshReviewer}}
	}
	if err := pub.validateSSHAudit(); err != nil {
		t.Fatal(err)
	}
	d, err := pub.destination(spec)
	if err != nil {
		t.Fatal(err)
	}
	a, err := b.IssueSSH(v, cardID(spec.Key()), make(chan struct{}), false)
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	s := b.ssh[a.Token]
	p, err := b.claimSSH(s)
	b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	s.remote = "[::1]:45000"
	return b, s, p, d, a.Token
}

func TestSSHAuditReviewAndStop(t *testing.T) {
	b, s, p, d, token := sshAuditFixture(t, true)
	target, err := b.sshTarget(s, p, d, 100, 25)
	if err != nil || target.Audit == nil || target.Policy.Mode != "interactive" {
		t.Fatal("missing terminal audit callback or default policy", err)
	}
	id := s.rec.base.Session
	if _, err := s.loginSSH(nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, event := range []sshgate.Event{
		{Kind: "input", Code: 9, Bytes: []byte("raw-input"), Command: "raw-input"},
		{Kind: "output", Bytes: []byte("terminal-output")},
		{Kind: "resize", Cols: 120, Rows: 35},
		{Kind: "command", Command: "terminal-command", Status: "guessed"},
		{Kind: "denied", Command: "terminal-denied", Rule: "restricted", Status: "denied"},
	} {
		if err := target.Audit(event); err != nil {
			t.Fatal(err)
		}
	}
	const ordinary = "local:Reviewer" // principal matching is exact
	if _, err := b.SSHAuditPage(Visitor{Principal: ""}, true, ""); !errors.Is(err, ErrHidden) {
		t.Fatal("anonymous summary")
	}
	if _, _, err := b.SSHAuditEvents(Visitor{Principal: ""}, true, id, 0); !errors.Is(err, ErrHidden) {
		t.Fatal("anonymous inspection")
	}
	for _, admin := range []string{ordinary, sshReviewer} {
		view, err := b.SSHAuditPage(Visitor{Principal: admin}, true, "")
		if err != nil || view.Full != (admin == sshReviewer) || len(view.Sessions) != 1 || len(view.Alerts) != 1 ||
			len(view.Active) != 1 || view.Active[0] != id || view.Alerts[0].Rule != "restricted" {
			t.Fatal("incorrect summary or reviewer status", err)
		}
		for _, e := range []dbaudit.Event{view.Sessions[0], view.Alerts[0]} {
			if e.Session != id || e.Source != "::1" || e.Connection != s.id || e.Client != "web" ||
				!strings.HasPrefix(e.Policy, "interactive-") || e.Message != "" || e.SQL != "" || e.Data != nil {
				t.Fatal("unsafe or incomplete session summary")
			}
		}
	}
	for _, admin := range []string{ordinary, sshReviewer} {
		events, more, err := b.SSHAuditEvents(Visitor{Principal: admin}, true, id, 0)
		if err != nil || more || len(events) != 7 {
			t.Fatal("missing SSH history", err)
		}
		raw, err := json.Marshal(events)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"raw-input", "fixture-password", token} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatal("raw input, user credential or admission in journal")
			}
		}
		if admin == ordinary {
			for _, e := range events {
				if e.Data != nil || strings.Contains(e.Message, "terminal-") || e.SQL != "" {
					t.Fatal("non-reviewer got terminal data")
				}
			}
			continue
		}
		var out struct{ Bytes []byte }
		if events[0].Kind != "open" || !bytes.Contains(events[0].Data, []byte(p.Target)) ||
			string(events[2].Data) != `{"size":9}` || json.Unmarshal(events[3].Data, &out) != nil ||
			string(out.Bytes) != "terminal-output" || !bytes.Contains(events[5].Data, []byte("terminal-command")) ||
			!bytes.Contains(events[6].Data, []byte("terminal-denied")) {
			t.Fatal("reviewer history lost recorded data")
		}
	}
	// Both inspections are separate from the terminal. Reading their own
	// history or polling beyond the last event must not generate more reads.
	view, err := b.SSHAuditPage(Visitor{Principal: sshReviewer}, true, "")
	if err != nil || len(view.Sessions) != 3 {
		t.Fatal("missing inspection histories", err)
	}
	seen := map[string]bool{}
	for _, e := range view.Sessions {
		if e.Session == id {
			continue
		}
		if e.Kind != "read" || e.Connection != id || e.Data != nil || e.Seq != 1 {
			t.Fatal("incorrect inspection metadata")
		}
		seen[e.User] = true
		if _, _, err := b.SSHAuditEvents(Visitor{Principal: sshReviewer}, true, e.Session, 0); err != nil {
			t.Fatal(err)
		}
	}
	if !seen[ordinary] || !seen[sshReviewer] {
		t.Fatal("inspection identity missing")
	}
	if events, more, err := b.SSHAuditEvents(Visitor{Principal: sshReviewer}, true, id, 7); err != nil || more || len(events) != 0 {
		t.Fatal("wrong tail cursor", err)
	}
	view, err = b.SSHAuditPage(Visitor{Principal: sshReviewer}, true, "")
	if err != nil || len(view.Sessions) != 3 {
		t.Fatal("recursive inspection", err)
	}
	for _, e := range view.Sessions {
		if e.Kind == "read" && e.Seq != 1 {
			t.Fatal("empty poll or reading an inspection recorded another read")
		}
	}
	if err := b.StopSSH("", id); !errors.Is(err, ErrHidden) || s.ctx.Err() != nil {
		t.Fatal("unauthenticated stop")
	}
	if err := b.StopSSH(ordinary, id); err != nil || s.ctx.Err() == nil {
		t.Fatal("administrative stop did not cancel the terminal", err)
	}
	if err := target.Audit(sshgate.Event{Kind: "output"}); !errors.Is(err, ErrHidden) {
		t.Fatal("accepted a frame after stop")
	}
	b.finishSSH(s, nil)
	waitSSHRelease(t, b)
	if err := b.StopSSH(ordinary, id); !errors.Is(err, ErrHidden) {
		t.Fatal("repeated stop accepted")
	}
	b.Close()
	m, err := newManager(b.Directory.cat, realm)
	if err != nil {
		t.Fatal(err)
	}
	restored := &Broker{Directory: m}
	t.Cleanup(restored.Close)
	tail, more, err := restored.SSHAuditEvents(Visitor{Principal: sshReviewer}, true, id, 7)
	if err != nil || more || len(tail) != 2 || tail[0].Kind != "stop" || !strings.Contains(tail[0].Message, ordinary) ||
		tail[1].Kind != "close" || tail[1].Status != "stopped" {
		t.Fatal("stop or close missing after restart", err)
	}
}

func TestSSHAuditLegacyMetadataOnly(t *testing.T) {
	b, s, p, d, token := sshAuditFixture(t, false)
	target, err := b.sshTarget(s, p, d, 80, 24)
	if err != nil || target.Audit != nil {
		t.Fatal("legacy catalog enabled terminal capture", err)
	}
	dialErr := errors.New("private transport error")
	if _, err := s.loginSSH(nil, dialErr); !errors.Is(err, dialErr) {
		t.Fatal(err)
	}
	b.finishSSH(s, dialErr)
	// Inspect storage directly so API redaction cannot hide overcollection.
	events, err := b.Directory.sshAudit.Read(s.rec.base.Session, 0)
	if err != nil || len(events) != 3 || events[0].Kind != "open" || events[1].Kind != "login" || events[2].Kind != "close" {
		t.Fatal("legacy connection metadata missing", err)
	}
	for _, event := range events {
		if event.Data != nil || event.SQL != "" {
			t.Fatal("unexpected legacy payload")
		}
	}
	raw, err := json.Marshal(events)
	if err != nil || bytes.Contains(raw, []byte(dialErr.Error())) || bytes.Contains(raw, []byte(token)) ||
		bytes.Contains(raw, []byte(p.Target)) || bytes.Contains(raw, []byte("fixture-password")) {
		t.Fatal("sensitive legacy data recorded", err)
	}
}

func TestSSHAuditFailureCancelsTerminal(t *testing.T) {
	for _, stage := range []string{"open", "login", "output"} {
		t.Run(stage, func(t *testing.T) {
			b, s, p, d, _ := sshAuditFixture(t, true)
			if stage == "open" {
				b.Directory.sshAudit.Close()
			}
			target, err := b.sshTarget(s, p, d, 80, 24)
			if stage == "open" {
				if target.Address != "" || target.Audit != nil || len(b.sshActive) != 0 {
					t.Fatal("unrecorded connection allowed")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				b.Directory.sshAudit.Close()
				if stage == "login" {
					_, err = s.loginSSH(nil, nil)
				} else {
					err = target.Audit(sshgate.Event{Kind: "output", Bytes: []byte("private-output")})
				}
			}
			if !errors.Is(err, ErrSSHAudit) || s.ctx.Err() == nil {
				t.Fatal("audit failure did not cancel SSH", err)
			}
			if err := s.recordSSH(dbaudit.Event{Kind: "login"}); !errors.Is(err, ErrHidden) {
				t.Fatal("recording resumed after failure")
			}
			b.finishSSH(s, err)
			waitSSHRelease(t, b)
			if len(b.sshActive) != 0 {
				t.Fatal("canceled recording still active")
			}
		})
	}
}
