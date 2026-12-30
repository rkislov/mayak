package dbaudit

import (
	"bytes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testSSH(t *testing.T, dir string, box cipher.AEAD, config Config) *Store {
	t.Helper()
	s, err := OpenSSH(dir, box, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func sshEvent(kind string) Event {
	return Event{
		Session: sessionA, Connection: sessionB, Kind: kind, Status: "accepted",
		Protocol: "ssh", User: "local:operator", Client: "native", Database: "Тест SSH",
		Role: "analyst", Source: "::1", Policy: "controlled-0123456789ab",
		SQL: "private-sql", Message: "private-command", Data: json.RawMessage(`{"chunk":"private-output"}`),
	}
}

func TestSSHJournalSeparation(t *testing.T) {
	dir, key := t.TempDir(), testBox(t)
	db, ssh := testOpen(t, dir, key, Config{}), testSSH(t, dir, key, Config{})
	if db.dir != filepath.Join(dir, "db-audit") || ssh.dir != filepath.Join(dir, "ssh-audit") {
		t.Fatal("incorrect journal directories")
	}
	if !bytes.HasPrefix(db.aad(sessionA, "event", 0, record{}), []byte("mayak:db-audit:v1:"+sessionA+".journal:event:0:0:")) {
		t.Fatal("changed the database journal format")
	}
	if db.Append(sshEvent("open")) == nil || ssh.Append(testEvent()) == nil {
		t.Fatal("wrong journal accepted")
	}
	appendEvent(t, db, testEvent())
	appendEvent(t, ssh, sshEvent("output"))
	db.Close()
	ssh.Close()
	// With the same key and file name, the record must still be rejected
	// in the other journal, in either direction.
	dbPath := filepath.Join(db.dir, sessionA+suffix)
	sshPath := filepath.Join(ssh.dir, sessionA+suffix)
	d, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := os.ReadFile(sshPath)
	if err != nil || bytes.Contains(s, []byte("private-")) || bytes.Contains(s, []byte("operator")) {
		t.Fatal("SSH journal not encrypted", err)
	}
	if err = os.WriteFile(sshPath, d, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(dbPath, s, 0600); err != nil {
		t.Fatal(err)
	}
	for _, store := range []*Store{testSSH(t, dir, key, Config{}), testOpen(t, dir, key, Config{})} {
		if got, more, err := store.ReadPage(sessionA, 0); !errors.Is(err, ErrCorrupt) || got != nil || more {
			t.Fatal("journal from another domain was accepted", err)
		}
	}
}

func TestSSHReadPageAndSummaries(t *testing.T) {
	dir, key := t.TempDir(), testBox(t)
	s := testSSH(t, dir, key, Config{})
	e := sshEvent("output")
	start := time.Now()
	for range 1000 {
		appendEvent(t, s, e)
	}
	t.Logf("1000 synchronous writes in %s", time.Since(start))
	if out, more, err := s.ReadPage(sessionA, 500); err != nil || more || len(out) != 500 {
		t.Fatal("exactly one page remaining", err)
	}
	e.Kind, e.Alert = "stop", true
	appendEvent(t, s, e)
	e.Session, e.Kind, e.Protocol, e.Alert = sessionB, "read", "", false
	appendEvent(t, s, e)
	s.Close()
	s = testSSH(t, dir, key, Config{})
	for _, alerts := range []bool{false, true} {
		summary, err := s.List(alerts)
		if err != nil || alerts && len(summary) != 1 || !alerts && len(summary) != 2 {
			t.Fatal("missing SSH summary", err)
		}
		if !alerts && summary[0].Kind != "read" || summary[len(summary)-1].Kind != "stop" {
			t.Fatal("observer actions missing")
		}
		for _, got := range summary {
			if got.Protocol != "ssh" || got.Source != e.Source || got.Policy != e.Policy || got.Data != nil ||
				got.SQL != "" || got.Message != "" {
				t.Fatal("summary leaks payload or lacks metadata")
			}
		}
	}
	var cursor int64
	start = time.Now()
	for _, expected := range []int{500, 500, 1, 0} {
		out, more, err := s.ReadPage(sessionA, cursor)
		if err != nil || out == nil || len(out) != expected || more != (cursor+int64(expected) < 1001) {
			t.Fatalf("after %d got %d events, more=%t, err=%v", cursor, len(out), more, err)
		}
		for _, got := range out {
			cursor++
			if got.Seq != cursor || got.Message != e.Message || !bytes.Equal(got.Data, e.Data) {
				t.Fatal("lost, reordered or incomplete terminal event")
			}
		}
	}
	t.Logf("paged read in %s", time.Since(start))
	if out, more, err := s.ReadPage(sessionA, math.MaxInt64); err != nil || out == nil || len(out) != 0 || more {
		t.Fatal("cursor beyond end")
	}
	large := sshEvent("output")
	large.Data = json.RawMessage(`"` + strings.Repeat("x", maxPage+1) + `"`)
	appendEvent(t, s, large)
	appendEvent(t, s, sshEvent("close"))
	for i := int64(1000); i <= 1002; i++ {
		page, more, err := s.ReadPage(sessionA, i)
		if err != nil || len(page) != 1 || page[0].Seq != i+1 || more != (i < 1002) {
			t.Fatal("incorrect byte limit or continuation", err)
		}
	}
}

func TestSSHCEFAllowlist(t *testing.T) {
	for _, kind := range []string{"input", "output", "resize", "ui", "video", "query", "unknown"} {
		if cef(sshEvent(kind)) != "" {
			t.Fatalf("unexpected %s export", kind)
		}
	}
	for _, kind := range []string{"open", "login", "command", "denied", "exit", "close", "stop", "read", "incident", "policy"} {
		msg := cef(sshEvent(kind))
		for _, field := range []string{
			" - mayak - ssh-audit - CEF:0|Mayak|Mayak|1|ssh-" + kind + "|SSH " + kind + "|",
			"app=ssh", "src=::1", "outcome=accepted", "suser=local:operator",
			"cs3Label=target cs3=Тест SSH", "cs4Label=login cs4=analyst", "cs6=native",
			"flexString1Label=policy flexString1=controlled-0123456789ab",
		} {
			if !strings.Contains(msg, field) {
				t.Errorf("missing %s", field)
			}
		}
		if strings.Contains(msg, "private") || strings.Contains(msg, "transaction") || strings.Contains(msg, "rows") {
			t.Fatal("exported terminal payload or database fields")
		}
	}
	bad := "bad\nname=private|\\"
	e := sshEvent("command")
	e.Client, e.User, e.Role, e.Status, e.Rule, e.Database, e.Source, e.Policy = bad, bad, bad, bad, bad, bad, bad, bad
	if msg := cef(e); strings.Contains(msg, "private") || strings.ContainsAny(msg, "\n\r\\") || !strings.Contains(msg, "outcome=unknown") {
		t.Fatal("SSH CEF injection")
	}
}

func TestSSHWriteIncident(t *testing.T) {
	receiver, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	s := testSSH(t, t.TempDir(), testBox(t), Config{Transport: "udp", Address: receiver.LocalAddr().String()})
	for _, kind := range []string{"input", "output", "resize"} {
		appendEvent(t, s, sshEvent(kind))
	}
	if s.Append(Event{Session: "invalid"}) == nil {
		t.Fatal("invalid event accepted")
	}
	if alerts, err := s.List(true); err != nil || len(alerts) != 0 {
		t.Fatal("invalid request triggered a write alert", err)
	}
	// Block creation after the directory has already been validated.
	if err := os.Mkdir(filepath.Join(s.dir, sessionB+suffix), 0700); err != nil {
		t.Fatal(err)
	}
	e := sshEvent("output")
	e.Session = sessionB
	if s.Append(e) == nil {
		t.Fatal("failed write not detected")
	}
	alerts, err := s.List(true)
	if err != nil || len(alerts) != 1 || alerts[0].Kind != "incident" || alerts[0].Status != "error" ||
		alerts[0].Rule != "journal-write" || alerts[0].Data != nil || alerts[0].Message != "" || alerts[0].SQL != "" {
		t.Fatal("missing or unsafe write incident", err)
	}
	// A damaged existing journal must stop further writes and generate
	// just one additional incident, even if a caller retries.
	if err := os.Chmod(filepath.Join(s.dir, sessionA+suffix), 0644); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.Append(sshEvent("input")); !errors.Is(err, ErrCorrupt) {
			t.Fatal("trusted a damaged journal", err)
		}
	}
	alerts, err = s.List(true)
	if err != nil || len(alerts) != 2 || alerts[0].Rule != "journal-corrupt" {
		t.Fatal("missing or duplicate corruption incident", err)
	}
	s.Close()
	receiver.SetReadDeadline(time.Now().Add(time.Second))
	packet := make([]byte, 4096)
	for _, alert := range []Event{alerts[1], alerts[0]} {
		n, _, err := receiver.ReadFrom(packet)
		if err != nil || string(packet[:n]) != cef(alert) || !strings.Contains(string(packet[:n]), "|ssh-incident|SSH incident|8|") {
			t.Fatal("stream event exported or write incident missing", err)
		}
	}
}

func TestSSHQuotaIncidents(t *testing.T) {
	for _, limit := range []string{"files", "events", "index", "bytes"} {
		t.Run(limit, func(t *testing.T) {
			s := testSSH(t, t.TempDir(), testBox(t), Config{})
			// Seed only the in-memory counters at their boundaries instead
			// of filling the test filesystem with full-size journals.
			switch limit {
			case "files":
				for i := range maxSessions {
					s.sessions[fmt.Sprintf("%032x", i)] = &journal{}
				}
			case "events":
				s.sessions[sessionA] = &journal{records: make([]record, maxEvents)}
			case "index":
				s.count = maxIndex
			case "bytes":
				s.sessions[sessionA] = &journal{records: []record{{end: maxSessionBytes}}}
			}
			if err := s.Append(sshEvent("output")); !errors.Is(err, ErrLimit) {
				t.Fatal("quota not enforced", err)
			}
			alerts, err := s.List(true)
			if err != nil || len(alerts) != 1 || alerts[0].Rule != "journal-limit" ||
				alerts[0].Kind != "incident" || alerts[0].Status != "error" || !alerts[0].Alert ||
				alerts[0].Data != nil || alerts[0].Message != "" || alerts[0].SQL != "" ||
				!strings.Contains(cef(alerts[0]), "cs5=journal-limit") {
				t.Fatal("missing or unsafe quota incident", err)
			}
		})
	}
	db := testOpen(t, t.TempDir(), testBox(t), Config{})
	db.count = maxIndex
	if err := db.Append(testEvent()); !errors.Is(err, ErrLimit) {
		t.Fatal("database quota not enforced", err)
	}
	if alerts, err := db.List(true); err != nil || len(alerts) != 0 {
		t.Fatal("changed database quota behavior", err)
	}
}

func TestSessionPageTiesAndNewActivity(t *testing.T) {
	s := testSSH(t, t.TempDir(), testBox(t), Config{})
	at := time.Now().UTC()
	for i := range maxList + 3 {
		id := fmt.Sprintf("%032x", i)
		s.sessions[id] = &journal{last: Event{Session: id, At: at}}
	}
	first, cursor, err := s.SessionPage("")
	if err != nil || cursor == "" || len(first) != maxList {
		t.Fatal("missing first session page", err)
	}
	s.sessions[first[maxList-1].Session].last.At = at.Add(time.Second)
	rest, next, err := s.SessionPage(cursor)
	if err != nil || next != "" || len(rest) != 3 || rest[0].Session != fmt.Sprintf("%032x", maxList) {
		t.Fatal("unstable cursor", err)
	}
	if _, _, err = s.SessionPage("broken"); !errors.Is(err, ErrCursor) {
		t.Fatal("accepted bad cursor")
	}
}

func TestSSHScopedCursorAndRecovery(t *testing.T) {
	dir, key := t.TempDir(), testBox(t)
	s := testSSH(t, dir, key, Config{})
	first, second := SSHScopeID("shell.test:22"), SSHScopeID("shell.test:2222")
	allowed := func(scope string) bool { return scope == first }
	// A later event or a presentation attribute must never move a journal
	// to another server, even when the publication name is identical.
	for i := range maxList + 3 {
		e := sshEvent("open")
		e.Session = fmt.Sprintf("%032x", i)
		e.SSHScope = first
		if i == 0 {
			e.SSHScope = ""
			e.Data = json.RawMessage(`{"target":"SHELL.test:22"}`)
		}
		if i > maxList {
			e.SSHScope = second
		}
		appendEvent(t, s, e)
		if i == 0 || i > maxList {
			e.Kind, e.Alert, e.SSHScope = "denied", true, first
			appendEvent(t, s, e)
		}
	}
	// Fill the global alert window with the second server only.
	flood := sshEvent("denied")
	flood.Session = fmt.Sprintf("%032x", maxList+2)
	flood.Alert = true
	for range maxList {
		appendEvent(t, s, flood)
	}
	for i := range 2 {
		if i == 1 {
			s.Close()
			s = testSSH(t, dir, key, Config{})
		}
		single, err := s.SSHAlertsFor(map[string]bool{first: true})
		if err != nil || len(single) != 1 || single[0].SSHScope != first {
			t.Fatal("other server displaced the only authorized alert", err)
		}
		head, next, err := s.SessionPageFor("", allowed)
		if err != nil || len(head) != maxList || next == "" {
			t.Fatal("missing filtered first page", err)
		}
		tail, last, err := s.SessionPageFor(next, allowed)
		if err != nil || len(tail) != 1 || last != "" {
			t.Fatal("missing filtered tail", err)
		}
		for _, e := range append(head, tail...) {
			if e.SSHScope != first || s.SSHScope(e.Session) != first {
				t.Fatal("mismatched server in cursor")
			}
		}
		if got := s.SSHScope(fmt.Sprintf("%032x", maxList+2)); got != second {
			t.Fatal("later event changed opening scope")
		}
		only, next, err := s.SessionPageFor("", func(scope string) bool { return scope == second })
		if err != nil || len(only) != 2 || next != "" {
			t.Fatal("other host affected page length or cursor", err)
		}
	}
}
