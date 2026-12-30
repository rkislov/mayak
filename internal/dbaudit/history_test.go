package dbaudit

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSSHCommandSnapshot(t *testing.T) {
	dir, key := t.TempDir(), testBox(t)
	s := testSSH(t, dir, key, Config{})
	scope := SSHScopeID("linux:22")
	appendEvent := func(kind string) {
		e := sshEvent(kind)
		if kind == "open" {
			e.SSHScope = scope
		}
		if kind == "command" {
			e.SSHFacts = []byte(`{"version":1}`)
		}
		if err := s.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	appendEvent("open")
	appendEvent("command")
	appendEvent("output")
	s.Close()
	s = testSSH(t, dir, key, Config{})
	events, err := s.Read(sessionA, 0)
	if err != nil || events[1].SSHFacts != nil {
		t.Fatal("playback leaked private facts", err)
	}
	scopes := map[string]bool{scope: true}
	n := 0
	end := time.Now().Add(time.Hour)
	snapshot, err := s.WalkSSHCommands(t.Context(), scopes, events[1].At, end, func(server string, e Event) {
		if server != scope || e.Seq != 2 || e.SSHFacts == nil {
			t.Fatal("wrong selection")
		}
		n++
		appendEvent("denied") // must not deadlock or change the current snapshot
	})
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	next, err := s.WalkSSHCommands(t.Context(), scopes, time.Time{}, end, func(string, Event) { n++ })
	if err != nil || n != 3 || next == snapshot {
		t.Fatal(n, err)
	}
	_, err = s.WalkSSHCommands(t.Context(), scopes, time.Time{}, events[1].At, func(string, Event) { t.Fatal("end must be exclusive") })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = s.WalkSSHCommands(ctx, scopes, time.Time{}, end, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
