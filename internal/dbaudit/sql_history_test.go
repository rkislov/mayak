package dbaudit

import (
	"slices"
	"testing"
	"time"
)

func TestSQLPinnedChannels(t *testing.T) {
	dir, key := t.TempDir(), testBox(t)
	store := testOpen(t, dir, key, Config{})
	add := func(channel uint32, kind, status string) {
		e := Event{Protocol: "mysql", Connection: sessionB, Session: sessionA, Client: "dbeaver", Kind: kind, Status: status, Channel: channel, Data: []byte(`{"raw":"sensitive"}`)}
		if err := store.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	add(0, "open", "ok")
	add(1, "query", "running")
	add(2, "query", "running")
	add(2, "reply", "denied")
	add(1, "reply", "ok")
	add(2, "client", "ok")
	add(2, "reply", "error")
	add(1, "query", "running")
	store.Close()
	store = testOpen(t, dir, key, Config{})
	scope := map[string]bool{sessionB: true}
	end := time.Now().Add(time.Hour)
	walk := func(first bool, want ...string) string {
		var got []string
		snapshot, err := store.WalkSQLCommands(t.Context(), scope, time.Time{}, end, func(id string, e Event, result string) {
			if e.Data != nil || e.Kind != "query" || id != sessionB {
				t.Fatal("wrong projection")
			}
			got = append(got, result)
			if first && len(got) == 1 {
				add(1, "reply", "error")
			}
		})
		if err != nil || !slices.Equal(got, want) {
			t.Fatal(got, err)
		}
		return snapshot
	}
	a := walk(true, "ok", "denied", "")
	b := walk(false, "ok", "denied", "error")
	if a == b {
		t.Fatal("late reply did not change the snapshot")
	}
	scope = map[string]bool{sessionA: true}
	walk(false)
}

func TestSQLPrepareOutcome(t *testing.T) {
	var j journal
	add := func(ch uint32, kind, status string) {
		j.index(record{}, Event{Protocol: "postgres", Kind: kind, Channel: ch, Status: status})
	}
	add(1, "prepare", "ok")
	add(2, "prepare", "ok")
	add(2, "client", "ok")
	add(2, "reply", "error")
	add(1, "reply", "error")
	add(2, "prepare", "ok")
	add(2, "query", "running")
	add(2, "reply", "ok")
	if len(j.outcomes) != 2 || j.outcomes[0] != "error" || j.outcomes[6] != "ok" {
		t.Fatal("wrong prepare or metadata result", j.outcomes)
	}
}
