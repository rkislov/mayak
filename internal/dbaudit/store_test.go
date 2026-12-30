package dbaudit

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	sessionA = "1234567890abcdef1234567890abcdef"
	sessionB = "aaaaaaaabbbbbbbbccccccccdddddddd"
)

func testBox(t *testing.T) cipher.AEAD {
	t.Helper()
	key := make([]byte, 32)
	rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	return box
}

func testOpen(t *testing.T, dir string, box cipher.AEAD, config Config) *Store {
	t.Helper()
	s, err := Open(dir, box, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func appendEvent(t *testing.T, s *Store, e Event) {
	t.Helper()
	if err := s.Append(e); err != nil {
		t.Fatal(err)
	}
}

func TestJournalRestartAndPermissions(t *testing.T) {
	dir, key := t.TempDir(), testBox(t)
	s := testOpen(t, dir, key, Config{})
	first := Event{
		Seq: 90, At: time.Unix(1, 0), Session: sessionA, User: "private-name", Kind: "query",
		SQL: "SELECT 'private-value'", Message: "private-message", Data: json.RawMessage(`{"test":"private-result"}`),
	}
	appendEvent(t, s, first)
	appendEvent(t, s, Event{Session: sessionA, Kind: "denied", Status: "denied", Alert: true, Rule: "restricted"})
	appendEvent(t, s, Event{Session: sessionA, Kind: "close"})
	appendEvent(t, s, Event{Session: sessionB, Kind: "open"})
	s.Close()
	s.Close()
	if err := s.Append(first); !errors.Is(err, errClosed) {
		t.Fatal("write after close")
	}
	file := filepath.Join(s.dir, sessionA+suffix)
	for path, mode := range map[string]os.FileMode{s.dir: 0700, file: 0600} {
		info, err := os.Lstat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatal("incorrect permissions", err)
		}
	}
	raw, err := os.ReadFile(file)
	if err != nil || bytes.Contains(raw, []byte("private-")) || bytes.Contains(raw, []byte("SELECT")) {
		t.Fatal("unencrypted journal data", err)
	}
	s = testOpen(t, dir, key, Config{})
	summaries, err := s.List(false)
	if err != nil || len(summaries) != 2 || summaries[0].Session != sessionB || summaries[1].Seq != 3 {
		t.Fatal("incorrect session summaries", err)
	}
	alerts, err := s.List(true)
	if err != nil || len(alerts) != 1 || alerts[0].Seq != 2 || alerts[0].Rule != "restricted" {
		t.Fatal("missing incident", err)
	}
	alerts[0].Rule = "other"
	if got, _ := s.List(true); got[0].Rule != "restricted" {
		t.Fatal("caller mutated incident index")
	}
	out, err := s.Read(sessionA, 0)
	if err != nil || len(out) != 3 || out[0].Seq != 1 || !out[0].At.After(first.At) ||
		out[0].SQL != first.SQL || !bytes.Equal(out[0].Data, first.Data) || out[0].User != first.User {
		t.Fatal("history not recovered", err)
	}
	appendEvent(t, s, Event{Session: sessionA, Kind: "stop"})
	if page, err := s.Read(sessionA, 3); err != nil || len(page) != 1 || page[0].Seq != 4 {
		t.Fatal("append after restart", err)
	}
	if page, err := s.Read(sessionA, 4); err != nil || page == nil || len(page) != 0 {
		t.Fatal("end cursor", err)
	}
}

func TestJournalTampering(t *testing.T) {
	for _, mode := range []string{"bit", "swap", "partial", "trim", "replace", "wrong key", "symlink", "insecure"} {
		t.Run(mode, func(t *testing.T) {
			dir, key := t.TempDir(), testBox(t)
			s := testOpen(t, dir, key, Config{})
			for range 3 {
				appendEvent(t, s, Event{Session: sessionA, Kind: "query", Status: "ok", SQL: "SELECT 1"})
			}
			appendEvent(t, s, Event{Session: sessionB, Kind: "close"})
			s.Close()
			a, b := filepath.Join(s.dir, sessionA+suffix), filepath.Join(s.dir, sessionB+suffix)
			raw, err := os.ReadFile(a)
			if err != nil {
				t.Fatal(err)
			}
			idx := s.sessions[sessionA].records
			switch mode {
			case "bit":
				raw[20] ^= 0x80
			case "swap":
				raw = bytes.Join([][]byte{raw[idx[0].end:idx[1].end], raw[:idx[0].end], raw[idx[1].end:]}, nil)
			case "partial":
				raw = raw[:len(raw)-1]
			case "trim":
				raw = raw[:idx[1].end]
			case "replace":
				raw, err = os.ReadFile(b)
			case "wrong key":
				key = testBox(t)
			case "symlink":
				if err = os.Remove(a); err == nil {
					err = os.Symlink(b, a)
				}
			case "insecure":
				err = os.Chmod(a, 0644)
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode != "symlink" {
				if err := os.WriteFile(a, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			s = testOpen(t, dir, key, Config{})
			if data, err := s.Read(sessionA, 0); !errors.Is(err, ErrCorrupt) || data != nil {
				t.Fatal("tampered session accessible")
			}
			if err := s.Append(Event{Session: sessionA, Kind: "query"}); !errors.Is(err, ErrCorrupt) {
				t.Fatal("tampered session overwritten")
			}
			if alerts, err := s.List(true); err != nil || len(alerts) == 0 || alerts[0].Rule != "journal-corrupt" {
				t.Fatal("missing corruption incident")
			}
			if mode != "wrong key" {
				if out, err := s.Read(sessionB, 0); err != nil || len(out) != 1 {
					t.Fatal("unaffected history unavailable")
				}
			}
		})
	}
}

func TestJournalBounds(t *testing.T) {
	s := testOpen(t, t.TempDir(), testBox(t), Config{})
	for _, name := range []string{"", "..", strings.ToUpper(sessionA), "../" + sessionA} {
		if s.Append(Event{Session: name}) == nil {
			t.Fatal("invalid id accepted")
		}
		if _, err := s.Read(name, 0); err == nil {
			t.Fatal("invalid read")
		}
	}
	if _, err := s.Read(sessionA, -1); err == nil {
		t.Fatal("invalid cursor")
	}
	if err := s.Append(Event{Session: sessionA, Data: json.RawMessage("{")}); err == nil {
		t.Fatal("invalid JSON accepted")
	}
	if err := s.Append(Event{Session: sessionA, Data: make([]byte, maxData+1)}); err == nil {
		t.Fatal("oversized data accepted")
	}
	large := json.RawMessage(`"` + strings.Repeat("x", maxPage+1) + `"`)
	for _, data := range []json.RawMessage{nil, large, nil} {
		appendEvent(t, s, Event{Session: sessionA, Kind: "reply", Alert: true, SQL: "SELECT 1", Message: "private", Data: data})
	}
	for cursor := range int64(3) {
		page, err := s.Read(sessionA, cursor)
		if err != nil || len(page) != 1 || page[0].Seq != cursor+1 || cursor == 1 && !bytes.Equal(page[0].Data, large) {
			t.Fatal("page skipped or split a record", err)
		}
	}
	for _, onlyAlerts := range []bool{false, true} {
		out, err := s.List(onlyAlerts)
		if err != nil || len(out) == 0 || out[0].SQL != "" || out[0].Message != "" || len(out[0].Data) != 0 {
			t.Fatal("summary contains payload")
		}
	}
}

func TestJournalConcurrent(t *testing.T) {
	s := testOpen(t, t.TempDir(), testBox(t), Config{})
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for range 40 {
				if err := s.Append(Event{Session: sessionA, Kind: "denied", Alert: true, Rule: fmt.Sprint(i)}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	out, err := s.Read(sessionA, 0)
	if err != nil || len(out) != 160 {
		t.Fatal("concurrent write lost", err)
	}
	for i, e := range out {
		if e.Seq != int64(i+1) {
			t.Fatal("nonconsecutive sequence")
		}
	}
	if alerts, err := s.List(true); err != nil || len(alerts) != maxList || alerts[0].Seq != 160 {
		t.Fatal("incorrect alert ordering", err)
	}
}
