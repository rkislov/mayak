package desktop

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestInputAccess(t *testing.T) {
	var screen Screen
	h := screen.Handler("view", "control")
	const origin = "https://127.0.0.1:8443"
	body := `{"tab":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","seq":1,"events":[{"kind":"key","code":30,"down":true}]}`
	for _, tc := range []struct {
		user, password, site, packet string
		status                       int
	}{
		{"operator", "wrong", origin, body, 401},
		{"mayak", "view", origin, body, 403},
		{"operator", "control", "", body, 403},
		{"operator", "control", "https://other.example", body, 403},
		{"operator", "control", origin, body + "{}", 400},
		{"operator", "control", origin, strings.Replace(body, "30", "999", 1), 400},
		{"operator", "control", origin, body, 204},
		{"operator", "control", origin, body, 409},
		{"operator", "control", origin, strings.Replace(body, "aaaa", "bbbb", 1), 409},
	} {
		r := httptest.NewRequest("POST", origin+"/input", strings.NewReader(tc.packet))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", tc.site)
		r.SetBasicAuth(tc.user, tc.password)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("%v: %d", tc, w.Code)
		}
	}
	if e, ok := screen.Input.Next(time.Now()); !ok || e.Code != 30 || !e.Down {
		t.Fatal(e)
	}
	if _, ok := screen.Input.Next(time.Now()); ok {
		t.Fatal("unexpected duplicate")
	}
}

func TestRelease(t *testing.T) {
	for _, reason := range []string{"blur", "timeout", "overflow"} {
		t.Run(reason, func(t *testing.T) {
			var c Controller
			now := time.Now()
			b := batch{Tab: strings.Repeat("x", 36), Seq: 1, Events: []Event{
				{Kind: "key", Code: 42, Down: true}, {Kind: "key", Code: 42, Down: true},
				{Kind: "button", Code: 1, Down: true}, {Kind: "move", X: 99, Y: 32},
			}}
			if c.accept(b, now, nil) != 204 {
				t.Fatal("acquire")
			}
			for range b.Events {
				if _, ok := c.Next(now); !ok {
					t.Fatal("missing input")
				}
			}
			b.Seq++
			switch reason {
			case "timeout":
				now = now.Add(4 * time.Second)
			case "blur":
				b.Events = nil
				b.Release = true
				if c.accept(b, now, nil) != 204 {
					t.Fatal("release")
				}
			case "overflow":
				b.Events = make([]Event, 64)
				for i := range b.Events {
					b.Events[i] = Event{Kind: "move"}
				}
				for range 4 {
					if c.accept(b, now, nil) != 204 {
						t.Fatal("enqueue")
					}
					b.Seq++
				}
				if c.accept(b, now, nil) != 429 {
					t.Fatal("not bounded")
				}
			}
			want := []Event{{Kind: "button", Code: 1, X: 99, Y: 32}, {Kind: "key", Code: 42}}
			for _, expected := range want {
				e, ok := c.Next(now)
				if !ok || e != expected {
					t.Fatalf("expected %+v, got %+v", expected, e)
				}
			}
			if _, ok := c.Next(now); ok {
				t.Fatal("extra release")
			}
			if c.accept(batch{Tab: fmt.Sprintf("%036d", 1), Seq: 1}, now, nil) != 204 {
				t.Fatal("lease not cleared")
			}
		})
	}
}

func TestRevokedSessionDropsQueuedInput(t *testing.T) {
	var c Controller
	now := time.Now()
	done := make(chan struct{})
	b := batch{Tab: strings.Repeat("x", 36), Seq: 1, Events: []Event{
		{Kind: "key", Code: 42, Down: true}, {Kind: "button", Code: 1, Down: true},
	}}
	if c.accept(b, now, done) != 204 {
		t.Fatal("acquire")
	}
	if e, ok := c.Next(now); !ok || !e.Down {
		t.Fatal(e)
	}
	b.Seq++
	if c.accept(b, now, make(chan struct{})) != 409 {
		t.Fatal("different session took a live tab")
	}
	close(done)
	if c.accept(b, now, done) != 401 {
		t.Fatal("stale input accepted")
	}
	if e, ok := c.Next(now); !ok || e.Code != 42 || e.Down {
		t.Fatal("missing release", e)
	}
	if _, ok := c.Next(now); ok {
		t.Fatal("queued button sent after revocation")
	}
}
