package webauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/ad"
)

func TestDirectoryPolicy(t *testing.T) {
	c := Config{AD: "ad.json", SPN: spn}
	if !c.Enabled() {
		t.Fatal("AD alone must trigger SSO validation")
	}
	if _, _, err := c.policy(9443, true); err != nil {
		t.Fatal(err)
	}
	c.Operators = user
	if _, _, err := c.policy(9443, true); err == nil {
		t.Fatal("static fallback alongside AD")
	}
	c.Viewers, c.Operators = user, ""
	if _, _, err := c.policy(9443, false); err == nil {
		t.Fatal("static fallback alongside AD")
	}
}

func TestDirectoryRevoke(t *testing.T) {
	original := ad.Grant{ID: "first", Operator: true}
	for _, tc := range []struct {
		name   string
		update map[string]ad.Grant
		err    error
		status int
	}{
		{"removed", map[string]ad.Grant{}, nil, 403},
		{"downgrade", map[string]ad.Grant{user: {ID: "first"}}, nil, 200},
		{"recreated", map[string]ad.Grant{user: {ID: "second", Operator: true, Created: time.Now().Add(time.Hour)}}, nil, 403},
		{"expired", map[string]ad.Grant{user: {ID: "first", Operator: true, Expires: time.Now().Add(-time.Hour)}}, nil, 403},
		{"outage", nil, errors.New("timeout"), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := service(time.Hour)
			s.publish(map[string]ad.Grant{user: original}, nil)
			started := make(chan context.Context, 1)
			h := s.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id, _ := Current(r)
				if id.Profile() != "first@LAB.EXAMPLE" || id.Synced.IsZero() {
					t.Error("wrong AD identity")
				}
				if r.URL.Path == "/screen" {
					if !id.Operator {
						t.Error("expected control")
					}
					started <- r.Context()
					<-r.Context().Done()
				}
				if id.Operator {
					w.WriteHeader(201)
				}
			}))
			enter := func() *httptest.ResponseRecorder { return send(h, "GET", "/", "Negotiate YQ==", nil, "") }
			w := enter()
			if w.Code != 201 {
				t.Fatal(w.Code)
			}
			c := w.Result().Cookies()[0]
			go send(h, "GET", "/screen", "", c, "")
			var ctx context.Context
			select {
			case ctx = <-started:
			case <-time.After(time.Second):
				t.Fatal("no screen")
			}
			if n := s.publish(map[string]ad.Grant{user: original}, nil); n != 0 {
				t.Fatal("unnecessary logout")
			}
			last := s.synced
			if n := s.publish(tc.update, tc.err); n != 1 {
				t.Fatal("expected one revocation", n)
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
				t.Fatal("screen still open")
			}
			if send(h, "GET", "/mode", "", c, "").Code != 401 || send(h, "POST", "/input", "", c, origin).Code != 401 {
				t.Fatal("old cookie accepted")
			}
			if got := enter().Code; got != tc.status {
				t.Fatalf("new login %d", got)
			}
			if tc.err != nil && (s.synced != last || s.grants[user] != original) {
				t.Fatal("lost last full snapshot")
			}
			s.publish(map[string]ad.Grant{user: original}, nil)
			if enter().Code != 201 || send(h, "GET", "/screen", "", c, "").Code != 401 {
				t.Fatal("incorrect recovery")
			}
		})
	}
}
