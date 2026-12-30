package web

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDirectoryRequiresAdmin(t *testing.T) {
	handler := WithDirectory(Preview(t.TempDir(), "local"), nil)
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/", 200},
		{"GET", "/directory", 404},
		{"GET", "/directory.js", 403},
		{"GET", "/connections", 404},
		{"GET", "/connections.js", 403},
		{"GET", "/users", 404},
		{"GET", "/users.js", 403},
		{"GET", "/api/users", 403},
		{"PUT", "/api/users", 403},
		{"GET", "/terminal.js", 403},
		{"GET", "/database.js", 403},
		{"GET", "/dbeaver.js", 403},
		{"GET", "/api/desktops/missing/db/dbeaver", 403},
		{"GET", "/api/db-audit/missing/video", 403},
		{"POST", "/api/desktops/missing/db", 403},
		{"POST", "/api/desktops/missing/db/query", 403},
		{"POST", "/api/desktops/missing/db/native", 403},
		{"POST", "/api/desktops/missing/db/cancel", 403},
		{"POST", "/api/desktops/missing/db/close", 403},
		{"GET", "/xterm.min.js", 403},
		{"GET", "/api/desktops/missing/ssh", 403},
		{"POST", "/api/desktops/missing/ssh", 403},
		{"POST", "/api/desktops/missing/ssh/native", 403},
		{"GET", "/api/connections", 403},
		{"PUT", "/api/connections", 403},
		{"GET", "/api/desktops", 403},
		{"POST", "/api/desktops/missing/open", 403},
		{"GET", "/api/directory", 403},
		{"PUT", "/api/directory", 403},
		{"POST", "/api/directory/preview", 403},
		{"POST", "/api/directory/sync", 403},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("X-Remote-User", "admin")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.want || strings.Contains(w.Body.String(), "open-directory") {
			t.Fatal(tc.path, w.Code)
		}
	}
}

func TestDirectoryStrictInput(t *testing.T) {
	h := directoryAPI(nil)
	for _, tc := range []struct {
		body, content string
		status        int
	}{
		{`{"password_file":"/etc/test"}`, "application/json", 400},
		{`{"ca":"/etc/test"}`, "application/json", 400},
		{`{}{}`, "application/json", 400},
		{strings.Repeat(" ", 256<<10) + "{}", "application/json", 400},
		{`{}`, "text/plain", 415},
	} {
		r := httptest.NewRequest("PUT", "/api/directory", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", tc.content)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatal(w.Code)
		}
	}
}
