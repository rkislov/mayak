package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rkislov/mayak/internal/sshnotify"
)

func TestMattermostActionBoundary(t *testing.T) {
	handler := WithMattermostActions(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }), nil)
	const msg = `{"user_id":"user","post_id":"post","channel_id":"channel","context":{"ticket":"invalid"}}`
	hook := "https://portal.example" + sshnotify.MattermostCallback
	for _, c := range []struct {
		method, url, extra, body string
		status                   int
	}{
		{"GET", hook, "", "", 403},
		{"POST", hook, "Origin", msg, 403},
		{"POST", hook, "Cookie", msg, 403},
		{"POST", "http://portal.example" + sshnotify.MattermostCallback, "", msg, 403},
		{"POST", hook + "?t=abc", "", msg, 403},
		{"POST", hook, "", msg + msg, 400},
		{"POST", hook, "", strings.Repeat(" ", 17000) + msg, 400},
		{"POST", hook, "", "{}", 400},
		{"POST", hook, "", msg, 200},
		{"POST", hook + "/", "", msg, 401},
		{"POST", "https://portal.example/api/ssh-notifications", "", msg, 401},
	} {
		req := httptest.NewRequest(c.method, c.url, strings.NewReader(c.body))
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		if c.extra != "" {
			req.Header.Set(c.extra, "test")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != c.status || w.Code == 200 && (!strings.Contains(w.Body.String(), "недоступен") || strings.Contains(w.Body.String(), "update")) {
			t.Fatalf("status %d for %s %s %s", w.Code, c.method, c.url, c.extra)
		}
	}
}
