package web

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTheme(t *testing.T) {
	dir := t.TempDir()
	request := func(user, theme string, code int) string {
		method, path := "GET", "/"
		if theme != "" {
			method, path = "PUT", "/theme"
		}
		w := httptest.NewRecorder()
		Preview(dir, user).ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(theme)))
		if w.Code != code {
			t.Fatalf("%s %s: %d", user, theme, w.Code)
		}
		return w.Body.String()
	}
	check := func(user, theme string) {
		body := request(user, "", 200)
		if !strings.Contains(body, `id="`+theme+`" checked`) || strings.Count(body, " checked") != 1 {
			t.Fatal(user, theme)
		}
	}
	check("one", "sea")
	request("one", "night", 204)
	check("two", "sea")
	request("two", "sand", 204)
	request("one", "other", 400)
	check("one", "night")
	check("two", "sand")
	request("one", "sea", 204)
	check("one", "sea")
}
