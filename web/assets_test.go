package web

import (
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rkislov/mayak/internal/localuser"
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

func TestSSHAuditPortalAssets(t *testing.T) {
	srv, request, login, admin, password := testPortal(t, map[string]any{
		"destinations": []map[string]any{{
			"protocol": "ssh", "target": "127.0.0.1:22", "control": true,
			"host_key": "SHA256:" + strings.Repeat("A", 43),
		}},
	}, rand.Text())
	var users localuser.List
	request(admin, "GET", "/api/users", nil, http.StatusOK, &users)
	edit := localuser.Edit{Revision: users.Revision, Username: "operator", Password: password}
	request(admin, "PUT", "/api/users", edit, http.StatusOK, nil)
	user := login("operator", password)
	for _, client := range []*http.Client{user, admin} {
		res, err := client.Get(srv.URL + "/")
		if err != nil {
			t.Fatal(err)
		}
		page, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK || !strings.Contains(string(page), `id="ssh-notice"`) {
			t.Fatal("missing SSH recording notice")
		}
		if strings.Contains(string(page), `src="/ssh-audit.js"`) != (client == admin) {
			t.Fatal("SSH audit script must load only for administrators")
		}
	}
	request(admin, "GET", "/ssh-audit.js", nil, http.StatusOK, nil)
	request(user, "GET", "/ssh-audit.js", nil, http.StatusForbidden, nil)
}
