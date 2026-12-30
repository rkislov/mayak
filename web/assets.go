// Package web serves the overview and desktop from embedded assets.
package web

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/rkislov/mayak/internal/webauth"
)

//go:embed index.html account.html mayak.css theme.js desktop.html desktop.js directory.html directory.js portal.html portal.js connections.html connections.js
var assets embed.FS

func valid(theme string) bool {
	return theme == "sea" || theme == "night" || theme == "sand"
}

var account = template.Must(template.ParseFS(assets, "account.html"))

func withAccount(r *http.Request, page string) string {
	id, ok := webauth.Current(r)
	if !ok {
		return page
	}
	before, rest, _ := strings.Cut(page, "<!--account-->")
	_, after, _ := strings.Cut(rest, "<!--/account-->")
	var b bytes.Buffer
	if err := account.Execute(&b, id); err != nil {
		panic(err)
	}
	return before + b.String() + after
}

// Local demo profiles and authenticated identities have separate namespaces.
func Preview(dir, profile string) http.Handler {
	themePath := func(r *http.Request) string {
		user := profile
		base := dir
		if id, ok := webauth.Current(r); ok {
			user = id.Profile()
			base = filepath.Join(dir, "kerberos")
		}
		return filepath.Join(base, fmt.Sprintf("%x.theme", sha256.Sum256([]byte(user))))
	}
	page, _ := assets.ReadFile("index.html")
	mux := http.NewServeMux()
	for _, file := range []string{"mayak.css", "theme.js"} {
		mux.Handle("GET /"+file, http.FileServerFS(assets))
	}
	render := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		theme, err := os.ReadFile(themePath(r))
		if err != nil && !os.IsNotExist(err) {
			http.Error(w, "Ошибка чтения настроек", 500)
			return
		}
		html := string(page)
		id, _ := webauth.Current(r)
		if id.Managed {
			file, title := "portal.html", "Мои рабочие столы"
			switch r.URL.Path {
			case "/directory":
				file, title = "directory.html", "Active Directory"
			case "/connections":
				file, title = "connections.html", "Подключения"
			}
			fragment, _ := assets.ReadFile(file)
			head, _, _ := strings.Cut(html, "<!--overview-->")
			html = strings.Replace(head, "Маяк · Обзор", "Маяк · "+title, 1) + string(fragment)
			if id.Admin {
				html = strings.Replace(html, "<!--manage-->", `<a class="choice ad-primary" id="manage" href="/connections">Подключения →</a>`, 1)
			}
		}
		if valid(string(theme)) {
			html = strings.Replace(html, `id="sea" checked`, `id="sea"`, 1)
			id := `id="` + string(theme) + `"`
			html = strings.Replace(html, id, id+" checked", 1)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, withAccount(r, html))
	}
	mux.HandleFunc("GET /{$}", render)
	adminPage := func(w http.ResponseWriter, r *http.Request) {
		if !admin(r) {
			http.NotFound(w, r)
			return
		}
		render(w, r)
	}
	mux.HandleFunc("GET /directory", adminPage)
	mux.HandleFunc("GET /connections", adminPage)
	mux.HandleFunc("PUT /theme", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 5))
		if err != nil || !valid(string(data)) {
			http.Error(w, "Неизвестная тема", 400)
			return
		}
		if err := save(themePath(r), data); err != nil {
			http.Error(w, "Ошибка сохранения настроек", 500)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return http.NewCrossOriginProtection().Handler(mux)
}

func save(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".theme-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

// Desktop serves only the fixed viewer assets. Authentication is applied by the caller.
func Desktop() http.Handler {
	mux := http.NewServeMux()
	page, _ := assets.ReadFile("desktop.html")
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, withAccount(r, string(page)))
	})
	for _, file := range []string{"mayak.css", "theme.js", "desktop.js"} {
		mux.Handle("GET /"+file, http.FileServerFS(assets))
	}
	return mux
}
