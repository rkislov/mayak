// Package web embeds the standalone design preview.
package web

import (
	"crypto/sha256"
	"embed"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

//go:embed index.html mayak.css theme.js desktop.html desktop.js
var assets embed.FS

func valid(theme string) bool {
	return theme == "sea" || theme == "night" || theme == "sand"
}

// Preview receives a trusted profile from the local launcher. HTTP requests
// cannot select someone else's profile.
func Preview(dir, profile string) http.Handler {
	path := filepath.Join(dir, fmt.Sprintf("%x.theme", sha256.Sum256([]byte(profile))))
	page, _ := assets.ReadFile("index.html")
	mux := http.NewServeMux()
	for _, file := range []string{"mayak.css", "theme.js"} {
		mux.Handle("GET /"+file, http.FileServerFS(assets))
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		theme, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			http.Error(w, "Ошибка чтения настроек", 500)
			return
		}
		html := string(page)
		if valid(string(theme)) {
			html = strings.Replace(html, `id="sea" checked`, `id="sea"`, 1)
			id := `id="` + string(theme) + `"`
			html = strings.Replace(html, id, id+" checked", 1)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, html)
	})
	mux.HandleFunc("PUT /theme", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 5))
		if err != nil || !valid(string(data)) {
			http.Error(w, "Неизвестная тема", 400)
			return
		}
		if err := save(path, data); err != nil {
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
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, assets, "desktop.html") })
	for _, file := range []string{"mayak.css", "theme.js", "desktop.js"} {
		mux.Handle("GET /"+file, http.FileServerFS(assets))
	}
	return mux
}
