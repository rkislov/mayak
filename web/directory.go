package web

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/webauth"
)

func admin(r *http.Request) bool {
	id, ok := webauth.Current(r)
	return ok && id.Admin
}

// WithDirectory lives behind Service.Protect. The authenticated principal,
// not an AD desktop role or a browser-supplied header, grants administration.
func WithDirectory(overview http.Handler, m *ad.Manager) http.Handler {
	api := directoryAPI(m)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/directory.js" && !strings.HasPrefix(r.URL.Path, "/api/directory") {
			overview.ServeHTTP(w, r)
			return
		}
		if !admin(r) {
			http.Error(w, "Нет доступа к настройкам AD", 403)
			return
		}
		api.ServeHTTP(w, r)
	})
}

func directoryAPI(m *ad.Manager) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /directory.js", http.FileServerFS(assets))
	write := func(w http.ResponseWriter, data any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(data)
	}
	failure := func(w http.ResponseWriter, err error) {
		code := 422
		if errors.Is(err, ad.ErrBusy) || errors.Is(err, ad.ErrConflict) {
			code = 409
		}
		http.Error(w, err.Error(), code)
	}
	mux.HandleFunc("GET /api/directory", func(w http.ResponseWriter, r *http.Request) { write(w, m.State()) })
	edit := func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(415)
			return
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
		dec.DisallowUnknownFields()
		var s ad.Settings
		if dec.Decode(&s) != nil || dec.Decode(new(any)) != io.EOF {
			http.Error(w, "Не удалось прочитать параметры AD", 400)
			return
		}
		if r.Method == "POST" {
			snap, err := m.Preview(r.Context(), s)
			if err != nil {
				failure(w, err)
				return
			}
			write(w, snap)
			return
		}
		if err := m.Save(r.Context(), s); err != nil {
			failure(w, err)
			return
		}
		id, _ := webauth.Current(r)
		log.Printf("Настройки AD сохранены. Администратор %q, синхронизация %t, период %d с, рабочих столов с правилами %d", id.Principal, s.Enabled, s.Seconds, len(s.Rules))
		write(w, m.State())
	}
	mux.HandleFunc("PUT /api/directory", edit)
	mux.HandleFunc("POST /api/directory/preview", edit)
	mux.HandleFunc("POST /api/directory/sync", func(w http.ResponseWriter, r *http.Request) {
		if err := m.Sync(r.Context()); err != nil {
			failure(w, err)
			return
		}
		write(w, m.State())
	})
	return mux
}
