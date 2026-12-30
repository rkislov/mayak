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
func WithDirectory(overview http.Handler, b *ad.Broker) http.Handler {
	api := directoryAPI(b)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/portal.js" || strings.HasPrefix(r.URL.Path, "/api/desktops") {
			if _, ok := webauth.Current(r); !ok {
				w.WriteHeader(403)
				return
			}
			api.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != "/connections.js" && r.URL.Path != "/directory.js" && !strings.HasPrefix(r.URL.Path, "/api/") {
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

func directoryAPI(b *ad.Broker) http.Handler {
	var m *ad.Manager
	if b != nil {
		m = b.Directory
	}
	mux := http.NewServeMux()
	for _, file := range []string{"directory.js", "portal.js", "connections.js"} {
		mux.Handle("GET /"+file, http.FileServerFS(assets))
	}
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
	mux.HandleFunc("GET /api/desktops", func(w http.ResponseWriter, r *http.Request) {
		id, _ := webauth.Current(r)
		cards, _ := m.Cards(id.Visitor)
		write(w, cards)
	})
	mux.HandleFunc("POST /api/desktops/{id}/native", func(w http.ResponseWriter, r *http.Request) {
		id, _ := webauth.Current(r)
		w.Header().Set("Cache-Control", "no-store")
		grant, err := b.Issue(id.Visitor, r.PathValue("id"), id.Done())
		if errors.Is(err, ad.ErrCapacity) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if err != nil {
			http.NotFound(w, r)
			return
		}
		write(w, grant)
	})
	mux.HandleFunc("POST /api/desktops/{id}/open", func(w http.ResponseWriter, r *http.Request) {
		id, _ := webauth.Current(r)
		port, err := b.Open(r.Context(), id.Visitor, r.PathValue("id"))
		if errors.Is(err, ad.ErrHidden) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		write(w, map[string]int{"port": port})
	})
	mux.HandleFunc("GET /api/connections", func(w http.ResponseWriter, r *http.Request) { write(w, m.Inventory()) })
	mux.HandleFunc("PUT /api/connections", func(w http.ResponseWriter, r *http.Request) {
		var e ad.Edit
		if !decode(w, r, &e) {
			return
		}
		if err := m.Edit(r.Context(), e); err != nil {
			failure(w, err)
			return
		}
		b.Reconcile()
		id, _ := webauth.Current(r)
		log.Printf("Изменение подключения. Администратор %q, прежний стол %q, удаление %t, новый стол %q", id.Principal, e.Original, e.Remove, e.Spec.Key())
		write(w, m.Inventory())
	})
	mux.HandleFunc("GET /api/directory", func(w http.ResponseWriter, r *http.Request) { write(w, m.State()) })
	edit := func(w http.ResponseWriter, r *http.Request) {
		var s ad.Settings
		if !decode(w, r, &s) {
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
		b.Reconcile()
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

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Header.Get("Content-Type") != "application/json" {
		w.WriteHeader(415)
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "Не удалось прочитать параметры", 400)
		return false
	}
	return true
}
