package web

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/localuser"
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
		if r.URL.Path == "/ssh-menu.js" || r.URL.Path == "/portal.js" || r.URL.Path == "/database.js" || r.URL.Path == "/dbeaver.js" || r.URL.Path == "/terminal.js" || r.URL.Path == "/xterm.min.js" || strings.HasPrefix(r.URL.Path, "/api/desktops") {
			if _, ok := webauth.Current(r); !ok {
				w.WriteHeader(403)
				return
			}
			api.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != "/ssh-delivery.js" && r.URL.Path != "/ssh-simulation.js" && r.URL.Path != "/ssh-settings.js" && r.URL.Path != "/ssh-notices.js" && r.URL.Path != "/ssh-audit.js" && r.URL.Path != "/db-simulation.js" && r.URL.Path != "/db-audit.js" && r.URL.Path != "/connections.js" && r.URL.Path != "/directory.js" && r.URL.Path != "/users.js" && !strings.HasPrefix(r.URL.Path, "/api/") {
			overview.ServeHTTP(w, r)
			return
		}
		id, _ := webauth.Current(r)
		localOnly := r.URL.Path == "/users.js" || strings.HasPrefix(r.URL.Path, "/api/users")
		domainOnly := r.URL.Path == "/directory.js" || strings.HasPrefix(r.URL.Path, "/api/directory")
		sshRead := id.SSHAuditor && r.Method == "GET" && (r.URL.Path == "/ssh-notices.js" || r.URL.Path == "/ssh-audit.js" || r.URL.Path == "/api/ssh-audit" ||
			strings.HasPrefix(r.URL.Path, "/api/ssh-audit/") && r.URL.Path != "/api/ssh-audit/settings")
		review := id.SSHAuditor && r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/api/ssh-audit/") && (strings.HasSuffix(r.URL.Path, "/review") || r.URL.Path == "/api/ssh-audit/delivery")
		if (!id.Admin && !sshRead && !review) || (localOnly && !id.Local) || (domainOnly && id.Local) {
			http.Error(w, "Нет доступа к настройкам", 403)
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
	for _, file := range []string{"directory.js", "portal.js", "connections.js", "users.js", "terminal.js", "database.js", "dbeaver.js", "db-simulation.js", "db-audit.js", "ssh-notices.js", "ssh-audit.js", "ssh-settings.js", "ssh-simulation.js", "ssh-delivery.js", "ssh-menu.js", "xterm.min.js"} {
		mux.Handle("GET /"+file, http.FileServerFS(assets))
	}
	write := func(w http.ResponseWriter, data any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(data)
	}
	failure := func(w http.ResponseWriter, err error) {
		code := 422
		if errors.Is(err, ad.ErrBusy) || errors.Is(err, ad.ErrConflict) || errors.Is(err, localuser.ErrConflict) {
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
	sshRoutes(mux, b)
	databaseRoutes(mux, b)
	dbeaverRoutes(mux, b)
	dbAuditRoutes(mux, b)
	sshAuditRoutes(mux, b)
	sshDeliveryRoutes(mux, b)
	mux.HandleFunc("GET /api/desktops/ssh-menu", func(w http.ResponseWriter, r *http.Request) {
		id, _ := webauth.Current(r)
		w.Header().Set("Cache-Control", "no-store")
		write(w, m.SSHMenuInfo(id.Visitor))
	})
	users := func(w http.ResponseWriter, r *http.Request) {
		id, _ := webauth.Current(r)
		if !id.Admin || !id.Local || m.Local == nil {
			w.WriteHeader(403)
			return
		}
		if r.Method == "PUT" {
			var e localuser.Edit
			if !decode(w, r, &e) {
				return
			}
			if err := m.EditLocal(e); err != nil {
				failure(w, err)
				return
			}
			b.Reconcile()
			log.Printf("Локальная учётная запись · администратор %q, пользователь %q, удаление %t", id.Principal, e.Username, e.Remove)
		}
		write(w, struct {
			localuser.List
			Targets []ad.LocalTarget `json:"targets"`
			Self    string           `json:"self"`
		}{m.Local.List(), m.LocalTargets(), id.Visitor.ObjectID})
	}
	mux.HandleFunc("GET /api/users", users)
	mux.HandleFunc("PUT /api/users", users)
	inventory := func(w http.ResponseWriter, r *http.Request) {
		id, _ := webauth.Current(r)
		if id.Local {
			write(w, m.LocalInventory())
			return
		}
		write(w, m.Inventory())
	}
	mux.HandleFunc("GET /api/connections", inventory)
	mux.HandleFunc("PUT /api/connections", func(w http.ResponseWriter, r *http.Request) {
		var e ad.Edit
		if !decode(w, r, &e) {
			return
		}
		id, _ := webauth.Current(r)
		if id.Local {
			_, original := m.LocalInventory().Entries[e.Original]
			if e.Original != "" && !original || !e.Remove && !ad.LocalProtocol(e.Spec.Protocol) {
				w.WriteHeader(403)
				return
			}
		}
		if err := m.Edit(r.Context(), e); err != nil {
			failure(w, err)
			return
		}
		b.Reconcile()
		log.Printf("Изменение подключения. Администратор %q, прежний стол %q, удаление %t, новый стол %q", id.Principal, e.Original, e.Remove, e.Spec.Key())
		inventory(w, r)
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
