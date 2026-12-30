package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/webauth"
)

// A missing false-valued switch must not silently restore baseline rights.
// Older editors must reload instead of dropping per-subject restrictions.
func decodeSSHSettings(w http.ResponseWriter, r *http.Request) (ad.SSHSettingsEdit, bool) {
	var body struct {
		Revision string `json:"revision"`
		Enabled  *bool  `json:"enabled"`
		Servers  []struct {
			ad.SSHServerPolicy
			Required *bool `json:"requireCommandRule"`
		} `json:"servers"`
	}
	if !decode(w, r, &body) {
		return ad.SSHSettingsEdit{}, false
	}
	edit := ad.SSHSettingsEdit{Revision: body.Revision, Enabled: body.Enabled}
	if body.Servers != nil {
		edit.Servers = make([]ad.SSHServerPolicy, len(body.Servers))
	}
	for i, s := range body.Servers {
		if s.Required == nil || s.CommandRules == nil || !s.Catalog.Covers(s.Allow) {
			http.Error(w, "Обновите страницу и передайте настройки команд для каждого сервера.", http.StatusUnprocessableEntity)
			return ad.SSHSettingsEdit{}, false
		}
		s.RequireCommandRule = *s.Required
		edit.Servers[i] = s.SSHServerPolicy
	}
	return edit, true
}

func sshAuditRoutes(mux *http.ServeMux, b *ad.Broker) {
	failure := func(w http.ResponseWriter, err error) {
		if errors.Is(err, dbaudit.ErrCursor) {
			w.WriteHeader(400)
		} else if errors.Is(err, ad.ErrHidden) {
			w.WriteHeader(http.StatusNotFound)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}
	read := func(route string, fn func(http.ResponseWriter, *http.Request, webauth.Identity)) {
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			id, ok := webauth.Current(r)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			if !ok || r.TLS == nil || id.Done() == nil || (!id.Admin && !id.SSHAuditor) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			fn(w, r, id)
		})
	}
	read("GET /api/ssh-audit", func(w http.ResponseWriter, r *http.Request, id webauth.Identity) {
		summary, err := b.SSHAuditPage(id.Visitor, id.Admin, r.URL.Query().Get("before"))
		if err != nil {
			failure(w, err)
			return
		}
		json.NewEncoder(w).Encode(summary)
	})
	read("GET /api/ssh-audit/{session}", func(w http.ResponseWriter, r *http.Request, id webauth.Identity) {
		var after int64
		if raw := r.URL.Query().Get("after"); raw != "" {
			var err error
			if after, err = strconv.ParseInt(raw, 10, 64); err != nil || after < 0 {
				w.WriteHeader(400)
				return
			}
		}
		events, more, err := b.SSHAuditEvents(id.Visitor, id.Admin, r.PathValue("session"), after)
		if err != nil {
			failure(w, err)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"events": events, "more": more})
	})
	settings := func(w http.ResponseWriter, r *http.Request, admin string) {
		if !b.Directory.CanManageSSH(admin) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var view ad.SSHSettingsView
		var err error
		if r.Method == http.MethodPut {
			edit, ok := decodeSSHSettings(w, r)
			if !ok {
				return
			}
			view, err = b.SaveSSHConfiguration(r.Context(), admin, edit)
		} else {
			view, err = b.SSHConfiguration(admin)
		}
		switch {
		case err == nil:
			json.NewEncoder(w).Encode(view)
		case errors.Is(err, ad.ErrConflict) || errors.Is(err, ad.ErrBusy):
			http.Error(w, err.Error(), http.StatusConflict)
		case errors.Is(err, ad.ErrHidden):
			w.WriteHeader(http.StatusForbidden)
		case errors.Is(err, ad.ErrSSHAudit):
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
		default:
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		}
	}
	auditRoute(mux, "GET /api/ssh-audit/settings", settings)
	auditRoute(mux, "PUT /api/ssh-audit/settings", settings)
	auditRoute(mux, "POST /api/ssh-audit/{session}/stop", func(w http.ResponseWriter, r *http.Request, admin string) {
		if !decode(w, r, &struct{}{}) {
			return
		}
		if err := b.StopSSH(admin, r.PathValue("session")); err != nil {
			failure(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
