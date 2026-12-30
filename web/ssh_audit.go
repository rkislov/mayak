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
	read := func(route string, fn func(http.ResponseWriter, *http.Request, string)) {
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			id, ok := webauth.Current(r)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			if !ok || r.TLS == nil || id.Done() == nil || (!id.Admin && !id.SSHAuditor) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			fn(w, r, id.Visitor.Principal)
		})
	}
	read("GET /api/ssh-audit", func(w http.ResponseWriter, r *http.Request, admin string) {
		summary, err := b.SSHAuditPage(admin, r.URL.Query().Get("before"))
		if err != nil {
			failure(w, err)
			return
		}
		id, _ := webauth.Current(r)
		summary.Manage = id.Admin && b.Directory.CanManageSSH(admin)
		summary.CanStop = id.Admin
		if !id.Admin && !summary.Full {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(summary)
	})
	read("GET /api/ssh-audit/{session}", func(w http.ResponseWriter, r *http.Request, admin string) {
		var after int64
		if raw := r.URL.Query().Get("after"); raw != "" {
			var err error
			if after, err = strconv.ParseInt(raw, 10, 64); err != nil || after < 0 {
				w.WriteHeader(400)
				return
			}
		}
		events, more, err := b.SSHAuditEvents(admin, r.PathValue("session"), after)
		if err != nil {
			failure(w, err)
			return
		}
		id, _ := webauth.Current(r)
		if !id.Admin && !b.Directory.SSHObserver(id.Visitor) {
			w.WriteHeader(http.StatusForbidden)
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
			var edit ad.SSHSettingsEdit
			if !decode(w, r, &edit) {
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
