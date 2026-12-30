package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/dbaudit"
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
	auditRoute(mux, "GET /api/ssh-audit", func(w http.ResponseWriter, r *http.Request, admin string) {
		summary, err := b.SSHAuditPage(admin, r.URL.Query().Get("before"))
		if err != nil {
			failure(w, err)
			return
		}
		json.NewEncoder(w).Encode(summary)
	})
	auditRoute(mux, "GET /api/ssh-audit/{session}", func(w http.ResponseWriter, r *http.Request, admin string) {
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
		json.NewEncoder(w).Encode(map[string]any{"events": events, "more": more})
	})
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
