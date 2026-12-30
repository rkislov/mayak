package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/webauth"
)

func auditRoute(mux *http.ServeMux, route string, fn func(http.ResponseWriter, *http.Request, string)) {
	mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
		id, ok := webauth.Current(r)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if !ok || !id.Admin || r.TLS == nil || id.Done() == nil {
			w.WriteHeader(403)
			return
		}
		fn(w, r, id.Visitor.Principal)
	})
}
func dbAuditRoutes(mux *http.ServeMux, b *ad.Broker) {
	auditRoute(mux, "GET /api/db-audit", func(w http.ResponseWriter, r *http.Request, admin string) {
		summary, err := b.AuditSummary(admin)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		json.NewEncoder(w).Encode(summary)
	})
	auditRoute(mux, "GET /api/db-audit/simulation", func(w http.ResponseWriter, r *http.Request, admin string) {
		view, err := b.SQLConfiguration(admin)
		if err != nil {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(view)
	})
	auditRoute(mux, "POST /api/db-audit/simulate", func(w http.ResponseWriter, r *http.Request, admin string) {
		var draft ad.SQLDraft
		if !decode(w, r, &draft) {
			return
		}
		id, _ := webauth.Current(r)
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		go func() {
			select {
			case <-id.Done():
				cancel()
			case <-ctx.Done():
			}
		}()
		result, err := b.SimulateSQL(ctx, admin, draft)
		switch {
		case ctx.Err() != nil:
			w.WriteHeader(http.StatusRequestTimeout)
		case err == nil:
			json.NewEncoder(w).Encode(result)
		case errors.Is(err, ad.ErrHidden):
			w.WriteHeader(403)
		case errors.Is(err, ad.ErrBusy):
			w.WriteHeader(429)
		case errors.Is(err, ad.ErrConflict):
			w.WriteHeader(409)
		case errors.Is(err, ad.ErrDBAudit):
			w.WriteHeader(503)
		default:
			http.Error(w, err.Error(), 422)
		}
	})
	auditRoute(mux, "GET /api/db-audit/{session}", func(w http.ResponseWriter, r *http.Request, admin string) {
		var after int64
		if raw := r.URL.Query().Get("after"); raw != "" {
			var err error
			if after, err = strconv.ParseInt(raw, 10, 64); err != nil || after < 0 {
				w.WriteHeader(400)
				return
			}
		}
		events, err := b.AuditEvents(admin, r.PathValue("session"), after)
		if err != nil {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"events": events})
	})
	auditRoute(mux, "POST /api/db-audit/{session}/stop", func(w http.ResponseWriter, r *http.Request, admin string) {
		if !decode(w, r, &struct{}{}) {
			return
		}
		if b.StopDB(admin, r.PathValue("session")) != nil {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(204)
	})
}
