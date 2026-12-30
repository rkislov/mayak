package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/webauth"
)

// A missing false-valued switch must not silently restore baseline rights.
// Older editors must reload instead of dropping per-subject restrictions.
type sshEditBody struct {
	Revision string `json:"revision"`
	Enabled  *bool  `json:"enabled"`
	Servers  []struct {
		ad.SSHServerPolicy
		Required *bool `json:"requireCommandRule"`
		Observer *bool `json:"requireObserver"`
		Chat     *bool `json:"chatApproval"`
	} `json:"servers"`
}

func (body sshEditBody) settings(w http.ResponseWriter) (ad.SSHSettingsEdit, bool) {
	edit := ad.SSHSettingsEdit{Revision: body.Revision, Enabled: body.Enabled}
	if body.Servers != nil {
		edit.Servers = make([]ad.SSHServerPolicy, len(body.Servers))
	}
	for i, s := range body.Servers {
		if s.Chat == nil || s.Observer == nil || s.Approval == nil || s.Required == nil || s.CommandRules == nil || !s.Catalog.Covers(s.Allow) {
			http.Error(w, "Обновите страницу и передайте настройки команд для каждого сервера.", http.StatusUnprocessableEntity)
			return ad.SSHSettingsEdit{}, false
		}
		s.RequireCommandRule = *s.Required
		s.ChatApproval = *s.Chat
		s.RequireObserver = *s.Observer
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
	authorized := func(route string, fn func(http.ResponseWriter, *http.Request, webauth.Identity)) {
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
	authorized("GET /api/ssh-audit", func(w http.ResponseWriter, r *http.Request, id webauth.Identity) {
		summary, err := b.SSHAuditPage(id.Visitor, id.Admin, r.URL.Query().Get("before"))
		if err != nil {
			failure(w, err)
			return
		}
		json.NewEncoder(w).Encode(summary)
	})
	authorized("GET /api/ssh-audit/notices", sshNoticeHandler(b))
	authorized("GET /api/ssh-audit/delivery", func(w http.ResponseWriter, r *http.Request, id webauth.Identity) {
		channels, err := b.SSHChannels(id.Visitor, id.Admin, id.Done())
		if err != nil {
			failure(w, err)
			return
		}
		json.NewEncoder(w).Encode(channels)
	})
	authorized("GET /api/ssh-audit/delivery/{id}", func(w http.ResponseWriter, r *http.Request, id webauth.Identity) {
		item, err := b.ResolveSSHNotice(id.Visitor, id.Admin, id.Done(), r.PathValue("id"))
		if err != nil {
			failure(w, err)
			return
		}
		json.NewEncoder(w).Encode(item)
	})
	authorized("POST /api/ssh-audit/delivery", func(w http.ResponseWriter, r *http.Request, id webauth.Identity) {
		var edit ad.SSHContactEdit
		if !decode(w, r, &edit) {
			return
		}
		err := b.EditSSHContact(r.Context(), id.Visitor, id.Admin, id.Done(), edit)
		switch {
		case err == nil:
			json.NewEncoder(w).Encode(struct{}{})
		case errors.Is(err, ad.ErrContact), errors.Is(err, ad.ErrConfirmation):
			w.WriteHeader(422)
		case errors.Is(err, ad.ErrSSHThrottle):
			w.WriteHeader(429)
		case errors.Is(err, ad.ErrConflict):
			w.WriteHeader(409)
		default:
			failure(w, err)
		}
	})
	authorized("GET /api/ssh-audit/{session}", func(w http.ResponseWriter, r *http.Request, id webauth.Identity) {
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
		proof := b.SSHReviewProof(r.PathValue("session"), r.Header.Get("X-Mayak-Observer"), id.Done(), after, events, more)
		json.NewEncoder(w).Encode(map[string]any{"events": events, "more": more, "proof": proof})
	})
	mux.HandleFunc("POST /api/ssh-audit/{session}/review", func(w http.ResponseWriter, r *http.Request) {
		id, ok := webauth.Current(r)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if !ok || r.TLS == nil || id.Done() == nil || (!id.Admin && !id.SSHAuditor) {
			w.WriteHeader(403)
			return
		}
		var action ad.SSHReviewAction
		if !decode(w, r, &action) {
			return
		}
		result, err := b.ReviewSSH(id.Visitor, id.Admin, id.Done(), r.PathValue("session"), action)
		switch {
		case err == nil:
			json.NewEncoder(w).Encode(result)
		case errors.Is(err, ad.ErrSSHCode):
			w.WriteHeader(422)
		case errors.Is(err, ad.ErrSSHThrottle):
			w.WriteHeader(429)
		case errors.Is(err, ad.ErrConflict):
			w.WriteHeader(409)
		default:
			failure(w, err)
		}
	})
	auditRoute(mux, "POST /api/ssh-audit/simulate", func(w http.ResponseWriter, r *http.Request, admin string) {
		if !b.Directory.CanManageSSH(admin) {
			w.WriteHeader(403)
			return
		}
		var body struct {
			Draft     sshEditBody     `json:"draft"`
			Selection ad.SSHSelection `json:"selection"`
		}
		if !decode(w, r, &body) {
			return
		}
		edit, ok := body.Draft.settings(w)
		if !ok {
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
		report, err := b.SimulateSSH(ctx, id.Visitor, edit, body.Selection)
		switch {
		case ctx.Err() != nil:
			w.WriteHeader(http.StatusRequestTimeout)
		case err == nil:
			json.NewEncoder(w).Encode(report)
		case errors.Is(err, ad.ErrBusy):
			w.WriteHeader(http.StatusTooManyRequests)
		case errors.Is(err, ad.ErrConflict):
			w.WriteHeader(http.StatusConflict)
		case errors.Is(err, ad.ErrHidden):
			w.WriteHeader(http.StatusForbidden)
		case errors.Is(err, ad.ErrSSHAudit):
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		}
	})
	settings := func(w http.ResponseWriter, r *http.Request, admin string) {
		if !b.Directory.CanManageSSH(admin) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var view ad.SSHSettingsView
		var err error
		if r.Method == http.MethodPut {
			var body sshEditBody
			if !decode(w, r, &body) {
				return
			}
			edit, ok := body.settings(w)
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
