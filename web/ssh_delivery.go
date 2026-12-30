package web

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/webauth"
)

// Separate from the per-auditor delivery API, including its read permissions.
func sshDeliveryRoutes(mux *http.ServeMux, b *ad.Broker) {
	handler := func(w http.ResponseWriter, r *http.Request, admin string) {
		if b == nil || !b.Directory.CanManageSSH(admin) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var view ad.DeliveryView
		var err error
		if r.Method == http.MethodGet {
			view, err = b.DeliverySettings(admin)
		} else {
			var edit ad.DeliveryEdit
			if !decode(w, r, &edit) {
				return
			}
			id, _ := webauth.Current(r)
			view, err = b.EditDeliverySettings(r.Context(), admin, id.Done(), edit, r.Method == http.MethodPost)
		}
		switch {
		case err == nil:
			json.NewEncoder(w).Encode(view)
		case errors.Is(err, ad.ErrHidden):
			w.WriteHeader(404)
		case errors.Is(err, ad.ErrConflict):
			w.WriteHeader(409)
		case errors.Is(err, ad.ErrNewSecret):
			w.WriteHeader(428)
		case errors.Is(err, ad.ErrDeliverySettings):
			w.WriteHeader(422)
		case errors.Is(err, ad.ErrSSHThrottle):
			w.WriteHeader(429)
		default:
			w.WriteHeader(503)
		}
	}
	auditRoute(mux, "GET /api/ssh-notifications", handler)
	auditRoute(mux, "PUT /api/ssh-notifications", handler)
	auditRoute(mux, "POST /api/ssh-notifications/test", handler)
}
