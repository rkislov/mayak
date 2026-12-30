package web

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/dbgate"
	"github.com/rkislov/mayak/internal/webauth"
)

func databaseRoutes(mux *http.ServeMux, b *ad.Broker) {
	const base = "POST /api/desktops/{id}/db"
	type handler func(http.ResponseWriter, *http.Request, webauth.Identity)
	register := func(path string, fn handler) {
		mux.HandleFunc(base+path, func(w http.ResponseWriter, r *http.Request) {
			id, ok := webauth.Current(r)
			w.Header().Set("Cache-Control", "no-store")
			if !ok || id.Done() == nil || r.TLS == nil || r.URL.RawQuery != "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			fn(w, r, id)
		})
	}
	reply := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	failure := func(w http.ResponseWriter, err error) {
		switch {
		case errors.Is(err, ad.ErrHidden):
			w.WriteHeader(http.StatusNotFound)
		case errors.Is(err, ad.ErrCapacity), errors.Is(err, ad.ErrBusy):
			w.WriteHeader(http.StatusConflict)
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}
	open := func(native bool) handler {
		return func(w http.ResponseWriter, r *http.Request, id webauth.Identity) {
			a, err := b.OpenDB(r.Context(), id.Visitor, r.PathValue("id"), id.Done(), native)
			if err != nil {
				failure(w, err)
				return
			}
			reply(w, 200, a)
		}
	}
	register("", open(false))
	register("/native", open(true))
	register("/action", func(w http.ResponseWriter, r *http.Request, id webauth.Identity) {
		var input struct {
			Token string `json:"token"`
			ad.Action
		}
		if !decode(w, r, &input) {
			return
		}
		if err := b.DBAction(id.Visitor, r.PathValue("id"), input.Token, id.Done(), input.Action); err != nil {
			failure(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	register("/query", func(w http.ResponseWriter, r *http.Request, id webauth.Identity) {
		var input struct {
			Token string `json:"token"`
			SQL   string `json:"sql"`
		}
		if !decode(w, r, &input) {
			return
		}
		result, err := b.QueryDB(r.Context(), id.Visitor, r.PathValue("id"), input.Token, id.Done(), input.SQL)
		if err == nil {
			reply(w, 200, result)
			return
		}
		if errors.Is(err, ad.ErrHidden) || errors.Is(err, ad.ErrBusy) || errors.Is(err, dbgate.ErrClosed) {
			failure(w, err)
			return
		}
		// The driver adapter returns only fixed public error messages.
		reply(w, 422, struct {
			Error       string `json:"error"`
			Transaction bool   `json:"transaction"`
		}{err.Error(), result.Transaction})
	})
	closeSession := func(w http.ResponseWriter, r *http.Request, id webauth.Identity) {
		var input struct {
			Token string `json:"token"`
		}
		if !decode(w, r, &input) {
			return
		}
		if err := b.CloseDB(id.Visitor, r.PathValue("id"), input.Token, id.Done()); err != nil {
			failure(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
	register("/cancel", closeSession)
	register("/close", closeSession)
}
