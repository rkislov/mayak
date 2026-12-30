package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/webauth"
)

type sshNoticePage struct {
	Profile string         `json:"profile"`
	Now     time.Time      `json:"now"`
	Notices []ad.SSHNotice `json:"notices"`
}

// EventSource receives the current snapshot on connect and each change.
// A regular GET returns the same snapshot for clients behind buffering proxies.
func sshNoticeHandler(b *ad.Broker) func(http.ResponseWriter, *http.Request, webauth.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id webauth.Identity) {
		if r.Method != "GET" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		changes := b.SSHNoticeChanges()
		notices, err := b.SSHNotices(id.Visitor, id.Admin, id.Done())
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		page := sshNoticePage{Profile: id.Profile(), Now: time.Now().UTC(), Notices: notices}
		if r.Header.Get("Accept") != "text/event-stream" {
			json.NewEncoder(w).Encode(page)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Accel-Buffering", "no")
		rc := http.NewResponseController(w)
		// Recheck identity and AD assignments independently of review activity.
		check := time.NewTicker(2 * time.Second)
		defer check.Stop()
		for {
			if r.Context().Err() != nil {
				return
			}
			data, err := json.Marshal(page)
			if err != nil {
				return
			}
			_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err = fmt.Fprintf(w, "data: %s\n\n", data); err != nil || rc.Flush() != nil {
				return
			}
			_ = rc.SetWriteDeadline(time.Time{})
			for {
				select {
				case <-r.Context().Done():
					return
				case <-id.Done():
					return
				case <-changes:
				case <-check.C:
				}
				changes = b.SSHNoticeChanges()
				next, err := b.SSHNotices(id.Visitor, id.Admin, id.Done())
				if err != nil {
					_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
					fmt.Fprint(w, "event: revoked\ndata: {}\n\n")
					_ = rc.Flush()
					return
				}
				if !slices.Equal(page.Notices, next) || time.Since(page.Now) >= 10*time.Second {
					page.Notices, page.Now = next, time.Now().UTC()
					break
				}
			}
		}
	}
}
