package webauth

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rkislov/mayak/internal/ad"
)

// watch belongs to the single HTTP service for the lifetime of this process.
// Serial refreshes prevent a slow, older result from undoing a revocation.
func (s *Service) watch(src *ad.Source) error {
	reported := false
	refresh := func() error {
		grants, err := src.Fetch(context.Background())
		revoked := s.publish(grants, err)
		if err != nil {
			log.Printf("Сверка AD не удалась (%v). Последняя успешная сверка %v. Закрыто сеансов %d", err, s.synced, revoked)
		} else if revoked > 0 || !reported {
			log.Printf("Сверка AD завершена. Допущено пользователей %d, закрыто сеансов %d", len(grants), revoked)
		}
		reported = err == nil
		return err
	}
	if err := refresh(); err != nil {
		return err
	}
	manual := make(chan os.Signal, 1)
	signal.Notify(manual, syscall.SIGHUP)
	go func() {
		ticker := time.NewTicker(src.Interval)
		defer ticker.Stop()
		for {
			select {
			case <-manual:
			case <-ticker.C:
			}
			refresh()
		}
	}()
	return nil
}

// Keep the last complete snapshot for diagnostics only during an outage.
// Publication, session creation and invalidation share one lock.
func (s *Service) publish(grants map[string]ad.Grant, err error) int {
	return s.publishAt(grants, err, time.Now().UTC())
}
func (s *Service) publishAt(grants map[string]ad.Grant, err error, synced time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unavailable = err != nil
	if err == nil {
		s.grants = grants
		s.synced = synced
	}
	revoked := 0
	for key, v := range s.sessions {
		grant, ok := grants[v.user.Principal]
		if err != nil || !ok || grant.ID != v.user.ObjectID || grant.Operator != v.user.Operator || !grant.Expires.Equal(v.expires) {
			v.cancel()
			delete(s.sessions, key)
			revoked++
		}
	}
	return revoked
}

// A local -control flag remains an upper bound, even for operator grants.
func (s *Service) follow(get func() (ad.Decision, error), control bool) {
	var down bool
	refresh := func() {
		d, err := get()
		if !control {
			for principal, g := range d.Grants {
				g.Operator = false
				d.Grants[principal] = g
			}
		}
		revoked := s.publishAt(d.Grants, err, d.Synced)
		if err != nil && !down {
			log.Printf("Сверка с mayak-control (%v)", err)
		}
		if revoked > 0 {
			log.Printf("Изменились права AD. Закрыто сеансов %d", revoked)
		}
		down = err != nil
	}
	refresh()
	go func() {
		for range time.Tick(time.Second) {
			refresh()
		}
	}()
}

func (s *Service) HasSessions() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions) > 0
}
