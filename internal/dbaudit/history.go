package dbaudit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
)

func (j *journal) index(r record, e Event) {
	if e.Protocol == "ssh" && (e.Kind == "command" || e.Kind == "denied") {
		j.commands = append(j.commands, len(j.records))
	}
	if e.Protocol == "postgres" || e.Protocol == "mysql" {
		if len(j.records) == 0 && e.Kind == "open" {
			j.dbScope = e.Connection
		}
		switch e.Kind {
		case "prepare", "denied", "query":
			j.commands = append(j.commands, len(j.records))
			// A failed PostgreSQL Describe records a reply to prepare.
			// A successful prepare has no reply. A subsequent command on
			// this channel supersedes it, including a metadata request.
			if e.Kind == "query" || e.Kind == "prepare" {
				if j.pending == nil {
					j.pending = map[uint32]int{}
				}
				j.pending[e.Channel] = len(j.records)
			} else {
				delete(j.pending, e.Channel)
			}
		case "client":
			delete(j.pending, e.Channel)
		case "reply":
			if i, ok := j.pending[e.Channel]; ok {
				if j.outcomes == nil {
					j.outcomes = map[int]string{}
				}
				j.outcomes[i] = e.Status
				delete(j.pending, e.Channel)
			}
		}
	}
	j.records = append(j.records, r)
}

func (s *Store) WalkSSHCommands(ctx context.Context, scopes map[string]bool, from, until time.Time, visit func(scope string, e Event)) (string, error) {
	return s.walkCommands(ctx, sshDomain, scopes, from, until, func(scope string, e Event, _ string) { visit(scope, e) })
}

// WalkSQLCommands never returns full SQL, parameters or result rows. Reply
// statuses are paired at indexing time within the same JDBC channel.
func (s *Store) WalkSQLCommands(ctx context.Context, scopes map[string]bool, from, until time.Time, visit func(scope string, e Event, outcome string)) (string, error) {
	return s.walkCommands(ctx, dbDomain, scopes, from, until, visit)
}

// walkCommands pins every selected prefix under one lock. Record indexes
// are append-only. A later append overwrites the end marker, never the pinned
// frames. Verify each selected frame against its original authenticated hash.
// Terminal output and credentials are not read by the simulation.
func (s *Store) walkCommands(ctx context.Context, domain string, scopes map[string]bool, from, until time.Time, visit func(scope string, e Event, outcome string)) (string, error) {
	type prefix struct {
		id, scope string
		commands  []int
		records   []record
		outcomes  map[int]string
	}
	s.mu.Lock()
	if s.closed || s.domain != domain {
		s.mu.Unlock()
		return "", errInvalid
	}
	var selected []prefix
	for id, j := range s.sessions {
		scope := j.sshScope
		if domain == dbDomain {
			scope = j.dbScope
		}
		if j.bad && (scope == "" || scopes[scope]) {
			s.mu.Unlock()
			return "", ErrCorrupt
		}
		if scopes[scope] && len(j.commands) > 0 {
			selected = append(selected, prefix{id, scope, j.commands, j.records, maps.Clone(j.outcomes)})
		}
	}
	s.mu.Unlock()
	slices.SortFunc(selected, func(a, b prefix) int { return strings.Compare(a.id, b.id) })
	digest := sha256.New()
	for _, p := range selected {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return "", errClosed
		}
		j := s.sessions[p.id]
		f, err := s.file(p.id, j, os.O_RDONLY)
		if err != nil {
			err = s.corrupt(p.id, j)
		}
		s.mu.Unlock()
		if err != nil {
			return "", err
		}
		pinned := journal{records: p.records}
		for _, i := range p.commands {
			if err := ctx.Err(); err != nil {
				f.Close()
				return "", err
			}
			r, e, err := s.decode(f, p.id, i, pinned.previous(i))
			if err != nil || r != p.records[i] {
				f.Close()
				s.mu.Lock()
				err = s.corrupt(p.id, j)
				s.mu.Unlock()
				return "", err
			}
			if e.At.Before(from) || !e.At.Before(until) {
				continue
			}
			digest.Write([]byte(p.scope))
			digest.Write(r.hash[:])
			if domain == dbDomain {
				e.Data = nil
				digest.Write([]byte(p.outcomes[i]))
			}
			visit(p.scope, e, p.outcomes[i])
		}
		f.Close()
	}
	return hex.EncodeToString(digest.Sum(nil)), ctx.Err()
}
