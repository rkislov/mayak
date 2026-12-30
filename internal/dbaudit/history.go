package dbaudit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"time"
)

func (j *journal) index(r record, e Event) {
	if e.Protocol == "ssh" && (e.Kind == "command" || e.Kind == "denied") {
		j.commands = append(j.commands, len(j.records))
	}
	j.records = append(j.records, r)
}

// WalkSSHCommands pins every selected prefix under one lock. Record indexes
// are append-only. A later append overwrites the end marker, never the pinned
// frames. Verify each selected frame against its original authenticated hash.
// Terminal output and credentials are not read by the simulation.
func (s *Store) WalkSSHCommands(ctx context.Context, scopes map[string]bool, from, until time.Time, visit func(scope string, e Event)) (string, error) {
	type prefix struct {
		id, scope string
		commands  []int
		records   []record
	}
	s.mu.Lock()
	if s.closed || s.domain != sshDomain {
		s.mu.Unlock()
		return "", errInvalid
	}
	var selected []prefix
	for id, j := range s.sessions {
		if j.bad && (j.sshScope == "" || scopes[j.sshScope]) {
			s.mu.Unlock()
			return "", ErrCorrupt
		}
		if scopes[j.sshScope] && len(j.commands) > 0 {
			selected = append(selected, prefix{id, j.sshScope, j.commands, j.records})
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
			visit(p.scope, e)
		}
		f.Close()
	}
	return hex.EncodeToString(digest.Sum(nil)), ctx.Err()
}
