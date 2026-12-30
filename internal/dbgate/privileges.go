package dbgate

import (
	"context"
	"strings"
	"time"
)

// AccessFacts is the projection for a single parsed action. The full catalog,
// SQL expressions and account grants never leave the live channel.
type AccessFacts struct {
	Relation Table       `json:"-"` // Temporary catalog resolution for column-only grants.
	At       time.Time   `json:"at"`
	Grant    string      `json:"grant"` // allow, deny, unknown
	Required string      `json:"required,omitempty"`
	Column   bool        `json:"column,omitempty"`
	RLS      string      `json:"rls,omitempty"` // off, active, bypass, indirect
	Forced   bool        `json:"forced,omitempty"`
	Policies []RowPolicy `json:"policies,omitempty"`
}

type RowPolicy struct {
	Name       string `json:"name"`
	Command    string `json:"command"`
	Permissive bool   `json:"permissive"`
	Using      string `json:"using"`
	Check      string `json:"check"`
}

const (
	readBit = 1 << iota
	insertBit
	updateBit
	deleteBit
)

type relationRights struct {
	relation Table
	table    int
	columns  map[string]int
	allRead  bool
	noUsage  bool
	rls      string
	forced   bool
	policies []RowPolicy
}

// Privileges is an immutable snapshot scoped to the authenticated connection.
// For PostgreSQL an unqualified key exists only for a visible relation.
type Privileges struct {
	at               time.Time
	objects          map[string]*relationRights
	mysql, foldTable bool
	general          int
}

// CapturePrivileges is called once before any user transaction. A catalog
// error means no evidence, never a reason to run SQL again on another account.
func CapturePrivileges(ctx context.Context, conn Session) (*Privileges, error) {
	s, ok := conn.(*dbSession)
	if !ok {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return nil, ErrClosed
	}
	if s.tx {
		return nil, nil
	}
	p := &Privileges{at: time.Now().UTC(), objects: map[string]*relationRights{}, mysql: s.my != nil}
	var err error
	if p.mysql {
		err = s.mysqlPrivileges(ctx, p)
	} else {
		err = s.postgresPrivileges(ctx, p)
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Privileges) key(schema, name string) string {
	if p.mysql && p.foldTable {
		name = strings.ToLower(name)
	}
	return schema + "\x00" + name
}

func (p *Privileges) Project(a SQLAction) *AccessFacts {
	if a.Name == "" {
		return nil
	}
	if p == nil {
		return &AccessFacts{Grant: "unknown"}
	}
	f := &AccessFacts{At: p.at, Grant: "unknown"}
	r := p.objects[p.key(a.Schema, a.Name)]
	if r == nil {
		if !p.mysql {
			return f
		}
		r = &relationRights{}
	}
	if r.noUsage {
		f.Grant = "deny"
		f.Required = "USAGE"
		return f
	}
	f.Relation = r.relation
	if !p.mysql && (len(a.Schema) > 63 || len(a.Name) > 63) {
		return f
	}
	check := func(bit int, op string, cols []string) bool {
		if (r.table|p.general)&bit != 0 {
			return true
		}
		f.Required = op
		if bit == deleteBit {
			f.Grant = "deny"
			return false
		}
		f.Column = true
		if len(cols) == 0 && bit == readBit {
			// COUNT(*) in PostgreSQL requires SELECT on any one column.
			for _, mask := range r.columns {
				if mask&bit != 0 {
					return !p.mysql
				}
			}
			f.Grant = "deny"
			return false
		}
		for _, c := range cols {
			if c == "*" {
				if r.allRead {
					continue
				}
				// MySQL conceals columns. A set of column grants alone cannot
				// prove that it covers the complete projection.
				if p.mysql && len(r.columns) > 0 {
					return false
				}
			}
			if p.mysql {
				c = strings.ToLower(c)
			} else if len(c) > 63 {
				return false
			}
			if r.columns[c]&bit == 0 {
				if bit == readBit && a.ambiguous {
					return false
				}
				f.Grant = "deny"
				return false
			}
		}
		return len(cols) > 0
	}
	switch a.Operation {
	case "SELECT":
	case "INSERT":
		if !check(insertBit, "INSERT", a.Write) {
			return f
		}
	case "UPDATE":
		if !check(updateBit, "UPDATE", a.Write) {
			return f
		}
	case "DELETE":
		if !check(deleteBit, "DELETE", nil) {
			return f
		}
	default:
		return f
	}
	if (a.Operation == "SELECT" || len(a.Read) > 0) && !check(readBit, "SELECT", a.Read) {
		return f
	}
	f.Grant = "allow"
	f.Required = ""
	f.RLS, f.Forced = r.rls, r.forced
	for _, policy := range r.policies {
		if policy.Command == "ALL" || policy.Command == a.Operation || (policy.Command == "SELECT" && len(a.Read) > 0) {
			f.Policies = append(f.Policies, policy)
		}
	}
	return f
}

// AccessResult distinguishes a denied privilege from a query which may
// execute successfully but cannot see any rows. No predicates are executed.
func AccessResult(op string, f *AccessFacts) string {
	if f == nil || f.At.IsZero() {
		return "unknown"
	}
	if f.Grant == "deny" {
		return "denied"
	}
	if f.Grant != "allow" {
		return "unknown"
	}
	switch f.RLS {
	case "", "off", "bypass":
		return "granted"
	case "indirect":
		return "indirect"
	case "active":
	default:
		return "unknown"
	}
	// The gateway's UPDATE and DELETE always read WHERE columns. PostgreSQL
	// also applies SELECT policies to these commands, including new UPDATE rows.
	using, check := "true", "true"
	if op != "INSERT" {
		using = policyExpression(f.Policies, op, false)
	}
	if op == "UPDATE" || op == "DELETE" {
		using = and(using, policyExpression(f.Policies, "SELECT", false))
	}
	if op == "INSERT" || op == "UPDATE" {
		check = policyExpression(f.Policies, op, true)
		if op == "UPDATE" {
			check = and(check, policyExpression(f.Policies, "SELECT", false))
		}
	}
	switch {
	case using == "false":
		return "filtered"
	case check == "false":
		return "rejected"
	case using != "true" || check != "true":
		return "conditional"
	default:
		return "granted"
	}
}

func and(a, b string) string {
	if a == "false" || b == "false" {
		return "false"
	}
	if a == "true" && b == "true" {
		return "true"
	}
	return "row"
}

func policyExpression(policies []RowPolicy, command string, check bool) string {
	permit, restrict := "false", "true"
	for _, p := range policies {
		if p.Command != command && p.Command != "ALL" {
			continue
		}
		v := p.Using
		if check {
			v = p.Check
		}
		if !p.Permissive {
			restrict = and(restrict, v)
			continue
		}
		if v == "true" {
			permit = "true"
		} else if v != "false" && permit != "true" {
			permit = "row"
		}
	}
	return and(permit, restrict)
}
