package ad

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/dbgate"
	"github.com/rkislov/mayak/internal/policy"
)

// Keys are exact catalog identifiers. In particular, "Foo" and foo can be
// different PostgreSQL objects even though deny rules protect both.
func (ch *dbChannel) indexObjects(tables []dbgate.Table) {
	ch.objects = make(map[string]dbgate.Table, len(tables)*2)
	for _, t := range tables {
		ch.objects[t.Schema+"\x00"+t.Name] = t
		if !t.Shadowed {
			ch.objects["\x00"+t.Name] = t
		}
	}
}

type sqlFacts struct {
	Privileges *dbgate.AccessFacts `json:"privileges,omitempty"`
	Version    int                 `json:"version"`
	Action     dbgate.SQLAction    `json:"action"`
	Stage      string              `json:"stage"`
	Access     string              `json:"access"`
	Subject    string              `json:"subject"`
	Groups     []string            `json:"groups"` // nil when unavailable, [] for a known empty set
	Kind       string              `json:"kind"`
	Parsed     bool                `json:"parsed"`
}

func (m *Manager) sqlAlias(kind, id string) string {
	if id == "" {
		return ""
	}
	return hex.EncodeToString(factDigest(m.sqlFactKey, kind+"\x00"+id)[:16])
}

func (s *dbSession) sqlFacts(ch *dbChannel, stage string, a dbgate.SQLAction, parsed bool) json.RawMessage {
	m := s.manager
	f := sqlFacts{Version: 2, Stage: stage, Action: a, Parsed: parsed, Access: "read", Subject: m.sqlAlias("account", s.visitor.ObjectID)}
	if s.control {
		f.Access = "write"
	}
	if s.visitor.Local {
		f.Groups = []string{}
	} else if groups := m.sshAuditGroups(s.visitor); groups != nil && len(groups) <= 4096 {
		f.Groups = []string{}
		for id := range groups {
			f.Groups = append(f.Groups, m.sqlAlias("group", id))
		}
		slices.Sort(f.Groups)
	}
	if a.Name != "" {
		f.Privileges = ch.privileges.Project(a)
		f.Kind = "unknown"
		t, ok := ch.objects[a.Schema+"\x00"+a.Name]
		if !ok {
			t = f.Privileges.Relation
		}
		if t.Kind != "" {
			f.Kind = t.Kind
			f.Action.Schema = t.Schema
		}
	}
	raw, _ := json.Marshal(f)
	return raw
}

type sqlInput struct {
	sqlFacts
	protocol, database, role, user string
	tx                             bool
	missing                        string
}

// Old journals have only the gateway's masked template. Reparse that
// validated subset with inert placeholders; never consult the full payload.
func (m *Manager) sqlInput(e dbaudit.Event) sqlInput {
	f := sqlInput{protocol: e.Protocol, database: e.Database, role: m.sqlAlias("role", e.Role), user: m.sqlAlias("user", e.User), tx: e.Tx}
	if len(e.SQLFacts) == 0 {
		f.Stage = e.Kind
		f.Action, _, f.Parsed = dbgate.Analyze(e.Protocol, strings.ReplaceAll(e.SQL, "?", "0"))
		if !f.Parsed || e.Kind == "denied" {
			f.missing = "legacy"
		}
		if f.Action.Object != "" {
			f.Kind = "unknown"
		}
	} else if json.Unmarshal(e.SQLFacts, &f.sqlFacts) != nil || (f.Version != 1 && f.Version != 2) || !slices.Contains([]string{"query", "prepare", "denied"}, f.Stage) || f.Access != "read" && f.Access != "write" {
		f.missing = "format"
	}
	if f.Version != 2 || f.missing != "" {
		f.Privileges = nil
	}
	return f
}

func (m *Manager) anonymousSQLRules(rules []DenyRule) []DenyRule {
	result := slices.Clone(rules)
	for i, r := range rules {
		result[i].Role = m.sqlAlias("role", r.Role)
		result[i].User = m.sqlAlias("user", r.User)
	}
	return result
}

type sqlModel struct {
	rules               []DenyRule
	access, group, user string
}

func (m sqlModel) profile(f sqlInput) (string, string) {
	if m.access == "current" {
		return f.Access, ""
	}
	if m.group != "" && f.Groups == nil {
		return "", "groups"
	}
	if m.user != "" && f.user == "" {
		return "", "identity"
	}
	if (m.group == "" || slices.Contains(f.Groups, m.group)) && (m.user == "" || m.user == f.user) {
		return m.access, ""
	}
	return f.Access, ""
}

func (m sqlModel) evaluate(f sqlInput) policy.Decision {
	unknown := func(reason string) policy.Decision { return policy.Decision{Effect: policy.Unknown, Reason: reason} }
	deny := func(reason string) policy.Decision { return policy.Decision{Effect: policy.Deny, Reason: reason} }
	if f.missing != "" {
		return unknown(f.missing)
	}
	if !f.Parsed {
		return deny("grammar")
	}
	if f.Stage == "denied" {
		// Malformed protocol requests and resource limits are not SQL grants.
		return unknown("protocol")
	}
	access, missing := m.profile(f)
	if missing != "" {
		return unknown(missing)
	}
	if access == "none" {
		return deny("no-access")
	}
	if f.user == "" && slices.ContainsFunc(m.rules, func(r DenyRule) bool { return r.User != "" }) {
		return unknown("identity")
	}
	ctx := dbaudit.Event{Protocol: f.protocol, Database: f.database, User: f.user, Role: f.role}
	if rule := sqlDeny(m.rules, ctx, f.Action); rule != "" {
		return deny("rule:" + rule)
	}
	tag := f.Action.Operation
	if dbgate.Writes(tag) && access == "" {
		return unknown("access")
	}
	if err := dbgate.CheckAccess(tag, access == "write", f.tx, f.Stage == "prepare"); err != nil {
		if dbgate.Writes(tag) && access == "read" {
			return deny("read-only")
		}
		return deny("transaction")
	}
	d := policy.Decision{Effect: policy.Allow, Reason: "gateway"}
	if dbgate.Writes(tag) {
		d.Obligations = []string{"transaction"}
	}
	return d
}
