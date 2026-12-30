package ad

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/dbgate"
	"github.com/rkislov/mayak/internal/policy"
)

type SQLAsset struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Protocol string   `json:"protocol"`
	Target   string   `json:"target"`
	Database string   `json:"database"`
	Role     string   `json:"role"`
	Contour  string   `json:"contour"`
	CanWrite bool     `json:"canWrite"`
	Assigned []string `json:"assigned,omitempty"`
}

type SQLConfiguration struct {
	Revision string     `json:"revision"`
	Rules    []DenyRule `json:"rules"`
	Assets   []SQLAsset `json:"assets"`
	Groups   []Group    `json:"groups"`
}

type SQLPlan struct {
	ID     string `json:"id"`
	Access string `json:"access"`
}
type SQLSelection struct {
	From              time.Time `json:"from"`
	Until             time.Time `json:"until"`
	Contour           *string   `json:"contour"`
	Protocol          string    `json:"protocol"`
	IncludePrepare    bool      `json:"includePrepare"`
	DBFilter          string    `json:"dbFilter"`
	IncludePrivileges bool      `json:"includePrivileges"`
	Plans             []SQLPlan `json:"plans"`
}

type SQLDraft struct {
	Revision  string       `json:"revision"`
	Rules     []DenyRule   `json:"rules"`
	Selection SQLSelection `json:"selection"`
	User      string       `json:"user"`
	Group     string       `json:"group"`
}

type SQLExample struct {
	policy.Comparison
	Gateway    policy.Comparison   `json:"gateway"`
	Privileges *dbgate.AccessFacts `json:"privileges,omitempty"`
	DBResult   string              `json:"dbResult,omitempty"`
	Projected  string              `json:"projected"`
	Version    string              `json:"version"`
	Session    string              `json:"session"`
	Seq        int64               `json:"seq"`
	At         time.Time           `json:"at"`
	Client     string              `json:"client"`
	Channel    uint32              `json:"channel"`
	Asset      string              `json:"asset"`
	Subject    string              `json:"subject"`
	Template   string              `json:"template"`
	Stage      string              `json:"stage"`
	Access     string              `json:"access"`
	Tx         bool                `json:"tx"`
	Original   string              `json:"original"`
	Rule       string              `json:"rule"`
	Outcome    string              `json:"outcome"`
	SQLObject
}
type SQLObject struct {
	Operation string `json:"operation"`
	Object    string `json:"object"`
	Kind      string `json:"kind"`
}
type SQLImpact struct {
	SQLObject
	DBResults map[string]int `json:"dbResults,omitempty"`
	Asset     string         `json:"asset"`
	Summary   policy.Summary `json:"summary"`
}

type SQLReport struct {
	Gateway    policy.Summary `json:"gateway"`
	DBResults  map[string]int `json:"dbResults"`
	Audience   string         `json:"audience"`
	Selection  SQLSelection   `json:"selection"`
	Engine     string         `json:"engine"`
	Snapshot   string         `json:"snapshot"`
	Revision   string         `json:"revision"`
	Draft      string         `json:"draft"`
	Stale      bool           `json:"stale"`
	Summary    policy.Summary `json:"summary"`
	Prepared   int            `json:"prepared"`
	Affected   int            `json:"affected"`
	Groups     []string       `json:"groups,omitempty"`
	Legacy     int            `json:"legacy"`
	Missing    map[string]int `json:"missing"`
	Operations map[string]int `json:"operations"`
	Objects    []SQLImpact    `json:"objects,omitempty"`
	Truncated  bool           `json:"truncated"`
	Examples   []SQLExample   `json:"examples,omitempty"`
}

func sqlDigest(v any) string {
	data, _ := json.Marshal(v)
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// Administrators already have access to the masked SQL timeline. No
// credentials or live database connections are needed to build this view.
func (b *Broker) SQLConfiguration(admin string) (SQLConfiguration, error) {
	m := b.Directory
	if admin == "" || m == nil || m.audit == nil || m.cat.Publisher == nil {
		return SQLConfiguration{}, ErrHidden
	}
	p := m.cat.Publisher
	m.mu.RLock()
	defer m.mu.RUnlock()
	v := SQLConfiguration{Rules: append([]DenyRule{}, p.Audit.Deny...), Assets: []SQLAsset{}, Groups: append([]Group{}, m.state.Snapshot.Groups...)}
	for _, d := range p.Destinations {
		if !isDB(d.Protocol) {
			continue
		}
		key := Scope{Protocol: d.Protocol, Target: d.Target, Database: d.Database, User: d.User}.Key()
		v.Assets = append(v.Assets, SQLAsset{ID: cardID(key), Name: m.publications[key].Name, Protocol: d.Protocol, Target: d.Target, Database: d.Database, Role: d.User, Contour: d.Contour, CanWrite: d.Control,
			Assigned: slices.Sorted(maps.Keys(m.state.Settings.Rules[key]))})
	}
	v.Revision = sqlDigest(v)
	return v, nil
}

func (d SQLDraft) validate(view SQLConfiguration) error {
	if d.Revision != view.Revision {
		return ErrConflict
	}
	s := d.Selection
	if !slices.Contains([]string{"", "granted", "denied", "filtered", "conditional", "rejected", "indirect", "unknown", "rls", "bypass"}, s.DBFilter) {
		return errors.New("выберите результат проверки прав в СУБД")
	}
	if s.From.IsZero() || !s.From.Before(s.Until) || len(s.Plans) == 0 || s.Protocol != "" && !isDB(s.Protocol) {
		return errors.New("укажите период, СУБД и подключения")
	}
	if d.User != "" && d.Group != "" || !clean(d.User, 256) || d.Group != "" && !slices.ContainsFunc(view.Groups, func(g Group) bool { return g.ID == d.Group }) {
		return errors.New("выберите одну группу AD или укажите логин")
	}
	if d.Rules == nil {
		return errors.New("передайте список правил SQL")
	}
	if err := validateSQLRules(d.Rules); err != nil {
		return err
	}
	assets := map[string]SQLAsset{}
	for _, a := range view.Assets {
		assets[a.ID] = a
	}
	for _, plan := range s.Plans {
		a, ok := assets[plan.ID]
		if !ok || s.Contour != nil && *s.Contour != a.Contour || s.Protocol != "" && s.Protocol != a.Protocol ||
			!slices.Contains([]string{"current", "read", "write", "none"}, plan.Access) || plan.Access == "write" && !a.CanWrite {
			return errors.New("проверьте контур, подключения и предел прав в каталоге")
		}
		delete(assets, plan.ID)
	}
	return nil
}

func (b *Broker) SimulateSQL(ctx context.Context, admin string, d SQLDraft) (*SQLReport, error) {
	m := b.Directory
	view, err := b.SQLConfiguration(admin)
	if err != nil {
		return nil, err
	}
	if !m.simulation.TryLock() {
		return nil, ErrBusy
	}
	defer m.simulation.Unlock()
	d.Rules = slices.Clone(d.Rules)
	if err = d.validate(view); err != nil {
		return nil, err
	}
	base := sqlModel{access: "current", rules: m.anonymousSQLRules(view.Rules)}
	next := sqlModel{rules: m.anonymousSQLRules(d.Rules), user: m.sqlAlias("user", d.User), group: m.sqlAlias("group", d.Group)}
	scopes := map[string]bool{}
	plans := map[string]sqlModel{}
	assets := map[string]SQLAsset{}
	for _, a := range view.Assets {
		assets[a.ID] = a
	}
	// Attribute impact only to groups assigned to this asset or explicitly
	// targeted in the draft. Never enumerate unrelated memberships.
	assigned := map[string]map[string]string{}
	for _, p := range d.Selection.Plans {
		assigned[p.ID] = map[string]string{}
		for _, id := range assets[p.ID].Assigned {
			assigned[p.ID][m.sqlAlias("group", id)] = id
		}
		if d.Group != "" {
			assigned[p.ID][next.group] = d.Group
		}
		scopes[p.ID] = true
		next.access = p.Access
		plans[p.ID] = next
	}
	r := &SQLReport{Engine: "sql/2", DBResults: map[string]int{}, Selection: d.Selection, Revision: view.Revision, Draft: sqlDigest([]any{next.rules, next.user, next.group, d.Selection.Plans, d.Selection.IncludePrivileges}),
		Missing: map[string]int{}, Operations: map[string]int{}}
	r.Audience = "all"
	if d.Group != "" {
		r.Audience = "group:" + d.Group
	} else if d.User != "" {
		r.Audience = "user:" + next.user
	}
	affected := map[string]bool{}
	groups := map[string]bool{}
	samples := map[policy.Change]int{}
	type key struct {
		asset  string
		object SQLObject
	}
	objects := map[key]*SQLImpact{}
	salt := []byte(rand.Text())
	r.Snapshot, err = m.audit.WalkSQLCommands(ctx, scopes, d.Selection.From, d.Selection.Until, func(id string, e dbaudit.Event, outcome string) {
		f := m.sqlInput(e)
		a := assets[id]
		if e.Connection != id || e.Protocol != a.Protocol || e.Role != a.Role || e.Database != a.Database {
			f.missing = "asset"
		}
		if f.Stage == "prepare" {
			r.Prepared++
			if !d.Selection.IncludePrepare {
				return
			}
		}
		dbResult := ""
		if f.Parsed && f.Action.Name != "" && f.Stage != "denied" {
			dbResult = dbgate.AccessResult(f.Action.Operation, f.Privileges)
		}
		if filter := d.Selection.DBFilter; filter != "" && filter != dbResult {
			if f.Privileges == nil || !(filter == "rls" && f.Privileges.RLS == "active" || filter == "bypass" && f.Privileges.RLS == "bypass") {
				return
			}
		}
		if dbResult != "" {
			r.DBResults[dbResult]++
		}
		gateway := policy.Compare(f, base.evaluate, plans[id].evaluate)
		r.Gateway.Add(gateway)
		c := gateway
		if d.Selection.IncludePrivileges && dbResult != "" {
			c = withDatabase(gateway, dbResult)
		}
		r.Summary.Add(c)
		subject := f.Subject
		if subject == "" {
			subject = f.user
		}
		if f.Version == 0 {
			r.Legacy++
		}
		switch c.Change {
		case policy.Insufficient:
			reason := c.Draft.Reason
			if c.Baseline.Effect == policy.Unknown {
				reason = c.Baseline.Reason
			}
			r.Missing[reason]++
		case policy.Unchanged:
		default:
			if subject != "" {
				affected[subject] = true
			}
			for _, group := range f.Groups {
				if g := assigned[id][group]; g != "" {
					groups[g] = true
				}
			}
		}
		obj := SQLObject{Operation: f.Action.Operation, Object: f.Action.Name, Kind: f.Kind}
		if obj.Operation == "" {
			obj.Operation = "UNKNOWN"
		}
		if f.Action.Schema != "" {
			obj.Object = f.Action.Schema + "." + obj.Object
		}
		r.Operations[obj.Operation]++
		k := key{id, obj}
		if objects[k] == nil && len(objects) < 500 {
			objects[k] = &SQLImpact{SQLObject: obj, Asset: id, DBResults: map[string]int{}}
		}
		if row := objects[k]; row != nil {
			row.Summary.Add(c)
			if dbResult != "" {
				row.DBResults[dbResult]++
			}
		} else {
			r.Truncated = true
		}
		if samples[c.Change] >= 20 {
			return
		}
		samples[c.Change]++
		original := "allow"
		if e.Kind == "denied" || outcome == "denied" {
			original = "deny"
		} else if e.Kind == "query" && outcome == "" {
			original = "unknown"
		}
		template := e.SQL
		if f.Version == 0 {
			_, template, _ = dbgate.Analyze(e.Protocol, strings.ReplaceAll(template, "?", "0"))
		}
		if !f.Parsed || f.missing != "" {
			template = obj.Operation + " [скрыто]"
		}
		if len([]rune(template)) > 400 {
			template = string([]rune(template)[:400]) + "…"
		}
		alias := ""
		if subject != "" {
			alias = hex.EncodeToString(factDigest(salt, subject)[:6])
		}
		projected, _ := plans[id].profile(f)
		r.Examples = append(r.Examples, SQLExample{Gateway: gateway, Privileges: f.Privileges, DBResult: dbResult, Projected: projected,
			Comparison: c, Version: e.Policy, Session: e.Session, Seq: e.Seq, At: e.At, Client: e.Client, Channel: e.Channel, Asset: id, Subject: alias,
			Template: template, Stage: f.Stage, Access: f.Access, Tx: e.Tx, Original: original, Rule: e.Rule, Outcome: outcome, SQLObject: obj,
		})
	})
	if err != nil {
		return nil, ErrDBAudit
	}
	r.Affected = len(affected)
	r.Groups = slices.Sorted(maps.Keys(groups))
	for _, v := range objects {
		r.Objects = append(r.Objects, *v)
	}
	slices.SortFunc(r.Objects, func(a, b SQLImpact) int {
		return strings.Compare(a.Asset+"\x00"+a.Object+"\x00"+a.Operation+"\x00"+a.Kind, b.Asset+"\x00"+b.Object+"\x00"+b.Operation+"\x00"+b.Kind)
	})
	current, err := b.SQLConfiguration(admin)
	if err != nil {
		return nil, err
	}
	r.Stale = current.Revision != r.Revision
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	audit := *r
	audit.Examples = nil
	audit.Objects = nil
	raw, err := json.Marshal(audit)
	if err != nil || m.audit.Append(dbaudit.Event{
		Session: cardID("db-simulation/" + time.Now().UTC().Format(time.DateOnly) + "/" + admin), User: admin, Client: "web", Kind: "policy", Status: "ok", Rule: "simulation",
		Connection: cardID(r.Draft), Message: "Проверка политики SQL на истории\n" + string(raw),
	}) != nil {
		return nil, ErrDBAudit
	}
	return r, nil
}

// Restrict an already permitted action. A missing snapshot, an unknown
// gateway decision or row-dependent predicates cannot become a grant.
func withDatabase(gateway policy.Comparison, result string) policy.Comparison {
	limit := func(d policy.Decision) policy.Decision {
		if d.Effect != policy.Allow || result == "granted" {
			return d
		}
		effect := policy.Unknown
		switch result {
		case "denied", "filtered", "rejected":
			effect = policy.Deny
		}
		return policy.Decision{Effect: effect, Reason: "db-" + result}
	}
	return policy.Compare(gateway, func(c policy.Comparison) policy.Decision { return limit(c.Baseline) }, func(c policy.Comparison) policy.Decision { return limit(c.Draft) })
}
