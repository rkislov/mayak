package ad

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/dbgate"
	"github.com/rkislov/mayak/internal/policy"
)

func TestSQLSimulationNoTarget(t *testing.T) {
	for _, protocol := range []string{"postgres", "mysql"} {
		t.Run(protocol, func(t *testing.T) {
			m, spec := dbFixture(t, protocol)
			b := &Broker{Directory: m}
			defer b.Close()
			admin := "local:admin"
			cfg := &m.cat.Publisher.Audit
			cfg.Deny = []DenyRule{{Name: "old", Operation: "SELECT", Object: "summary"}}
			view, err := b.SQLConfiguration(admin)
			if err != nil || len(view.Assets) != 1 || view.Assets[0].ID != cardID(spec.Key()) {
				t.Fatal("wrong asset", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			session := auditID()
			s := &dbSession{manager: m, id: view.Assets[0].ID, control: true, visitor: Visitor{Local: true, ObjectID: "private-id", Principal: "local:operator"}, ctx: ctx, cancel: cancel,
				event: dbaudit.Event{Session: session, Protocol: protocol, Role: spec.User, Database: spec.Database, Client: "dbeaver"}}
			s.dbChannel.indexObjects([]dbgate.Table{{Schema: "lab", Name: "items", Kind: "table"}, {Schema: "lab", Name: "summary", Kind: "view"}})
			if err := s.record(dbaudit.Event{Kind: "open", Status: "ok"}); err != nil {
				t.Fatal(err)
			}
			if err := s.command("query", "SELECT name FROM items WHERE name='never-export'"); err != nil {
				t.Fatal(err)
			}
			if err := s.replyOn(&s.dbChannel, time.Now(), dbgate.Result{Tag: "SELECT"}, nil); err != nil {
				t.Fatal(err)
			}
			if err := s.command("query", "SELECT * FROM summary"); err == nil {
				t.Fatal("expected view denial")
			}
			s.inTx.Store(true)
			if err := s.command("query", "UPDATE items SET name='private' WHERE id=1"); err != nil {
				t.Fatal(err)
			}
			if err := s.replyOn(&s.dbChannel, time.Now(), dbgate.Result{Tag: "UPDATE", Transaction: true}, nil); err != nil {
				t.Fatal(err)
			}
			if err := s.command("query", "DROP TABLE secret"); err == nil {
				t.Fatal("outside grammar")
			}
			d := SQLDraft{Revision: view.Revision, User: "local:operator", Rules: []DenyRule{{Name: "next", Protocol: protocol, User: "local:operator", Role: spec.User, Operation: "select", Object: "ITEMS"}},
				Selection: SQLSelection{From: time.Now().Add(-time.Hour), Until: time.Now().Add(time.Hour), Plans: []SQLPlan{{ID: s.id, Access: "read"}}}}
			r, err := b.SimulateSQL(t.Context(), admin, d)
			if err != nil {
				t.Fatal(err)
			}
			if r.Summary.Total != 4 || r.Summary.NewAllow != 1 || r.Summary.NewDeny != 2 || r.Summary.Unchanged != 1 || r.Affected != 1 || r.Examples[0].Draft.Reason != "rule:next" || r.Examples[1].Kind != "view" || r.Examples[2].Draft.Reason != "read-only" || r.Examples[3].Draft.Reason != "grammar" {
				t.Fatal("bad report", r.Summary, r.Examples)
			}
			raw, _ := json.Marshal(r)
			for _, secret := range []string{"never-export", "private", "local:operator", "secret", "sql_facts"} {
				if strings.Contains(string(raw), secret) {
					t.Fatal("secret in report", secret)
				}
			}
			if d.Rules[0].Operation != "select" || cfg.Deny[0].Name != "old" || ctx.Err() != nil || !s.inTx.Load() {
				t.Fatal("model mutated policy, draft or transaction")
			}
			events, err := m.audit.Read(session, 0)
			if err != nil || len(events) != 7 || events[1].SQLFacts != nil || len(events[1].Data) != 0 {
				t.Fatal("replayed or exposed data", len(events), err)
			}
			list, err := m.audit.List(false)
			if err != nil || len(list) != 2 || list[0].Kind != "policy" {
				t.Fatal("no administrator log")
			}
			log, err := m.audit.Read(list[0].Session, 0)
			if err != nil || len(log) != 1 || !strings.Contains(log[0].Message, r.Draft) || !strings.Contains(log[0].Message, r.Snapshot) || strings.Contains(log[0].Message, "operator") {
				t.Fatal("unsafe or incomplete audit")
			}
			d.Selection.Plans[0].Access = "none"
			d.User = "local:other"
			d.Rules = []DenyRule{}
			if r, err := b.SimulateSQL(t.Context(), admin, d); err != nil || r.Summary.NewDeny != 0 {
				t.Fatal("access restriction applied to another login", err)
			}
			d.Revision = "stale"
			if _, err := b.SimulateSQL(t.Context(), admin, d); !errors.Is(err, ErrConflict) {
				t.Fatal("stale revision accepted", err)
			}
			d.Revision = view.Revision
			d.Selection.Plans = append(d.Selection.Plans, d.Selection.Plans[0])
			if _, err := b.SimulateSQL(t.Context(), admin, d); err == nil {
				t.Fatal("duplicate target accepted")
			}
			d.Selection.Plans = d.Selection.Plans[:1]
			m.audit.Close()
			if report, err := b.SimulateSQL(t.Context(), admin, d); report != nil || !errors.Is(err, ErrDBAudit) {
				t.Fatal("unlogged response")
			}
		})
	}
}

func TestSQLSimulationRightsAndMissing(t *testing.T) {
	m := &Manager{sqlFactKey: []byte("fixture")}
	base := sqlModel{access: "current"}
	e := dbaudit.Event{Protocol: "postgres", Kind: "query", SQL: "UPDATE items SET name = ? WHERE id = ?", Tx: true}
	if got := base.evaluate(m.sqlInput(e)); got.Effect != policy.Unknown {
		t.Fatal("legacy unknown write capability", got)
	}
	e.SQL = "SELECT * FROM items WHERE id = ?"
	f := m.sqlInput(e)
	if got := base.evaluate(f); got.Effect != policy.Allow {
		t.Fatal(got)
	}
	group := sqlModel{access: "none", group: "ops"}
	if got := group.evaluate(f); got.Effect != policy.Unknown {
		t.Fatal("missing groups became access", got)
	}
	f.Groups = []string{"other"}
	if got := group.evaluate(f); got.Effect != policy.Allow {
		t.Fatal(got)
	}
	f.Groups = append(f.Groups, "ops")
	if got := group.evaluate(f); got.Effect != policy.Deny {
		t.Fatal(got)
	}
	e.SQLFacts = []byte(`{"version":99}`)
	if got := base.evaluate(m.sqlInput(e)); got.Effect != policy.Unknown {
		t.Fatal(got)
	}
	f.Action.Operation = "INSERT"
	f.Access = "write"
	f.tx = false
	if base.evaluate(f).Reason != "transaction" {
		t.Fatal("write allowed outside transaction")
	}
	f.Stage = "prepare"
	if base.evaluate(f).Effect != policy.Allow {
		t.Fatal("prepare requires transaction")
	}
	s := dbSession{manager: m, visitor: Visitor{Local: true}}
	s.indexObjects([]dbgate.Table{{Schema: "other", Name: "Foo", Kind: "view", Shadowed: true}, {Schema: "public", Name: "foo", Kind: "table"}})
	for _, test := range []struct{ text, kind string }{{`SELECT * FROM other."Foo"`, "view"}, {`SELECT * FROM "Foo"`, "unknown"}, {"SELECT * FROM FOO", "table"}} {
		action, _, ok := dbgate.Analyze("postgres", test.text)
		e.SQLFacts = s.sqlFacts(&s.dbChannel, "query", action, ok)
		if actual := m.sqlInput(e).Kind; actual != test.kind {
			t.Fatal(test.text, actual)
		}
	}
}

func TestSQLSimulationHistoricalMembership(t *testing.T) {
	m, spec := dbFixture(t, "postgres")
	b := &Broker{Directory: m}
	defer b.Close()
	m.fetch = sshDirectoryFixture(alice(dn(1)))
	settings := m.State().Settings
	settings.Enabled = true
	if err := m.Save(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	v := Visitor{Principal: login, Authenticated: time.Now(), ObjectID: guid(1000)}
	s := &dbSession{manager: m, id: cardID(spec.Key()), visitor: v,
		event: dbaudit.Event{Session: auditID(), Protocol: spec.Protocol, Role: spec.User, Database: spec.Database, Client: "web"}}
	if err := s.record(dbaudit.Event{Kind: "open", Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	if err := s.command("query", "SELECT * FROM items"); err != nil {
		t.Fatal(err)
	}
	m.fetch = sshDirectoryFixture(alice(dn(3)))
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if m.sshAuditGroups(v)[guid(2)] || !m.sshAuditGroups(v)[guid(3)] {
		t.Fatal("invalid group fixture")
	}
	view, err := b.SQLConfiguration("admin")
	if err != nil {
		t.Fatal(err)
	}
	d := SQLDraft{Group: guid(2), Rules: []DenyRule{}, Revision: view.Revision, Selection: SQLSelection{
		From: time.Now().Add(-time.Hour), Until: time.Now().Add(time.Hour), Plans: []SQLPlan{{ID: s.id, Access: "none"}}}}
	run := func(want policy.Change) {
		t.Helper()
		r, err := b.SimulateSQL(t.Context(), "admin", d)
		if err != nil || len(r.Examples) != 1 || r.Examples[0].Change != want {
			t.Fatalf("group decision for %s, expected %s, got %+v %v", d.Group, want, r, err)
		}
		if want == policy.NewDeny && (len(r.Groups) != 1 || r.Groups[0] != guid(2)) || want == policy.Unchanged && len(r.Groups) != 0 {
			t.Fatal("unrelated directory membership reported", r.Groups)
		}
	}
	run(policy.NewDeny)
	d.Group = guid(3)
	run(policy.Unchanged)
	d.Group = guid(99)
	if d.validate(view) == nil {
		t.Fatal("unrecognized group accepted")
	}
	d.Group = ""
	d.Selection.Plans[0].Access = "write"
	view.Assets[0].CanWrite = false
	if d.validate(view) == nil {
		t.Fatal("write projected above the deployment ceiling")
	}
	d.Selection.Plans[0].Access = "read"
	d.Selection.Protocol = "mysql"
	if d.validate(view) == nil {
		t.Fatal("cross-protocol selection accepted")
	}
}

func TestSQLHistoricalPrivileges(t *testing.T) {
	m := &Manager{sqlFactKey: []byte("fixture")}
	facts := sqlFacts{Version: 1, Stage: "query", Access: "read", Parsed: true,
		Action: dbgate.SQLAction{Operation: "SELECT", Object: "items", Name: "items"}}
	e := dbaudit.Event{Protocol: "postgres", Kind: "query"}
	e.SQLFacts, _ = json.Marshal(facts)
	f := m.sqlInput(e)
	if f.missing != "" || f.Privileges != nil {
		t.Fatal("old gateway facts lost or synthetic grant added")
	}
	blocked := sqlModel{access: "none"}
	current := sqlModel{access: "current"}
	g := policy.Compare(f, blocked.evaluate, current.evaluate)
	if g.Change != policy.NewAllow || withDatabase(g, dbgate.AccessResult(f.Action.Operation, f.Privileges)).Change != policy.Insufficient {
		t.Fatal("old journal counted as grant")
	}
	for result, want := range map[string]policy.Change{"denied": policy.Unchanged, "filtered": policy.Unchanged, "rejected": policy.Unchanged, "unknown": policy.Insufficient, "conditional": policy.Insufficient, "indirect": policy.Insufficient, "granted": policy.NewAllow} {
		if actual := withDatabase(g, result); actual.Change != want || actual.Baseline.Reason != "no-access" {
			t.Fatal(result, actual)
		}
	}
	g.Baseline.Effect = policy.Unknown
	if withDatabase(g, "denied").Change != policy.Insufficient {
		t.Fatal("unknown gateway result replaced")
	}
}
