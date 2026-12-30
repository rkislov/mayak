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
)

func TestDBAuditAccessAndDenial(t *testing.T) {
	m, _ := dbFixture(t, "postgres")
	b := &Broker{Directory: m}
	defer b.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	event := dbaudit.Event{Session: auditID(), Client: "web", Protocol: "postgres", Role: "analyst", Database: "lab", User: "local:reader"}
	s := &dbSession{manager: m, id: auditID(), visitor: Visitor{Principal: event.User}, event: event, ctx: ctx, cancel: cancel}
	cfg := &m.cat.Publisher.Audit
	if err := s.command("query", "SELECT 'masked-value'"); err != nil {
		t.Fatal(err)
	}
	cfg.Full = true
	cfg.Reviewers = []string{"local:auditor"}
	cfg.Deny = []DenyRule{{Name: "blocked", Protocol: "postgres", Database: "lab", Role: "analyst", User: "local:reader", Operation: "SELECT", Object: "public.private_data"}}
	for _, sql := range []string{"SELECT * FROM private_data", `SELECT id FROM "public"."private_data"`, "SELECT name FROM public.private_data WHERE id = $1"} {
		if err := s.command("prepare", sql); err == nil || !strings.Contains(err.Error(), "blocked") {
			t.Fatal("deny missing", err)
		}
	}
	if err := s.command("query", "SELECT $1 FROM reports.private_data", "private-param"); err != nil {
		t.Fatal(err)
	}
	value := "private-row"
	if err := s.replyOn(&s.dbChannel, time.Now(), dbgate.Result{Tag: "SELECT", Rows: [][]*string{{&value}}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.command("query", "ALTER USER u PASSWORD 'do-not-keep'"); err == nil {
		t.Fatal("unknown statement allowed")
	}
	for _, admin := range []string{"local:other", "local:auditor"} {
		events, err := b.AuditEvents(admin, event.Session, 1)
		if err != nil || len(events) != 6 {
			t.Fatal("bad page", err, len(events))
		}
		raw, _ := json.Marshal(events)
		for _, secret := range []string{"private-row", "private-param"} {
			if strings.Contains(string(raw), secret) != (admin == "local:auditor") {
				t.Fatal("wrong visibility", admin)
			}
		}
		if strings.Contains(string(raw), "do-not-keep") {
			t.Fatal("unsupported SQL was recorded unmasked")
		}
	}
	events, err := m.audit.Read(event.Session, 0)
	if err != nil || len(events[0].Data) > 0 || strings.Contains(events[0].SQL, "masked-value") {
		t.Fatal("default audit leaked literal")
	}
	summary, err := b.AuditSummary("local:other")
	if err != nil || len(summary.Alerts) != 4 || summary.Full || len(summary.Sessions) != 3 {
		t.Fatal("wrong summary or unrecorded page access", err)
	}
	m.audit.Close()
	if err := s.command("query", "SELECT 1"); !errors.Is(err, ErrDBAudit) || s.ctx.Err() == nil {
		t.Fatal("continued without mandatory recording")
	}
}

func TestDBAuditConfig(t *testing.T) {
	m, _ := dbFixture(t, "postgres")
	defer m.audit.Close()
	for _, cfg := range []AuditConfig{
		{Full: true},
		{Deny: []DenyRule{{Name: "n", Operation: "TYPO"}}},
		{Deny: []DenyRule{{Name: "unsafe name", Operation: "SELECT"}}},
		{Deny: []DenyRule{{Name: "n", Operation: "SELECT", Protocol: "mysql", Object: "db.table"}}},
		{Deny: []DenyRule{{Name: "n", Operation: "UPDATE"}, {Name: "n", Operation: "DELETE"}}},
	} {
		c := m.cat
		pub := *c.Publisher
		c.Publisher = &pub
		pub.Audit = cfg
		if _, err := newManager(c, realm); err == nil {
			t.Fatal("invalid audit configuration accepted")
		}
	}
}
