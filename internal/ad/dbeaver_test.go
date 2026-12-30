package ad

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/dbeaver"
	"github.com/rkislov/mayak/internal/dbgate"
)

type desktopCatalog struct {
	dbgate.Session
	calls int
}

func (d *desktopCatalog) Metadata(context.Context, dbgate.MetadataRequest) (dbgate.Result, error) {
	d.calls++
	name := "test_column"
	return dbgate.Result{Tag: "METADATA", Columns: []string{"column"}, Rows: [][]*string{{&name}}}, nil
}

func TestDBeaverGrantAndArchive(t *testing.T) {
	base, spec := dbFixture(t, "postgres")
	defer base.audit.Close()
	c := base.cat
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c.Publisher.DB = nil // never require a public JDBC port
	c.Publisher.DBeaver = &dbeaver.Config{Podman: bin, Image: strings.Repeat("a", 64), FFmpeg: bin}
	if _, err := newManager(c, realm); err == nil {
		t.Fatal("enabled without full recording")
	}
	c.Publisher.Audit = AuditConfig{Full: true, Reviewers: []string{"local:auditor"}}
	m, err := newManager(c, realm)
	if err != nil {
		t.Fatal(err)
	}
	m.fetch = base.fetch
	const secret = "private-db-secret"
	if err = m.Edit(t.Context(), Edit{Revision: "initial", Spec: spec, Secret: secret}); err != nil {
		t.Fatal(err)
	}
	b := &Broker{Directory: m}
	defer b.Close()
	v := Visitor{Principal: login, Authenticated: time.Now(), ObjectID: guid(1000)}
	id, done := cardID(spec.Key()), make(chan struct{})
	issue := func() (*dbSession, error) {
		s, _, e := b.reserveDB(v, id, done, "dbeaver")
		return s, e
	}
	if _, err = issue(); !errors.Is(err, ErrHidden) {
		t.Fatal("admitted without a grant")
	}
	grant := func(role string) {
		settings := m.State().Settings
		settings.Enabled = true
		settings.Rules[spec.Key()] = map[string]string{guid(1): role}
		if err = m.Save(t.Context(), settings); err != nil {
			t.Fatal(err)
		}
		b.Reconcile()
	}
	grant("view")
	cards, _ := m.Cards(v)
	if len(cards) != 1 || !cards[0].DBeaver || cards[0].Native || cards[0].Control {
		t.Fatal("wrong card", cards)
	}
	s, err := issue()
	if err != nil {
		t.Fatal(err)
	}
	defer b.dbWG.Done()
	defer close(s.desktopDone)
	if _, err = issue(); !errors.Is(err, ErrCapacity) {
		t.Fatal("duplicate desk")
	}
	account, init, err := s.desktopLogin()
	if err != nil || !account.AllowMetadata || account.Control || account.Username == spec.User || strings.Contains(string(init), secret) || strings.Contains(string(init), spec.Target) || strings.Contains(string(init), "PRIVATE KEY") {
		t.Fatal("unsafe login", err)
	}
	var bootstrap map[string]string
	if json.Unmarshal(init, &bootstrap) != nil || len(bootstrap) != 3 || bootstrap["database"] != spec.Database {
		t.Fatal("invalid configuration")
	}
	block, _ := pem.Decode([]byte(bootstrap["certificate"]))
	if block == nil {
		t.Fatal("missing certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.VerifyHostname("127.0.0.1") != nil || cert.Issuer.CommonName == "" || time.Until(cert.NotAfter) > 21*time.Minute {
		t.Fatal("incorrect public certificate", err)
	}
	input := json.RawMessage(`{"type":"keyDown","code":"KeyX","ms":300}`)
	if s.record(dbaudit.Event{Kind: "input", Data: input}) != nil {
		t.Fatal("could not record input")
	}
	for _, admin := range []string{"local:other", "local:auditor"} {
		events, e := b.AuditEvents(admin, s.event.Session, 0)
		if e != nil || len(events) != 2 || (len(events[1].Data) > 0) != (admin == "local:auditor") {
			t.Fatal("wrong input access", admin, e)
		}
	}
	first, second := &dbChannel{number: 1}, &dbChannel{number: 2}
	first.inTx.Store(true)
	for _, ch := range []*dbChannel{first, second} {
		if err := s.commandOn(ch, "denied", "DROP TABLE log"); err != nil {
			t.Fatal(err)
		}
	}
	history, err := m.audit.Read(s.event.Session, 2)
	if err != nil || len(history) != 2 || !history[0].Tx || history[1].Tx || history[0].Channel != 1 || history[1].Channel != 2 {
		t.Fatal("crossed JDBC transactions", err)
	}
	second.elapsed = func() time.Duration { return 325 * time.Millisecond }
	catalog := &desktopCatalog{}
	cdb := &checkedDB{Session: catalog, s: s, ch: second}
	req := dbgate.MetadataRequest{Kind: "columns", Schema: "public", Table: "test_table"}
	if r, err := cdb.Metadata(t.Context(), req); err != nil || len(r.Rows) != 1 {
		t.Fatal("metadata lookup", err)
	}
	for _, admin := range []string{"local:other", "local:auditor"} {
		events, e := b.AuditEvents(admin, s.event.Session, 4)
		if e != nil || len(events) != 2 || events[0].Kind != "client" || events[1].Kind != "reply" || events[0].Channel != 2 || events[1].Channel != 2 {
			t.Fatal("metadata audit", e)
		}
		raw, _ := json.Marshal(events)
		for _, sensitive := range []string{"test_table", "test_column", `"ms":325`} {
			if strings.Contains(string(raw), sensitive) != (admin == "local:auditor") {
				t.Error("wrong catalog access", admin)
			}
		}
	}
	grant("control")
	select {
	case <-s.ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("desktop survived permission change")
	}
	if _, ok := s.current(); ok {
		t.Fatal("revoked query")
	}
	if _, e := cdb.Metadata(t.Context(), req); !errors.Is(e, ErrHidden) || catalog.calls != 1 {
		t.Fatal("revoked metadata access", e)
	}
	if err = s.record(dbaudit.Event{Kind: "video", Status: "ok"}); err != nil {
		t.Fatal("closed before video finalization", err)
	}
}

func TestDBeaverRejectsStaleAndDisabled(t *testing.T) {
	m, _ := dbFixture(t, "mysql")
	b := &Broker{Directory: m}
	defer b.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := b.RunDBeaver(ctx, Visitor{Principal: login, ObjectID: guid(1000)}, auditID(), make(chan struct{}), make(chan dbeaver.Input), func(context.Context, []byte) error { t.Fatal("unexpected frame"); return nil }); !errors.Is(err, ErrHidden) {
		t.Fatal(err)
	}
	if _, err := b.AuditVideo("local:auditor", auditID()); !errors.Is(err, ErrHidden) {
		t.Fatal(err)
	}
}
