package ad

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func dbFixture(t *testing.T, protocol string) (*Manager, Spec) {
	t.Helper()
	base := publisherManager(t)
	cat := base.cat
	cert := nativeCertificate(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	l, port := reserveNativePort(t)
	l.Close()
	dst := destination{Protocol: protocol, Target: "sql.lab.example:5432", User: "sales", Database: "lab", CA: cert.Cert, Control: true}
	if protocol == "mysql" {
		dst.Target = "sql.lab.example:3306"
	}
	cat.Publisher = &Publisher{KeyFile: cat.Publisher.KeyFile, Destinations: []destination{dst}, DB: &DBConfig{Bind: cert.Bind, Host: cert.Host, Ports: []int{port}, Cert: cert.Cert, Key: cert.Key}}
	m, err := newManager(cat, realm)
	if err != nil {
		t.Fatal(err)
	}
	m.fetch = base.fetch
	return m, Spec{Name: "Reports", Control: true, Scope: Scope{Protocol: protocol, Target: dst.Target, User: dst.User, Database: dst.Database}}
}

func TestDBDestinationAndStorage(t *testing.T) {
	for _, protocol := range []string{"postgres", "mysql"} {
		t.Run(protocol, func(t *testing.T) {
			m, spec := dbFixture(t, protocol)
			p := m.cat.Publisher
			if m.CheckPort(p.DB.Ports[0]) == nil {
				t.Fatal("portal port reused")
			}
			for _, change := range []func(*Spec){
				func(s *Spec) { s.Target = "other.lab.example:5432" },
				func(s *Spec) { s.Database = "other" },
				func(s *Spec) { s.User = "other" },
				func(s *Spec) { s.Auth = "password" },
				func(s *Spec) { s.Domain = "other" },
				func(s *Spec) { s.Database = "lab/db" },
			} {
				bad := spec
				change(&bad)
				if _, err := p.destination(bad); err == nil {
					t.Fatal("accepted invalid target", bad)
				}
			}
			d := p.Destinations[0]
			for _, change := range []func(*destination){
				func(d *destination) { d.Target = "*.lab.example:5432" },
				func(d *destination) { d.Database = "" },
				func(d *destination) { d.CA = "relative.pem" },
				func(d *destination) { d.CA = p.KeyFile },
				func(d *destination) { d.User = "--option" },
			} {
				bad := d
				change(&bad)
				if err := bad.validateDB(map[string]bool{}); err == nil {
					t.Fatal("accepted invalid destination", bad)
				}
			}
			p.Destinations[0].Control = false
			if _, err := p.destination(spec); err == nil {
				t.Fatal("allowed write above configured access")
			}
			p.Destinations[0].Control = true
			wrong := *p.DB
			wrong.Host = "other.lab.example"
			if wrong.validate(map[int]bool{}) == nil {
				t.Fatal("wrong native TLS host")
			}
			const secret = "fixture-private-database-secret"
			if err := m.Edit(t.Context(), Edit{Revision: "initial", Spec: spec, Secret: secret}); err != nil {
				t.Fatal(err)
			}
			saved, err := os.ReadFile(m.path())
			if err != nil || bytes.Contains(saved, []byte(secret)) {
				t.Fatal("database password persisted as plaintext")
			}
			inv := m.LocalInventory()
			body, _ := json.Marshal(inv)
			if len(inv.Entries) != 1 || len(inv.Destinations) != 1 || inv.Free != 0 || strings.Contains(string(body), secret) || strings.Contains(string(body), d.CA) {
				t.Fatal("unsafe local inventory")
			}
			restored, err := newManager(m.cat, realm)
			if err != nil || restored.Inventory().Entries[spec.Key()] != spec {
				t.Fatal("lost publication on restart", err)
			}
			other := spec
			other.Database = "other"
			if other.Key() == spec.Key() {
				t.Fatal("database not included in authorization identity")
			}
			if err := m.Edit(t.Context(), Edit{Revision: inv.Revision, Original: spec.Key(), Remove: true}); err != nil || len(m.LocalTargets()) != 0 {
				t.Fatal("could not delete database")
			}
		})
	}
}

func TestDBGroupRightsAndRevocation(t *testing.T) {
	for _, protocol := range []string{"postgres", "mysql"} {
		t.Run(protocol, func(t *testing.T) {
			m, spec := dbFixture(t, protocol)
			if err := m.Edit(t.Context(), Edit{Revision: "initial", Spec: spec, Secret: "fixture"}); err != nil {
				t.Fatal(err)
			}
			b := &Broker{Directory: m}
			defer b.Close()
			v := Visitor{Principal: login, Authenticated: time.Now(), ObjectID: guid(1000)}
			id := cardID(spec.Key())
			done := make(chan struct{})
			issue := func() (DBAdmission, error) { return b.OpenDB(t.Context(), v, id, done, true) }
			if _, err := issue(); !errors.Is(err, ErrHidden) {
				t.Fatal("admitted without permissions")
			}
			role := func(r string) {
				s := m.State().Settings
				s.Enabled = true
				s.Rules[spec.Key()] = map[string]string{guid(1): r}
				if err := m.Save(t.Context(), s); err != nil {
					t.Fatal(err)
				}
				b.Reconcile()
			}
			check := func(control bool) {
				cards, _ := m.Cards(v)
				if len(cards) != 1 || !cards[0].Native || !cards[0].Available || cards[0].Control != control {
					t.Fatal("wrong card permissions")
				}
				a, err := issue()
				if err != nil || a.Control != control || a.Database != "lab" || a.Code == "" || a.Token != "" || a.Username == spec.User || a.Expires == nil {
					t.Fatal("invalid native admission", err)
				}
				if _, err := issue(); !errors.Is(err, ErrCapacity) {
					t.Fatal("duplicate issued", err)
				}
			}
			wait := func() {
				limit := time.Now().Add(3 * time.Second)
				for time.Now().Before(limit) {
					b.mu.Lock()
					n := len(b.db)
					b.mu.Unlock()
					if n == 0 {
						return
					}
					time.Sleep(time.Millisecond * 10)
				}
				t.Fatal("DB admission survived revocation")
			}
			role("view")
			check(false)
			role("control")
			wait()
			check(true)
			role("view")
			wait()
			check(false)
			m.mu.Lock()
			m.state.Snapshot.Synced = time.Now().Add(-time.Hour)
			m.mu.Unlock()
			wait()
			if _, err := issue(); !errors.Is(err, ErrHidden) {
				t.Fatal("stale authorization")
			}
			role("control")
			check(true)
			close(done)
			wait()
			if _, err := issue(); !errors.Is(err, ErrHidden) {
				t.Fatal("admitted after logout")
			}
		})
	}
}
