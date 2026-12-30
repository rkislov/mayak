package ad

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func sshPublicationFixture(t *testing.T, mixed bool) (*Manager, Spec) {
	t.Helper()
	base := publisherManager(t)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	spec := Spec{Scope: Scope{Protocol: "ssh", Target: "shell.lab.example:22", User: "ops"}, Name: "Shell", Auth: "password", Control: true}
	p := base.cat.Publisher
	if !mixed {
		p.Binary, p.Ports, p.Destinations = "", nil, nil
	}
	p.Destinations = append(p.Destinations, destination{
		Protocol: "ssh", Target: spec.Target, Control: true, HostKey: ssh.FingerprintSHA256(host),
	})
	m, err := newManager(base.cat, realm)
	if err != nil {
		t.Fatal(err)
	}
	m.fetch = base.fetch
	return m, spec
}

func TestSSHPublicationAccess(t *testing.T) {
	m, spec := sshPublicationFixture(t, false)
	ctx := t.Context()
	const password = "managed-target-password"
	if err := m.Edit(ctx, Edit{Revision: "initial", Spec: spec, Secret: password}); err != nil {
		t.Fatal(err)
	}
	if inv := m.Inventory(); inv.Free != 0 || inv.Entries[spec.Key()] != spec || len(inv.Destinations) != 1 || inv.Destinations[0].Target != spec.Target {
		t.Fatal(inv)
	}
	visitor := Visitor{Principal: login, Authenticated: time.Now()}
	if cards, _ := m.Cards(visitor); len(cards) != 0 {
		t.Fatal("SSH visible before a grant")
	}
	s := m.State().Settings
	s.Enabled = true
	s.Rules[spec.Key()] = map[string]string{guid(1): "view"}
	if _, err := m.Preview(ctx, s); err == nil || m.Save(ctx, s) == nil {
		t.Fatal("accepted view-only SSH")
	}
	s.Rules[spec.Key()][guid(1)] = "control"
	if err := m.Save(ctx, s); err != nil {
		t.Fatal(err)
	}
	restored, err := newManager(m.cat, realm)
	if err != nil {
		t.Fatal(err)
	}
	restored.fetch = m.fetch
	if err := restored.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	m = restored
	cards, id := m.Cards(visitor)
	want := Card{ID: cardID(spec.Key()), Name: spec.Name, Protocol: "ssh", Control: true, Available: true}
	if len(cards) != 1 || cards[0] != want || id != guid(1000) {
		t.Fatal(cards, id)
	}
	if other, _ := m.Cards(Visitor{Principal: "other@LAB.EXAMPLE", Authenticated: visitor.Authenticated}); len(other) != 0 {
		t.Fatal("SSH visible without a grant")
	}
	raw, err := json.Marshal(cards)
	if err != nil || bytes.Contains(raw, []byte(spec.Target)) || bytes.Contains(raw, []byte(spec.User)) {
		t.Fatal("exposed SSH target to a visitor")
	}
	raw, err = json.Marshal([]any{m.Inventory(), m.State()})
	if err != nil || bytes.Contains(raw, []byte(password)) || bytes.Contains(raw, []byte("host_key")) || bytes.Contains(raw, []byte("sealed")) {
		t.Fatal("exposed SSH credentials or trust settings to administrator API")
	}
	b := Broker{Directory: m}
	defer b.Close()
	if port, err := b.Open(ctx, visitor, want.ID); !errors.Is(err, ErrHidden) || port != 0 {
		t.Fatal("SSH reached the desktop viewer", port, err)
	}
	m.cat.Publisher.SSH = &SSHConfig{Ports: []int{12022}}
	cards, _ = m.Cards(visitor)
	if len(cards) != 1 || !cards[0].Native || !cards[0].Available || m.CheckPort(12022) == nil || m.CheckPort(9443) != nil {
		t.Fatal("incorrect native SSH availability or port reservation")
	}
}

func TestSSHPublicationSecrets(t *testing.T) {
	m, spec := sshPublicationFixture(t, false)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	openSSH, err := ssh.MarshalPrivateKey(key, "test")
	if err != nil {
		t.Fatal(err)
	}
	protected, err := ssh.MarshalPrivateKeyWithPassphrase(key, "test", []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	edit := func(original, secret string) error {
		return m.Edit(t.Context(), Edit{Revision: m.Inventory().Revision, Original: original, Spec: spec, Secret: secret})
	}
	for _, invalid := range []string{"", "a\x00b", "a\rb", "a\nb", strings.Repeat("x", 2049)} {
		if edit("", invalid) == nil {
			t.Fatal("invalid SSH password accepted")
		}
	}
	if err := edit("", strings.Repeat("x", 2048)); err != nil {
		t.Fatal(err)
	}
	spec.Auth = "key"
	encoded := string(pem.EncodeToMemory(openSSH))
	for _, invalid := range []string{"", "test", string(pem.EncodeToMemory(protected)), encoded + strings.Repeat("\n", 64<<10)} {
		if edit(spec.Key(), invalid) == nil {
			t.Fatal("invalid SSH key or reused password accepted")
		}
	}
	for _, secret := range []string{encoded, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))} {
		if err := edit(spec.Key(), secret); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(m.path())
		if err != nil || bytes.Contains(data, []byte("PRIVATE KEY")) {
			t.Fatal("plaintext private key on disk", err)
		}
		restored, err := newManager(m.cat, realm)
		if err != nil {
			t.Fatal(err)
		}
		pub := restored.publications[spec.Key()]
		plain, err := restored.box.Open(nil, nil, pub.Sealed, pub.binding())
		if err != nil || string(plain) != secret {
			t.Fatal("SSH key changed on restore", err)
		}
		clear(plain)
	}
}

func TestSSHPublicationRejectsInvalidSettings(t *testing.T) {
	m, spec := sshPublicationFixture(t, false)
	c := m.cat
	c.Desktops = []Desktop{{Scope: spec.Scope, Name: spec.Name, Control: true}}
	if _, err := newManager(c, realm); err == nil {
		t.Fatal("static SSH desktop accepted")
	}
	for _, change := range []func(*destination){
		func(d *destination) { d.Target = "*.lab.example:22" },
		func(d *destination) { d.Target = "shell.lab.example" },
		func(d *destination) { d.Control = false },
		func(d *destination) { d.CA = "/private/ca.pem" },
		func(d *destination) { d.HostKey = "" },
		func(d *destination) { d.HostKey += "=" },
		func(d *destination) { d.HostKey = "SHA256:" + strings.Repeat("A", 43) + "\n" },
		func(d *destination) { d.HostKey = "SHA256:" + strings.Repeat("A", 42) + "B" },
		func(d *destination) { d.HostKey = "SHA256:" + strings.Repeat("A", 42) + "\n" },
		func(d *destination) { d.HostKey = "SHA256:" + strings.Repeat("?", 43) },
		func(d *destination) { d.HostKey = "SHA256:dGVzdA" },
		func(d *destination) { d.HostKey = "md5:" + strings.Repeat("A", 43) },
	} {
		dst := m.cat.Publisher.Destinations[0]
		change(&dst)
		c := m.cat
		p := *c.Publisher
		p.Destinations = []destination{dst}
		c.Publisher = &p
		if _, err := newManager(c, realm); err == nil {
			t.Errorf("invalid destination accepted: %+v", dst)
		}
	}
	for _, change := range []func(*Spec){
		func(s *Spec) { s.User = "" },
		func(s *Spec) { s.Control = false },
		func(s *Spec) { s.Target = "other.lab.example:22" },
		func(s *Spec) { s.Target = "shell.lab.example:2022" },
		func(s *Spec) { s.Auth = "agent" },
		func(s *Spec) { s.Domain = "LAB" },
		func(s *Spec) { s.Mouse = "auto" },
	} {
		bad := spec
		change(&bad)
		if m.Edit(t.Context(), Edit{Revision: "initial", Spec: bad, Secret: "test"}) == nil {
			t.Fatalf("invalid spec accepted: %+v", bad)
		}
	}
	m, _ = sshPublicationFixture(t, true)
	for i := range 2 {
		d := &m.cat.Publisher.Destinations[i]
		d.HostKey = m.cat.Publisher.Destinations[2].HostKey
		if _, err := newManager(m.cat, realm); err == nil {
			t.Fatal("SSH pin accepted on", d.Protocol)
		}
		d.HostKey = ""
	}
}

func TestSSHPublicationViewerPorts(t *testing.T) {
	m, shell := sshPublicationFixture(t, true)
	rdp := rdpSpec()
	apply := func(original string, s Spec) {
		t.Helper()
		if err := m.Edit(t.Context(), Edit{Revision: m.Inventory().Revision, Original: original, Spec: s, Secret: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	apply("", rdp)
	apply(rdp.Key(), shell)
	if m.publications[shell.Key()].Port != 0 || m.Inventory().Free != 2 {
		t.Fatal("viewer port retained after switching to SSH")
	}
	apply(shell.Key(), rdp)
	if m.publications[rdp.Key()].Port == 0 || m.Inventory().Free != 1 {
		t.Fatal("no viewer port assigned after switching to RDP")
	}
	apply("", Spec{Scope: Scope{Protocol: "spice", Target: "localhost:5901"}, Name: "Console", Mouse: "auto"})
	apply("", shell)
	second := shell
	second.User, second.Name = "ops2", "Shell 2"
	apply("", second)
	restored, err := newManager(m.cat, realm)
	if err != nil || restored.Inventory().Free != 0 || len(restored.publications) != 4 {
		t.Fatal("cannot restore multiple SSH publications alongside occupied viewer ports", err)
	}
	pub := m.publications[shell.Key()]
	pub.Port = 9445
	m.publications[shell.Key()] = pub
	if err := m.persist(stored{Settings: m.State().Settings, Publications: m.publications}); err != nil {
		t.Fatal(err)
	}
	if _, err := newManager(m.cat, realm); err == nil {
		t.Fatal("restored SSH publication with a viewer port")
	}
}

func TestSSHPublicationWithoutAD(t *testing.T) {
	base, spec := sshPublicationFixture(t, false)
	c := base.cat
	c.Connections = nil
	if _, err := newManager(c, realm); err == nil {
		t.Fatal("configured realm requires an AD connection")
	}
	m, err := newManager(c, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(c.StateDir, "policy.sock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("AD socket created for local-only deployment")
	}
	if err := m.Edit(ctx, Edit{Revision: "initial", Spec: spec, Secret: "test"}); err != nil {
		t.Fatal(err)
	}
	m, err = newManager(c, "")
	if err != nil {
		t.Fatal(err)
	}
	s := m.State().Settings
	if s.Enabled || s.Endpoint != (Endpoint{}) || len(s.Rules) != 0 || m.Inventory().Entries[spec.Key()] != spec {
		t.Fatal("incorrect local-only settings")
	}
	if _, err := m.Preview(ctx, s); err == nil || m.Sync(ctx) == nil {
		t.Fatal("AD operations allowed without AD")
	}
	for _, change := range []func(*Settings){
		func(s *Settings) { s.Enabled = true },
		func(s *Settings) { s.Server = "dc.lab.example:636" },
		func(s *Settings) { s.Rules[spec.Key()] = map[string]string{guid(1): "control"} },
	} {
		bad := s.clone()
		change(&bad)
		if m.Save(ctx, bad) == nil {
			t.Fatal("AD settings allowed without AD")
		}
	}
	mixed, _ := sshPublicationFixture(t, true)
	mixed.cat.Connections = nil
	if _, err := newManager(mixed.cat, ""); err == nil {
		t.Fatal("desktop targets allowed without AD")
	}
	c.Desktops = []Desktop{{Scope: rdpSpec().Scope, Name: "Static RDP"}}
	if _, err := newManager(c, ""); err == nil {
		t.Fatal("static desktop allowed without AD")
	}
}
