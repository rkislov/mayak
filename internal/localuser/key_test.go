package localuser

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestMenuKeyIdentity(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	for _, bad := range []string{"-----BEGIN PRIVATE KEY-----", "restrict " + raw, raw + "\n" + raw, "ssh-ed25519 invalid"} {
		if _, err := publicKey(bad); err == nil {
			t.Fatal("unsafe key accepted")
		}
	}
	got, err := publicKey(raw + " workstation")
	if err != nil || got != raw {
		t.Fatal("key comment retained")
	}
	s := &Store{data: database{Users: []account{{User: User{ID: "one", Username: "user", PublicKey: got}}}}}
	if _, ok := s.VerifyKey("other", key); ok {
		t.Fatal("different identity")
	}
	if u, ok := s.VerifyKey("user", key); !ok || u.ID != "one" {
		t.Fatal("unable to authenticate")
	}
	s.data.Users[0].Disabled = true
	if _, ok := s.VerifyKey("user", key); ok {
		t.Fatal("disabled user")
	}
}
