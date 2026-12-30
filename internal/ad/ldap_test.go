package ad

import (
	"context"
	"encoding/pem"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWrongControllerCertificate(t *testing.T) {
	// The test CA is trusted but its certificate has no SAN for dc.lab.example.
	server := httptest.NewUnstartedServer(nil)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	secret := filepath.Join(dir, "reader.secret")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("test-only"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config{Server: "dc.lab.example:636", Reader: "reader@lab.example", PasswordFile: secret, CA: ca, Interval: "1m", View: []string{guid(1)}}
	src, err := cfg.source(realm, false)
	if err != nil {
		t.Fatal(err)
	}
	src.address = server.Listener.Addr().String()
	if grants, err := src.Fetch(context.Background()); err == nil || grants != nil || !strings.Contains(err.Error(), "LDAPS") {
		t.Fatal("expected failure during TLS handshake", grants, err)
	}
}
