package web

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/localuser"
	"golang.org/x/crypto/ssh"
)

func testMenuKey(t *testing.T, path string) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if path != "" {
		block, err := ssh.MarshalPrivateKey(key, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// Use an actual PTY and a deadline covering the handshake, queries and exit.
// Never include the transcript or credentials in test failures.
func runDBMenu(t *testing.T, menu *ad.SSHConfig, host ssh.PublicKey, auth ssh.AuthMethod, lines ...string) string {
	t.Helper()
	addr := net.JoinHostPort(menu.Host, strconv.Itoa(menu.MenuPort))
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err := raw.SetDeadline(time.Now().Add(25 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, &ssh.ClientConfig{
		User: "operator", Auth: []ssh.AuthMethod{auth}, HostKeyCallback: ssh.FixedHostKey(host),
	})
	if err != nil {
		t.Fatal("could not authenticate to test SSH menu")
	}
	client := ssh.NewClient(conn, chans, reqs)
	defer client.Close()
	s, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.RequestPty("xterm-256color", 40, 160, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	s.Stdout = &out
	s.Stdin = strings.NewReader(strings.Join(lines, "\r") + "\r")
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(); err != nil {
		t.Fatal("SSH menu did not exit successfully")
	}
	return out.String()
}

// TestDBPortalSSHMenu runs against the same disposable TLS lab as TestDBPortal.
// Only the destination addresses, CA and target passwords come from the lab.
func TestDBPortalSSHMenu(t *testing.T) {
	dir := os.Getenv("MAYAK_DB_TEST_DIR")
	if dir == "" {
		t.Skip("requires a disposable PostgreSQL and MySQL lab")
	}
	for _, tc := range []struct{ protocol, prefix string }{{"postgres", "pg"}, {"mysql", "my"}} {
		t.Run(tc.protocol, func(t *testing.T) {
			read := func(name string) string {
				t.Helper()
				data, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal("missing database lab fixture")
				}
				return strings.TrimSpace(string(data))
			}
			target, secret := read(tc.prefix+".endpoint"), read(tc.prefix+"writer.pass")
			menu := &ad.SSHConfig{Host: "127.0.0.1", Bind: "127.0.0.1", HostKey: filepath.Join(t.TempDir(), "host.key"), MenuPassword: tc.protocol == "postgres"}
			host := testMenuKey(t, menu.HostKey)
			publisher := map[string]any{
				"audit":        ad.AuditConfig{Full: true, Reviewers: []string{"local:admin"}, Deny: []ad.DenyRule{{Name: "blocked-view", Operation: "SELECT", Object: "items_view"}}},
				"destinations": []map[string]any{{"protocol": tc.protocol, "target": target, "database": "lab", "user": "editor", "control": true, "ca": filepath.Join(dir, "ca.pem")}},
			}
			_, request, login, admin, userPass := testPortalWithMenu(t, publisher, secret, menu)
			// Publish a writer as read-only to test the gateway's own restrictions.
			spec := ad.Spec{Name: "Sales", Scope: ad.Scope{Protocol: tc.protocol, Target: target, Database: "lab", User: "editor"}}
			request(admin, "PUT", "/api/connections", ad.Edit{Revision: "initial", Spec: spec, Secret: secret}, 200, nil)
			var users struct {
				localuser.List
				Targets []ad.LocalTarget
			}
			request(admin, "GET", "/api/users", nil, 200, &users)
			if len(users.Targets) != 1 || users.Targets[0].Control || users.Targets[0].Protocol != tc.protocol {
				t.Fatal("expected one read-only database target")
			}
			user := localuser.Edit{Revision: users.Revision, Username: "operator", Password: userPass}
			auth := ssh.Password(userPass)
			if !menu.MenuPassword {
				key := testMenuKey(t, "")
				user.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key.PublicKey())))
				auth = ssh.PublicKeys(key)
			}
			request(admin, "PUT", "/api/users", user, 200, &users)
			empty := runDBMenu(t, menu, host.PublicKey(), auth)
			if !strings.Contains(empty, "Нет доступных подключений") || strings.Contains(empty, spec.Name) {
				t.Fatal("unassigned publication visible in SSH menu")
			}
			for _, u := range users.Users {
				if u.Username == user.Username {
					user.ID = u.ID
				}
			}
			if user.ID == "" {
				t.Fatal("missing test operator")
			}
			user.Revision, user.Password, user.Grants = users.Revision, "", []string{users.Targets[0].ID}
			request(admin, "PUT", "/api/users", user, 200, nil)
			operator := login(user.Username, userPass)
			var info struct {
				User, Host, Fingerprint string
				Port                    int
			}
			request(operator, "GET", "/api/desktops/ssh-menu", nil, 200, &info)
			if info.User != user.Username || info.Host != menu.Host || info.Port != menu.MenuPort || info.Fingerprint != ssh.FingerprintSHA256(host.PublicKey()) {
				t.Fatal("portal advertised incorrect SSH menu")
			}
			out := runDBMenu(t, menu, host.PublicKey(), auth, "1", "\\dt", "SELECT name FROM items WHERE id=1",
				"SELECT * FROM items_view", "BEGIN", "UPDATE items SET name='blocked' WHERE id=2147483647", "ROLLBACK", "\\q")
			if !strings.Contains(out, "1. "+strings.ToUpper(tc.protocol)+" · Sales · lab · чтение") || strings.Contains(out, "чтение и запись") {
				t.Fatal("incorrect SSH menu privileges")
			}
			if !strings.Contains(out, "\"items\"") || !strings.Contains(out, "\"Маяк\"") || !strings.Contains(out, "SELECT · строк 1") {
				t.Fatal("missing catalog or SELECT result")
			}
			if !strings.Contains(out, "blocked-view") || !strings.Contains(out, "разрешено только чтение данных") ||
				!strings.Contains(out, "ROLLBACK ·") || strings.Contains(out, secret) || strings.Contains(out, userPass) {
				t.Fatal("unexpected SSH console output")
			}

			// The close event is journaled asynchronously after the PTY exits.
			var summary ad.DBAuditSummary
			deadline := time.Now().Add(5 * time.Second)
			for {
				request(admin, "GET", "/api/db-audit", nil, 200, &summary)
				if len(summary.Active) == 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("SSH database admission survived exit")
				}
				time.Sleep(25 * time.Millisecond)
			}
			if len(summary.Sessions) != 1 || len(summary.Alerts) < 2 || summary.Sessions[0].Client != "ssh" {
				t.Fatal("missing SSH session or alerts")
			}
			path := "/api/db-audit/" + summary.Sessions[0].Session
			request(operator, "GET", path, nil, 403, nil)
			var page struct{ Events []dbaudit.Event }
			request(admin, "GET", path, nil, 200, &page)
			var loggedIn, readRow, deniedRule, deniedWrite, closed bool
			for _, event := range page.Events {
				if event.Client != "ssh" || event.Protocol != tc.protocol || event.User != "local:operator" || event.Database != "lab" || event.Role != "editor" {
					t.Fatal("incorrect audit identity")
				}
				loggedIn = loggedIn || event.Kind == "login" && event.Status == "ok"
				readRow = readRow || event.Kind == "reply" && event.Rows == 1 && bytes.Contains(event.Data, []byte("Маяк"))
				deniedRule = deniedRule || event.Alert && event.Rule == "blocked-view"
				deniedWrite = deniedWrite || event.Alert && event.Rule == "sql-policy" && event.Status == "denied"
				closed = closed || event.Kind == "close" && !event.Tx
			}
			if !loggedIn || !readRow || !deniedRule || !deniedWrite || !closed {
				t.Fatalf("SSH audit login=%t select=%t rule=%t read-only=%t close=%t", loggedIn, readRow, deniedRule, deniedWrite, closed)
			}
		})
	}
}
