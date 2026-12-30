package localuser

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

const testPassword = "test password with spaces"

func TestLocalUserLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	if err := Init(path, "admin", testPassword); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe user file", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte(testPassword)) {
		t.Fatal("plaintext password in users file", err)
	}
	if err := Init(path, "another", testPassword); !errors.Is(err, os.ErrExist) {
		t.Fatal("existing file not protected", err)
	}
	data, err := read(path)
	if err != nil {
		t.Fatal(err)
	}
	cost, err := bcrypt.Cost([]byte(data.Users[0].Hash))
	if err != nil || cost < 12 {
		t.Fatal(cost, err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	admin, ok := s.Verify("admin", testPassword)
	if !ok || !admin.Admin || admin.Disabled || admin.ID == "" || len(admin.Grants) != 0 {
		t.Fatal("first administrator unavailable")
	}
	for _, trial := range []struct{ name, password string }{
		{"admin", "another password"}, {"missing", testPassword},
		{"admin", strings.Repeat("x", 73)}, {"admin", ""},
	} {
		if u, ok := s.Verify(trial.name, trial.password); ok || u.ID != "" {
			t.Fatal("invalid credentials accepted")
		}
	}
	rev := s.List().Revision
	for _, e := range []Edit{
		{ID: admin.ID, Remove: true}, {ID: admin.ID, Admin: true, Disabled: true},
		{ID: admin.ID, Admin: false}, {ID: admin.ID, Admin: true, Username: "newname"},
		{Username: "test"}, {ID: "unknown", Remove: true}, {Remove: true},
		{ID: admin.ID, Admin: true, Grants: []string{"a", "a"}},
	} {
		e.Revision = rev
		if err := s.Edit(e); err == nil || s.List().Revision != rev {
			t.Fatal("invalid edit accepted or state changed")
		}
	}
	grant := "shell-version"
	create := Edit{Revision: rev, Username: "ops.user_1-a", Password: testPassword, Grants: []string{grant}}
	if err := s.Edit(create); err != nil {
		t.Fatal(err)
	}
	create.Grants[0] = "other"
	list := s.List()
	user := list.Users[1]
	if user.Admin || user.ID == admin.ID || !slices.Equal(user.Grants, []string{grant}) {
		t.Fatal("bad account or mutable edit")
	}
	list.Users[1].Grants[0] = "other"
	current, ok := s.Current(user.ID)
	if !ok || !slices.Equal(current.Grants, []string{grant}) {
		t.Fatal("mutable snapshot")
	}
	current.Grants[0] = "other"
	if got, _ := s.Current(user.ID); !slices.Equal(got.Grants, []string{grant}) {
		t.Fatal("mutable session")
	}
	for _, value := range []any{s.List(), current, admin} {
		raw, err := json.Marshal(value)
		if err != nil || bytes.Contains(raw, []byte("hash")) || bytes.Contains(raw, []byte("$2")) ||
			bytes.Contains(raw, []byte("password")) || bytes.Contains(raw, []byte(testPassword)) {
			t.Fatal("credential data in public API", err)
		}
	}
	if err := s.Edit(Edit{Revision: list.Revision, ID: user.ID, Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Current(user.ID); ok {
		t.Fatal("previous session not revoked")
	}
	disabled := s.List().Users[1]
	if _, ok := s.Current(disabled.ID); ok || disabled.ID == user.ID {
		t.Fatal("disabled user has an active session")
	}
	if _, ok := s.Verify(user.Username, testPassword); ok {
		t.Fatal("disabled user logged in")
	}
	if err := s.Edit(Edit{Revision: s.List().Revision, ID: disabled.ID, Admin: true}); err != nil {
		t.Fatal(err)
	}
	second, ok := s.Verify(user.Username, testPassword)
	if !ok || !second.Admin || second.ID == disabled.ID {
		t.Fatal("empty password did not retain previous credentials")
	}
	if err := s.Edit(Edit{Revision: s.List().Revision, ID: admin.ID, Remove: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Current(admin.ID); ok {
		t.Fatal("removed user retained access")
	}
	replacement := strings.Repeat("x", 72)
	if err := s.Edit(Edit{Revision: s.List().Revision, ID: second.ID, Admin: true, Password: replacement}); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reopened.Current(second.ID); ok {
		t.Fatal("previous session retained after password change")
	}
	if _, ok := reopened.Verify(second.Username, replacement); !ok {
		t.Fatal("password change not persisted")
	}
	if _, ok := reopened.Verify(second.Username, replacement+"!"); ok {
		t.Fatal("longer password matched by prefix")
	}
}

func TestLocalUserValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	for _, user := range []string{"", "Admin", "admin@domain", "bad user", "user:password", "../root", "другой", "x\r\n", strings.Repeat("u", 65)} {
		if err := Init(path, user, testPassword); err == nil {
			t.Fatalf("invalid username accepted %q", user)
		}
	}
	for _, password := range []string{"", "12345678901", testPassword + "\n", testPassword + "\r", testPassword + "\x00", strings.Repeat("я", 37)} {
		if err := Init(path, "admin", password); err == nil {
			t.Fatal("invalid password accepted")
		}
	}
	if !validPassword("123456789012") || !validPassword(strings.Repeat("я", 36)) {
		t.Fatal("valid boundary rejected")
	}
	if err := Init("users.json", "admin", testPassword); err == nil {
		t.Fatal("relative path accepted")
	}
}

func fixture(t *testing.T) (string, *Store) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "users.json")
	hash, err := dummyHash()
	if err != nil {
		t.Fatal(err)
	}
	db := database{Revision: "initial", Users: []account{{User: User{ID: "first", Username: "admin", Admin: true}, Hash: hash}}}
	if err := write(path, db, ""); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, s
}

func TestLocalUserConcurrentEdits(t *testing.T) {
	path, s := fixture(t)
	other, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	e := Edit{Revision: "initial", ID: "first", Admin: true}
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- s.Edit(e) }()
	}
	var success, conflicts int
	for range 2 {
		switch err := <-results; {
		case err == nil:
			success++
		case errors.Is(err, ErrConflict):
			conflicts++
		default:
			t.Fatal(err)
		}
	}
	if success != 1 || conflicts != 1 {
		t.Fatal("same revision applied twice")
	}
	if err := other.Edit(e); !errors.Is(err, ErrConflict) {
		t.Fatal("stale handle overwrote revision", err)
	}
}

func TestLocalUserUnsafeFiles(t *testing.T) {
	path, s := fixture(t)
	link := path + ".symlink"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link); err == nil {
		t.Fatal("followed symlink")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("accepted readable file")
	}
	if err := s.Edit(Edit{Revision: "initial", ID: "first", Admin: true}); err == nil || s.List().Revision != "initial" {
		t.Fatal("failed persistence changed the active revision")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{`{"users":[],"revision":"initial"}`, `{}`, `{"password":"secret"}`, `{} {}`} {
		if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path); err == nil {
			t.Fatal("loaded invalid file")
		}
	}
}
