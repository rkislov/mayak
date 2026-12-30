package ad

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

const realm = "LAB.EXAMPLE"
const login = "alice@LAB.EXAMPLE"

func guid(n int) string { return fmt.Sprintf("01234567-89ab-cdef-0123-%012d", n) }
func dn(n int) string {
	return fmt.Sprintf("<GUID=%s>;<SID=S-1-5-21-10-20-30-%d>;CN=Entry%d,DC=lab,DC=example", guid(n), n, n)
}
func group(n int, parents ...string) *ldap.Entry {
	return ldap.NewEntry(dn(n), map[string][]string{"objectClass": {"top", "group"}, "memberOf": parents})
}
func alice(parents ...string) *ldap.Entry {
	return ldap.NewEntry(dn(1000), map[string][]string{
		"objectClass": {"top", "person", "user"}, "sAMAccountName": {"alice"}, "memberOf": parents,
		"userAccountControl": {"512"}, "msDS-User-Account-Control-Computed": {"0"},
		"primaryGroupID": {"513"}, "accountExpires": {"9223372036854775807"}, "whenCreated": {"20250101000000.0Z"},
	})
}
func result(entries ...*ldap.Entry) *ldap.SearchResult {
	return &ldap.SearchResult{Entries: entries, Controls: []ldap.Control{ldap.NewControlPaging(500)}}
}
func source() *Source {
	return &Source{base: "DC=lab,DC=example", realm: realm, groups: map[string]bool{guid(1): false, guid(2): true}}
}

func (s *Source) read(ctx context.Context, search func(*ldap.SearchRequest) (*ldap.SearchResult, error)) (map[string]Grant, error) {
	g, err := readGraph(ctx, s.base, search)
	if err != nil {
		return nil, err
	}
	return g.resolve(s.realm, s.groups, time.Now())
}

func TestGroupPaths(t *testing.T) {
	for _, tc := range []struct {
		name            string
		person          *ldap.Entry
		groups          []*ldap.Entry
		allow, operator bool
	}{
		{"nested and renamed", alice(strings.Replace(dn(3), "Entry3", "Renamed", 1)), []*ldap.Entry{group(3, dn(1))}, true, false},
		{"upgrade through cycle", alice(dn(1), dn(3)), []*ldap.Entry{group(3, dn(4)), group(4, dn(3), dn(2))}, true, true},
		{"unconnected cycle", alice(dn(3)), []*ldap.Entry{group(3, dn(4)), group(4, dn(3))}, false, false},
		{"primary", alice(), []*ldap.Entry{group(513, dn(2))}, true, true},
		{"no path", alice(dn(5)), nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := result(group(1), group(2))
			first.Controls[0].(*ldap.ControlPaging).SetCookie([]byte("next"))
			calls := 0
			grants, err := source().read(context.Background(), func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				if calls == 1 {
					return first, nil
				}
				if string(ldap.FindControl(req.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging).Cookie) != "next" {
					t.Fatal("missing cursor")
				}
				return result(append(tc.groups, tc.person)...), nil
			})
			grant, ok := grants[login]
			if err != nil || calls != 2 || ok != tc.allow || grant.Operator != tc.operator || ok && grant.ID != guid(1000) {
				t.Fatal(grants, err)
			}
		})
	}
}
func TestUnavailableUsers(t *testing.T) {
	for k, v := range map[string]string{"userAccountControl": "514", "msDS-User-Account-Control-Computed": "16", "accountExpires": "133485408000000000"} {
		u := alice(dn(2))
		for _, a := range u.Attributes {
			if a.Name == k {
				a.Values[0] = v
			}
		}
		g := newGraph()
		for _, entry := range []*ldap.Entry{u, group(1), group(2)} {
			if err := g.add(entry); err != nil {
				t.Fatal(err)
			}
		}
		grants, err := g.resolve(realm, source().groups, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		if err != nil || len(grants) != 0 {
			t.Fatal(k, err, grants)
		}
	}
}
func TestIncompleteSearch(t *testing.T) {
	partial := alice(dn(1))
	partial.Attributes = append(partial.Attributes, &ldap.EntryAttribute{Name: "memberOf;range=0-1499"})
	replacement := group(20)
	replacement.DN = strings.Replace(replacement.DN, "Entry20", "Entry2", 1)
	for _, res := range []*ldap.SearchResult{
		result(group(1), replacement, alice(dn(20))), result(group(1), group(2), partial),
		result(group(1), group(2), alice("CN=unqualified")), result(group(1), group(2), group(2)),
		{Entries: []*ldap.Entry{group(1), group(2), alice(dn(1))}},
		{Referrals: []string{"ldap://other.invalid"}},
	} {
		got, err := source().read(context.Background(), func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return res, nil })
		if err == nil || got != nil {
			t.Fatal("accepted incomplete response")
		}
	}
	page := result(group(1), group(2), alice(dn(2)))
	page.Controls[0].(*ldap.ControlPaging).SetCookie([]byte("next"))
	calls := 0
	got, err := source().read(context.Background(), func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		calls++
		if calls == 1 {
			return page, nil
		}
		return nil, errors.New("size limit")
	})
	if err == nil || got != nil || calls != 2 {
		t.Fatal("partial page published")
	}
}

func TestReaderConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reader")
	if err := os.WriteFile(path, []byte("pass\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if p, err := password(path); err != nil || p != "pass" {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := password(path); err == nil {
		t.Fatal("public secret")
	}
	c := config{Server: "dc.lab.example:636", Reader: "reader@lab.example", PasswordFile: path, Interval: "1m", View: []string{guid(1)}}
	for _, change := range []func(*config){
		func(c *config) { c.Server = "dc.other.example:636" }, func(c *config) { c.Server = "ldap://dc.lab.example:389" },
		func(c *config) { c.Interval = "0s" }, func(c *config) { c.View = nil }, func(c *config) { c.Control = []string{guid(2)} },
		func(c *config) { c.View = []string{guid(1), strings.ToUpper(guid(1))} }, func(c *config) { c.View = []string{"Viewers"} },
		func(c *config) { c.Reader = "a@other.example" },
	} {
		temp := c
		change(&temp)
		if _, err := temp.source(realm, false); err == nil || strings.Contains(err.Error(), "CA") {
			t.Fatal("validation missed", temp, err)
		}
	}
}
