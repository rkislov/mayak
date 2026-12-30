package ad

import (
	"context"
	"crypto/tls"
	"errors"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Fetch returns only complete results. A single deadline includes connection,
// TLS verification, bind and every page, even if a server stops responding.
func (s *Source) Fetch(ctx context.Context) (map[string]Grant, error) {
	g, err := s.fetchGraph(ctx)
	if err != nil {
		return nil, err
	}
	return g.resolve(s.realm, s.groups, time.Now())
}

func (s *Source) fetchGraph(ctx context.Context) (*graph, error) {
	pw, err := password(s.passwordFile)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	dial := tls.Dialer{Config: s.tlsConfig}
	conn, err := dial.DialContext(ctx, "tcp", s.address)
	if err != nil {
		return nil, errors.New("не удалось установить проверенное соединение LDAPS")
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	client := ldap.NewConn(conn, true)
	client.SetTimeout(20 * time.Second)
	client.Start()
	defer client.Close()
	if err := client.Bind(s.reader, pw); err != nil {
		return nil, errors.New("ошибка входа учётной записи чтения AD")
	}
	return readGraph(ctx, s.base, client.Search)
}

// Search only domain security groups and people, in a single naming context.
// Extended DN flag 1 (BER SEQUENCE { INTEGER 1 }) gives string GUIDs and SIDs
// for the entries and their memberOf links, so renames cannot change edges.
const filter = "(|(&(objectClass=group)(groupType:1.2.840.113556.1.4.803:=2147483648))(&(objectCategory=person)(objectClass=user)))"

func readGraph(ctx context.Context, base string, search func(*ldap.SearchRequest) (*ldap.SearchResult, error)) (*graph, error) {
	page := ldap.NewControlPaging(500)
	req := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 20, false, filter,
		[]string{"objectClass", "memberOf", "sAMAccountName", "primaryGroupID", "userAccountControl", "msDS-User-Account-Control-Computed", "accountExpires", "whenCreated"},
		[]ldap.Control{ldap.NewControlString(ldap.ControlTypeMicrosoftDomainScope, true, ""), ldap.NewControlString(ldap.ControlTypeMicrosoftExtendedDN, true, "\x30\x03\x02\x01\x01"), page})
	g := newGraph()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		res, err := search(req)
		if err != nil || len(res.Referrals) != 0 {
			return nil, errors.New("неполный результат поиска AD")
		}
		for _, entry := range res.Entries {
			if err := g.add(entry); err != nil {
				return nil, err
			}
		}
		response, ok := ldap.FindControl(res.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if !ok {
			return nil, errors.New("контроллер не подтвердил постраничный поиск AD")
		}
		if len(response.Cookie) == 0 {
			break
		}
		page.SetCookie(response.Cookie)
	}
	return g, ctx.Err()
}
