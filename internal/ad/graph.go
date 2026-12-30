package ad

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Grant is keyed by the exact Kerberos principal in the web service realm.
type Grant struct {
	ID               string
	Operator         bool
	Created, Expires time.Time
}

type person struct {
	grant      Grant
	parents    []string
	primarySID string
}

type graph struct {
	isGroup  map[string]bool
	names    map[string]string
	bySID    map[string]string
	children map[string][]string
	parents  map[string][]string
	users    map[string]person
}

func newGraph() *graph {
	return &graph{
		names: make(map[string]string), isGroup: make(map[string]bool), bySID: make(map[string]string),
		children: make(map[string][]string), parents: make(map[string][]string), users: make(map[string]person),
	}
}

var badEntry = errors.New("неполная или неоднозначная запись AD")
var sidPattern = regexp.MustCompile(`^S-1-[0-9]+(-[0-9]+)+$`)

func reference(dn string) (id, sid string, err error) {
	first, rest, ok := strings.Cut(dn, ">;")
	if !ok || !strings.HasPrefix(first, "<GUID=") {
		return "", "", badEntry
	}
	id = strings.ToLower(first[6:])
	second, _, ok := strings.Cut(rest, ">;")
	if !validID(id) || !ok || !strings.HasPrefix(second, "<SID=") || !sidPattern.MatchString(second[5:]) {
		return "", "", badEntry
	}
	return id, second[5:], nil
}

func (g *graph) add(entry *ldap.Entry) error {
	id, sid, err := reference(entry.DN)
	if _, duplicate := g.isGroup[id]; err != nil || duplicate {
		return badEntry
	}
	g.isGroup[id] = false
	for _, a := range entry.Attributes {
		if strings.HasPrefix(strings.ToLower(a.Name), "memberof;") {
			return errors.New("AD вернул часть значений memberOf")
		}
	}
	var parents []string
	for _, dn := range entry.GetEqualFoldAttributeValues("memberOf") {
		parent, _, err := reference(dn)
		if err != nil {
			return err
		}
		parents = append(parents, parent)
	}
	classes := entry.GetEqualFoldAttributeValues("objectClass")
	if slices.Contains(classes, "group") {
		if _, ok := g.bySID[sid]; ok {
			return badEntry
		}
		g.isGroup[id] = true
		g.names[id] = entry.GetEqualFoldAttributeValue("sAMAccountName")
		g.bySID[sid] = id
		g.parents[id] = parents
		for _, p := range parents {
			g.children[p] = append(g.children[p], id)
		}
		return nil
	}
	get := entry.GetEqualFoldAttributeValue
	name := get("sAMAccountName")
	if !slices.Contains(classes, "user") || name == "" {
		return badEntry
	}
	// Do not match escaped principal components or service principals.
	if strings.ContainsAny(name, "@/\\\x00") {
		return nil
	}
	if _, ok := g.users[name]; ok {
		return badEntry
	}
	flags, ferr := strconv.ParseUint(get("userAccountControl"), 10, 32)
	computed, cerr := strconv.ParseUint(get("msDS-User-Account-Control-Computed"), 10, 32)
	rid, rerr := strconv.ParseUint(get("primaryGroupID"), 10, 32)
	ticks, terr := strconv.ParseUint(get("accountExpires"), 10, 63)
	created, whenErr := time.Parse("20060102150405Z", get("whenCreated"))
	if ferr != nil || cerr != nil || rerr != nil || terr != nil || whenErr != nil {
		return badEntry
	}
	// Disabled, locked, expired password or non-normal account.
	if (flags|computed)&(0x2|0x10|0x800000) != 0 || flags&0x200 == 0 {
		return nil
	}
	grant := Grant{ID: id, Created: created}
	if ticks != 0 && ticks != 0x7fffffffffffffff {
		grant.Expires = time.Unix(int64(ticks/10000000)-11644473600, 0)
	}
	// memberOf omits the primary group. Match the entire domain SID plus RID.
	primary := sid[:strings.LastIndexByte(sid, '-')+1] + strconv.FormatUint(rid, 10)
	g.users[name] = person{grant, parents, primary}
	return nil
}

func (g *graph) resolve(realm string, groups map[string]bool, now time.Time) (map[string]Grant, error) {
	// Start at each role's security groups and walk toward their children.
	// A second pass for control upgrades any paths already reached by view.
	roles := make(map[string]bool)
	for _, control := range []bool{false, true} {
		var queue []string
		for id, op := range groups {
			if !g.isGroup[id] {
				return nil, errors.New("не найдена настроенная группа безопасности AD")
			}
			if op == control {
				queue = append(queue, id)
			}
		}
		for len(queue) > 0 {
			id := queue[0]
			queue = queue[1:]
			if prev, ok := roles[id]; ok && prev == control {
				continue
			}
			roles[id] = control
			queue = append(queue, g.children[id]...)
		}
	}
	result := make(map[string]Grant)
	for name, u := range g.users {
		if !u.grant.Expires.IsZero() && !now.Before(u.grant.Expires) {
			continue
		}
		op, allowed := roles[g.bySID[u.primarySID]]
		for _, p := range u.parents {
			if inherited, ok := roles[p]; ok {
				op = op || inherited
				allowed = true
			}
		}
		if allowed {
			u.grant.Operator = op
			result[name+"@"+realm] = u.grant
		}
	}
	return result, nil
}
