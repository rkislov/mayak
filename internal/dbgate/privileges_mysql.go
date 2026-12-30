package dbgate

import (
	"context"
	"regexp"
	"strings"
)

// CURRENT_ROLE() is server output, not trusted SQL. Permit only complete,
// quoted account pairs in the grammar below. Never request another user's
// grants or activate a role. Unrecognized syntax invalidates the snapshot.
var mysqlRoleList = regexp.MustCompile(`^\x60[A-Za-z0-9._-]+\x60@\x60[A-Za-z0-9._%:-]+\x60(, *\x60[A-Za-z0-9._-]+\x60@\x60[A-Za-z0-9._%:-]+\x60)*$`)
var mysqlGrant = regexp.MustCompile(`^GRANT ([A-Z0-9_, ()\x60a-z.$-]+) ON (\*|\x60[0-9A-Za-z_$.-]+\x60)\.(\*|\x60[0-9A-Za-z_$.-]+\x60) TO \x60`)
var mysqlPrivilege = regexp.MustCompile(`^([A-Z0-9_ ]+?)(?: \((\x60[A-Za-z0-9_.$-]+\x60(?:, *\x60[A-Za-z0-9_.$-]+\x60)*)\))?(?:, *|$)`)

func (s *dbSession) mysqlPrivileges(ctx context.Context, p *Privileges) error {
	result, err := s.run(ctx, statement{tag: "SELECT", text: "SELECT DATABASE(),CURRENT_ROLE(),@@lower_case_table_names"}, nil, nil)
	if err != nil {
		return err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 3 {
		return errQuery
	}
	row := result.Rows[0]
	if row[0] == nil || row[1] == nil || row[2] == nil {
		return errQuery
	}
	p.foldTable = *row[2] != "0"
	query := "SHOW GRANTS FOR CURRENT_USER"
	if roles := *row[1]; roles != "NONE" {
		if len(roles) > 4096 || !mysqlRoleList.MatchString(roles) {
			return errQuery
		}
		query += " USING " + roles
	}
	grants, err := s.run(ctx, statement{tag: "SHOW", text: query}, nil, nil)
	if err != nil {
		return err
	}
	if grants.Truncated || len(grants.Rows) == 0 {
		return errQuery
	}
	for _, g := range grants.Rows {
		if len(g) != 1 || g[0] == nil || !p.applyMySQL(*row[0], *g[0]) {
			return errQuery
		}
	}
	return nil
}

// Parse only DML grants. Complex patterns, partial revocations and truncated
// responses must never be treated as positive evidence.
func (p *Privileges) applyMySQL(database, grant string) bool {
	if !strings.HasPrefix(grant, "GRANT ") {
		return false
	}
	if !strings.Contains(grant, " ON ") || strings.HasPrefix(grant, "GRANT PROXY ON ") ||
		strings.Contains(grant, " ON PROCEDURE ") || strings.Contains(grant, " ON FUNCTION ") {
		return true
	}
	m := mysqlGrant.FindStringSubmatch(grant)
	if m == nil {
		return false
	}
	schema, name := strings.Trim(m[2], "\x60"), strings.Trim(m[3], "\x60")
	if schema != "*" && schema != database && !(p.foldTable && strings.EqualFold(schema, database)) {
		if name == "*" && strings.Contains(schema, "_") {
			return false
		}
		return true
	}
	var r *relationRights
	if name != "*" {
		key := p.key("", name)
		if p.objects[key] == nil {
			p.objects[key] = &relationRights{columns: map[string]int{}}
		}
		r = p.objects[key]
	}
	for remaining := m[1]; remaining != ""; {
		part := mysqlPrivilege.FindStringSubmatch(remaining)
		if part == nil {
			return false
		}
		remaining = remaining[len(part[0]):]
		var bit int
		switch part[1] {
		case "SELECT":
			bit = readBit
		case "INSERT":
			bit = insertBit
		case "UPDATE":
			bit = updateBit
		case "DELETE":
			bit = deleteBit
		case "ALL PRIVILEGES":
			bit = readBit | insertBit | updateBit | deleteBit
		default:
			continue
		}
		if part[2] != "" {
			if r == nil {
				return false
			}
			for _, column := range strings.Split(part[2], ",") {
				r.columns[strings.ToLower(strings.Trim(column, " \x60"))] |= bit
			}
		} else if r == nil {
			p.general |= bit
		} else {
			r.table |= bit
		}
	}
	return true
}
