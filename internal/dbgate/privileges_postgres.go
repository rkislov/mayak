package dbgate

import (
	"context"
	"encoding/json"
)

// All checks use the session's actual current_user, including inherited
// privileges. Expressions never leave PostgreSQL. Only a bare boolean or
// NULL is folded; any other expression is data/context dependent.
const pgRights = `WITH objects AS (
 SELECT c.oid, n.nspname, c.relname, c.relkind, c.relforcerowsecurity,
   pg_catalog.pg_table_is_visible(c.oid) AS visible,
   pg_catalog.has_schema_privilege(n.oid,'USAGE') AS usable,
   (pg_catalog.has_table_privilege(c.oid,'SELECT')::int +
    2*pg_catalog.has_table_privilege(c.oid,'INSERT')::int +
    4*pg_catalog.has_table_privilege(c.oid,'UPDATE')::int +
    8*pg_catalog.has_table_privilege(c.oid,'DELETE')::int) AS grants,
   CASE WHEN c.relkind='v' AND EXISTS (
       SELECT FROM pg_catalog.pg_rewrite rw
       JOIN pg_catalog.pg_depend dep ON dep.classid='pg_catalog.pg_rewrite'::regclass
         AND dep.objid=rw.oid AND dep.refclassid='pg_catalog.pg_class'::regclass
       JOIN pg_catalog.pg_class src ON src.oid=dep.refobjid
       WHERE rw.ev_class=c.oid AND src.oid<>c.oid AND (src.relrowsecurity OR src.relkind='v')
     ) THEN 'indirect'
     WHEN NOT c.relrowsecurity THEN 'off'
     WHEN pg_catalog.row_security_active(c.oid) THEN 'active'
     ELSE 'bypass' END AS rls
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE c.relkind IN ('r','p','f','v','m') AND n.nspname<>'information_schema' AND n.nspname !~ '^pg_'
 ORDER BY usable DESC, grants DESC, n.nspname,c.relname LIMIT 500
)
SELECT o.nspname, o.relname, pg_catalog.json_build_object(
 'kind',CASE o.relkind WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized' ELSE 'table' END,
 'visible',o.visible, 'usable',o.usable, 'table',o.grants, 'rls',o.rls,
 'forced',o.relforcerowsecurity, 'columns',cols.rights, 'all_read',coalesce(cols.all_read,false),
 'policies',CASE WHEN o.rls='active' THEN (
    SELECT pg_catalog.json_agg(pg_catalog.json_build_object(
      'name',p.polname,
      'command',CASE p.polcmd WHEN '*' THEN 'ALL' WHEN 'r' THEN 'SELECT'
                WHEN 'a' THEN 'INSERT' WHEN 'w' THEN 'UPDATE' WHEN 'd' THEN 'DELETE' END,
      'permissive',p.polpermissive,
      'using',CASE coalesce(pg_catalog.pg_get_expr(p.polqual,p.polrelid),'true')
              WHEN 'true' THEN 'true' WHEN 'false' THEN 'false' WHEN 'NULL::boolean' THEN 'false' ELSE 'row' END,
      'check',CASE coalesce(pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid),
                  pg_catalog.pg_get_expr(p.polqual,p.polrelid),'true')
              WHEN 'true' THEN 'true' WHEN 'false' THEN 'false' WHEN 'NULL::boolean' THEN 'false' ELSE 'row' END
    ) ORDER BY p.polname)
    FROM pg_catalog.pg_policy p WHERE p.polrelid=o.oid AND EXISTS (
      SELECT FROM pg_catalog.unnest(p.polroles) roles(id)
      WHERE CASE WHEN id=0 THEN true ELSE pg_catalog.pg_has_role(id,'USAGE') END)
 ) END)
FROM objects o
LEFT JOIN LATERAL (
 SELECT pg_catalog.json_object_agg(a.attname,
       pg_catalog.has_column_privilege(o.oid,a.attnum,'SELECT')::int +
     2*pg_catalog.has_column_privilege(o.oid,a.attnum,'INSERT')::int +
     4*pg_catalog.has_column_privilege(o.oid,a.attnum,'UPDATE')::int)
     FILTER (WHERE a.attacl IS NOT NULL) AS rights,
     pg_catalog.bool_and(a.attacl IS NOT NULL AND pg_catalog.has_column_privilege(o.oid,a.attnum,'SELECT')) AS all_read
 FROM pg_catalog.pg_attribute a WHERE a.attrelid=o.oid AND a.attnum>0 AND NOT a.attisdropped
) cols ON true`

func (s *dbSession) postgresPrivileges(ctx context.Context, p *Privileges) error {
	res, err := s.run(ctx, statement{tag: "SELECT", text: pgRights}, nil, nil)
	if err != nil {
		return err
	}
	// Every returned row is a complete object. Omitted rows stay unknown.
	for _, row := range res.Rows {
		if len(row) != 3 || row[0] == nil || row[1] == nil || row[2] == nil {
			continue
		}
		var v struct {
			Visible, Usable, Forced bool
			Table                   int
			RLS, Kind               string
			Columns                 map[string]int
			AllRead                 bool `json:"all_read"`
			Policies                []RowPolicy
		}
		if json.Unmarshal([]byte(*row[2]), &v) != nil || len(v.Policies) > 128 {
			continue
		}
		r := &relationRights{table: v.Table, noUsage: !v.Usable, rls: v.RLS, forced: v.Forced, policies: v.Policies, columns: v.Columns, allRead: v.AllRead}
		// Resolve the historical object even for roles which can read
		// only selected columns. Do not expand the portal's table list.
		for _, mask := range r.columns {
			if mask&readBit != 0 && v.Usable {
				r.relation = Table{Kind: v.Kind, Name: *row[1], Schema: *row[0]}
				break
			}
		}
		p.objects[p.key(*row[0], *row[1])] = r
		if v.Visible {
			p.objects[p.key("", *row[1])] = r
		}
	}
	return nil
}
