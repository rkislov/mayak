package dbgate

// The connection searches pg_catalog before public. Use the first usable
// application schema in that path, not pg_catalog, for the JDBC navigator.
// No object name from a client is interpolated into a catalog query.
func postgresMetadata(kind string) string {
	switch kind {
	case "current":
		return pgMetadataSchemas + `
SELECT (
    SELECT s.schema_name
    FROM pg_catalog.unnest(pg_catalog.current_schemas(false)) WITH ORDINALITY AS p(nsp, pos)
    JOIN schemas s ON s.schema_name = p.nsp::text
    ORDER BY p.pos
    LIMIT 1
)`
	case "schemas":
		return pgMetadataSchemas + `
SELECT schema_name FROM schemas
WHERE ($1::text = '' OR schema_name = $1::text) AND $2::text = ''
ORDER BY schema_name`
	case "tables":
		return pgMetadataSelected + `
SELECT schema_name, table_name,
       CASE relkind WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized' ELSE 'table' END,
       pg_catalog.obj_description(relid, 'pg_class')
FROM selected
ORDER BY schema_name, table_name`
	case "columns":
		return pgMetadataColumns
	case "indexes":
		return pgMetadataIndexes
	case "primary":
		return pgMetadataSelected + `
SELECT t.schema_name, t.table_name, a.attname, k.pos, pk.conname
FROM selected t
JOIN pg_catalog.pg_constraint pk ON pk.conrelid = t.relid AND pk.contype = 'p'
CROSS JOIN LATERAL pg_catalog.generate_subscripts(pk.conkey, 1) AS k(pos)
JOIN pg_catalog.pg_attribute a ON a.attrelid = t.relid AND a.attnum = pk.conkey[k.pos]
ORDER BY t.schema_name, t.table_name, k.pos`
	case "imported":
		return pgMetadataForeign + `
  AND ($1::text = '' OR child.schema_name = $1::text)
  AND ($2::text = '' OR child.table_name = $2::text)
ORDER BY parent.schema_name, parent.table_name, child.schema_name, child.table_name, fk.conname, k.pos`
	case "exported":
		return pgMetadataForeign + `
  AND ($1::text = '' OR parent.schema_name = $1::text)
  AND ($2::text = '' OR parent.table_name = $2::text)
ORDER BY child.schema_name, child.table_name, parent.schema_name, parent.table_name, fk.conname, k.pos`
	default:
		return ""
	}
}

// pg_catalog itself is broadly readable. Recheck both schema USAGE and
// relation SELECT on every request, including requests by exact name.
const pgMetadataSchemas = `WITH schemas AS (
    SELECT n.oid, n.nspname::text COLLATE "C" AS schema_name
    FROM pg_catalog.pg_namespace n
    WHERE n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'
      AND pg_catalog.has_schema_privilege(n.oid, 'USAGE')
)`

const pgMetadataObjects = pgMetadataSchemas + `, objects AS (
    SELECT r.oid AS relid, s.schema_name, r.relname::text COLLATE "C" AS table_name, r.relkind
    FROM pg_catalog.pg_class r
    JOIN schemas s ON s.oid = r.relnamespace
    WHERE r.relkind IN ('r','p','f','v','m')
      AND pg_catalog.has_table_privilege(r.oid, 'SELECT')
)`

const pgMetadataSelected = pgMetadataObjects + `, selected AS (
    SELECT * FROM objects
    WHERE ($1::text = '' OR schema_name = $1::text)
      AND ($2::text = '' OR table_name = $2::text)
)`

// Native names come from pg_type. Resolve a domain's base type only for
// sizes and precision. PostgreSQL 15+ stores numeric scale as a signed
// 11-bit field. DEFAULT and index expressions are deparsed, never evaluated.
const pgMetadataColumns = pgMetadataSelected + `, attrs AS (
    SELECT t.schema_name, t.table_name, t.relid, a.attnum, a.attname, ty.typname,
           a.attidentity, a.attgenerated, (a.attnotnull OR ty.typnotnull) AS required,
           CASE WHEN base.typnamespace = 'pg_catalog'::pg_catalog.regnamespace THEN base.typname END AS builtin,
           CASE WHEN ty.typtype = 'd' THEN ty.typtypmod ELSE a.atttypmod END AS tm,
           CASE WHEN a.attgenerated = '' THEN
               COALESCE(pg_catalog.pg_get_expr(d.adbin, d.adrelid),
                        CASE WHEN ty.typtype = 'd' THEN pg_catalog.pg_get_expr(ty.typdefaultbin, 0) END)
           END AS def
    FROM selected t
    JOIN pg_catalog.pg_attribute a ON a.attrelid = t.relid
    JOIN pg_catalog.pg_type ty ON ty.oid = a.atttypid
    JOIN pg_catalog.pg_type base ON base.oid = CASE WHEN ty.typtype = 'd' THEN ty.typbasetype ELSE ty.oid END
    LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
    WHERE a.attnum > 0 AND NOT a.attisdropped
)
SELECT schema_name, table_name, attname,
       pg_catalog.row_number() OVER (PARTITION BY relid ORDER BY attnum),
       typname,
       CASE
         WHEN builtin IN ('bool','char') THEN 1
         WHEN builtin = 'int2' THEN 5
         WHEN builtin IN ('int4','oid') THEN 10
         WHEN builtin = 'int8' THEN 19
         WHEN builtin = 'float4' THEN 8
         WHEN builtin = 'float8' THEN 17
         WHEN builtin = 'numeric' AND tm >= 4 THEN (tm - 4) >> 16
         WHEN builtin IN ('varchar','bpchar') AND tm >= 4 THEN tm - 4
         WHEN builtin IN ('bit','varbit') AND tm >= 0 THEN tm
         WHEN builtin = 'uuid' THEN 36
         WHEN builtin = 'date' THEN 13
         WHEN builtin = 'interval' THEN 49
         WHEN builtin IN ('time','timetz','timestamp','timestamptz') THEN
             CASE builtin WHEN 'time' THEN 8 WHEN 'timetz' THEN 14 WHEN 'timestamp' THEN 22 ELSE 28 END
             + CASE tm WHEN -1 THEN 7 WHEN 0 THEN 0 WHEN 1 THEN 3 ELSE tm + 1 END
       END,
       CASE
         WHEN builtin IN ('int2','int4','int8','oid') THEN 0
         WHEN builtin = 'numeric' AND tm >= 4 THEN ((tm - 4) & 1023) - ((tm - 4) & 1024)
         WHEN builtin IN ('time','timetz','timestamp','timestamptz') THEN COALESCE(NULLIF(tm,-1),6)
         WHEN builtin = 'interval' THEN COALESCE(NULLIF(tm & 65535,65535),6)
       END,
       CASE WHEN builtin IN ('int2','int4','int8','oid','numeric','float4','float8') THEN 10
            WHEN builtin IN ('bit','varbit') THEN 2 END,
       CASE WHEN required THEN '0' ELSE '1' END,
       def,
       pg_catalog.col_description(relid, attnum),
       CASE WHEN attidentity <> '' OR def LIKE 'nextval(%' THEN '1' ELSE '0' END,
       CASE WHEN attgenerated <> '' THEN '1' ELSE '0' END,
       CASE WHEN builtin IN ('varchar','bpchar','text') THEN
           CASE WHEN tm < 4 THEN 1073741824
                ELSE (tm - 4) * pg_catalog.pg_encoding_max_length(
                     pg_catalog.pg_char_to_encoding(pg_catalog.getdatabaseencoding())) END
       END
FROM attrs
ORDER BY schema_name, table_name, attnum`

// indkey/indoption are zero-based vectors. Only indnkeyatts participate in
// uniqueness and ordering. INCLUDE payload columns are not additional keys.
const pgMetadataIndexes = pgMetadataSelected + `
SELECT t.schema_name, t.table_name, idx.relname,
       CASE WHEN i.indisunique THEN '1' ELSE '0' END, k.pos,
       CASE WHEN i.indkey[k.pos-1] = 0 THEN pg_catalog.pg_get_indexdef(i.indexrelid, k.pos, false)
            ELSE a.attname::text END,
       CASE WHEN am.amname = 'btree' THEN
           CASE WHEN (i.indoption[k.pos-1] & 1) <> 0 THEN 'D' ELSE 'A' END
       END,
       pg_catalog.pg_get_expr(i.indpred, i.indrelid)
FROM selected t
JOIN pg_catalog.pg_index i ON i.indrelid = t.relid
JOIN pg_catalog.pg_class idx ON idx.oid = i.indexrelid
JOIN pg_catalog.pg_am am ON am.oid = idx.relam
CROSS JOIN LATERAL pg_catalog.generate_series(1, i.indnkeyatts::int) AS k(pos)
LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = t.relid AND a.attnum = i.indkey[k.pos-1]
WHERE i.indisvalid AND i.indislive
ORDER BY t.schema_name, t.table_name, i.indisunique DESC, idx.relname, k.pos`

// Joining both ends to objects prevents disclosure of keys on inaccessible
// relations. Pair conkey and confkey by position, even when the reference
// order differs from the unique index's own column order.
const pgMetadataForeign = pgMetadataObjects + `
SELECT parent.schema_name, parent.table_name, pa.attname,
       child.schema_name, child.table_name, ca.attname, k.pos,
       CASE fk.confupdtype WHEN 'c' THEN 0 WHEN 'r' THEN 1 WHEN 'n' THEN 2 WHEN 'a' THEN 3 WHEN 'd' THEN 4 END,
       CASE fk.confdeltype WHEN 'c' THEN 0 WHEN 'r' THEN 1 WHEN 'n' THEN 2 WHEN 'a' THEN 3 WHEN 'd' THEN 4 END,
       fk.conname, idx.relname,
       CASE WHEN NOT fk.condeferrable THEN 7 WHEN fk.condeferred THEN 5 ELSE 6 END
FROM pg_catalog.pg_constraint fk
JOIN objects child ON child.relid = fk.conrelid
JOIN objects parent ON parent.relid = fk.confrelid
JOIN pg_catalog.pg_class idx ON idx.oid = fk.conindid
CROSS JOIN LATERAL pg_catalog.generate_subscripts(fk.conkey, 1) AS k(pos)
JOIN pg_catalog.pg_attribute ca ON ca.attrelid = child.relid AND ca.attnum = fk.conkey[k.pos]
JOIN pg_catalog.pg_attribute pa ON pa.attrelid = parent.relid AND pa.attnum = fk.confkey[k.pos]
WHERE fk.contype = 'f'`
