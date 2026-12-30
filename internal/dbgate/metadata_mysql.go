package dbgate

// MySQL catalogs are databases. Never enumerate schemas outside the one
// selected in the publication. INFORMATION_SCHEMA can also expose objects
// with INSERT (or other non-SELECT) grants, so check readable columns.
func mysqlMetadata(kind string) string {
	switch kind {
	case "current", "schemas":
		return "SELECT DATABASE()"
	case "tables":
		return myMetadataSelected + `
SELECT t.TABLE_SCHEMA, t.TABLE_NAME, IF(t.TABLE_TYPE='VIEW','view','table'),
       NULLIF(t.TABLE_COMMENT,'')
FROM selected t
ORDER BY CAST(t.TABLE_NAME AS BINARY)`
	case "columns":
		return myMetadataSelected + `
SELECT c.TABLE_SCHEMA,c.TABLE_NAME,c.COLUMN_NAME,c.ORDINAL_POSITION,
       CASE WHEN c.DATA_TYPE IN ('tinyint','smallint','mediumint','int','bigint','decimal','float','double')
                 AND c.COLUMN_TYPE LIKE '% unsigned%' THEN CONCAT(c.DATA_TYPE,' unsigned')
            ELSE c.DATA_TYPE END,
       CASE WHEN c.DATA_TYPE='bigint' AND c.COLUMN_TYPE LIKE '% unsigned%' THEN 20
            ELSE COALESCE(c.NUMERIC_PRECISION,c.CHARACTER_MAXIMUM_LENGTH) END,
       COALESCE(c.NUMERIC_SCALE,c.DATETIME_PRECISION),
       CASE WHEN c.NUMERIC_PRECISION IS NOT NULL THEN IF(c.DATA_TYPE='bit',2,10) END,
       IF(c.IS_NULLABLE='YES','1','0'), c.COLUMN_DEFAULT, NULLIF(c.COLUMN_COMMENT,''),
       IF(c.EXTRA LIKE '%auto_increment%','1','0'),
       IF(c.EXTRA LIKE '%VIRTUAL GENERATED%' OR c.EXTRA LIKE '%STORED GENERATED%','1','0'),
       c.CHARACTER_OCTET_LENGTH
FROM selected t JOIN readable c USING (TABLE_SCHEMA,TABLE_NAME)
ORDER BY CAST(c.TABLE_NAME AS BINARY),c.ORDINAL_POSITION`
	case "indexes":
		return myMetadataKeys + `
SELECT i.TABLE_SCHEMA,i.TABLE_NAME,i.INDEX_NAME,IF(i.NON_UNIQUE=0,'1','0'),
       i.SEQ_IN_INDEX,COALESCE(i.COLUMN_NAME,i.EXPRESSION),i.COLLATION,NULL
FROM selected t JOIN information_schema.STATISTICS i USING (TABLE_SCHEMA,TABLE_NAME)
JOIN key_tables kt USING (TABLE_SCHEMA,TABLE_NAME)
ORDER BY CAST(i.TABLE_NAME AS BINARY),i.NON_UNIQUE,CAST(i.INDEX_NAME AS BINARY),i.SEQ_IN_INDEX`
	case "primary":
		return myMetadataKeys + `
SELECT k.TABLE_SCHEMA,k.TABLE_NAME,k.COLUMN_NAME,k.ORDINAL_POSITION,k.CONSTRAINT_NAME
FROM selected t JOIN information_schema.KEY_COLUMN_USAGE k USING (TABLE_SCHEMA,TABLE_NAME)
JOIN key_tables kt USING (TABLE_SCHEMA,TABLE_NAME)
WHERE k.CONSTRAINT_NAME='PRIMARY'
ORDER BY CAST(k.TABLE_NAME AS BINARY),k.ORDINAL_POSITION`
	case "imported":
		return myMetadataForeign + `
JOIN selected t ON t.TABLE_SCHEMA=k.TABLE_SCHEMA AND t.TABLE_NAME=k.TABLE_NAME
ORDER BY CAST(p.TABLE_NAME AS BINARY),CAST(c.TABLE_NAME AS BINARY),k.CONSTRAINT_NAME,k.ORDINAL_POSITION`
	case "exported":
		return myMetadataForeign + `
JOIN selected t ON t.TABLE_SCHEMA=p.TABLE_SCHEMA AND t.TABLE_NAME=p.TABLE_NAME
ORDER BY CAST(c.TABLE_NAME AS BINARY),CAST(p.TABLE_NAME AS BINARY),k.CONSTRAINT_NAME,k.ORDINAL_POSITION`
	default:
		return ""
	}
}

const myReadable = `TABLE_SCHEMA=DATABASE() AND FIND_IN_SET('select',PRIVILEGES)>0`

const myMetadataSelected = `WITH readable AS (
    SELECT * FROM information_schema.COLUMNS WHERE ` + myReadable + `
), filters AS (
    SELECT CAST(? AS BINARY) AS schema_filter, CAST(? AS BINARY) AS table_filter
), selected AS (
    SELECT t.TABLE_SCHEMA,t.TABLE_NAME,t.TABLE_TYPE,t.TABLE_COMMENT
    FROM information_schema.TABLES t CROSS JOIN filters f
    WHERE t.TABLE_SCHEMA=DATABASE() AND t.TABLE_TYPE IN ('BASE TABLE','VIEW')
      AND (f.schema_filter='' OR CAST(t.TABLE_SCHEMA AS BINARY)=f.schema_filter)
      AND (f.table_filter='' OR CAST(t.TABLE_NAME AS BINARY)=f.table_filter)
      AND EXISTS (SELECT 1 FROM readable r WHERE r.TABLE_SCHEMA=t.TABLE_SCHEMA AND r.TABLE_NAME=t.TABLE_NAME)
)`

// Filtering individual rows could turn a composite key into a different key.
// COLUMNS can omit inaccessible columns entirely. Also exclude explicit
// column-level SELECT grants, direct or via roles, even when every visible
// column is readable. This covers expression indexes without parsing them.
const myMetadataKeys = myMetadataSelected + `, key_tables AS (
    SELECT c.TABLE_SCHEMA,c.TABLE_NAME
    FROM information_schema.COLUMNS c
    WHERE c.TABLE_SCHEMA=DATABASE()
      AND NOT EXISTS (SELECT 1 FROM information_schema.COLUMN_PRIVILEGES g
                      WHERE g.TABLE_SCHEMA=DATABASE() AND g.TABLE_NAME=c.TABLE_NAME AND g.PRIVILEGE_TYPE='SELECT')
      AND NOT EXISTS (SELECT 1 FROM information_schema.ROLE_COLUMN_GRANTS g
                      WHERE g.TABLE_SCHEMA=DATABASE() AND g.TABLE_NAME=c.TABLE_NAME AND g.PRIVILEGE_TYPE='SELECT')
    GROUP BY c.TABLE_SCHEMA,c.TABLE_NAME
    HAVING COUNT(*)=SUM(FIND_IN_SET('select',c.PRIVILEGES)>0)
)`

// Require the entire key on both sides, including the unfiltered table.
const myMetadataForeign = myMetadataKeys + `
SELECT p.TABLE_SCHEMA,p.TABLE_NAME,k.REFERENCED_COLUMN_NAME,c.TABLE_SCHEMA,c.TABLE_NAME,k.COLUMN_NAME,
       k.ORDINAL_POSITION,
       CASE r.UPDATE_RULE WHEN 'CASCADE' THEN 0 WHEN 'RESTRICT' THEN 1 WHEN 'SET NULL' THEN 2
                          WHEN 'NO ACTION' THEN 3 WHEN 'SET DEFAULT' THEN 4 END,
       CASE r.DELETE_RULE WHEN 'CASCADE' THEN 0 WHEN 'RESTRICT' THEN 1 WHEN 'SET NULL' THEN 2
                          WHEN 'NO ACTION' THEN 3 WHEN 'SET DEFAULT' THEN 4 END,
       k.CONSTRAINT_NAME,r.UNIQUE_CONSTRAINT_NAME,7
FROM information_schema.KEY_COLUMN_USAGE k
JOIN information_schema.REFERENTIAL_CONSTRAINTS r
    ON r.CONSTRAINT_SCHEMA=k.CONSTRAINT_SCHEMA AND r.TABLE_NAME=k.TABLE_NAME AND r.CONSTRAINT_NAME=k.CONSTRAINT_NAME
JOIN key_tables c ON c.TABLE_SCHEMA=k.TABLE_SCHEMA AND c.TABLE_NAME=k.TABLE_NAME
JOIN key_tables p ON p.TABLE_SCHEMA=k.REFERENCED_TABLE_SCHEMA AND p.TABLE_NAME=k.REFERENCED_TABLE_NAME`
