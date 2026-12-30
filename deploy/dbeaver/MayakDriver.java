import java.io.IOException;
import java.lang.reflect.*;
import java.nio.file.*;
import java.sql.*;
import java.util.*;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import javax.sql.rowset.*;

// Generic JDBC driver for the private DBeaver desktop. The catalog is the
// broker's per-session snapshot. Statements still run through the SQL gateway.
public final class MayakDriver implements Driver {
    private static final Pattern LOCAL = Pattern.compile(
        "jdbc:(postgresql|mysql)://127\\.0\\.0\\.1:([0-9]{1,5})/([^/?#]+)(?:\\?[^#]*)?");

    public boolean acceptsURL(String url) {
        if (url == null) return false;
        var match = LOCAL.matcher(url);
        if (!match.matches()) return false;
        int port = Integer.parseInt(match.group(2));
        return port > 0 && port <= 65535;
    }

    public DriverPropertyInfo[] getPropertyInfo(String url, Properties info) { return new DriverPropertyInfo[0]; }
    public int getMajorVersion() { return 1; }
    public int getMinorVersion() { return 0; }
    public boolean jdbcCompliant() { return false; }
    public Logger getParentLogger() { return Logger.getLogger("MayakDriver"); }

    private static <T> T wrap(Class<T> api, InvocationHandler handler) {
        return api.cast(Proxy.newProxyInstance(MayakDriver.class.getClassLoader(), new Class<?>[]{api},
            (self, method, args) -> switch (method.getName()) {
                case "toString" -> "Mayak " + api.getSimpleName();
                case "hashCode" -> System.identityHashCode(self);
                case "equals" -> self == args[0];
                case "isWrapperFor" -> ((Class<?>)args[0]).isInstance(self);
                case "unwrap" -> {
                    if (!((Class<?>)args[0]).isInstance(self)) throw new SQLFeatureNotSupportedException();
                    yield self;
                }
                default -> handler.invoke(self, method, args);
            }));
    }

    private static Object call(Object target, Method method, Object[] args) throws Throwable {
        try { return method.invoke(target, args); }
        catch (InvocationTargetException e) { throw e.getCause(); }
    }

    public Connection connect(String url, Properties info) throws SQLException {
        if (!acceptsURL(url)) return null;
        var match = LOCAL.matcher(url);
        if (!match.matches()) return null;
        boolean pg = match.group(1).equals("postgresql");
        List<String> lines;
        Driver driver;
        try {
            lines = Files.readAllLines(Path.of("/tmp/tables.tsv"));
            driver = (Driver)Class.forName(pg ? "org.postgresql.Driver" : "com.mysql.cj.jdbc.Driver")
                .getConstructor().newInstance();
        } catch (IOException | ReflectiveOperationException e) {
            throw new SQLException("Mayak JDBC initialization failed", e);
        }
        if (lines.isEmpty() || !lines.get(0).equals(match.group(3))) throw new SQLException("Invalid catalog");
        String db = lines.get(0);
        List<String[]> tables = new ArrayList<>();
        Set<String> schemas = new TreeSet<>();
        for (String line : lines.subList(1, lines.size())) {
            String[] row = line.split("\\t", -1);
            if (row.length != 3 || row[0].isEmpty() || row[1].isEmpty()) throw new SQLException("Invalid table");
            row[2] = switch (row[2]) {
                case "table" -> "TABLE";
                case "view" -> "VIEW";
                case "materialized" -> "MATERIALIZED VIEW";
                default -> throw new SQLException("Invalid table kind");
            };
            schemas.add(row[0]);
            tables.add(row);
        }
        String schema = pg && schemas.contains("public") ? "public" : null;
        int isolation = pg ? Connection.TRANSACTION_READ_COMMITTED : Connection.TRANSACTION_REPEATABLE_READ;
        Properties props = new Properties();
        if (info != null) props.putAll(info);
        if (!pg) props.setProperty("useLocalSessionState", "true");
        Connection raw = driver.connect(url, props);
        if (raw == null) throw new SQLException("Driver rejected URL");
        return wrap(Connection.class, (conn, method, args) -> switch (method.getName()) {
            case "getCatalog" -> db;
            case "getSchema" -> schema;
            case "getTransactionIsolation" -> isolation;
            case "setCatalog", "setSchema", "setTransactionIsolation" -> {
                Object current = switch (method.getName()) {
                    case "setCatalog" -> db;
                    case "setSchema" -> schema;
                    default -> isolation;
                };
                if (!Objects.equals(args[0], current)) throw new SQLFeatureNotSupportedException();
                yield null;
            }
            case "getMetaData" -> wrap(DatabaseMetaData.class, (meta, m, a) -> switch (m.getName()) {
                case "getConnection" -> conn;
                case "getURL" -> url;
                case "getUserName" -> props.getProperty("user", "mayak");
                case "getDatabaseProductName" -> pg ? "PostgreSQL" : "MySQL";
                case "getDriverName" -> "Mayak JDBC";
                case "getDriverVersion", "getDriverMajorVersion", "getDriverMinorVersion",
                     "getDatabaseProductVersion", "getDatabaseMajorVersion", "getDatabaseMinorVersion",
                     "getJDBCMajorVersion", "getJDBCMinorVersion" -> call(raw.getMetaData(), m, a);
                case "getIdentifierQuoteString" -> pg ? "\"" : "`";
                case "getSearchStringEscape" -> "\\";
                case "getCatalogSeparator" -> ".";
                case "getCatalogTerm" -> "database";
                case "getSchemaTerm" -> "schema";
                case "isCatalogAtStart", "supportsTransactions", "supportsMixedCaseQuotedIdentifiers" -> true;
                case "storesLowerCaseIdentifiers", "supportsSchemasInDataManipulation",
                     "supportsSchemasInTableDefinitions" -> pg;
                case "getDefaultTransactionIsolation" -> isolation;
                case "supportsTransactionIsolationLevel" -> a[0].equals(isolation);
                case "getRowIdLifetime" -> RowIdLifetime.ROWID_UNSUPPORTED;
                case "isReadOnly" -> raw.isReadOnly();
                default -> {
                    Class<?> type = m.getReturnType();
                    if (type == ResultSet.class) yield catalog(m.getName(), a, db, schemas, tables);
                    // Do not probe vendor system tables for SQL keywords,
                    // functions, size limits or unsupported capabilities.
                    if (type == String.class) yield "";
                    if (type == boolean.class) yield false;
                    if (type == int.class) yield 0;
                    if (type == long.class) yield 0L;
                    throw new SQLFeatureNotSupportedException();
                }
            });
            default -> call(raw, method, args);
        });
    }

    private static Pattern like(String filter) {
        if (filter == null) return Pattern.compile(".*");
        StringBuilder regex = new StringBuilder();
        for (int i = 0; i < filter.length(); i++) {
            char c = filter.charAt(i);
            if (c == '%') regex.append(".*");
            else if (c == '_') regex.append('.');
            else {
                if (c == '\\' && i + 1 < filter.length()) c = filter.charAt(++i);
                regex.append(Pattern.quote(String.valueOf(c)));
            }
        }
        return Pattern.compile(regex.toString());
    }

    private static ResultSet catalog(String method, Object[] a, String db, Set<String> schemas,
                                      List<String[]> tables) throws SQLException {
        String columns = switch (method) {
            case "getCatalogs" -> "TABLE_CAT";
            case "getSchemas" -> "TABLE_SCHEM TABLE_CATALOG";
            case "getTables" -> "TABLE_CAT TABLE_SCHEM TABLE_NAME TABLE_TYPE REMARKS TYPE_CAT TYPE_SCHEM TYPE_NAME SELF_REFERENCING_COL_NAME REF_GENERATION";
            case "getTableTypes" -> "TABLE_TYPE";
            case "getColumns" -> "TABLE_CAT TABLE_SCHEM TABLE_NAME COLUMN_NAME DATA_TYPE:i TYPE_NAME COLUMN_SIZE:i BUFFER_LENGTH:i DECIMAL_DIGITS:i NUM_PREC_RADIX:i NULLABLE:i REMARKS COLUMN_DEF SQL_DATA_TYPE:i SQL_DATETIME_SUB:i CHAR_OCTET_LENGTH:i ORDINAL_POSITION:i IS_NULLABLE SCOPE_CATALOG SCOPE_SCHEMA SCOPE_TABLE SOURCE_DATA_TYPE:s IS_AUTOINCREMENT IS_GENERATEDCOLUMN";
            case "getTypeInfo" -> "TYPE_NAME DATA_TYPE:i PRECISION:i LITERAL_PREFIX LITERAL_SUFFIX CREATE_PARAMS NULLABLE:s CASE_SENSITIVE:b SEARCHABLE:s UNSIGNED_ATTRIBUTE:b FIXED_PREC_SCALE:b AUTO_INCREMENT:b LOCAL_TYPE_NAME MINIMUM_SCALE:s MAXIMUM_SCALE:s SQL_DATA_TYPE:i SQL_DATETIME_SUB:i NUM_PREC_RADIX:i";
            case "getPrimaryKeys" -> "TABLE_CAT TABLE_SCHEM TABLE_NAME COLUMN_NAME KEY_SEQ:s PK_NAME";
            case "getImportedKeys", "getExportedKeys", "getCrossReference" -> "PKTABLE_CAT PKTABLE_SCHEM PKTABLE_NAME PKCOLUMN_NAME FKTABLE_CAT FKTABLE_SCHEM FKTABLE_NAME FKCOLUMN_NAME KEY_SEQ:s UPDATE_RULE:s DELETE_RULE:s FK_NAME PK_NAME DEFERRABILITY:s";
            case "getIndexInfo" -> "TABLE_CAT TABLE_SCHEM TABLE_NAME NON_UNIQUE:b INDEX_QUALIFIER INDEX_NAME TYPE:s ORDINAL_POSITION:s COLUMN_NAME ASC_OR_DESC CARDINALITY:l PAGES:l FILTER_CONDITION";
            case "getProcedures" -> "PROCEDURE_CAT PROCEDURE_SCHEM PROCEDURE_NAME RESERVED1 RESERVED2 RESERVED3 REMARKS PROCEDURE_TYPE:s SPECIFIC_NAME";
            case "getFunctions" -> "FUNCTION_CAT FUNCTION_SCHEM FUNCTION_NAME REMARKS FUNCTION_TYPE:s SPECIFIC_NAME";
            case "getTablePrivileges" -> "TABLE_CAT TABLE_SCHEM TABLE_NAME GRANTOR GRANTEE PRIVILEGE IS_GRANTABLE";
            case "getColumnPrivileges" -> "TABLE_CAT TABLE_SCHEM TABLE_NAME COLUMN_NAME GRANTOR GRANTEE PRIVILEGE IS_GRANTABLE";
            case "getUDTs" -> "TYPE_CAT TYPE_SCHEM TYPE_NAME CLASS_NAME DATA_TYPE:i REMARKS BASE_TYPE:s";
            default -> throw new SQLFeatureNotSupportedException(method);
        };
        CachedRowSet rows = RowSetProvider.newFactory().createCachedRowSet();
        RowSetMetaDataImpl meta = new RowSetMetaDataImpl();
        String[] labels = columns.split(" ");
        meta.setColumnCount(labels.length);
        for (int i = 1; i <= labels.length; i++) {
            String[] field = labels[i-1].split(":");
            int type = switch (field.length == 1 ? "" : field[1]) {
                case "i" -> Types.INTEGER;
                case "s" -> Types.SMALLINT;
                case "l" -> Types.BIGINT;
                case "b" -> Types.BOOLEAN;
                default -> Types.VARCHAR;
            };
            meta.setColumnName(i, field[0]);
            meta.setColumnLabel(i, field[0]);
            meta.setColumnType(i, type);
            meta.setColumnTypeName(i, JDBCType.valueOf(type).getName());
            meta.setNullable(i, ResultSetMetaData.columnNullable);
        }
        rows.setMetaData(meta);
        if (method.equals("getCatalogs")) add(rows, db);
        if (method.equals("getTableTypes")) {
            Set<String> types = new TreeSet<>();
            for (String[] t : tables) types.add(t[2]);
            for (String kind : types) add(rows, kind);
        }
        if (a == null || a[0] == null || db.equals(a[0])) {
            if (method.equals("getSchemas")) {
                Pattern filter = like(a == null ? null : (String)a[1]);
                for (String s : schemas) if (filter.matcher(s).matches()) add(rows, s, db);
            }
            if (method.equals("getTables")) {
                Pattern schema = like((String)a[1]), table = like((String)a[2]);
                List<String> types = a[3] == null ? null : Arrays.asList((String[])a[3]);
                for (String[] t : tables) {
                    if (schema.matcher(t[0]).matches() && table.matcher(t[1]).matches()
                            && (types == null || types.contains(t[2]))) add(rows, db, t[0], t[1], t[2]);
                }
            }
        }
        rows.beforeFirst();
        return rows;
    }

    private static void add(CachedRowSet rows, String... values) throws SQLException {
        rows.afterLast();
        rows.moveToInsertRow();
        for (int i = 1; i <= rows.getMetaData().getColumnCount(); i++) {
            if (i <= values.length) rows.updateString(i, values[i-1]);
            else rows.updateNull(i);
        }
        rows.insertRow();
        rows.moveToCurrentRow();
    }
}
