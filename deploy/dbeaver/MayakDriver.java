import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.sql.*;
import java.util.*;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import javax.sql.rowset.*;

// Generic JDBC driver for the private DBeaver desktop. Metadata requests go
// back through the same authenticated gateway as the operator's statements.
public final class MayakDriver implements Driver {
    private static final Pattern LOCAL = Pattern.compile(
        "jdbc:(postgresql|mysql)://127\\.0\\.0\\.1:([0-9]{1,5})/([^/?#]+)(?:\\?[^#]*)?");
    private static final int PAGE = 256, MAX_ROWS = 32768, MAX_CHARS = 8 * 1024 * 1024;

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
        boolean pg = url.startsWith("jdbc:postgresql:");
        Driver driver;
        try {
            driver = (Driver)Class.forName(pg ? "org.postgresql.Driver" : "com.mysql.cj.jdbc.Driver")
                .getConstructor().newInstance();
        } catch (ReflectiveOperationException e) {
            throw new SQLException("Mayak JDBC initialization failed", e);
        }
        Properties props = new Properties();
        if (info != null) props.putAll(info);
        if (!pg) props.setProperty("useLocalSessionState", "true");
        Connection raw = driver.connect(url, props);
        if (raw == null) throw new SQLException("Driver rejected URL");
        return decorate(raw, url, props.getProperty("user", "mayak"));
    }

    static Connection decorate(Connection raw, String url, String user) throws SQLException {
        var match = LOCAL.matcher(url);
        if (!match.matches()) throw new SQLException("Invalid gateway URL");
        boolean pg = match.group(1).equals("postgresql");
        String db = match.group(3);
        int isolation = pg ? Connection.TRANSACTION_READ_COMMITTED : Connection.TRANSACTION_REPEATABLE_READ;
        return wrap(Connection.class, (conn, method, args) -> switch (method.getName()) {
            case "getCatalog" -> db;
            case "getSchema" -> currentSchema(raw, pg);
            case "getTransactionIsolation" -> isolation;
            case "setCatalog", "setSchema", "setTransactionIsolation" -> {
                Object current = switch (method.getName()) {
                    case "setCatalog" -> db;
                    case "setSchema" -> currentSchema(raw, pg);
                    default -> isolation;
                };
                if (!Objects.equals(args[0], current)) throw new SQLFeatureNotSupportedException();
                yield null;
            }
            case "getMetaData" -> wrap(DatabaseMetaData.class, (meta, m, a) -> switch (m.getName()) {
                case "getConnection" -> conn;
                case "getURL" -> url;
                case "getUserName" -> user;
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
                    if (type == ResultSet.class) yield catalog(raw, m.getName(), a, db, pg);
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

    // JDBC patterns are not SQL or regular expressions. Match Unicode code
    // points, allowing backslash-escaped literals and no recursive backtracking.
    private record Filter(String exact, int[] pattern) {
        private static final int MANY = -1, ONE = -2;

        static Filter of(String name, boolean like) throws SQLException {
            if (name == null) return new Filter(null, null);
            if (name.length() > 1024) throw new SQLDataException("Metadata filter too long");
            if (!like) return new Filter(name, null);
            int[] chars = name.codePoints().toArray();
            int n = 0;
            boolean wild = false;
            for (int i = 0; i < chars.length; i++) {
                int c = chars[i];
                if (c == '\\' && i + 1 < chars.length) c = chars[++i];
                else if (c == '%') {
                    if (n > 0 && chars[n-1] == MANY) continue;
                    c = MANY;
                    wild = true;
                } else if (c == '_') {
                    c = ONE;
                    wild = true;
                }
                chars[n++] = c;
            }
            return wild ? new Filter(null, Arrays.copyOf(chars, n)) : new Filter(new String(chars, 0, n), null);
        }

        boolean matches(String name) {
            if (pattern == null) return exact == null || exact.equals(name);
            if (name == null) return false;
            int p = 0, i = 0, many = -1, retry = 0;
            while (i < name.length()) {
                int c = name.codePointAt(i);
                if (p < pattern.length && (pattern[p] == c || pattern[p] == ONE)) {
                    p++;
                    i += Character.charCount(c);
                } else if (p < pattern.length && pattern[p] == MANY) {
                    many = p++;
                    retry = i;
                } else if (many >= 0) {
                    p = many + 1;
                    retry += Character.charCount(name.codePointAt(retry));
                    i = retry;
                } else return false;
            }
            while (p < pattern.length && pattern[p] == MANY) p++;
            return p == pattern.length;
        }

        String wire() throws SQLException {
            if (exact == null || exact.isEmpty()) return "-";
            byte[] bytes = exact.getBytes(StandardCharsets.UTF_8);
            if (bytes.length > 256 || exact.indexOf(0) >= 0)
                throw new SQLDataException("Invalid gateway metadata identifier");
            return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        }
    }

    private static final Filter ALL = new Filter(null, null);

    @FunctionalInterface
    private interface Sink { void accept(String[] row) throws SQLException; }

    private static ResultSet query(Statement stmt, String request, boolean pg) throws SQLException {
        if (pg) return stmt.executeQuery(request);
        // Connector/J rejects unrecognized command verbs in executeQuery
        // before sending anything. execute inspects the actual server reply.
        if (!stmt.execute(request)) throw new SQLDataException("Missing metadata result");
        return stmt.getResultSet();
    }

    private static void read(Connection raw, boolean pg, String kind, int width, Filter schema, Filter table, Sink sink)
            throws SQLException {
        String prefix = "MAYAK META v1 " + kind + " " + schema.wire() + " " + table.wire() + " ";
        int remaining = MAX_CHARS;
        for (int offset = 0; ; offset += PAGE) {
            int count = 0;
            try (Statement stmt = raw.createStatement(); ResultSet rs = query(stmt, prefix + offset, pg)) {
                if (rs.getMetaData().getColumnCount() != width) throw new SQLDataException("Invalid metadata shape");
                while (rs.next()) {
                    if (++count > PAGE || offset + count > MAX_ROWS)
                        throw new SQLDataException("Metadata limit exceeded. Narrow the filter.");
                    String[] row = new String[width];
                    for (int i = 0; i < width; i++) {
                        row[i] = rs.getString(i+1);
                        if (row[i] != null && (remaining -= row[i].length()) < 0)
                            throw new SQLDataException("Metadata size limit exceeded. Narrow the filter.");
                    }
                    sink.accept(row);
                }
            }
            if (count < PAGE) return;
        }
    }

    private static String currentSchema(Connection raw, boolean pg) throws SQLException {
        List<String> result = new ArrayList<>(1);
        read(raw, pg, "current", 1, ALL, ALL, row -> {
            if (!result.isEmpty()) throw new SQLDataException("Duplicate current schema");
            result.add(row[0]);
        });
        return result.isEmpty() ? null : result.get(0);
    }

    private static ResultSet catalog(Connection raw, String method, Object[] args, String db, boolean pg)
            throws SQLException {
        CachedRowSet rows = empty(method);
        if (args != null && args[0] != null && !db.equals(args[0])) return rows;
        boolean cross = method.equals("getCrossReference");
        if (cross && args[3] != null && !db.equals(args[3])) return rows;
        boolean like = method.equals("getSchemas") || method.equals("getTables") || method.equals("getColumns");
        Filter schema = args == null ? ALL : Filter.of((String)args[1], like);
        // The generic navigator passes the single character "%" for a
        // schema-wide refresh of indexes and keys. Other names (including
        // underscores and embedded percent signs) remain literal here.
        boolean bulk = args != null && args.length >= 3 && !cross && "%".equals(args[2]);
        Filter table = args == null || args.length < 3 || bulk ? ALL : Filter.of((String)args[2], like);
        List<Object[]> data = new ArrayList<>();
        switch (method) {
            case "getCatalogs" -> data.add(new Object[]{db});
            case "getTableTypes" -> {
                if (pg) data.add(new Object[]{"MATERIALIZED VIEW"});
                data.add(new Object[]{"TABLE"});
                data.add(new Object[]{"VIEW"});
            }
            case "getTypeInfo" -> typeInfo(data, pg);
            case "getSchemas" -> {
                read(raw, pg, "schemas", 1, ALL, ALL, r -> {
                    if (schema.matches(r[0])) data.add(new Object[]{r[0], db});
                });
                order(data, 0);
            }
            case "getTables" -> {
                List<String> types = args[3] == null ? null : Arrays.asList((String[])args[3]);
                read(raw, pg, "tables", 4, schema, table, r -> {
                    if (!schema.matches(r[0]) || !table.matches(r[1])) return;
                    String kind = switch (r[2]) {
                        case "table" -> "TABLE";
                        case "view" -> "VIEW";
                        case "materialized" -> "MATERIALIZED VIEW";
                        default -> throw new SQLDataException("Invalid table kind");
                    };
                    if (types == null || types.contains(kind)) data.add(new Object[]{db, r[0], r[1], kind, r[3]});
                });
                order(data, 3, 1, 2);
            }
            case "getColumns" -> {
                Filter column = Filter.of((String)args[3], true);
                read(raw, pg, "columns", 14, schema, table, r -> {
                    if (!schema.matches(r[0]) || !table.matches(r[1]) || !column.matches(r[2])) return;
                    String nullable = yesNo(r[8]);
                    int flag = switch (nullable) {
                        case "YES" -> DatabaseMetaData.columnNullable;
                        case "NO" -> DatabaseMetaData.columnNoNulls;
                        default -> DatabaseMetaData.columnNullableUnknown;
                    };
                    data.add(new Object[]{db, r[0], r[1], r[2], jdbcType(r[4], pg), r[4], number(r[5]), null,
                        number(r[6]), number(r[7]), flag, r[10], r[9], null, null, number(r[13]), number(r[3]),
                        nullable, null, null, null, null, yesNo(r[11]), yesNo(r[12])});
                });
                order(data, 1, 2, 16);
            }
            case "getIndexInfo" -> {
                boolean uniqueOnly = (boolean)args[3];
                read(raw, pg, "indexes", 8, schema, table, r -> {
                    if (!schema.matches(r[0]) || !table.matches(r[1])) return;
                    boolean unique = bit(r[3]);
                    if (!uniqueOnly || unique)
                        data.add(new Object[]{db, r[0], r[1], !unique, null, r[2], DatabaseMetaData.tableIndexOther,
                            small(r[4]), r[5], r[6], null, null, r[7]});
                });
                order(data, 1, 2, 3, 6, 5, 7);
            }
            case "getPrimaryKeys" -> {
                read(raw, pg, "primary", 5, schema, table, r -> {
                    if (schema.matches(r[0]) && table.matches(r[1]))
                        data.add(new Object[]{db, r[0], r[1], r[2], small(r[3]), r[4]});
                });
                order(data, 1, 2, 3);
            }
            case "getImportedKeys", "getExportedKeys", "getCrossReference" -> {
                boolean imported = method.equals("getImportedKeys");
                Filter childSchema = cross ? Filter.of((String)args[4], false) : ALL;
                Filter childTable = cross ? Filter.of((String)args[5], false) : ALL;
                read(raw, pg, imported ? "imported" : "exported", 12, schema, table, r -> {
                    int target = imported ? 3 : 0;
                    if (!schema.matches(r[target]) || !table.matches(r[target+1])
                            || !childSchema.matches(r[3]) || !childTable.matches(r[4])) return;
                    data.add(new Object[]{db, r[0], r[1], r[2], db, r[3], r[4], r[5], small(r[6]),
                        small(r[7]), small(r[8]), r[9], r[10], small(r[11])});
                });
                if (imported) order(data, 1, 2, 5, 6, 11, 8);
                else order(data, 5, 6, 1, 2, 11, 8);
            }
        }
        for (Object[] row : data) add(rows, row);
        rows.beforeFirst();
        return rows;
    }

    private static boolean bit(String value) throws SQLException {
        if ("0".equals(value)) return false;
        if ("1".equals(value)) return true;
        throw new SQLDataException("Invalid metadata flag");
    }

    private static String yesNo(String flag) throws SQLException {
        return flag == null ? "" : bit(flag) ? "YES" : "NO";
    }

    private static Integer number(String value) throws SQLException {
        if (value == null) return null;
        // A MySQL LONGTEXT octet limit may exceed JDBC's signed 32-bit field.
        try { return Math.toIntExact(Math.min(Integer.MAX_VALUE, Long.parseLong(value))); }
        catch (NumberFormatException | ArithmeticException e) { throw new SQLDataException("Invalid metadata number"); }
    }

    private static short small(String value) throws SQLException {
        try { return Short.parseShort(value); }
        catch (NumberFormatException e) { throw new SQLDataException("Invalid metadata number"); }
    }

    private static void order(List<Object[]> data, int... fields) {
        data.sort((a, b) -> {
            for (int i : fields) {
                int cmp;
                if (a[i] instanceof Number x && b[i] instanceof Number y)
                    cmp = Long.compare(x.longValue(), y.longValue());
                else cmp = Objects.toString(a[i], "").compareTo(Objects.toString(b[i], ""));
                if (cmp != 0) return cmp;
            }
            return 0;
        });
    }

    private static int jdbcType(String type, boolean pg) throws SQLException {
        if (type == null) throw new SQLDataException("Missing column type");
        String name = type.toLowerCase(Locale.ROOT);
        if (pg && (name.startsWith("_") || name.endsWith("[]"))) return Types.ARRAY;
        if (name.endsWith(" unsigned")) name = name.substring(0, name.length() - 9);
        return switch (name) {
            case "bool", "boolean" -> Types.BOOLEAN;
            case "bit", "varbit", "bit varying" -> Types.BIT;
            case "tinyint" -> Types.TINYINT;
            case "int2", "smallint", "smallserial" -> Types.SMALLINT;
            case "int4", "integer", "int", "mediumint", "serial" -> Types.INTEGER;
            case "int8", "bigint", "bigserial", "oid" -> Types.BIGINT;
            case "real", "float4" -> Types.REAL;
            case "float" -> Types.FLOAT;
            case "float8", "double", "double precision" -> Types.DOUBLE;
            case "numeric" -> Types.NUMERIC;
            case "decimal" -> Types.DECIMAL;
            case "bpchar", "char", "character" -> Types.CHAR;
            case "varchar", "character varying", "name", "tinytext" -> Types.VARCHAR;
            case "text" -> pg ? Types.VARCHAR : Types.LONGVARCHAR;
            case "mediumtext", "longtext" -> Types.LONGVARCHAR;
            case "binary", "bytea" -> Types.BINARY;
            case "varbinary", "tinyblob" -> Types.VARBINARY;
            case "blob", "mediumblob", "longblob" -> Types.LONGVARBINARY;
            case "date" -> Types.DATE;
            case "time", "time without time zone" -> Types.TIME;
            case "year" -> pg ? Types.OTHER : Types.DATE;
            case "timetz", "time with time zone" -> Types.TIME_WITH_TIMEZONE;
            case "timestamp", "datetime", "timestamp without time zone" -> Types.TIMESTAMP;
            case "timestamptz", "timestamp with time zone" -> Types.TIMESTAMP_WITH_TIMEZONE;
            case "xml" -> Types.SQLXML;
            case "enum", "set" -> pg ? Types.OTHER : Types.CHAR;
            default -> Types.OTHER;
        };
    }

    // Built-in scalar types. Column-specific precision, defaults and native
    // names come from the live catalog, including user-defined types.
    private static void typeInfo(List<Object[]> rows, boolean pg) throws SQLException {
        String names = pg
            ? "bool bit varbit int2 int4 int8 numeric float4 float8 bpchar varchar text name bytea date time timetz timestamp timestamptz uuid json jsonb xml inet interval oid"
            : "bit boolean tinyint smallint mediumint int bigint float double decimal char varchar tinytext text mediumtext longtext binary varbinary tinyblob blob mediumblob longblob date time datetime timestamp year enum set json";
        for (String name : names.split(" ")) {
            int jdbc = jdbcType(name, pg);
            boolean integral = switch (jdbc) {
                case Types.TINYINT, Types.SMALLINT, Types.INTEGER, Types.BIGINT -> true;
                default -> false;
            };
            boolean decimal = jdbc == Types.DECIMAL || jdbc == Types.NUMERIC;
            boolean floating = jdbc == Types.REAL || jdbc == Types.FLOAT || jdbc == Types.DOUBLE;
            boolean numeric = integral || decimal || floating;
            boolean sized = jdbc == Types.CHAR || jdbc == Types.VARCHAR || jdbc == Types.BINARY || jdbc == Types.VARBINARY;
            String quote = numeric || jdbc == Types.BOOLEAN ? null : "'";
            Integer precision = switch (name) {
                case "tinyint" -> 3;
                case "int2", "smallint" -> 5;
                case "mediumint" -> 7;
                case "int4", "int", "oid" -> 10;
                case "int8", "bigint" -> 19;
                case "float4", "float" -> 24;
                case "float8", "double" -> 53;
                case "numeric" -> 1000;
                case "decimal" -> 65;
                case "varchar" -> pg ? 10485760 : 65535;
                case "uuid" -> 36;
                default -> null;
            };
            String params = decimal ? "precision,scale" : sized ? "length" : null;
            rows.add(new Object[]{name, jdbc, precision, quote, quote, params,
                (short)DatabaseMetaData.typeNullable, pg && (jdbc == Types.CHAR || jdbc == Types.VARCHAR),
                (short)DatabaseMetaData.typeSearchable, numeric ? Boolean.FALSE : null, false, integral, name,
                (short)0, (short)(decimal ? (pg ? 1000 : 30) : 0), null, null, numeric ? (floating ? 2 : 10) : null});
        }
        order(rows, 1);
    }

    private static CachedRowSet empty(String method) throws SQLException {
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
        return rows;
    }

    private static void add(CachedRowSet rows, Object[] values) throws SQLException {
        rows.afterLast();
        rows.moveToInsertRow();
        for (int i = 1; i <= rows.getMetaData().getColumnCount(); i++) {
            Object value = i <= values.length ? values[i-1] : null;
            if (value == null) rows.updateNull(i);
            else rows.updateObject(i, value);
        }
        rows.insertRow();
        rows.moveToCurrentRow();
    }
}
