import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.sql.*;
import java.util.*;

// Standalone test. Compile together with MayakDriver.java; no database,
// vendor JAR, network or credentials required.
public final class MayakDriverTest {
    private static void check(boolean ok) {
        if (!ok) throw new AssertionError();
    }

    private static String wire(String identifier) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(identifier.getBytes(StandardCharsets.UTF_8));
    }

    private static <T> T stub(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(MayakDriverTest.class.getClassLoader(), new Class<?>[]{type}, handler));
    }

    private record Page(String query, int width, String[][] data) {}

    // Both wire protocols return only strings and SQL NULL. Unexpected
    // statements, vendor metadata probes and leaked cursors fail the test.
    private static final class Gateway {
        final Queue<Page> pending = new ArrayDeque<>();
        int statements, cursors;
        boolean closed;

        void expect(String request, int width, String[]... data) {
            pending.add(new Page("MAYAK META v1 " + request, width, data));
        }

        Connection open(boolean pg) throws SQLException {
            Connection raw = stub(Connection.class, (conn, method, args) -> switch (method.getName()) {
                case "createStatement" -> statement(pg);
                case "close" -> { closed = true; yield null; }
                default -> throw new AssertionError(method);
            });
            return MayakDriver.decorate(raw, "jdbc:" + (pg ? "postgresql" : "mysql")
                + "://127.0.0.1:4625/lab?ssl=true", "operator");
        }

        Statement statement(boolean pg) {
            ResultSet[] mysql = new ResultSet[1];
            check(++statements == 1);
            return stub(Statement.class, (stmt, method, args) -> switch (method.getName()) {
                case "executeQuery", "execute" -> {
                    Page page = pending.remove();
                    if (!page.query.equals(args[0])) throw new AssertionError("Unexpected statement: " + args[0]);
                    if (!pg && page.query.startsWith("MAYAK META")) {
                        check(method.getName().equals("execute"));
                        mysql[0] = result(page);
                        yield true;
                    }
                    check(method.getName().equals("executeQuery"));
                    yield result(page);
                }
                case "getResultSet" -> mysql[0];
                case "close" -> { check(--statements == 0 && cursors == 0); yield null; }
                default -> throw new AssertionError(method);
            });
        }

        ResultSet result(Page page) {
            check(++cursors == 1);
            int[] index = {-1};
            return stub(ResultSet.class, (rs, method, args) -> switch (method.getName()) {
                case "getMetaData" -> stub(ResultSetMetaData.class, (meta, m, a) -> {
                    check(m.getName().equals("getColumnCount"));
                    return page.width;
                });
                case "next" -> ++index[0] < page.data.length;
                case "getString" -> page.data[index[0]][(int)args[0]-1];
                case "close" -> { check(--cursors == 0); yield null; }
                default -> throw new AssertionError(method);
            });
        }

        void verify() {
            check(pending.isEmpty() && cursors == 0 && statements == 0 && closed);
        }
    }

    private static void exercise(boolean pg) throws SQLException {
        Gateway g = new Gateway();
        String schema = pg ? "Учёт" : "lab";
        String table = "it_ems%";
        String request = wire(schema) + " " + wire(table) + " 0";
        try (Connection c = g.open(pg)) {
            DatabaseMetaData meta = c.getMetaData();
            check(meta.getConnection() == c && "lab".equals(c.getCatalog()));
            check("\\".equals(meta.getSearchStringEscape()));
            g.expect("current - - 0", 1, new String[]{schema});
            check(schema.equals(c.getSchema()));
            try (ResultSet rs = meta.getCatalogs()) {
                check(rs.next() && "lab".equals(rs.getString("TABLE_CAT")) && !rs.next());
            }
            try (ResultSet rs = meta.getTables("outside", null, "%", null)) { check(!rs.next()); }

            String[][] page = new String[256][1];
            for (int i = 0; i < page.length; i++) page[i][0] = "schema_" + i;
            g.expect("schemas - - 0", 1, page);
            g.expect("schemas - - 256", 1, new String[]{schema});
            try (ResultSet rs = meta.getSchemas("lab", schema)) {
                check(rs.next() && schema.equals(rs.getString(1)) && "lab".equals(rs.getString(2)) && !rs.next());
            }

            g.expect("tables " + request, 4, new String[]{schema, table, "table", null});
            try (ResultSet rs = meta.getTables(null, schema, "it\\_ems\\%", null)) {
                check(rs.next() && table.equals(rs.getString("TABLE_NAME")));
                check(rs.getString("REMARKS") == null && rs.wasNull() && !rs.next());
            }
            g.expect("tables - - 0", 4, new String[]{schema, "a😀[1]", "view", "вид"},
                new String[]{schema, "aX[1]", "table", null}, new String[]{schema, "aab[1]", "view", null},
                new String[]{schema, "aZ[1]", "materialized", null});
            try (ResultSet rs = meta.getTables(null, "%", "a_[1]", new String[]{"MATERIALIZED VIEW","VIEW"})) {
                check(rs.next() && "MATERIALIZED VIEW".equals(rs.getString("TABLE_TYPE")));
                check(rs.next() && "VIEW".equals(rs.getString("TABLE_TYPE")) && "вид".equals(rs.getString("REMARKS")));
                check(!rs.next());
            }

            String integer = pg ? "int4" : "int";
            g.expect("columns " + request, 14,
                new String[]{schema,table,"b_label","2","varchar","100",null,null,"1",null,"свойство","0","1","400"},
                new String[]{schema,table,"a_id","1",integer,"10","0","10","0","123",null,"1","0",null},
                new String[]{schema,table,"other","3","text",null,null,null,"1",null,null,"0","0",null});
            try (ResultSet rs = meta.getColumns("lab", schema, "it\\_ems\\%", "_\\_%")) {
                check(rs.getMetaData().getColumnCount() == 24);
                check(rs.getMetaData().getColumnType(5) == Types.INTEGER);
                check(rs.next() && "a_id".equals(rs.getString(4)) && rs.getInt("DATA_TYPE") == Types.INTEGER);
                check(rs.getObject("COLUMN_SIZE") instanceof Integer && "123".equals(rs.getString("COLUMN_DEF")));
                check(rs.getInt("NULLABLE") == DatabaseMetaData.columnNoNulls && "NO".equals(rs.getString("IS_NULLABLE")));
                check("YES".equals(rs.getString("IS_AUTOINCREMENT")) && integer.equals(rs.getString("TYPE_NAME")));
                check(rs.next() && rs.getInt("DATA_TYPE") == Types.VARCHAR && rs.getInt("CHAR_OCTET_LENGTH") == 400);
                check(rs.getInt("DECIMAL_DIGITS") == 0 && rs.wasNull() && rs.getString("COLUMN_DEF") == null);
                check("YES".equals(rs.getString("IS_GENERATEDCOLUMN")) && "свойство".equals(rs.getString("REMARKS")));
                check(!rs.next());
            }

            // DBeaver's generic navigator asks for all keys with a lone % on F5.
            g.expect("primary " + wire(schema) + " - 0", 5, new String[]{schema,table,"id","1","items_pk"});
            try (ResultSet rs = meta.getPrimaryKeys(null, schema, "%")) {
                check(rs.next() && table.equals(rs.getString("TABLE_NAME")) && !rs.next());
            }
            g.expect("primary " + request, 5, new String[]{schema,table,"id","1","items_pk"});
            try (ResultSet rs = meta.getPrimaryKeys(null, schema, table)) {
                check(rs.next() && "items_pk".equals(rs.getString("PK_NAME")) && rs.getShort("KEY_SEQ") == 1);
                check(rs.getObject("KEY_SEQ") instanceof Short && !rs.next());
            }
            g.expect("indexes " + request, 8, new String[]{schema,table,"idx","0","1","id","A",null},
                new String[]{schema,table,"uq","1","1","lower(name)","D","name IS NOT NULL"});
            try (ResultSet rs = meta.getIndexInfo("lab", schema, table, true, true)) {
                check(rs.next() && "uq".equals(rs.getString("INDEX_NAME")) && !rs.getBoolean("NON_UNIQUE"));
                check(rs.getObject(4) instanceof Boolean && rs.getString("COLUMN_NAME").equals("lower(name)"));
                check(rs.getLong("CARDINALITY") == 0 && rs.wasNull());
                check("D".equals(rs.getString("ASC_OR_DESC")) && "name IS NOT NULL".equals(rs.getString("FILTER_CONDITION")));
                check(!rs.next());
            }

            String parent = wire(schema) + " " + wire("parent") + " 0";
            String[] fk = {schema,"parent","id",schema,table,"parent_id","1","0","2","ref","parent_pk","7"};
            g.expect("imported " + request, 12, fk);
            try (ResultSet rs = meta.getImportedKeys(null, schema, table)) {
                check(rs.next() && "parent".equals(rs.getString("PKTABLE_NAME")) && table.equals(rs.getString("FKTABLE_NAME")));
                check(rs.getShort("UPDATE_RULE") == DatabaseMetaData.importedKeyCascade);
                check(rs.getShort("DELETE_RULE") == DatabaseMetaData.importedKeySetNull);
                check(rs.getShort("DEFERRABILITY") == DatabaseMetaData.importedKeyNotDeferrable && !rs.next());
            }
            g.expect("exported " + parent, 12, fk);
            try (ResultSet rs = meta.getExportedKeys(null, schema, "parent")) {
                check(rs.next() && "ref".equals(rs.getString("FK_NAME")) && !rs.next());
            }
            g.expect("exported " + parent, 12, fk,
                new String[]{schema,"parent","id",schema,"other","pid","1","0","2","ref2","parent_pk","7"});
            try (ResultSet rs = meta.getCrossReference("lab", schema, "parent", "lab", schema, table)) {
                check(rs.next() && "parent_pk".equals(rs.getString("PK_NAME")) && !rs.next());
            }
            try (ResultSet rs = meta.getTypeInfo()) {
                boolean found = false;
                int previous = Integer.MIN_VALUE;
                while (rs.next()) {
                    int type = rs.getInt("DATA_TYPE");
                    check(type >= previous);
                    previous = type;
                    if (integer.equals(rs.getString("TYPE_NAME"))) {
                        check(type == Types.INTEGER && rs.getInt("PRECISION") == 10);
                        found = true;
                    }
                }
                check(found);
            }

            // Invalid identifiers must never reach the gateway as an ordinary SQL request.
            try (ResultSet ignored = meta.getTables(null, null, "я".repeat(129), null)) {
                throw new AssertionError("Oversized UTF-8 identifier accepted");
            } catch (SQLDataException expected) { /* Rejected locally. */ }

            // No startup query, no cache, no accidental SQL for literal names.
            String literal = "t'; SELECT 1; --";
            g.expect("tables - " + wire(literal) + " 0", 4);
            try (ResultSet rs = meta.getTables(null, null, literal, null)) { check(!rs.next()); }
            g.expect("current - - 0", 1, new String[]{null});
            check(c.getSchema() == null);
            g.expect("columns " + request, 1);
            try (ResultSet ignored = meta.getColumns(null, schema, "it\\_ems\\%", "%")) {
                throw new AssertionError("Invalid metadata shape accepted");
            } catch (SQLDataException expected) { /* Resource counts checked below. */ }

            g.pending.add(new Page("SELECT 42", 1, new String[][]{{"42"}}));
            try (Statement stmt = c.createStatement(); ResultSet rs = stmt.executeQuery("SELECT 42")) {
                check(rs.next() && "42".equals(rs.getString(1)));
            }
        }
        g.verify();
    }

    public static void main(String[] args) throws SQLException {
        exercise(true);
        exercise(false);
        System.out.println("Mayak JDBC metadata OK (PostgreSQL and MySQL fixtures)");
    }
}
