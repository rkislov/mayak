package dbgate

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxRows = 500
	maxArgs = 128
)

var (
	errPolicy        = errors.New("запрос вне разрешённого подмножества SQL")
	errReadOnly      = errors.New("разрешено только чтение данных")
	errBeginRequired = errors.New("перед изменением данных выполните BEGIN")
	errParams        = errors.New("проверьте параметры запроса")
	errAlreadyInTx   = errors.New("транзакция уже начата")
	errNoTransaction = errors.New("нет открытой транзакции")
)

// IsDenied reports policy decisions separately from execution and transport errors.
func IsDenied(err error) bool {
	return errors.Is(err, errPolicy) || errors.Is(err, errReadOnly) || errors.Is(err, errBeginRequired) ||
		errors.Is(err, errAlreadyInTx) || errors.Is(err, errNoTransaction)
}

// Inspect uses the execution grammar independently of the caller's role.
// Only validated identifiers may appear in the template. Never quote any
// fragment of an unparsed request in the audit log.
func Inspect(protocol, sql string) (tag, object, masked string, ok bool) {
	a, masked, ok := Analyze(protocol, sql)
	return a.Operation, a.Object, masked, ok
}

// SQLAction separates the case-insensitive policy key from the identifiers
// used for catalog lookup. It never contains SQL literals or bind values.
type SQLAction struct {
	Operation string `json:"operation"`
	Object    string `json:"object,omitempty"`
	Schema    string `json:"schema,omitempty"`
	Name      string `json:"name,omitempty"`
	// Used to project privileges at capture time. Never saved as extra audit data.
	Read, Write []string `json:"-"`
	ambiguous   bool
}

func Analyze(protocol, sql string) (SQLAction, string, bool) {
	s, err := parseStatement(protocol, true, sql)
	if err != nil {
		sql = strings.TrimSpace(sql)
		i := 0
		for i < len(sql) && i <= 16 && (letter(sql[i]) || digit(sql[i])) {
			i++
		}
		tag := strings.ToUpper(sql[:i])
		switch tag {
		case "SELECT", "INSERT", "UPDATE", "DELETE", "SHOW", "BEGIN", "START", "COMMIT", "ROLLBACK",
			"SET", "USE", "CREATE", "ALTER", "DROP", "TRUNCATE", "GRANT", "REVOKE", "COPY", "WITH",
			"CALL", "EXECUTE", "PREPARE", "EXPLAIN", "LOAD", "REPLACE", "MERGE", "DESCRIBE", "PING", "RESET":
		default:
			tag = "UNKNOWN"
		}
		return SQLAction{Operation: tag}, tag + " [masked]", false
	}
	for i, t := range s.tokens {
		if literal(t) {
			s.tokens[i] = "?"
		}
	}
	return SQLAction{Operation: s.tag, Object: s.object, Schema: s.schema, Name: s.name, Read: s.read, Write: s.write, ambiguous: s.ambiguous}, strings.Join(s.tokens, " "), true
}

// Check validates the entire statement, including placeholders. Session.Query
// also enforces transaction state and checks the actual parameter values.
func Check(protocol string, control bool, sql string) error {
	_, err := parseStatement(protocol, control, sql)
	return err
}

type statement struct {
	tag, text, object, schema, name string
	tokens                          []string
	params                          int
	read, write                     []string
	ambiguous                       bool
}

func Writes(tag string) bool { return tag == "INSERT" || tag == "UPDATE" || tag == "DELETE" }

// CheckAccess is the gateway's privilege and transaction check after parsing.
// A prepared statement does not require BEGIN until actual execution.
func CheckAccess(tag string, control, inTx, prepare bool) error {
	if Writes(tag) && !control {
		return errReadOnly
	}
	if prepare {
		return nil
	}
	switch tag {
	case "BEGIN":
		if inTx {
			return errAlreadyInTx
		}
	case "COMMIT", "ROLLBACK":
		if !inTx {
			return errNoTransaction
		}
	default:
		if Writes(tag) && !inTx {
			return errBeginRequired
		}
	}
	return nil
}

// Both dialects accept only this small grammar. No comments, dollar-quoted
// strings, escapes, casts, session variables, subqueries or arbitrary calls.
// The parser never rewrites identifiers or values supplied by the user.
type parser struct {
	pg                   bool
	object, schema, name string
	tokens               []string
	params               int
	read, write          []string
	alias, ambiguous     bool
}

func parseStatement(protocol string, control bool, sql string) (statement, error) {
	var s statement
	if (protocol != "postgres" && protocol != "mysql") || len(sql) >= 64<<10 || !utf8.ValidString(sql) {
		return s, errPolicy
	}
	sql = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(sql), ";"))
	p := parser{pg: protocol == "postgres"}
	if !p.scan(sql) || len(p.tokens) == 0 {
		return s, errPolicy
	}
	s.text, s.tag, s.tokens = sql, strings.ToUpper(p.tokens[0]), p.tokens
	p.tokens = p.tokens[1:]
	var ok bool
	switch s.tag {
	case "SELECT":
		ok = p.selectList()
		if ok && p.take("FROM") {
			ok = p.table() && p.where(false)
			if ok && p.take("GROUP") {
				p.ambiguous = p.alias
				ok = p.take("BY") && p.list(p.column)
			}
			if ok && p.take("ORDER") {
				p.ambiguous = p.alias
				ok = p.take("BY") && p.list(p.orderColumn)
			}
		}
		if p.take("LIMIT") {
			n, err := strconv.ParseUint(p.peek(), 10, 32)
			if err != nil {
				return statement{}, errPolicy
			}
			if n > maxRows+1 {
				s.text = strings.TrimSuffix(sql, p.peek()) + strconv.Itoa(maxRows+1)
			}
			p.tokens = p.tokens[1:]
		} else {
			s.text += " LIMIT " + strconv.Itoa(maxRows+1)
		}
	case "INSERT":
		ok = p.take("INTO") && p.table() && p.take("(") && p.list(p.writeColumn) && p.take(")") &&
			p.take("VALUES") && p.list(func() bool { return p.take("(") && p.list(p.value) && p.take(")") })
	case "UPDATE":
		ok = p.table() && p.take("SET") && p.list(func() bool {
			return p.writeColumn() && p.take("=") && p.value()
		}) && p.where(true)
	case "DELETE":
		ok = p.take("FROM") && p.table() && p.where(true)
	case "BEGIN":
		p.take("TRANSACTION")
		ok = true
	case "START":
		s.tag, ok = "BEGIN", p.take("TRANSACTION")
	case "COMMIT", "ROLLBACK":
		ok = true
	case "SHOW":
		ok = p.pg && (p.take("SERVER_VERSION") || p.take("CLIENT_ENCODING") || p.take("TRANSACTION_READ_ONLY") ||
			p.take("STANDARD_CONFORMING_STRINGS")) || !p.pg && p.take("TABLES")
	}
	if !ok || len(p.tokens) != 0 {
		return statement{}, errPolicy
	}
	if err := CheckAccess(s.tag, control, false, true); err != nil {
		return statement{}, err
	}
	s.params, s.object, s.schema, s.name = p.params, p.object, p.schema, p.name
	s.read, s.write, s.ambiguous = p.read, p.write, p.ambiguous
	return s, nil
}

func (p *parser) peek() string {
	if len(p.tokens) == 0 {
		return ""
	}
	return p.tokens[0]
}

func (p *parser) take(want string) bool {
	if !strings.EqualFold(p.peek(), want) {
		return false
	}
	p.tokens = p.tokens[1:]
	return true
}

func (p *parser) list(item func() bool) bool {
	for {
		if !item() {
			return false
		}
		if !p.take(",") {
			return true
		}
	}
}

func (p *parser) identifier() bool {
	t := p.peek()
	if t == "" || (!letter(t[0]) && t[0] != '"' && t[0] != '`') {
		return false
	}
	p.tokens = p.tokens[1:]
	return true
}

func (p *parser) column() bool {
	name := p.peek()
	if !p.identifier() {
		return false
	}
	if p.take(".") {
		name = p.peek()
		if !p.identifier() {
			return false
		}
	}
	p.read = append(p.read, p.catalogName(name))
	return true
}

func (p *parser) writeColumn() bool {
	name := p.peek()
	if !p.identifier() {
		return false
	}
	p.write = append(p.write, p.catalogName(name))
	return true
}

func (p *parser) catalogName(token string) string {
	if p.pg && token[0] != '"' {
		return strings.ToLower(token)
	}
	return strings.Trim(token, "`\"")
}

func (p *parser) table() bool {
	name := p.peek()
	if !p.identifier() {
		return false
	}
	p.name = p.catalogName(name)
	p.object = p.name
	// MySQL's schema qualifier would change the selected database.
	if p.pg && p.take(".") {
		name = p.peek()
		if !p.identifier() {
			return false
		}
		p.schema, p.name = p.name, p.catalogName(name)
		p.object += "." + p.name
	}
	p.object = strings.ToLower(p.object)
	return true
}

func (p *parser) orderColumn() bool {
	if !p.column() {
		return false
	}
	if !p.take("ASC") {
		p.take("DESC")
	}
	return true
}

func literal(t string) bool {
	return t != "" && (digit(t[0]) || t[0] == '\'' || t[0] == '$' || t[0] == '?' || t[0] == '-' ||
		strings.EqualFold(t, "NULL") || strings.EqualFold(t, "TRUE") || strings.EqualFold(t, "FALSE"))
}

func (p *parser) value() bool {
	if literal(p.peek()) {
		p.tokens = p.tokens[1:]
		return true
	}
	return false
}

func (p *parser) selectList() bool {
	return p.list(func() bool {
		if p.take("*") {
			p.read = append(p.read, "*")
			return true
		}
		if len(p.tokens) >= 2 && p.tokens[1] == "(" {
			fn := strings.ToUpper(p.peek())
			p.tokens = p.tokens[2:]
			switch fn {
			case "COUNT":
				if !p.take("*") && !p.column() {
					return false
				}
			case "VERSION":
			case "CURRENT_DATABASE":
				if !p.pg {
					return false
				}
			case "DATABASE", "USER", "CURRENT_USER":
				if p.pg {
					return false
				}
			default:
				return false
			}
			if !p.take(")") {
				return false
			}
		} else if !p.value() && !p.column() {
			return false
		}
		if !p.take("AS") {
			return true
		}
		p.alias = true
		return p.identifier()
	})
}

func (p *parser) where(required bool) bool {
	if !p.take("WHERE") {
		return !required
	}
	for {
		if !p.column() {
			return false
		}
		if p.take("IS") {
			p.take("NOT")
			if !p.take("NULL") {
				return false
			}
		} else if !(p.take("=") || p.take("<>") || p.take("!=") || p.take("<") || p.take(">") ||
			p.take("<=") || p.take(">=") || p.take("LIKE")) || !p.value() {
			return false
		}
		if !p.take("AND") && !p.take("OR") {
			return true
		}
	}
}

func letter(b byte) bool {
	return b == '_' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func digit(b byte) bool { return b >= '0' && b <= '9' }

func (p *parser) scan(sql string) bool {
	for i := 0; i < len(sql); {
		start, b := i, sql[i]
		i++
		switch {
		case b == ' ' || b == '\t' || b == '\r' || b == '\n':
			continue
		case letter(b):
			for i < len(sql) && (letter(sql[i]) || digit(sql[i])) {
				i++
			}
		case b == '"' && p.pg || b == '`' && !p.pg:
			if i == len(sql) || !letter(sql[i]) {
				return false
			}
			for i < len(sql) && (letter(sql[i]) || digit(sql[i])) {
				i++
			}
			if i == len(sql) || sql[i] != b {
				return false
			}
			i++
		case b == '\'':
			for {
				if i == len(sql) || sql[i] < ' ' || sql[i] == '\\' {
					return false
				}
				i++
				if sql[i-1] == '\'' {
					if i == len(sql) || sql[i] != '\'' {
						break
					}
					i++
				}
			}
		case digit(b) || b == '-' && i < len(sql) && digit(sql[i]):
			for i < len(sql) && digit(sql[i]) {
				i++
			}
			if i+1 < len(sql) && sql[i] == '.' && digit(sql[i+1]) {
				i++
				for i < len(sql) && digit(sql[i]) {
					i++
				}
			}
		case b == '$' && p.pg:
			if i == len(sql) || sql[i] == '0' {
				return false
			}
			for i < len(sql) && digit(sql[i]) {
				i++
			}
			n, err := strconv.ParseUint(sql[start+1:i], 10, 16)
			if err != nil {
				return false
			}
			p.params = max(p.params, int(n))
		case b == '?' && !p.pg:
			p.params++
		case b == '!' || b == '<' || b == '>':
			if i < len(sql) && (sql[i] == '=' || b == '<' && sql[i] == '>') {
				i++
			}
		case strings.IndexByte("(),.*=", b) >= 0:
		default:
			return false
		}
		if p.params > maxArgs || len(p.tokens) >= 4096 {
			return false
		}
		p.tokens = append(p.tokens, sql[start:i])
	}
	return true
}
