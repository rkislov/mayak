package ad

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rkislov/mayak/internal/dbaudit"
	"github.com/rkislov/mayak/internal/dbgate"
)

type DBAdmission struct {
	Token    string         `json:"token,omitempty"`
	Database string         `json:"database"`
	Version  string         `json:"version,omitempty"`
	Control  bool           `json:"control"`
	Tables   []dbgate.Table `json:"tables,omitempty"`
	Host     string         `json:"host,omitempty"`
	Port     int            `json:"port,omitempty"`
	Username string         `json:"username,omitempty"`
	Code     string         `json:"code,omitempty"`
	Expires  *time.Time     `json:"expires,omitempty"`
}

// JDBC can open independent connections within one desktop. Neither a
// refusal nor an audit event may inherit another connection's transaction.
type dbChannel struct {
	privileges *dbgate.Privileges
	objects    map[string]dbgate.Table // immutable once this channel accepts SQL
	number     uint32
	elapsed    func() time.Duration // DBeaver recording timeline
	inTx       atomic.Bool
}

type dbSession struct {
	dbChannel
	manager      *Manager
	visitor      Visitor
	done         <-chan struct{}
	released     chan struct{}
	desktopDone  chan struct{}
	id, instance string
	control      bool
	ctx          context.Context
	cancel       context.CancelFunc
	listener     net.Listener
	mu           sync.Mutex
	conn         dbgate.Session
	query        sync.Mutex
	activity     sync.Mutex
	event        dbaudit.Event
	recordMu     sync.Mutex
	ended        bool
}

func (s *dbSession) grant() (publication, bool) {
	select {
	case <-s.done:
		return publication{}, false
	case <-s.ctx.Done():
		return publication{}, false
	default:
	}
	m := s.manager
	m.mu.RLock()
	defer m.mu.RUnlock()
	var p publication
	var control bool
	m.visit(s.visitor, func(k string, d Desktop, g Grant) {
		if isDB(d.Protocol) && cardID(k) == s.id {
			p = m.publications[k]
			control = d.Control && g.Operator
		}
	})
	return p, control
}

// Even a privilege increase requires a new admission. An existing transaction
// must never be continued with another identity or role.
func (s *dbSession) current() (publication, bool) {
	p, control := s.grant()
	return p, p.Instance != "" && p.Instance == s.instance && control == s.control
}

func (s *dbSession) client() string {
	return s.event.Client
}

// Reserve a slot against the current object ID and publication version, never
// a host, login or role received from the client.
func (b *Broker) reserveDB(v Visitor, id string, done <-chan struct{}, client string) (*dbSession, DBAdmission, error) {
	native := client == "native"
	b.mu.Lock()
	defer b.mu.Unlock()
	var empty DBAdmission
	if b.closed || done == nil || v.ObjectID == "" || b.Directory == nil || b.Directory.cat.Publisher == nil {
		return nil, empty, ErrHidden
	}
	if client == "dbeaver" {
		if b.Directory.cat.Publisher.DBeaver == nil || b.Directory.video == nil {
			return nil, empty, ErrHidden
		}
		active := 0
		for _, other := range b.db {
			if other.desktopDone != nil {
				active++
			}
		}
		if active >= 2 {
			return nil, empty, ErrCapacity
		}
	}
	s := &dbSession{manager: b.Directory, visitor: v, id: id, done: done, released: make(chan struct{})}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	p, control := s.grant()
	cfg := b.Directory.cat.Publisher.DB
	if p.Instance == "" || native && (cfg == nil || cfg.server == nil) {
		s.cancel()
		return nil, empty, ErrHidden
	}
	s.instance, s.control = p.Instance, control
	s.event = dbaudit.Event{
		Session: auditID(), Policy: "sql-2-" + sqlDigest([]any{b.Directory.cat.Publisher.Audit.Deny, control})[:16],
		Protocol: p.Protocol, User: v.Principal, Database: p.Database, Role: p.User, Client: client, Connection: id,
	}
	if len(b.db) >= 128 {
		s.cancel()
		return nil, empty, ErrCapacity
	}
	for _, old := range b.db {
		if old.visitor.ObjectID == v.ObjectID && old.id == id && old.client() == client && old.ctx.Err() == nil {
			s.cancel()
			return nil, empty, ErrCapacity
		}
	}
	key := rand.Text()
	a := DBAdmission{Database: p.Database, Control: s.control}
	if native {
		for _, port := range cfg.Ports {
			l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP(cfg.Bind), Port: port})
			if err != nil {
				continue
			}
			var uid [8]byte
			rand.Read(uid[:])
			expiry := time.Now().UTC().Add(2 * time.Minute)
			a.Username, a.Code = "mk"+hex.EncodeToString(uid[:]), rand.Text()
			a.Host, a.Port, a.Expires = cfg.Host, port, &expiry
			s.listener = l
			break
		}
		if s.listener == nil {
			s.cancel()
			return nil, empty, ErrCapacity
		}
	} else {
		a.Token = key
	}
	if b.db == nil {
		b.db = make(map[string]*dbSession)
	}
	if err := s.record(dbaudit.Event{Kind: "open", Status: "ok", Message: p.Name}); err != nil {
		if s.listener != nil {
			s.listener.Close()
		}
		s.cancel()
		return nil, empty, err
	}
	if client == "dbeaver" {
		s.desktopDone = make(chan struct{})
	}
	b.db[key] = s
	log.Printf("БД · допуск %s %s, пользователь %q, подключение %s, запись %t", p.Protocol, s.client(), v.Principal, id, s.control)
	b.dbWG.Go(func() { b.watchDB(key, s) })
	if native {
		login := dbgate.Login{Protocol: p.Protocol, Database: p.Database, Control: s.control, Username: a.Username, Code: a.Code, TLS: cfg.server}
		login.Command = func(stage, sql string) error {
			if _, ok := s.current(); !ok {
				s.cancel()
				return ErrHidden
			}
			return s.command(stage, sql)
		}
		b.dbWG.Go(func() { s.serve(login, *a.Expires) })
	} else {
		// Track OpenDB until the initial metadata request finishes.
		b.dbWG.Add(1)
	}
	return s, a, nil
}

func (b *Broker) watchDB(key string, s *dbSession) {
	defer func() {
		s.cancel()
		if s.listener != nil {
			s.listener.Close()
		}
		s.mu.Lock()
		conn := s.conn
		s.mu.Unlock()
		if conn != nil {
			conn.Close()
		}
		if s.desktopDone != nil {
			<-s.desktopDone // finalize the video before the last journal entry
		}
		s.activity.Lock()
		s.record(dbaudit.Event{Kind: "close", Status: "ok", Tx: s.inTx.Load()})
		s.activity.Unlock()
		b.mu.Lock()
		delete(b.db, key)
		b.mu.Unlock()
		close(s.released)
		log.Printf("БД · завершение %s, пользователь %q, подключение %s", s.client(), s.visitor.Principal, s.id)
	}()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.done:
			return
		case <-ticker.C:
			if _, ok := s.current(); !ok {
				return
			}
		}
	}
}

func (s *dbSession) open(ctx context.Context) (*checkedDB, error) {
	return s.openChannel(ctx, &s.dbChannel)
}

func (s *dbSession) openChannel(ctx context.Context, ch *dbChannel) (*checkedDB, error) {
	p, ok := s.current()
	if !ok {
		return nil, ErrHidden
	}
	dst, err := s.manager.cat.Publisher.destination(p.Spec)
	if err != nil || s.control && !dst.Control {
		return nil, ErrHidden
	}
	secret, err := s.manager.box.Open(nil, nil, p.Sealed, p.binding())
	if err != nil {
		return nil, ErrHidden
	}
	defer clear(secret)
	conn, err := dbgate.Open(ctx, dbgate.Target{Protocol: p.Protocol, Address: p.Target, Database: p.Database, User: p.User, CA: dst.CA, Control: s.control, Secret: secret})
	if err != nil {
		return nil, err
	}
	// Always use the actual target role. An unavailable privilege snapshot
	// must not change the live gateway policy or cause a second connection.
	ch.privileges, err = dbgate.CapturePrivileges(ctx, conn)
	if errors.Is(err, dbgate.ErrClosed) || ctx.Err() != nil {
		conn.Close()
		return nil, ErrHidden
	}
	// Capture the readable catalog on this same connection, before any user
	// transaction. Native and JDBC clients do not open the portal's tree.
	if s.client() != "web" {
		tables, err := conn.Tables(ctx)
		if errors.Is(err, dbgate.ErrClosed) || ctx.Err() != nil {
			conn.Close()
			return nil, ErrHidden
		}
		if err == nil {
			ch.indexObjects(tables)
		}
	}
	c := &checkedDB{Session: conn, s: s, ch: ch}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.current(); !ok || ctx.Err() != nil {
		conn.Close()
		return nil, ErrHidden
	}
	if err := s.record(dbaudit.Event{Channel: ch.number, Kind: "login", Status: "ok"}); err != nil {
		conn.Close()
		return nil, err
	}
	// Each DBeaver JDBC channel is owned and closed by dbgate.Serve.
	if s.desktopDone == nil {
		s.conn = c
	}
	return c, nil
}

func (s *dbSession) serve(login dbgate.Login, expires time.Time) {
	defer s.cancel()
	timer := time.AfterFunc(time.Until(expires), s.cancel)
	defer timer.Stop()
	for range 4 {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		claimed := false
		_ = dbgate.Serve(s.ctx, conn, login, func(ctx context.Context) (dbgate.Session, error) {
			if claimed || !time.Now().Before(expires) || !timer.Stop() {
				return nil, ErrHidden
			}
			claimed = true
			s.listener.Close()
			db, err := s.open(ctx)
			if err != nil {
				return nil, err
			}
			return db, nil
		})
		if claimed {
			return
		}
		s.record(dbaudit.Event{Kind: "login", Status: "denied", Alert: true, Rule: "authentication"})
		log.Printf("БД · отказ входа %s, подключение %s", login.Protocol, s.id)
	}
}

// Both native and web queries pass this boundary, including every execution
// of a prepared statement. Write only to the protected journal.
type checkedDB struct {
	ch *dbChannel
	dbgate.Session
	s *dbSession
}

func (c *checkedDB) Query(ctx context.Context, sql string, args ...any) (dbgate.Result, error) {
	return c.execute(ctx, func() error { return c.s.commandOn(c.ch, "query", sql, args...) },
		func() (dbgate.Result, error) { return c.Session.Query(ctx, sql, args...) })
}

func (c *checkedDB) execute(ctx context.Context, record func() error, run func() (dbgate.Result, error)) (dbgate.Result, error) {
	s := c.s
	s.activity.Lock()
	defer s.activity.Unlock()
	if _, ok := s.current(); !ok {
		s.cancel()
		return dbgate.Result{}, ErrHidden
	}
	if err := record(); err != nil {
		return dbgate.Result{Transaction: c.ch.inTx.Load()}, err
	}
	if _, ok := s.current(); !ok {
		s.cancel()
		return dbgate.Result{}, ErrHidden
	}
	start := time.Now()
	r, err := run()
	c.ch.inTx.Store(r.Transaction)
	if e := s.replyOn(c.ch, start, r, err); e != nil {
		return dbgate.Result{}, dbgate.ErrClosed
	}
	if _, ok := s.current(); !ok {
		return dbgate.Result{}, ErrHidden
	}
	if ctx.Err() != nil || errors.Is(err, dbgate.ErrClosed) {
		s.cancel()
	}
	return r, err
}

var databaseVersion = regexp.MustCompile(`\b[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?\b`)

func (b *Broker) OpenDB(ctx context.Context, v Visitor, id string, done <-chan struct{}, native bool) (DBAdmission, error) {
	client := "web"
	if native {
		client = "native"
	}
	s, a, err := b.reserveDB(v, id, done, client)
	if err != nil || native {
		return a, err
	}
	defer b.dbWG.Done()
	stop := context.AfterFunc(ctx, s.cancel)
	defer stop()
	conn, err := s.open(s.ctx)
	if err == nil {
		// Expose the target release without returning the full server banner.
		var result dbgate.Result
		result, err = conn.Session.Query(s.ctx, "SELECT VERSION()")
		if err == nil && len(result.Rows) == 1 && len(result.Rows[0]) == 1 && result.Rows[0][0] != nil {
			a.Version = databaseVersion.FindString(*result.Rows[0][0])
		}
	}
	if err == nil {
		a.Tables, err = conn.Tables(s.ctx)
		if err == nil {
			s.dbChannel.indexObjects(a.Tables)
			err = s.catalog(a.Tables, a.Version)
		}
	}
	if _, ok := s.current(); !ok || ctx.Err() != nil {
		err = ErrHidden
	}
	if err != nil {
		s.record(dbaudit.Event{Kind: "login", Status: "error", Alert: true})
		s.cancel()
		return DBAdmission{}, err
	}
	return a, nil
}

func (b *Broker) webDB(v Visitor, id, token string, done <-chan struct{}) (*dbSession, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.db[token]
	if b.closed || s == nil || s.client() != "web" || s.done != done || s.visitor != v || s.id != id || s.ctx.Err() != nil {
		return nil, ErrHidden
	}
	return s, nil
}

func (b *Broker) QueryDB(ctx context.Context, v Visitor, id, token string, done <-chan struct{}, sql string) (dbgate.Result, error) {
	s, err := b.webDB(v, id, token, done)
	if err != nil {
		return dbgate.Result{}, err
	}
	if !s.query.TryLock() {
		return dbgate.Result{}, ErrBusy
	}
	defer s.query.Unlock()
	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()
	if conn == nil {
		return dbgate.Result{}, ErrHidden
	}
	stop := context.AfterFunc(ctx, s.cancel)
	defer stop()
	return conn.Query(s.ctx, sql)
}

func (b *Broker) CloseDB(v Visitor, id, token string, done <-chan struct{}) error {
	s, err := b.webDB(v, id, token, done)
	if err != nil {
		return err
	}
	s.cancel()
	<-s.released
	return nil
}

// PostgreSQL's extended protocol requests parameter and column metadata at
// Parse time. Preserve that capability across the authorization wrapper.
func (c *checkedDB) Describe(ctx context.Context, text string) ([]uint32, []string, error) {
	if _, ok := c.s.current(); !ok {
		c.s.cancel()
		return nil, nil, ErrHidden
	}
	d, ok := c.Session.(interface {
		Describe(context.Context, string) ([]uint32, []string, error)
	})
	if !ok {
		return nil, nil, ErrHidden
	}
	ids, cols, err := d.Describe(ctx, text)
	if err != nil {
		c.ch.inTx.Store(false)
		c.s.record(dbaudit.Event{Channel: c.ch.number, Kind: "reply", Status: "error", Message: "Не удалось подготовить запрос"})
	}
	if _, ok := c.s.current(); !ok {
		return nil, nil, ErrHidden
	}
	if errors.Is(err, dbgate.ErrClosed) {
		c.s.cancel()
	}
	return ids, cols, err
}

func (s *dbSession) catalog(tables []dbgate.Table, version string) error {
	e := dbaudit.Event{Kind: "client", Status: "ok", Message: "Каталог объектов", Rows: len(tables)}
	if s.manager.cat.Publisher.Audit.Full {
		e.Data, _ = json.Marshal(map[string]any{"tables": tables, "version": version})
	}
	return s.record(e)
}
