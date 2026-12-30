package dbaudit

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dbDomain        = "db-audit"
	sshDomain       = "ssh-audit"
	suffix          = ".journal"
	maxSessions     = 10000
	maxSessionBytes = 512 << 20
	maxEvents       = 100000
	maxIndex        = 1000000
	maxData         = 8 << 20
	maxRecord       = 10 << 20
	maxPage         = 4 << 20
	maxList         = 150
)

var (
	sessionID  = regexp.MustCompile(`^[a-f0-9]{32}$`)
	ErrCorrupt = errors.New("повреждён журнал сеанса")
	ErrLimit   = errors.New("достигнут предел размера журнала")
	ErrCursor  = errors.New("неверный указатель страницы аудита")
	errInvalid = errors.New("некорректная запись журнала")
	errClosed  = errors.New("журнал закрыт")
)

// Each encrypted record authenticates its session, position and predecessor.
// An authenticated end marker also detects truncation on a record boundary.
// No unencrypted metadata or separate index file is persisted.
type record struct {
	end  int64
	hash [sha256.Size]byte
}

type journal struct {
	commands []int // authenticated command indexes, in journal order
	dbScope  string
	pending  map[uint32]int
	outcomes map[int]string
	sshScope string
	info     os.FileInfo
	records  []record
	last     Event
	bad      bool
}

type Store struct {
	mu        sync.Mutex
	dir       string
	domain    string
	box       cipher.AEAD
	sessions  map[string]*journal
	alerts    []Event
	sshAlerts map[string][]Event
	count     int
	export    *exporter
	closed    bool
}

func Open(stateDir string, box cipher.AEAD, config Config) (*Store, error) {
	return openStore(stateDir, box, config, dbDomain)
}

// OpenSSH uses a separate directory, index and authenticated domain even
// when the database and SSH journals share a key and session identifiers.
func OpenSSH(stateDir string, box cipher.AEAD, config Config) (*Store, error) {
	return openStore(stateDir, box, config, sshDomain)
}

func openStore(stateDir string, box cipher.AEAD, config Config, domain string) (*Store, error) {
	if !filepath.IsAbs(stateDir) || box == nil || box.NonceSize() != 0 || box.Overhead() < 16 {
		return nil, errors.New("нужны каталог состояния и ключ журнала с автоматическим nonce")
	}
	dir := filepath.Join(stateDir, domain)
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, errors.New("не удалось создать каталог журнала")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("каталог журнала должен быть доступен только владельцу")
	}
	d, err := os.Open(dir)
	if err != nil {
		return nil, errors.New("не удалось открыть каталог журнала")
	}
	defer d.Close()
	files, err := d.ReadDir(maxSessions + 1)
	if err != nil && err != io.EOF {
		return nil, errors.New("не удалось прочитать каталог журнала")
	}
	if len(files) > maxSessions {
		return nil, ErrLimit
	}
	s := &Store{dir: dir, domain: domain, box: box, sessions: make(map[string]*journal)}
	for _, file := range files {
		id, found := strings.CutSuffix(file.Name(), suffix)
		if !found || !sessionID.MatchString(id) {
			return nil, errors.New("посторонний файл в каталоге журнала")
		}
		j := new(journal)
		s.sessions[id] = j
		if err := s.recover(id, j); err != nil {
			if errors.Is(err, ErrLimit) {
				return nil, err
			}
			s.corrupt(id, j)
		}
	}
	s.export, err = newExporter(config)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		if s.export != nil {
			s.export.close()
		}
	}
}

func (s *Store) aad(id, kind string, index int, prev record) []byte {
	prefix := "mayak:" + s.domain + ":v1:" + id + suffix + ":" + kind + ":" + strconv.Itoa(index) + ":" + strconv.FormatInt(prev.end, 10) + ":"
	return append([]byte(prefix), prev.hash[:]...)
}

func (j *journal) previous(i int) record {
	if i == 0 {
		return record{}
	}
	return j.records[i-1]
}

func (s *Store) file(id string, j *journal, flags int) (*os.File, error) {
	if j.bad {
		return nil, ErrCorrupt
	}
	path := filepath.Join(s.dir, id+suffix)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 ||
		info.Size() < int64(s.box.Overhead()) || info.Size() > maxSessionBytes {
		return nil, ErrCorrupt
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, ErrCorrupt
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0077 != 0 ||
		j.info != nil && (!os.SameFile(j.info, opened) || j.info.Size() != opened.Size() ||
			!j.info.ModTime().Equal(opened.ModTime()) || !s.validEnd(f, id, j)) {
		f.Close()
		return nil, ErrCorrupt
	}
	return f, nil
}

func (s *Store) validEnd(f *os.File, id string, j *journal) bool {
	i := len(j.records)
	prev := j.previous(i)
	tail := make([]byte, s.box.Overhead())
	if _, err := f.ReadAt(tail, prev.end); err != nil {
		return false
	}
	_, err := s.box.Open(nil, nil, tail, s.aad(id, "end", i, prev))
	return err == nil
}

func (s *Store) decode(f *os.File, id string, i int, prev record) (record, Event, error) {
	var size [4]byte
	var e Event
	if _, err := f.ReadAt(size[:], prev.end); err != nil {
		return record{}, e, ErrCorrupt
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > maxRecord || int(n) < s.box.Overhead() {
		return record{}, e, ErrCorrupt
	}
	sealed := make([]byte, n)
	if _, err := f.ReadAt(sealed, prev.end+4); err != nil {
		return record{}, e, ErrCorrupt
	}
	r := record{prev.end + 4 + int64(n), sha256.Sum256(sealed)}
	plain, err := s.box.Open(sealed[:0], nil, sealed, s.aad(id, "event", i, prev))
	defer clear(plain)
	if err != nil || json.Unmarshal(plain, &e) != nil || e.Seq != int64(i+1) || e.Session != id || e.At.IsZero() {
		return record{}, Event{}, ErrCorrupt
	}
	return r, e, nil
}

func (s *Store) recover(id string, j *journal) error {
	f, err := s.file(id, j, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	j.info, err = f.Stat()
	if err != nil {
		return ErrCorrupt
	}
	end := j.info.Size() - int64(s.box.Overhead())
	var prev record
	var alerts []Event
	for prev.end < end {
		if len(j.records) >= maxEvents || s.count+len(j.records) >= maxIndex {
			return ErrLimit
		}
		r, e, err := s.decode(f, id, len(j.records), prev)
		if err != nil {
			return err
		}
		if len(j.records) == 0 {
			j.sshScope = openingScope(e)
		}
		j.index(r, e)
		j.last = summary(e)
		j.last.SSHScope = j.sshScope
		if e.Alert {
			alerts = recent(alerts, j.last)
		}
		prev = r
	}
	if prev.end != end || len(j.records) == 0 || !s.validEnd(f, id, j) {
		return ErrCorrupt
	}
	s.count += len(j.records)
	for _, a := range alerts {
		s.indexAlert(a)
	}
	return nil
}

func (s *Store) corrupt(id string, j *journal) error {
	if !j.bad {
		j.bad = true
		j.last = Event{Session: id, At: time.Now().UTC(), Kind: "stop", Status: "error", Alert: true, Rule: "journal-corrupt"}
		if s.domain == sshDomain {
			j.last.Protocol, j.last.Kind = "ssh", "incident"
		}
		s.indexAlert(j.last)
		log.Printf("Повреждён журнал сеанса %s. Чтение и запись этого сеанса остановлены", s.domain)
	}
	return ErrCorrupt
}

// SSHScopeID identifies the catalog address independently of changing card
// names, logins or publication IDs. Metadata-only journals omit raw targets.
func SSHScopeID(target string) string {
	if target == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("mayak:ssh-server:" + strings.ToLower(target)))
	return hex.EncodeToString(sum[:])
}

// Only the first authenticated record may establish a journal's server.
// Older recordings carry the target in open.data. Never infer a server
// from a current publication, an inspection or a later terminal event.
func openingScope(e Event) string {
	if e.Protocol != "ssh" || e.Kind != "open" {
		return ""
	}
	if e.SSHScope != "" {
		return e.SSHScope
	}
	var open struct {
		Target string `json:"target"`
	}
	if json.Unmarshal(e.Data, &open) != nil {
		return ""
	}
	return SSHScopeID(open.Target)
}

func (s *Store) SSHScope(session string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j := s.sessions[session]; j != nil && !j.bad {
		return j.sshScope
	}
	return ""
}

func summary(e Event) Event {
	e.SQLFacts, e.SSHFacts, e.Data, e.SQL, e.Message = nil, nil, nil, "", ""
	return e
}

func recent(events []Event, e Event) []Event {
	i, _ := slices.BinarySearchFunc(events, e, func(a, b Event) int {
		return b.At.Compare(a.At)
	})
	if i < maxList {
		events = slices.Insert(events, i, e)
		events = events[:min(maxList, len(events))]
	}
	return events
}

func (s *Store) Append(e Event) error {
	if s.domain == sshDomain && e.Protocol == "" {
		e.Protocol = "ssh"
	}
	if (s.domain == sshDomain) != (e.Protocol == "ssh") {
		return errInvalid
	}
	if !sessionID.MatchString(e.Session) || len(e.Data)+len(e.SSHFacts)+len(e.SQLFacts) > maxData || len(e.SSHScope) > 64 ||
		len(e.User)+len(e.Client)+len(e.Source)+len(e.Policy)+len(e.Connection)+len(e.Protocol)+len(e.Database)+len(e.Role)+len(e.Rule)+len(e.Kind)+len(e.Status) > 4096 ||
		len(e.SQL)+len(e.Message) > 512<<10 {
		return errInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errClosed
	}
	j := s.sessions[e.Session]
	fresh := j == nil
	if fresh {
		j = &journal{sshScope: openingScope(e)}
	}
	i := len(j.records)
	e.Seq, e.At = int64(i+1), time.Now().UTC()
	if fresh && len(s.sessions) >= maxSessions || i >= maxEvents || s.count >= maxIndex {
		return s.limit(e)
	}
	var plain bytes.Buffer
	enc := json.NewEncoder(&plain)
	enc.SetEscapeHTML(false)
	if enc.Encode(e) != nil {
		return errInvalid
	}
	defer clear(plain.Bytes())
	prev := j.previous(i)
	n := plain.Len() + s.box.Overhead()
	end := prev.end + 4 + int64(n)
	if n > maxRecord || end+int64(s.box.Overhead()) > maxSessionBytes {
		return s.limit(e)
	}
	frame := make([]byte, 4, 4+n+s.box.Overhead())
	binary.BigEndian.PutUint32(frame, uint32(n))
	frame = s.box.Seal(frame, nil, plain.Bytes(), s.aad(e.Session, "event", i, prev))
	r := record{end, sha256.Sum256(frame[4:])}
	frame = s.box.Seal(frame, nil, nil, s.aad(e.Session, "end", i+1, r))

	var f *os.File
	var err error
	if fresh {
		f, err = os.OpenFile(filepath.Join(s.dir, e.Session+suffix), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			if s.domain == sshDomain {
				s.writeIncident(e, "journal-write")
			}
			return errors.New("не удалось создать журнал сеанса")
		}
		s.sessions[e.Session] = j
	} else {
		f, err = s.file(e.Session, j, os.O_RDWR)
		if err != nil {
			if s.domain == sshDomain && !j.bad {
				j.bad = true
				j.last = s.writeIncident(e, "journal-corrupt")
				return ErrCorrupt
			}
			return s.corrupt(e.Session, j)
		}
	}
	if _, err = f.WriteAt(frame, prev.end); err == nil {
		err = f.Sync()
	}
	if err == nil {
		j.info, err = f.Stat()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil && fresh {
		var d *os.File
		if d, err = os.Open(s.dir); err == nil {
			err = d.Sync()
			d.Close()
		}
	}
	if err != nil {
		if s.domain == sshDomain {
			j.bad = true
			j.last = s.writeIncident(e, "journal-write")
			return ErrCorrupt
		}
		return s.corrupt(e.Session, j)
	}
	j.index(r, e)
	j.last = summary(e)
	j.last.SSHScope = j.sshScope
	s.count++
	if e.Alert {
		s.indexAlert(j.last)
	}
	if s.export != nil {
		s.export.enqueue(j.last)
	}
	return nil
}

func (s *Store) limit(e Event) error {
	if s.domain == sshDomain {
		s.writeIncident(e, "journal-limit")
	}
	return ErrLimit
}

// Reporting a failed write must never try to append to the failing journal.
// The alert exists only in memory and, if enabled, in the CEF queue.
func (s *Store) writeIncident(e Event, rule string) Event {
	e = summary(e)
	e.Kind, e.Status, e.Rule, e.Alert = "incident", "error", rule, true
	s.indexAlert(e)
	if s.export != nil {
		s.export.enqueue(e)
	}
	log.Print("Не удалось записать событие журнала SSH")
	return e
}

// Keep a bounded head per SSH address too. Other servers' traffic must
// not displace a reviewer's most recent alerts before access filtering.
func (s *Store) indexAlert(e Event) {
	s.alerts = recent(s.alerts, e)
	if s.domain == sshDomain && e.SSHScope != "" {
		if s.sshAlerts == nil {
			s.sshAlerts = make(map[string][]Event)
		}
		s.sshAlerts[e.SSHScope] = recent(s.sshAlerts[e.SSHScope], e)
	}
}

func (s *Store) SSHAlertsFor(scopes map[string]bool) ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errClosed
	}
	out := []Event{}
	for scope, allowed := range scopes {
		if !allowed {
			continue
		}
		for _, e := range s.sshAlerts[scope] {
			if len(out) == maxList && e.At.Before(out[len(out)-1].At) {
				break
			}
			out = recent(out, e)
		}
	}
	return out, nil
}

func (s *Store) List(onlyAlerts bool) ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errClosed
	}
	if onlyAlerts {
		return append([]Event{}, s.alerts...), nil
	}
	out := []Event{}
	for _, j := range s.sessions {
		out = recent(out, j.last)
	}
	return out, nil
}

// SessionPage uses a stable order even if several files have exactly the
// same timestamp. A cursor remains usable after its session gets new events.
func (s *Store) SessionPage(before string) ([]Event, string, error) {
	return s.SessionPageFor(before, nil)
}

// SessionPageFor filters before ordering and limiting the page. A cursor
// must never point to a session hidden from the requesting reviewer.
func (s *Store) SessionPageFor(before string, allowed func(string) bool) ([]Event, string, error) {
	var cursor Event
	if before != "" {
		stamp, id, ok := strings.Cut(before, "/")
		if !ok || !sessionID.MatchString(id) {
			return nil, "", ErrCursor
		}
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			return nil, "", ErrCursor
		}
		cursor.Session, cursor.At = id, at
	}
	order := func(a, b *Event) int {
		if c := b.At.Compare(a.At); c != 0 {
			return c
		}
		return strings.Compare(a.Session, b.Session)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, "", errClosed
	}
	entries := make([]*Event, 0, len(s.sessions))
	for _, j := range s.sessions {
		if allowed != nil && !allowed(j.last.SSHScope) {
			continue
		}
		if before == "" || order(&j.last, &cursor) > 0 {
			entries = append(entries, &j.last)
		}
	}
	slices.SortFunc(entries, order)
	page := make([]Event, min(maxList, len(entries)))
	for i := range page {
		page[i] = *entries[i]
	}
	next := ""
	if len(page) < len(entries) {
		last := page[len(page)-1]
		next = last.At.UTC().Format(time.RFC3339Nano) + "/" + last.Session
	}
	return page, next, nil
}

// Read returns events strictly after the cursor. A single oversized event is
// returned alone so every valid record is reachable without splitting JSON.
func (s *Store) Read(session string, after int64) ([]Event, error) {
	page, _, err := s.ReadPage(session, after)
	return page, err
}

// ReadPage reports whether there were additional records at the time of
// the read. The next cursor is the final returned event's Seq.
func (s *Store) ReadPage(session string, after int64) ([]Event, bool, error) {
	if !sessionID.MatchString(session) || after < 0 {
		return nil, false, errInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, false, errClosed
	}
	j := s.sessions[session]
	if j == nil {
		return nil, false, os.ErrNotExist
	}
	f, err := s.file(session, j, os.O_RDONLY)
	if err != nil {
		return nil, false, s.corrupt(session, j)
	}
	defer f.Close()
	if after >= int64(len(j.records)) {
		return []Event{}, false, nil
	}
	out := make([]Event, 0, min(len(j.records)-int(after), 500))
	start := j.previous(int(after)).end
	for i := int(after); i < len(j.records) && len(out) < 500; i++ {
		if i > int(after) && j.records[i].end-start > maxPage {
			break
		}
		r, e, err := s.decode(f, session, i, j.previous(i))
		if err != nil || r != j.records[i] {
			return nil, false, s.corrupt(session, j)
		}
		e.SSHFacts, e.SQLFacts = nil, nil
		out = append(out, e)
	}
	return out, int(after)+len(out) < len(j.records), nil
}
