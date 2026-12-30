package dbaudit

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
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
	ErrCorrupt = errors.New("повреждён журнал сеанса БД")
	ErrLimit   = errors.New("достигнут предел размера журнала БД")
	errInvalid = errors.New("некорректная запись журнала БД")
	errClosed  = errors.New("журнал БД закрыт")
)

// Each encrypted record authenticates its session, position and predecessor.
// An authenticated end marker also detects truncation on a record boundary.
// No unencrypted metadata or separate index file is persisted.
type record struct {
	end  int64
	hash [sha256.Size]byte
}

type journal struct {
	info    os.FileInfo
	records []record
	last    Event
	bad     bool
}

type Store struct {
	mu       sync.Mutex
	dir      string
	box      cipher.AEAD
	sessions map[string]*journal
	alerts   []Event
	count    int
	export   *exporter
	closed   bool
}

func Open(stateDir string, box cipher.AEAD, config Config) (*Store, error) {
	if !filepath.IsAbs(stateDir) || box == nil || box.NonceSize() != 0 || box.Overhead() < 16 {
		return nil, errors.New("нужны каталог состояния и ключ журнала БД с автоматическим nonce")
	}
	dir := filepath.Join(stateDir, "db-audit")
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, errors.New("не удалось создать каталог журнала БД")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("каталог журнала БД должен быть доступен только владельцу")
	}
	d, err := os.Open(dir)
	if err != nil {
		return nil, errors.New("не удалось открыть каталог журнала БД")
	}
	defer d.Close()
	files, err := d.ReadDir(maxSessions + 1)
	if err != nil && err != io.EOF {
		return nil, errors.New("не удалось прочитать каталог журнала БД")
	}
	if len(files) > maxSessions {
		return nil, ErrLimit
	}
	s := &Store{dir: dir, box: box, sessions: make(map[string]*journal)}
	for _, file := range files {
		id, found := strings.CutSuffix(file.Name(), suffix)
		if !found || !sessionID.MatchString(id) {
			return nil, errors.New("посторонний файл в каталоге журнала БД")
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

func aad(id, kind string, index int, prev record) []byte {
	prefix := "mayak:db-audit:v1:" + id + suffix + ":" + kind + ":" + strconv.Itoa(index) + ":" + strconv.FormatInt(prev.end, 10) + ":"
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
	_, err := s.box.Open(nil, nil, tail, aad(id, "end", i, prev))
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
	plain, err := s.box.Open(sealed[:0], nil, sealed, aad(id, "event", i, prev))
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
		j.records = append(j.records, r)
		j.last = summary(e)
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
		s.alerts = recent(s.alerts, a)
	}
	return nil
}

func (s *Store) corrupt(id string, j *journal) error {
	if !j.bad {
		j.bad = true
		j.last = Event{Session: id, At: time.Now().UTC(), Kind: "stop", Status: "error", Alert: true, Rule: "journal-corrupt"}
		s.alerts = recent(s.alerts, j.last)
		log.Print("Повреждён журнал сеанса БД. Чтение и запись этого сеанса остановлены")
	}
	return ErrCorrupt
}

func summary(e Event) Event {
	e.Data, e.SQL, e.Message = nil, "", ""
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
	if !sessionID.MatchString(e.Session) || len(e.Data) > maxData ||
		len(e.User)+len(e.Client)+len(e.Connection)+len(e.Protocol)+len(e.Database)+len(e.Role)+len(e.Rule)+len(e.Kind)+len(e.Status) > 4096 ||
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
		if len(s.sessions) >= maxSessions {
			return ErrLimit
		}
		j = new(journal)
	}
	i := len(j.records)
	if i >= maxEvents || s.count >= maxIndex {
		return ErrLimit
	}
	e.Seq, e.At = int64(i+1), time.Now().UTC()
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
		return ErrLimit
	}
	frame := make([]byte, 4, 4+n+s.box.Overhead())
	binary.BigEndian.PutUint32(frame, uint32(n))
	frame = s.box.Seal(frame, nil, plain.Bytes(), aad(e.Session, "event", i, prev))
	r := record{end, sha256.Sum256(frame[4:])}
	frame = s.box.Seal(frame, nil, nil, aad(e.Session, "end", i+1, r))

	var f *os.File
	var err error
	if fresh {
		f, err = os.OpenFile(filepath.Join(s.dir, e.Session+suffix), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			return errors.New("не удалось создать журнал сеанса БД")
		}
		s.sessions[e.Session] = j
	} else {
		f, err = s.file(e.Session, j, os.O_RDWR)
		if err != nil {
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
		return s.corrupt(e.Session, j)
	}
	j.records = append(j.records, r)
	j.last = summary(e)
	s.count++
	if e.Alert {
		s.alerts = recent(s.alerts, j.last)
	}
	if s.export != nil && e.Kind != "ui" {
		s.export.enqueue(j.last)
	}
	return nil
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

// Read returns events strictly after the cursor. A single oversized event is
// returned alone so every valid record is reachable without splitting JSON.
func (s *Store) Read(session string, after int64) ([]Event, error) {
	if !sessionID.MatchString(session) || after < 0 {
		return nil, errInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errClosed
	}
	j := s.sessions[session]
	if j == nil {
		return nil, os.ErrNotExist
	}
	f, err := s.file(session, j, os.O_RDONLY)
	if err != nil {
		return nil, s.corrupt(session, j)
	}
	defer f.Close()
	out := []Event{}
	if after >= int64(len(j.records)) {
		return out, nil
	}
	start := j.previous(int(after)).end
	for i := int(after); i < len(j.records) && len(out) < 500; i++ {
		if i > int(after) && j.records[i].end-start > maxPage {
			break
		}
		r, e, err := s.decode(f, session, i, j.previous(i))
		if err != nil || r != j.records[i] {
			return nil, s.corrupt(session, j)
		}
		out = append(out, e)
	}
	return out, nil
}
