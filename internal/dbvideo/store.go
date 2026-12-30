// Package dbvideo records a single DBeaver display and exports a seekable
// WebM stream. Only sealed clusters and a sealed final index touch disk.
package dbvideo

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	maxDuration = 15 * time.Minute
	maxFrames   = int(maxDuration / step)
	maxSize     = 512 << 20
	maxPacket   = 4 << 20
	suffix      = ".video"
	// A fixed-size encrypted tail contains a new recording identifier,
	// digest, count and the length and keyframe flag of each cluster.
	generationSize = 16
	countAt        = generationSize + sha256.Size
	entriesAt      = countAt + 4
	indexSize      = entriesAt + 4*maxFrames
)

var (
	sessionID  = regexp.MustCompile(`^[a-f0-9]{32}$`)
	ErrCorrupt = errors.New("повреждена или не завершена видеозапись БД")
	ErrLimit   = errors.New("превышен лимит видеозаписи БД")
	errStore   = errors.New("хранилище видеозаписей БД недоступно")
	errEncoder = errors.New("ошибка кодирования видеозаписи БД")
	errFrame   = errors.New("ожидается JPEG 1280×800")
)

type Store struct {
	dir, ffmpeg string
	box         cipher.AEAD
	mu          sync.Mutex
	verified    map[string]verification
}

type verification struct {
	info   os.FileInfo
	digest [sha256.Size]byte
}

// Open with an empty ffmpegPath permits reading archives without a local
// encoder. In that mode Start fails before creating a session file.
func Open(stateDir string, box cipher.AEAD, ffmpegPath string) (*Store, error) {
	if !filepath.IsAbs(stateDir) || box == nil || box.NonceSize() != 0 || box.Overhead() != 28 {
		return nil, errStore
	}
	if ffmpegPath != "" {
		if !filepath.IsAbs(ffmpegPath) {
			return nil, errEncoder
		}
		bin, err := os.Stat(ffmpegPath)
		if err != nil || !bin.Mode().IsRegular() || bin.Mode().Perm()&0111 == 0 {
			return nil, errEncoder
		}
	}
	dir := filepath.Join(stateDir, "db-video")
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, errStore
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errStore
	}
	return &Store{dir: dir, ffmpeg: ffmpegPath, box: box, verified: make(map[string]verification)}, nil
}

type archive struct {
	file       *os.File
	box        cipher.AEAD
	session    string
	generation [generationSize]byte
}

func (a *archive) aad(kind string, n int) []byte {
	prefix := "mayak:db-video:v1:" + a.session + ":" + kind + ":" + strconv.Itoa(n)
	if kind == "index" {
		return []byte(prefix)
	}
	return append([]byte(prefix+":"), a.generation[:]...)
}

type writer struct {
	archive
	digest hash.Hash
	sizes  []uint32
	total  int
}

func (s *Store) create(session string) (*writer, error) {
	if !sessionID.MatchString(session) {
		return nil, errStore
	}
	f, err := os.OpenFile(filepath.Join(s.dir, session+suffix), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, errStore
	}
	w := &writer{archive: archive{file: f, box: s.box, session: session}, digest: sha256.New()}
	rand.Read(w.generation[:])
	return w, nil
}

func (w *writer) append(data []byte, key bool) error {
	index := len(w.sizes)
	if index >= maxFrames || w.total+len(data)+indexSize+2*w.box.Overhead() > maxSize {
		return ErrLimit
	}
	sealed := w.box.Seal(nil, nil, data, w.aad("cluster", index))
	if _, err := w.file.Write(sealed); err != nil || w.file.Sync() != nil {
		return errStore
	}
	w.digest.Write(sealed)
	w.total += len(sealed)
	n := uint32(len(data)) << 1
	if key {
		n |= 1
	}
	w.sizes = append(w.sizes, n)
	return nil
}

func (w *writer) finish() error {
	if len(w.sizes) == 0 {
		return errFrame
	}
	index := make([]byte, indexSize)
	copy(index, w.generation[:])
	copy(index[generationSize:], w.digest.Sum(nil))
	binary.BigEndian.PutUint32(index[countAt:], uint32(len(w.sizes)))
	for i, n := range w.sizes {
		binary.BigEndian.PutUint32(index[entriesAt+i*4:], n)
	}
	sealed := w.box.Seal(nil, nil, index, w.aad("index", w.total))
	if _, err := w.file.Write(sealed); err != nil || w.file.Sync() != nil {
		return errStore
	}
	return nil
}

// Validate all ciphertext before the first export, even for a request for
// only the WebM header. Range requests reuse this check for an unchanged
// inode and authenticated digest. Each returned cluster is always opened
// with its own AEAD tag, including after a successful whole-file check.
func (s *Store) verify(a *archive, info os.FileInfo, n int, want [sha256.Size]byte) bool {
	s.mu.Lock()
	v, ok := s.verified[a.session]
	s.mu.Unlock()
	if ok && v.digest == want && os.SameFile(info, v.info) && v.info.Size() == info.Size() && v.info.ModTime().Equal(info.ModTime()) {
		return true
	}
	h := sha256.New()
	if _, err := io.CopyN(h, io.NewSectionReader(a.file, 0, int64(n)), int64(n)); err != nil || !bytes.Equal(h.Sum(nil), want[:]) {
		return false
	}
	s.mu.Lock()
	if len(s.verified) >= 128 {
		clear(s.verified)
	}
	s.verified[a.session] = verification{info, want}
	s.mu.Unlock()
	return true
}

// Reader reopens a completed recording after restart. A missing, truncated,
// reordered or substituted index must not yield even a partial video.
func (s *Store) Reader(session string) (io.ReadSeekCloser, error) {
	if !sessionID.MatchString(session) {
		return nil, os.ErrNotExist
	}
	path := filepath.Join(s.dir, session+suffix)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	tail := indexSize + s.box.Overhead()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() <= int64(tail) || info.Size() > maxSize {
		return nil, ErrCorrupt
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errStore
	}
	valid := false
	defer func() {
		if !valid {
			f.Close()
		}
	}()
	fi, err := f.Stat()
	if err != nil || !os.SameFile(info, fi) || fi.Size() != info.Size() || fi.Mode().Perm()&0077 != 0 {
		return nil, ErrCorrupt
	}
	a := archive{file: f, box: s.box, session: session}
	n := int(info.Size()) - tail
	sealed := make([]byte, tail)
	if _, err := f.ReadAt(sealed, int64(n)); err != nil {
		return nil, ErrCorrupt
	}
	index, err := s.box.Open(nil, nil, sealed, a.aad("index", n))
	if err != nil || len(index) != indexSize {
		return nil, ErrCorrupt
	}
	copy(a.generation[:], index)
	count := int(binary.BigEndian.Uint32(index[countAt:]))
	if count < 1 || count > maxFrames {
		return nil, ErrCorrupt
	}
	chunks := make([]chunk, count)
	total := 0
	for i := range chunks {
		entry := binary.BigEndian.Uint32(index[entriesAt+i*4:])
		size, key := int(entry>>1), entry&1 != 0
		if size == 0 || size > maxPacket+64 || i == 0 && !key || size > n-total {
			return nil, ErrCorrupt
		}
		chunks[i] = chunk{total, size, key}
		total += size
	}
	if total+count*s.box.Overhead() != n || !s.verify(&a, fi, n, [sha256.Size]byte(index[generationSize:countAt])) {
		return nil, ErrCorrupt
	}
	header, cues := webm(chunks, total)
	valid = true
	return &reader{archive: a, header: header, cues: cues, chunks: chunks, dataSize: total, cached: -1}, nil
}

type reader struct {
	archive
	header, cues []byte
	chunks       []chunk
	dataSize     int
	pos          int64
	cached       int
	buf          []byte
}

func (r *reader) Close() error {
	clear(r.buf)
	return r.file.Close()
}

func (r *reader) Seek(off int64, whence int) (int64, error) {
	base := int64(0)
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		base = r.pos
	case io.SeekEnd:
		base = int64(len(r.header) + r.dataSize + len(r.cues))
	default:
		return r.pos, os.ErrInvalid
	}
	if base+off < 0 {
		return r.pos, os.ErrInvalid
	}
	r.pos = base + off
	return r.pos, nil
}

func (r *reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.pos >= int64(len(r.header)+r.dataSize+len(r.cues)) {
		return 0, io.EOF
	}
	var src []byte
	pos := int(r.pos) - len(r.header)
	switch {
	case pos < 0:
		src = r.header[r.pos:]
	case pos >= r.dataSize:
		src = r.cues[pos-r.dataSize:]
	default:
		i := sort.Search(len(r.chunks), func(i int) bool { return r.chunks[i].start+r.chunks[i].size > pos })
		c := r.chunks[i]
		if i != r.cached {
			sealed := make([]byte, c.size+r.box.Overhead())
			if _, err := r.file.ReadAt(sealed, int64(c.start+i*r.box.Overhead())); err != nil {
				return 0, ErrCorrupt
			}
			plain, err := r.box.Open(sealed[:0], nil, sealed, r.aad("cluster", i))
			if err != nil {
				return 0, ErrCorrupt
			}
			clear(r.buf)
			r.buf, r.cached = plain, i
		}
		src = r.buf[pos-c.start:]
	}
	n := copy(p, src)
	r.pos += int64(n)
	return n, nil
}
