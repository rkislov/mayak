package ad

import (
	"bytes"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp/totp"
)

// A reviewer must prove possession on each new attachment. A pending
// enrollment is private to the HTTPS login that started it, never a GET.
type sshFactors struct {
	mu       sync.Mutex
	attempts map[string]*factorAttempt
}
type factorAttempt struct {
	owner        <-chan struct{}
	secret       string
	until, retry time.Time
	failures     int
}
type sshFactor struct {
	Secret string
	Last   int64
}

var ErrSSHCode = errors.New("неверный или уже использованный код аудитора")
var ErrSSHThrottle = errors.New("слишком много попыток подтверждения")
var ErrSSHFactor = errors.New("не удалось проверить второй фактор аудитора")

func (m *Manager) factor(v Visitor, done <-chan struct{}, prepare bool, code string) (SSHReviewResult, error) {
	var zero SSHReviewResult
	if m.box == nil || m.cat.StateDir == "" || done == nil {
		return zero, ErrSSHFactor
	}
	identity := strings.ToLower(v.Principal)
	if v.ObjectID != "" {
		identity = "domain/" + v.ObjectID
		if v.Local {
			identity = "local/" + v.ObjectID
		}
	}
	id := cardID("ssh-review-factor/" + identity)
	path := filepath.Join(m.cat.StateDir, "ssh-factor-"+id)
	f := &m.reviewFactors
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if f.attempts == nil {
		f.attempts = map[string]*factorAttempt{}
	}
	for k, a := range f.attempts {
		if !now.Before(a.until) && !now.Before(a.retry) {
			delete(f.attempts, k)
		}
	}
	a := f.attempts[id]
	if a == nil {
		a = &factorAttempt{}
		f.attempts[id] = a
	}
	if !now.Before(a.retry) {
		a.failures = 0
		a.retry = now.Add(time.Minute)
	}
	if a.failures >= 5 {
		return zero, ErrSSHThrottle
	}

	var key sshFactor
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		raw, err := m.box.Open(nil, nil, data, []byte(id))
		if err != nil {
			return zero, ErrSSHFactor
		}
		defer clear(raw)
		if json.Unmarshal(raw, &key) != nil || key.Secret == "" || key.Last <= 0 {
			return zero, ErrSSHFactor
		}
		if prepare {
			return zero, nil
		}
	case errors.Is(err, os.ErrNotExist):
		if prepare {
			if a.owner != done || !now.Before(a.until) {
				a.secret = ""
			}
			opts := totp.GenerateOpts{Issuer: "Mayak SSH", AccountName: v.Principal}
			if a.secret != "" {
				raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(a.secret)
				if err != nil {
					return zero, ErrSSHFactor
				}
				opts.Secret = raw
			}
			otp, err := totp.Generate(opts)
			if err != nil {
				return zero, ErrSSHFactor
			}
			image, err := otp.Image(240, 240)
			var buf bytes.Buffer
			if err != nil || png.Encode(&buf, image) != nil {
				return zero, ErrSSHFactor
			}
			a.owner, a.secret, a.until = done, otp.Secret(), now.Add(3*time.Minute)
			return SSHReviewResult{Secret: a.secret, QR: base64.StdEncoding.EncodeToString(buf.Bytes())}, nil
		}
		if a.owner != done || a.secret == "" || !now.Before(a.until) {
			return zero, ErrSSHCode
		}
		key.Secret = a.secret
	default:
		return zero, ErrSSHFactor
	}
	// Check the current and preceding 30-second step, and commit the
	// high-water mark to disk before waking a waiting operator.
	match := int64(0)
	for _, t := range []time.Time{now, now.Add(-30 * time.Second)} {
		expected, err := totp.GenerateCode(key.Secret, t)
		if err != nil {
			return zero, ErrSSHFactor
		}
		if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			match = t.Unix() / 30
			break
		}
	}
	if match <= key.Last {
		a.failures++
		return zero, ErrSSHCode
	}
	key.Last = match
	raw, err := json.Marshal(key)
	if err != nil {
		return zero, ErrSSHFactor
	}
	defer clear(raw)
	tmp, err := os.CreateTemp(m.cat.StateDir, ".ssh-factor-*")
	if err != nil {
		return zero, ErrSSHFactor
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(m.box.Seal(nil, nil, raw, []byte(id)))
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err != nil || closeErr != nil || os.Rename(tmp.Name(), path) != nil {
		return zero, ErrSSHFactor
	}
	delete(f.attempts, id)
	return zero, nil
}
