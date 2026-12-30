package ad

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"slices"
	"time"

	"github.com/rkislov/mayak/internal/sshgate"
	"golang.org/x/crypto/ssh"
)

// A token is only valid on the authenticated browser session that issued it.
// Native clients instead prove possession of a separate short-lived password.
type SSHAdmission struct {
	Token       string    `json:"token,omitempty"`
	Expires     time.Time `json:"expires"`
	Host        string    `json:"host,omitempty"`
	Port        int       `json:"port,omitempty"`
	Username    string    `json:"username,omitempty"`
	Code        string    `json:"code,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
}

type sshSession struct {
	rec          *sshRecording
	review       *sshReview
	target       string
	destination  destination
	version      string
	remote       string
	menu         bool
	visitor      Visitor
	id, instance string
	done         <-chan struct{}
	ctx          context.Context
	cancel       context.CancelFunc
	activated    chan struct{}
	expires      time.Time
	listener     *net.TCPListener
}

// Admission and activation must agree about this visitor's effective policy.
// Group names, unrelated rules and reviewer edits are not part of the version.
type sshBinding struct {
	recording bool
	policy    sshgate.Policy
	version   string
}

// Call with m.mu held so the target grant and command groups are evaluated
// against the same directory snapshot.
func (m *Manager) sshBindingLocked(d destination, v Visitor) sshBinding {
	recording, p := m.sshEffectiveAccessLocked(d, v)
	if p.Mode == "" {
		p.Mode = "interactive"
	}
	ordered := func(names []string) []string {
		copy := append([]string(nil), names...)
		slices.Sort(copy)
		return copy
	}
	key := sshgate.Policy{Mode: p.Mode, Allow: ordered(p.Allow), Deny: ordered(p.Deny), Alert: ordered(p.Alert)}
	// An explicit denial has priority regardless of the allow checkbox.
	key.Allow = slices.DeleteFunc(key.Allow, func(name string) bool { return slices.Contains(key.Deny, name) })
	key.Catalog = p.Catalog.Effective(key.Allow)
	key.ChatApproval = p.ChatApproval
	key.RequireObserver = p.RequireObserver
	key.Approval = slices.DeleteFunc(ordered(p.Approval), func(name string) bool { return !slices.Contains(key.Allow, name) })
	p.Approval = key.Approval
	raw, _ := json.Marshal(struct {
		Recording bool
		Policy    sshgate.Policy
	}{recording, key})
	digest := sha256.Sum256(raw)
	return sshBinding{recording: recording, policy: p, version: hex.EncodeToString(digest[:])}
}

func (s *sshSession) bind(m *Manager) (publication, sshBinding, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p := s.publicationLocked(m)
	if p.Instance == "" {
		return publication{}, sshBinding{}, false
	}
	d, err := m.cat.Publisher.destination(p.Spec)
	if err != nil || !d.Control {
		return publication{}, sshBinding{}, false
	}
	binding := m.sshBindingLocked(d, s.visitor)
	s.instance, s.target, s.destination, s.version = p.Instance, d.Target, d, binding.version
	return p, binding, true
}

// Called with b.mu held immediately after publishing the immutable settings.
// All paths register here before any asynchronous work, including a potentially
// slow agent request. Lock order is b.mu then m.mu, never the recording lock.
func (b *Broker) reconcileSSHPoliciesLocked() {
	for key, s := range b.ssh {
		if _, ok := s.current(b.Directory); !ok {
			s.cancel()
			if s.listener != nil {
				s.listener.Close()
			}
			delete(b.ssh, key)
		}
	}
}

func (s *sshSession) current(m *Manager) (publication, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return s.currentLocked(m)
}

func (s *sshSession) currentLocked(m *Manager) (publication, bool) {
	p := s.publicationLocked(m)
	return p, p.Instance != "" && s.instance == p.Instance && s.version != "" &&
		s.version == m.sshBindingLocked(s.destination, s.visitor).version
}

func (s *sshSession) publicationLocked(m *Manager) publication {
	select {
	case <-s.done:
		return publication{}
	default:
	}
	var p publication
	m.visit(s.visitor, func(k string, d Desktop, g Grant) {
		if d.Protocol == "ssh" && d.Control && g.Operator && cardID(k) == s.id {
			p = m.publications[k]
		}
	})
	return p
}

func (s *sshSession) client() string {
	if s.menu {
		return "меню"
	}
	if s.listener != nil {
		return "OpenSSH"
	}
	return "web"
}

func (b *Broker) IssueSSH(v Visitor, id string, done <-chan struct{}, native bool) (SSHAdmission, error) {
	return b.IssueSSHWithPolicy(v, id, done, native, "")
}

var ErrSSHPolicyChanged = errors.New("настройки SSH изменились, обновите список подключений")

// expected is the version shown in the portal's notice, "off" for metadata
// only, or empty for API clients that predate conditional admissions.
func (b *Broker) IssueSSHWithPolicy(v Visitor, id string, done <-chan struct{}, native bool, expected string) (SSHAdmission, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var empty SSHAdmission
	if b.closed || done == nil || v.ObjectID == "" || b.Directory == nil || b.Directory.cat.Publisher == nil {
		return empty, ErrHidden
	}
	s := &sshSession{visitor: v, id: id, done: done, activated: make(chan struct{})}
	p, binding, ok := s.bind(b.Directory)
	if !ok || p.Auth == "agent" {
		return empty, ErrHidden
	}
	version := "off"
	if binding.recording {
		version = binding.version
	}
	if expected != "" && expected != version {
		return empty, ErrSSHPolicyChanged
	}
	cfg := b.Directory.cat.Publisher.SSH
	if native && (cfg == nil || cfg.signer == nil || len(cfg.Ports) == 0) {
		return empty, ErrHidden
	}
	if len(b.ssh) >= 256 {
		return empty, ErrCapacity
	}
	for _, other := range b.ssh {
		if !other.menu && other.ctx.Err() == nil && other.visitor.ObjectID == v.ObjectID && other.id == id && (other.listener != nil) == native {
			return empty, ErrCapacity
		}
	}
	key := rand.Text()
	a := SSHAdmission{Token: key, Expires: time.Now().UTC().Add(30 * time.Second)}
	if native {
		for _, port := range cfg.Ports {
			listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP(cfg.Bind), Port: port})
			if err != nil {
				continue
			}
			var uid [8]byte
			rand.Read(uid[:])
			s.listener = listener
			a = SSHAdmission{Host: cfg.Host, Port: port, Username: "mk" + hex.EncodeToString(uid[:]), Code: rand.Text(),
				Expires: time.Now().UTC().Add(2 * time.Minute), Fingerprint: ssh.FingerprintSHA256(cfg.signer.PublicKey())}
			break
		}
		if s.listener == nil {
			return empty, ErrCapacity
		}
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.expires = a.Expires
	if b.ssh == nil {
		b.ssh = make(map[string]*sshSession)
	}
	b.ssh[key] = s
	log.Printf("SSH · допуск %s, пользователь %q, подключение %s", s.client(), v.Principal, id)
	b.sshWG.Go(func() { b.watchSSH(key, s) })
	if native {
		b.sshWG.Go(func() { b.serveSSH(s, cfg.signer, a) })
	}
	return a, nil
}

func (b *Broker) watchSSH(key string, s *sshSession) {
	defer func() {
		s.cancel()
		if s.listener != nil {
			s.listener.Close()
		}
		b.mu.Lock()
		delete(b.ssh, key)
		b.mu.Unlock()
	}()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	// Menu selections are already consumed when registered. They need the
	// same revocation checks, including while waiting for an agent signer.
	var expires <-chan time.Time
	if !s.menu {
		timer := time.NewTimer(time.Until(s.expires))
		defer timer.Stop()
		expires = timer.C
	}
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.done:
			return
		case <-expires:
			select {
			case <-s.activated:
			default:
				return
			}
		case <-tick.C:
			if _, ok := s.current(b.Directory); !ok {
				return
			}
		}
	}
}

// The broker lock serializes consumption, not network I/O. Both transports
// recheck the account and publication version before reading the credential.
func (b *Broker) claimSSH(s *sshSession) (publication, error) {
	select {
	case <-s.activated:
		return publication{}, ErrHidden
	default:
	}
	p, ok := s.current(b.Directory)
	if !ok || b.closed || s.ctx.Err() != nil || !time.Now().Before(s.expires) {
		return publication{}, ErrHidden
	}
	close(s.activated)
	if s.listener != nil {
		s.listener.Close()
	}
	return p, nil
}

func (b *Broker) connectSSH(s *sshSession, p publication, cols, rows int) (*sshgate.Shell, error) {
	m := b.Directory
	dst, err := m.cat.Publisher.destination(p.Spec)
	if err != nil || p.Protocol != "ssh" || !dst.Control || !sshgate.ValidSize(cols, rows) {
		return nil, ErrHidden
	}
	t, err := b.sshTarget(s, p, dst, cols, rows)
	if err != nil {
		return nil, err
	}
	secret, err := m.box.Open(nil, nil, p.Sealed, p.binding())
	if err != nil {
		return nil, ErrHidden
	}
	defer clear(secret)
	t.Secret = secret
	shell, err := s.loginSSH(sshgate.Open(s.ctx, t, cols, rows))
	if err != nil {
		return nil, err
	}
	if _, ok := s.current(m); !ok || s.ctx.Err() != nil {
		shell.Close()
		return nil, ErrHidden
	}
	log.Printf("SSH · вход %s, пользователь %q, подключение %s", s.client(), s.visitor.Principal, s.id)
	return shell, nil
}

func (b *Broker) serveSSH(s *sshSession, signer ssh.Signer, a SSHAdmission) {
	defer s.cancel()
	for attempt := 0; attempt < 4; attempt++ {
		c, err := s.listener.AcceptTCP()
		if err != nil {
			return
		}
		s.remote = c.RemoteAddr().String()
		err = sshgate.ServeContext(s.ctx, c, signer, a.Username, a.Code, func(client context.Context, cols, rows int) (*sshgate.Shell, error) {
			stop := context.AfterFunc(client, s.cancel)
			defer stop()
			b.mu.Lock()
			p, err := b.claimSSH(s)
			b.mu.Unlock()
			if err != nil {
				return nil, err
			}
			return b.connectSSH(s, p, cols, rows)
		})
		select {
		case <-s.activated:
			b.endSSH(s, err)
			return
		default:
			log.Printf("SSH · отказ до открытия терминала %s, подключение %s", s.client(), s.id)
			// A successful login spends the code even if the client exits
			// without requesting a shell, or asks for a denied subsystem.
			if !errors.Is(err, sshgate.ErrHandshake) {
				return
			}
		}
	}
}

func (b *Broker) endSSH(s *sshSession, err error) {
	b.finishSSH(s, err)
	// Neither remote errors nor terminal contents belong in the event log.
	result := "завершён"
	if s.ctx.Err() != nil {
		result = "отозван или прерван"
	} else if err != nil {
		result = "ошибка соединения"
	}
	log.Printf("SSH · %s %s, пользователь %q, подключение %s", s.client(), result, s.visitor.Principal, s.id)
}

// WebSSH runs the terminal bridge for exactly one valid browser admission.
func (b *Broker) WebSSH(ctx context.Context, v Visitor, id, token, remote string, done <-chan struct{}, cols, rows int,
	bridge func(context.Context, *sshgate.Shell) error) (err error) {
	b.mu.Lock()
	s := b.ssh[token]
	if s == nil || s.menu || s.listener != nil || s.done != done || s.visitor != v || s.id != id || ctx.Err() != nil || !sshgate.ValidSize(cols, rows) {
		b.mu.Unlock()
		return ErrHidden
	}
	p, err := b.claimSSH(s)
	if err != nil {
		b.mu.Unlock()
		return err
	}
	b.sshWG.Add(1)
	b.mu.Unlock()
	defer b.sshWG.Done()
	defer s.cancel()
	s.remote = remote
	defer func() { b.endSSH(s, err) }()
	stop := context.AfterFunc(ctx, s.cancel)
	defer stop()
	shell, err := b.connectSSH(s, p, cols, rows)
	if err != nil {
		return err
	}
	defer shell.Close()
	return bridge(s.ctx, shell)
}
