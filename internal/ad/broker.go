package ad

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// WebTLS contains only deployment parameters shared by local viewer processes.
type WebTLS struct {
	Cert, Key, SPN, Keytab string
}

type Broker struct {
	Directory    *Manager
	DomainAdmins []string
	TLS          WebTLS
	mu           sync.Mutex
	running      map[int]*process
	closed       bool
	native       map[int]*nativeSession
	nativeWG     sync.WaitGroup
	ssh          map[string]*sshSession
	sshWG        sync.WaitGroup
	sshActive    map[string]*sshSession
	sshNotices   sshNoticeSignal
	stopMenu     context.CancelFunc
	stopDelivery context.CancelFunc
	db           map[string]*dbSession
	dbWG         sync.WaitGroup
}

type process struct {
	cmd      *exec.Cmd
	instance string
	ready    chan struct{}
	exited   chan struct{}
	ok       bool
}

var ErrHidden = errors.New("рабочий стол недоступен")
var errStart = errors.New("нет соединения с рабочим столом. Проверьте адрес, сертификат и учётные данные")

func (b *Broker) lookup(v Visitor, id string) (Desktop, publication, error) {
	m := b.Directory
	m.mu.RLock()
	defer m.mu.RUnlock()
	var desk Desktop
	var pub publication
	m.visit(v, func(k string, d Desktop, g Grant) {
		if cardID(k) == id {
			desk, pub = d, m.publications[k]
		}
	})
	if desk.Port == 0 {
		return Desktop{}, publication{}, ErrHidden
	}
	return desk, pub, nil
}

// Open shares the same authenticated remote session across authorized viewers.
// No target address, local port, credential or command line is accepted here.
func (b *Broker) Open(ctx context.Context, v Visitor, id string) (int, error) {
	b.mu.Lock()
	if b.closed || ctx.Err() != nil {
		b.mu.Unlock()
		return 0, ErrHidden
	}
	d, p, err := b.lookup(v, id)
	if err != nil || p.Instance == "" {
		b.mu.Unlock()
		return d.Port, err
	}
	if b.running == nil {
		b.running = make(map[int]*process)
	}
	proc := b.running[p.Port]
	if proc != nil {
		select {
		case <-proc.exited:
			proc = nil
		default:
		}
	}
	if proc != nil && proc.instance != p.Instance {
		proc.cmd.Process.Kill()
		<-proc.exited
		proc = nil
	}
	if proc == nil {
		proc, err = b.spawn(p)
		if err == nil {
			b.running[p.Port] = proc
		}
	}
	b.mu.Unlock()
	if err != nil {
		return 0, errStart
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-proc.exited:
		return 0, errStart
	case <-proc.ready:
		if !proc.ok {
			return 0, errStart
		}
	case <-time.After(45 * time.Second):
		return 0, errStart
	}
	_, current, err := b.lookup(v, id)
	if err != nil || current.Instance != p.Instance {
		return 0, ErrHidden
	}
	return p.Port, nil
}

func (b *Broker) spawn(p publication) (*process, error) {
	m := b.Directory
	dst, err := m.cat.Publisher.destination(p.Spec)
	if err != nil {
		return nil, err
	}
	secret, err := m.box.Open(nil, nil, p.Sealed, p.binding())
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	args := []string{"-port", strconv.Itoa(p.Port), "-cert", b.TLS.Cert, "-key", b.TLS.Key,
		"-web-spn", b.TLS.SPN, "-web-keytab", b.TLS.Keytab, "-web-policy", filepath.Join(m.cat.StateDir, "policy.sock"),
		"-web-instance", p.Instance, "-ca", dst.CA}
	if p.Control {
		args = append(args, "-control")
	}
	if p.Protocol == "rdp" {
		args = append(args, "-user", p.User, "-domain", p.Domain, "-rdp-auth", p.Auth)
	} else {
		args = append(args, "-spice-mouse", p.Mouse)
	}
	cmd := exec.Command(m.cat.Publisher.Binary, append(args, p.Protocol, p.Target)...)
	// fd 3 reports readiness only after verified login and the first frame.
	// stdin remains open as a lifetime signal. No secrets in arguments or logs.
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer w.Close()
	cmd.ExtraFiles = []*os.File{w}
	in, err := cmd.StdinPipe()
	if err != nil {
		r.Close()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		r.Close()
		in.Close()
		return nil, err
	}
	proc := &process{cmd: cmd, instance: p.Instance, ready: make(chan struct{}), exited: make(chan struct{})}
	go func() {
		cmd.Wait()
		close(proc.exited)
	}()
	go func() {
		defer close(proc.ready)
		defer r.Close()
		var buf [1]byte
		_, err := io.ReadFull(r, buf[:])
		proc.ok = err == nil && buf[0] == 1
	}()
	if _, err = in.Write(secret); err == nil {
		_, err = fmt.Fprintln(in)
	}
	if err != nil {
		cmd.Process.Kill()
		return nil, err
	}
	return proc, nil
}

// Stop changed and deleted targets before their local ports can be reused.
// The policy socket independently rejects outdated instances.
func (b *Broker) Reconcile() {
	b.mu.Lock()
	defer b.mu.Unlock()
	m := b.Directory
	for _, s := range b.db {
		if _, ok := s.current(); b.closed || !ok {
			s.cancel()
		}
	}
	for _, s := range b.ssh {
		if _, ok := s.current(m); b.closed || !ok {
			s.cancel()
		}
	}
	for _, s := range b.native {
		if _, ok := s.current(m); !ok || b.closed {
			s.cancel()
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for port, proc := range b.running {
		keep := false
		for k, p := range m.publications {
			if p.Port == port && p.Instance == proc.instance && m.state.Settings.Enabled && len(m.state.Settings.Rules[k]) != 0 {
				keep = true
				break
			}
		}
		if !keep || b.closed {
			proc.cmd.Process.Kill()
			<-proc.exited
			delete(b.running, port)
		}
	}
}

func (b *Broker) Close() {
	b.mu.Lock()
	b.closed = true
	if b.stopDelivery != nil {
		b.stopDelivery()
	}
	if b.stopMenu != nil {
		b.stopMenu()
	}
	b.mu.Unlock()
	b.Reconcile()
	b.nativeWG.Wait()
	b.sshWG.Wait()
	b.dbWG.Wait()
	if b.Directory != nil && b.Directory.sshAudit != nil {
		b.Directory.sshAudit.Close()
	}
	if b.Directory != nil && b.Directory.audit != nil {
		b.Directory.audit.Close()
	}
}
