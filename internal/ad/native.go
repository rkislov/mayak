package ad

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/rkislov/mayak/internal/rdpfile"
)

type NativeConfig struct {
	Host  string `json:"host"`
	Bind  string `json:"bind"`
	Ports []int  `json:"ports"`
	Cert  string `json:"cert"`
	Key   string `json:"key"`
}

func (n NativeConfig) validate(used map[int]bool) error {
	if runtime.GOOS != "linux" {
		return errors.New("входящий RDP требует Linux с memfd и /proc")
	}
	if len(n.Ports) == 0 || net.ParseIP(n.Bind) == nil || !filepath.IsAbs(n.Cert) || !filepath.IsAbs(n.Key) {
		return errors.New("для RDP-прокси нужны bind, ports и абсолютные пути cert и key")
	}
	for _, port := range n.Ports {
		if _, err := rdpfile.Encode(n.Host, port, "mk"); err != nil || port < 1024 || used[port] {
			return errors.New("проверьте адрес и выделенные порты RDP-прокси")
		}
		used[port] = true
	}
	return n.validateTLS()
}

func (n NativeConfig) validateTLS() error {
	pair, err := tls.LoadX509KeyPair(n.Cert, n.Key)
	if err != nil {
		return errors.New("проверьте сертификат и закрытый ключ RDP-прокси")
	}
	leaf := pair.Leaf
	if leaf == nil { // GODEBUG=x509keypairleaf=0
		leaf, err = x509.ParseCertificate(pair.Certificate[0])
	}
	now := time.Now()
	if err != nil || leaf.VerifyHostname(n.Host) != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return errors.New("проверьте ключ, срок и имя в сертификате RDP-прокси")
	}
	return nativeCertificateUsage(leaf)
}

// An omitted KU or EKU imposes no restriction. Client trust in the issuing
// CA is separate and cannot be established from the proxy's local trust store.
func nativeCertificateUsage(leaf *x509.Certificate) error {
	usage := x509.KeyUsageDigitalSignature
	if leaf.PublicKeyAlgorithm == x509.RSA {
		usage |= x509.KeyUsageKeyEncipherment
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&usage == 0 {
		return errors.New("назначение ключа сертификата RDP-прокси несовместимо с TLS")
	}
	if len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) == 0 ||
		slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) ||
		slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return nil
	}
	// Microsoft Remote Desktop Authentication is not a named Go ExtKeyUsage.
	rdpAuth := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 54, 1, 2}
	for _, oid := range leaf.UnknownExtKeyUsage {
		if oid.Equal(rdpAuth) {
			return nil
		}
	}
	return errors.New("сертификат RDP-прокси не разрешает серверную аутентификацию TLS или RDP")
}

type NativeProfile struct {
	Filename string    `json:"filename"`
	File     []byte    `json:"file"`
	Username string    `json:"username"`
	Code     string    `json:"code"`
	Expires  time.Time `json:"expires"`
}

var ErrCapacity = errors.New("нет свободного порта RDP-прокси или допуск уже выдан")

type nativeSession struct {
	port         int
	id, instance string
	visitor      Visitor
	control      bool
	expires      time.Time
	listener     *net.TCPListener
	cancel       context.CancelFunc
	done         <-chan struct{}
}

// The listener is reserved for just one browser authorization. One admission
// can create at most one connection to the target, even on parallel retries.
func (b *Broker) Issue(v Visitor, id string, done <-chan struct{}) (NativeProfile, error) {
	var empty NativeProfile
	b.mu.Lock()
	defer b.mu.Unlock()
	m := b.Directory
	pub := m.cat.Publisher
	if b.closed || pub == nil || pub.Native == nil || done == nil {
		return empty, ErrHidden
	}
	select {
	case <-done:
		return empty, ErrHidden
	default:
	}
	// Bind the object, role and publication to the same AD snapshot.
	var p publication
	var g Grant
	m.mu.RLock()
	m.visit(v, func(k string, d Desktop, grant Grant) {
		if d.Protocol == "rdp" && d.Port != 0 && cardID(k) == id {
			p, g = m.publications[k], grant
		}
	})
	m.mu.RUnlock()
	if p.Instance == "" || g.ID == "" {
		return empty, ErrHidden
	}
	v.ObjectID = g.ID
	if b.native == nil {
		b.native = make(map[int]*nativeSession)
	}
	for _, s := range b.native {
		if s.id == id && s.visitor.ObjectID == v.ObjectID {
			return empty, ErrCapacity
		}
	}
	n := pub.Native
	for _, port := range n.Ports {
		if b.native[port] != nil {
			continue
		}
		l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP(n.Bind), Port: port})
		if err != nil {
			continue
		}
		var uid [8]byte
		rand.Read(uid[:])
		user := "mk" + hex.EncodeToString(uid[:])
		file, err := rdpfile.Encode(n.Host, port, user)
		if err != nil {
			l.Close()
			return empty, err
		}
		ctx, cancel := context.WithCancel(context.Background())
		s := &nativeSession{
			port: port, id: id, instance: p.Instance, visitor: v, control: g.Operator,
			expires: time.Now().UTC().Add(2 * time.Minute), listener: l, cancel: cancel, done: done,
		}
		code := rand.Text()
		b.native[port] = s
		b.nativeWG.Add(1)
		go b.serveNative(ctx, s, rdpfile.Admission{Certificate: n.Cert, Key: n.Key, User: user, Code: code})
		return NativeProfile{Filename: "mayak.rdp", File: file, Username: user, Code: code, Expires: s.expires}, nil
	}
	return empty, ErrCapacity
}

func (s *nativeSession) current(m *Manager) (publication, bool) {
	select {
	case <-s.done:
		return publication{}, false
	default:
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var p publication
	m.visit(s.visitor, func(k string, d Desktop, g Grant) {
		if cardID(k) == s.id && s.control == g.Operator {
			p = m.publications[k]
		}
	})
	return p, p.Instance != "" && p.Instance == s.instance
}

func (b *Broker) serveNative(ctx context.Context, s *nativeSession, auth rdpfile.Admission) {
	defer b.nativeWG.Done()
	defer func() {
		s.cancel()
		s.listener.Close()
		b.mu.Lock()
		delete(b.native, s.port)
		b.mu.Unlock()
	}()
	context.AfterFunc(ctx, func() { s.listener.Close() })
	established := make(chan struct{})
	go func() {
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		timer := time.NewTimer(time.Until(s.expires))
		defer timer.Stop()
		active := (<-chan struct{})(established)
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.done:
				s.cancel()
				return
			case <-timer.C:
				s.cancel()
				return
			case <-active:
				timer.Stop()
				active = nil
			case <-tick.C:
				if _, ok := s.current(b.Directory); !ok {
					s.cancel()
					return
				}
			}
		}
	}()
	log.Printf("RDP · временный допуск %q, стол %s, управление %t", s.visitor.Principal, s.id, s.control)
	// Some clients probe the port before starting CredSSP. Bound both the
	// number of incomplete connections and the absolute admission lifetime.
	for attempt := 0; attempt < 4; attempt++ {
		c, err := s.listener.AcceptTCP()
		if err != nil {
			return
		}
		socket, err := c.File()
		c.Close()
		if err != nil {
			return
		}
		used := b.nativePeer(ctx, s, auth, socket, established)
		if used || ctx.Err() != nil {
			return
		}
	}
}

// Child fd 3 is the accepted RDP socket. fd 4 signals completion of NLA.
// The target credentials never enter the inbound authentication exchange.
func (b *Broker) nativePeer(ctx context.Context, s *nativeSession, auth rdpfile.Admission, socket *os.File, established chan struct{}) bool {
	defer socket.Close()
	m := b.Directory
	wait, signal, err := os.Pipe()
	if err != nil {
		return true
	}
	defer wait.Close()
	defer signal.Close()
	childCtx, stop := context.WithCancel(ctx)
	defer stop()
	cmd := exec.CommandContext(childCtx, m.cat.Publisher.Binary, "-native-peer")
	cmd.ExtraFiles = []*os.File{socket, signal}
	in, err := cmd.StdinPipe()
	if err != nil {
		return true
	}
	defer in.Close()
	// Once authenticated, EOF revokes the worker and lets it send the RDP
	// disconnect sequence. Keep a hard bound even if the transport stalls.
	cmd.Cancel = func() error {
		select {
		case <-established:
			return in.Close()
		default:
			return cmd.Process.Kill()
		}
	}
	cmd.WaitDelay = 350 * time.Millisecond
	if err := cmd.Start(); err != nil {
		return true
	}
	signal.Close()
	socket.Close()
	enc := json.NewEncoder(in)
	deadline := time.AfterFunc(60*time.Second, stop)
	if err = enc.Encode(auth); err != nil {
		stop()
	}
	var ready [1]byte
	_, err = io.ReadFull(wait, ready[:])
	deadline.Stop()
	if err != nil || ready[0] != 1 {
		stop()
		cmd.Wait()
		return false
	}
	s.listener.Close()
	p, ok := s.current(m)
	if !ok || !time.Now().Before(s.expires) || ctx.Err() != nil {
		stop()
		cmd.Wait()
		return true
	}
	close(established)
	if err = m.sendTarget(enc, p, s.control); err != nil {
		stop()
		cmd.Wait()
		return true
	}
	log.Printf("RDP · клиент вошёл %q, стол %s", s.visitor.Principal, s.id)
	result := cmd.Wait()
	log.Printf("RDP · сеанс завершён %q, стол %s, отменён %t, результат %v", s.visitor.Principal, s.id, ctx.Err() != nil, result)
	return true
}

func (m *Manager) sendTarget(enc *json.Encoder, p publication, control bool) error {
	dst, err := m.cat.Publisher.destination(p.Spec)
	if err != nil {
		return err
	}
	password, err := m.box.Open(nil, nil, p.Sealed, p.binding())
	if err != nil {
		return err
	}
	defer clear(password)
	return enc.Encode(rdpfile.Destination{
		Address: p.Target, User: p.User, Domain: p.Domain, Password: password,
		CA: dst.CA, Kerberos: p.Auth == "kerberos", Control: control && p.Control,
	})
}
