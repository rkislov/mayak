package ad

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/rkislov/mayak/internal/rdpfile"
)

func reserveNativePort(t *testing.T) (*net.TCPListener, int) {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, l.Addr().(*net.TCPAddr).Port
}

func nativeBroker(t *testing.T) (*Broker, Visitor, string) {
	t.Helper()
	m := publisherManager(t)
	rdp := rdpSpec()
	spice := Spec{Scope: Scope{Protocol: "spice", Target: "localhost:5901"}, Name: "SPICE", Mouse: "auto"}
	s := m.State().Settings
	for _, spec := range []Spec{rdp, spice} {
		if err := m.Edit(t.Context(), Edit{Revision: m.Inventory().Revision, Spec: spec, Secret: "test-target-secret"}); err != nil {
			t.Fatal(err)
		}
	}
	s.Revision = m.Inventory().Revision
	s.Enabled = true
	s.Rules[rdp.Key()] = map[string]string{guid(1): "control"}
	s.Rules[spice.Key()] = map[string]string{guid(1): "view"}
	if err := m.Save(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	// No native worker or TLS stack is needed to exercise a pending grant.
	l, port := reserveNativePort(t)
	l.Close()
	m.cat.Publisher.Native = &NativeConfig{Host: "proxy.lab.example", Bind: "127.0.0.1", Ports: []int{port}}
	b := &Broker{Directory: m}
	t.Cleanup(b.Close)
	return b, Visitor{Principal: login, Authenticated: time.Now()}, cardID(rdp.Key())
}

func waitNativeRelease(t *testing.T, b *Broker) {
	t.Helper()
	finished := make(chan struct{})
	go func() {
		b.nativeWG.Wait()
		close(finished)
	}()
	select {
	case <-finished:
		b.mu.Lock()
		defer b.mu.Unlock()
		if len(b.native) != 0 {
			t.Fatal("proxy port not released")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("native grant outlived revocation")
	}
}

func TestNativeIssueAndCapacity(t *testing.T) {
	b, v, id := nativeBroker(t)
	m := b.Directory
	n := m.cat.Publisher.Native
	cards, _ := m.Cards(v)
	if len(cards) != 2 || !cards[0].Native || cards[1].Native {
		t.Fatal("only the authorized managed RDP desktop should offer a profile")
	}
	busy, port := reserveNativePort(t)
	n.Ports = []int{port}
	done := make(chan struct{})
	if _, err := b.Issue(v, id, done); !errors.Is(err, ErrCapacity) {
		t.Fatal("occupied port", err)
	}
	spare, sparePort := reserveNativePort(t)
	spare.Close()
	n.Ports = append(n.Ports, sparePort)
	before := time.Now()
	profile, err := b.Issue(v, id, done)
	if err != nil {
		t.Fatal(err)
	}
	if profile.Filename != "mayak.rdp" || profile.Code == "" || profile.Expires.Before(before.Add(2*time.Minute)) || profile.Expires.After(time.Now().Add(2*time.Minute)) {
		t.Fatal("invalid one-time admission metadata")
	}
	expected, err := rdpfile.Encode(n.Host, sparePort, profile.Username)
	if err != nil || !bytes.Equal(profile.File, expected) {
		t.Fatal("download must contain only the proxy profile")
	}
	b.mu.Lock()
	pending := b.native[sparePort]
	b.mu.Unlock()
	if pending == nil || pending.visitor.ObjectID != guid(1000) || !pending.control {
		t.Fatal("missing AD object or operator binding")
	}
	busy.Close()
	if _, err := b.Issue(v, id, make(chan struct{})); !errors.Is(err, ErrCapacity) {
		t.Fatal("duplicate grant accepted even though a port became available", err)
	}
	close(done)
	waitNativeRelease(t, b)
	next, err := b.Issue(v, id, make(chan struct{}))
	if err != nil || next.Code == profile.Code || next.Username == profile.Username {
		t.Fatal("new admission must have fresh credentials", err)
	}
	b.Close()
	if _, err := b.Issue(v, id, make(chan struct{})); !errors.Is(err, ErrHidden) {
		t.Fatal("issuance after shutdown", err)
	}
}

func TestNativeRefusesUnauthorizedProfiles(t *testing.T) {
	b, v, id := nativeBroker(t)
	done := make(chan struct{})
	closed := make(chan struct{})
	close(closed)
	deny := func(visitor Visitor, desktop string, session <-chan struct{}) {
		t.Helper()
		p, err := b.Issue(visitor, desktop, session)
		if !errors.Is(err, ErrHidden) || p.Code != "" || p.Username != "" || len(p.File) != 0 {
			t.Fatal("expected a denial with no profile or credentials", err)
		}
	}
	deny(v, id, nil)
	deny(v, id, closed)
	deny(v, "missing", done)
	deny(v, cardID((Scope{Protocol: "spice", Target: "localhost:5901"}).Key()), done)
	deny(Visitor{Principal: "other@LAB.EXAMPLE", Authenticated: v.Authenticated}, id, done)
	deny(Visitor{Principal: login, Authenticated: time.Unix(1, 0)}, id, done)
	deny(Visitor{Principal: login, Authenticated: v.Authenticated, ObjectID: guid(2000)}, id, done)
	b.Directory.cat.Publisher.Native = nil
	deny(v, id, done)
}

func TestNativeGrantRevocation(t *testing.T) {
	b, v, id := nativeBroker(t)
	m := b.Directory
	done := make(chan struct{})
	if _, err := b.Issue(v, id, done); err != nil {
		t.Fatal(err)
	}
	s := m.State().Settings
	s.Rules[rdpSpec().Key()][guid(1)] = "view"
	if err := m.Save(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	b.Reconcile()
	waitNativeRelease(t, b)
	if _, err := b.Issue(v, id, done); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	pending := b.native[m.cat.Publisher.Native.Ports[0]]
	b.mu.Unlock()
	if pending == nil || pending.control {
		t.Fatal("downgraded grant retained input permission")
	}
	// Background AD sync changes must revoke access even without Reconcile.
	s = m.State().Settings
	delete(s.Rules, rdpSpec().Key())
	if err := m.Save(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	waitNativeRelease(t, b)
	if _, err := b.Issue(v, id, done); !errors.Is(err, ErrHidden) {
		t.Fatal("issued profile after group access was removed", err)
	}
}

// Hold the peer between admission and activation. Changing AD permissions
// at this point must prevent the target message even before the next poll.
func TestNativeActivationBoundary(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("requires inherited Unix descriptors")
	}
	for _, mode := range []string{"allow", "revoke", "replace"} {
		t.Run(mode, func(t *testing.T) {
			b, v, id := nativeBroker(t)
			m := b.Directory
			pub := m.cat.Publisher
			pub.Binary = filepath.Join(t.TempDir(), "peer")
			const peer = `#!/bin/sh
set -eu
test "$1" = -native-peer
IFS= read -r admission
case "$admission" in *Password*|*lab.example*) exit 1 ;; esac
printf A >&3
IFS= read -r activate <&3
printf '\001' >&4
IFS= read -r target
case "$target" in *pc.lab.example*Password*Control*true*) printf T >&3 ;; esac
if ! IFS= read -r finish; then printf D >&3; fi
`
			if err := os.WriteFile(pub.Binary, []byte(peer), 0700); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			if _, err := b.Issue(v, id, done); err != nil {
				t.Fatal(err)
			}
			c, err := net.DialTimeout("tcp", net.JoinHostPort(pub.Native.Bind, strconv.Itoa(pub.Native.Ports[0])), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			var signal [1]byte
			if _, err = io.ReadFull(c, signal[:]); err != nil || signal[0] != 'A' {
				t.Fatal("expected admission only", err)
			}
			switch mode {
			case "revoke":
				s := m.State().Settings
				delete(s.Rules, rdpSpec().Key())
				if err := m.Save(t.Context(), s); err != nil {
					t.Fatal(err)
				}
			case "replace":
				edit := Edit{Revision: m.Inventory().Revision, Original: rdpSpec().Key(), Spec: rdpSpec(), Secret: "replacement"}
				if err := m.Edit(t.Context(), edit); err != nil {
					t.Fatal(err)
				}
			}
			io.WriteString(c, "activate\n")
			_, err = io.ReadFull(c, signal[:])
			if mode == "allow" {
				if err != nil || signal[0] != 'T' {
					t.Fatal("missing authorized target", err)
				}
				close(done)
				if _, err := io.ReadFull(c, signal[:]); err != nil || signal[0] != 'D' {
					t.Fatal("expected stdin EOF for orderly disconnect", err)
				}
			} else if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("expected revocation before target delivery", err)
			}
			waitNativeRelease(t, b)
		})
	}
}

func nativeCertificate(t *testing.T, from, until time.Time) NativeConfig {
	t.Helper()
	return nativeCertificateWithTemplate(t, x509.Certificate{NotBefore: from, NotAfter: until})
}

func nativeCertificateWithTemplate(t *testing.T, cert x509.Certificate) NativeConfig {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const host = "proxy.lab.example"
	cert.SerialNumber = big.NewInt(1)
	cert.DNSNames = []string{host}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	put := func(name, kind string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return NativeConfig{
		Host: host, Bind: "127.0.0.1", Ports: []int{43389},
		Cert: put("proxy.pem", "CERTIFICATE", der), Key: put("proxy.key", "PRIVATE KEY", private),
	}
}

func TestNativeCertificateUsage(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name string
		ku   x509.KeyUsage
		eku  []x509.ExtKeyUsage
		oids []asn1.ObjectIdentifier
		ok   bool
	}{
		{"unrestricted", 0, nil, nil, true},
		{"server", x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, nil, true},
		{"any purpose", 0, []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, nil, true},
		{"Microsoft RDP", x509.KeyUsageDigitalSignature, nil, []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 54, 1, 2}}, true},
		{"client only", x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, false},
		{"unknown only", 0, nil, []asn1.ObjectIdentifier{{1, 2, 3, 4}}, false},
		{"CA use only", x509.KeyUsageCertSign, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil, false},
		{"encipherment only with ECDSA", x509.KeyUsageKeyEncipherment, nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := nativeCertificateWithTemplate(t, x509.Certificate{
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				KeyUsage: tc.ku, ExtKeyUsage: tc.eku, UnknownExtKeyUsage: tc.oids,
			})
			if err := cfg.validateTLS(); (err == nil) != tc.ok {
				t.Fatalf("want accepted=%t, got %v", tc.ok, err)
			}
		})
	}
	rsa := &x509.Certificate{PublicKeyAlgorithm: x509.RSA, KeyUsage: x509.KeyUsageKeyEncipherment}
	if err := nativeCertificateUsage(rsa); err != nil {
		t.Fatal(err)
	}
}

func TestNativeTLSConfig(t *testing.T) {
	now := time.Now()
	cfg := nativeCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
	t.Run("valid", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("the native listener is supported on Linux")
		}
		used := make(map[int]bool)
		if err := cfg.validate(used); err != nil || !used[cfg.Ports[0]] {
			t.Fatal("valid certificate and port rejected", err)
		}
	})
	expired := nativeCertificate(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
	future := nativeCertificate(t, now.Add(time.Hour), now.Add(2*time.Hour))
	for name, edit := range map[string]func(*NativeConfig){
		"wrong host":      func(n *NativeConfig) { n.Host = "another.lab.example" },
		"wrong key":       func(n *NativeConfig) { n.Key = expired.Key },
		"relative path":   func(n *NativeConfig) { n.Cert = "proxy.pem" },
		"expired":         func(n *NativeConfig) { *n = expired },
		"future":          func(n *NativeConfig) { *n = future },
		"invalid bind":    func(n *NativeConfig) { n.Bind = "localhost" },
		"empty ports":     func(n *NativeConfig) { n.Ports = nil },
		"repeated port":   func(n *NativeConfig) { n.Ports = []int{43389, 43389} },
		"HTTPS overlap":   func(n *NativeConfig) { n.Ports = []int{9445} },
		"privileged port": func(n *NativeConfig) { n.Ports = []int{443} },
	} {
		t.Run(name, func(t *testing.T) {
			n := cfg
			edit(&n)
			if err := n.validate(map[int]bool{9445: true}); err == nil {
				t.Fatal("invalid native config accepted")
			}
		})
	}
}
