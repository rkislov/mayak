package dbaudit

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testEvent() Event {
	return Event{
		Session: sessionA, Connection: sessionB, Kind: "denied", Status: "denied", Alert: true,
		User: "local:operator", Protocol: "postgres", Role: "analyst", Database: "lab", Client: "web",
		Rule: "sql-policy", SQL: "SELECT 'private-sql'", Message: "private-message",
		SQLFacts: json.RawMessage(`{"groups":["private-group"]}`),
		Data:     json.RawMessage(`{"params":["private-password"],"rows":["private-data"]}`),
	}
}

func TestSQLSimulationCEF(t *testing.T) {
	e := Event{Session: sessionA, Connection: sessionB, User: "local:admin", Kind: "policy", Status: "ok",
		Client: "web", Rule: "simulation", Message: "private-summary"}
	msg := cef(e)
	if !strings.Contains(msg, "|db-policy|") || !strings.Contains(msg, "cs5=simulation") ||
		!strings.Contains(msg, "suser=local:admin") || strings.Contains(msg, "private") {
		t.Fatal("invalid simulation metadata")
	}
}

func TestCEFAllowlist(t *testing.T) {
	e := testEvent()
	e.At, e.Seq = time.Now().UTC(), 1
	msg := cef(e)
	for _, field := range []string{
		"<131>1 ", " - mayak - db-audit - CEF:0|Mayak|Mayak|1|db-denied|Database denied|8|",
		"suser=local:operator", "cs1=" + sessionA, "cs2=" + sessionB, "app=postgres",
		"cs3=lab", "cs4=analyst", "cs5=sql-policy", "cs6=web", "outcome=denied",
	} {
		if !strings.Contains(msg, field) {
			t.Errorf("missing %s", field)
		}
	}
	if strings.Contains(msg, "private") || strings.Contains(msg, "SELECT") {
		t.Fatal("event payload exported")
	}
	e.Kind, e.Client = "video", "dbeaver"
	if msg := cef(e); !strings.Contains(msg, "|db-video|") || !strings.Contains(msg, "cs6=dbeaver") || strings.Contains(msg, "private") {
		t.Fatal("unsafe video CEF")
	}
	injected := "bad\nname=private|\\"
	e.Client, e.User, e.Protocol, e.Status, e.Role = injected, injected, injected, injected, injected
	e.Rule, e.Database, e.Session, e.Connection = injected, injected, injected, injected
	if msg := cef(e); strings.Contains(msg, "private") || strings.ContainsAny(msg, "\n\r\\") {
		t.Fatal("CEF extension injection")
	}
	for _, kind := range []string{"ui", "input", "other", injected} {
		e.Kind = kind
		if cef(e) != "" {
			t.Fatal("unexpected event exported")
		}
	}
}

func TestSyslogConfiguration(t *testing.T) {
	for _, c := range []Config{
		{Transport: "udp", Address: "192.0.2.1:514"},
		{Transport: "udp", Address: "localhost:514"},
		{Transport: "udp", Address: "127.0.0.1:514", CA: "ca.pem"},
		{Transport: "tcp", Address: "127.0.0.1:514"},
		{Transport: "tls", Address: "127.0.0.1:6514"},
		{Transport: "tls", Address: "127.0.0.1:0", CA: "/missing"},
		{Transport: "tls", Address: "collector.example:6514", CA: "relative"},
		{Transport: "tls", Address: "collector.example:6514", CA: "/missing"},
		{Address: "127.0.0.1:514"},
	} {
		if x, err := newExporter(c); err == nil || x != nil {
			t.Fatal("unsafe or partial syslog config")
		}
	}
}

func TestSyslogUDP(t *testing.T) {
	receiver, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	s := testOpen(t, t.TempDir(), testBox(t), Config{Transport: "udp", Address: receiver.LocalAddr().String()})
	appendEvent(t, s, Event{Session: sessionA, Kind: "ui", Status: "ok"})
	appendEvent(t, s, testEvent())
	events, err := s.Read(sessionA, 0)
	if err != nil || len(events) != 2 {
		t.Fatal("missing local events", err)
	}
	s.Close()
	receiver.SetReadDeadline(time.Now().Add(time.Second))
	packet := make([]byte, 4096)
	n, _, err := receiver.ReadFrom(packet)
	if err != nil || string(packet[:n]) != cef(events[1]) {
		t.Fatal("invalid RFC 5426 datagram", err)
	}
}

func syslogPair(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	cert := server.TLS.Certificates[0]
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	return cert, path
}

func TestSyslogTLS(t *testing.T) {
	pair, path := syslogPair(t)
	l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s := testOpen(t, t.TempDir(), testBox(t), Config{Transport: "tls", Address: l.Addr().String(), CA: path})
	if s.export.tls.InsecureSkipVerify || s.export.tls.ServerName != "127.0.0.1" || s.export.tls.RootCAs == nil {
		t.Fatal("collector identity verification disabled")
	}
	e := testEvent()
	e.User = "оператор@LAB.EXAMPLE"
	appendEvent(t, s, e)
	appendEvent(t, s, e)
	events, err := s.Read(sessionA, 0)
	if err != nil || len(events) != 2 {
		t.Fatal(err)
	}
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(c)
	for _, event := range events {
		expected := cef(event)
		prefix, err := r.ReadString(' ')
		if err != nil || prefix != strconv.Itoa(len(expected))+" " {
			t.Fatal("invalid RFC 5425 byte count", err)
		}
		frame := make([]byte, len(expected))
		if _, err := io.ReadFull(r, frame); err != nil || string(frame) != expected {
			t.Fatal("invalid CEF frame", err)
		}
	}
	s.Close()
	if _, err := r.ReadByte(); err != io.EOF {
		t.Fatal("TLS connection remained open", err)
	}
}

func TestBlockedCollector(t *testing.T) {
	_, ca := syslogPair(t)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s := testOpen(t, t.TempDir(), testBox(t), Config{Transport: "tls", Address: l.Addr().String(), CA: ca})
	appendEvent(t, s, testEvent())
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// No TLS response. The second append must not wait for this handshake.
	done := make(chan error, 1)
	go func() { done <- s.Append(testEvent()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(800 * time.Millisecond):
		t.Fatal("collector blocked local audit")
	}
	s.Close()
	select {
	case <-s.export.done:
	default:
		t.Fatal("export worker survived Close")
	}
}
