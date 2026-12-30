package sshnotify

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testFile(t *testing.T, s string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte(s), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func testCA(t *testing.T, s *httptest.Server) string {
	return testFile(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})))
}
func TestValidation(t *testing.T) {
	for _, s := range []string{"", "x@example.org\r\nBcc: other@example.org", "x@example.org, y@example.org", "X <x@example.org>", "foo@bar..org"} {
		if Valid(Email, s) {
			t.Fatal("invalid address allowed")
		}
	}
	for _, s := range []string{"-100", "@group", "00123", "0", " 45", "+555"} {
		if Valid(Telegram, s) {
			t.Fatal("invalid private chat allowed")
		}
	}
	cfg := Config{PortalURL: "https://example.org", Telegram: &TelegramConfig{TokenFile: testFile(t, "100:"+strings.Repeat("x", 30)), Bot: "ExampleBot"}}
	for _, u := range []string{"http://example.org", "https://user@example.org", "https://example.org/#", "https://example.org?token="} {
		bad := cfg
		bad.PortalURL = u
		if _, err := New(bad); err == nil {
			t.Fatal("unsafe link")
		}
	}
	if err := os.Chmod(cfg.Telegram.TokenFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg); err == nil {
		t.Fatal("readable secret accepted")
	}
}
func TestTelegramHTTPS(t *testing.T) {
	const token = "12345:abcdefghijklmnopqrstuvwxyz"
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/bot"+token+"/sendMessage" || r.URL.RawQuery != "" {
			t.Error("wrong Telegram endpoint")
		}
		var body struct {
			ChatID  int64  `json:"chat_id"`
			Text    string `json:"text"`
			Protect bool   `json:"protect_content"`
			Link    struct {
				Disable bool `json:"is_disabled"`
			} `json:"link_preview_options"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.ChatID != 321 || body.Text != "тест" || !body.Protect || !body.Link.Disable {
			t.Error("unexpected Telegram notice")
		}
		switch calls.Add(1) {
		case 1:
			io.WriteString(w, `{"ok":true,"result":{}}`)
		case 2:
			w.WriteHeader(429)
			io.WriteString(w, `{"ok":false,"parameters":{"retry_after":5}}`)
		case 3:
			io.WriteString(w, `{"ok":false}`)
		case 4:
			http.Redirect(w, r, "/other", 307)
		default:
			t.Error("followed redirect")
		}
	}))
	defer server.Close()
	c, err := New(Config{PortalURL: "https://portal.test", Telegram: &TelegramConfig{TokenFile: testFile(t, token+"\n"), Bot: "MayakTestBot", API: server.URL, CA: testCA(t, server)}})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []Result{{Accepted: true}, {RetryAfter: 5 * time.Second}, {}, {}} {
		if c.Send(t.Context(), Telegram, "321", "тест") != want {
			t.Errorf("Telegram result %d", i)
		}
	}
	if calls.Load() != 4 {
		t.Fatal("incorrect request count")
	}
}

func TestSMTPImplicitTLSAndNoDowngrade(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	for _, mode := range []string{"tls", "starttls"} {
		t.Run(mode, func(t *testing.T) {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			c, err := New(Config{PortalURL: "https://portal.test", SMTP: &SMTPConfig{Mode: mode, Address: l.Addr().String(), From: "mayak@example.org", CA: testCA(t, server)}})
			if err != nil {
				t.Fatal(err)
			}
			received := make(chan string, 1)
			go func() {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(4 * time.Second))
				if mode == "tls" {
					conn = tls.Server(conn, server.TLS)
				}
				fmt.Fprint(conn, "220 test\r\n")
				scanner := bufio.NewScanner(conn)
				var data strings.Builder
				reading := false
				for scanner.Scan() {
					line := scanner.Text()
					switch {
					case reading && line == ".":
						received <- data.String()
						fmt.Fprint(conn, "250 accepted\r\n")
						return
					case reading:
						data.WriteString(line + "\r\n")
					case strings.HasPrefix(line, "EHLO "):
						fmt.Fprint(conn, "250 test\r\n")
					case mode == "starttls":
						received <- "leak"
						return
					case line == "DATA":
						fmt.Fprint(conn, "354 proceed\r\n")
						reading = true
					default:
						fmt.Fprint(conn, "250 OK\r\n")
					}
				}
				received <- ""
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			result := c.Send(ctx, Email, "test@example.org", "Маяк\nТест")
			var raw string
			select {
			case raw = <-received:
			case <-ctx.Done():
				t.Fatal("SMTP timeout")
			}
			if mode == "starttls" {
				if result.Accepted || raw != "" {
					t.Fatal("unencrypted SMTP fallback")
				}
				return
			}
			msg, err := mail.ReadMessage(strings.NewReader(raw))
			if err != nil || !result.Accepted || msg.Header.Get("To") != "test@example.org" || msg.Header.Get("Content-Transfer-Encoding") != "quoted-printable" || !strings.Contains(raw, "=D0") {
				t.Fatal("missing encoded SMTP message", err)
			}
		})
	}
}
