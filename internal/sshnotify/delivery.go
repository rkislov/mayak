// Package sshnotify delivers SSH alerts over authenticated TLS channels.
package sshnotify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	Email      = "email"
	Telegram   = "telegram"
	Mattermost = "mattermost"
	Timeout    = 8 * time.Second
)

type Config struct {
	PortalURL  string            `json:"portal_url"`
	SMTP       *SMTPConfig       `json:"smtp,omitempty"`
	Telegram   *TelegramConfig   `json:"telegram,omitempty"`
	Mattermost *MattermostConfig `json:"mattermost,omitempty"`
}
type SMTPConfig struct {
	Address      string `json:"address"`
	Mode         string `json:"mode,omitempty"`
	From         string `json:"from"`
	Username     string `json:"username,omitempty"`
	PasswordFile string `json:"password_file,omitempty"`
	CA           string `json:"ca,omitempty"`
}
type TelegramConfig struct {
	Buttons   bool   `json:"buttons,omitempty"`
	TokenFile string `json:"token_file"`
	Bot       string `json:"bot"`
	API       string `json:"api_url,omitempty"`
	CA        string `json:"ca,omitempty"`
}
type MattermostConfig struct {
	Buttons   bool   `json:"buttons,omitempty"`
	URL       string `json:"url"`
	TokenFile string `json:"token_file,omitempty"`
	CA        string `json:"ca,omitempty"`
}

// Secrets are write-only portal overrides. Deployment paths never come from the browser.
type Secrets struct{ SMTP, Telegram, Mattermost string }

type Client struct {
	mm       *mattermostClient
	smtp     *SMTPConfig
	tls      *tls.Config
	password string
	api      string
	http     *http.Client
}

var tokenPattern = regexp.MustCompile("^[0-9]+:[a-zA-Z0-9_-]{20,128}$")
var botPattern = regexp.MustCompile("(?i)^[a-z][a-z0-9_]{1,28}bot$")
var addressPattern = regexp.MustCompile("^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+$")

func Valid(channel, address string) bool {
	switch channel {
	case Email:
		if len(address) > 254 || !addressPattern.MatchString(address) {
			return false
		}
		a, err := mail.ParseAddress(address)
		return err == nil && a.Address == address
	case Mattermost:
		return usernamePattern.MatchString(address) || validPinned(address)
	case Telegram:
		id, err := strconv.ParseInt(address, 10, 64)
		return err == nil && id > 0 && id < 1<<52 && strconv.FormatInt(id, 10) == address
	}
	return false
}

func secret(path string) string {
	info, err := os.Lstat(path)
	if !filepath.IsAbs(path) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4096 {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	defer clear(data)
	result := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if strings.ContainsAny(result, "\r\n\x00") {
		return ""
	}
	return result
}
func secure(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && (u.Path == "" || u.Path == "/") && !strings.ContainsAny(raw, "?#\\")
}
func trust(path string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if path != "" {
		pem, err := os.ReadFile(path)
		cfg.RootCAs = x509.NewCertPool()
		if !filepath.IsAbs(path) || err != nil || !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("проверьте CA для уведомлений SSH")
		}
	}
	return cfg, nil
}

func New(cfg Config) (*Client, error) { return NewWithSecrets(cfg, Secrets{}) }

func credential(value, file string) string {
	if value == "" {
		return secret(file)
	}
	if file != "" || strings.ContainsAny(value, "\r\n\x00") || len(value) > 4096 {
		return ""
	}
	return value
}

func botHTTP(ca string) (*http.Client, error) {
	tc, err := trust(ca)
	if err != nil {
		return nil, err
	}
	return &http.Client{Timeout: Timeout, Transport: &http.Transport{TLSClientConfig: tc, IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 4}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func ValidPortal(raw string) bool {
	return secure(raw) && len(raw) <= 1024 && !strings.ContainsAny(raw, "\r\n\t ()<>*")
}

func NewWithSecrets(cfg Config, values Secrets) (*Client, error) {
	if !ValidPortal(cfg.PortalURL) || cfg.SMTP == nil && cfg.Telegram == nil && cfg.Mattermost == nil {
		return nil, errors.New("для уведомлений SSH нужны HTTPS-адрес портала и канал доставки")
	}
	c := &Client{}
	if s := cfg.SMTP; s != nil {
		host, port, err := net.SplitHostPort(s.Address)
		n, e := strconv.ParseUint(port, 10, 16)
		if err != nil || host == "" || e != nil || n == 0 || !Valid(Email, s.From) || (s.Mode != "" && s.Mode != "tls" && s.Mode != "starttls") ||
			(s.Username == "") != (s.PasswordFile == "" && values.SMTP == "") || strings.ContainsAny(s.Username, "\r\n\x00") {
			return nil, errors.New("проверьте настройки SMTP для SSH")
		}
		if s.Username != "" {
			c.password = credential(values.SMTP, s.PasswordFile)
			if c.password == "" {
				return nil, errors.New("нужен закрытый файл пароля SMTP")
			}
		}
		c.tls, err = trust(s.CA)
		if err != nil {
			return nil, err
		}
		c.tls.ServerName = host
		c.smtp = s
	}
	if t := cfg.Telegram; t != nil {
		api := t.API
		if api == "" {
			api = "https://api.telegram.org"
		}
		token := credential(values.Telegram, t.TokenFile)
		if !secure(api) || !tokenPattern.MatchString(token) || !botPattern.MatchString(t.Bot) {
			return nil, errors.New("проверьте HTTPS-адрес, имя бота и закрытый файл токена Telegram")
		}
		hc, err := botHTTP(t.CA)
		if err != nil {
			return nil, err
		}
		c.api = strings.TrimSuffix(api, "/") + "/bot" + token + "/"
		c.http = hc
	}
	if m := cfg.Mattermost; m != nil {
		token := credential(values.Mattermost, m.TokenFile)
		if !secure(m.URL) || !mmToken.MatchString(token) {
			return nil, errors.New("проверьте HTTPS-адрес и токен бота Mattermost")
		}
		hc, err := botHTTP(m.CA)
		if err != nil {
			return nil, err
		}
		c.mm = &mattermostClient{base: strings.TrimSuffix(m.URL, "/") + "/api/v4", token: token, http: hc, polls: make(chan struct{}, 4)}
	}
	return c, nil
}

// No raw transport error can escape. HTTP errors can contain the bot token,
// SMTP replies can contain the address. Retry only transient failures.
type Result struct {
	MessageID, ChatID string
	Tayga             *TaygaCard // present only for a verified private bot command card
	Accepted          bool
	Pinned            string // stable direct-message recipient returned during verification
	RetryAfter        time.Duration
}

func (c *Client) Send(ctx context.Context, channel, address, body string) Result {
	if !Valid(channel, address) || ctx.Err() != nil {
		return Result{}
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	switch {
	case channel == Email && c.smtp != nil:
		return c.sendMail(ctx, address, body)
	case channel == Mattermost && c.mm != nil:
		return c.mm.send(ctx, address, body, nil)
	case channel == Telegram && c.http != nil:
		return c.sendTelegram(ctx, address, body, nil)
	}
	return Result{}
}

func (c *Client) sendTelegram(ctx context.Context, address, body string, card *Card) Result {
	id, _ := strconv.ParseInt(address, 10, 64)
	payload := map[string]any{"chat_id": id, "text": body, "protect_content": true, "link_preview_options": map[string]bool{"is_disabled": true}}
	if card != nil {
		payload["reply_markup"] = card.keyboard()
	}
	data, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, "POST", c.api+"sendMessage", bytes.NewReader(data))
	if err != nil {
		return Result{}
	}
	req.Header.Set("Content-Type", "application/json")
	r, err := c.http.Do(req)
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "dial" {
			return Result{RetryAfter: time.Second}
		}
		return Result{}
	}
	defer r.Body.Close()
	var reply struct {
		Result     telegramMessage `json:"result"`
		OK         bool            `json:"ok"`
		Code       int             `json:"error_code"`
		Parameters struct {
			Delay int `json:"retry_after"`
		} `json:"parameters"`
	}
	err = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&reply)
	if r.StatusCode == 429 || reply.Code == 429 {
		delay := reply.Parameters.Delay
		if delay > 120 {
			return Result{}
		}
		return Result{RetryAfter: time.Duration(max(delay, 1)) * time.Second}
	}
	if r.StatusCode >= 500 {
		return Result{RetryAfter: time.Second}
	}
	if err != nil || r.StatusCode != 200 || !reply.OK {
		return Result{}
	}
	if card == nil {
		return Result{Accepted: true}
	}
	m := reply.Result
	if m.ID <= 0 || m.Chat.ID != id || m.Chat.Type != "private" {
		return Result{}
	}
	return Result{Accepted: true, ChatID: address, MessageID: strconv.FormatInt(m.ID, 10)}
}

func smtpFailure(err error) Result {
	var status *textproto.Error
	if errors.As(err, &status) && status.Code >= 400 && status.Code < 500 {
		return Result{RetryAfter: time.Second}
	}
	return Result{}
}
func (c *Client) sendMail(ctx context.Context, address, body string) Result {
	s := c.smtp
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.Address)
	if err != nil {
		return Result{RetryAfter: time.Second}
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return Result{}
	}
	var wire net.Conn = conn
	if s.Mode == "tls" {
		wire = tls.Client(conn, c.tls)
	}
	client, err := smtp.NewClient(wire, c.tls.ServerName)
	if err != nil {
		return smtpFailure(err)
	}
	defer client.Close()
	if s.Mode != "tls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return Result{}
		}
		if err = client.StartTLS(c.tls); err != nil {
			return smtpFailure(err)
		}
	}
	if s.Username != "" {
		if err = client.Auth(smtp.PlainAuth("", s.Username, c.password, c.tls.ServerName)); err != nil {
			return smtpFailure(err)
		}
	}
	if err = client.Mail(s.From); err != nil {
		return smtpFailure(err)
	}
	if err = client.Rcpt(address); err != nil {
		return smtpFailure(err)
	}
	data, err := client.Data()
	if err != nil {
		return smtpFailure(err)
	}
	_, domain, _ := strings.Cut(s.From, "@")
	_, err = fmt.Fprintf(data, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", s.From, address, mime.BEncoding.Encode("UTF-8", "Маяк · Уведомление SSH"), time.Now().UTC().Format(time.RFC1123Z), rand.Text(), domain)
	if err != nil {
		return Result{}
	}
	writer := quotedprintable.NewWriter(data)
	if _, err = io.WriteString(writer, body+"\n"); err != nil || writer.Close() != nil {
		return Result{}
	}
	if err = data.Close(); err != nil {
		return smtpFailure(err)
	}
	// DATA was accepted. An error on QUIT must not duplicate the message.
	_ = client.Quit()
	return Result{Accepted: true}
}
