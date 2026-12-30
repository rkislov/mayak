package dbaudit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rkislov/mayak/internal/target"
)

var (
	shortID   = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,80}$`)
	loginID   = regexp.MustCompile(`^[\pL\pN._:@-]{1,128}$`)
	dbName    = regexp.MustCompile(`^[\pL\pN._-]{1,128}$`)
	sshName   = regexp.MustCompile(`^[\pL\pN ._:@()-]{1,128}$`)
	sshPolicy = regexp.MustCompile(`^(interactive|controlled)-[0-9a-f]{12}$`)
)

// Only explicitly allowed fields go into the queue. Never enqueue Event or
// format arbitrary fields as free-form CEF messages.
func cef(e Event) string {
	ssh := e.Protocol == "ssh"
	domain, prefix, name := dbDomain, "db", "Database"
	if ssh {
		domain, prefix, name = sshDomain, "ssh", "SSH"
		// Command events carry only metadata to the SIEM. Raw streams,
		// resizes and any unrecognized event kinds stay in the journal.
		switch e.Kind {
		case "open", "login", "command", "denied", "exit", "close", "stop", "read", "incident", "policy":
		default:
			return ""
		}
		if !shortID.MatchString(e.Status) {
			e.Status = "unknown"
		}
	} else {
		switch e.Kind {
		case "open", "close", "query", "reply", "prepare", "denied", "client", "read", "stop", "login", "video", "policy":
		default:
			return ""
		}
		switch e.Status {
		case "ok", "denied", "error", "running", "unknown":
		default:
			e.Status = "unknown"
		}
	}
	level, severity := 6, 2
	switch {
	case e.Alert:
		level, severity = 3, 8
	case e.Status == "denied" || e.Kind == "denied":
		level, severity = 4, 6
	case e.Status == "error":
		level, severity = 4, 5
	}
	var b strings.Builder
	// RFC 5424: local0, UTC with microseconds, no hostname, PID or SD.
	fmt.Fprintf(&b, "<%d>1 %s - mayak - %s - CEF:0|Mayak|Mayak|1|%s-%s|%s %s|%d|",
		16*8+level, e.At.UTC().Format("2006-01-02T15:04:05.000000Z"), domain, prefix, e.Kind, name, e.Kind, severity)
	fmt.Fprintf(&b, "rt=%d externalId=%d outcome=%s", e.At.UnixMilli(), e.Seq, e.Status)
	if sessionID.MatchString(e.Session) {
		fmt.Fprintf(&b, " cs1Label=session cs1=%s", e.Session)
	}
	if sessionID.MatchString(e.Connection) {
		fmt.Fprintf(&b, " cs2Label=connection cs2=%s", e.Connection)
	}
	if ssh || e.Protocol == "postgres" || e.Protocol == "mysql" {
		fmt.Fprintf(&b, " app=%s", e.Protocol)
	}
	if loginID.MatchString(e.User) && len(e.User) <= 256 {
		fmt.Fprintf(&b, " suser=%s", e.User)
	}
	if ssh {
		if ip, err := netip.ParseAddr(e.Source); err == nil && ip.Zone() == "" {
			fmt.Fprintf(&b, " src=%s", ip.Unmap())
		}
		if sshName.MatchString(e.Database) && len(e.Database) <= 256 {
			fmt.Fprintf(&b, " cs3Label=target cs3=%s", e.Database)
		}
		if loginID.MatchString(e.Role) && len(e.Role) <= 256 {
			fmt.Fprintf(&b, " cs4Label=login cs4=%s", e.Role)
		}
		if sshPolicy.MatchString(e.Policy) {
			fmt.Fprintf(&b, " flexString1Label=policy flexString1=%s", e.Policy)
		}
	} else {
		if dbName.MatchString(e.Database) && len(e.Database) <= 256 {
			fmt.Fprintf(&b, " cs3Label=database cs3=%s", e.Database)
		}
		if shortID.MatchString(e.Role) {
			fmt.Fprintf(&b, " cs4Label=role cs4=%s", e.Role)
		}
	}
	if shortID.MatchString(e.Rule) {
		fmt.Fprintf(&b, " cs5Label=rule cs5=%s", e.Rule)
	}
	if e.Client == "web" || e.Client == "native" || e.Client == "ssh" || !ssh && e.Client == "dbeaver" {
		fmt.Fprintf(&b, " cs6Label=client cs6=%s", e.Client)
	}
	fmt.Fprintf(&b, " cn1Label=durationMs cn1=%d", e.MS)
	if !ssh {
		fmt.Fprintf(&b, " cn2Label=rows cn2=%d cn3Label=affected cn3=%d flexString1Label=transaction flexString1=%t", e.Rows, e.Affected, e.Tx)
	}
	fmt.Fprintf(&b, " flexString2Label=alert flexString2=%t", e.Alert)
	return b.String()
}

type exporter struct {
	address string
	tls     *tls.Config
	queue   chan string
	cancel  context.CancelFunc
	done    chan struct{}
}

func newExporter(c Config) (*exporter, error) {
	if c == (Config{}) {
		return nil, nil
	}
	host, port, err := net.SplitHostPort(c.Address)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || n == 0 || strconv.Itoa(int(n)) != port || host == "" {
		return nil, errors.New("укажите адрес и порт syslog")
	}
	x := &exporter{address: c.Address, queue: make(chan string, 256), done: make(chan struct{})}
	switch c.Transport {
	case "udp":
		if !net.ParseIP(host).IsLoopback() || c.CA != "" {
			return nil, errors.New("для syslog UDP разрешён только IP-адрес loopback без CA")
		}
	case "tls":
		if !filepath.IsAbs(c.CA) || host != "localhost" && !target.DNSName(host) && net.ParseIP(host) == nil {
			return nil, errors.New("для syslog TLS укажите имя или IP и абсолютный путь к CA")
		}
		roots := x509.NewCertPool()
		pem, err := os.ReadFile(c.CA)
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("не удалось загрузить CA для syslog")
		}
		x.tls = &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}
	default:
		return nil, errors.New("укажите транспорт syslog udp или tls")
	}
	ctx, cancel := context.WithCancel(context.Background())
	x.cancel = cancel
	go x.run(ctx)
	return x, nil
}

func (x *exporter) enqueue(e Event) {
	if msg := cef(e); msg != "" {
		select {
		case x.queue <- msg:
		default:
			log.Print("Очередь syslog CEF переполнена, событие не отправлено")
		}
	}
}

func (x *exporter) close() {
	close(x.queue)
	// Allow a healthy receiver to drain. Never wait indefinitely for DNS,
	// the peer's TLS handshake or an unresponsive collector.
	timer := time.AfterFunc(2*time.Second, x.cancel)
	defer timer.Stop()
	<-x.done
	x.cancel()
}

func (x *exporter) run(ctx context.Context) {
	defer close(x.done)
	var conn net.Conn
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()
	for msg := range x.queue {
		if ctx.Err() != nil {
			log.Print("Отправка оставшихся событий syslog CEF остановлена")
			return
		}
		if conn == nil {
			call, cancel := context.WithTimeout(ctx, time.Second)
			var err error
			if x.tls != nil {
				conn, err = (&tls.Dialer{Config: x.tls}).DialContext(call, "tcp", x.address)
			} else {
				conn, err = (&net.Dialer{}).DialContext(call, "udp", x.address)
			}
			cancel()
			if err != nil {
				log.Print("Не удалось подключиться к syslog CEF. Событие не отправлено")
				continue
			}
		}
		if x.tls != nil {
			// RFC 5425 counts bytes, not runes. UDP sends one bare message.
			msg = strconv.Itoa(len(msg)) + " " + msg
		}
		err := conn.SetWriteDeadline(time.Now().Add(time.Second))
		if err == nil {
			_, err = conn.Write([]byte(msg))
		}
		if err != nil {
			conn.Close()
			conn = nil
			log.Print("Ошибка отправки syslog CEF. Событие не отправлено")
		}
	}
}
