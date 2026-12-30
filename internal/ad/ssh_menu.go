package ad

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rkislov/mayak/internal/localuser"
	"github.com/rkislov/mayak/internal/sshgate"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// The menu is an independent, explicitly enabled entry point. There is no
// OS shell on the gateway, port forwarding or arbitrary destination field.
func (b *Broker) StartSSHMenu(parent context.Context) error {
	m := b.Directory
	if m.cat.Publisher == nil || m.cat.Publisher.SSH == nil || m.cat.Publisher.SSH.MenuPort == 0 {
		return nil
	}
	if m.Local == nil {
		return errors.New("для меню SSH требуется -web-local")
	}
	cfg := m.cat.Publisher.SSH
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP(cfg.Bind), Port: cfg.MenuPort})
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.stopMenu != nil {
		l.Close()
		return ErrBusy
	}
	ctx, stop := context.WithCancel(parent)
	b.stopMenu = stop
	context.AfterFunc(ctx, func() { l.Close() })
	slots := make(chan struct{}, 64)
	gate := &menuLimits{checking: make(chan struct{}, 4)}
	log.Printf("Меню SSH %s · %s", l.Addr(), ssh.FingerprintSHA256(cfg.signer.PublicKey()))
	b.sshWG.Go(func() {
		for {
			conn, err := l.AcceptTCP()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				b.sshWG.Go(func() {
					defer func() { <-slots }()
					b.menuLogin(ctx, conn, cfg, gate)
				})
			default:
				conn.Close()
			}
		}
	})
	return nil
}

// Bound local password work both per direct peer and globally.
type menuLimits struct {
	sync.Mutex
	reset    time.Time
	attempts map[string]int
	checking chan struct{}
}

func (g *menuLimits) allow(ip string) bool {
	g.Lock()
	defer g.Unlock()
	if now := time.Now(); !now.Before(g.reset) {
		g.reset = now.Add(time.Minute)
		g.attempts = map[string]int{}
	}
	if g.attempts[ip] >= 8 || len(g.attempts) >= 2048 {
		return false
	}
	g.attempts[ip]++
	return true
}
func (b *Broker) menuLogin(parent context.Context, c *net.TCPConn, cfg *SSHConfig, gate *menuLimits) {
	ctx, cancel := context.WithTimeout(parent, 15*time.Minute)
	defer cancel()
	users := b.Directory.Local
	ip := c.RemoteAddr().(*net.TCPAddr).IP.String()
	var user localuser.User
	var password func(string, []byte) bool
	if cfg.MenuPassword {
		password = func(name string, pass []byte) bool {
			if !gate.allow(ip) {
				return false
			}
			select {
			case gate.checking <- struct{}{}:
				defer func() { <-gate.checking }()
			default:
				return false
			}
			u, ok := users.Verify(name, string(pass))
			if ok {
				user = u
			}
			return ok
		}
	}
	key := func(name string, pub ssh.PublicKey) bool {
		u, ok := users.VerifyKey(name, pub)
		if ok {
			user = u
		}
		return ok
	}
	err := sshgate.ServeMenu(ctx, c, cfg.signer, password, key, func(active context.Context, t *sshgate.Terminal) error {
		u, ok := users.Current(user.ID)
		if !ok {
			return ErrHidden
		}
		v := Visitor{Local: true, ObjectID: u.ID, Principal: "local:" + u.Username, Authenticated: time.Now()}
		log.Printf("SSH · вход в меню %q", v.Principal)
		go func() {
			ticker := time.NewTicker(500 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-active.Done():
					return
				case <-ticker.C:
					if _, ok := users.Current(u.ID); !ok {
						cancel()
						return
					}
				}
			}
		}()
		return b.menu(active, v, t, c.RemoteAddr().String())
	})
	if errors.Is(err, sshgate.ErrHandshake) {
		log.Printf("SSH · отказ входа в меню, адрес %s", ip)
	}
}

func (b *Broker) menu(ctx context.Context, v Visitor, t *sshgate.Terminal, remote string) error {
	console := term.NewTerminal(t, "Маяк > ")
	w, h := t.Size()
	console.SetSize(w, h)
	fmt.Fprintln(console, "Маяк · только разрешённые подключения. SQL и результаты могут записываться.")
	notified := false
	for {
		cards, _ := b.Directory.Cards(v)
		var entries []Card
		for _, c := range cards {
			if !LocalProtocol(c.Protocol) || !c.Available {
				continue
			}
			if c.Protocol == "ssh" && c.Recording && !notified {
				fmt.Fprintln(console, "Маяк записывает команды и вывод SSH. Назначенные аудиторы могут наблюдать за сеансом.")
				notified = true
			}
			entries = append(entries, c)
			detail := "терминал"
			if c.Agent {
				detail = "личный ключ · ssh -A"
			}
			if c.Controlled {
				detail += " · только разрешённые операции"
			}
			if isDB(c.Protocol) {
				detail = c.Database + " · чтение"
				if c.Control {
					detail += " и запись"
				}
			}
			fmt.Fprintf(console, "%d. %s · %s · %s\n", len(entries), strings.ToUpper(c.Protocol), c.Name, detail)
		}
		if len(entries) == 0 {
			fmt.Fprintln(console, "Нет доступных подключений.")
			return nil
		}
		fmt.Fprintln(console, "Введите номер. r — обновить, q — выйти.")
		line, err := console.ReadLine()
		if err != nil {
			return err
		}
		line = strings.TrimSpace(line)
		if line == "q" {
			return nil
		}
		n, err := strconv.Atoi(line)
		if err != nil || n < 1 || n > len(entries) {
			continue
		}
		card := entries[n-1]
		if card.Protocol == "ssh" {
			if card.Agent && !t.HasAgent() {
				fmt.Fprintln(console, "Нужен вход по ключу с ssh -A.")
				continue
			}
			err := b.menuHost(ctx, v, t, card, remote)
			if errors.Is(err, ErrSSHPolicyChanged) {
				fmt.Fprintln(console, "Настройки SSH изменились. Проверьте режим и выберите подключение заново.")
				notified = false
				continue
			}
			return err
		}
		return b.menuDB(ctx, v, t, card, console)
	}
}

// Unlike a web admission, the menu selection is consumed immediately. Track
// it before asking the client for a signer so a change and subsequent rollback
// during that handshake cannot revive the old selection.
func (b *Broker) registerMenuSSH(s *sshSession, c Card) (publication, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := s.current(b.Directory)
	if !ok || b.closed || s.ctx.Err() != nil || c.Agent != (p.Auth == "agent") {
		return publication{}, "", ErrHidden
	}
	d, err := b.Directory.cat.Publisher.destination(p.Spec)
	if err != nil || !d.Control {
		return publication{}, "", ErrHidden
	}
	binding := s.bind(b.Directory, d)
	if c.Recording != binding.recording || c.Controlled != (binding.policy.Mode == "controlled") ||
		binding.recording && c.SSHVersion != binding.version {
		return publication{}, "", ErrSSHPolicyChanged
	}
	s.instance = p.Instance
	close(s.activated)
	key := "menu/" + rand.Text()
	if b.ssh == nil {
		b.ssh = make(map[string]*sshSession)
	}
	b.ssh[key] = s
	return p, key, nil
}

func (b *Broker) menuHost(ctx context.Context, v Visitor, t *sshgate.Terminal, c Card, remote string) (result error) {
	s := &sshSession{menu: true, remote: remote, visitor: v, id: c.ID, done: ctx.Done(), activated: make(chan struct{})}
	s.ctx, s.cancel = context.WithCancel(ctx)
	defer s.cancel()
	defer func() { b.endSSH(s, result) }()
	p, key, err := b.registerMenuSSH(s, c)
	if err != nil {
		return err
	}
	defer func() {
		b.mu.Lock()
		delete(b.ssh, key)
		b.mu.Unlock()
	}()
	stop := context.AfterFunc(s.ctx, func() { t.Close() })
	defer stop()
	dst := s.destination
	w, h := t.Size()
	var shell *sshgate.Shell
	if c.Agent {
		fmt.Fprintf(t, "Личный ключ · %s@%s · %s\r\n", p.User, p.Target, dst.HostKey)
		signer, channel, err := t.Signer(s.ctx)
		if err != nil {
			fmt.Fprint(t, "Агент не подтвердил ключ входа.\r\n")
			return err
		}
		target, err := b.sshTarget(s, p, dst, w, h)
		if err != nil {
			channel.Close()
			return err
		}
		shell, err = s.loginSSH(sshgate.OpenSigner(s.ctx, target, w, h, signer))
		channel.Close()
		if err != nil {
			fmt.Fprint(t, "Сервер не подтвердил ключ или доступ.\r\n")
			return err
		}
	} else {
		shell, err = b.connectSSH(s, p, w, h)
		if err != nil {
			fmt.Fprint(t, "Подключение недоступно.\r\n")
			return err
		}
	}
	defer shell.Close()
	if _, ok := s.current(b.Directory); !ok || s.ctx.Err() != nil {
		return ErrHidden
	}
	log.Printf("SSH · переход %q, подключение %s, личный ключ %t", v.Principal, c.ID, c.Agent)
	// Recheck the publication and the local identity throughout the shell.
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				if _, ok := s.current(b.Directory); !ok {
					s.cancel()
					shell.Close()
					return
				}
			}
		}
	}()
	return t.Relay(shell)
}

// The SQL console runs in process. Result fields are escaped before printing
// because arbitrary data may contain terminal control and OSC sequences.
func (b *Broker) menuDB(ctx context.Context, v Visitor, t *sshgate.Terminal, c Card, console *term.Terminal) error {
	s, _, err := b.reserveDB(v, c.ID, ctx.Done(), "ssh")
	if err != nil {
		fmt.Fprintln(console, "Нет доступа или подключение уже занято.")
		return err
	}
	defer b.dbWG.Done()
	defer s.cancel()
	db, err := s.open(s.ctx)
	if err != nil {
		fmt.Fprintln(console, "Не удалось открыть базу.")
		return err
	}
	// A revoke must interrupt a blocked terminal read as well as an active SQL query.
	stop := context.AfterFunc(s.ctx, func() { t.Close() })
	defer stop()
	fmt.Fprintln(console, "SQL · одна инструкция на строку. \\dt — объекты, \\q — выход. Запись только после BEGIN.")
	for {
		prompt := c.Database + "> "
		if s.inTx.Load() {
			prompt = c.Database + "*> "
		}
		console.SetPrompt(prompt)
		line, err := console.ReadLine()
		if err != nil {
			return err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line == "\\q" {
			return nil
		}
		if _, ok := s.current(); !ok {
			return ErrHidden
		}
		if line == "\\dt" {
			tables, err := db.Tables(s.ctx)
			if err != nil {
				return err
			}
			if err = s.catalog(tables, ""); err != nil {
				return err
			}
			if _, ok := s.current(); !ok {
				return ErrHidden
			}
			for _, table := range tables {
				fmt.Fprintf(console, "%s · %s.%s\n", table.Kind, strconv.QuoteToGraphic(table.Schema), strconv.QuoteToGraphic(table.Name))
			}
			continue
		}
		r, err := db.Query(s.ctx, line)
		if err != nil {
			if s.ctx.Err() != nil {
				return err
			}
			fmt.Fprintln(console, err.Error())
			continue
		}
		var out strings.Builder
		for i, name := range r.Columns {
			if i != 0 {
				out.WriteString(" | ")
			}
			out.WriteString(strconv.QuoteToGraphic(name))
		}
		if len(r.Columns) != 0 {
			out.WriteByte('\n')
		}
		for _, row := range r.Rows {
			for i, cell := range row {
				if i != 0 {
					out.WriteString(" | ")
				}
				if cell == nil {
					out.WriteString("NULL")
				} else {
					out.WriteString(strconv.QuoteToGraphic(*cell))
				}
			}
			out.WriteByte('\n')
		}
		fmt.Fprintf(&out, "%s · строк %d · изменено %d\n", r.Tag, len(r.Rows), r.Affected)
		if r.Truncated {
			out.WriteString("Ответ усечён.\n")
		}
		if _, ok := s.current(); !ok {
			return ErrHidden
		}
		if _, err = io.WriteString(console, out.String()); err != nil {
			return err
		}
	}
}
