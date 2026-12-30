// Package webauth authenticates browser users independently of the remote desktop.
package webauth

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/localuser"
)

// Config is opt-in. A partial configuration must never select the legacy UI.
type Config struct {
	SPN, Keytab, Viewers, Operators, AD string
	Directory, Admins, Policy, Instance string
	Local, Host                         string
	Scope                               ad.Scope
	requested                           bool
}

func (c *Config) Flags(fs *flag.FlagSet, desktop bool) {
	add := func(name string, dst *string, description string) {
		fs.Func(name, description, func(s string) error {
			c.requested = true
			if s == "" || *dst != "" {
				return errors.New("нужно одно непустое значение")
			}
			*dst = s
			return nil
		})
	}
	add("web-spn", &c.SPN, "Имя службы HTTP/host.example.org@EXAMPLE.ORG")
	add("web-keytab", &c.Keytab, "Путь к закрытому keytab службы HTTP")
	add("web-ad", &c.AD, "JSON с настройками LDAPS и objectGUID групп безопасности AD")
	add("web-viewers", &c.Viewers, "Имена user@REALM через запятую для доступа к интерфейсу")
	if desktop {
		add("web-instance", &c.Instance, "Версия подключения, запускаемого mayak-control")
		add("web-policy", &c.Policy, "Сокет службы прав AD из mayak-control")
		add("web-operators", &c.Operators, "Имена user@REALM через запятую для управления с -control")
	} else {
		add("web-local", &c.Local, "Абсолютный путь к локальным пользователям Маяка")
		add("web-host", &c.Host, "Имя HTTPS-портала без Kerberos, по умолчанию localhost")
		add("web-directory", &c.Directory, "Серверный список подключений AD и рабочих столов")
		add("web-admins", &c.Admins, "Администраторы AD в Маяке, user@REALM через запятую")
	}
}

func (c Config) Enabled() bool {
	return c.requested || c.Local != "" || c.Host != "" || c.SPN != "" || c.Keytab != "" || c.Viewers != "" || c.Operators != "" || c.AD != "" || c.Admins != "" || c.Directory != "" || c.Policy != "" || c.Instance != ""
}

var dns = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var account = regexp.MustCompile(`^[\pL\pN_.-]+$`)

func (c Config) policy(port int, control bool) (string, map[string]bool, error) {
	service, realm, ok := strings.Cut(c.SPN, "@")
	host, httpService := strings.CutPrefix(service, "HTTP/")
	if !ok || !httpService || !dns.MatchString(host) || host != strings.ToLower(host) || len(host) > 253 || !dns.MatchString(realm) || realm != strings.ToUpper(realm) || len(realm) > 253 || port < 1 || port > 65535 {
		return "", nil, errors.New("для SSO укажите -web-spn HTTP/host.example.org@EXAMPLE.ORG и корректный порт")
	}
	if c.Instance != "" && c.Policy == "" {
		return "", nil, errors.New("для управляемого подключения нужен -web-policy")
	}
	managed := c.Directory != ""
	if managed != (c.Admins != "") || managed && (control || c.AD != "" || c.Operators != "" || c.Policy != "") {
		return "", nil, errors.New("для управления AD нужны -web-directory и -web-admins на сервере обзора")
	}
	if c.Policy != "" && (c.AD != "" || c.Operators != "" || c.Viewers != "") {
		return "", nil, errors.New("режим -web-policy несовместим с локальными списками прав")
	}
	if c.AD != "" && (c.Operators != "" || c.Viewers != "") {
		return "", nil, errors.New("укажите группы -web-ad или списки пользователей по отдельности")
	}
	if c.AD == "" && c.Policy == "" && (c.Operators != "") != control {
		return "", nil, errors.New("в режиме SSO параметры -control и -web-operators нужны вместе")
	}
	allowed := make(map[string]bool)
	for i, list := range []string{c.Viewers, c.Operators, c.Admins} {
		if list == "" {
			continue
		}
		for _, principal := range strings.Split(list, ",") {
			name, domain, _ := strings.Cut(principal, "@")
			_, duplicate := allowed[principal]
			if domain != realm || !account.MatchString(name) || duplicate {
				return "", nil, errors.New("нужны уникальные имена user@REALM в домене HTTP-службы")
			}
			allowed[principal] = i == 1
		}
	}
	if len(allowed) == 0 && c.AD == "" && c.Policy == "" {
		return "", nil, errors.New("укажите разрешённых пользователей в -web-viewers или -web-operators")
	}
	if port != 443 {
		host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return host, allowed, nil
}

type ticket struct {
	principal     string
	authenticated time.Time
	lifetime      time.Duration
	reply         []byte
}
type acceptFunc func([]byte) (ticket, error)

func (c Config) Open(port int, control bool, pair tls.Certificate) (*Service, error) {
	if c.Host != "" && (c.Local == "" || c.SPN != "") {
		return nil, errors.New("-web-host используется только для локального входа без Kerberos")
	}
	var local *localuser.Store
	if c.Local != "" {
		if c.Directory == "" || control || c.AD != "" || c.Policy != "" || c.Instance != "" || c.Operators != "" {
			return nil, errors.New("для локального входа нужен каталог подключений -web-directory на сервере Маяка")
		}
		var err error
		local, err = localuser.Open(c.Local)
		if err != nil {
			return nil, err
		}
		if c.SPN == "" {
			if c.Keytab != "" || c.Admins != "" || c.Viewers != "" {
				return nil, errors.New("неполная конфигурация Kerberos")
			}
			return localService(local, c.Host, port, pair)
		}
	}
	host, roles, err := c.policy(port, control)
	if err != nil {
		return nil, err
	}
	name, _, _ := strings.Cut(host, ":")
	if pair.Leaf == nil || pair.Leaf.VerifyHostname(name) != nil {
		return nil, errors.New("сертификат HTTPS должен содержать имя HTTP-службы в SAN")
	}
	info, err := os.Stat(c.Keytab)
	if err != nil || !filepath.IsAbs(c.Keytab) || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("укажите абсолютный путь к обычному файлу -web-keytab с доступом только владельцу")
	}
	accept, err := newAcceptor(c.SPN, c.Keytab, pair.Leaf)
	if err != nil {
		return nil, err
	}
	s := &Service{Host: host, roles: roles, accept: accept, cookie: fmt.Sprintf("__Host-mayak-%d", port), sessions: make(map[string]*session)}
	s.Local = local
	_, realm, _ := strings.Cut(c.SPN, "@")
	if c.Directory != "" {
		s.admins = make(map[string]bool)
		for _, principal := range strings.Split(c.Admins, ",") {
			s.admins[principal] = true
		}
	}
	if c.Policy != "" {
		get, err := ad.InstanceClient(c.Policy, c.Scope, realm, c.Instance)
		if err != nil {
			return nil, err
		}
		s.follow(get, control)
	}
	if c.AD != "" {
		src, err := ad.Open(c.AD, realm, control)
		if err != nil {
			return nil, err
		}
		if err = s.watch(src); err != nil {
			return nil, err
		}
	}
	return s, nil
}
