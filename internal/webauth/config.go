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
)

// Config is opt-in. A partial configuration must never select the legacy UI.
type Config struct {
	SPN, Keytab, Viewers, Operators string
	requested                       bool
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
	add("web-viewers", &c.Viewers, "Имена user@REALM через запятую для доступа к интерфейсу")
	if desktop {
		add("web-operators", &c.Operators, "Имена user@REALM через запятую для управления с -control")
	}
}

func (c Config) Enabled() bool {
	return c.requested || c.SPN != "" || c.Keytab != "" || c.Viewers != "" || c.Operators != ""
}

var dns = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var account = regexp.MustCompile(`^[\pL\pN_.-]+$`)

func (c Config) policy(port int, control bool) (string, map[string]bool, error) {
	service, realm, ok := strings.Cut(c.SPN, "@")
	host, httpService := strings.CutPrefix(service, "HTTP/")
	if !ok || !httpService || !dns.MatchString(host) || host != strings.ToLower(host) || len(host) > 253 || !dns.MatchString(realm) || realm != strings.ToUpper(realm) || len(realm) > 253 || port < 1 || port > 65535 {
		return "", nil, errors.New("для SSO укажите -web-spn HTTP/host.example.org@EXAMPLE.ORG и корректный порт")
	}
	if (c.Operators != "") != control {
		return "", nil, errors.New("в режиме SSO параметры -control и -web-operators нужны вместе")
	}
	allowed := make(map[string]bool)
	for i, list := range []string{c.Viewers, c.Operators} {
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
	if len(allowed) == 0 {
		return "", nil, errors.New("укажите разрешённых пользователей в -web-viewers или -web-operators")
	}
	if port != 443 {
		host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return host, allowed, nil
}

type acceptFunc func([]byte) (principal string, response []byte, lifetime time.Duration, err error)

func (c Config) Open(port int, control bool, pair tls.Certificate) (*Service, error) {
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
	return &Service{Host: host, roles: roles, accept: accept, cookie: fmt.Sprintf("__Host-mayak-%d", port), sessions: make(map[string]*session)}, nil
}
