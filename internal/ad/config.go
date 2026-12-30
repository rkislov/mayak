// Package ad reads a single AD DS domain over LDAPS for the web Kerberos realm.
package ad

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

type config struct {
	Server       string   `json:"server"`
	CA           string   `json:"ca"`
	Reader       string   `json:"reader"`
	PasswordFile string   `json:"password_file"`
	Interval     string   `json:"interval"`
	View         []string `json:"view_groups"`
	Control      []string `json:"control_groups"`
}

type Source struct {
	Interval                                   time.Duration
	address, realm, base, reader, passwordFile string
	tlsConfig                                  *tls.Config
	groups                                     map[string]bool
}

func Open(path, realm string, control bool) (*Source, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("не удалось открыть конфигурацию -web-ad")
	}
	defer f.Close()
	var c config
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		return nil, errors.New("проверьте JSON и имена параметров -web-ad")
	}
	return c.source(realm, control)
}

func (c config) source(realm string, control bool) (*Source, error) {
	if (len(c.Control) > 0) != control || len(c.Control)+len(c.View) == 0 {
		return nil, errors.New("нужны группы доступа AD, для control_groups обязателен -control и наоборот")
	}
	groups := make(map[string]bool)
	for i, list := range [][]string{c.View, c.Control} {
		for _, id := range list {
			id = strings.ToLower(id)
			_, duplicate := groups[id]
			if !validID(id) || duplicate {
				return nil, errors.New("нужны уникальные objectGUID групп безопасности AD")
			}
			groups[id] = i == 1
		}
	}
	return c.connection(realm, groups)
}

func (c config) connection(realm string, groups map[string]bool) (*Source, error) {
	host, port, err := net.SplitHostPort(c.Server)
	n, e := strconv.ParseUint(port, 10, 16)
	dom := strings.ToLower(realm)
	if err != nil || e != nil || n == 0 || !strings.HasSuffix(strings.ToLower(host), "."+dom) || strings.ContainsAny(host, " /\\@*") {
		return nil, errors.New("для LDAPS нужен адрес контроллера домена HTTP-службы в формате FQDN:порт")
	}
	user, domain, _ := strings.Cut(c.Reader, "@")
	if user == "" || !strings.EqualFold(domain, realm) || !filepath.IsAbs(c.PasswordFile) {
		return nil, errors.New("укажите reader в виде user@domain и абсолютный путь password_file")
	}
	interval, err := time.ParseDuration(c.Interval)
	if err != nil || interval < 5*time.Second || interval > 15*time.Minute {
		return nil, errors.New("допустимый интервал синхронизации AD от 5s до 15m")
	}
	ca, err := os.ReadFile(c.CA)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("укажите доверенный CA контроллера в PEM")
	}
	return &Source{Interval: interval, address: c.Server, realm: realm, base: "DC=" + strings.ReplaceAll(dom, ".", ",DC="),
		reader: c.Reader, passwordFile: c.PasswordFile, groups: groups,
		tlsConfig: &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}}, nil
}

func validID(s string) bool {
	id, err := uuid.Parse(s)
	return len(s) == 36 && err == nil && id != uuid.Nil
}

func password(path string) (string, error) {
	bad := errors.New("нужен непустой однострочный файл пароля AD с доступом только владельцу")
	f, err := os.Open(path)
	if err != nil {
		return "", bad
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4096 {
		return "", bad
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	p := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if err != nil || len(b) > 4096 || p == "" || strings.ContainsAny(p, "\r\n\x00") {
		return "", bad
	}
	return p, nil
}
