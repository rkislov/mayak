package ad

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/rkislov/mayak/internal/target"
)

func isDB(protocol string) bool { return protocol == "postgres" || protocol == "mysql" }

// Keep names unambiguous in both wire protocols, generated commands and keys.
var dbName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,62}$`)

func dbNames(protocol, database, user string) bool {
	return dbName.MatchString(database) && dbName.MatchString(user) && (protocol != "mysql" || len(user) <= 32)
}

func (d destination) validateDB(seen map[string]bool) error {
	key := Scope{Protocol: d.Protocol, Target: d.Target, Database: d.Database, User: d.User}.Key()
	if !dbNames(d.Protocol, d.Database, d.User) || !address(d.Target, false) || !filepath.IsAbs(d.CA) || d.HostKey != "" || seen[key] {
		return errors.New("для СУБД нужны точный адрес, уникальная пара базы и роли и абсолютный путь к CA")
	}
	data, err := os.ReadFile(d.CA)
	if err != nil || !x509.NewCertPool().AppendCertsFromPEM(data) {
		return errors.New("не удалось загрузить сертификаты CA для СУБД")
	}
	seen[key] = true
	return nil
}

// DBConfig controls only incoming TLS for native clients. Each outgoing
// connection has an independent CA, destination, database and login.
type DBConfig struct {
	Host   string `json:"host"`
	Bind   string `json:"bind"`
	Ports  []int  `json:"ports"`
	Cert   string `json:"cert"`
	Key    string `json:"key"`
	server *tls.Config
}

func (c *DBConfig) validate(used map[int]bool) error {
	if (c.Host != "localhost" && !target.DNSName(c.Host) && net.ParseIP(c.Host) == nil) || net.ParseIP(c.Bind) == nil || len(c.Ports) == 0 {
		return errors.New("проверьте host, bind и ports для шлюза БД")
	}
	for _, p := range c.Ports {
		if p < 1024 || p > 65535 || used[p] {
			return errors.New("нужны уникальные порты шлюза БД от 1024 до 65535")
		}
		used[p] = true
	}
	info, err := os.Lstat(c.Key)
	if !filepath.IsAbs(c.Cert) || !filepath.IsAbs(c.Key) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("для шлюза БД укажите абсолютные пути cert и key, ключ доступен только владельцу")
	}
	pair, err := tls.LoadX509KeyPair(c.Cert, c.Key)
	if err != nil || pair.Leaf == nil || pair.Leaf.VerifyHostname(c.Host) != nil || time.Now().Before(pair.Leaf.NotBefore) || !time.Now().Before(pair.Leaf.NotAfter) {
		return errors.New("для шлюза БД требуется действующий сертификат TLS с именем host в SAN")
	}
	c.server = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	return nil
}
