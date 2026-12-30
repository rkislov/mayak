package ad

import (
	"errors"
	"net"
	"os"
	"path/filepath"

	"github.com/rkislov/mayak/internal/target"
	"golang.org/x/crypto/ssh"
)

// SSHConfig only controls the optional incoming OpenSSH listener. The host
// key of the gateway is independent of every target's key and credential.
type SSHConfig struct {
	Host    string `json:"host"`
	Bind    string `json:"bind"`
	Ports   []int  `json:"ports"`
	HostKey string `json:"host_key"`
	signer  ssh.Signer
}

func (s *SSHConfig) validate(used map[int]bool) error {
	if s.Host != "localhost" && !target.DNSName(s.Host) && net.ParseIP(s.Host) == nil ||
		net.ParseIP(s.Bind) == nil || len(s.Ports) == 0 {
		return errors.New("проверьте host, bind и ports для SSH-шлюза")
	}
	for _, port := range s.Ports {
		if port < 1024 || port > 65535 || used[port] {
			return errors.New("нужны уникальные порты SSH-шлюза от 1024 до 65535")
		}
		used[port] = true
	}
	info, err := os.Lstat(s.HostKey)
	if !filepath.IsAbs(s.HostKey) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 64<<10 {
		return errors.New("укажите абсолютный путь к закрытому ключу хоста SSH-шлюза с доступом только владельцу")
	}
	pem, err := os.ReadFile(s.HostKey)
	if err != nil {
		return errors.New("не удалось прочитать ключ SSH-шлюза")
	}
	defer clear(pem)
	s.signer, err = ssh.ParsePrivateKey(pem)
	if err != nil {
		return errors.New("нужен корректный закрытый ключ SSH-шлюза без парольной фразы")
	}
	return nil
}
