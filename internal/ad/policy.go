package ad

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

func privateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("каталог состояния AD должен быть доступен только владельцу (0700)")
	}
	return nil
}

// Start serves only the current decisions over a local Unix socket. The
// desktops never need access to the LDAP password or administrative API.
func (m *Manager) Start(ctx context.Context) error {
	if m.state.Realm == "" {
		return nil
	}
	path := filepath.Join(m.cat.StateDir, "policy.sock")
	if stat, err := os.Lstat(path); err == nil && stat.Mode()&os.ModeSocket != 0 {
		c, dialErr := net.DialTimeout("unix", path, time.Second)
		if dialErr == nil {
			c.Close()
			return errors.New("в этом каталоге уже работает служба AD")
		}
		if errors.Is(dialErr, syscall.ECONNREFUSED) {
			if err := os.Remove(path); err != nil {
				return err
			}
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err = os.Chmod(path, 0600); err != nil {
		l.Close()
		return err
	}
	srv := &http.Server{Handler: http.HandlerFunc(m.servePolicy), ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 5 * time.Second}
	context.AfterFunc(ctx, func() { srv.Close() })
	go srv.Serve(l)
	go m.run(ctx)
	return nil
}

type Decision struct {
	Synced time.Time
	Grants map[string]Grant
}

func (m *Manager) servePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" || r.URL.Path != "/policy" {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	key := q.Get("desktop")
	m.mu.RLock()
	state := m.state
	instance := m.publications[key].Instance
	stale := m.stale(time.Now())
	m.mu.RUnlock()
	if _, ok := state.Desktops[key]; !ok || q.Get("realm") != state.Realm || q.Get("instance") != instance {
		w.WriteHeader(404)
		return
	}
	if stale || state.Error != "" {
		w.WriteHeader(503)
		return
	}
	decision := Decision{Synced: state.Snapshot.Synced, Grants: state.Snapshot.policies[key]}
	if !state.Settings.Enabled {
		decision.Grants = map[string]Grant{}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(decision)
}

func PolicyClient(socket string, scope Scope, realm string) (func() (Decision, error), error) {
	return InstanceClient(socket, scope, realm, "")
}

func InstanceClient(socket string, scope Scope, realm, instance string) (func() (Decision, error), error) {
	if !filepath.IsAbs(socket) || privateDir(filepath.Dir(socket)) != nil || scope.Protocol == "" || scope.Target == "" {
		return nil, errors.New("укажите абсолютный путь к сокету AD в закрытом каталоге и рабочий стол")
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	client := http.Client{Transport: transport, Timeout: 3 * time.Second}
	req, err := http.NewRequest("GET", "http://localhost/policy", nil)
	if err != nil {
		return nil, err
	}
	q := req.URL.Query()
	q.Set("realm", realm)
	q.Set("instance", instance)
	q.Set("desktop", scope.Key())
	req.URL.RawQuery = q.Encode()
	return func() (Decision, error) {
		var d Decision
		res, err := client.Do(req.Clone(context.Background()))
		if err != nil {
			return d, errors.New("служба прав AD недоступна")
		}
		defer res.Body.Close()
		if res.StatusCode == 404 {
			return d, errors.New("проверьте домен и параметры рабочего стола в настройках AD")
		}
		if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&d) != nil || d.Grants == nil {
			return Decision{}, errors.New("нет актуальных прав AD")
		}
		return d, nil
	}, nil
}
