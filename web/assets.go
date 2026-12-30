// Package web serves the overview and desktop from embedded assets.
package web

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/rkislov/mayak/internal/webauth"
)

//go:embed users.html users.js index.html account.html login.html mayak.css theme.js desktop.html desktop.js directory.html directory.js portal.html portal.js connections.html connections.js terminal.js database.js dbeaver.js db-simulation.js db-audit.js ssh-notices.js ssh-audit.js ssh-simulation.js ssh-settings.js ssh-delivery.js ssh-menu.js xterm.min.js
var assets embed.FS

func valid(theme string) bool {
	return theme == "sea" || theme == "night" || theme == "sand"
}

var account = template.Must(template.ParseFS(assets, "account.html"))
var login = template.Must(template.ParseFS(assets, "login.html"))

func LoginPage(w http.ResponseWriter, kerberos bool, message string) {
	login.Execute(w, struct {
		Kerberos bool
		Error    string
	}{kerberos, message})
}

func withAccount(r *http.Request, page string) string {
	id, ok := webauth.Current(r)
	if !ok {
		return page
	}
	before, rest, _ := strings.Cut(page, "<!--account-->")
	_, after, _ := strings.Cut(rest, "<!--/account-->")
	var b bytes.Buffer
	if err := account.Execute(&b, id); err != nil {
		panic(err)
	}
	return before + b.String() + after
}

// Local demo profiles and authenticated identities have separate namespaces.
func Preview(dir, profile string) http.Handler {
	themePath := func(r *http.Request) string {
		user := profile
		base := dir
		if id, ok := webauth.Current(r); ok {
			user = id.Profile()
			base = filepath.Join(dir, "kerberos")
			if id.Local {
				base = filepath.Join(dir, "local")
			}
		}
		return filepath.Join(base, fmt.Sprintf("%x.theme", sha256.Sum256([]byte(user))))
	}
	page, _ := assets.ReadFile("index.html")
	mux := http.NewServeMux()
	for _, file := range []string{"mayak.css", "theme.js"} {
		mux.Handle("GET /"+file, http.FileServerFS(assets))
	}
	render := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		theme, err := os.ReadFile(themePath(r))
		if err != nil && !os.IsNotExist(err) {
			http.Error(w, "Ошибка чтения настроек", 500)
			return
		}
		html := string(page)
		id, _ := webauth.Current(r)
		if id.Managed {
			file, title := "portal.html", "Мои подключения"
			switch r.URL.Path {
			case "/directory":
				file, title = "directory.html", "Active Directory"
			case "/connections":
				file, title = "connections.html", "Подключения"
			case "/users":
				file, title = "users.html", "Пользователи"
			}
			fragment, _ := assets.ReadFile(file)
			head, _, _ := strings.Cut(html, "<!--overview-->")
			html = strings.Replace(head, "Маяк · Обзор", "Маяк · "+title, 1) + string(fragment)
			if file == "portal.html" {
				if id.Local {
					html = strings.Replace(html, "<!--ssh-menu-->", `<button hidden class="tile choice text-accent" id="ssh-menu-open" aria-haspopup="dialog" aria-controls="ssh-menu">Меню SSH</button>
     <dialog class="tile m-auto w-[min(94vw,460px)] p-6 text-ink backdrop:bg-black/50" id="ssh-menu" aria-labelledby="menu-heading">
      <h2 class="text-xl font-semibold" id="menu-heading">Вход по SSH</h2>
      <p class="mt-3 p-3 text-sm bg-soft text-accent rounded-xl" id="menu-recording" hidden></p>
      <p class="text-sm text-muted mt-3">В терминале проверьте отпечаток ключа «Маяка» и выберите сервер или базу по номеру.</p>
      <code class="block break-all mt-3 bg-soft rounded-xl p-3" id="menu-command"></code>
      <p class="text-xs break-all mt-2 text-muted" id="menu-key"></p>
      <div id="agent-help" hidden>
       <p class="text-sm mt-3">Для личного ключа загрузите в отдельный агент только нужный ключ. Используйте эту команду лишь для доверенного шлюза.</p>
       <code class="block break-all mt-2 bg-soft rounded-xl p-3" id="agent-command"></code>
      </div>
      <form class="flex justify-end mt-4" method="dialog"><button class="choice ad-primary">Закрыть</button></form>
     </dialog><script defer src="/ssh-menu.js"></script>`, 1)
				}
				if id.Admin {
					html = strings.Replace(html, "<!--audit-->", `<script defer src="/db-simulation.js"></script><script defer src="/db-audit.js"></script><script defer src="/ssh-notices.js"></script><script defer src="/ssh-audit.js"></script><script defer src="/ssh-simulation.js"></script><script defer src="/ssh-settings.js"></script><script defer src="/ssh-delivery.js"></script>`, 1)
				} else if id.SSHAuditor {
					html = strings.Replace(html, "<!--audit-->", `<script defer src="/ssh-notices.js"></script><script defer src="/ssh-audit.js"></script>`, 1)
				}
				// Only the portal needs xterm's per-session sizing and colour styles.
				nonce := rand.Text()
				const csp = "Content-Security-Policy"
				styles := "style-src 'self' 'nonce-" + nonce + "'; connect-src 'self' wss://" + r.Host
				if base := w.Header().Get(csp); base != "" {
					styles = base + "; " + styles
				}
				w.Header().Set(csp, styles)
				html = strings.Replace(html, `id="terminal-runtime"`, `id="terminal-runtime" nonce="`+nonce+`"`, 1)
			}
			if id.Admin {
				html = strings.Replace(html, "<!--manage-->", `<a class="choice ad-primary" id="manage" href="/connections">Подключения →</a>`, 1)
			}
		}
		if valid(string(theme)) {
			html = strings.Replace(html, `id="sea" checked`, `id="sea"`, 1)
			id := `id="` + string(theme) + `"`
			html = strings.Replace(html, id, id+" checked", 1)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, withAccount(r, html))
	}
	mux.HandleFunc("GET /{$}", render)
	adminPage := func(w http.ResponseWriter, r *http.Request) {
		id, _ := webauth.Current(r)
		if !admin(r) || (r.URL.Path == "/users" && !id.Local) || (r.URL.Path == "/directory" && id.Local) {
			http.NotFound(w, r)
			return
		}
		render(w, r)
	}
	mux.HandleFunc("GET /directory", adminPage)
	mux.HandleFunc("GET /connections", adminPage)
	mux.HandleFunc("GET /users", adminPage)
	mux.HandleFunc("PUT /theme", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 5))
		if err != nil || !valid(string(data)) {
			http.Error(w, "Неизвестная тема", 400)
			return
		}
		if err := save(themePath(r), data); err != nil {
			http.Error(w, "Ошибка сохранения настроек", 500)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return http.NewCrossOriginProtection().Handler(mux)
}

func save(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".theme-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

// Desktop serves only the fixed viewer assets. Authentication is applied by the caller.
func Desktop() http.Handler {
	mux := http.NewServeMux()
	page, _ := assets.ReadFile("desktop.html")
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, withAccount(r, string(page)))
	})
	for _, file := range []string{"mayak.css", "theme.js", "desktop.js"} {
		mux.Handle("GET /"+file, http.FileServerFS(assets))
	}
	return mux
}
