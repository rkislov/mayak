// Command mayak-control serves the overview with demo data and optional AD SSO.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/rkislov/mayak/internal/webauth"
	"github.com/rkislov/mayak/web"
)

func main() {
	profile := flag.String("profile", "default", "Локальный профиль демонстрации")
	cert := flag.String("cert", "", "Сертификат HTTPS для SSO")
	key := flag.String("key", "", "Ключ HTTPS для SSO")
	port := flag.Int("port", 8080, "Локальный порт обзора")
	var auth webauth.Config
	auth.Flags(flag.CommandLine, false)
	flag.Parse()
	if flag.NArg() != 0 || *port < 1 || *port > 65535 {
		log.Fatal("Проверьте параметры запуска и порт")
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		log.Fatal(err)
	}
	srv := http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", *port),
		Handler:           web.Preview(filepath.Join(dir, "mayak"), *profile),
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second,
	}
	if !auth.Enabled() && *cert == "" && *key == "" {
		log.Printf("Демонстрационный интерфейс http://%s", srv.Addr)
		log.Fatal(srv.ListenAndServe())
	}
	if *profile != "default" {
		log.Fatal("При веб-входе профиль определяется по билету Kerberos")
	}
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	sso, err := auth.Open(*port, false, pair)
	if err != nil {
		log.Fatal(err)
	}
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	srv.Handler = sso.Protect(srv.Handler)
	log.Printf("Обзор сеансов https://%s/ · Kerberos", sso.Host)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
