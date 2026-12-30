// Command mayak-control serves the desktop portal, AD administration and local demo.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/webauth"
	"github.com/rkislov/mayak/web"
)

func main() {
	version := flag.Bool("version", false, "Показать версию «Маяка»")
	profile := flag.String("profile", "default", "Локальный профиль демонстрации")
	cert := flag.String("cert", "", "Сертификат HTTPS для веб-входа")
	key := flag.String("key", "", "Ключ HTTPS для веб-входа")
	port := flag.Int("port", 8080, "Локальный порт обзора")
	var auth webauth.Config
	auth.Flags(flag.CommandLine, false)
	flag.Parse()
	if *version {
		fmt.Println("Маяк 0.3.7")
		return
	}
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
		log.Fatal("При веб-входе профиль определяется по учётной записи")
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
	var chatBroker *ad.Broker
	if auth.Directory != "" {
		_, realm, _ := strings.Cut(auth.SPN, "@")
		manager, err := ad.OpenManager(auth.Directory, realm)
		if err != nil {
			log.Fatal(err)
		}
		manager.Local = sso.Local
		sso.LoginPage = web.LoginPage
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err = manager.CheckPort(*port); err != nil {
			log.Fatal(err)
		}
		if err = manager.Start(ctx); err != nil {
			log.Fatal(err)
		}
		sso.Directory = manager
		broker := &ad.Broker{Directory: manager, DomainAdmins: strings.Split(auth.Admins, ","), TLS: ad.WebTLS{Cert: *cert, Key: *key, SPN: auth.SPN, Keytab: auth.Keytab}}
		chatBroker = broker
		defer broker.Close()
		broker.StartSSHDelivery(ctx)
		if err := broker.StartSSHMenu(ctx); err != nil {
			log.Fatal(err)
		}
		context.AfterFunc(ctx, func() { srv.Close() })
		srv.Handler = web.WithDirectory(srv.Handler, broker)
	}
	srv.Handler = sso.Protect(srv.Handler)
	if chatBroker != nil {
		srv.Handler = web.WithMattermostActions(srv.Handler, chatBroker)
	}
	log.Printf("Маяк https://%s/ · Kerberos %t, локальный вход %t", sso.Host, auth.SPN != "", sso.Local != nil)
	if err := srv.ListenAndServeTLS("", ""); err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
