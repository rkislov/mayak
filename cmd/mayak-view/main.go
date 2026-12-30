//go:build desktop && cgo

// Command mayak-view serves one fixed remote desktop per process.
package main

/*
#cgo pkg-config: freerdp3 winpr3 spice-client-glib-2.0
#include <stdlib.h>
#include "input.h"
int run_rdp(char*,int,char*,char*,char*,int,unsigned int);
int run_spice(char*,char*,char*,char*,int,int);
*/
import "C"

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/rkislov/mayak/internal/ad"
	"github.com/rkislov/mayak/internal/desktop"
	"github.com/rkislov/mayak/internal/target"
	"github.com/rkislov/mayak/internal/webauth"
)

var (
	screen     desktop.Screen
	first      sync.Once
	ready      = make(chan struct{})
	targetName string
	roots      *x509.CertPool
)

//export verifyChain
func verifyChain(data *C.char, n C.size_t) C.int {
	if n == 0 || n > 1<<20 {
		return 0
	}
	chain := C.GoBytes(unsafe.Pointer(data), C.int(n))
	var leaf *x509.Certificate
	intermediates := x509.NewCertPool()
	for {
		b, rest := pem.Decode(chain)
		if b == nil {
			break
		}
		chain = rest
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return 0
		}
		if leaf == nil {
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
	}
	if leaf == nil {
		return 0
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: targetName, Roots: roots, Intermediates: intermediates}); err != nil {
		return 0
	}
	return 1
}

//export publish
func publish(data *C.uchar, width, height, stride C.int) C.int {
	w, h, p := int(width), int(height), int(stride)
	if data == nil || h <= 0 || h > 8192 || p <= 0 || p > 65536 {
		return 0
	}
	frame, err := desktop.Encode(unsafe.Slice((*byte)(unsafe.Pointer(data)), p*h), w, h, p)
	if err != nil {
		return 0
	}
	screen.Publish(frame)
	first.Do(func() { close(ready); log.Printf("Первый кадр %d×%d", w, h) })
	return 1
}

//export nextInput
func nextInput(out *C.MayakInput) C.int {
	e, ok := screen.Input.Next(time.Now())
	if !ok {
		return 0
	}
	out.code, out.x, out.y = C.int(e.Code), C.int(e.X), C.int(e.Y)
	out.down = 0
	if e.Down {
		out.down = 1
	}
	switch e.Kind {
	case "key":
		out.kind = C.MAYAK_KEY
	case "button":
		out.kind = C.MAYAK_BUTTON
	case "wheel":
		out.kind = C.MAYAK_WHEEL
	case "move":
		out.kind = C.MAYAK_MOVE
	}
	return 1
}

func main() {
	runtime.LockOSThread()
	log.SetFlags(0)
	if len(os.Args) == 2 && os.Args[1] == "-native-peer" {
		os.Exit(nativePeer())
	}
	user := flag.String("user", "", "Пользователь RDP")
	domain := flag.String("domain", "", "Домен RDP")
	auth := flag.String("rdp-auth", "negotiate", "Аутентификация NLA: negotiate или kerberos (без NTLM)")
	ca := flag.String("ca", "", "PEM доверенного CA цели")
	cert := flag.String("cert", "", "Сертификат HTTPS")
	key := flag.String("key", "", "Ключ HTTPS")
	port := flag.Int("port", 8443, "Локальный порт просмотра")
	frameTimeout := flag.Duration("first-frame-timeout", 35*time.Second, "Ожидание первого кадра от 1s до 5m")
	control := flag.Bool("control", false, "Разрешить ввод оператору")
	mouse := flag.String("spice-mouse", "auto", "Режим мыши SPICE: auto, absolute или relative")
	var webAuth webauth.Config
	webAuth.Flags(flag.CommandLine, true)
	flag.Parse()
	if *frameTimeout < time.Second || *frameTimeout > 5*time.Minute {
		log.Fatal("Для -first-frame-timeout укажите время от 1s до 5m")
	}
	protocol := flag.Arg(0)
	host, service, err := net.SplitHostPort(flag.Arg(1))
	number, e := strconv.Atoi(service)
	if flag.NArg() != 2 || err != nil || host == "" || e != nil || number < 1 || number > 65535 || (protocol != "rdp" && protocol != "spice") || (protocol == "rdp" && *user == "") {
		log.Fatal("mayak-view -ca ca.pem -cert web.pem -key web.key [-user name] rdp|spice host:port")
	}
	modes := map[string]C.int{"auto": 0, "relative": 1, "absolute": 2}
	requested, ok := modes[*mouse]
	if !ok || (requested != 0 && (protocol != "spice" || !*control)) {
		log.Fatal("Для -spice-mouse нужны auto, либо absolute/relative с -control и SPICE")
	}
	host, realm, err := target.RDP(protocol, *auth, host, *user, *domain)
	if err != nil {
		log.Fatal(err)
	}
	// verifyChain uses the same name as FreeRDP and the TERMSRV principal.
	targetName = host
	bundle, err := os.ReadFile(*ca)
	roots = x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(bundle) {
		log.Fatal("Нужен корректный CA цели")
	}
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	if stat, err := os.Stdin.Stat(); err != nil || stat.Mode()&os.ModeCharDevice != 0 {
		log.Fatal("Передайте секреты через защищённый файл или канал stdin")
	}
	scanner := bufio.NewScanner(io.LimitReader(os.Stdin, 8192))
	line := func() string {
		if !scanner.Scan() || scanner.Text() == "" || strings.ContainsRune(scanner.Text(), 0) || len(scanner.Bytes()) > 2048 {
			log.Fatal("Неверный формат секрета")
		}
		return scanner.Text()
	}
	password := line()
	if protocol == "spice" && len(password) > 60 {
		log.Fatal("Слишком длинный билет SPICE")
	}
	if webAuth.Instance != "" {
		// The controller owns stdin for the entire lifetime of this viewer.
		go func() { io.Copy(io.Discard, os.Stdin); os.Exit(0) }()
	}
	var handler http.Handler
	var url string
	if webAuth.Enabled() {
		webAuth.Scope = ad.Scope{Protocol: protocol, Target: flag.Arg(1), User: *user, Domain: *domain}
		sso, err := webAuth.Open(*port, *control, pair)
		if err != nil {
			log.Fatal(err)
		}
		handler = screen.Kerberos(sso)
		if webAuth.Instance != "" {
			go func() {
				last := time.Now()
				for range time.Tick(time.Second) {
					if sso.HasSessions() {
						last = time.Now()
					}
					if time.Since(last) > 2*time.Minute {
						os.Exit(0)
					}
				}
			}()
		}
		url = "https://" + sso.Host + "/ · Kerberos"
	} else {
		viewer := line()
		if len(viewer) < 16 || password == viewer {
			log.Fatal("Нужен отдельный пароль просмотра от 16 байт")
		}
		var operator string
		if *control {
			operator = line()
			if len(operator) < 16 || operator == password || operator == viewer {
				log.Fatal("Нужен отдельный пароль оператора от 16 байт")
			}
		}
		handler = screen.Handler(viewer, operator)
	}
	var interactive C.int
	if *control {
		interactive = 1
	}
	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		log.Fatal(err)
	}
	srv := http.Server{
		Handler:           handler,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		select {
		case <-time.After(*frameTimeout):
			log.Fatalf("Нет первого кадра за %s", *frameTimeout)
		case <-ready:
			if webAuth.Instance != "" {
				pipe := os.NewFile(3, "ready")
				if _, err := pipe.Write([]byte{1}); err != nil {
					log.Fatal("Не удалось сообщить о готовности")
				}
				pipe.Close()
			}
			if url == "" {
				url = fmt.Sprintf("https://%s/ · просмотр под именем mayak", listener.Addr())
			}
			log.Print(url)
			if err := srv.ServeTLS(listener, "", ""); err != nil {
				log.Fatal(err)
			}
		}
	}()
	cstring := func(value string) *C.char { return C.CString(value) }
	// Native libraries and their strings live for this single-session process.
	var result C.int
	if protocol == "rdp" {
		var kerberos C.int
		if *auth == "kerberos" {
			kerberos = 1
		}
		result = C.run_rdp(cstring(targetName), C.int(number), cstring(*user), cstring(realm),
			cstring(password), kerberos, C.uint(frameTimeout.Milliseconds()))
	} else {
		result = C.run_spice(cstring(host), cstring(service), cstring(*ca), cstring(password), interactive, requested)
	}
	if result != 0 {
		log.Fatalf("Соединение %s завершено с ошибкой %d", protocol, result)
	}
}
