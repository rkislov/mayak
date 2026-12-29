package main

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"github.com/rkislov/mayak/internal/gateway"
	"log"
	"os"
	"os/signal"
)

func main() {
	log.SetFlags(0)
	ca := flag.String("ca", "", "PEM-файл доверенных CA стенда вместо системного хранилища")
	flag.Parse()
	if flag.NArg() != 2 {
		log.Fatal("mayakctl [-ca ca.pem] rdp|spice host:port")
	}
	var roots *x509.CertPool
	if *ca != "" {
		data, err := os.ReadFile(*ca)
		if err != nil {
			log.Fatal(err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(data) {
			log.Fatal("CA не найден")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := gateway.Probe(ctx, flag.Arg(0), flag.Arg(1), roots); err != nil {
		log.Fatal(err)
	}
	if flag.Arg(0) == "rdp" {
		fmt.Println("RDP HYBRID выбран, TLS проверен. CredSSP не запускался.")
	} else {
		fmt.Println("SPICE TLS проверен, MAIN согласовал поддержку билета. Билет не отправлялся.")
	}
}
