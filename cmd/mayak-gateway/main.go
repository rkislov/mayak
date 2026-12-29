// Command mayak-gateway inspects a single local lab handshake.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"

	"github.com/rkislov/mayak/internal/gateway"
)

func main() {
	certFile := flag.String("cert", "", "Сертификат стенда в PEM")
	keyFile := flag.String("key", "", "Файл ключа стенда в PEM")
	port := flag.Int("port", 0, "Порт на 127.0.0.1, по умолчанию свободный")
	flag.Parse()
	protocol := flag.Arg(0)
	if flag.NArg() != 1 || (protocol != "rdp" && protocol != "spice") || *port < 0 || *port > 65535 {
		log.Fatal("mayak-gateway -cert cert.pem -key key.pem [-port N] rdp|spice")
	}
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatal(err)
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: *port})
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	context.AfterFunc(ctx, func() { l.Close() })
	log.Printf("%s %s · одно подключение без входа", protocol, l.Addr())
	conn, err := l.Accept()
	l.Close()
	if err != nil {
		log.Fatal(err)
	}
	if err := gateway.Inspect(ctx, conn, protocol, cert); err != nil {
		log.Fatal(err)
	}
	log.Print("Начальный обмен проверен. Доступ не предоставлен.")
}
