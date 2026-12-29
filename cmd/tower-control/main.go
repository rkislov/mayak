// Command tower-control currently serves only the local UI preview.
package main

import (
	"log"
	"net/http"
	"time"

	"github.com/rkislov/tower/web"
)

func main() {
	srv := http.Server{Addr: "127.0.0.1:8080", Handler: web.Preview(), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("Демонстрационный интерфейс http://%s", srv.Addr)
	log.Fatal(srv.ListenAndServe())
}
