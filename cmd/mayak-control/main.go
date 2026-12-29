// Command mayak-control currently serves only the local UI preview.
package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/rkislov/mayak/web"
)

func main() {
	profile := flag.String("profile", "default", "Локальный профиль демонстрации")
	flag.Parse()
	dir, err := os.UserConfigDir()
	if err != nil {
		log.Fatal(err)
	}
	srv := http.Server{Addr: "127.0.0.1:8080", Handler: web.Preview(filepath.Join(dir, "mayak"), *profile), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("Демонстрационный интерфейс http://%s", srv.Addr)
	log.Fatal(srv.ListenAndServe())
}
