package desktop_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"image/jpeg"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLiveScreen runs only against the dedicated local fixtures in smoke.sh.
func TestLiveScreen(t *testing.T) {
	if os.Getenv("MAYAK_DESKTOP_LAB") != "1" {
		t.Skip("requires smoke.sh")
	}
	ca, err := os.ReadFile("ca-cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("CA")
	}
	password, err := os.ReadFile("viewer")
	if err != nil {
		t.Fatal(err)
	}
	c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	get := func(path string, auth bool, code int) *http.Response {
		req, _ := http.NewRequest("GET", "https://127.0.0.1:8443"+path, nil)
		if auth {
			req.SetBasicAuth("mayak", strings.TrimSpace(string(password)))
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != code {
			res.Body.Close()
			t.Fatal(path, res.Status)
		}
		return res
	}
	get("/screen", false, 401).Body.Close()
	for _, path := range []string{"/", "/mayak.css", "/desktop.js", "/theme.js"} {
		get(path, true, 200).Body.Close()
	}
	res := get("/screen", true, 200)
	defer res.Body.Close()
	r := multipart.NewReader(res.Body, "mayak")
	var first []byte
	for i := 0; i < 80; i++ {
		part, err := r.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(part, 16<<20))
		if err != nil {
			t.Fatal(err)
		}
		img, err := jpeg.Decode(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if img.Bounds().Dx() < 320 || img.Bounds().Dy() < 200 {
			t.Fatal(img.Bounds())
		}
		if i == 0 {
			first = data
			continue
		}
		if !bytes.Equal(data, first) {
			t.Logf("changed JPEG %v after %d updates", img.Bounds(), i)
			return
		}
	}
	t.Fatal("no desktop updates")
}
