package desktop

import (
	"bytes"
	"image/jpeg"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSurface(t *testing.T) {
	for _, dims := range [][3]int{{1, 1, 2}, {2, 2, 8}, {-1, 2, 4}, {10000, 1, 40000}, {1, 1, -1}} {
		if _, err := Encode(make([]byte, 8), dims[0], dims[1], dims[2]); err == nil {
			t.Fatal(dims)
		}
	}
}

func TestStream(t *testing.T) {
	var s Screen
	const password = "local-test-password"
	server := httptest.NewTLSServer(s.View(password))
	defer server.Close()
	client := server.Client()
	client.Timeout = 4 * time.Second
	get := func(password string) *http.Response {
		req, _ := http.NewRequest("GET", server.URL+"/screen", nil)
		req.SetBasicAuth("mayak", password)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	send := func(color int) {
		raw := make([]byte, 8*36)
		for y := 0; y < 8; y++ {
			for x := 0; x < 8; x++ {
				raw[y*36+x*4+color] = 255
			}
		}
		frame, err := Encode(raw, 8, 8, 36)
		if err != nil {
			t.Fatal(err)
		}
		s.Publish(frame)
	}
	send(2)
	denied := get("wrong")
	denied.Body.Close()
	if denied.StatusCode != 401 {
		t.Fatal(denied.Status)
	}
	res := get(password)
	defer res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal(res.Status)
	}
	r := multipart.NewReader(res.Body, "mayak")
	for i := range 2 {
		part, err := r.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			send(0)
		}
		data, err := io.ReadAll(part)
		if err != nil {
			t.Fatal(err)
		}
		img, err := jpeg.Decode(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		red, _, blue, _ := img.At(4, 4).RGBA()
		if i == 0 && red < 60000 || i == 1 && blue < 60000 {
			t.Fatal(i, red, blue)
		}
	}
}
