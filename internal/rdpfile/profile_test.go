package rdpfile

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestProfile(t *testing.T) {
	for host, address := range map[string]string{
		"rdp.lab.example": "rdp.lab.example:43389",
		"localhost":       "localhost:43389",
		"127.0.0.1":       "127.0.0.1:43389",
		"2001:db8::1":     "[2001:db8::1]:43389",
	} {
		t.Run(host, func(t *testing.T) {
			b, err := Encode(host, 43389, "mk48b02a")
			if err != nil {
				t.Fatal(err)
			}
			if len(b) < 4 || len(b)%2 != 0 || binary.LittleEndian.Uint16(b) != 0xfeff {
				t.Fatal("expected UTF-16LE with BOM")
			}
			units := make([]uint16, len(b)/2-1)
			for i := range units {
				units[i] = binary.LittleEndian.Uint16(b[2+2*i:])
			}
			text := string(utf16.Decode(units))
			lines, ok := strings.CutSuffix(text, "\r\n")
			if !ok {
				t.Fatal("missing CRLF terminator")
			}
			want := map[string]string{
				"full address": "s:" + address, "username": "s:mk48b02a",
				"authentication level": "i:1", "enablecredsspsupport": "i:1",
				"negotiate security layer": "i:1", "prompt for credentials": "i:1",
				"gatewayusagemethod": "i:0", "autoreconnection enabled": "i:0",
				"disableconnectionsharing": "i:1", "audiomode": "i:2",
				"audiocapturemode": "i:0",
			}
			for _, name := range []string{"clipboard", "drives", "printers", "comports", "posdevices", "smartcards", "webauthn", "location"} {
				want["redirect"+name] = "i:0"
			}
			for _, name := range []string{"drives", "devices", "usbdevices", "cameras"} {
				want[name+"toredirect"] = "s:"
			}
			for _, line := range strings.Split(lines, "\r\n") {
				name, value, ok := strings.Cut(line, ":")
				expected, allowed := want[name]
				if !ok || !allowed || expected != value {
					t.Fatalf("unexpected or repeated property %q", name)
				}
				delete(want, name)
			}
			if len(want) != 0 {
				t.Fatalf("missing properties %v", want)
			}
		})
	}
}

func TestRejectInvalidProfile(t *testing.T) {
	check := func(host string, port int, name string) {
		t.Helper()
		if b, err := Encode(host, port, name); err == nil || b != nil {
			t.Errorf("accepted %q %d %q", host, port, name)
		}
	}
	for _, host := range []string{
		"", "rdp.lab:3389", "rdp.lab\r\nredirectclipboard:i:1", "rdp\x00.lab",
		"portal.lab/path", "user@host.lab", "https://rdp.lab", "127.0.0.999",
		"fe80::1%eth0", "[::1]", "name..lab",
	} {
		check(host, 3389, "mk1")
	}
	for _, user := range []string{
		"", "mk1\r\nfull address:s:other.lab", "mk1\n", "mk1\x00", "mk1:abc",
		"mk1@example", "DOMAIN\\mk1", "mk 1", "мк1", strings.Repeat("x", 21),
	} {
		check("rdp.lab", 3389, user)
	}
	for _, port := range []int{-1, 0, 65536} {
		check("rdp.lab", port, "mk1")
	}
}
