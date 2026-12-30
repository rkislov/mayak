// Package rdpfile creates direct connections to a Mayak proxy listener.
package rdpfile

import (
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/rkislov/mayak/internal/target"
)

var localAccount = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,19}$`)

func validHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	return host == "localhost" || target.DNSName(host)
}

// Encode takes the public address of the proxy and an ephemeral account name.
// The one-time password and the remote server's identity stay out of the file.
// CredSSP and channel restrictions must also be enforced by the listener:
// the user can edit every property in the downloaded profile.
func Encode(host string, port int, username string) ([]byte, error) {
	if !validHost(host) || port < 1 || port > 65535 || !localAccount.MatchString(username) {
		return nil, errors.New("недопустимый адрес или имя пользователя в профиле RDP")
	}
	lines := []string{
		"full address:s:" + net.JoinHostPort(host, strconv.Itoa(port)),
		"username:s:" + username,
		"authentication level:i:1",
		"enablecredsspsupport:i:1",
		"negotiate security layer:i:1",
		"prompt for credentials:i:1",
		"gatewayusagemethod:i:0",
		"autoreconnection enabled:i:0",
		"disableconnectionsharing:i:1",
		"redirectclipboard:i:0",
		"redirectdrives:i:0",
		"drivestoredirect:s:",
		"devicestoredirect:s:",
		"usbdevicestoredirect:s:",
		"camerastoredirect:s:",
		"redirectprinters:i:0",
		"redirectcomports:i:0",
		"redirectposdevices:i:0",
		"redirectsmartcards:i:0",
		"redirectwebauthn:i:0",
		"redirectlocation:i:0",
		"audiomode:i:2",
		"audiocapturemode:i:0",
	}
	// All fields above are ASCII. Emit UTF-16LE with a BOM and Windows line endings.
	profile := strings.Join(lines, "\r\n") + "\r\n"
	out := make([]byte, 2, 2+2*len(profile))
	out[0], out[1] = 0xff, 0xfe
	for i := 0; i < len(profile); i++ {
		out = append(out, profile[i], 0)
	}
	return out, nil
}
