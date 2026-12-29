//go:build desktop && cgo

package main

import (
	"errors"
	"net"
	"strings"
	"unicode"
)

// Keep the realm separate from the account name. WinPR otherwise lets
// a realm embedded in the username override the configured default.
func rdpTarget(protocol, auth, host, user, domain string) (string, string, error) {
	switch auth {
	case "negotiate":
		return host, domain, nil
	case "kerberos":
		if protocol != "rdp" {
			return "", "", errors.New("Kerberos доступен только для RDP")
		}
	default:
		return "", "", errors.New("для -rdp-auth укажите negotiate или kerberos")
	}
	if !dnsName(host) || !dnsName(domain) {
		return "", "", errors.New("для Kerberos нужны полное DNS-имя сервера и DNS-домен в -domain")
	}
	if user == "" || strings.TrimSpace(user) != user || strings.ContainsAny(user, "@/\\") || strings.IndexFunc(user, unicode.IsControl) >= 0 {
		return "", "", errors.New("для Kerberos укажите имя в -user без домена, суффикса или управляющих символов")
	}
	return strings.ToLower(host), strings.ToUpper(domain), nil
}

func dnsName(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") || net.ParseIP(s) != nil {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c == '-' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
				return false
			}
		}
	}
	// Also reject shortened or noncanonical numeric IPv4 spellings.
	last := s[strings.LastIndexByte(s, '.')+1:]
	return strings.Trim(last, "0123456789") != ""
}
