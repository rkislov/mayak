//go:build desktop && cgo

package main

import (
	"strings"
	"testing"
)

func TestRDPTarget(t *testing.T) {
	host, domain, err := rdpTarget("rdp", "kerberos", "Rdp-01.Lab.Example", "оператор", "lab.example")
	if err != nil || host != "rdp-01.lab.example" || domain != "LAB.EXAMPLE" {
		t.Fatal(host, domain, err)
	}
	for _, protocol := range []string{"rdp", "spice"} {
		host, domain, err = rdpTarget(protocol, "negotiate", "127.0.0.1", "demo", "Lab")
		if err != nil || host != "127.0.0.1" || domain != "Lab" {
			t.Fatal(protocol, host, domain, err)
		}
	}
}

func TestRejectAmbiguousKerberosTarget(t *testing.T) {
	const host, domain = "rdp.lab.example", "LAB.EXAMPLE"
	for _, name := range []string{"", "dc", "127.0.0.1", "127.1", "::1", "dc..lab", ".lab", "dc.lab.", "dc.lab:3389",
		"dc-.lab", "-dc.lab", "dc_.lab", "dc.lab\x00", strings.Repeat("x", 64) + ".lab", strings.Repeat("abc.", 64) + "test"} {
		if _, _, err := rdpTarget("rdp", "kerberos", name, "demo", domain); err == nil {
			t.Errorf("accepted host %q", name)
		}
		if _, _, err := rdpTarget("rdp", "kerberos", host, "demo", name); err == nil {
			t.Errorf("accepted domain %q", name)
		}
	}
	for _, user := range []string{"", "demo@other.test", "LAB\\demo", "demo/admin", " demo", "demo\x00", "demo\nother"} {
		if _, _, err := rdpTarget("rdp", "kerberos", host, user, domain); err == nil {
			t.Errorf("accepted user %q", user)
		}
	}
	if _, _, err := rdpTarget("spice", "kerberos", host, "demo", domain); err == nil {
		t.Error("SPICE accepted Kerberos")
	}
	if _, _, err := rdpTarget("rdp", "kerbero", host, "demo", domain); err == nil {
		t.Error("unknown mode silently fell back to negotiate")
	}
}
