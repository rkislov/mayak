//go:build !kerberos || !cgo || !linux

package webauth

import (
	"crypto/x509"
	"errors"
)

func newAcceptor(string, string, *x509.Certificate) (acceptFunc, error) {
	return nil, errors.New("для веб-входа Kerberos соберите на Linux с CGO и тегом kerberos")
}
