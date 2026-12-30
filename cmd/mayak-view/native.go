//go:build desktop && cgo

package main

/*
#include <stdlib.h>
#include "native_peer.h"
int run_rdp(char*,int,char*,char*,char*,int,unsigned int);
*/
import "C"

import (
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"os"
	"strconv"
	"time"
	"unsafe"

	"github.com/rkislov/mayak/internal/rdpfile"
	"github.com/rkislov/mayak/internal/target"
)

// This entry point has no listening socket of its own. The controller hands
// it one accepted stream and can revoke it by ending the worker at any time.
func nativePeer() int {
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 64<<10))
	var admission rdpfile.Admission
	if decoder.Decode(&admission) != nil || len(admission.User) != 18 || len(admission.Code) < 20 {
		return 10
	}
	// Bound a stalled inbound handshake even if the controller dies before
	// it can cancel the worker. After activation stdin serves as its lifeline.
	handshake := time.AfterFunc(65*time.Second, func() { os.Exit(11) })
	cert, key, user := C.CString(admission.Certificate), C.CString(admission.Key), C.CString(admission.User)
	code := C.CString(admission.Code)
	rc := C.mayak_accept(3, cert, key, user, code)
	handshake.Stop()
	C.free(unsafe.Pointer(code))
	C.free(unsafe.Pointer(user))
	C.free(unsafe.Pointer(key))
	C.free(unsafe.Pointer(cert))
	if rc != 0 {
		return 10 + int(rc)
	}
	defer C.mayak_peer_close()
	ready := os.NewFile(4, "authenticated")
	if _, err := ready.Write([]byte{1}); err != nil {
		return 16
	}
	ready.Close()
	var dst rdpfile.Destination
	if decoder.Decode(&dst) != nil || len(dst.Password) == 0 {
		return 17
	}
	go func() {
		io.Copy(io.Discard, os.Stdin)
		C.mayak_native_revoke()
		// Bound shutdown even if the controller itself has disappeared.
		time.Sleep(300 * time.Millisecond)
		os.Exit(0)
	}()
	host, port, err := net.SplitHostPort(dst.Address)
	number, e := strconv.ParseUint(port, 10, 16)
	if err != nil || e != nil || number == 0 {
		return 18
	}
	mode := "negotiate"
	var kerberos C.int
	if dst.Kerberos {
		mode = "kerberos"
		kerberos = 1
	}
	host, realm, err := target.RDP("rdp", mode, host, dst.User, dst.Domain)
	if err != nil {
		return 19
	}
	targetName = host
	bundle, err := os.ReadFile(dst.CA)
	roots = x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(bundle) {
		return 20
	}
	if dst.Control {
		C.mayak_native_control(1)
	}
	pass := C.CString(string(dst.Password))
	clear(dst.Password)
	defer C.free(unsafe.Pointer(pass))
	// Bound the outbound handshake even if the RDP library stalls.
	timer := time.AfterFunc(90*time.Second, func() { os.Exit(21) })
	go func() { <-readyTarget; timer.Stop() }()
	server, account, domain := C.CString(host), C.CString(dst.User), C.CString(realm)
	defer C.free(unsafe.Pointer(server))
	defer C.free(unsafe.Pointer(account))
	defer C.free(unsafe.Pointer(domain))
	return int(C.run_rdp(server, C.int(number), account, domain, pass, kerberos, 85000))
}

var readyTarget = make(chan struct{})

//export nativeConnected
func nativeConnected() { first.Do(func() { close(readyTarget) }) }
