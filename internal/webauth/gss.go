//go:build linux && kerberos && cgo

package webauth

/*
#cgo pkg-config: krb5-gssapi
#include <stdlib.h>
#include <string.h>
#include <gssapi/gssapi.h>
#include <gssapi/gssapi_ext.h>
#include <gssapi/gssapi_krb5.h>

// Scope each credential to this exact principal and keytab. Do not change
// KRB5_KTNAME or the initiator's cache in a process running FreeRDP.
static int accept_http(char *principal, char *keytab, void *token, size_t length,
                       void *binding, size_t binding_len, gss_buffer_t client,
                       gss_buffer_t reply, OM_uint32 *lifetime, krb5_timestamp *authtime) {
    OM_uint32 major, minor, flags = 0;
    int success = 0;
    gss_name_t server = GSS_C_NO_NAME, peer = GSS_C_NO_NAME;
    gss_cred_id_t cred = GSS_C_NO_CREDENTIAL;
    gss_ctx_id_t ctx = GSS_C_NO_CONTEXT;
    gss_buffer_desc name = { strlen(principal), principal }, input = { length, token };
    gss_key_value_element_desc kv = { "keytab", keytab };
    gss_key_value_set_desc store = { 1, &kv };
    gss_OID actual = GSS_C_NO_OID;
    // SPNEGO (1.3.6.1.5.5.2) with Kerberos as its only negotiable mechanism.
    gss_OID_desc mechs[] = { *gss_mech_krb5, { 6, "\x2b\x06\x01\x05\x05\x02" } };
    gss_OID_set_desc available = { 2, mechs }, kerberos = { 1, mechs };
    struct gss_channel_bindings_struct cb = {0};
    cb.application_data.value = binding;
    cb.application_data.length = binding_len;

    if (gss_import_name(&minor, &name, GSS_KRB5_NT_PRINCIPAL_NAME, &server) != GSS_S_COMPLETE)
        goto done;
    if (gss_acquire_cred_from(&minor, server, GSS_C_INDEFINITE, &available, GSS_C_ACCEPT,
                              &store, &cred, NULL, NULL) != GSS_S_COMPLETE)
        goto done;
    if (gss_set_neg_mechs(&minor, cred, &kerberos) != GSS_S_COMPLETE)
        goto done;
    if (!token) { success = 1; goto done; } // Startup probe.
    major = gss_accept_sec_context(&minor, &ctx, cred, &input, &cb, &peer, &actual,
                                   reply, &flags, lifetime, NULL);
    // Only the single exchange used by HTTP Kerberos is supported. Never
    // authorize an incomplete negotiation, an anonymous peer or another mech.
    if (major != GSS_S_COMPLETE || !actual || !gss_oid_equal(actual, gss_mech_krb5) ||
        (flags & GSS_C_ANON_FLAG) || !peer)
        goto done;
    // Group mode requires this value. Static principal lists do not.
    if (gsskrb5_extract_authtime_from_sec_context(&minor, ctx, authtime) != GSS_S_COMPLETE)
        *authtime = 0;
    success = gss_display_name(&minor, peer, client, NULL) == GSS_S_COMPLETE;
done:
    if (peer) gss_release_name(&minor, &peer);
    if (ctx) gss_delete_sec_context(&minor, &ctx, GSS_C_NO_BUFFER);
    if (cred) gss_release_cred(&minor, &cred);
    if (server) gss_release_name(&minor, &server);
    return success;
}

static void release_http(gss_buffer_t b) {
    OM_uint32 minor;
    gss_release_buffer(&minor, b);
}
*/
import "C"

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"time"
	"unsafe"
)

// RFC 5929 tls-server-end-point. MIT checks the binding when the client supplies one.
func endpoint(cert *x509.Certificate) []byte {
	prefix := []byte("tls-server-end-point:")
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		sum := sha512.Sum384(cert.Raw)
		return append(prefix, sum[:]...)
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		sum := sha512.Sum512(cert.Raw)
		return append(prefix, sum[:]...)
	default:
		sum := sha256.Sum256(cert.Raw)
		return append(prefix, sum[:]...)
	}
}

func newAcceptor(spn, keytab string, cert *x509.Certificate) (acceptFunc, error) {
	cb := endpoint(cert)
	accept := func(token []byte) (ticket, error) {
		name, file := C.CString(spn), C.CString("FILE:"+keytab)
		defer C.free(unsafe.Pointer(name))
		defer C.free(unsafe.Pointer(file))
		var client, reply C.gss_buffer_desc
		defer C.release_http(&client)
		defer C.release_http(&reply)
		var ttl C.OM_uint32
		var authTime C.krb5_timestamp
		if C.accept_http(name, file, unsafe.Pointer(unsafe.SliceData(token)), C.size_t(len(token)),
			unsafe.Pointer(&cb[0]), C.size_t(len(cb)), &client, &reply, &ttl, &authTime) == 0 {
			return ticket{}, errors.New("ошибка Kerberos GSSAPI")
		}
		return ticket{
			principal:     C.GoStringN((*C.char)(client.value), C.int(client.length)),
			reply:         C.GoBytes(reply.value, C.int(reply.length)),
			lifetime:      time.Duration(ttl) * time.Second,
			authenticated: time.Unix(int64(authTime), 0),
		}, nil
	}
	if _, err := accept(nil); err != nil {
		return nil, errors.New("не удалось открыть keytab для указанного HTTP SPN")
	}
	return accept, nil
}
