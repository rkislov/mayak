//go:build desktop && cgo

#include <freerdp/freerdp.h>
#include <freerdp/gdi/gdi.h>
#include <freerdp/settings.h>
#include <freerdp/input.h>
#include <winpr/synch.h>
#include <winpr/sysinfo.h>
#include "_cgo_export.h"
#include "native_peer.h"

static BOOL dirty;

static int verify(freerdp *instance, const BYTE *pem, size_t size,
                  const char *host, UINT16 port, DWORD flags) {
    if (flags & (VERIFY_CERT_FLAG_REDIRECT | VERIFY_CERT_FLAG_GATEWAY))
        return 0;
    return verifyChain((char *)pem, size);
}

static BOOL paint(rdpContext *ctx) {
    dirty = TRUE;
    return TRUE;
}

static BOOL resize(rdpContext *ctx) {
    UINT32 w = freerdp_settings_get_uint32(ctx->settings, FreeRDP_DesktopWidth);
    UINT32 h = freerdp_settings_get_uint32(ctx->settings, FreeRDP_DesktopHeight);
    return w && h && w <= 8192 && h <= 8192 && w*h <= 4096*2160 &&
           gdi_resize(ctx->gdi, w, h);
}

static BOOL connected(freerdp *instance) {
    rdpContext *ctx = instance->context;
    UINT32 selected = freerdp_settings_get_uint32(ctx->settings, FreeRDP_SelectedProtocol);
    if (selected != 2 && selected != 8)
        return FALSE;
    if (!gdi_init(instance, PIXEL_FORMAT_BGRX32))
        return FALSE;
    ctx->update->EndPaint = paint;
    ctx->update->DesktopResize = resize;
    return TRUE;
}

static BOOL process_input(rdpContext *ctx) {
    MayakInput e;
    const UINT16 buttons[] = {0, PTR_FLAGS_BUTTON1, PTR_FLAGS_BUTTON3, PTR_FLAGS_BUTTON2};
    for (int i = 0; i < 64 && nextInput(&e); ++i) {
        if (e.kind == MAYAK_KEY) {
            UINT16 flags = e.down ? KBD_FLAGS_DOWN : KBD_FLAGS_RELEASE;
            if (e.code & 0x100)
                flags |= KBD_FLAGS_EXTENDED;
            if (!freerdp_input_send_keyboard_event(ctx->input, flags, e.code & 0xff))
                return FALSE;
            continue;
        }
        UINT16 x = coordinate(e.x, ctx->gdi->width);
        UINT16 y = coordinate(e.y, ctx->gdi->height);
        if (!freerdp_input_send_mouse_event(ctx->input, PTR_FLAGS_MOVE, x, y))
            return FALSE;
        if (e.kind == MAYAK_MOVE)
            continue;
        UINT16 flags;
        if (e.kind == MAYAK_WHEEL)
            flags = PTR_FLAGS_WHEEL | (e.code == 4 ? 120 : (0x200 - 120));
        else
            flags = buttons[e.code] | (e.down ? PTR_FLAGS_DOWN : 0);
        if (!freerdp_input_send_mouse_event(ctx->input, flags, x, y))
            return FALSE;
    }
    return TRUE;
}

int run_rdp(char *host, int port, char *user, char *domain, char *password,
            int kerberos, unsigned int frame_timeout_ms) {
    freerdp *f = freerdp_new();
    if (!f || !freerdp_context_new(f))
        return 1;
    f->PostConnect = connected;
    f->VerifyX509Certificate = verify;
    rdpContext *ctx = f->context;
    rdpSettings *s = ctx->settings;
    int result = 2;
    // WinPR treats the list as individual switches, not an allowlist.
    // Keep credentials separate from the caller's default Kerberos cache.
    if (kerberos &&
        (!freerdp_settings_set_string(s, FreeRDP_AuthenticationPackageList, "!ntlm,kerberos") ||
         !freerdp_settings_set_string(s, FreeRDP_KerberosCache, "MEMORY:mayak")))
        goto out;
    // FreeRDP 3 uses TcpAckTimeout for session activation after NLA.
    // The Go timer still bounds the entire connection up to the first frame.
    if (!freerdp_settings_set_uint32(s, FreeRDP_TcpAckTimeout, frame_timeout_ms) ||
        !freerdp_settings_set_string(s, FreeRDP_ServerHostname, host) ||
        !freerdp_settings_set_uint32(s, FreeRDP_ServerPort, port) ||
        !freerdp_settings_set_string(s, FreeRDP_Username, user) ||
        !freerdp_settings_set_string(s, FreeRDP_Domain, domain) ||
        !freerdp_settings_set_string(s, FreeRDP_Password, password) ||
        !freerdp_settings_set_bool(s, FreeRDP_ExternalCertificateManagement, TRUE) ||
        !freerdp_settings_set_bool(s, FreeRDP_RdpSecurity, FALSE) ||
        !freerdp_settings_set_bool(s, FreeRDP_TlsSecurity, FALSE) ||
        !freerdp_settings_set_bool(s, FreeRDP_NlaSecurity, TRUE) ||
        !freerdp_settings_set_bool(s, FreeRDP_NegotiateSecurityLayer, TRUE) ||
        !freerdp_settings_set_bool(s, FreeRDP_RedirectClipboard, FALSE) ||
        !freerdp_settings_set_bool(s, FreeRDP_DeviceRedirection, FALSE) ||
        !freerdp_settings_set_bool(s, FreeRDP_AudioPlayback, FALSE) ||
        !freerdp_settings_set_bool(s, FreeRDP_SoftwareGdi, TRUE) ||
        !freerdp_settings_set_uint32(s, FreeRDP_ColorDepth, 32))
        goto out;
    result = 3;
    if (mayak_native_enabled() && !mayak_native_size(s))
        goto out;
    if (!freerdp_connect(f))
        goto out;

    if (mayak_native_enabled())
        nativeConnected();
    HANDLE events[64];
    UINT64 last = 0;
    result = 0;
    while (!freerdp_shall_disconnect_context(ctx)) {
        DWORD n = freerdp_get_event_handles(ctx, events, 64);
        if (!n || WaitForMultipleObjects(n, events, FALSE, 12) == WAIT_FAILED ||
            !freerdp_check_event_handles(ctx) ||
            !(mayak_native_enabled() ? mayak_native_events(ctx) : process_input(ctx))) {
            result = 4;
            break;
        }
        if (mayak_native_enabled()) {
            if (GetTickCount64() - last >= 40) {
                if (!mayak_native_frame(ctx, dirty)) {
                    result = 5;
                    break;
                }
                dirty = FALSE;
                last = GetTickCount64();
            }
        } else if (dirty && GetTickCount64() - last >= 100) {
            rdpGdi *g = ctx->gdi;
            if (!publish(g->primary_buffer, g->width, g->height, g->stride)) {
                result = 5;
                break;
            }
            dirty = FALSE;
            last = GetTickCount64();
        }
    }
    freerdp_disconnect(f);
out:
    if (ctx->gdi)
        gdi_free(f);
    freerdp_context_free(f);
    freerdp_free(f);
    return result;
}
