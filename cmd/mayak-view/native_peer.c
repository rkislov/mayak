//go:build desktop && cgo

#define _GNU_SOURCE
#include "native_peer.h"
#include <freerdp/error.h>
#include <stdatomic.h>
#include <freerdp/input.h>
#include <freerdp/gdi/gdi.h>
#include <freerdp/crypto/crypto.h>
#include <winpr/ntlm.h>
#include <winpr/ssl.h>
#include <winpr/synch.h>
#include <winpr/string.h>
#include <unistd.h>
#include <sys/mman.h>
#include "native_bitmap.h"

// One worker, one accepted socket and one independent outbound GDI context.
// All peer and target callbacks run on the same locked OS thread.
static freerdp_peer *front;
static const char *expected_user;
static BOOL logged_on, active, suppressed, refresh, control;
static rdpContext *target;
static atomic_bool revoked;

BOOL mayak_native_enabled(void) { return front != NULL; }
void mayak_native_control(int allowed) { control = allowed != 0; }
// The stdin watcher only signals. All FreeRDP calls stay on the event loop.
void mayak_native_revoke(void) { atomic_store(&revoked, TRUE); }

static BOOL can_input(void) {
    return !atomic_load(&revoked) && target && active && logged_on &&
           control && target->input && target->gdi;
}

static BOOL key_event(rdpInput *unused, UINT16 flags, UINT8 code) {
    return !can_input() || freerdp_input_send_keyboard_event(target->input,flags,code);
}
static BOOL unicode_event(rdpInput *unused, UINT16 flags, UINT16 code) {
    return !can_input() || freerdp_input_send_unicode_keyboard_event(target->input,flags,code);
}
static BOOL sync_event(rdpInput *unused, UINT32 flags) {
    return !can_input() || freerdp_input_send_synchronize_event(target->input,flags);
}
static BOOL mouse_event(rdpInput *unused, UINT16 flags, UINT16 x, UINT16 y) {
    if (!can_input() || x >= target->gdi->width || y >= target->gdi->height)
        return TRUE;
    return freerdp_input_send_mouse_event(target->input,flags,x,y);
}
static BOOL extra_mouse_event(rdpInput *unused, UINT16 flags, UINT16 x, UINT16 y) {
    if (!can_input() || x >= target->gdi->width || y >= target->gdi->height)
        return TRUE;
    return freerdp_input_send_extended_mouse_event(target->input,flags,x,y);
}

static BOOL repaint(rdpContext *ctx, BYTE count, const RECTANGLE_16 *areas) {
    refresh = TRUE;
    return TRUE;
}
static BOOL suppress(rdpContext *ctx, BYTE allow, const RECTANGLE_16 *area) {
    suppressed = !allow;
    refresh = TRUE;
    return TRUE;
}

// No WTS channel bridge: clipboard, device data, audio and dynamic channels
// terminate here, regardless of what the client requested in its profile.
static BOOL discard_channel(freerdp_peer *peer, UINT16 id, const BYTE *data,
                            size_t size, UINT32 flags, size_t total) {
    return TRUE;
}

static BOOL logon(freerdp_peer *peer, const SEC_WINNT_AUTH_IDENTITY *id, BOOL nla) {
    // FreeRDP 3.15 stores the CredSSP user in settings. The optional
    // identity parameter can be empty even after successful authentication.
    // WinPR has already authenticated against the isolated one-user SAM.
    const rdpSettings *s = peer->context->settings;
    const char *user = freerdp_settings_get_string(s, FreeRDP_Username);
    if (!nla || !expected_user || !user || strcmp(user,expected_user) != 0 ||
        !freerdp_settings_get_bool(s,FreeRDP_NlaSecurity))
        return FALSE;
    logged_on = TRUE;
    return TRUE;
}

static BOOL post_connect(freerdp_peer *peer) {
    return logged_on && peer->authenticated;
}
static BOOL activate(freerdp_peer *peer) {
    rdpSettings *s = peer->context->settings;
    UINT32 depth = freerdp_settings_get_uint32(s,FreeRDP_ColorDepth);
    // Client Info can enable bulk compression again. Keep the bitmap
    // stream independent of the client's dictionary across reactivation.
    if (!post_connect(peer) ||
        !freerdp_settings_get_bool(s,FreeRDP_FastPathOutput) ||
        (depth != 15 && depth != 16 && depth != 24 && depth != 32) ||
        !freerdp_settings_set_bool(s,FreeRDP_CompressionEnabled,FALSE))
        return FALSE;
    active = refresh = TRUE;
    return TRUE;
}

static BOOL pump(DWORD timeout) {
    HANDLE events[32];
    DWORD n = front->GetEventHandles(front,events,32);
    if (!n || n > 32)
        return FALSE;
    DWORD status = WaitForMultipleObjects(n,events,FALSE,timeout);
    if (status == WAIT_FAILED)
        return FALSE;
    return status == WAIT_TIMEOUT || front->CheckFileDescriptor(front);
}

// Let the standard FreeRDP NLA server validate only a random short-lived
// gateway credential. Its SAM exists in memory for the handshake only.
static int admission_sam(const char *user, char *code) {
#ifdef __linux__
    int fd = memfd_create("mayak-nla",MFD_CLOEXEC);
    if (fd < 0)
        return -1;
    BYTE verifier[16] = {0};
    if (!NTOWFv1A(code, (UINT32)strlen(code),verifier)) {
        close(fd);
        return -1;
    }
    char entry[96] = {0};
    int pos = snprintf(entry,sizeof(entry),"%s:::",user);
    if (pos<0 || pos>24) { close(fd); return -1; }
    for (size_t i=0; i<sizeof(verifier); ++i) {
        snprintf(entry+pos,3,"%02X",verifier[i]);
        pos+=2;
    }
    memcpy(entry+pos,":::\n",4);
    BOOL ok = write(fd,entry,pos+4)==pos+4 && lseek(fd,0,SEEK_SET)==0;
    explicit_bzero(entry,sizeof(entry));
    explicit_bzero(verifier,sizeof(verifier));
    if (ok)
        return fd;
    close(fd);
#endif
    return -1;
}

int mayak_accept(int fd, const char *certpath, const char *keypath, const char *user, char *code) {
    winpr_InitializeSSL(WINPR_SSL_INIT_DEFAULT);
    int sam = admission_sam(user,code);
#ifdef __linux__
    explicit_bzero(code,strlen(code));
#endif
    if (sam<0)
        return 1;
    char path[64];
    snprintf(path,sizeof(path),"/proc/self/fd/%d",sam);
    expected_user = user;
    front = freerdp_peer_new(fd);
    if (!front || !freerdp_peer_context_new(front))
        return 2;
    rdpContext *ctx=front->context;
    rdpSettings *s=ctx->settings;
    rdpPrivateKey *key=freerdp_key_new_from_file(keypath);
    rdpCertificate *cert=freerdp_certificate_new_from_file(certpath);
    if (!key || !cert ||
        !freerdp_settings_set_pointer_len(s,FreeRDP_RdpServerRsaKey,key,1) ||
        !freerdp_settings_set_pointer_len(s,FreeRDP_RdpServerCertificate,cert,1) ||
        !freerdp_settings_set_string(s,FreeRDP_NtlmSamFile,path) ||
        !freerdp_settings_set_string(s,FreeRDP_AuthenticationPackageList,"!kerberos,ntlm") ||
        !freerdp_settings_set_uint16(s,FreeRDP_TLSMinVersion,0x0303) ||
        !freerdp_settings_set_bool(s,FreeRDP_RdpSecurity,FALSE) ||
        !freerdp_settings_set_bool(s,FreeRDP_TlsSecurity,FALSE) ||
        !freerdp_settings_set_bool(s,FreeRDP_NlaSecurity,TRUE) ||
        !freerdp_settings_set_bool(s,FreeRDP_Authentication,TRUE) ||
        // The listener has a single TCP transport and handles absolute
        // pointer coordinates. Do not negotiate UDP or relative motion.
        !freerdp_settings_set_bool(s,FreeRDP_SupportMultitransport,FALSE) ||
        !freerdp_settings_set_uint32(s,FreeRDP_MultitransportFlags,0) ||
        !freerdp_settings_set_bool(s,FreeRDP_HasRelativeMouseEvent,FALSE) ||
        !freerdp_settings_set_bool(s,FreeRDP_RedirectClipboard,FALSE) ||
        !freerdp_settings_set_bool(s,FreeRDP_DeviceRedirection,FALSE) ||
        !freerdp_settings_set_bool(s,FreeRDP_AudioPlayback,FALSE) ||
        !freerdp_settings_set_bool(s,FreeRDP_RemoteFxCodec,FALSE) ||
        !freerdp_settings_set_bool(s,FreeRDP_NSCodec,FALSE) ||
        !freerdp_settings_set_bool(s,FreeRDP_SupportGraphicsPipeline,FALSE) ||
        !freerdp_settings_set_bool(s,FreeRDP_FastPathOutput,TRUE) ||
        !freerdp_settings_set_bool(s,FreeRDP_RefreshRect,TRUE) ||
        !freerdp_settings_set_bool(s,FreeRDP_SuppressOutput,TRUE) ||
        !freerdp_settings_set_uint32(s,FreeRDP_MultifragMaxRequestSize,0x3fffff) ||
        !freerdp_settings_set_uint32(s,FreeRDP_ColorDepth,32))
        return 3;
    front->Logon=logon;
    mayak_bitmap_init(ctx->update);
    front->PostConnect=post_connect;
    front->Activate=activate;
    front->ReceiveChannelData=discard_channel;
    ctx->input->KeyboardEvent=key_event;
    ctx->input->UnicodeKeyboardEvent=unicode_event;
    ctx->input->SynchronizeEvent=sync_event;
    ctx->input->MouseEvent=mouse_event;
    ctx->input->ExtendedMouseEvent=extra_mouse_event;
    ctx->update->RefreshRect=repaint;
    ctx->update->SuppressOutput=suppress;
    if (!front->Initialize(front))
        return 4;
    while (!active) {
        if (!pump(1000))
            return 5;
    }
    close(sam);
    expected_user=NULL;
    return 0;
}

BOOL mayak_native_size(rdpSettings *s) {
    rdpSettings *in=front->context->settings;
    UINT32 w=freerdp_settings_get_uint32(in,FreeRDP_DesktopWidth);
    UINT32 h=freerdp_settings_get_uint32(in,FreeRDP_DesktopHeight);
    if (w<200 || h<200 || w>8192 || h>8192 || w*h>4096*2160)
        return FALSE;
    if (freerdp_settings_get_uint32(in,FreeRDP_ColorDepth) <= 16 &&
        !freerdp_settings_set_uint32(s,FreeRDP_ColorDepth,16))
        return FALSE;
    return freerdp_settings_set_uint32(s,FreeRDP_DesktopWidth,w) &&
           freerdp_settings_set_uint32(s,FreeRDP_DesktopHeight,h) &&
           freerdp_settings_set_uint32(s,FreeRDP_KeyboardLayout,
              freerdp_settings_get_uint32(in,FreeRDP_KeyboardLayout));
}

BOOL mayak_native_events(rdpContext *ctx) {
    if (atomic_load(&revoked)) {
        freerdp_set_error_info(front->context->rdp, ERRINFO_RPC_INITIATED_DISCONNECT);
        front->Close(front);
        return FALSE;
    }
    target=ctx;
    return pump(0);
}

BOOL mayak_native_frame(rdpContext *ctx, BOOL changed) {
    rdpGdi *g=ctx->gdi;
    if (atomic_load(&revoked) || !active || suppressed || (!refresh && !changed) ||
        !g || !g->primary_buffer)
        return TRUE;
    rdpSettings *s=front->context->settings;
    if (freerdp_settings_get_uint32(s,FreeRDP_DesktopWidth)!=(UINT32)g->width ||
        freerdp_settings_get_uint32(s,FreeRDP_DesktopHeight)!=(UINT32)g->height) {
        if (!freerdp_settings_get_bool(s,FreeRDP_DesktopResize))
            return FALSE;
        active=FALSE;
        return freerdp_settings_set_uint32(s,FreeRDP_DesktopWidth,g->width) &&
               freerdp_settings_set_uint32(s,FreeRDP_DesktopHeight,g->height) &&
               front->context->update->DesktopResize(front->context);
    }
    BOOL ok=mayak_bitmap(front,g->primary_buffer,g->width,g->height,g->stride,refresh);
    refresh=FALSE;
    return ok;
}

void mayak_peer_close(void) {
    target=NULL;
    if (!front)
        return;
    front->Disconnect(front);
    freerdp_peer_context_free(front);
    freerdp_peer_free(front);
    mayak_bitmap_reset();
    front=NULL;
}
