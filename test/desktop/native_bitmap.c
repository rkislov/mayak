//go:build ignore

// Inspect the serialized PDU. A callback mock misses flags added by FreeRDP.
#include <assert.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
#include <winpr/ssl.h>
#include "native_bitmap.h"

static UINT32 le16(const BYTE *p) {
    return p[0] | ((UINT32)p[1] << 8);
}

int main(void) {
    int fd[2];
    winpr_InitializeSSL(WINPR_SSL_INIT_DEFAULT);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    freerdp_peer *peer = freerdp_peer_new(fd[0]);
    assert(peer && freerdp_peer_context_new(peer));
    rdpSettings *s = peer->context->settings;
    assert(freerdp_settings_set_bool(s, FreeRDP_FastPathOutput, TRUE));
    assert(freerdp_settings_set_bool(s, FreeRDP_CompressionEnabled, FALSE));
    assert(freerdp_settings_set_bool(s, FreeRDP_NoBitmapCompressionHeader, TRUE));
    assert(freerdp_settings_set_uint32(s, FreeRDP_MultifragMaxRequestSize, 16384));
    mayak_bitmap_init(peer->context->update);

    const UINT32 depths[] = {32, 24, 16, 15};
    BYTE src[8 * 16 * 4] = {0};
    src[7 * 16 * 4] = 42;
    for (size_t i = 0; i < sizeof(depths) / sizeof(depths[0]); ++i) {
        const UINT32 depth = depths[i], bytes = 16 * 8 * ((depth + 7) / 8);
        assert(freerdp_settings_set_uint32(s, FreeRDP_ColorDepth, depth));
        assert(mayak_bitmap(peer, src, 16, 8, 16 * 4, TRUE));

        // MS-RDPBCGR 2.2.9.1.2.1.2, one unfragmented fast-path bitmap.
        BYTE pdu[1024];
        const ssize_t n = recv(fd[1], pdu, sizeof(pdu), MSG_DONTWAIT);
        assert(n == 28 + bytes);
        assert(pdu[0] == 0 && (pdu[1] & 0x80) && ((pdu[1] & 0x7f) * 256 + pdu[2]) == n);
        assert(pdu[3] == 1 && le16(pdu + 4) == 22 + bytes);
        assert(le16(pdu + 6) == 1 && le16(pdu + 8) == 1);
        const BYTE *rect = pdu + 10; // TS_BITMAP_DATA
        assert(le16(rect + 12) == depth);
        assert(le16(rect + 14) == 0); // No compression flags on raw pixels.
        assert(le16(rect + 16) == bytes);
        if (depth == 32)
            assert(rect[18] == 42); // Bottom row first.
    }
    mayak_bitmap_reset();
    freerdp_peer_context_free(peer);
    freerdp_peer_free(peer);
    close(fd[1]);
    puts("RDP raw bitmap flags OK");
}
