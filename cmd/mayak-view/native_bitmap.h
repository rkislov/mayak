#ifndef MAYAK_NATIVE_BITMAP_H
#define MAYAK_NATIVE_BITMAP_H

#include <freerdp/codec/color.h>
#include <freerdp/freerdp.h>
#include <freerdp/peer.h>
#include <freerdp/settings.h>
#include <freerdp/update.h>
#include <stdlib.h>
#include <string.h>

// Each worker has one peer and one native event loop. Cache the exact pixels
// sent to that peer, independently of FreeRDP's mutable source framebuffer.
static struct {
    BYTE *pixels;
    UINT32 width, height, depth;
} mayak_previous;

static void mayak_bitmap_init(rdpUpdate *update) {
    // FreeRDP 3.15 also sets NO_BITMAP_COMPRESSION_HDR on uncompressed
    // rectangles in automatic mode. Windows App requires flags == 0.
    update->autoCalculateBitmapData = FALSE;
}

static void mayak_bitmap_reset(void) {
    free(mayak_previous.pixels);
    memset(&mayak_previous, 0, sizeof(mayak_previous));
}

static BOOL mayak_bitmap(freerdp_peer *peer, const BYTE *bgrx, UINT32 width,
                         UINT32 height, UINT32 stride, BOOL force) {
    if (!peer || !peer->context || !peer->context->settings || !peer->context->update ||
        !peer->context->update->BitmapUpdate || !bgrx || !width || !height ||
        width > 8192 || height > 8192 || width * height > 4096 * 2160 ||
        stride < width * 4 || stride > 65536)
        return FALSE;

    rdpContext *ctx = peer->context;
    const rdpSettings *s = ctx->settings;
    const UINT32 depth = freerdp_settings_get_uint32(s, FreeRDP_ColorDepth);
    UINT32 format;
    switch (depth) {
        case 32: format = PIXEL_FORMAT_BGRX32; break;
        case 24: format = PIXEL_FORMAT_BGR24; break;
        case 16: format = PIXEL_FORMAT_RGB16; break;
        case 15: format = PIXEL_FORMAT_RGB15; break;
        default: return FALSE;
    }

    // Keep each update within the negotiated fast-path limit, with room
    // for the bitmap headers. One rectangle per update for Windows clients.
    enum { tile = 64, rows = 32, overhead = 64 };
    const UINT32 limit = freerdp_settings_get_uint32(s, FreeRDP_MultifragMaxRequestSize);
    if (limit < overhead + tile * 4)
        return FALSE;
    const UINT32 maxRows = (limit - overhead) / (tile * 4);
    const UINT32 step = width < 4 ? 1 : (maxRows < rows ? maxRows : rows);
    BYTE pixels[rows * tile * 4];

    const UINT32 pitch = width * 4;
    if (width != mayak_previous.width || height != mayak_previous.height ||
        depth != mayak_previous.depth) {
        mayak_bitmap_reset();
        mayak_previous.pixels = malloc((size_t)pitch * height);
        if (!mayak_previous.pixels)
            return FALSE;
        mayak_previous.width = width;
        mayak_previous.height = height;
        mayak_previous.depth = depth;
        force = TRUE;
    }

    for (UINT32 y = 0; y < height; y += step) {
        const UINT32 h = height - y < step ? height - y : step;
        // Some clients read scanlines without padding. Keep widths aligned
        // by overlapping up to three pixels at the right edge, never
        // extending a rectangle past the actual framebuffer.
        const UINT32 aligned = width & ~3u;
        const UINT32 span = aligned && aligned < tile ? aligned : tile;
        for (UINT32 col = 0; col < width; col += span) {
            const UINT32 left = width - col;
            const UINT32 w = left >= span ? span : (col ? (left + 3u) & ~3u : left);
            const UINT32 x = left >= span ? col : width - w;
            const BYTE *src = bgrx + y * stride + x * 4;
            BYTE *prev = mayak_previous.pixels + y * pitch + x * 4;
            if (!force) {
                UINT32 row = 0;
                while (row < h && !memcmp(src + row * stride, prev + row * pitch, w * 4))
                    ++row;
                if (row == h)
                    continue;
            }

            // MS-RDPBCGR 2.2.9.1.1.3.1.2.2 uncompressed, bottom-up,
            // DWORD-aligned scanlines. Never send source or stale padding.
            const UINT32 rowBytes = w * ((depth + 7) / 8);
            const UINT32 scan = (rowBytes + 3u) & ~3u;
            if (scan != rowBytes)
                memset(pixels, 0, scan * h);
            if (!freerdp_image_copy(pixels, format, scan, 0, 0, w, h, src,
                                    PIXEL_FORMAT_BGRX32, stride, 0, 0, NULL,
                                    FREERDP_FLIP_VERTICAL))
                goto fail;
            BITMAP_DATA rect = {
                .destLeft = x, .destTop = y, .destRight = x + w - 1, .destBottom = y + h - 1,
                .width = w, .height = h, .bitsPerPixel = depth,
                .bitmapLength = scan * h, .bitmapDataStream = pixels,
            };
            const BITMAP_UPDATE update = { .number = 1, .rectangles = &rect };
            if (!ctx->update->BitmapUpdate(ctx, &update))
                goto fail;
            for (UINT32 row = 0; row < h; ++row)
                memcpy(prev + row * pitch, src + row * stride, w * 4);
        }
    }
    return TRUE;

fail:
    mayak_bitmap_reset();
    return FALSE;
}

#endif
