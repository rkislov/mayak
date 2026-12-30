#ifndef MAYAK_NATIVE_PEER_H
#define MAYAK_NATIVE_PEER_H
#include <freerdp/freerdp.h>

int mayak_accept(int fd, const char *cert, const char *key, const char *user, char *code);
void mayak_peer_close(void);
BOOL mayak_native_enabled(void);
BOOL mayak_native_size(rdpSettings *target);
BOOL mayak_native_events(rdpContext *target);
BOOL mayak_native_frame(rdpContext *target, BOOL changed);
void mayak_native_control(int allowed);
void mayak_native_revoke(void);
#endif
