#pragma once

enum { MAYAK_KEY, MAYAK_BUTTON, MAYAK_WHEEL, MAYAK_MOVE };
typedef struct {
    int kind, code, down, x, y;
} MayakInput;

static inline int coordinate(int value, int size) {
    return (int)(((long long)value * (size - 1) + 32767) / 65535);
}
