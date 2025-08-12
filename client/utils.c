#include "utils.h"
#include "common.h"

static int hex_value(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

int hex_to_bytes(const char *hex, unsigned char *bytes, size_t blen) {
    if (!hex || !bytes || blen == 0)
        return ERR_INVALID_ARG;
    int err = ERR_SUCCESS;
    size_t hex_len = strlen(hex);
    if (hex_len != 2 * blen) {
        err = ERR_GENERAL;
        return err;
    }
    for (size_t i = 0; i < blen; i++) {
        int hi = hex_value(hex[2 * i]);
        int lo = hex_value(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            err = ERR_GENERAL;
            return err;
        }
        bytes[i] = (unsigned char)((hi << 4) | lo);
    }
    return err;
}

int constant_time_compare(const unsigned char *a, const unsigned char *b, size_t len) {
    volatile unsigned char result = 0;
    for (size_t i = 0; i < len; i++) {
        result |= a[i] ^ b[i];
    }
    return (result == 0) ? 0 : -1;
}

int make_temp_path(const char *filepath, const char *prefix, char *out, size_t out_len) {
    if (!filepath || !prefix || !out || out_len < MAX_PATH)
        return ERR_INVALID_ARG;
    char dir[MAX_PATH] = {0};
    if (strlen(filepath) >= sizeof(dir))
        return ERR_GENERAL;
    strcpy(dir, filepath);
    char *slash = strrchr(dir, '\\');
    if (!slash)
        return ERR_GENERAL;
    slash[1] = '\0';
    if (GetTempFileNameA(dir, prefix, 0, out) == 0)
        return ERR_GENERAL;
    return ERR_SUCCESS;
}
