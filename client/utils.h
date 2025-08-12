#ifndef UTILS_H
#define UTILS_H

#include <stddef.h>

int hex_to_bytes(const char *hex, unsigned char *bytes, size_t blen);
int constant_time_compare(const unsigned char *a, const unsigned char *b, size_t len);
int make_temp_path(const char *filepath, const char *prefix, char *out, size_t out_len);

#endif // UTILS_H
