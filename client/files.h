#ifndef FILES_H
#define FILES_H

#include <stddef.h>

int create_readme(const char *content);
int append_to_paths(const char *filepath);
long long get_paths_size(void);
int truncate_paths(long long size);
unsigned char *read_binary_file(const char *filepath, size_t *out_len);

#endif // FILES_H
