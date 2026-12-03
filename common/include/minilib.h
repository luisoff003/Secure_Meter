#ifndef MINILIB_H
#define MINILIB_H

#include <stddef.h>

/* Freestanding images: GCC may emit calls to these even with -ffreestanding,
 * so each image links its own copy (common/minilib.c). */
void  *memcpy(void *dst, const void *src, size_t n);
void  *memmove(void *dst, const void *src, size_t n);
void  *memset(void *dst, int c, size_t n);
int    memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);

#endif
