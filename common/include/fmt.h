#ifndef FMT_H
#define FMT_H

#include <stdarg.h>
#include <stddef.h>

/* Minimal vsnprintf: %c %s %d %i %u %x %X %p %%, flags '-' and '0', width.
 * 'l' length modifiers are accepted and ignored (int == long on Arm). */
int fmt_vsnprintf(char *buf, size_t size, const char *fmt, va_list ap);
int fmt_snprintf(char *buf, size_t size, const char *fmt, ...);

#endif
