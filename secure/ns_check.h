#ifndef NS_CHECK_H
#define NS_CHECK_H

#include <stdint.h>

#define NS_READ   0
#define NS_WRITE  1

/* 1 if the Non-secure world itself could perform this access over the
 * whole range [p, p+len). Use it on every pointer an NSC function receives,
 * otherwise NS can make Secure code read or write Secure memory on its
 * behalf (the confused-deputy attack). */
int ns_range_ok(const void *p, uint32_t len, int access);

#endif
