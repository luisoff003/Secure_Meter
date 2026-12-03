/*
 * Same idea as cmse_check_address_range(), written out so the rule can be
 * read: run TTA (Test Target, Alternate domain = NS view) on the first and
 * last byte. Both ends must fall in the same SAU, IDAU and MPU region:
 * regions are contiguous, so the bytes in between must be there too.
 * Then the NS permission bits decide.
 */
#include <arm_cmse.h>
#include "ns_check.h"

static int same_region(unsigned va, unsigned ra, unsigned vb, unsigned rb)
{
    return va == vb && (!va || ra == rb);
}

int ns_range_ok(const void *p, uint32_t len, int access)
{
    if (len == 0u)
        return 0;

    const uintptr_t lo = (uintptr_t)p;
    uintptr_t hi;
    if (__builtin_add_overflow(lo, (uintptr_t)(len - 1u), &hi))
        return 0;   /* wraps around the address space */

    const cmse_address_info_t a = cmse_TTA((void *)lo);
    const cmse_address_info_t b = cmse_TTA((void *)hi);

    if (a.flags.secure || b.flags.secure)
        return 0;
    if (!a.flags.sau_region_valid ||
        !same_region(a.flags.sau_region_valid, a.flags.sau_region,
                     b.flags.sau_region_valid, b.flags.sau_region))
        return 0;
    if (!same_region(a.flags.idau_region_valid, a.flags.idau_region,
                     b.flags.idau_region_valid, b.flags.idau_region))
        return 0;
    if (!same_region(a.flags.mpu_region_valid, a.flags.mpu_region,
                     b.flags.mpu_region_valid, b.flags.mpu_region))
        return 0;

    if (access == NS_WRITE)
        return a.flags.nonsecure_readwrite_ok && b.flags.nonsecure_readwrite_ok;
    return a.flags.nonsecure_read_ok && b.flags.nonsecure_read_ok;
}
