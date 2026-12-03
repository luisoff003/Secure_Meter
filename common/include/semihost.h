#ifndef SEMIHOST_H
#define SEMIHOST_H

#include <stdint.h>

/* Arm semihosting SYS_EXIT: ends the QEMU run. QEMU exits with status 0 for
 * ADP_Stopped_ApplicationExit and 1 for anything else, which CI uses. */
#define SH_SYS_EXIT                   0x18u
#define SH_ADP_STOPPED_APP_EXIT       0x20026u
#define SH_ADP_STOPPED_RUNTIME_ERROR  0x20023u

static inline __attribute__((noreturn)) void semihost_exit(int success)
{
    register uint32_t r0 __asm__("r0") = SH_SYS_EXIT;
    register uint32_t r1 __asm__("r1") =
        success ? SH_ADP_STOPPED_APP_EXIT : SH_ADP_STOPPED_RUNTIME_ERROR;
    __asm__ volatile("bkpt 0xab" : : "r"(r0), "r"(r1) : "memory");
    for (;;) {
    }
}

#endif
