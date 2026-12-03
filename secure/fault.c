/*
 * One handler for HardFault, MemManage, BusFault, UsageFault and SecureFault.
 *
 * Fault from the Non-secure world: log the cause, then contain it. The
 * stacked NS exception frame is rewritten so the exception returns into
 * the NS fault callback (registered with tz_register_fault_handler) with
 * the cause in r0-r2. The attack harness uses this to report each blocked
 * attempt and keep going. A product would reset the NS world here instead.
 *
 * Fault from the Secure world: a firmware bug. Log it and stop.
 */
#include <stdint.h>
#include "console.h"
#include "ns_check.h"
#include "platform.h"
#include "semihost.h"
#include "services.h"
#include "tz_api.h"

#define EXC_RETURN_SPSEL  (1u << 2)
#define EXC_RETURN_S      (1u << 6)
#define MAX_REDIRECTS     64u

void fault_dispatch(uint32_t exc_return, uint32_t msp_s, uint32_t psp_s);

__attribute__((naked)) void Fault_Handler(void)
{
    __asm__ volatile(
        "mov  r0, lr\n\t"      /* EXC_RETURN */
        "mrs  r1, msp\n\t"     /* Secure stacks, for a fault in Secure code */
        "mrs  r2, psp\n\t"
        "b    fault_dispatch\n\t");
}

static const char *exc_name(uint32_t n)
{
    switch (n) {
    case TZ_EXC_HARDFAULT:   return "HARDFAULT";
    case TZ_EXC_MEMMANAGE:   return "MEMMANAGE";
    case TZ_EXC_BUSFAULT:    return "BUSFAULT";
    case TZ_EXC_USAGEFAULT:  return "USAGEFAULT";
    case TZ_EXC_SECUREFAULT: return "SECUREFAULT";
    default:                 return "EXCEPTION";
    }
}

/* "AUVIOL|SFARVALID" */
static void sfsr_names(uint32_t sfsr, char *out, uint32_t size)
{
    static const char *const names[8] = {
        "INVEP", "INVIS", "INVER", "AUVIOL", "INVTRAN", "LSPERR", "SFARVALID", "LSERR",
    };
    uint32_t n = 0;
    out[0] = '\0';
    for (uint32_t i = 0; i < 8u; i++) {
        if (!(sfsr & (1u << i)))
            continue;
        for (const char *p = n ? "|" : ""; *p && n + 1u < size; p++)
            out[n++] = *p;
        for (const char *p = names[i]; *p && n + 1u < size; p++)
            out[n++] = *p;
        out[n] = '\0';
    }
    if (n == 0u && size > 4u) {
        out[0] = 'n'; out[1] = 'o'; out[2] = 'n'; out[3] = 'e'; out[4] = '\0';
    }
}

void fault_dispatch(uint32_t exc_return, uint32_t msp_s, uint32_t psp_s)
{
    static uint32_t redirects;
    uint32_t ipsr;
    __asm__ volatile("mrs %0, ipsr" : "=r"(ipsr));
    ipsr &= 0x1FFu;

    const uint32_t sfsr = SAU_SFSR, sfar = SAU_SFAR;
    const uint32_t cfsr = SCB_CFSR, hfsr = SCB_HFSR;
    const uint32_t bfar = SCB_BFAR, mmfar = SCB_MMFAR;
    const int from_ns = (exc_return & EXC_RETURN_S) == 0u;

    uint32_t *frame = 0;
    if (from_ns) {
        uint32_t sp;
        if (exc_return & EXC_RETURN_SPSEL)
            __asm__ volatile("mrs %0, psp_ns" : "=r"(sp));
        else
            __asm__ volatile("mrs %0, msp_ns" : "=r"(sp));
        /* NS controls its own SP: never trust it blindly. */
        if (ns_range_ok((const void *)sp, 32u, NS_WRITE))
            frame = (uint32_t *)sp;
    } else {
        frame = (uint32_t *)((exc_return & EXC_RETURN_SPSEL) ? psp_s : msp_s);
    }

    uint32_t status, addr = 0;
    if (ipsr == TZ_EXC_SECUREFAULT) {
        status = sfsr;
        if (sfsr & TZ_SFSR_SFARVALID)
            addr = sfar;
    } else if (ipsr == TZ_EXC_HARDFAULT) {
        status = hfsr;
    } else {
        status = cfsr;
        if (cfsr & CFSR_BFARVALID)
            addr = bfar;
        else if (cfsr & CFSR_MMARVALID)
            addr = mmfar;
    }
    const uint32_t pc = frame ? frame[6] : 0u;

    char sfsr_txt[64];
    sfsr_names(sfsr, sfsr_txt, sizeof sfsr_txt);

    /* Clear sticky status bits (write-one-to-clear). */
    SAU_SFSR = sfsr;
    SCB_CFSR = cfsr;
    SCB_HFSR = hfsr;

    const uint32_t cb = services_ns_fault_cb();
    const int contain = from_ns && frame && cb && redirects < MAX_REDIRECTS;

    evt("fault=%s,from=%s,sfsr=%s,sfsr_raw=0x%08x,sfar=0x%08x,cfsr=0x%08x,"
        "addr=0x%08x,pc=0x%08x,action=%s",
        exc_name(ipsr), from_ns ? "NS" : "S", sfsr_txt, sfsr, sfar, cfsr,
        addr, pc, contain ? "contained" : "halt");

    if (contain) {
        redirects++;
        frame[0] = ipsr;                     /* r0 */
        frame[1] = status;                   /* r1 */
        frame[2] = addr;                     /* r2 */
        frame[6] = cb & ~1u;                 /* return address */
        frame[7] = (frame[7] & (1u << 9))    /* keep stack-realign bit */
                   | (1u << 24);             /* Thumb, no IT state */
        return;                              /* exception return -> NS */
    }

    kprintf("[S] fatal %s in %s world, pc=0x%08x: halting\n",
            exc_name(ipsr), from_ns ? "NS" : "S", pc);
    semihost_exit(0);
}
