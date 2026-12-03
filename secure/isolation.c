/*
 * Three layers decide whether a memory access is allowed:
 *
 *   1. IDAU (fixed by the SSE-200): bit 28 of the address -> S or NS.
 *   2. SAU  (programmed here): for an address the IDAU calls NS, the SAU can
 *      still mark it S or NSC. The more secure of the two answers wins.
 *      If both don't say NS, an NS access is a SecureFault (AUVIOL).
 *   3. MPC  (programmed here): sits in front of each physical SRAM and
 *      checks the transaction's security bit against a per-block table.
 *      This catches a wrong SAU setup: NS reaching Secure bytes through the
 *      NS alias.
 */
#include <stdint.h>
#include "console.h"
#include "isolation.h"
#include "platform.h"

extern uint32_t __sg_start[], __sg_end[];   /* secure.ld: veneer region */

/* ---- MPC (CoreLink SIE-200 AHB5 MPC) ------------------------------------ */
#define MPC_CTRL      0x000u
#define MPC_BLK_CFG   0x014u
#define MPC_BLK_IDX   0x018u
#define MPC_BLK_LUT   0x01Cu
#define MPC_CTRL_SEC_RESP  (1u << 4)   /* blocked access -> bus error, not RAZ/WI */
#define MPC_CTRL_AUTOINC   (1u << 8)

static void mpc_set_ns(const char *name, uint32_t mpc, uint32_t mem_base,
                       uint32_t start, uint32_t limit)
{
    REG32(mpc + MPC_CTRL) = (REG32(mpc + MPC_CTRL) & ~MPC_CTRL_AUTOINC) | MPC_CTRL_SEC_RESP;

    const uint32_t blk = 1u << (REG32(mpc + MPC_BLK_CFG) + 5u);
    for (uint32_t off = start - mem_base; off <= limit - mem_base; off += blk) {
        const uint32_t b = off / blk;
        REG32(mpc + MPC_BLK_IDX) = b / 32u;
        REG32(mpc + MPC_BLK_LUT) |= 1u << (b % 32u);
    }
    evt("mpc=%s,ns_base=0x%08x,ns_limit=0x%08x,block=%u", name, start, limit, blk);
}

/* ---- SAU ----------------------------------------------------------------- */
#define SAU_RLAR_ENABLE  (1u << 0)
#define SAU_RLAR_NSC     (1u << 1)
#define SAU_CTRL_ENABLE  (1u << 0)

static void sau_region(uint32_t n, uint32_t base, uint32_t limit, int nsc, const char *what)
{
    SAU_RNR = n;
    SAU_RBAR = base & ~0x1Fu;
    SAU_RLAR = (limit & ~0x1Fu) | (nsc ? SAU_RLAR_NSC : 0u) | SAU_RLAR_ENABLE;
    evt("sau_region=%u,base=0x%08x,limit=0x%08x,attr=%s,what=%s",
        n, base & ~0x1Fu, limit | 0x1Fu, nsc ? "NSC" : "NS", what);
}

void isolation_init(void)
{
    /* Without SECUREFAULTENA every security violation escalates to HardFault
     * and loses its cause. */
    SCB_SHCSR |= SHCSR_MEMFAULTENA | SHCSR_BUSFAULTENA | SHCSR_USGFAULTENA |
                 SHCSR_SECUREFAULTENA;

    /* MPCs: only the NS halves are opened to NS transactions. SSRAM2
     * (Secure data and storage) is left entirely Secure. */
    mpc_set_ns("SSRAM1", MPC_SSRAM1_BASE, SSRAM1_NS_BASE, NS_CODE_BASE, NS_CODE_LIMIT);
    mpc_set_ns("SSRAM3", MPC_SSRAM3_BASE, NS_RAM_BASE, NS_RAM_BASE, NS_RAM_LIMIT);

    /* IDAU: allow the SAU to mark parts of 0x1xxxxxxx as Non-Secure Callable.
     * Without it the gateway region stays plain Secure, so every NS call
     * would fault with INVEP. (A bug I'd expect to hit, so it's written down.) */
    SPCTRL_NSCCFG |= NSCCFG_CODENSC;

    kprintf("[S] SAU: %u regions implemented\n", SAU_TYPE & 0xFFu);
    sau_region(0, NS_CODE_BASE, NS_CODE_LIMIT, 0, "ns_code");
    sau_region(1, NS_RAM_BASE, NS_RAM_LIMIT, 0, "ns_ram");
    sau_region(2, (uint32_t)__sg_start, (uint32_t)__sg_end - 1u, 1, "veneers");
    /* Anything not listed above, NS peripherals included, stays Secure. */

    SAU_CTRL = SAU_CTRL_ENABLE;
    dsb_isb();
    evt("sau=enabled");
}
