/*
 * QEMU mps2-an505 (Arm MPS2+ AN505: Cortex-M33 + CoreLink SSE-200).
 *
 * Every RAM in the system is visible twice: address bit 28 clear is the
 * Non-secure alias, bit 28 set is the Secure alias (the SSE-200 IDAU says so).
 * The SAU then narrows what NS may actually touch, and the MPCs block
 * the wrong kind of transaction on the physical memory behind each alias.
 *
 * Keep in sync with secure/secure.ld and nonsecure/nonsecure.ld.
 */
#ifndef PLATFORM_H
#define PLATFORM_H

#include <stdint.h>

#define REG32(addr) (*(volatile uint32_t *)(addr))

/* ---- Partitioning ------------------------------------------------------ */
/* SSRAM1 (4 MB): lower 2 MB secure code, upper 2 MB non-secure code */
#define SSRAM1_NS_BASE   0x00000000u
#define S_CODE_BASE      0x10000000u
#define NS_CODE_BASE     0x00200000u
#define NS_CODE_LIMIT    0x003FFFFFu
/* SSRAM2 (2 MB): secure data, stack and secure storage */
#define S_RAM_BASE       0x38000000u
/* SSRAM3 (2 MB): non-secure data and stack */
#define NS_RAM_BASE      0x28200000u
#define NS_RAM_LIMIT     0x283FFFFFu

/* ---- SSE-200 / AN505 peripherals (Secure aliases) ----------------------- */
#define UART0_BASE       0x50200000u   /* CMSDK APB UART, NS alias 0x40200000 */

#define SPCTRL_BASE      0x50080000u   /* Secure Privilege Control block */
#define SPCTRL_NSCCFG    REG32(SPCTRL_BASE + 0x014u)
#define NSCCFG_CODENSC   (1u << 0)     /* IDAU: 0x1xxxxxxx may be NSC */

#define MPC_SSRAM1_BASE  0x58007000u   /* Memory Protection Controllers */
#define MPC_SSRAM2_BASE  0x58008000u
#define MPC_SSRAM3_BASE  0x58009000u

/* ---- System Control Space ------------------------------------------------ */
#define SCB_SHCSR        REG32(0xE000ED24u)
#define SHCSR_MEMFAULTENA    (1u << 16)
#define SHCSR_BUSFAULTENA    (1u << 17)
#define SHCSR_USGFAULTENA    (1u << 18)
#define SHCSR_SECUREFAULTENA (1u << 19)
#define SCB_CFSR         REG32(0xE000ED28u)
#define SCB_HFSR         REG32(0xE000ED2Cu)
#define SCB_MMFAR        REG32(0xE000ED34u)
#define SCB_BFAR         REG32(0xE000ED38u)
#define CFSR_MMARVALID   (1u << 7)
#define CFSR_BFARVALID   (1u << 15)

#define SAU_CTRL         REG32(0xE000EDD0u)
#define SAU_TYPE         REG32(0xE000EDD4u)
#define SAU_RNR          REG32(0xE000EDD8u)
#define SAU_RBAR         REG32(0xE000EDDCu)
#define SAU_RLAR         REG32(0xE000EDE0u)
#define SAU_SFSR         REG32(0xE000EDE4u)
#define SAU_SFAR         REG32(0xE000EDE8u)

#define SCB_NS_VTOR      REG32(0xE002ED08u)   /* NS alias of SCB->VTOR */

static inline void dsb_isb(void)
{
    __asm__ volatile("dsb\n\tisb" ::: "memory");
}

#endif
