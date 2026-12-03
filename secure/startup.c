#include <stdint.h>
#include "console.h"
#include "semihost.h"

extern uint32_t __data_load[], __data_start[], __data_end[];
extern uint32_t __bss_start[], __bss_end[];
extern uint32_t __stack_top[], __stack_limit[];

int main(void);
void Reset_Handler(void);
void Default_Handler(void);
void Fault_Handler(void);   /* secure/fault.c */

/* Secure vector table. QEMU's AN505 boots from VTOR_S = 0x10000000. */
__attribute__((section(".vectors"), used))
static void (*const vectors[16])(void) = {
    (void (*)(void))__stack_top,
    Reset_Handler,
    Default_Handler,   /* NMI          */
    Fault_Handler,     /* HardFault    */
    Fault_Handler,     /* MemManage    */
    Fault_Handler,     /* BusFault     */
    Fault_Handler,     /* UsageFault   */
    Fault_Handler,     /* SecureFault  */
    0, 0, 0,
    Default_Handler,   /* SVCall       */
    Default_Handler,   /* DebugMonitor */
    0,
    Default_Handler,   /* PendSV       */
    Default_Handler,   /* SysTick      */
};

void Reset_Handler(void)
{
    /* Armv8-M stack limit: a Secure stack overflow now raises a UsageFault
     * (STKOF) instead of silently corrupting Secure data below the stack. */
    __asm__ volatile("msr msplim, %0" : : "r"(__stack_limit));

    uint32_t *src = __data_load, *dst = __data_start;
    while (dst < __data_end)
        *dst++ = *src++;
    for (dst = __bss_start; dst < __bss_end;)
        *dst++ = 0u;

    main();
    for (;;) {
    }
}

void Default_Handler(void)
{
    uint32_t ipsr;
    __asm__ volatile("mrs %0, ipsr" : "=r"(ipsr));
    kprintf("[S] unexpected exception %u, halting\n", ipsr & 0x1FFu);
    semihost_exit(0);
}
