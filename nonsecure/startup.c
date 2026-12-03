#include <stdint.h>
#include "ns_console.h"
#include "semihost.h"

extern uint32_t __data_load[], __data_start[], __data_end[];
extern uint32_t __bss_start[], __bss_end[];
extern uint32_t __stack_top[], __stack_limit[];

int main(void);
void Reset_Handler(void);
void Default_Handler(void);

/* NS vector table at 0x00200000. Secure code sets VTOR_NS and MSP_NS from it. */
__attribute__((section(".vectors"), used))
static void (*const vectors[16])(void) = {
    (void (*)(void))__stack_top,
    Reset_Handler,
    Default_Handler,   /* NMI        */
    Default_Handler,   /* HardFault  (routed to Secure while BFHFNMINS=0) */
    Default_Handler,   /* MemManage  */
    Default_Handler,   /* BusFault   */
    Default_Handler,   /* UsageFault */
    0,                 /* SecureFault: Secure-only */
    0, 0, 0,
    Default_Handler,   /* SVCall     */
    Default_Handler,   /* DebugMon   */
    0,
    Default_Handler,   /* PendSV     */
    Default_Handler,   /* SysTick    */
};

void Reset_Handler(void)
{
    __asm__ volatile("msr msplim, %0" : : "r"(__stack_limit));   /* MSPLIM_NS */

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
    ns_printf("unexpected NS exception %u\n", ipsr & 0x1FFu);
    semihost_exit(0);
}
