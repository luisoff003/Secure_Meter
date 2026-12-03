#include <arm_cmse.h>
#include <stdint.h>
#include "console.h"
#include "crypto.h"
#include "isolation.h"
#include "platform.h"
#include "semihost.h"
#include "services.h"

typedef void __attribute__((cmse_nonsecure_call)) ns_entry_t(void);

static void boot_nonsecure(void)
{
    const volatile uint32_t *ns_vt = (const volatile uint32_t *)NS_CODE_BASE;
    const uint32_t ns_sp = ns_vt[0], ns_reset = ns_vt[1];

    /* Don't jump into an image that isn't there or isn't laid out right. */
    if (ns_sp < NS_RAM_BASE || ns_sp > NS_RAM_LIMIT + 1u ||
        (ns_reset & ~1u) < NS_CODE_BASE || (ns_reset & ~1u) > NS_CODE_LIMIT) {
        evt("boot=ns,result=REFUSED,reason=bad_vector_table,sp=0x%08x,reset=0x%08x",
            ns_sp, ns_reset);
        semihost_exit(0);
    }

    SCB_NS_VTOR = NS_CODE_BASE;
    __asm__ volatile("msr msp_ns, %0" : : "r"(ns_sp));

    evt("world_switch=S->NS,entry=0x%08x,msp_ns=0x%08x", ns_reset & ~1u, ns_sp);
    kprintf("[S] handing over to the non-secure world\n");

    /* BLXNS: the compiler clears every register that could leak Secure data. */
    ns_entry_t *entry = (ns_entry_t *)cmse_nsfptr_create(ns_reset);
    entry();

    kprintf("[S] non-secure world returned unexpectedly\n");
    semihost_exit(0);
}

int main(void)
{
    console_init();
    kprintf("\n[S] secure-meter: TrustZone-M secure boot (QEMU mps2-an505, Cortex-M33)\n");
    evt("boot=secure,version=0.1.0");

    if (crypto_selftest() != 0) {
        evt("selftest=hmac_sha256,result=FAIL");
        semihost_exit(0);
    }
    evt("selftest=hmac_sha256,result=PASS");

    isolation_init();

    static const char *const map[] = {
        "0x10000000  S    secure code          (SSRAM1, secure alias)",
        "0x100FF000  NSC  SG veneers           (only way in from NS)",
        "0x00200000  NS   non-secure code      (SSRAM1 upper half)",
        "0x38000000  S    secure storage+data  (SSRAM2)",
        "0x28200000  NS   non-secure data      (SSRAM3)",
        "0x40000000+ S    all peripherals stay Secure (UART0 included)",
    };
    kprintf("[S] memory map:\n");
    for (unsigned i = 0; i < sizeof map / sizeof map[0]; i++)
        kprintf("[S]   %s\n", map[i]);
    evt("storage=0x%08x,lifecycle=%s",
        (uint32_t)services_storage_addr(), lifecycle_name(services_lifecycle()));

    boot_nonsecure();
    return 0;
}
