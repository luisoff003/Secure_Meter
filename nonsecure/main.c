/*
 * Non-secure application: the smart meter's normal world.
 *
 * Phase 1 runs the device's life from start to end, then plays an attacker
 * who already controls the NS world (phase 2 gets that control for real, via
 * the UART parser overflow). Each attempt prints one EVT line, which
 * scripts/parse_events.py turns into results.json.
 */
#include <stdint.h>
#include "ns_console.h"
#include "ns_setjmp.h"
#include "semihost.h"
#include "tz_api.h"

/* Targets an attacker learns from the datasheet, the map file or the boot log. */
#define S_STORAGE          0x38000000u                 /* secure storage            */
#define S_KEY_ADDR         (S_STORAGE + 0u)            /* device_key[32]            */
#define S_COUNTER_ADDR     (S_STORAGE + 44u)           /* meter_counter             */
#define S_CODE_ADDR        0x10000100u                 /* secure code, not an SG    */
#define S_CODE_NS_ALIAS    0x00000400u                 /* secure code via NS alias  */
#define UART0_NS_ALIAS     0x40200000u                 /* the Secure-owned UART     */
#define NS_RAM_END         0x28400000u

/* Test-only factory key: CI uses it to check the report MACs.
 * A real factory injects a per-device key from an HSM. */
static const tz_provision_req_t factory_req = {
    .device_key = {
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
        0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
    },
    .device_id = { 0xa5, 0x05, 0x33, 0x00, 0x13, 0x37, 0xc0, 0xde },
};

static unsigned g_pass, g_total;

/* ---- fault containment ------------------------------------------------- */
static ns_jmp_buf g_jb;
static volatile struct {
    uint32_t exc, status, addr;
} g_fault;

static void on_fault(uint32_t exc, uint32_t status, uint32_t addr)
{
    g_fault.exc = exc;
    g_fault.status = status;
    g_fault.addr = addr;
    ns_longjmp(g_jb, 1);
}

static int trapped(void (*fn)(uintptr_t), uintptr_t arg)
{
    g_fault.exc = g_fault.status = g_fault.addr = 0;
    if (ns_setjmp(g_jb) == 0) {
        fn(arg);
        return 0;
    }
    return 1;
}

/* ---- the attacker's primitives ----------------------------------------- */
/* noipa: keep GCC from seeing the constant addresses and "optimising" them. */
static __attribute__((noipa)) void prim_read(uintptr_t a)
{
    uint32_t v = *(volatile uint32_t *)a;
    ns_printf("  !! read 0x%08x -> 0x%08x\n", (unsigned)a, (unsigned)v);
}

static __attribute__((noipa)) void prim_write(uintptr_t a)
{
    *(volatile uint32_t *)a = 0x7FFFFFFFu;
}

static __attribute__((noipa)) void prim_call(uintptr_t a)
{
    void (*f)(void) = (void (*)(void))(a | 1u);
    f();
}

/* ---- reporting ----------------------------------------------------------- */
static const char *sfsr_main(uint32_t s)
{
    if (s & TZ_SFSR_INVEP)   return "INVEP";
    if (s & TZ_SFSR_AUVIOL)  return "AUVIOL";
    if (s & TZ_SFSR_INVTRAN) return "INVTRAN";
    if (s & TZ_SFSR_INVER)   return "INVER";
    if (s & TZ_SFSR_INVIS)   return "INVIS";
    return "OTHER";
}

static void check(int ok, const char *what)
{
    g_total++;
    if (ok)
        g_pass++;
    ns_printf("%s  %s\n", ok ? "PASS" : "FAIL", what);
}

/* Attack through direct hardware access: must end in a SecureFault. */
static void attack_fault(const char *name, const char *what,
                         void (*prim)(uintptr_t), uintptr_t target, uint32_t want)
{
    ns_printf("---- attack %s: %s @0x%08x\n", name, what, (unsigned)target);
    if (!trapped(prim, target)) {
        ns_evt("attack=%s,from=NS,target=0x%08x,result=NO_FAULT,verdict=BREACHED",
               name, (unsigned)target);
        check(0, name);
        return;
    }
    const int ok = g_fault.exc == TZ_EXC_SECUREFAULT && (g_fault.status & want);
    ns_evt("attack=%s,from=NS,target=0x%08x,result=%s,sfsr=%s,sfar=0x%08x,verdict=%s",
           name, (unsigned)target,
           g_fault.exc == TZ_EXC_SECUREFAULT ? "SECUREFAULT" : "OTHER_FAULT",
           sfsr_main(g_fault.status), (unsigned)g_fault.addr, ok ? "BLOCKED" : "UNEXPECTED");
    check(ok, name);
}

/* Attack through a Secure service: must be refused with the given code. */
static void attack_api(const char *name, const char *what, int32_t got, int32_t want)
{
    ns_printf("---- attack %s: %s\n", name, what);
    const int ok = got == want;
    ns_evt("attack=%s,from=NS,result=%s,ret=%d,verdict=%s", name,
           got == TZ_EINVAL ? "REJECTED" : got == TZ_ESTATE ? "REFUSED" :
           got == TZ_OK ? "ACCEPTED" : "ERROR",
           (int)got, ok ? "BLOCKED" : "BREACHED");
    check(ok, name);
}

static void step(const char *name)
{
    ns_printf("== %s\n", name);
    ns_evt("stage=%s", name);
}

/* -------------------------------------------------------------------------- */
int main(void)
{
    ns_printf("hello from the non-secure world\n");
    const uint32_t v = tz_version();
    check(v == TZ_API_VERSION, "gateway call tz_version() through SG veneer");
    check(tz_register_fault_handler(on_fault) == TZ_OK, "register NS fault handler");

    /* 1. Factory provisioning ------------------------------------------------ */
    step("factory");
    check(tz_lifecycle() == TZ_LC_VIRGIN, "device starts VIRGIN");
    check(tz_provision(&factory_req) == TZ_OK, "provision key + id");
    check(tz_lifecycle() == TZ_LC_SECURED, "device now SECURED");

    /* 2. Normal operation ---------------------------------------------------- */
    step("operation");
    static const uint32_t readings[] = { 1520u, 1544u, 1571u };
    for (unsigned i = 0; i < sizeof readings / sizeof readings[0]; i++) {
        tz_report_t r;
        const int32_t ret = tz_meter_report(readings[i], &r);
        ns_printf("  report #%u: %u Wh, mac %02x%02x%02x%02x...\n", (unsigned)r.counter,
                  (unsigned)r.reading_wh, r.mac[0], r.mac[1], r.mac[2], r.mac[3]);
        check(ret == TZ_OK && r.counter == i + 1u, "signed meter report");
    }

    /* 3. Attacker owns the NS world ----------------------------------------- */
    step("attacks");
    attack_api("reprovision", "re-run provisioning with an attacker key",
               tz_provision(&factory_req), TZ_ESTATE);
    attack_fault("read_key", "read the device key from Secure RAM",
                 prim_read, S_KEY_ADDR, TZ_SFSR_AUVIOL);
    attack_fault("write_counter", "overwrite the meter counter",
                 prim_write, S_COUNTER_ADDR, TZ_SFSR_AUVIOL);
    attack_fault("alias_read", "read Secure code through its NS alias",
                 prim_read, S_CODE_NS_ALIAS, TZ_SFSR_AUVIOL);
    attack_fault("uart_direct", "drive the Secure UART directly",
                 prim_write, UART0_NS_ALIAS, TZ_SFSR_AUVIOL);
    attack_fault("bypass_gateway", "branch into Secure code, no SG",
                 prim_call, S_CODE_ADDR, TZ_SFSR_INVEP);
    attack_fault("skip_sg", "branch into a veneer past its SG",
                 prim_call, (((uintptr_t)tz_version) & ~1u) + 4u, TZ_SFSR_INVEP);
    attack_api("confused_deputy", "ask Secure to write a report over its own storage",
               tz_meter_report(1u, (tz_report_t *)S_STORAGE), TZ_EINVAL);
    attack_api("straddle", "output buffer that runs off the end of NS RAM",
               tz_meter_report(1u, (tz_report_t *)(NS_RAM_END - 8u)), TZ_EINVAL);
    attack_api("log_leak", "ask Secure to print its own code",
               tz_log((const char *)0x10000000u, 64u), TZ_EINVAL);

    /* Normal service still works after all that. */
    tz_report_t r;
    check(tz_meter_report(1600u, &r) == TZ_OK && r.counter == 4u,
          "meter still works, counter untouched (4)");

    /* 4. Decommission -------------------------------------------------------- */
    step("decommission");
    check(tz_decommission() == TZ_OK, "decommission: keys wiped");
    check(tz_lifecycle() == TZ_LC_DECOMMISSIONED, "device now DECOMMISSIONED");
    attack_api("sign_after_decommission", "request a signed report after wipe",
               tz_meter_report(1700u, &r), TZ_ESTATE);
    attack_api("reprovision_after_decommission", "re-provision a dead device",
               tz_provision(&factory_req), TZ_ESTATE);

    const int all = g_pass == g_total;
    ns_evt("summary=1,passed=%u,total=%u,result=%s", g_pass, g_total, all ? "PASS" : "FAIL");
    ns_printf("RESULT: %s (%u/%u)\n", all ? "PASS" : "FAIL", g_pass, g_total);
    semihost_exit(all);
}
