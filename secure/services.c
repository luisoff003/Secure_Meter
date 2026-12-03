/*
 * Secure meter services: the Non-secure world reaches these functions
 * only through their SG veneers.
 *
 * Every entry function follows the same order:
 *   1. check the lifecycle state
 *   2. check every NS pointer with ns_range_ok()
 *   3. copy NS input into Secure memory once, then work only on the copy
 *      (otherwise NS can change it between the check and the use: TOCTOU)
 *   4. emit an EVT line, so the CI log is the evidence
 */
#include <arm_cmse.h>
#include <stdint.h>
#include "console.h"
#include "crypto.h"
#include "minilib.h"
#include "ns_check.h"
#include "services.h"
#include "tz_api.h"

/* Secure storage. Placed first in SSRAM2 (0x38000000) by secure.ld so the
 * attacks have a fixed, documented target. On real silicon this would be
 * OTP / secure flash. In QEMU it lasts for one boot (see README: phase 2). */
struct secure_storage {
    uint8_t  device_key[TZ_KEY_LEN];
    uint8_t  device_id[TZ_ID_LEN];
    uint32_t lifecycle;
    uint32_t meter_counter;
};

__attribute__((section(".secure_storage"), used))
static struct secure_storage g_store;   /* zero = VIRGIN */

static uint32_t g_ns_fault_cb;

const char *lifecycle_name(uint32_t lc)
{
    switch (lc) {
    case TZ_LC_VIRGIN:         return "VIRGIN";
    case TZ_LC_SECURED:        return "SECURED";
    case TZ_LC_DECOMMISSIONED: return "DECOMMISSIONED";
    default:                   return "INVALID";
    }
}

uint32_t services_lifecycle(void)    { return g_store.lifecycle; }
uintptr_t services_storage_addr(void) { return (uintptr_t)&g_store; }
uint32_t services_ns_fault_cb(void)  { return g_ns_fault_cb; }

static int32_t reject_ptr(const char *svc, const void *p, uint32_t len)
{
    evt("svc=%s,ptr=0x%08x,len=%u,result=REJECTED,reason=ptr_not_ns",
        svc, (uint32_t)(uintptr_t)p, len);
    return TZ_EINVAL;
}

static void hex(char *out, const uint8_t *in, uint32_t n)
{
    static const char d[] = "0123456789abcdef";
    for (uint32_t i = 0; i < n; i++) {
        out[2 * i] = d[in[i] >> 4];
        out[2 * i + 1] = d[in[i] & 0xFu];
    }
    out[2 * n] = '\0';
}

/* -------------------------------------------------------------------------- */

TZ_NSC uint32_t tz_version(void)
{
    return TZ_API_VERSION;
}

TZ_NSC int32_t tz_log(const char *buf, uint32_t len)
{
    char local[TZ_LOG_MAX + 1u];

    if (len == 0u)
        return TZ_OK;
    if (len > TZ_LOG_MAX || !ns_range_ok(buf, len, NS_READ))
        return reject_ptr("log", buf, len);

    memcpy(local, buf, len);
    for (uint32_t i = 0; i < len; i++) {   /* no terminal escapes / fake lines */
        char c = local[i];
        if ((c < 0x20 && c != '\n') || c > 0x7e)
            local[i] = '?';
    }
    console_write("[NS] ", 5);
    console_write(local, len);
    return TZ_OK;
}

TZ_NSC int32_t tz_register_fault_handler(tz_ns_fault_cb_t cb)
{
    const uint32_t addr = (uint32_t)(uintptr_t)cb;
    if (!ns_range_ok((const void *)(addr & ~1u), 2u, NS_READ))
        return reject_ptr("register_fault_handler", (const void *)addr, 2u);
    g_ns_fault_cb = addr;
    evt("svc=register_fault_handler,cb=0x%08x,result=OK", addr);
    return TZ_OK;
}

TZ_NSC uint32_t tz_lifecycle(void)
{
    return g_store.lifecycle;
}

TZ_NSC int32_t tz_provision(const tz_provision_req_t *req)
{
    if (g_store.lifecycle != TZ_LC_VIRGIN) {
        evt("svc=provision,lifecycle=%s,result=REFUSED,reason=already_provisioned",
            lifecycle_name(g_store.lifecycle));
        return TZ_ESTATE;
    }
    if (!ns_range_ok(req, sizeof *req, NS_READ))
        return reject_ptr("provision", req, sizeof *req);

    memcpy(g_store.device_key, req->device_key, TZ_KEY_LEN);
    memcpy(g_store.device_id, req->device_id, TZ_ID_LEN);
    g_store.meter_counter = 0;
    g_store.lifecycle = TZ_LC_SECURED;

    char id[2 * TZ_ID_LEN + 1];
    hex(id, g_store.device_id, TZ_ID_LEN);
    evt("svc=provision,device_id=%s,result=OK,lifecycle=SECURED", id);
    return TZ_OK;
}

TZ_NSC int32_t tz_meter_report(uint32_t reading_wh, tz_report_t *out)
{
    if (g_store.lifecycle != TZ_LC_SECURED) {
        evt("svc=meter_report,lifecycle=%s,result=REFUSED,reason=not_secured",
            lifecycle_name(g_store.lifecycle));
        return TZ_ESTATE;
    }
    if (!ns_range_ok(out, sizeof *out, NS_WRITE))
        return reject_ptr("meter_report", out, sizeof *out);

    tz_report_t r;
    memcpy(r.device_id, g_store.device_id, TZ_ID_LEN);
    r.counter = ++g_store.meter_counter;   /* only Secure code writes this */
    r.reading_wh = reading_wh;

    uint8_t msg[TZ_ID_LEN + 8];
    memcpy(msg, r.device_id, TZ_ID_LEN);
    for (int i = 0; i < 4; i++) {
        msg[TZ_ID_LEN + i] = (uint8_t)(r.counter >> (8 * i));
        msg[TZ_ID_LEN + 4 + i] = (uint8_t)(r.reading_wh >> (8 * i));
    }
    hmac_sha256(g_store.device_key, TZ_KEY_LEN, msg, sizeof msg, r.mac);

    memcpy(out, &r, sizeof r);

    char id[2 * TZ_ID_LEN + 1], mac[2 * TZ_MAC_LEN + 1];
    hex(id, r.device_id, TZ_ID_LEN);
    hex(mac, r.mac, TZ_MAC_LEN);
    evt("svc=meter_report,device_id=%s,counter=%u,reading_wh=%u,mac=%s,result=OK",
        id, r.counter, r.reading_wh, mac);
    return TZ_OK;
}

TZ_NSC int32_t tz_decommission(void)
{
    /* Real product: this would require an authenticated command (signed by
     * the utility's backend). Phase 3 adds that check. */
    secure_wipe(g_store.device_key, TZ_KEY_LEN);
    g_store.lifecycle = TZ_LC_DECOMMISSIONED;
    evt("svc=decommission,result=OK,lifecycle=DECOMMISSIONED,key=wiped");
    return TZ_OK;
}
