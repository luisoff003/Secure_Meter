/*
 * tz_api.h - the ONLY interface between the Non-secure app and the Secure
 * firmware. Every function here is a cmse_nonsecure_entry function: the
 * linker emits an SG veneer for it in the Non-Secure Callable (NSC) region,
 * and the Non-secure image links against the import library (veneers.o).
 *
 * Rule: every pointer that crosses this boundary is validated by the
 * Secure side with the TT instruction (see secure/ns_check.c) and copied
 * into Secure memory before use.
 */
#ifndef TZ_API_H
#define TZ_API_H

#include <stdint.h>

#if defined(TZ_SECURE_BUILD)
#define TZ_NSC __attribute__((cmse_nonsecure_entry))
#else
#define TZ_NSC
#endif

#define TZ_API_VERSION  0x00010000u   /* 1.0 */

/* Return codes */
#define TZ_OK        0
#define TZ_EINVAL   -1   /* pointer/length rejected by the NS-access check  */
#define TZ_ESTATE   -2   /* operation not allowed in this lifecycle state   */

/* Device lifecycle (stored in Secure storage) */
#define TZ_LC_VIRGIN          0u   /* fresh from the fab: no key yet       */
#define TZ_LC_SECURED         1u   /* provisioned, in the field            */
#define TZ_LC_DECOMMISSIONED  2u   /* keys wiped, refuses to sign          */

#define TZ_KEY_LEN   32u
#define TZ_ID_LEN     8u
#define TZ_MAC_LEN   32u
#define TZ_LOG_MAX  200u

/* Factory provisioning request (one shot). */
typedef struct {
    uint8_t device_key[TZ_KEY_LEN];
    uint8_t device_id[TZ_ID_LEN];
} tz_provision_req_t;

/* Signed meter report. mac = HMAC-SHA256(device_key,
 *   device_id || counter (LE32) || reading_wh (LE32)). */
typedef struct {
    uint8_t  device_id[TZ_ID_LEN];
    uint32_t counter;      /* monotonic, only Secure code can write it */
    uint32_t reading_wh;
    uint8_t  mac[TZ_MAC_LEN];
} tz_report_t;

/* Where the Secure fault handler resumes the NS world after containing a
 * fault caused by NS code: r0 = exception number, r1 = SFSR/CFSR/HFSR,
 * r2 = fault address (0 if unknown). */
typedef void (*tz_ns_fault_cb_t)(uint32_t exc, uint32_t status, uint32_t addr);

/* Exception numbers passed to tz_ns_fault_cb_t */
#define TZ_EXC_HARDFAULT    3u
#define TZ_EXC_MEMMANAGE    4u
#define TZ_EXC_BUSFAULT     5u
#define TZ_EXC_USAGEFAULT   6u
#define TZ_EXC_SECUREFAULT  7u

/* SFSR bits (Armv8-M) */
#define TZ_SFSR_INVEP      (1u << 0)  /* NS branched into S, not at an SG      */
#define TZ_SFSR_INVIS      (1u << 1)  /* invalid integrity signature           */
#define TZ_SFSR_INVER      (1u << 2)  /* invalid exception return              */
#define TZ_SFSR_AUVIOL     (1u << 3)  /* NS access to S memory (SAU/IDAU)      */
#define TZ_SFSR_INVTRAN    (1u << 4)  /* invalid transition                    */
#define TZ_SFSR_LSPERR     (1u << 5)  /* lazy FP state preservation error      */
#define TZ_SFSR_SFARVALID  (1u << 6)  /* SFAR holds the faulting address       */
#define TZ_SFSR_LSERR      (1u << 7)  /* lazy FP state error                   */

TZ_NSC uint32_t tz_version(void);
TZ_NSC int32_t  tz_log(const char *buf, uint32_t len);
TZ_NSC int32_t  tz_register_fault_handler(tz_ns_fault_cb_t cb);
TZ_NSC uint32_t tz_lifecycle(void);
TZ_NSC int32_t  tz_provision(const tz_provision_req_t *req);
TZ_NSC int32_t  tz_meter_report(uint32_t reading_wh, tz_report_t *out);
TZ_NSC int32_t  tz_decommission(void);

#endif /* TZ_API_H */
