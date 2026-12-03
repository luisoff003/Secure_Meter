#ifndef SERVICES_H
#define SERVICES_H

#include <stdint.h>

/* Lifecycle name for logs. */
const char *lifecycle_name(uint32_t lc);
uint32_t    services_lifecycle(void);
uintptr_t   services_storage_addr(void);

/* NS fault-recovery entry registered via tz_register_fault_handler (0 = none). */
uint32_t    services_ns_fault_cb(void);

#endif
