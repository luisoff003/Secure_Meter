#include <stdarg.h>
#include <stdint.h>
#include "fmt.h"
#include "ns_console.h"
#include "tz_api.h"

static void emit(const char *prefix, const char *suffix, const char *fmt, va_list ap)
{
    char buf[TZ_LOG_MAX];
    int n = fmt_snprintf(buf, sizeof buf, "%s", prefix);
    n += fmt_vsnprintf(buf + n, sizeof buf - (unsigned)n, fmt, ap);
    if ((unsigned)n >= sizeof buf)
        n = sizeof buf - 1;
    n += fmt_snprintf(buf + n, sizeof buf - (unsigned)n, "%s", suffix);
    if ((unsigned)n >= sizeof buf)
        n = sizeof buf - 1;
    (void)tz_log(buf, (uint32_t)n);
}

void ns_printf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    emit("", "", fmt, ap);
    va_end(ap);
}

void ns_evt(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    emit("EVT,", "\n", fmt, ap);
    va_end(ap);
}
