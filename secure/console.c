#include <stdarg.h>
#include "console.h"
#include "fmt.h"
#include "platform.h"

/* CMSDK APB UART */
#define UART_DATA     REG32(UART0_BASE + 0x000u)
#define UART_STATE    REG32(UART0_BASE + 0x004u)
#define UART_CTRL     REG32(UART0_BASE + 0x008u)
#define UART_BAUDDIV  REG32(UART0_BASE + 0x010u)
#define UART_STATE_TXFULL  (1u << 0)
#define UART_CTRL_TXEN     (1u << 0)

#define SYSCLK_HZ  25000000u
#define BAUD       115200u

void console_init(void)
{
    UART_BAUDDIV = SYSCLK_HZ / BAUD;
    UART_CTRL = UART_CTRL_TXEN;
}

static void putc_raw(char c)
{
    while (UART_STATE & UART_STATE_TXFULL) {
    }
    UART_DATA = (uint8_t)c;
}

void console_write(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '\n')
            putc_raw('\r');
        putc_raw(s[i]);
    }
}

static void vprint(const char *fmt, va_list ap)
{
    char buf[256];   /* on the stack: safe to use from fault handlers too */
    int n = fmt_vsnprintf(buf, sizeof buf, fmt, ap);
    if (n < 0)
        return;
    console_write(buf, (size_t)n < sizeof buf ? (size_t)n : sizeof buf - 1u);
}

void kprintf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vprint(fmt, ap);
    va_end(ap);
}

void evt(const char *fmt, ...)
{
    va_list ap;
    console_write("[S] EVT,", 8);
    va_start(ap, fmt);
    vprint(fmt, ap);
    va_end(ap);
    console_write("\n", 1);
}
