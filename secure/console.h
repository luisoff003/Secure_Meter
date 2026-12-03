#ifndef CONSOLE_H
#define CONSOLE_H

#include <stddef.h>
#include <stdint.h>

/* UART0 belongs to the Secure world. The NS app prints through tz_log(). */
void console_init(void);
void console_write(const char *s, size_t n);
void kprintf(const char *fmt, ...);

/* Structured event line for the CI log parser:  EVT,key=value,key=value
 * Example: evt("fault=SECUREFAULT,from=NS,sfsr=0x%08x", sfsr); */
void evt(const char *fmt, ...);

#endif
