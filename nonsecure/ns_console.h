#ifndef NS_CONSOLE_H
#define NS_CONSOLE_H

/* The NS world owns no UART: output goes through the tz_log() gateway and
 * shows up prefixed with "[NS] ". */
void ns_printf(const char *fmt, ...);
void ns_evt(const char *fmt, ...);   /* "EVT,<fmt>\n" */

#endif
