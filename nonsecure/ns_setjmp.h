#ifndef NS_SETJMP_H
#define NS_SETJMP_H

#include <stdint.h>

/* r4-r11, sp, lr */
typedef uint32_t ns_jmp_buf[10];

int  ns_setjmp(ns_jmp_buf env) __attribute__((returns_twice));
void ns_longjmp(ns_jmp_buf env, int val) __attribute__((noreturn));

#endif
