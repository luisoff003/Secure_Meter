#include <stdint.h>
#include "fmt.h"

struct sink {
    char  *buf;
    size_t size;
    size_t len;
};

static void put(struct sink *s, char c)
{
    if (s->len + 1u < s->size)
        s->buf[s->len] = c;
    s->len++;
}

static void pad(struct sink *s, char c, int n)
{
    while (n-- > 0)
        put(s, c);
}

static int utoa(char *out, uint32_t v, unsigned base, int upper)
{
    const char *dig = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char rev[11];
    int n = 0;
    do {
        rev[n++] = dig[v % base];
        v /= base;
    } while (v != 0u);
    for (int i = 0; i < n; i++)
        out[i] = rev[n - 1 - i];
    return n;
}

int fmt_vsnprintf(char *buf, size_t size, const char *fmt, va_list ap)
{
    struct sink s = { buf, size, 0 };

    for (; *fmt != '\0'; fmt++) {
        if (*fmt != '%') {
            put(&s, *fmt);
            continue;
        }
        fmt++;

        int left = 0, width = 0, neg = 0, n = 0;
        char padc = ' ';
        for (;; fmt++) {
            if (*fmt == '-')
                left = 1;
            else if (*fmt == '0')
                padc = '0';
            else
                break;
        }
        while (*fmt >= '0' && *fmt <= '9')
            width = width * 10 + (*fmt++ - '0');
        while (*fmt == 'l')
            fmt++;

        char tmp[12];
        const char *str = tmp;

        switch (*fmt) {
        case '\0':
            goto done;
        case 'c':
            tmp[0] = (char)va_arg(ap, int);
            n = 1;
            break;
        case 's':
            str = va_arg(ap, const char *);
            if (str == NULL)
                str = "(null)";
            while (str[n] != '\0')
                n++;
            padc = ' ';
            break;
        case 'd':
        case 'i': {
            int v = va_arg(ap, int);
            neg = v < 0;
            n = utoa(tmp, neg ? 0u - (uint32_t)v : (uint32_t)v, 10, 0);
            break;
        }
        case 'u':
            n = utoa(tmp, va_arg(ap, unsigned), 10, 0);
            break;
        case 'x':
            n = utoa(tmp, va_arg(ap, unsigned), 16, 0);
            break;
        case 'X':
            n = utoa(tmp, va_arg(ap, unsigned), 16, 1);
            break;
        case 'p':
            put(&s, '0');
            put(&s, 'x');
            n = utoa(tmp, (uint32_t)(uintptr_t)va_arg(ap, void *), 16, 0);
            padc = '0';
            width = 8;
            break;
        case '%':
            tmp[0] = '%';
            n = 1;
            break;
        default:
            put(&s, '%');
            put(&s, *fmt);
            continue;
        }

        int total = n + neg;
        if (neg && padc == '0') {
            put(&s, '-');
            neg = 0;
        }
        if (!left)
            pad(&s, padc, width - total);
        if (neg)
            put(&s, '-');
        for (int i = 0; i < n; i++)
            put(&s, str[i]);
        if (left)
            pad(&s, ' ', width - total);
    }

done:
    if (size != 0u)
        buf[s.len < size ? s.len : size - 1u] = '\0';
    return (int)s.len;
}

int fmt_snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = fmt_vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return n;
}
