// Provide glibc symbols that static FIDO/OpenSSL objects may reference when
// those archives were built on a newer glibc than the runtime host.
//
// Debian 13 enables C23 redirects for _GNU_SOURCE builds, so strtol/sscanf
// become __isoc23_*@GLIBC_2.38. strlcat appeared in glibc 2.38. arc4random_buf
// appeared in glibc 2.36. Defining them here keeps Linux CLI and desktop FIDO
// binaries usable on glibc 2.34 hosts such as RHEL 9.

#define _DEFAULT_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

__asm__(".symver arkfile_compat_strtol, strtol@GLIBC_2.2.5");
__asm__(".symver arkfile_compat_strtoull, strtoull@GLIBC_2.2.5");
__asm__(".symver arkfile_compat_sscanf, sscanf@GLIBC_2.2.5");

extern long arkfile_compat_strtol(const char *nptr, char **endptr, int base);
extern unsigned long long arkfile_compat_strtoull(const char *nptr, char **endptr, int base);
extern int arkfile_compat_sscanf(const char *str, const char *format, ...);

long __isoc23_strtol(const char *nptr, char **endptr, int base) {
    return arkfile_compat_strtol(nptr, endptr, base);
}

unsigned long long __isoc23_strtoull(const char *nptr, char **endptr, int base) {
    return arkfile_compat_strtoull(nptr, endptr, base);
}

int __isoc23_sscanf(const char *str, const char *format, ...) {
    va_list ap;
    int result;

    va_start(ap, format);
    result = vsscanf(str, format, ap);
    va_end(ap);
    return result;
}

size_t strlcat(char *dst, const char *src, size_t dst_size) {
    size_t dst_len = 0;
    size_t src_len = strlen(src);

    if (dst_size > 0) {
        while (dst_len < dst_size && dst[dst_len] != '\0') {
            dst_len++;
        }
    }
    if (dst_len == dst_size) {
        return dst_size + src_len;
    }

    size_t copy_len = dst_size - dst_len - 1;
    if (copy_len > src_len) {
        copy_len = src_len;
    }
    memcpy(dst + dst_len, src, copy_len);
    dst[dst_len + copy_len] = '\0';
    return dst_len + src_len;
}

void arc4random_buf(void *buf, size_t nbytes) {
    unsigned char *out = (unsigned char *)buf;

    while (nbytes > 0) {
        ssize_t got = getrandom(out, nbytes, 0);
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            _exit(127);
        }
        out += (size_t)got;
        nbytes -= (size_t)got;
    }
}
