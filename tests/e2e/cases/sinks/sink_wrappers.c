/* Project-specific sink wrappers: os_memcpy (wpa_supplicant), zmemcpy (zlib).
 * Same arg layout as libc memcpy — length at arg 2, dest at arg 0.
 * Each copies into a too-small buffer with a wrong upper-bound guard. */
#include "sink.h"

/* os_memcpy into a 64B buffer, guard permits 128. */
E2E_CASE long pos_os_memcpy_cap64(unsigned int n, const void *src)
{
    char *p = malloc(64);
    if (n <= 128)
        os_memcpy(p, src, n);
    return p[0];
}

/* os_memmove into a 64B buffer, guard permits 128. */
E2E_CASE long pos_os_memmove_cap64(unsigned int n, const void *src)
{
    char *p = malloc(64);
    if (n <= 128)
        os_memmove(p, src, n);
    return p[0];
}

/* os_memset into a 64B buffer, guard permits 128. */
E2E_CASE long pos_os_memset_cap64(unsigned int n)
{
    char *p = malloc(64);
    if (n <= 128)
        os_memset(p, 0x41, n);
    return p[0];
}

/* zmemcpy into a 64B buffer, guard permits 128. */
E2E_CASE long pos_zmemcpy_cap64(unsigned int n, const void *src)
{
    char *p = malloc(64);
    if (n <= 128)
        zmemcpy(p, src, n);
    return p[0];
}
