/* Buffered I/O sink cases: fread and fwrite.
 * Length = size * count (product of two arguments). One factor is a constant,
 * the other is the guarded variable — the detector multiplies admitted count
 * by the constant factor when checking against capacity.
 *
 * fread(buf, size, count, stream) writes INTO buf (overflow).
 * fwrite(buf, size, count, stream) reads FROM buf (OOB read). */
#include "sink.h"

/* fread: elem_size=4, count guarded at 64, buffer=16B.
 * Max bytes = 64 * 4 = 256 > 16. Overflow. */
E2E_CASE long pos_fread_cap16(unsigned int count, void *fp)
{
    char *p = malloc(16);
    if (count <= 64)
        fread(p, 4, count, fp);
    return p[0];
}

/* fread: elem_size=1 (common pattern), count guarded at 64, buffer=16B.
 * Max bytes = 64 * 1 = 64 > 16. Overflow. */
E2E_CASE long pos_fread_size1_cap16(unsigned int count, void *fp)
{
    char *p = malloc(16);
    if (count <= 64)
        fread(p, 1, count, fp);
    return p[0];
}

/* fwrite: reads from buf. elem_size=4, count guarded at 64, buffer=16B.
 * Max read = 64 * 4 = 256 > 16. OOB read. */
E2E_CASE long pos_fwrite_cap16(unsigned int count, void *fp)
{
    char *p = malloc(16);
    if (count <= 64)
        fwrite(p, 4, count, fp);
    return p[0];
}

/* fread with variable size but constant count: size guarded at 128, count=2,
 * buffer=16B. Max bytes = 128 * 2 = 256 > 16. Overflow. */
E2E_CASE long pos_fread_const_count_cap16(unsigned int size, void *fp)
{
    char *p = malloc(16);
    if (size <= 128)
        fread(p, size, 2, fp);
    return p[0];
}
