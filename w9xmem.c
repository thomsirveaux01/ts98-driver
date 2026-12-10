/*
 * w9xmem.c — the two library calls a kernel driver inevitably makes, defined
 * here so nothing has to be imported for them.
 *
 * WHY: the build links with /nodefaultlib, so there is no CRT. But ndis.h's
 * RtlZeroMemory / RtlCopyMemory expand to memset / memcpy, and the compiler
 * emits real calls to them. With no CRT those calls would be unresolved.
 *
 * The alternative — importing them from NTOSKRNL.EXE — is known to work on 98
 * (SoftEther's driver does exactly that and loads), but the stricter target is
 * better: a .sys built from I217 imports NOTHING from NTOSKRNL or HAL, and
 * every NT import is a reason NTKERN can refuse the driver. Keep the import
 * table at NDIS.SYS only.
 *
 * #pragma function makes VC6 emit a call to OUR definition rather than
 * substituting its own intrinsic. __cdecl because the compiler emits cdecl
 * calls to memset/memcpy even when /Gz has made stdcall the default.
 */
#include <string.h>

#pragma function(memset, memcpy)

void *__cdecl ts98_memset(void *dst, int c, size_t n)
{
    unsigned char *p = (unsigned char *)dst;
    while (n--) {
        *p++ = (unsigned char)c;
    }
    return dst;
}

void *__cdecl ts98_memcpy(void *dst, const void *src, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

/*
 * The __cdecl is MANDATORY on these two definitions. The build uses /Gz, which
 * makes the DEFAULT calling convention __stdcall, while inc\crt\string.h
 * declares memset/memcpy as __cdecl. Without it VC6 reports
 * "error C2373: 'memset' : redefinition; different type modifiers" — the
 * declaration says cdecl, the definition came out stdcall.
 */
void *__cdecl memset(void *dst, int c, size_t n)
{
    return ts98_memset(dst, c, n);
}

void *__cdecl memcpy(void *dst, const void *src, size_t n)
{
    return ts98_memcpy(dst, src, n);
}