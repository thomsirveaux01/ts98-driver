/*
 * compat.h — the minimum VC6 + Windows DDK needs that it does not have.
 *
 * Written for ts98, not copied. The reason this file exists at all: the DDK
 * headers are full of SAL annotations and keywords that postdate VC6 by a
 * decade, and VC6 chokes on them. Force-include this with /FI.
 */
#ifndef TS98_COMPAT_H
#define TS98_COMPAT_H

/* --- SAL source annotations: pure documentation to a 1998 compiler --- */
#define _In_
#define _In_opt_
#define _Out_
#define _Out_opt_
#define _Inout_
#define _Inout_opt_
#define _In_reads_(x)
#define _In_reads_bytes_(x)
#define _Out_writes_(x)
#define _Out_writes_bytes_(x)
#define _Success_(x)
#define _Must_inspect_result_
#define _Irql_(x)
#define _IRQL_requires_(x)
#define _IRQL_requires_max_(x)
#define _IRQL_raises_(x)
#define _Function_class_(x)
#define _Dispatch_type_(x)
#define _Field_size_(x)
#define _Field_size_bytes_(x)
#define _Ret_maybenull_
#define _Outptr_(x)
#define _Outptr_result_buffer_(x)

/* --- keywords the old header set does not define --- */
#ifndef FORCEINLINE
#define FORCEINLINE __inline
#endif
#ifndef NTAPI
#define NTAPI __stdcall
#endif
#ifndef DRIVER
#define DRIVER
#endif
#ifndef DECLSPEC_CACHEALIGN
#define DECLSPEC_CACHEALIGN
#endif

/* --- ARRAYSIZE is a newer-SDK macro; the Win2000-era DDK lacks it --- */
#ifndef ARRAYSIZE
#define ARRAYSIZE(a) (sizeof(a) / sizeof((a)[0]))
#endif

/* --- what we report ourselves as. NDIS 5.0, because 98 SE speaks 5.0. --- */
#ifndef NDIS_MINIPORT_MAJOR_VERSION
#define NDIS_MINIPORT_MAJOR_VERSION 5
#endif
#ifndef NDIS_MINIPORT_MINOR_VERSION
#define NDIS_MINIPORT_MINOR_VERSION 0
#endif

#endif /* TS98_COMPAT_H */