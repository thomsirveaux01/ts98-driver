/*
 * ts98probe.c -- does a frame indicated UPWARD come BACK DOWN?
 *
 * The question the whole driver thread exists for. Loading the driver,
 * initialising the miniport and running the dispatch handler are all proven
 * now (docs/20 sec.10.6f). What is NOT proven is delivery: whether the OS stack
 * actually receives the frame.
 *
 * Counting our own calls cannot answer that -- it only re-measures that we
 * called. So this probe watches the OTHER direction instead. If the stack
 * accepts an ICMP echo request addressed to itself, it transmits a reply, and
 * that reply arrives down through the miniport's SendHandler, where the
 * driver counts it. A reply coming back is the round trip closing.
 *
 * SEQUENCE
 *   1. open the control device
 *   2. fire an unknown IOCTL as a CONTROL -- it must be refused
 *   3. measure an IDLE window with no injects, to find the background rate
 *   4. inject N echo requests aimed at an address we choose
 *   5. measure again and compare against the idle baseline
 *
 * The idle window is the point. Counting alone leaves one confound -- the OS
 * transmits for its own reasons -- so a delta is only meaningful if it stands
 * out against what the same adapter does while we do nothing. That is a
 * differential test rather than a pass taken on faith.
 *
 * USAGE
 *   T98PROBE <dst.a.b.c> <src.a.b.c>
 *
 *   dst = the address the echo request is aimed at. It must be an address the
 *         ts98 adapter actually holds, or the stack will not answer it.
 *   src = the address the frame claims to come from. Put it in the same
 *         subnet as dst so the reply has somewhere to go.
 *
 * Written for Windows 98 SE. A-strings only: the W-suffixed Win32 exports
 * are #120 stubs on 9x.
 */

#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>

/*
 * The IOCTL codes are DERIVED, never hardcoded, and must stay in lockstep
 * with ts98min.c. The first draft of this file hardcoded the inject code as
 * 0x00162004 on the belief that FILE_DEVICE_UNKNOWN was 0x16. It is 0x22
 * (ntddk.h:3370), so the real code is 0x00222004 and the hardcoded value
 * would have been refused exactly like a genuine dispatch failure -- a false
 * diagnosis waiting to happen. The #error below is the tripwire.
 */
#ifndef FILE_DEVICE_UNKNOWN
#define FILE_DEVICE_UNKNOWN 0x00000022
#endif
#ifndef METHOD_BUFFERED
#define METHOD_BUFFERED 0
#endif
#ifndef FILE_ANY_ACCESS
#define FILE_ANY_ACCESS 0
#endif
#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#endif

#define TS98_IOC_INJECT  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, \
                                  METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_STATS   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, \
                                  METHOD_BUFFERED, FILE_ANY_ACCESS)
/* A function number the driver has never heard of. Must be refused. */
#define TS98_IOC_CONTROL CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, \
                                  METHOD_BUFFERED, FILE_ANY_ACCESS)
/* Test G: inject an ARP request instead of an ICMP echo. */
#define TS98_IOC_INJECT_ARP \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)

#if TS98_IOC_INJECT != 0x00222004UL
#error "TS98_IOC_INJECT drifted from ts98min.c -- fix before building"
#endif
#if TS98_IOC_STATS != 0x0022200CUL
#error "TS98_IOC_STATS drifted from ts98min.c -- fix before building"
#endif
#if TS98_IOC_INJECT_ARP != 0x00222014UL
#error "TS98_IOC_INJECT_ARP drifted from ts98min.c -- fix before building"
#endif

/* Must match ts98min.c byte for byte. Four bytes each, no bitfields, so the
 * layout is identical under the driver's /Zp8 and this program's default. */
typedef struct _TS98_INJECT_REQ {
    unsigned char DstAddr[4];
    unsigned char SrcAddr[4];
    ULONG Id;
    ULONG Reserved;
} TS98_INJECT_REQ;

typedef struct _TS98_STATS {
    ULONG FramesIndicated;
    ULONG FramesSent;
    ULONG LastId;
    ULONG Reserved;
} TS98_STATS;

/*
 * Size pins. The driver builds with /Zp8 and this program does not, so if
 * anyone introduces a member narrower than four bytes or a bitfield the two
 * sides would silently disagree about offsets. These fail the build instead:
 * a negative array length is not valid C.
 */
typedef char ts98_pin_inject[(sizeof(TS98_INJECT_REQ) == 16) ? 1 : -1];
typedef char ts98_pin_stats [(sizeof(TS98_STATS)      == 16) ? 1 : -1];

static const char *TS98_DEV = "\\\\.\\TS98MINIPORT";
static const char *TS98_LOG = "C:\\TS98\\TS98PROBE.LOG";

static FILE *Log = NULL;

/* Everything printed also goes to the log. Screen captures are the only other
 * record and they are easy to misread. */
static void Emit(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt); vprintf(fmt, ap);  va_end(ap);
    fflush(stdout);
    if (Log != NULL) {
        va_start(ap, fmt); vfprintf(Log, fmt, ap); va_end(ap);
        fflush(Log);
    }
}

/* Parse "a.b.c.d". Returns 0 on anything malformed rather than guessing. */
static int ParseAddr(const char *s, unsigned char out[4])
{
    int i;
    for (i = 0; i < 4; i++) {
        long v;
        const char *end;
        if (*s < '0' || *s > '9') return 0;
        v = strtol(s, (char **)&end, 10);
        if (end == s || v < 0 || v > 255) return 0;
        out[i] = (unsigned char)v;
        s = end;
        if (i < 3) {
            if (*s != '.') return 0;
            s++;
        }
    }
    return (*s == '\0') ? 1 : 0;
}

static void ShowAddr(const char *label, const unsigned char a[4])
{
    Emit("%-8s %u.%u.%u.%u\n", label, a[0], a[1], a[2], a[3]);
}

static void ReadStats(HANDLE h, TS98_STATS *s)
{
    DWORD bytes = 0;
    s->FramesIndicated = 0; s->FramesSent = 0;
    s->LastId = 0;          s->Reserved = 0;
    if (!DeviceIoControl(h, TS98_IOC_STATS, NULL, 0, s, sizeof(*s), &bytes, NULL)) {
        Emit("  (stats IOCTL failed, GetLastError=%lu)\n", GetLastError());
    }
}

static void ShowStats(const char *tag, const TS98_STATS *s)
{
    Emit("%-6s indicated=%-5lu sent=%-5lu lastId=%lu\n",
         tag, s->FramesIndicated, s->FramesSent, s->LastId);
}

int main(int argc, char **argv)
{
    HANDLE       h;
    DWORD        bytes = 0;
    TS98_STATS   t0, t1, t2;
    TS98_INJECT_REQ req;
    unsigned char dst[4], src[4];
    int   i, nInject = 10, idleSecs = 5, injected = 0;
    int   arpMode = 0;
    ULONG queuedTotal = 0, queued = 0;
    DWORD injectCode;
    long  dIndicated, dSent, idleSent;

    Log = fopen(TS98_LOG, "w");   /* NULL is fine; Emit copes */

    /*
     * Test G: `T98PROBE <dst> <src> arp` injects an ARP request instead of an
     * ICMP echo. Two layers instead of five, so the answer localizes.
     */
    if (argc >= 4 && _stricmp(argv[3], "arp") == 0) {
        arpMode = 1;
    }
    injectCode = arpMode ? TS98_IOC_INJECT_ARP : TS98_IOC_INJECT;

    Emit("=== ts98 round-trip probe ===\n");
    Emit("device   %s\n", TS98_DEV);
    Emit("frame    %s\n", arpMode ? "ARP REQUEST (Test G)" : "ICMP ECHO REQUEST");
    Emit("inject   0x%08lX\n", injectCode);
    Emit("stats    0x%08lX\n", TS98_IOC_STATS);
    Emit("control  0x%08lX  (must be refused)\n", TS98_IOC_CONTROL);

    if (argc >= 3 &&
        ParseAddr(argv[1], dst) && ParseAddr(argv[2], src)) {
        Emit("target   from the command line\n");
    } else {
        /*
         * A placeholder, not a guess. If the adapter is not holding this
         * address the stack will not answer, and the verdict below says so
         * rather than implying the driver failed.
         */
        dst[0] = 10; dst[1] = 99; dst[2] = 0; dst[3] = 1;
        src[0] = 10; src[1] = 99; src[2] = 0; src[3] = 2;
        Emit("target   NOT SUPPLIED - using 10.99.0.1 -> 10.99.0.2\n");
        Emit("         Usage: T98PROBE <dst.a.b.c> <src.a.b.c>\n");
    }
    ShowAddr("dst", dst);
    ShowAddr("src", src);
    Emit("\n");

    h = CreateFileA(TS98_DEV, GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        Emit("CreateFile FAILED  GetLastError=%lu (0x%08lX)\n", GetLastError(),
             GetLastError());
        Emit("\nVERDICT: control device unreachable. Driver-side, not a\n");
        Emit("delivery problem.\n");
        if (Log) fclose(Log);
        return 1;
    }
    Emit("CreateFile                OK\n");

    /* CONTROL: an unknown IOCTL must be refused, or nothing below means
     * anything -- some other dispatcher could be answering on this name. */
    if (DeviceIoControl(h, TS98_IOC_CONTROL, NULL, 0, NULL, 0, &bytes, NULL)) {
        Emit("control                 ACCEPTED  <-- UNEXPECTED\n");
        Emit("\nVERDICT: INVALID. An unknown IOCTL was accepted, so this\n");
        Emit("device is not answering with our dispatch table.\n");
        CloseHandle(h);
        if (Log) fclose(Log);
        return 3;
    }
    Emit("control (must fail)       refused, GetLastError=%lu\n", GetLastError());
    Emit("\n");

    /* --- baseline: what does this adapter do when we do nothing? --- */
    ReadStats(h, &t0);
    ShowStats("T0", &t0);
    Emit("       idling %ds, no injects...\n", idleSecs);
    Sleep((DWORD)idleSecs * 1000);
    ReadStats(h, &t1);
    ShowStats("T1", &t1);
    idleSent = (long)(t1.FramesSent - t0.FramesSent);
    Emit("       idle drift: sent +%ld over %ds\n", idleSent, idleSecs);
    Emit("\n");

    /* --- the test --- */
    req.Reserved = 0;
    req.DstAddr[0] = dst[0]; req.DstAddr[1] = dst[1];
    /* (dst = the address the ARP request asks about / the echo is aimed at) */
    req.DstAddr[2] = dst[2]; req.DstAddr[3] = dst[3];
    req.SrcAddr[0] = src[0]; req.SrcAddr[1] = src[1];
    req.SrcAddr[2] = src[2]; req.SrcAddr[3] = src[3];

    for (i = 0; i < nInject; i++) {
        bytes = 0;
        req.Id = (ULONG)(i + 1);

        /*
         * Ask for the driver's Information value. Passing a real output
         * buffer is the whole point: with a NULL output buffer
         * lpBytesReturned is always 0, so the first draft of this probe could
         * never see whether the frame was QUEUED or silently dropped for a
         * full queue. The driver sets Information to 1 only on a real enqueue.
         */
        queued = 0;
        bytes  = 0;
        if (DeviceIoControl(h, injectCode, &req, sizeof(req),
                            &queued, sizeof(queued), &bytes, NULL)) {
            injected++;
            /*
             * CORRECTED 2026-12-10. This used to claim the driver returned its
             * Information value and that the low byte was the flag. It did not
             * and it was not: the driver set Information = 1 without writing an
             * output payload, so METHOD_BUFFERED copied one byte of
             * SystemBuffer, which still held OUR INPUT - the first byte of
             * DstAddr. That is why a run against 10.99.0.1 printed queued=100:
             * ten copies of the byte 10, not ten enqueues. The driver now
             * writes the ULONG properly, so the low byte IS the flag and the
             * sum below is nInject on a healthy queue. Mask anyway.
             */
            queuedTotal += (queued & 0xFF);
            if (queued == 0 && i == 0) {
                Emit("inject            accepted but the driver QUEUED 0\n");
                Emit("                  (no adapter, or the RX queue is full)\n");
            }
        } else {
            Emit("inject %d/%d        FAILED GetLastError=%lu\n",
                 i + 1, nInject, GetLastError());
            break;
        }
    }
    Emit("inject x%-3d             %s  queued=%lu\n", nInject,
         injected == nInject ? "all accepted" : "stopped early", queuedTotal);

    Emit("       waiting %ds for any reply...\n", idleSecs);
    Sleep((DWORD)idleSecs * 1000);
    ReadStats(h, &t2);
    ShowStats("T2", &t2);
    Emit("\n");

    dIndicated = (long)(t2.FramesIndicated - t1.FramesIndicated);
    dSent      = (long)(t2.FramesSent      - t1.FramesSent);

    Emit("--- deltas ---\n");
    Emit("indicated  +%ld  (of %d fired)\n", dIndicated, injected);
    Emit("sent       +%ld  (idle baseline was +%ld)\n", dSent, idleSent);
    Emit("\n");

    /*
     * The verdict has to be honest about what a null result means. "No reply"
     * is not the same as "indication is broken" -- see the three cases below.
     */
    if (dSent > idleSent) {
        Emit("VERDICT: ROUND TRIP CLOSED.\n");
        Emit("The OS transmitted %ld more frames than its own idle rate.\n",
             dSent - idleSent);
        Emit("That means it ACCEPTED the upward indication and sent a reply\n");
        Emit("back down through the miniport.\n");
    } else if (dSent > 0) {
        Emit("VERDICT: INCONCLUSIVE.\n");
        Emit("The adapter transmitted %ld, but that is within its idle\n", dSent);
        Emit("baseline of %ld. No evidence of a reply attributable to us.\n",
             idleSent);
    } else if (arpMode) {
        Emit("VERDICT: ARP DID NOT ANSWER.\n");
        Emit("An ARP request for an address this adapter holds has exactly\n");
        Emit("one correct response, two layers up from the indicator. It did\n");
        Emit("not come. That localizes the failure to the NDIS/protocol\n");
        Emit("boundary itself - not to the ICMP payload, not to routing.\n");
        Emit("First rule out the mundane: is dst an address the ts98 adapter\n");
        Emit("actually holds (ipconfig), and is TCP/IP still bound to it?\n");
    } else {
        Emit("VERDICT: NO REPLY. The frame did not come back.\n");
        Emit("\nTHREE causes, and this probe cannot separate them:\n");
        Emit("  1. the stack never accepted the frame (indication broken)\n");
        Emit("  2. it accepted but has no route/ARP entry for the source\n");
        Emit("  3. the adapter holds no address matching dst=%u.%u.%u.%u,\n",
             dst[0], dst[1], dst[2], dst[3]);
        Emit("     in which case nothing should be expected\n");
        Emit("\nCheck that dst is an address the ts98 adapter actually has\n");
        Emit("BEFORE reading this as a driver failure.\n");
    }

    CloseHandle(h);
    if (Log) fclose(Log);
    return 0;
}