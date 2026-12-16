/*
 * ts98sweep.c -- one guest run, every frame shape, and the BYTES read back.
 *
 * WHY THIS EXISTS RATHER THAN ANOTHER RUN OF T98PROBE
 *
 * Test G settled the platform question: an injected ARP request crossed the
 * NDIS/protocol boundary and the stack answered it, 10 in / 10 out against a
 * +0 idle baseline (docs/20 sec.10.10). An ICMP echo on the SAME code path -
 * same IOCTL, same queue, same DPC, same packet form - still gets sent +0. So
 * the difference is in the frame bytes, and "did it reply, yes or no" is no
 * longer a fine enough question to find which byte.
 *
 * This tool does three things T98PROBE cannot:
 *
 *   1. It injects a MATRIX of frame shapes in one run. Guest cycles are the
 *      expensive resource; variants are nearly free.
 *   2. It reads back what the OS actually transmitted. "sent +1" was an
 *      inference that the stack replied; this shows the frame.
 *   3. It dumps the driver's OID trace, which is the first direct evidence of
 *      whether TCP/IP is talking to this adapter at all or only ARP is.
 *
 * ATTRIBUTION WITHOUT IDLE GAPS
 *
 * Every variant gets its OWN peer address, 10.99.0.(20+n). Anything the stack
 * sends in answer names that address, so a reply identifies the variant that
 * caused it and variants do not have to be separated by quiet windows. The
 * single idle baseline at the start still covers the background rate.
 *
 * THE GATES ARE NOT DECORATION
 *
 * The ARP control (variant 0) and the negative controls (bad IP checksum,
 * TTL 0, who-has-for-a-stranger) are what make the rest readable. If the
 * control fails, the run measured nothing. If a NEGATIVE control gets a reply,
 * the counter is measuring something other than replies and every positive
 * number in the run is void. The tool says which gate failed instead of
 * printing a verdict.
 *
 * USAGE
 *   T98SWEEP <our-ip.a.b.c> [nocap] [count]
 *   T98SWEEP <our-ip> peek [p1|p2|p3]     read-only baseline (rung 8)
 *   T98SWEEP <our-ip> pull [p1|p2|p3] [secs]  phase 2: pull frames OUT of the
 *                                            driver via READ_FRAME, spawning
 *                                            its own ping/arp traffic
 *
 *     our-ip  the address the ts98 adapter actually holds (check ipconfig
 *             FIRST - every variant is aimed at it, and if it is wrong every
 *             negative result in the run is meaningless)
 *     nocap   do not enable outbound frame capture, if you want the run
 *             without the one new kernel behaviour this driver added
 *     count   injects per variant, default 3
 *
 * Written for Windows 98 SE. A-strings only: the W-suffixed exports are #120
 * stubs on 9x. Static CRT so the guest's msvcrt.dll version is irrelevant.
 */

#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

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

#define TS98_IOC_INJECT      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_STATS       CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_CONTROL     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_INJECT_ARP  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_INJECT_V2   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80B, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_STATS2      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80D, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_READ_RING   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80F, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_READ_OIDLOG CTL_CODE(FILE_DEVICE_UNKNOWN, 0x811, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_SET_CAPTURE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x813, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_READ_FRAME  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x815, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_INJECT_RAW  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x817, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_RAWSTATS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x819, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_GET_MAC     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81B, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_RAWSTATS2   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81D, \
                                      METHOD_BUFFERED, FILE_ANY_ACCESS)

/*
 * Tripwires. Every one of these was derived from ts98min.c rather than
 * remembered, because the first draft of the original probe hardcoded an IOCTL
 * code on a wrong belief about FILE_DEVICE_UNKNOWN and it would have been
 * refused exactly like a genuine dispatch failure.
 */
#if TS98_IOC_INJECT      != 0x00222004UL
#error "TS98_IOC_INJECT drifted from ts98min.c"
#endif
#if TS98_IOC_STATS       != 0x0022200CUL
#error "TS98_IOC_STATS drifted from ts98min.c"
#endif
#if TS98_IOC_INJECT_V2   != 0x0022202CUL
#error "TS98_IOC_INJECT_V2 drifted from ts98min.c"
#endif
#if TS98_IOC_STATS2      != 0x00222034UL
#error "TS98_IOC_STATS2 drifted from ts98min.c"
#endif
#if TS98_IOC_READ_RING   != 0x0022203CUL
#error "TS98_IOC_READ_RING drifted from ts98min.c"
#endif
#if TS98_IOC_READ_FRAME  != 0x00222054UL
#error "TS98_IOC_READ_FRAME drifted from ts98min.c"
#endif
#if TS98_IOC_READ_OIDLOG != 0x00222044UL
#error "TS98_IOC_READ_OIDLOG drifted from ts98min.c"
#endif
#if TS98_IOC_SET_CAPTURE != 0x0022204CUL
#error "TS98_IOC_SET_CAPTURE drifted from ts98min.c"
#endif
#if TS98_IOC_INJECT_RAW  != 0x0022205CUL
#error "TS98_IOC_INJECT_RAW drifted from ts98min.c"
#endif
#if TS98_IOC_RAWSTATS    != 0x00222064UL
#error "TS98_IOC_RAWSTATS drifted from ts98min.c"
#endif
#if TS98_IOC_GET_MAC     != 0x0022206CUL
#error "TS98_IOC_GET_MAC drifted from ts98min.c"
#endif
#if TS98_IOC_RAWSTATS2   != 0x00222074UL
#error "TS98_IOC_RAWSTATS2 drifted from ts98min.c"
#endif

/*
 * BUILD TAG -- must equal TS98_BUILD_TAG in ts98min.c, VERBATIM.
 *
 * This constant lives in TWO files and nothing enforces that they agree. On
 * 2026-12-10 the driver was bumped to TSH4 and this one was left at TSH3, so
 * the first pull run against the new driver printed "VERDICT: INVALID. The
 * loaded driver is not the build this probe was written against" and aborted
 * -- a false negative caused entirely by the instrument. The log proved it:
 * the driver reported 54534834 (TSH4) and was in fact the staged build.
 *
 * Bump BOTH files, in the same edit, every time the driver's tag changes.
 * The check itself stays fatal: its whole job is to catch a stale .sys.
 */
#define TS98_BUILD_TAG   0x54534838ul      /* 'T' 'S' 'H' '8' == ts98min.c */

#define TS98_MODE_ARP_REQ          0
#define TS98_MODE_ICMP_ECHO        1
#define TS98_MODE_ICMP_UNI_OURMAC  2
#define TS98_MODE_ICMP_SRC_PEER    3
#define TS98_MODE_ICMP_BADIPCSUM   4
#define TS98_MODE_ICMP_BADICMPSUM  5
#define TS98_MODE_ICMP_TTL0        6
#define TS98_MODE_ICMP_TTL1        7
#define TS98_MODE_PROTO253         8
#define TS98_MODE_TCP_SYN139       9
#define TS98_MODE_UDP7             10
#define TS98_MODE_ARP_REQ_FOREIGN  11
#define TS98_MODE_ARP_REPLY        12

/* TSH5 raw receive ring -- sizes must match ts98min.c exactly. */
#define TS98_RAW_FRAME 1536
#define TS98_RAW_MINLEN 60

typedef struct _TS98_INJECT_RAW {
    ULONG         Len;
    ULONG         Id;
    unsigned char Data[TS98_RAW_FRAME];
} TS98_INJECT_RAW;

typedef struct _TS98_RAW_STATS {
    ULONG RawInjected;
    ULONG RawIndicated;
    ULONG RawBusy;
    ULONG RawRejected;
    ULONG RawLastLen;
    ULONG RawMaxLen;
} TS98_RAW_STATS;

/* TSH8: six frozen fields + the ARP-routing counters and the adjust
 * measurement. Must match TS98_RAW_STATS2 in ts98min.c exactly. */
typedef struct _TS98_RAW_STATS2 {
    ULONG RawInjected;
    ULONG RawIndicated;
    ULONG RawBusy;
    ULONG RawRejected;
    ULONG RawLastLen;
    ULONG RawMaxLen;
    ULONG ArpRouted;
    ULONG ArpRejected;
    ULONG ArpBusy;
    ULONG RawAdjustedObserved;
} TS98_RAW_STATS2;

#define TS98_TX_RING   24
#define TS98_TX_SNAP   64
#define TS98_TXQ       8      /* TSH4 delivery ring -- must match ts98min.c */
#define TS98_TXQ_FRAME 1536
#define TS98_OIDLOG    64

typedef struct _TS98_INJECT_REQ2 {
    unsigned char DstAddr[4];
    unsigned char SrcAddr[4];
    ULONG Id;
    ULONG Mode;
    unsigned char DstMac[6];
    unsigned char Pad0[2];
    unsigned char SrcMac[6];
    unsigned char Pad1[2];
    ULONG Flags;
    ULONG Reserved2;
} TS98_INJECT_REQ2;

typedef struct _TS98_STATS2 {
    ULONG BuildTag;
    ULONG FramesIndicated;
    ULONG FramesSent;
    ULONG LastId;
    ULONG PacketFilter;
    ULONG FilterSetCount;
    ULONG MediaQueryCount;
    ULONG ReturnPacketCount;
    ULONG PacketPoolFails;
    ULONG OidQueryCount;
    ULONG OidSetCount;
    ULONG SendCaptureCount;
    ULONG SendCaptureMisses;
    ULONG CaptureEnabled;
    ULONG MediaState;
    ULONG TxTotal;
    /* TSH4: these four were Reserved[4]. Same size, so a TSH3 driver's
     * STATS2 still lands correctly -- it just leaves them zero. */
    ULONG TxqDepth;
    ULONG TxqDelivered;
    ULONG TxqDrops;
    ULONG TxqFails;
} TS98_STATS2;

typedef struct _TS98_TX_ENTRY {
    ULONG         Seq;
    ULONG         Len;
    ULONG         Truncated;
    ULONG         Reserved;
    unsigned char Bytes[TS98_TX_SNAP];
} TS98_TX_ENTRY;

typedef struct _TS98_RING_DUMP {
    ULONG         Total;
    ULONG         Entries;
    TS98_TX_ENTRY E[TS98_TX_RING];
} TS98_RING_DUMP;

typedef struct _TS98_OID_ENTRY {
    ULONG Oid;
    ULONG Dir;
    ULONG Reserved;
    ULONG Len;
} TS98_OID_ENTRY;

typedef struct _TS98_OID_DUMP {
    ULONG          Total;
    ULONG          Entries;
    TS98_OID_ENTRY E[TS98_OIDLOG];
} TS98_OID_DUMP;

/*
 * TSH4 TS98_IOC_READ_FRAME output -- one complete frame per call, pulled off
 * the driver's delivery ring. This is the shape a Go tun.Device will wrap, so
 * getting it right here is the ABI decision, not an implementation detail.
 */
typedef struct _TS98_FRAME_OUT {
    ULONG         Seq;
    ULONG         Len;
    ULONG         Truncated;
    ULONG         Gap;
    ULONG         TxTotal;
    ULONG         Delivered;
    ULONG         Drops;
    ULONG         Reserved;
    unsigned char Data[TS98_TXQ_FRAME];
} TS98_FRAME_OUT;

/*
 * Size pins. The driver builds /Zp8 and this does not, so any disagreement
 * about layout fails the build instead of producing a run whose numbers mean
 * nothing. A negative array length is not valid C.
 */
typedef char pin_inject2[(sizeof(TS98_INJECT_REQ2) == 40)    ? 1 : -1];
typedef char pin_stats2 [(sizeof(TS98_STATS2)      == 80)    ? 1 : -1];
typedef char pin_txent  [(sizeof(TS98_TX_ENTRY)    == 80)    ? 1 : -1];
typedef char pin_ring   [(sizeof(TS98_RING_DUMP)   == 1928)  ? 1 : -1];
typedef char pin_oident [(sizeof(TS98_OID_ENTRY)   == 16)    ? 1 : -1];
typedef char pin_oidlog [(sizeof(TS98_OID_DUMP)    == 1032)  ? 1 : -1];
typedef char pin_frame  [(sizeof(TS98_FRAME_OUT)   == 1568)  ? 1 : -1];

static const char *TS98_DEV = "\\\\.\\TS98MINIPORT";
/* Mutable so `peek` mode can write its own file. TS98_LOG points into the
 * buffer, so strcpy-ing into the buffer redirects every later Emit. */
static char TS98_LOG_BUF[64] = "C:\\TS98\\T98SWEEP.LOG";
static const char *TS98_LOG = TS98_LOG_BUF;

/*
 * Open, append, close, every line. A persistent FILE* loses everything on a
 * blue screen because FAT writes the directory entry lazily, and this probe
 * runs against a driver that has blue-screened before. A log that reads as
 * zero bytes after a crash is worse than no log, because it looks like the
 * program never ran.
 */
static void Emit(const char *fmt, ...)
{
    va_list ap;
    FILE   *f;

    va_start(ap, fmt); vprintf(fmt, ap);  va_end(ap);
    fflush(stdout);

    f = fopen(TS98_LOG, "at");
    if (f != NULL) {
        va_start(ap, fmt); vfprintf(f, fmt, ap); va_end(ap);
        fclose(f);
    }
}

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

static void PeerFor(int variant, unsigned char out[4])
{
    out[0] = 10; out[1] = 99; out[2] = 0;
    out[3] = (unsigned char)(20 + variant);
}

/* ------------------------------------------------------------------ */
/* decoding                                                            */
/* ------------------------------------------------------------------ */

/*
 * OID values taken from this DDK's own inc\w2k\ntddndis.h (lines 115-135 and
 * 232-236), not from memory and not from current Microsoft docs. OID names are
 * not printed raw because a hex value the reader has to look up is a value
 * nobody reads.
 */
typedef struct { ULONG oid; const char *name; } OIDNAME;

static const OIDNAME OidNames[] = {
    { 0x00010101UL, "GEN_SUPPORTED_LIST"        },
    { 0x00010102UL, "GEN_HARDWARE_STATUS"       },
    { 0x00010103UL, "GEN_MEDIA_SUPPORTED"       },
    { 0x00010104UL, "GEN_MEDIA_IN_USE"          },
    { 0x00010105UL, "GEN_MAXIMUM_LOOKAHEAD"     },
    { 0x00010106UL, "GEN_MAXIMUM_FRAME_SIZE"    },
    { 0x00010107UL, "GEN_LINK_SPEED"            },
    { 0x00010108UL, "GEN_TRANSMIT_BUFFER_SPACE" },
    { 0x00010109UL, "GEN_RECEIVE_BUFFER_SPACE"  },
    { 0x0001010AUL, "GEN_TRANSMIT_BLOCK_SIZE"   },
    { 0x0001010BUL, "GEN_RECEIVE_BLOCK_SIZE"    },
    { 0x0001010EUL, "GEN_CURRENT_PACKET_FILTER" },
    { 0x0001010FUL, "GEN_CURRENT_LOOKAHEAD"     },
    { 0x00010111UL, "GEN_MAXIMUM_TOTAL_SIZE"    },
    { 0x00010112UL, "GEN_PROTOCOL_OPTIONS"      },
    { 0x00010113UL, "GEN_MAC_OPTIONS"           },
    { 0x00010114UL, "GEN_MEDIA_CONNECT_STATUS"  },
    { 0x01010101UL, "802_3_PERMANENT_ADDRESS"   },
    { 0x01010102UL, "802_3_CURRENT_ADDRESS"     },
    { 0x01010103UL, "802_3_MULTICAST_LIST"      },
    { 0x01010104UL, "802_3_MAXIMUM_LIST_SIZE"   },
    { 0x01010105UL, "802_3_MAC_OPTIONS"         },
    { 0UL, NULL }
};

static const char *OidName(ULONG oid)
{
    int i;
    for (i = 0; OidNames[i].name != NULL; i++) {
        if (OidNames[i].oid == oid) {
            return OidNames[i].name;
        }
    }
    return NULL;
}

static void DumpHex(const char *label, const unsigned char *b, UINT n)
{
    char  line[512];
    char  piece[8];
    UINT  i, used = 0;

    if (n > TS98_TX_SNAP) n = TS98_TX_SNAP;   /* the whole captured snapshot */
    used += (UINT)strlen(strcpy(line, label));
    for (i = 0; i < n; i++) {
        sprintf(piece, "%02X%s", b[i], (i + 1 == n) ? "" : " ");
        if (used + strlen(piece) + 1 < sizeof(line)) {
            used += (UINT)strlen(strcat(line, piece));
        }
    }
    Emit("%s\n", line);
}

static void DecodeFrame(const TS98_TX_ENTRY *e)
{
    const unsigned char *b = e->Bytes;
    UINT type;

    if (e->Len < 14) {
        Emit("      seq %lu  SHORT FRAME %lu bytes\n", e->Seq, e->Len);
        return;
    }
    type = (UINT)(((UINT)b[12] << 8) | (UINT)b[13]);

    if (type == 0x0806 && e->Len >= 42) {
        UINT oper = (UINT)(((UINT)b[20] << 8) | (UINT)b[21]);
        Emit("      seq %lu  ARP %s  sender %u.%u.%u.%u  target %u.%u.%u.%u\n",
             e->Seq, (oper == 1) ? "REQUEST" : (oper == 2) ? "REPLY" : "other",
             b[28], b[29], b[30], b[31], b[38], b[39], b[40], b[41]);
        return;
    }
    if (type == 0x0800 && e->Len >= 34) {
        UINT proto = b[23];
        UINT ihl   = (UINT)(b[14] & 0x0F) * 4u;
        Emit("      seq %lu  IPv4 proto=%u ttl=%u  %u.%u.%u.%u -> %u.%u.%u.%u",
             e->Seq, proto, b[22],
             b[26], b[27], b[28], b[29], b[30], b[31], b[32], b[33]);
        if (proto == 1 && e->Len >= (UINT)(14 + ihl + 2)) {
            Emit("  ICMP type=%u code=%u", b[14 + ihl], b[14 + ihl + 1]);
        } else if (proto == 6 && e->Len >= (UINT)(14 + ihl + 14)) {
            const unsigned char *t = &b[14 + ihl];
            Emit("  TCP %u->%u flags=0x%02X%s",
                 (UINT)(((UINT)t[0] << 8) | t[1]),
                 (UINT)(((UINT)t[2] << 8) | t[3]),
                 t[13],
                 (t[13] & 0x04) ? " RST" : ((t[13] & 0x02) ? " SYN" : ""));
        } else if (proto == 17 && e->Len >= (UINT)(14 + ihl + 8)) {
            const unsigned char *u = &b[14 + ihl];
            Emit("  UDP %u->%u",
                 (UINT)(((UINT)u[0] << 8) | u[1]),
                 (UINT)(((UINT)u[2] << 8) | u[3]));
        }
        Emit("\n");
        return;
    }
    /*
     * mdls/unmapped come from the ring entry's Reserved field (low half = MDLs
     * walked, high half = MDLs that would not map). They are printed because
     * defect 5 was exactly this: a capture that reported 14 bytes and looked
     * like the stack's answer rather than like our own first-buffer-only read.
     * If mdls is 1 on a stack-built frame, the chain walk is not happening.
     */
    Emit("      seq %lu  ethertype 0x%04X, %lu bytes  mdls=%lu unmapped=%lu%s\n",
         e->Seq, type, e->Len,
         e->Reserved & 0xFFFFul, (e->Reserved >> 16) & 0xFFFFul,
         e->Truncated ? "  TRUNCATED" : "");
}

/* ------------------------------------------------------------------ */
/* TSH5 round-trip frame building                                      */
/* ------------------------------------------------------------------ */

/* RFC 1071, spelled out. Written here rather than trusted to a library for
 * the same reason the driver has its own: the bytes have to be right and
 * visible. */
static unsigned short Checksum16(const unsigned char *p, int len)
{
    unsigned long sum = 0;
    while (len > 1) {
        sum += ((unsigned long)p[0] << 8) | (unsigned long)p[1];
        p += 2; len -= 2;
    }
    if (len == 1) sum += ((unsigned long)p[0] << 8);
    while (sum >> 16) sum = (sum & 0xFFFFul) + (sum >> 16);
    return (unsigned short)(~sum & 0xFFFFul);
}

/*
 * Must match ts98min.c's Ts98MacAddr / Ts98PeerMac.
 *
 * The destination is OUR MAC, deliberately and specifically: a frame carrying
 * a unicast IP destination but broadcast at L2 is discarded before IP input
 * (docs/20 10.12). That single fact accounted for every Test A-G "sent +0".
 */
static unsigned char RtOurMac[6]  = { 0x02, 0x54, 0x39, 0x38, 0x00, 0x01 };
static const unsigned char RtPeerMac[6] = { 0x02, 0x54, 0x39, 0x38, 0x00, 0x02 };

/*
 * TSH6: RtOurMac is the FALLBACK above until QueryOurMac() replaces it with
 * what the driver actually has. A provisioned machine has a per-machine
 * address, and a round-trip frame addressed to the built-in default would then
 * be a frame to somebody who is not us -- a false negative with the driver's
 * name on it. So the probe asks, prints the answer with its provenance, and
 * builds its frames from that.
 */
typedef struct _TS98_MAC_INFO {
    unsigned char Mac[6];
    unsigned char Pad[2];
    ULONG         Source;
    ULONG         RawLen;
    unsigned char Raw[16];
    ULONG         MacStatus;
} TS98_MAC_INFO, *PTS98_MAC_INFO;

static void QueryOurMac(HANDLE h)
{
    TS98_MAC_INFO MI;
    DWORD         Ret = 0;
    int           i;
    static const char *src[2] = { "BUILT-IN DEFAULT", "from configuration" };

    for (i = 0; i < 6; i++) MI.Mac[i] = RtOurMac[i];
    MI.Source = 0; MI.RawLen = 0; MI.MacStatus = 0;

    if (!DeviceIoControl(h, TS98_IOC_GET_MAC, NULL, 0, &MI, sizeof(MI),
                         &Ret, NULL) || Ret < sizeof(MI)) {
        Emit("station MAC             QUERY FAILED GetLastError=%lu -- "
             "assuming the built-in default\n", GetLastError());
        return;
    }
    Emit("station MAC             %02X-%02X-%02X-%02X-%02X-%02X  (%s)\n",
         MI.Mac[0], MI.Mac[1], MI.Mac[2], MI.Mac[3], MI.Mac[4], MI.Mac[5],
         MI.Source ? src[1] : src[0]);
    Emit("                        config read: status=%08lX len=%lu raw=",
         MI.MacStatus, MI.RawLen);
    for (i = 0; i < 16 && (ULONG)i < MI.RawLen; i++) Emit("%02X ", MI.Raw[i]);
    Emit("\n");
    for (i = 0; i < 6; i++) RtOurMac[i] = MI.Mac[i];
}

/* ARP REPLY from the peer to us: 42 bytes of header, padded to the 60-byte
 * Ethernet minimum, so 60 bytes on the wire.
 *
 * Injected first because the stack cannot emit an IPv4 reply to a peer it has
 * no MAC for -- Test I showed an injected ARP reply does populate the cache.
 *
 * THE PADDING IS NOT COSMETIC. Measured 2026-12-10 (RT1.LOG): the unpadded
 * 42-byte frame was refused by the driver with ERROR_INVALID_PARAMETER (87),
 * because INJECT_RAW enforces TS98_RAW_MINLEN 60 -- both on the ioctl input
 * length and on Req->Len. That is the driver being correct: 60 is the smallest
 * legal Ethernet frame, and a real NIC pads every ARP packet to 60 before it
 * hits the wire. The old canned 60-byte ARP frame in the INJECT_V2 path had
 * been padded all along, which is why it worked and this did not. A 42-byte
 * "raw" frame is a caller bug, and the caller was the caller. */
static int BuildArpReplyDst(unsigned char *f, const unsigned char peerIp[4],
                            const unsigned char ourIp[4], int bcast)
{
    int i;
    /*
     * `bcast` picks the Ethernet destination. This is the one field on which
     * the raw ARP reply differs from the CANNED mode-12 ARP reply that Test I
     * proved does populate 98's ARP cache: ts98min.c sets dm = Ts98BcastMac
     * for every ARP mode (line ~972), so the canned frame arrives broadcast
     * and ours arrived unicast to our own MAC. Real ARP replies are unicast,
     * so the raw choice is the theoretically correct one -- but docs/20 10.12
     * already caught this stack making an L2-destination rule that the theory
     * did not predict (a unicast-IP frame broadcast at L2 is dropped before IP
     * input), so this is measured, not argued.
     */
    if (bcast) {
        for (i = 0; i < 6; i++) f[i] = 0xFF;
    } else {
        for (i = 0; i < 6; i++) f[i] = RtOurMac[i];
    }
    for (i = 0; i < 6; i++) { f[6 + i] = RtPeerMac[i]; }
    f[12] = 0x08; f[13] = 0x06;
    f[14] = 0x00; f[15] = 0x01;              /* hardware = Ethernet */
    f[16] = 0x08; f[17] = 0x00;              /* protocol = IPv4     */
    f[18] = 0x06; f[19] = 0x14;              /* addr sizes          */
    f[20] = 0x00; f[21] = 0x02;              /* opcode = REPLY      */
    for (i = 0; i < 6; i++) f[22 + i] = RtPeerMac[i];
    f[28] = peerIp[0]; f[29] = peerIp[1]; f[30] = peerIp[2]; f[31] = peerIp[3];
    for (i = 0; i < 6; i++) f[32 + i] = RtOurMac[i];
    f[38] = ourIp[0];  f[39] = ourIp[1];  f[40] = ourIp[2];  f[41] = ourIp[3];
    for (i = 42; i < 60; i++) f[i] = 0;   /* Ethernet minimum-frame padding */
    return 60;
}

/* The original entry point: unicast to our own MAC, the theoretically
 * correct destination for an ARP REPLY. */
static int BuildArpReply(unsigned char *f, const unsigned char peerIp[4],
                         const unsigned char ourIp[4])
{
    return BuildArpReplyDst(f, peerIp, ourIp, 0);
}

/* ICMP ECHO REQUEST, 14 + 20 + 8 + payload bytes. The payload is a pattern,
 * not zeroes: the reply is compared by LENGTH, so a stack or driver that
 * truncated the inbound frame shows up as a short reply instead of a mystery. */
static int BuildEchoRequest(unsigned char *f, const unsigned char peerIp[4],
                            const unsigned char ourIp[4], int payload)
{
    int total = 14 + 20 + 8 + payload;
    int i;
    unsigned short c;

    memset(f, 0, (size_t)total);
    for (i = 0; i < 6; i++) { f[i] = RtOurMac[i]; f[6 + i] = RtPeerMac[i]; }
    f[12] = 0x08; f[13] = 0x00;
    f[14] = 0x45;                                   /* v4, IHL 5      */
    f[16] = (unsigned char)((total - 14) >> 8);     /* total length   */
    f[17] = (unsigned char)((total - 14) & 0xFF);
    f[18] = 0x12; f[19] = 0x34;                     /* IP id          */
    f[20] = 0x40; f[21] = 0x00;                     /* DF, no frag    */
    f[22] = 64;                                     /* ttl            */
    f[23] = 1;                                      /* ICMP           */
    f[26] = peerIp[0]; f[27] = peerIp[1]; f[28] = peerIp[2]; f[29] = peerIp[3];
    f[30] = ourIp[0];  f[31] = ourIp[1];  f[32] = ourIp[2];  f[33] = ourIp[3];
    f[34] = 8;  f[35] = 0;                          /* echo request   */
    f[38] = 0x12; f[39] = 0x34;                     /* ICMP id        */
    f[40] = 0x00; f[41] = 0x01;                     /* ICMP seq       */
    for (i = 0; i < payload; i++) f[42 + i] = (unsigned char)(0x41 + (i & 0x3F));

    c = Checksum16(&f[14], 20);
    f[24] = (unsigned char)(c >> 8); f[25] = (unsigned char)(c & 0xFF);
    c = Checksum16(&f[34], 8 + payload);
    f[36] = (unsigned char)(c >> 8); f[37] = (unsigned char)(c & 0xFF);
    return total;
}

/*
 * Poll READ_FRAME for `ms` milliseconds, printing every frame in delivery
 * order. Reports whether an ICMP ECHO REPLY addressed to `peer` arrived and
 * with what total length, plus whether the stack instead had to ARP (which
 * means the ARP reply above did not take).
 */
static int RtDrain(HANDLE h, DWORD ms, const unsigned char peer[4],
                   int *sawReply, ULONG *replyLen, int *sawArpReq,
                   ULONG *pGot, ULONG *pEmpties)
{
    TS98_FRAME_OUT f;
    TS98_TX_ENTRY  e;
    ULONG bytes = 0;
    DWORD t0 = GetTickCount(), now;

    *sawReply = 0; *replyLen = 0; *sawArpReq = 0;
    *pGot = 0; *pEmpties = 0;

    for (;;) {
        now = GetTickCount();
        if ((now - t0) >= ms) break;

        memset(&f, 0, sizeof(f));
        bytes = 0;
        if (!DeviceIoControl(h, TS98_IOC_READ_FRAME, NULL, 0, &f,
                             sizeof(f), &bytes, NULL)) {
            Emit("  READ_FRAME FAILED GetLastError=%lu -- nothing below this\n", GetLastError());
            Emit("  line is evidence.\n");
            return -1;
        }
        if (f.Seq == 0) { (*pEmpties)++; Sleep(10); continue; }

        (*pGot)++;
        Emit("  [%5lu ms] seq %lu len %lu%s\n",
             (unsigned long)(now - t0), (unsigned long)f.Seq,
             (unsigned long)f.Len, f.Truncated ? " TRUNCATED" : "");

        memset(&e, 0, sizeof(e));
        e.Seq = f.Seq;
        e.Len = (f.Len > (ULONG)TS98_TX_SNAP) ? (ULONG)TS98_TX_SNAP : f.Len;
        e.Truncated = f.Truncated;
        memcpy(e.Bytes, f.Data, e.Len);
        DecodeFrame(&e);

        /* Judge on the FULL frame, not the 64-byte decoder window. */
        if (f.Len >= 42 && f.Data[12] == 0x08 && f.Data[13] == 0x06) {
            if (f.Data[21] == 0x01) *sawArpReq = 1;
        }
        if (f.Len >= 42 && f.Data[12] == 0x08 && f.Data[13] == 0x00 &&
            f.Data[23] == 1 && f.Data[14 + (f.Data[14] & 0x0F) * 4] == 0 &&
            f.Data[30] == peer[0] && f.Data[31] == peer[1] &&
            f.Data[32] == peer[2] && f.Data[33] == peer[3]) {
            *sawReply  = 1;
            *replyLen  = f.Len;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* the driver calls                                                    */
/* ------------------------------------------------------------------ */

static int GetStats2(HANDLE h, TS98_STATS2 *s)
{
    DWORD bytes = 0;
    memset(s, 0, sizeof(*s));
    if (!DeviceIoControl(h, TS98_IOC_STATS2, NULL, 0, s, sizeof(*s),
                         &bytes, NULL)) {
        Emit("  STATS2 failed, GetLastError=%lu\n", GetLastError());
        return 0;
    }
    return 1;
}

static int Inject(HANDLE h, ULONG mode, const unsigned char dst[4],
                  const unsigned char src[4], ULONG id, ULONG *queuedOut)
{
    TS98_INJECT_REQ2 req;
    DWORD bytes = 0;
    ULONG queuedByte = 0;

    memset(&req, 0, sizeof(req));
    req.DstAddr[0] = dst[0]; req.DstAddr[1] = dst[1];
    req.DstAddr[2] = dst[2]; req.DstAddr[3] = dst[3];
    req.SrcAddr[0] = src[0]; req.SrcAddr[1] = src[1];
    req.SrcAddr[2] = src[2]; req.SrcAddr[3] = src[3];
    req.Id   = id;
    req.Mode = mode;
    /* DstMac / SrcMac left zero: the driver uses the mode's own defaults, so
     * the control variants come out byte-identical to Test G and Test F. */

    /*
     * Ask for the queued flag in a REAL output buffer. The first draft here
     * passed NULL/0 and so could never see it at all.
     *
     * What the byte actually means, learned the hard way: an earlier driver
     * set IoStatus.Information = 1 WITHOUT writing an output payload, and under
     * METHOD_BUFFERED the I/O manager then copied one byte of SystemBuffer -
     * which still held the caller's INPUT, since input 40 B > output 4 B and
     * they share one buffer. T98PROBE's `queued=100` was therefore ten copies
     * of the first byte of 10.99.0.1, not ten successful enqueues. The driver
     * now writes the ULONG and reports the byte count it wrote, so 1 here
     * really does mean "this frame went onto the indication queue".
     */
    *queuedOut = 0;
    if (!DeviceIoControl(h, TS98_IOC_INJECT_V2, &req, sizeof(req),
                         &queuedByte, sizeof(queuedByte), &bytes, NULL)) {
        return 0;
    }
    *queuedOut = queuedByte;
    return 1;
}

/*
 * Read the transmit ring and print everything newer than *lastSeq, decoded AND
 * as raw bytes. The hex is not decoration: the whole point of the run is to
 * diff a frame that answered against mode 1 byte for byte, and a decoded line
 * cannot do that.
 *
 * *arpReplies and *ipFrames count what was seen, so the ARP gate can be
 * satisfied by an actual ARP REPLY rather than only by a counter moving.
 */
static void ShowNewFrames(HANDLE h, ULONG *lastSeq,
                          int *arpReplies, int *ipFrames, int *echoReplies,
                          int *arpRequests)
{
    TS98_RING_DUMP ring;
    DWORD  bytes = 0;
    ULONG  i, shown = 0;

    memset(&ring, 0, sizeof(ring));
    if (!DeviceIoControl(h, TS98_IOC_READ_RING, NULL, 0, &ring, sizeof(ring),
                         &bytes, NULL)) {
        Emit("      (READ_RING failed, GetLastError=%lu)\n", GetLastError());
        return;
    }
    for (i = 0; i < ring.Entries; i++) {
        if (ring.E[i].Seq > *lastSeq) {
            UINT et = (ring.E[i].Len >= 14)
                    ? (UINT)(((UINT)ring.E[i].Bytes[12] << 8) |
                             (UINT)ring.E[i].Bytes[13])
                    : 0;
            DecodeFrame(&ring.E[i]);
            DumpHex("      bytes:", ring.E[i].Bytes, ring.E[i].Len);
            if (et == 0x0806 && ring.E[i].Len >= 22 &&
                ring.E[i].Bytes[20] == 0 && ring.E[i].Bytes[21] == 2) {
                (*arpReplies)++;
            }
            /* An ARP REQUEST out of the stack means it wanted to answer and
             * could not resolve the next hop -- progress in the round-trip
             * test, but not the same thing as an ARP REPLY. */
            if (et == 0x0806 && ring.E[i].Len >= 22 &&
                ring.E[i].Bytes[20] == 0 && ring.E[i].Bytes[21] == 1) {
                (*arpRequests)++;
            }
            if (et == 0x0800) {
                (*ipFrames)++;
                /*
                 * An ICMP ECHO REPLY (type 0) is the first thing this project
                 * has ever asked the stack to actually build: it can only come
                 * out of IP input -> ICMP -> routing -> ARP -> MiniportSend with
                 * a resolved next hop. Counting it separately from "an IPv4
                 * frame" is the difference between "something went out" and
                 * "the reply we asked for went out".
                 */
                if (ring.E[i].Len >= 35 && ring.E[i].Bytes[23] == 1 &&
                    ring.E[i].Bytes[14 + 4 * (UINT)(ring.E[i].Bytes[14] & 0x0F)]
                        == 0) {
                    (*echoReplies)++;
                }
            }
            shown++;
            *lastSeq = ring.E[i].Seq;
        }
    }
    if (shown == 0) {
        Emit("      (no new frames)\n");
    }
}

/* ------------------------------------------------------------------ */
/* the variant table                                                   */
/* ------------------------------------------------------------------ */

#define EXPECT_YES     1     /* a reply is required for the run to be valid */
#define EXPECT_NO      0     /* a reply here means the counter is lying     */
#define EXPECT_UNKNOWN 2     /* the actual question                         */
#define EXPECT_INFO    3     /* informative either way, gates nothing       */

typedef struct {
    const char *name;
    const char *hypothesis;
    ULONG       mode;
    int         expect;
    int         foreignDst;   /* aim at an address we do NOT hold */
} FRAMEVARIANT;

/*
 * NOT called VARIANT. <windows.h> pulls in the OLE Automation tagVARIANT, so
 * `typedef struct {...} VARIANT` compiles right up to the first use and then
 * produces "'name' is not a member of 'tagVARIANT'". Measured on this box:
 * VC6, first build attempt. VC6 also then reports "Inject: too few actual
 * parameters", because the call resolves to a completely different function.
 * Every one of those errors is one name collision.
 */
static const FRAMEVARIANT Variants[] = {
    { "ARP who-has US",
      "control: Test G already answered this; if it fails now, nothing below "
      "means anything",
      TS98_MODE_ARP_REQ, EXPECT_YES, 0 },

    { "ICMP echo, exactly as Test F",
      "the anchor: this is the frame that has produced sent +0 six times",
      TS98_MODE_ICMP_ECHO, EXPECT_UNKNOWN, 0 },

    { "ICMP echo, eth dst = our own MAC",
      "ANSWERED IN THE Test H RUN OF 2026-12-10: this was the only variant "
      "that reached IP input, and the answer was yes - an L2 broadcast with a "
      "directed IP destination is discarded. It is now the positive baseline, "
      "and every non-anchor IP mode is built this way",
      TS98_MODE_ICMP_UNI_OURMAC, EXPECT_UNKNOWN, 0 },

    { "ICMP echo, eth src = peer MAC",
      "single-variable diff against the variant above: destination is unicast "
      "to us here too, so ONLY the source MAC differs. Asks whether the stack "
      "objects to receiving a frame from its own station MAC",
      TS98_MODE_ICMP_SRC_PEER, EXPECT_UNKNOWN, 0 },

    { "ICMP echo, CORRUPT ip checksum",
      "negative control: must stay silent. A reply here means the counter is "
      "not counting replies and every positive number in this run is void",
      TS98_MODE_ICMP_BADIPCSUM, EXPECT_NO, 0 },

    { "ICMP echo, CORRUPT icmp checksum",
      "separates 'IP input dropped it' from 'ICMP dropped it' - if this is "
      "silent while proto-253 answers, IP input is fine",
      TS98_MODE_ICMP_BADICMPSUM, EXPECT_NO, 0 },

    { "ICMP echo, TTL 0",
      "DEMOTED FROM NEGATIVE CONTROL 2026-12-10. It answered, and the frame "
      "behind it was an ARP request for this variant's OWN source address, so "
      "the stack really did take the packet. 'Discard TTL 0' is a ROUTER rule; a "
      "host delivering a datagram to itself evidently does not police TTL on 98 "
      "SE. The control was wrong, not the counter. Kept in the run because 'does "
      "TTL affect local delivery' is still a question worth its answer",
      TS98_MODE_ICMP_TTL0, EXPECT_INFO, 0 },

    { "ICMP echo, TTL 1",
      "still consumed locally, so it should behave exactly like TTL 64; if it "
      "does not, the stack is reading our header differently than we write it",
      TS98_MODE_ICMP_TTL1, EXPECT_UNKNOWN, 0 },

    { "IPv4 proto 253, nothing above IP",
      "THE KEY VARIANT. No ICMP, no TCP, no UDP, and no responder to fake - so "
      "any reply can only have come out of IP input itself. Answers 'is IP "
      "input reachable' with nothing above it to blame",
      TS98_MODE_PROTO253, EXPECT_UNKNOWN, 0 },

    { "TCP SYN to port 139",
      "a third protocol with an answer guaranteed either way: SYN-ACK if "
      "NetBIOS is listening, RST if not. Checksum left zero, so my arithmetic "
      "cannot be the reason it fails",
      TS98_MODE_TCP_SYN139, EXPECT_UNKNOWN, 0 },

    { "UDP to port 7",
      "INFORMATIONAL ONLY. Windows 98 runs no echo service, so a silence here "
      "proves nothing about IP input - it is in the run for its frame shape, "
      "not as evidence",
      TS98_MODE_UDP7, EXPECT_INFO, 0 },

    { "ARP who-has a STRANGER",
      "negative control: asked about an address this adapter does not hold, so "
      "there is no correct answer to give",
      TS98_MODE_ARP_REQ_FOREIGN, EXPECT_NO, 1 },

    { "ARP REPLY injection",
      "does the stack accept an unsolicited reply and cache it - the path the "
      "real tunnel will need for peer MAC learning",
      TS98_MODE_ARP_REPLY, EXPECT_INFO, 0 },
};

#define NVARIANTS ((int)(sizeof(Variants) / sizeof(Variants[0])))

/*
 * Run a command line and walk away. CreateProcessA, never CreateProcessW: the
 * W form is a #120 ERROR_CALL_NOT_IMPLEMENTED stub on 98 (measured, probe t41,
 * rules.md), and the child really does run under the A form.
 *
 * We do not wait for the child. The point is to make the guest send something
 * while we are pulling; waiting would stop the pull. Returning 0 means the
 * spawn failed and the caller should say so in the log rather than report a
 * quiet window as "the stack sent nothing".
 */
static int Ts98Spawn(const char *cmdline)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    char buf[160];

    if (strlen(cmdline) >= sizeof(buf)) {
        return 0;
    }
    strcpy(buf, cmdline);        /* CreateProcessA may write to the buffer */

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));

    if (!CreateProcessA(NULL, buf, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        return 0;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 1;
}

/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    HANDLE      h;
    DWORD       bytes = 0;
    TS98_STATS2 before, after, start;
    TS98_OID_DUMP oids;
    unsigned char ourIp[4], peer[4], foreign[4];
    int   v, i, nInject = 3, useCapture = 1;
    int   controlDelta = -1, badNegatives = 0, ipAnswered = 0, ipTested = 0;
    int   controlArpReplies = 0, controlIpFrames = 0;
    int   echoTotal = 0, rtEcho = 0, rtArpReq = 0, rtIp = 0, rtArpRep = 0;
    int   discardArpRep = 0;
    int   peekMode = 0;
    int   pullMode = 0;      /* TSH4 phase 2: read frames OUT via READ_FRAME */
    int   rtMode = 0;        /* TSH5: inject a full frame, read the reply back */
    int   arpMode = 0;       /* SWP7: inject ONLY the ARP reply, then read */
    int   rawMode = 0;       /* SWP7: read the raw counters, inject nothing */
    int   rtArpBcast = 0;    /* SWP9: raw ARP reply with a broadcast L2 dst */
    int   rtArpCanned = 0;   /* SWP9: populate the cache with canned mode 12 */
    int   rtPayload = 1000;  /* ICMP payload bytes for the rt frame */
    int   haveCount = 0;     /* a bare number was given on the command line */
    char  peekTag[4] = "1";
    long  idleSent, baseSent;
    ULONG lastSeq = 0, queued, failCount = 0, queuedCount = 0;
    ULONG idSeq = 1000;
    int   longIdle = 5;

    if (argc >= 2 && ParseAddr(argv[1], ourIp)) {
        /* ok */
    } else {
        ourIp[0] = 10; ourIp[1] = 99; ourIp[2] = 0; ourIp[3] = 1;
        Emit("!! our-ip NOT SUPPLIED - assuming %u.%u.%u.%u.\n",
             ourIp[0], ourIp[1], ourIp[2], ourIp[3]);
        Emit("!! Verify with ipconfig. If the adapter does not hold this\n");
        Emit("!! address, every negative result below is meaningless.\n");
    }
    for (i = 2; i < argc; i++) {
        if (_stricmp(argv[i], "nocap") == 0) {
            useCapture = 0;
        } else if (_stricmp(argv[i], "pull") == 0) {
            /*
             * PULL MODE -- the phase-2 instrument (docs/20 10.15 "what is
             * left", item 1).
             *
             * Everything measured so far read frames out of the DIAGNOSTIC
             * ring: whole-ring dumps, 64-byte snapshots, no cursor. That is
             * enough to identify a frame and not enough to carry traffic. Pull
             * mode uses the new TS98_IOC_READ_FRAME: one complete frame per
             * call, oldest first, through a cursor the driver owns, with the
             * loss counters reported on every call.
             *
             * It injects nothing. It spawns its own traffic (ping, and the
             * static ARP entry between the two pings) so that ONE run in ONE
             * window reproduces the whole Test K matrix through the new read
             * path -- no second DOS box, no typing race against a 20-second
             * window.
             *
             * A bare number sets the window in seconds; default 20.
             */
            pullMode = 1;
        } else if (_stricmp(argv[i], "rt") == 0) {
            /*
             * ROUND TRIP -- the TSH5 instrument, and the one that matters.
             * Inject a COMPLETE frame of a real size through INJECT_RAW, then
             * read whatever the stack sends back out of the delivery ring.
             * One process, one window, one boot: inbound and outbound in the
             * same measurement.
             */
            rtMode = 1;
        } else if (_stricmp(argv[i], "peek") == 0) {
            /*
             * PEEK MODE -- the rung 8 instrument (docs/20 10.14 "next").
             *
             * Everything proven so far is the stack answering a datagram that
             * ARRIVED from outside. A game sends from a LOCAL socket, which
             * enters the same send path by a different door, and nobody has yet
             * measured whether 98's stack will route local traffic to this
             * adapter at all. Peek is what makes that measurable:
             *
             *   t98sweep 10.99.0.1 peek p1     <- baseline: stats + ring
             *   ping 10.99.0.2                 <- locally originated traffic
             *   t98sweep 10.99.0.1 peek p2     <- same, and any NEW Seq in the
             *                                     ring is a frame the stack
             *                                     sent because we typed a
             *                                     command
             *
             * It sends nothing, waits nothing and judges nothing -- it only
             * turns capture on and reads. An outbound ARP REQUEST for the ping
             * target is a PASS: it means the stack chose this adapter as the
             * egress interface, which is the whole question.
             */
            peekMode = 1;
        } else if (_stricmp(argv[i], "arp") == 0) {
            arpMode = 1;
        } else if (_stricmp(argv[i], "raw") == 0) {
            rawMode = 1;
        } else if (_stricmp(argv[i], "bcastarp") == 0) {
            rtArpBcast = 1;
        } else if (_stricmp(argv[i], "cannedarp") == 0) {
            rtArpCanned = 1;
        } else if (argv[i][0] == 'p' || argv[i][0] == 'P') {
            /* p1 / p2 / p3 -- which PEEKn.LOG to write. 8.3-safe by
             * construction: at most 3 digits, and the name stays PEEKn.LOG. */
            int j;
            for (j = 0; j < 3 && argv[i][j + 1] >= '0' && argv[i][j + 1] <= '9';
                 j++) {
                peekTag[j] = argv[i][j + 1];
                peekTag[j + 1] = 0;
            }
            if (peekTag[0] == 0) peekTag[0] = '1';
        } else {
            long n = strtol(argv[i], NULL, 10);
            if (n >= 1 && n <= 20) { nInject = (int)n; haveCount = 1; }
            /* 60..1536 cannot be an inject count (that range is 1..20), so a
             * big bare number is unambiguously the rt payload size. */
            else if (n >= 60 && n <= 1536) { rtPayload = (int)n; }
        }
    }
    if (peekMode) {
        strcpy(TS98_LOG_BUF, "C:\\TS98\\PEEK");
        strncat(TS98_LOG_BUF, peekTag, 3);
        strncat(TS98_LOG_BUF, ".LOG", 4);
    }
    if (pullMode) {
        strcpy(TS98_LOG_BUF, "C:\\TS98\\PULL");
        strncat(TS98_LOG_BUF, peekTag, 3);
        strncat(TS98_LOG_BUF, ".LOG", 4);
    }
    if (rtMode) {
        strcpy(TS98_LOG_BUF, "C:\\TS98\\RT");
        strncat(TS98_LOG_BUF, peekTag, 3);
        strncat(TS98_LOG_BUF, ".LOG", 4);
    }
    if (arpMode) {
        strcpy(TS98_LOG_BUF, "C:\\TS98\\AP");
        strncat(TS98_LOG_BUF, peekTag, 3);
        strncat(TS98_LOG_BUF, ".LOG", 4);
    }
    if (rawMode) {
        strcpy(TS98_LOG_BUF, "C:\\TS98\\RW");
        strncat(TS98_LOG_BUF, peekTag, 3);
        strncat(TS98_LOG_BUF, ".LOG", 4);
    }
    foreign[0] = 10; foreign[1] = 99; foreign[2] = 0; foreign[3] = 99;

    Emit("=== ts98 frame sweep (Test H) ===\n");
    /* The probe's own identity, in the log, separate from the driver tag it
     * checks: SWP5's rt mode died on a 42-byte ARP frame, and the driver tag
     * was identical in both builds, so the log alone could not say which
     * probe produced it. Say which probe ran, every time. */
    Emit("probe     SWP10 2026-12-16  (TSH8: raw ARP routed through canned slot; RAWSTATS2)\n");
    Emit("device    %s\n", TS98_DEV);
    Emit("our-ip    %u.%u.%u.%u\n", ourIp[0], ourIp[1], ourIp[2], ourIp[3]);
    Emit("foreign   %u.%u.%u.%u  (nobody answers this one)\n",
         foreign[0], foreign[1], foreign[2], foreign[3]);
    Emit("injects   %d per variant, %d variants\n", nInject, NVARIANTS);
    Emit("capture   %s\n", useCapture ? "ON" : "OFF");
    Emit("\n");

    h = CreateFileA(TS98_DEV, GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        Emit("CreateFile FAILED GetLastError=%lu\n", GetLastError());
        Emit("\nVERDICT: control device unreachable. Driver-side.\n");
        return 1;
    }
    Emit("CreateFile                OK\n");

    if (DeviceIoControl(h, TS98_IOC_CONTROL, NULL, 0, NULL, 0, &bytes, NULL)) {
        Emit("control                 ACCEPTED  <-- UNEXPECTED\n");
        Emit("\nVERDICT: INVALID. An unknown IOCTL was accepted, so this is\n");
        Emit("not our dispatch table answering on this name.\n");
        CloseHandle(h);
        return 3;
    }
    Emit("control (must fail)       refused, GetLastError=%lu\n",
         GetLastError());

    if (!GetStats2(h, &start)) {
        Emit("\nVERDICT: INVALID. STATS2 refused, so this is not the Test H\n");
        Emit("driver - an older .sys is loaded. Reinstall before reading\n");
        Emit("anything else in this file.\n");
        CloseHandle(h);
        return 4;
    }
    if (start.BuildTag != TS98_BUILD_TAG) {
        Emit("build tag               %08lX  EXPECTED %08lX\n",
             start.BuildTag, TS98_BUILD_TAG);
        Emit("\nVERDICT: INVALID. The loaded driver is not the build this\n");
        Emit("probe was written against. The .sys in C:\\WINDOWS\\SYSTEM is\n");
        Emit("not the one that was staged.\n");
        CloseHandle(h);
        return 5;
    }
    Emit("build tag               %08lX  OK\n", start.BuildTag);
    QueryOurMac(h);
    Emit("\n");

    /*
     * Enable capture BEFORE the first stats read. Test I's run showed
     * FramesSent +14 against TxTotal 11 with zero capture misses: the start
     * STATS2 was taken while capture was still off, so sends in that window
     * moved the counter but not the ring. Enabling first makes the two
     * counters comparable from the first line of this log.
     */
    if (useCapture) {
        ULONG onEarly = 1;
        if (!DeviceIoControl(h, TS98_IOC_SET_CAPTURE, &onEarly, sizeof(onEarly),
                             NULL, 0, &bytes, NULL)) {
            Emit("SET_CAPTURE ON failed, GetLastError=%lu -- continuing\n",
                 GetLastError());
            Emit("without frame capture, so this run is counters only.\n");
            useCapture = 0;
        } else {
            Emit("capture                 enabled (before the first stats read)\n\n");
        }
    }

    /* ---------------- the driver's own state, before we touch it -------- */
    Emit("--- driver state at start ---\n");
    Emit("  PacketFilter        %08lX\n", start.PacketFilter);
    Emit("  FilterSetCount      %lu   (times a protocol SET the filter)\n",
         start.FilterSetCount);
    Emit("  MediaQueryCount     %lu   (times anything asked link state)\n",
         start.MediaQueryCount);
    Emit("  OidQueryCount       %lu\n", start.OidQueryCount);
    Emit("  OidSetCount         %lu\n", start.OidSetCount);
    Emit("  ReturnPacketCount   %lu   (packets protocols gave back)\n",
         start.ReturnPacketCount);
    Emit("  PacketPoolFails     %lu   (non-zero = pool draining)\n",
         start.PacketPoolFails);
    /*
     * NdisMediaStateConnected is ZERO in this DDK -- ntddndis.h:1541 lists it
     * FIRST in the enum, so Connected=0 and Disconnected=1. An earlier build
     * printed "0 = disconnected" here and that legend was backwards; it nearly
     * turned a correctly-connected adapter into a written-up "loose end".
     * Print the NAME, not a bare number, so the legend cannot drift again.
     */
    Emit("  MediaState          %lu (%s)\n", start.MediaState,
         start.MediaState == 0ul ? "CONNECTED -- NdisMediaStateConnected is 0"
                                 : "disconnected");
    Emit("  FramesSent          %lu   (since boot, before we did anything)\n",
         start.FramesSent);
    Emit("\n");
    Emit("  Note: this driver never consults PacketFilter when indicating, so\n");
    Emit("  no filter value can be what dropped our frames INSIDE the driver.\n");
    Emit("  It is read here as evidence of BINDING state, not as a suspect.\n");
    Emit("\n");

    /* ---------------- PEEK MODE: read and leave --------------------- */
    if (peekMode) {
        TS98_RING_DUMP ring;
        int   shown = 0;
        int   aRep = 0, aReq = 0, ipF = 0, ecR = 0;
        ULONG zero = 0;

        Emit("\nmode                    PEEK (this program injects NOTHING)\n");
        Emit("\n--- TX ring as it stands ---\n");
        memset(&ring, 0, sizeof(ring));
        if (!DeviceIoControl(h, TS98_IOC_READ_RING, NULL, 0, &ring,
                             sizeof(ring), &bytes, NULL)) {
            Emit("  READ_RING failed, GetLastError=%lu\n", GetLastError());
        } else {
            Emit("  ring entries returned: %lu   (TxTotal now %lu)\n",
                 ring.Entries, ring.Total);
            /* ShowNewFrames with lastSeq 0 prints every entry it holds, and
             * each carries its own monotonic Seq -- so diffing two peeks is a
             * matter of which Seq numbers are new, not of counting lines. */
            ShowNewFrames(h, &zero, &aRep, &ipF, &ecR, &aReq);
            shown = (int)ring.Entries;
        }
        Emit("\n--- what to look for ---\n");
        Emit("  Any frame whose Seq is NEW since the previous peek was sent by\n");
        Emit("  the stack on its own initiative. If it is an ARP REQUEST for\n");
        Emit("  the address we pinged, that is a PASS: the stack picked this\n");
        Emit("  adapter as the egress interface for locally originated traffic.\n");
        Emit("  FramesSent going up between peeks without a new ring entry is\n");
        Emit("  NOT a pass -- it would mean capture missed it, which is a\n");
        Emit("  question about this instrument, not about the stack.\n");
        Emit("\n  entries in ring        %d\n", shown);
        Emit("  verdict                PEEK ONLY. Compare against the other peek.\n");
        CloseHandle(h);
        return 0;
    }

    /* ---------------- PULL MODE: the phase-2 verdict ------------------ */
    if (pullMode) {
        TS98_FRAME_OUT f;
        TS98_TX_ENTRY  e;                 /* to reuse DecodeFrame unchanged */
        TS98_STATS2    fin;
        ULONG  bytes = 0;
        ULONG  got = 0, empties = 0, trunc = 0, fails = 0;
        ULONG  maxgap = 0, totgap = 0, seqprev = 0, outoforder = 0, dupseq = 0;
        ULONG  firstArpSeq = 0, firstIpSeq = 0;
        int    nArp = 0, nIp = 0;
        int    spawn1 = 0, spawn2 = 0, spawn3 = 0;
        DWORD  t0, now;
        DWORD  deadline = (DWORD)(haveCount ? nInject : 20) * 1000ul;

        Emit("\nmode                    PULL (phase 2: frames OUT of the driver)\n");
        Emit("  window                 %lu ms\n", (unsigned long)deadline);
        Emit("  this program injects NOTHING. It spawns its own traffic:\n");
        Emit("    t= 2s  ping 10.99.0.2                 no ARP entry yet, so\n");
        Emit("                                        the stack must ARP, so\n");
        Emit("                                        expect ARP REQUEST frames\n");
        Emit("    t=10s  arp -s 10.99.0.2 02-aa-bb-cc-dd-ee\n");
        Emit("    t=12s  ping 10.99.0.2                 resolved now -> expect\n");
        Emit("                                        one IPv4 echo REQUEST per\n");
        Emit("                                        echo, dst 02-AA-BB-CC-DD-EE\n");
        Emit("\n--- frames read out of the delivery ring, in delivery order ---\n");

        t0 = GetTickCount();
        for (;;) {
            now = GetTickCount();
            if ((now - t0) >= deadline) {
                break;
            }

            if (!spawn1 && (now - t0) >= 2000ul) {
                spawn1 = 1;
                Emit("  [%5lu ms] spawn ping (unresolved next hop): %d\n",
                     (unsigned long)(now - t0),
                     (int)Ts98Spawn("ping 10.99.0.2"));
            }
            if (!spawn2 && (now - t0) >= 10000ul) {
                spawn2 = 1;
                Emit("  [%5lu ms] spawn arp -s (static entry): %d\n",
                     (unsigned long)(now - t0),
                     (int)Ts98Spawn("arp -s 10.99.0.2 02-aa-bb-cc-dd-ee"));
            }
            if (!spawn3 && (now - t0) >= 12000ul) {
                spawn3 = 1;
                Emit("  [%5lu ms] spawn ping (resolved next hop): %d\n",
                     (unsigned long)(now - t0),
                     (int)Ts98Spawn("ping 10.99.0.2"));
            }

            memset(&f, 0, sizeof(f));
            if (!DeviceIoControl(h, TS98_IOC_READ_FRAME, NULL, 0, &f,
                                 sizeof(f), &bytes, NULL)) {
                Emit("  READ_FRAME FAILED GetLastError=%lu -- the read path is\n",
                     GetLastError());
                Emit("  not usable; nothing below this line is evidence.\n");
                fails++;
                break;
            }
            if (f.Gap > maxgap) maxgap = f.Gap;
            totgap += f.Gap;

            if (f.Seq == 0) {
                empties++;
                Sleep(10);
                continue;
            }

            got++;
            if (f.Truncated) trunc++;
            if (seqprev) {
                if (f.Seq == seqprev) dupseq++;
                else if (f.Seq < seqprev) outoforder++;
            }
            seqprev = f.Seq;

            Emit("  [%5lu ms] seq %lu len %lu gap %lu drop %lu%s\n",
                 (unsigned long)(now - t0),
                 (unsigned long)f.Seq, (unsigned long)f.Len,
                 (unsigned long)f.Gap, (unsigned long)f.Drops,
                 f.Truncated ? " TRUNCATED" : "");

            /* DecodeFrame takes the diagnostic entry shape; feed it the head
             * of the full frame so the same decoder that produced Tests H/J/K
             * is the one reading this run. */
            memset(&e, 0, sizeof(e));
            e.Seq = f.Seq;
            e.Len = (f.Len > (ULONG)TS98_TX_SNAP)
                        ? (ULONG)TS98_TX_SNAP : f.Len;
            memcpy(e.Bytes, f.Data, e.Len);
            DecodeFrame(&e);

            if (e.Len >= 35) {
                /* 14 eth + 20 ip -> IPv4; the decoder already printed what it
                 * is. Count the two shapes we expect to see. */
                if (f.Data[12] == 0x08 && f.Data[13] == 0x00) {
                    nIp++;
                    if (!firstIpSeq) firstIpSeq = f.Seq;
                }
            } else if (e.Len >= 42 && f.Data[12] == 0x08 && f.Data[13] == 0x06) {
                nArp++;
                if (!firstArpSeq) firstArpSeq = f.Seq;
            }
            Sleep(1);
        }

        Emit("\n--- the delivery ring's own numbers, straight from the driver ---\n");
        memset(&fin, 0, sizeof(fin));
        if (GetStats2(h, &fin)) {
            Emit("  TxTotal (stack sent)  %lu\n", (unsigned long)fin.TxTotal);
            Emit("  TxqDelivered          %lu\n", (unsigned long)fin.TxqDelivered);
            Emit("  TxqDrops              %lu   (overwritten before delivery)\n",
                 (unsigned long)fin.TxqDrops);
            Emit("  TxqFails              %lu\n", (unsigned long)fin.TxqFails);
            Emit("  TxqDepth              %lu\n", (unsigned long)fin.TxqDepth);
            Emit("  SendCaptureCount      %lu\n", (unsigned long)fin.SendCaptureCount);
            Emit("  SendCaptureMisses     %lu\n", (unsigned long)fin.SendCaptureMisses);
            if (fin.TxqDrops != 0 || totgap != 0) {
                Emit("\n  SOMETHING WAS LOST. Drops=%lu, Gap reported=%lu (max %lu).\n",
                     (unsigned long)fin.TxqDrops, (unsigned long)totgap,
                     (unsigned long)maxgap);
                Emit("  A frame that never arrived is NOT evidence about the peer.\n");
            }
        } else {
            Emit("  STATS2 refused -- no driver-side numbers for this run.\n");
        }

        Emit("\n--- verdict ---\n");
        Emit("  frames delivered        %lu\n", (unsigned long)got);
        Emit("  empty polls             %lu   (normal: the ring is polled)\n",
             (unsigned long)empties);
        Emit("  ARP frames              %lu   (first seq %lu)\n",
             (unsigned long)nArp, (unsigned long)firstArpSeq);
        Emit("  IPv4 frames             %lu   (first seq %lu)\n",
             (unsigned long)nIp, (unsigned long)firstIpSeq);
        Emit("  out of order            %lu   (must be 0)\n",
             (unsigned long)outoforder);
        Emit("  duplicate Seq           %lu   (must be 0)\n",
             (unsigned long)dupseq);
        Emit("  truncated               %lu\n", (unsigned long)trunc);

        if (fails) {
            Emit("\n  VERDICT: INVALID -- READ_FRAME itself failed.\n");
        } else if (got == 0) {
            Emit("\n  VERDICT: NO FRAMES DELIVERED. Before blaming the stack, read\n");
            Emit("  the spawns above: if they returned 0 the traffic never ran and\n");
            Emit("  this window proves nothing about the read path.\n");
        } else if (outoforder || dupseq) {
            Emit("\n  VERDICT: FAIL -- the ring delivered frames out of order or\n");
            Emit("  twice. That is the cursor, not the stack.\n");
        } else if (totgap || fin.TxqDrops) {
            Emit("\n  VERDICT: DELIVERED WITH LOSSES. The read path works; the ring\n");
            Emit("  or the poll rate is too small for this load. Both are known\n");
            Emit("  and counted, which is what they are for.\n");
        } else {
            Emit("\n  VERDICT: PASS. A user process pulled every frame the stack\n");
            Emit("  sent, complete and in order, with nothing lost. That is the\n");
            Emit("  read side of a tun.Device.\n");
        }
        CloseHandle(h);
        return 0;
    }

    /* ==================================================================
     * SWP7 -- THE TWO ISOLATION MODES.
     *
     * Why they exist. SWP6's first round-trip run (RT2.LOG) stopped dead at
     * its very first inject: the log's last line is "raw stats before ... 0
     * 0 0 0" and the guest answered "SWP6 caused an invalid page fault in
     * module KERNEL32.DLL at 0167:bffa9332, EAX=00000000". Nothing after the
     * INJECT_RAW call executed. That one fact does not separate three very
     * different stories, and they need three different fixes:
     *
     *   (a) the ioctl itself faulted on the way in;
     *   (b) the driver queued the frame and the receive DPC faulted while
     *       indicating it -- the first time that DPC branch has ever run;
     *   (c) the indication succeeded and the fault is downstream, inside
     *       98's own ARP / IP input.
     *
     * The driver's raw counters live in the ADAPTER block and outlive a
     * user-mode crash, so a second process can read what the crashed one
     * actually managed to do:
     *
     *   injected 0, rejected 0   -> the ioctl never reached the queue
     *   injected 1, indicated 0  -> queued; the DPC never pushed it up
     *   injected 1, indicated 1  -> we handed it to the stack; the fault is
     *                              below us, in 98's input path
     *
     * `arp` injects the ARP reply and NOTHING else, so a crash there is
     * about a 60-byte ARP frame and not about the 1042-byte echo frame.
     * `raw` injects nothing at all; it only reads. Run `raw` after a crash.
     * ================================================================== */
    if (rawMode) {
        TS98_RAW_STATS2 rs2;

        Emit("\nmode                    RAW COUNTERS ONLY (injects nothing)\n");
        memset(&rs2, 0, sizeof(rs2));
        bytes = 0;
        if (DeviceIoControl(h, TS98_IOC_RAWSTATS2, NULL, 0, &rs2, sizeof(rs2),
                            &bytes, NULL)) {
            Emit("  injected                 %lu\n", (unsigned long)rs2.RawInjected);
            Emit("  indicated                %lu\n", (unsigned long)rs2.RawIndicated);
            Emit("  busy                     %lu\n", (unsigned long)rs2.RawBusy);
            Emit("  rejected                 %lu\n", (unsigned long)rs2.RawRejected);
            Emit("  last frame length        %lu\n", (unsigned long)rs2.RawLastLen);
            Emit("  longest frame accepted   %lu\n", (unsigned long)rs2.RawMaxLen);
            Emit("  indicated minus injected %ld\n",
                 (long)rs2.RawIndicated - (long)rs2.RawInjected);
            /* TSH8 additions */
            Emit("  arp routed (canned)      %lu\n", (unsigned long)rs2.ArpRouted);
            Emit("  arp rejected (len != 60) %lu\n", (unsigned long)rs2.ArpRejected);
            Emit("  arp busy (no free slot)  %lu\n", (unsigned long)rs2.ArpBusy);
            Emit("  buffer len after adjust  %lu  (1536 = adjust is a no-op\n",
                 (unsigned long)rs2.RawAdjustedObserved);
            Emit("                               on 9x; 60 = adjust works)\n");
        } else {
            Emit("  RAWSTATS2 failed, GetLastError=%lu\n", GetLastError());
            Emit("  (A pre-TSH8 driver has no RAWSTATS2 -- the tag check above\n");
            Emit("   should already have stopped the run if that is what happened.)\n");
        }
        Emit("\n  These are the driver's counters since it loaded, not this\n");
        Emit("  process's. They survive a user-mode crash, which is the whole\n");
        Emit("  point of running this after something else died.\n");
        CloseHandle(h);
        return 0;
    }

    if (arpMode) {
        TS98_INJECT_RAW rq;
        TS98_RAW_STATS  rs;
        unsigned char   peer[4];
        ULONG           queuedByte = 0, qb = 0;

        peer[0] = 10; peer[1] = 99; peer[2] = 0; peer[3] = 2;

        Emit("\nmode                    ARP ONLY (one 60-byte frame, then read)\n");
        Emit("  peer                   10.99.0.2 / 02-54-39-38-00-02\n");

        memset(&rq, 0, sizeof(rq));
        rq.Len = (ULONG)BuildArpReply(rq.Data, peer, ourIp);
        rq.Id  = 0x41520001ul;
        Emit("  ARP reply frame        %lu bytes\n", (unsigned long)rq.Len);
        Emit("  ioctl input length     %lu bytes\n",
             (unsigned long)(sizeof(ULONG) * 2 + rq.Len));
        Emit("  calling INJECT_RAW ...\n");

        bytes = 0;
        if (!DeviceIoControl(h, TS98_IOC_INJECT_RAW, &rq,
                             (DWORD)(sizeof(ULONG) * 2 + rq.Len),
                             &queuedByte, sizeof(queuedByte), &qb, NULL)) {
            Emit("  INJECT_RAW FAILED, GetLastError=%lu\n", GetLastError());
        } else {
            Emit("  INJECT_RAW returned OK, queued=%lu\n", (unsigned long)queuedByte);
        }

        Emit("  --- raw stats read straight after the inject ---\n");
        memset(&rs, 0, sizeof(rs));
        bytes = 0;
        if (DeviceIoControl(h, TS98_IOC_RAWSTATS, NULL, 0, &rs, sizeof(rs),
                            &bytes, NULL)) {
            Emit("  injected                 %lu\n", (unsigned long)rs.RawInjected);
            Emit("  indicated                %lu\n", (unsigned long)rs.RawIndicated);
            Emit("  busy                     %lu\n", (unsigned long)rs.RawBusy);
            Emit("  rejected                 %lu\n", (unsigned long)rs.RawRejected);
            Emit("  last frame length        %lu\n", (unsigned long)rs.RawLastLen);
        } else {
            Emit("  RAWSTATS failed, GetLastError=%lu\n", GetLastError());
        }
        Emit("\n  If this run DIES after printing \"calling INJECT_RAW\" and a\n");
        Emit("  later `raw` run shows injected=1, the fault is in the receive\n");
        Emit("  DPC or below it -- not in the ioctl on the way in.\n");
        CloseHandle(h);
        return 0;
    }

    /* ==================================================================
     * TSH5 -- THE ROUND TRIP, ON ONE MACHINE.
     *
     * Inject a complete, realistically sized frame from user mode, let the
     * stack do what it does with it, and read the answer back out of the
     * delivery ring. If a ~1 KB inbound frame produces the matching reply,
     * the driver carries real traffic in both directions and everything
     * that is left is the client: addresses, ARP on the peers' behalf,
     * routes, and the tunnel. If it does not, the gap is here where we can
     * see it -- not in front of a second node and a game that cannot start.
     * ================================================================== */
    if (rtMode) {
        TS98_INJECT_RAW rq;
        TS98_RAW_STATS  rs0, rs1;
        unsigned char   peer[4];
        int frameLen;
        int sawReply = 0, sawArpReq = 0, arpSawReply = 0, arpSawArp = 0;
        /* ULONG because RtDrain takes ULONG* -- passing &int here would be a
         * type error, and on a 32-bit target it would silently write 4 bytes
         * into a 4-byte slot and look fine while being wrong. */
        ULONG g1 = 0, e1 = 0, g2 = 0, e2 = 0;
        ULONG replyLen = 0, bytes = 0;
        ULONG rtQueued = 0;
        TS98_RAW_STATS rsMid;

        peer[0] = 10; peer[1] = 99; peer[2] = 0; peer[3] = 2;
        frameLen = 14 + 20 + 8 + rtPayload;

        Emit("\nmode                    ROUND TRIP (TSH5: full frame IN, reply OUT)\n");
        Emit("  peer                   10.99.0.2 / 02-54-39-38-00-02\n");
        Emit("  payload                %d bytes\n", rtPayload);
        Emit("  injected frame         %d bytes total\n", frameLen);
        Emit("  expected reply         %d bytes, ICMP type=0 to 10.99.0.2\n", frameLen);
        Emit("\n  This program injects REAL FRAMES at a REAL size. Everything\n");
        Emit("  before TSH5 could only inject a 60-byte canned frame, so\n");
        Emit("  \"receive works\" had only ever been shown for frames no peer\n");
        Emit("  would ever send.\n\n");

        memset(&rs0, 0, sizeof(rs0));
        if (DeviceIoControl(h, TS98_IOC_RAWSTATS, NULL, 0, &rs0, sizeof(rs0),
                            &bytes, NULL)) {
            Emit("  raw stats before         injected %lu indicated %lu busy %lu rejected %lu\n",
                 (unsigned long)rs0.RawInjected, (unsigned long)rs0.RawIndicated,
                 (unsigned long)rs0.RawBusy, (unsigned long)rs0.RawRejected);
        } else {
            Emit("  RAWSTATS refused, GetLastError=%lu.\n", GetLastError());
            Emit("  A TSH4 driver has no RAWSTATS -- if this is TSH4, the\n");
            Emit("  tag check above would already have stopped the run.\n");
        }

        /* ---- step 1: give the stack a MAC for the peer ---- */
        /*
         * THE OUTPUT ARGUMENTS ARE NOT OPTIONAL HERE. SWP6 passed
         * (NULL, 0, NULL, NULL) -- no output buffer and no lpBytesReturned --
         * and the guest answered "SWP6 caused an invalid page fault in module
         * KERNEL32.DLL at 0167:bffa9332, EAX=00000000" with nothing after the
         * call ever running. SWP7's `arp` mode makes the SAME call with real
         * pointers and returns "queued=1, injected 1, indicated 1" cleanly.
         * Same guest, same driver, same 60-byte frame, same input length: the
         * only difference is these four arguments. On a SYNCHRONOUS handle
         * kernel32's DeviceIoControl writes through lpBytesReturned, so NULL
         * there is a null-pointer write inside kernel32 -- which is exactly
         * what the fault reported (module KERNEL32.DLL, EAX=0).
         *
         * The proven Inject() helper in this same file has always passed real
         * pointers, with a comment saying an earlier draft that passed
         * NULL/0 "could never see it at all". The lesson was already written
         * down here and the new rt code ignored it.
         */
        Emit("  ARP method               %s\n",
             rtArpCanned ? "CANNED INJECT_V2 mode 12 (the Test I path)"
                         : (rtArpBcast ? "RAW, broadcast L2 destination"
                                       : "RAW, unicast to our MAC"));

        memset(&rq, 0, sizeof(rq));
        rtQueued = 0;
        bytes    = 0;
        if (rtArpCanned) {
            /*
             * The known-good ARP injection. Test I used this and the stack
             * then emitted IPv4 frames with zero ARP requests, which is what
             * "the cache got populated" means in practice. If THIS variant
             * closes the round trip while the raw ones do not, the raw echo
             * frame is fine and the fault is specific to how the raw ARP
             * frame is delivered -- most likely its length: the raw path
             * resizes one persistent 1536-byte buffer per indication with
             * NdisAdjustBufferLength, and if that call does nothing on 98,
             * every raw frame is indicated as 1536 bytes. IP input can live
             * with that (it trusts the IP total-length field, and 1536 >=
             * 1042), ARP is under no obligation to. That single hypothesis
             * explains both halves of the SWP8 result.
             */
            if (!Inject(h, (ULONG)TS98_MODE_ARP_REPLY, ourIp, peer, 0x43410001ul,
                        &rtQueued)) {
                Emit("\n  canned INJECT_V2 ARP REPLY FAILED, GetLastError=%lu\n",
                     GetLastError());
                Emit("  Nothing after this line is evidence.\n");
                CloseHandle(h);
                return 1;
            }
            rq.Len = 0;   /* not a raw inject; the raw counters will not move */
            Emit("\n  injected ARP REPLY (canned) queued=%lu\n",
                 (unsigned long)rtQueued);
        } else {
            rq.Len = (ULONG)BuildArpReplyDst(rq.Data, peer, ourIp, rtArpBcast);
            rq.Id  = 0x52540001ul;
            if (!DeviceIoControl(h, TS98_IOC_INJECT_RAW, &rq,
                                 (DWORD)(sizeof(ULONG) * 2 + rq.Len),
                                 &rtQueued, sizeof(rtQueued), &bytes, NULL)) {
                Emit("\n  INJECT_RAW (ARP reply) FAILED GetLastError=%lu\n", GetLastError());
                Emit("  Nothing after this line is evidence.\n");
                CloseHandle(h);
                return 1;
            }
            Emit("  queued flag              %lu (1 = the driver took it)\n",
                 (unsigned long)rtQueued);
        }
        if (rq.Len) {
            Emit("  injected ARP REPLY       %lu bytes, accepted\n",
                 (unsigned long)rq.Len);
        }
        Sleep(500);
        if (RtDrain(h, 800, peer, &arpSawReply, &replyLen, &arpSawArp,
                    &g1, &e1) < 0) {
            CloseHandle(h);
            return 1;
        }
        Emit("  after ARP reply          %lu frame(s) out of the stack, %lu empty poll(s)\n",
             (unsigned long)g1, (unsigned long)e1);
        Emit("  (unsolicited ARP reply saw frames=%d, arp-requests-out=%d)\n",
             arpSawReply, arpSawArp);
        Emit("  (an unsolicited ARP reply should produce NO frames; a frame\n");
        Emit("   here means the stack answered something, which is fine but\n");
        Emit("   is not what we are measuring)\n");

        /* ---- step 2: the echo request, at full size ---- */
        memset(&rq, 0, sizeof(rq));
        rq.Len = (ULONG)BuildEchoRequest(rq.Data, peer, ourIp, rtPayload);
        rq.Id  = 0x52540002ul;
        bytes  = 0;
        if ((int)rq.Len != frameLen) {
            Emit("\n  BUILDER DISAGREED: built %lu, expected %d. Aborting.\n",
                 (unsigned long)rq.Len, frameLen);
            CloseHandle(h);
            return 1;
        }
        bytes = 0;
        rtQueued = 0;
        if (!DeviceIoControl(h, TS98_IOC_INJECT_RAW, &rq,
                             (DWORD)(sizeof(ULONG) * 2 + rq.Len),
                             &rtQueued, sizeof(rtQueued), &bytes, NULL)) {
            Emit("\n  INJECT_RAW (echo request) FAILED GetLastError=%lu\n", GetLastError());
            CloseHandle(h);
            return 1;
        }
        Emit("\n  injected ECHO REQUEST    %lu bytes, accepted, queued=%lu\n",
             (unsigned long)rq.Len, (unsigned long)rtQueued);

        /* Read the raw counters BEFORE waiting for the reply. If the echo
         * frame itself is what kills us, this is the last thing in the log,
         * and it says whether the frame was queued, indicated, or neither --
         * which is the whole difference between "our DPC broke", "the stack
         * broke on a 1042-byte frame" and "the ioctl never got there". */
        memset(&rsMid, 0, sizeof(rsMid));
        bytes = 0;
        if (DeviceIoControl(h, TS98_IOC_RAWSTATS, NULL, 0, &rsMid, sizeof(rsMid),
                            &bytes, NULL)) {
            Emit("  raw stats right after  injected %lu indicated %lu busy %lu rejected %lu\n",
                 (unsigned long)rsMid.RawInjected, (unsigned long)rsMid.RawIndicated,
                 (unsigned long)rsMid.RawBusy, (unsigned long)rsMid.RawRejected);
        }
        Emit("--- reading the reply, 8 s ---\n");
        if (RtDrain(h, 8000, peer, &sawReply, &replyLen, &sawArpReq,
                    &g2, &e2) < 0) {
            CloseHandle(h);
            return 1;
        }

        memset(&rs1, 0, sizeof(rs1));
        bytes = 0;
        if (DeviceIoControl(h, TS98_IOC_RAWSTATS, NULL, 0, &rs1, sizeof(rs1),
                            &bytes, NULL)) {
            Emit("\n  raw stats after          injected %lu indicated %lu busy %lu rejected %lu\n",
                 (unsigned long)rs1.RawInjected, (unsigned long)rs1.RawIndicated,
                 (unsigned long)rs1.RawBusy, (unsigned long)rs1.RawRejected);
            Emit("  longest frame accepted   %lu bytes\n", (unsigned long)rs1.RawMaxLen);
            Emit("  indicated minus injected %ld   (0 = every raw frame went up)\n",
                 (long)rs1.RawIndicated - (long)rs1.RawInjected);
        }

        /*
         * TSH8: the RAWSTATS2 read. ArpRouted tells us the ARP reply took
         * the canned path (on a TSH8 driver the routing is unconditional),
         * ArpBusy/ArpRejected say whether the canned queue could take it,
         * and RawAdjustedObserved is the measurement that retires or
         * confirms the NdisAdjustBufferLength-is-a-no-op hypothesis
         * regardless of which way the verdict goes.
         */
        {
            TS98_RAW_STATS2 rs2;
            memset(&rs2, 0, sizeof(rs2));
            bytes = 0;
            if (DeviceIoControl(h, TS98_IOC_RAWSTATS2, NULL, 0, &rs2, sizeof(rs2),
                                &bytes, NULL)) {
                Emit("  rawstats2              arp-routed %lu arp-rejected %lu arp-busy %lu\n",
                     (unsigned long)rs2.ArpRouted, (unsigned long)rs2.ArpRejected,
                     (unsigned long)rs2.ArpBusy);
                Emit("  buffer len after adjust %lu   (1536 = NdisAdjustBufferLength\n",
                     (unsigned long)rs2.RawAdjustedObserved);
                Emit("                           is a no-op on 9x; 60 = it works)\n");
            } else {
                Emit("  RAWSTATS2 failed, GetLastError=%lu\n", GetLastError());
            }
        }

        Emit("\n--- verdict ---\n");
        Emit("  frames out of stack     %lu (after ARP reply) + %lu (after echo)\n",
             (unsigned long)g1, (unsigned long)g2);
        Emit("  empty polls             %lu\n", (unsigned long)(e1 + e2));
        Emit("  stack had to ARP        %s   (yes = the ARP reply did not take)\n",
             sawArpReq ? "YES" : "no");
        Emit("  echo REPLY seen         %s\n", sawReply ? "YES" : "no");
        if (sawReply) {
            Emit("  reply length            %lu (injected %d)\n",
                 (unsigned long)replyLen, frameLen);
        }

        if (sawReply && replyLen == (ULONG)frameLen) {
            Emit("\n  VERDICT: ROUND TRIP CLOSED at %d bytes. A frame of real\n", frameLen);
            Emit("  size came IN from user mode, the stack answered it, and the\n");
            Emit("  answer came back OUT to user mode, complete. The driver\n");
            Emit("  carries traffic. What is left is the client, not the pipe.\n");
        } else if (sawReply) {
            Emit("\n  VERDICT: ROUND TRIP PARTIAL. A reply came back but at a\n");
            Emit("  different length (%lu vs %d). Something in between resized\n",
                 (unsigned long)replyLen, frameLen);
            Emit("  the payload -- read the frames above before believing\n");
            Emit("  anything else about this run.\n");
        } else if ((g1 + g2) > 0ul) {
            Emit("\n  VERDICT: FRAMES OUT, NO REPLY. The stack produced output\n");
            Emit("  but not an echo reply to the peer. Read what did come out.\n");
        } else {
            Emit("\n  VERDICT: NOTHING BACK. Either the inbound frame died in\n");
            Emit("  the stack, or it never got indicated. The raw counters\n");
            Emit("  above separate those two: injected==indicated means we\n");
            Emit("  handed it up and the stack dropped it; indicated<injected\n");
            Emit("  means our DPC never pushed it.\n");
        }
        CloseHandle(h);
        return 0;
    }

    /* ---------------- the OID trace -------------------------------- */
    memset(&oids, 0, sizeof(oids));
    if (DeviceIoControl(h, TS98_IOC_READ_OIDLOG, NULL, 0, &oids, sizeof(oids),
                        &bytes, NULL)) {
        Emit("--- OID trace: %lu operations, last %lu shown ---\n",
             oids.Total, oids.Entries);
        for (i = 0; i < (int)oids.Entries; i++) {
            const char *nm = OidName(oids.E[i].Oid);
            Emit("  %s %-26s oid=%08lX len=%lu\n",
                 oids.E[i].Dir ? "SET  " : "QUERY",
                 (nm != NULL) ? nm : "(other)",
                 oids.E[i].Oid, oids.E[i].Len);
        }
        Emit("\n");
        Emit("  Read it for presence, not order: does TCP/IP's set of queries\n");
        Emit("  look like a bound protocol polling this adapter, or is the\n");
        Emit("  whole trace ARP and NDIS setup?\n");
    } else {
        Emit("READ_OIDLOG failed, GetLastError=%lu\n", GetLastError());
    }
    Emit("\n");

    /* capture was already enabled above, before the first stats read. */

    /* ---------------- idle baseline -------------------------------- */
    Emit("--- idle baseline: %d s, no injects ---\n", longIdle);
    if (!GetStats2(h, &before)) { CloseHandle(h); return 6; }
    baseSent = (long)before.FramesSent;
    Emit("  T0  sent=%ld  indicated=%lu\n", baseSent, before.FramesIndicated);
    Sleep((DWORD)longIdle * 1000ul);
    if (!GetStats2(h, &after)) { CloseHandle(h); return 6; }
    idleSent = (long)after.FramesSent - baseSent;
    Emit("  T1  sent=%ld  idle drift = %+ld   <-- every delta is judged\n",
         (long)after.FramesSent, idleSent);
    Emit("      against this\n\n");
    lastSeq = after.TxTotal;

    /* ---------------- the sweep ------------------------------------ */
    Emit("--- sweep ---\n");
    for (v = 0; v < NVARIANTS; v++) {
        long preSent, postSent, delta;

        PeerFor(v, peer);
        Emit("\n[%02d] %s\n", v, Variants[v].name);
        Emit("     hypothesis: %s\n", Variants[v].hypothesis);
        Emit("     mode=%lu peer=%u.%u.%u.%u expect=%s\n",
             Variants[v].mode, peer[0], peer[1], peer[2], peer[3],
             Variants[v].expect == EXPECT_YES ? "REPLY" :
             Variants[v].expect == EXPECT_NO  ? "SILENCE" :
             Variants[v].expect == EXPECT_INFO ? "informational" : "?");

        if (!GetStats2(h, &before)) break;
        preSent = (long)before.FramesSent;

        {   /* per-variant: inject, settle, read back */
            int   vQueued = 0, vRefused = 0, vArpReplies = 0, vIpFrames = 0;
            int   vEchoReplies = 0;

            for (i = 0; i < nInject; i++) {
                int ok;
                if (Variants[v].foreignDst) {
                    ok = Inject(h, Variants[v].mode, foreign, peer,
                                idSeq++, &queued);
                } else {
                    ok = Inject(h, Variants[v].mode, ourIp, peer,
                                idSeq++, &queued);
                }
                if (ok && queued == 1) {
                    vQueued++;
                } else if (ok) {
                    /* accepted by the IOCTL but NOT enqueued: no free slot or
                     * no adapter. Counting it separately is the difference
                     * between "the stack ignored us" and "we never sent it". */
                    vRefused++;
                } else {
                    vRefused++;
                }
                Sleep(120);
            }
            queuedCount += (ULONG)vQueued;
            failCount   += (ULONG)vRefused;

            Sleep(1500);
            if (!GetStats2(h, &after)) break;
            postSent = (long)after.FramesSent;
            delta    = postSent - preSent;

            Emit("     RESULT sent %+ld over %d injects (indicated %lu -> %lu)\n",
                 delta, nInject, before.FramesIndicated, after.FramesIndicated);
            Emit("     enqueued %d, not-enqueued/refused %d  "
                 "capture %lu->%lu (misses %lu)\n",
                 vQueued, vRefused,
                 before.SendCaptureCount, after.SendCaptureCount,
                 after.SendCaptureMisses);
            if (vRefused > 0) {
                Emit("     !! %d inject(s) never reached the queue. Anything "
                     "silent here is\n     !! our queue/pool, not the stack. "
                     "PacketPoolFails=%lu\n",
                     vRefused, after.PacketPoolFails);
            }
            if (useCapture) {
                ShowNewFrames(h, &lastSeq, &vArpReplies, &vIpFrames,
                              &vEchoReplies, &discardArpRep);
            }
            if (vEchoReplies > 0) {
                Emit("     >>> %d ICMP ECHO REPLY frame(s) out of the stack "
                     "-- full RX/IP/TX path\n", vEchoReplies);
                echoTotal += vEchoReplies;
            }

            if (v == 0) {
                controlDelta      = (delta > idleSent) ? 1 : 0;
                controlArpReplies = vArpReplies;
                controlIpFrames   = vIpFrames;
            }
        }
        if (Variants[v].expect == EXPECT_NO && delta > idleSent) {
            Emit("     *** NEGATIVE CONTROL ANSWERED ***\n");
            badNegatives++;
        }
        if (Variants[v].expect == EXPECT_UNKNOWN) {
            ipTested++;
            if (delta > idleSent) ipAnswered++;
        }
    }

    /* ---------------- verdict -------------------------------------- */
    Emit("\n--- gates ---\n");
    if (controlDelta != 1) {
        Emit("GATE 1 FAILED: the ARP control got no reply. The adapter is not\n");
        Emit("answering ARP any more, so this run measured nothing. Check\n");
        Emit("ipconfig for %u.%u.%u.%u and re-check the install before\n",
             ourIp[0], ourIp[1], ourIp[2], ourIp[3]);
        Emit("believing a single number above.\n");
        Emit("\nVERDICT: INVALID RUN.\n");
        CloseHandle(h);
        return 7;
    }
    Emit("GATE 1 OK: ARP control answered. The path is live and the\n");
    Emit("         instruments work.\n");
    if (useCapture) {
        Emit("         frame-level evidence for the control: %d ARP reply, "
             "%d IPv4 frame(s).\n", controlArpReplies, controlIpFrames);
        if (controlArpReplies == 0) {
            Emit("         NOTE: the counter moved but no ARP REPLY was in the "
                 "ring. Either\n         the reply went out before capture was "
                 "armed or the ring rolled\n         (24 entries). Read the "
                 "counter, not this note, as the gate.\n");
        }
    } else {
        Emit("         capture was OFF, so every gate here rests on the "
             "FramesSent counter\n         alone; no frame bytes were read "
             "back this run.\n");
    }

    if (badNegatives > 0) {
        /*
         * GATE 2 IS A WARNING NOW, NOT AN ABORT. Measured 2026-12-10: this gate
         * aborted a run over one control (TTL 0) whose PREMISE was wrong, and it
         * aborted it BEFORE the resolved-ARP round trip -- the only test in that
         * build asking a new question. A validity check that can cancel the
         * experiment it is guarding is the wrong shape, and the cost is a whole
         * guest cycle. So: shout, name which control tripped, and keep going.
         * The frame-level decode is what actually decides whether the counter is
         * lying, and it tells an ARP request apart from an IPv4 reply instead of
         * counting any transmitted frame.
         *
         * The two genuinely hard controls -- corrupt IP checksum, corrupt ICMP
         * checksum -- both held in that run.
         */
        Emit("GATE 2 WARNING: %d control(s) marked SILENCE got a reply.\n",
             badNegatives);
        Emit("Read WHICH one above before trusting or distrusting this run. A\n");
        Emit("checksum control that answers really does void every positive\n");
        Emit("number here; a control whose premise was wrong does not. The run\n");
        Emit("CONTINUES either way -- see the comment at this gate.\n");
    }
    if (badNegatives == 0) {
        Emit("GATE 2 OK: every control marked SILENCE stayed silent. The\n");
        Emit("         counter is counting replies and nothing else.\n");
    }

    /* ---------------- the round trip, with ARP resolved --------------- */
    /*
     * Test H's one positive (mode 2) produced an ARP REQUEST, not an echo
     * reply: the stack accepted the echo, decided to answer it, and then had
     * no MAC for the peer, so what came out was address resolution. Nothing
     * can ever put an IPv4 frame on the wire until that ARP entry exists --
     * and creating it is exactly what a tunnel client has to do in production
     * anyway, by answering ARP for the peer addresses it represents.
     *
     * So: inject the ARP REPLY that resolves the peer to the peer MAC, then
     * inject the echo, then look for an ICMP type 0 ECHO REPLY in the ring.
     * This is the first test in the project that asks the stack to BUILD a
     * complete IPv4 frame rather than to move a counter.
     */
    {
        unsigned char rtPeer[4];
        int  rtQueued = 0, rtRefused = 0;
        long rtPre, rtPost;

        rtPeer[0] = ourIp[0]; rtPeer[1] = ourIp[1];
        rtPeer[2] = ourIp[2]; rtPeer[3] = 60;

        Emit("\n--- resolved-ARP round trip (peer %u.%u.%u.%u) ---\n",
             rtPeer[0], rtPeer[1], rtPeer[2], rtPeer[3]);
        Emit("  step 1: inject an ARP REPLY saying the peer is at the peer MAC\n");
        Emit("          so the stack has somewhere to send the echo reply\n");

        if (!GetStats2(h, &before)) {
            Emit("  STATS2 failed; skipping the round trip.\n");
        } else {
            rtPre = (long)before.FramesSent;
            lastSeq = before.TxTotal;

            for (i = 0; i < 2; i++) {
                if (Inject(h, TS98_MODE_ARP_REPLY, ourIp, rtPeer, idSeq++,
                           &queued) && queued == 1) {
                    rtQueued++;
                } else {
                    rtRefused++;
                }
                Sleep(150);
            }
            Sleep(1500);
            if (useCapture) {
                ShowNewFrames(h, &lastSeq, &rtArpRep, &rtIp, &rtEcho,
                              &rtArpReq);
            }

            Emit("  step 2: inject ICMP echo from the peer, unicast to us\n");
            if (GetStats2(h, &before)) {
                rtPre = (long)before.FramesSent;
                for (i = 0; i < 3; i++) {
                    if (Inject(h, TS98_MODE_ICMP_UNI_OURMAC, ourIp, rtPeer,
                               idSeq++, &queued) && queued == 1) {
                        rtQueued++;
                    } else {
                        rtRefused++;
                    }
                    Sleep(150);
                }
                Sleep(2000);
                if (GetStats2(h, &after)) {
                    rtPost = (long)after.FramesSent;
                    Emit("  RESULT sent %+ld, enqueued %d, refused %d\n",
                         rtPost - rtPre, rtQueued, rtRefused);
                    if (useCapture) {
                        ShowNewFrames(h, &lastSeq, &rtArpRep, &rtIp, &rtEcho,
                                      &rtArpReq);
                    }
                    echoTotal += rtEcho;
                }
            }
        }
        Emit("\n  ARP replies seen: %d   ARP requests seen: %d   "
             "IPv4 frames seen: %d   ICMP ECHO REPLY: %d\n",
             rtArpRep, rtArpReq, rtIp, rtEcho);
        if (rtEcho > 0) {
            Emit("  ROUND TRIP CLOSED WITH A REAL IPv4 REPLY. The stack took an\n");
            Emit("  injected echo, resolved the peer from an ARP entry we fed\n");
            Emit("  it, and built an echo reply we captured on the way out.\n");
        } else if (rtArpReq > 0) {
            Emit("  The stack still wants to ARP for the peer even after the\n");
            Emit("  injected reply: the ARP REPLY injection is not populating\n");
            Emit("  the cache. That is the next thing to fix, and it is ours.\n");
        } else if (rtIp > 0) {
            /*
             * DEFECT 6, fixed. Test I's log printed "No outbound frame at all
             * from the resolved sequence" directly under three captured outbound
             * IPv4 frames, because this branch tested only rtEcho and rtArpReq -
             * and rtEcho was pinned at 0 by defect 5. IPv4 frames out with no
             * ARP request is the SUCCESS shape for the ARP question: the stack
             * had a next-hop MAC and used it. Say that, and say plainly that
             * the frame TYPE is still unread if the capture could not classify.
             */
            Emit("  IPv4 frames went out to the peer MAC with NO ARP request:\n");
            Emit("  the injected ARP REPLY DID populate the cache, and the\n");
            Emit("  stack routed to the MAC we fed it.\n");
            if (rtArpRep == 0) {
                Emit("  Frame TYPE still unread (capture could not classify).\n");
            }
        } else {
            Emit("  No outbound frame at all from the resolved sequence.\n");
        }
    }

    /* ---------------- the instruments again, after the sweep ---------- */
    Emit("\n--- final instruments ---\n");
    if (GetStats2(h, &after)) {
        Emit("  FramesSent          %lu\n", after.FramesSent);
        Emit("  FramesIndicated     %lu\n", after.FramesIndicated);
        Emit("  PacketFilter        %08lX  (filter bits a protocol asked for)\n",
             after.PacketFilter);
        Emit("  FilterSetCount      %lu\n", after.FilterSetCount);
        Emit("  MediaQueryCount     %lu\n", after.MediaQueryCount);
        Emit("  OidQueryCount       %lu   OidSetCount %lu\n",
             after.OidQueryCount, after.OidSetCount);
        Emit("  ReturnPacketCount   %lu   PacketPoolFails %lu\n",
             after.ReturnPacketCount, after.PacketPoolFails);
        Emit("  TxTotal             %lu   captured %lu, misses %lu\n",
             after.TxTotal, after.SendCaptureCount, after.SendCaptureMisses);
        Emit("  PacketFilter bits: 1=DIRECTED 2=BROADCAST 4=MULTICAST "
             "8=ALL_MULT 0x10=PROMISC\n");
    }
    memset(&oids, 0, sizeof(oids));
    if (DeviceIoControl(h, TS98_IOC_READ_OIDLOG, NULL, 0, &oids, sizeof(oids),
                        &bytes, NULL)) {
        Emit("  OID trace now %lu operations, last %lu shown:\n",
             oids.Total, oids.Entries);
        for (i = 0; i < (int)oids.Entries; i++) {
            const char *nm = OidName(oids.E[i].Oid);
            Emit("    %s %-26s oid=%08lX len=%lu\n",
                 oids.E[i].Dir ? "SET  " : "QUERY",
                 (nm != NULL) ? nm : "(other)",
                 oids.E[i].Oid, oids.E[i].Len);
        }
    }

    Emit("\n--- verdict ---\n");
    Emit("injects that never reached the queue: %lu   (enqueued: %lu)\n",
         failCount, queuedCount);
    Emit("frame-shape variants that got a reply: %d of %d\n",
         ipAnswered, ipTested);
    Emit("ICMP ECHO REPLY frames captured this run: %d\n", echoTotal);

    if (ipAnswered > 0) {
        Emit("\nIP INPUT IS REACHABLE. At least one IP-framed variant got a\n");
        Emit("reply where Test F's frame got none, so the bug is a specific\n");
        Emit("field, and the variant that answered names it. Diff that frame\n");
        Emit("against mode 1 byte for byte.\n");
    } else {
        Emit("\nNO IP-FRAMED VARIANT GOT A REPLY, while ARP did, on the same\n");
        Emit("code path, in the same run. That is the stronger result: it is\n");
        Emit("not one header field, because every field that could matter was\n");
        Emit("varied. It means frames of EtherType 0x0800 are not reaching\n");
        Emit("TCP/IP from our indication at all.\n");
        Emit("\nThat moves the question off our frame bytes and onto the\n");
        Emit("binding. Read the OID trace above and the FilterSetCount /\n");
        Emit("MediaQueryCount in the start block: if TCP/IP never polled this\n");
        Emit("adapter, it was never really bound at NDIS level whatever the\n");
        Emit("Network applet's component list says, and the next thing to\n");
        Emit("change is OID_GEN_MAC_OPTIONS (this build answers 0, which is\n");
        Emit("not what a reference virtual miniport returns).\n");
    }

    CloseHandle(h);
    return 0;
}
