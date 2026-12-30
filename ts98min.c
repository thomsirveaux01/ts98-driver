/*
 * ts98min.c — ts98 Virtual Network Adapter: an NDIS 5.0 VIRTUAL miniport.
 *
 * Presents a full-size Ethernet NIC on Windows 98 SE / ME / 2000 with no
 * hardware behind it: outbound frames arrive from the TS98 client through
 * the TX delivery ring and are indicated up to the OS stack; inbound frames
 * come back down through MiniportSend and are read out by the client.
 * No hardware, no DMA, no interrupts.
 */

#include <ndis.h>
/*
 * ntddndis.h carries the OID definitions and the NDIS_MEDIA_STATE enum.
 * ndis.h does NOT include it, so without this line OID_GEN_MEDIA_CONNECT_STATUS
 * and friends are simply undefined. Verified present in the DDK at
 * inc\w2k\ntddndis.h, which build.bat already puts on the INCLUDE path.
 */
#include <ntddndis.h>
#include "compat.h"

#define TS98_MEM_TAG      0x5453394Dul   /* 'TS9M' */

/* Push a frame upward, and read back what has happened. */
#define TS98_IOC_INJECT   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, \
                                   METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_STATS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, \
                                   METHOD_BUFFERED, FILE_ANY_ACCESS)
/* ARP-request injection is the two-layer discriminator: the frame only has to
 * reach ARP and ARP has to answer, so "sent +0" localizes a failure to the
 * NDIS boundary itself -- an ICMP echo needs the whole stack path and cannot. */
#define TS98_IOC_INJECT_ARP \
                          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, \
                                   METHOD_BUFFERED, FILE_ANY_ACCESS)

/* Diagnostics: an OID trace, an optional 64-byte transmit capture enabled
 * by IOCTL, and a parameterised frame builder covering a matrix of frame
 * shapes. */

/* MUST be bumped together with TS98_BUILD_TAG in ts98sweep.c: the probe
 * refuses a driver whose tag it did not ask for. */
#define TS98_BUILD_TAG    0x54534839ul      /* 'T' 'S' 'H' '9' */
/* The NdisReadNetworkAddress buffer is NDIS-owned: NdisCloseConfiguration
 * frees it, so never NdisFreeMemory it -- a double free corrupts the pool
 * free-list, which on 9x faults as a boot-time protection error. We keep
 * COPIES into A->MacRaw / A->StationMac before the close, so nothing is lost.
 * https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisreadnetworkaddress
 * https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndiscloseconfiguration */

/* The delivery ring (TS98_IOC_READ_FRAME) is the tunnel's read side: complete
 * inbound frames, one per call, with a sequence number so the client can tell
 * when one was lost. It is a second ring, filled by a copy of the MDL walk and
 * written only when capture is on, so the diagnostic ring is untouched. */

#define TS98_IOC_INJECT_V2 \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80B, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_STATS2 \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80D, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_READ_RING \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80F, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_READ_OIDLOG \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x811, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_SET_CAPTURE \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x813, METHOD_BUFFERED, FILE_ANY_ACCESS)
/*
 * The read side of the tunnel. METHOD_BUFFERED, output only: hands out the
 * oldest frame not yet delivered (driver-side cursor), one per call, with
 * Seq=0 meaning "nothing to hand over" so the caller polls without an error
 * path. See TS98_FRAME_OUT.
 */
#define TS98_IOC_READ_FRAME \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x815, METHOD_BUFFERED, FILE_ANY_ACCESS)
/*
 * g98#143: the delivery ring, drained in bulk. Input: ULONG MaxCount (0 or
 * >TS98_TXQ clamps to TS98_TXQ). Output: ULONG Count, then Count
 * TS98_FRAME_OUT entries — same per-entry contract as READ_FRAME, so the
 * per-frame ioctl cost amortizes over a burst. Older drivers answer
 * STATUS_INVALID_DEVICE_REQUEST, which the client reads as "not supported".
 */
#define TS98_IOC_READ_FRAME_BATCH \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x821, METHOD_BUFFERED, FILE_ANY_ACCESS)
/*
 * The inbound direction at real size: INJECT_RAW takes a complete Ethernet
 * frame up to full-MTU size (1536 in our slot) and indicates it the way the
 * canned 60-byte path does.
 *
 * RAWSTATS is a separate IOCTL rather than fields added to STATS2: STATS2 is
 * frozen at 80 bytes and an older caller passes exactly that as a buffered
 * output length, so growing it would overflow the caller's kernel buffer.
 * New struct, new code, old struct frozen.
 */
#define TS98_IOC_INJECT_RAW \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x817, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_RAWSTATS \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x819, METHOD_BUFFERED, FILE_ANY_ACCESS)
/*
 * "What address do you actually have, and where did it come from." Output
 * only, TS98_MAC_INFO. The client asks at Open and stamps its injected frames
 * with the answer, so the address the stack believes and the address on the
 * wire are one value by construction.
 */
#define TS98_IOC_GET_MAC \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81B, METHOD_BUFFERED, FILE_ANY_ACCESS)
/*
 * RAWSTATS2, same frozen-struct rule: RAW_STATS is 24 bytes and older callers
 * pass exactly that as output length, so the appended ARP-routing counters
 * and RawAdjustedObserved live in a new struct (TS98_RAW_STATS2).
 */
#define TS98_IOC_RAWSTATS2 \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81D, METHOD_BUFFERED, FILE_ANY_ACCESS)
/*
 * g98#142: lifecycle breadcrumbs. NDIS 5.0 delivers no pause/restart to a
 * miniport, so the observable OS events are bind, unbind, and reset; the
 * counters live in a driver global because Halt frees the adapter.
 */
#define TS98_IOC_LIFESTATS \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81F, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*
 * Frame shapes the probe can ask for, one deliberate difference at a time.
 * Modes 0 and 1 reproduce the original control frames exactly.
 */
#define TS98_MODE_ARP_REQ          0   /* known good, must answer            */
#define TS98_MODE_ICMP_ECHO        1   /* broadcast-L2 control: stay silent  */
#define TS98_MODE_ICMP_UNI_OURMAC  2   /* eth dst unicast to our station MAC */
#define TS98_MODE_ICMP_SRC_PEER    3   /* eth src = peer, not our own MAC    */
#define TS98_MODE_ICMP_BADIPCSUM   4   /* NEGATIVE — must stay +0            */
#define TS98_MODE_ICMP_BADICMPSUM  5   /* isolates ICMP validation           */
#define TS98_MODE_ICMP_TTL0        6   /* NEGATIVE — must stay +0            */
#define TS98_MODE_ICMP_TTL1        7   /* consumed locally, must still work  */
#define TS98_MODE_PROTO253         8   /* no L4 protocol we claim to know:
                                        * tests IP input with nothing above  */
#define TS98_MODE_TCP_SYN139       9   /* third protocol, guaranteed answer
                                        * (SYN-ACK if listening, RST if not) */
#define TS98_MODE_UDP7             10  /* NO responder on 98 — a +0 here
                                        * means nothing; content control only */
#define TS98_MODE_ARP_REQ_FOREIGN  11  /* NEGATIVE — who-has an address that
                                        * is not ours; must stay +0          */
#define TS98_MODE_ARP_REPLY        12  /* inject a reply; cache-population   */
#define TS98_MODE_MAX              13

#define TS98_ETH_HLEN     14
#define TS98_IP_HLEN      20
#define TS98_ICMP_HLEN    8
/*
 * 18, not 4: the whole frame is then 60 bytes, the Ethernet minimum without
 * FCS. Shorter is a runt, which real hardware drops before the stack sees
 * it. Payload bytes are zeros; length and checksums derive from these
 * constants, so they stay consistent automatically.
 */
#define TS98_PAYLOAD_LEN  18
#define TS98_FRAME_LEN    (TS98_ETH_HLEN + TS98_IP_HLEN + TS98_ICMP_HLEN + \
                           TS98_PAYLOAD_LEN)
/*
 * Every IP variant carries exactly this many bytes above the IP header, so
 * every frame is 60 bytes with TotalLength 46. Each receive slot's persistent
 * buffer is 60 bytes and is indicated at that length for EVERY frame; a stack
 * that derived the L4 length from the buffer instead of TotalLength would
 * mismatch the checksum. Forcing one size removes that ambiguity by
 * construction.
 */
#define TS98_L4_LEN       (TS98_ICMP_HLEN + TS98_PAYLOAD_LEN)

/*
 * IOCTL payloads. Both are four ULONGs, so they are 16 bytes and naturally
 * aligned whether or not the compiler is packing at 8 — the driver builds with
 * /Zp8 and the probe does not, and this layout is identical under both. Keep
 * it that way: any member narrower than ULONG, or any bitfield, would make the
 * two sides disagree about offsets silently.
 *
 * Addresses are IPv4 in NETWORK byte order, exactly as they appear on the wire.
 */
typedef struct _TS98_INJECT_REQ {
    /*
     * Byte arrays, NOT ULONGs. A ULONG would put the same four octets in a
     * different order depending on the host's endianness and on which side
     * converted, and getting that backwards produces a frame that is silently
     * wrong in a way no counter would reveal. Wire order, one byte per octet,
     * means the probe writes "10, 99, 0, 1" and the driver writes those exact
     * bytes into the header. Still 16 bytes total, still naturally aligned.
     */
    unsigned char DstAddr[4];  /* IPv4 the frame is addressed to   */
    unsigned char SrcAddr[4];  /* IPv4 the frame claims to come from */
    ULONG Id;                  /* marker, echoed back in Stats.LastId */
    ULONG Reserved;
} TS98_INJECT_REQ, *PTS98_INJECT_REQ;

typedef struct _TS98_STATS {
    ULONG FramesIndicated;  /* frames WE pushed upward */
    ULONG FramesSent;       /* frames the OS handed DOWN to us */
    ULONG LastId;           /* Id from the most recent inject */
    ULONG Reserved;
} TS98_STATS, *PTS98_STATS;

/*
 * The parameterised inject request: a new frame shape is a new Mode value,
 * not a new IOCTL. All-zero DstMac/SrcMac means "the mode's default", which
 * keeps the control modes byte-identical to the original frames.
 *
 * Layout discipline as TS98_INJECT_REQ: every field ULONG or a byte array
 * padded to a multiple of 4, so the driver (/Zp8) and the probe (default
 * packing) agree on every offset. 40 bytes both sides.
 */
typedef struct _TS98_INJECT_REQ2 {
    unsigned char DstAddr[4];
    unsigned char SrcAddr[4];
    ULONG         Id;
    ULONG         Mode;          /* TS98_MODE_* */
    unsigned char DstMac[6];
    unsigned char Pad0[2];
    unsigned char SrcMac[6];
    unsigned char Pad1[2];
    ULONG         Flags;         /* unused yet, kept so modes stay additive */
    ULONG         Reserved2;
} TS98_INJECT_REQ2, *PTS98_INJECT_REQ2;

/*
 * Diagnostics beyond the frame counts: FilterSetCount/MediaQueryCount say
 * whether TCP/IP is bound and talking to us; ReturnPacketCount/
 * PacketPoolFails expose pool exhaustion, which would otherwise stop
 * injection silently after enough runs.
 */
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
    ULONG SendCaptureCount;    /* frames whose bytes we captured */
    ULONG SendCaptureMisses;   /* sends where the buffer read failed */
    ULONG CaptureEnabled;
    ULONG MediaState;
    ULONG TxTotal;             /* monotonic capture counter */
    /* These four replaced the old Reserved[4] with the struct size unchanged,
     * so an older STATS2 reader still gets a valid struct. */
    ULONG TxqDepth;            /* slots in the delivery ring (TS98_TXQ) */
    ULONG TxqDelivered;        /* frames handed out by READ_FRAME */
    ULONG TxqDrops;            /* overwritten before delivery -- never 0 by luck */
    ULONG TxqFails;            /* queue attempts with no mappable buffer */
} TS98_STATS2, *PTS98_STATS2;

/*
 * Transmit ring. Fixed size, in the adapter allocation, no allocation in the
 * send path. Each entry keeps enough of a frame to identify it and read its
 * key fields: 14 Ethernet + 20 IP + 8 ICMP = 42, so 64 bytes covers the whole
 * header stack of every reply we expect.
 */
#define TS98_TX_RING   24
#define TS98_TX_SNAP   64
/*
 * Bound on how many MDLs of one packet's buffer chain we will walk. A chain
 * this long is not a real frame, it is a corrupt or self-linked list, and an
 * unbounded walk at DISPATCH_LEVEL is a hung machine, not a bad log line.
 */
#define TS98_TX_MAX_CHAIN 16

typedef struct _TS98_TX_ENTRY {
    ULONG         Seq;                        /* 1-based, never reused */
    ULONG         Len;                        /* contiguous frame BYTES we hold,
                                               * assembled across the buffer
                                               * chain, capped at TS98_TX_SNAP */
    ULONG         Truncated;                  /* 1 if the real frame is longer
                                               * than what we hold, or the chain
                                               * was cut off / self-linked */
    ULONG         Reserved;                   /* low half  = MDLs walked
                                               * high half = MDLs that would not
                                               *   map (Va NULL or len 0) */
    unsigned char Bytes[TS98_TX_SNAP];
} TS98_TX_ENTRY, *PTS98_TX_ENTRY;

typedef struct _TS98_RING_DUMP {
    ULONG         Total;                      /* TxTotal at dump time */
    ULONG         Entries;                    /* how many follow, oldest first */
    TS98_TX_ENTRY E[TS98_TX_RING];
} TS98_RING_DUMP, *PTS98_RING_DUMP;

/*
 * The DELIVERY ring — complete frames consumed one at a time by a user
 * process through a driver-owned cursor. A second ring instead of widening
 * TS98_TX_SNAP, because widening that changes TS98_RING_DUMP's size and
 * older callers pass exactly sizeof() of it into a buffered IOCTL.
 *
 * TS98_TXQ_FRAME 1536 covers 14 + 1500 rounded up; 64 slots (~99 KB of the
 * adapter block) absorbs game-scale bursts — at 8 slots a real AoE session
 * dropped ~14% of outbound frames, at 32 still ~2-3%. Drops stay counted
 * at any depth, so a full ring is still visible.
 */
#define TS98_TXQ         64
#define TS98_TXQ_FRAME   1536

typedef struct _TS98_TXQ_SLOT {
    ULONG         Seq;                        /* 0 = mid-write / empty.
                                               * Written LAST by the producer
                                               * and re-checked by the reader:
                                               * a seqlock, not a spinlock. */
    ULONG         Len;                        /* valid bytes in Data */
    ULONG         Truncated;                  /* frame longer than what we hold */
    ULONG         Reserved;
    unsigned char Data[TS98_TXQ_FRAME];
} TS98_TXQ_SLOT, *PTS98_TXQ_SLOT;

/*
 * TS98_IOC_READ_FRAME output. One frame per call.
 *
 * Seq 0 means "nothing to give you right now" and is a SUCCESS, not an
 * error: the caller sleeps ~10 ms and asks again. Pending-IRP completion
 * would be the textbook design but needs a cancel routine we do not have.
 */
typedef struct _TS98_FRAME_OUT {
    ULONG         Seq;                        /* 0 = nothing available */
    ULONG         Len;                        /* bytes valid in Data */
    ULONG         Truncated;                  /* 1 = frame longer than TS98_TXQ_FRAME */
    ULONG         Gap;                        /* frames LOST before delivery to
                                               * reach this Seq. Non-zero means
                                               * the consumer was too slow --
                                               * read it, do not ignore it. */
    ULONG         TxTotal;                    /* frames the stack has sent */
    ULONG         Delivered;                  /* frames handed out so far */
    ULONG         Drops;                      /* overwritten before delivery */
    ULONG         Reserved;
    unsigned char Data[TS98_TXQ_FRAME];
} TS98_FRAME_OUT, *PTS98_FRAME_OUT;

/*
 * The raw receive ring: full-frame inbound, deliberately separate from the
 * 60-byte canned path so anything that breaks here breaks only this path.
 *
 * TS98_RAW_FRAME 1536 matches the transmit side; TS98_RAW_MINLEN 60 is the
 * smallest legal Ethernet frame without FCS (shorter is a caller bug,
 * rejected not indicated); 8 slots is shallow on purpose so a stalled
 * consumer shows up as RawBusy instead of silently eating frames.
 */
#define TS98_RAW_SLOTS   8
#define TS98_RAW_FRAME   1536
#define TS98_RAW_MINLEN  60

typedef struct _TS98_INJECT_RAW {
    ULONG         Len;                        /* valid bytes in Data */
    ULONG         Id;                         /* echoed into LastId */
    unsigned char Data[TS98_RAW_FRAME];
} TS98_INJECT_RAW, *PTS98_INJECT_RAW;

typedef struct _TS98_RAW_SLOT {
    unsigned char Frame[TS98_RAW_FRAME];
    ULONG         Len;                        /* bytes valid in Frame */
    PNDIS_BUFFER  Buffer;                     /* persistent, describes Frame */
    PNDIS_PACKET  Packet;                     /* persistent, one per slot */
    volatile LONG Queued;                     /* 0 = free, 1 = awaiting DPC */
} TS98_RAW_SLOT, *PTS98_RAW_SLOT;

typedef struct _TS98_RAW_STATS {
    ULONG RawInjected;                        /* accepted and queued */
    ULONG RawIndicated;                       /* pushed up by the DPC */
    ULONG RawBusy;                            /* slot-scan hits on a busy slot */
    ULONG RawRejected;                        /* length out of range */
    ULONG RawLastLen;                         /* last accepted length */
    ULONG RawMaxLen;                          /* longest ever accepted */
} TS98_RAW_STATS, *PTS98_RAW_STATS;

/*
 * RAWSTATS plus the ARP-routing counters. The first six fields MUST stay in
 * the same order as TS98_RAW_STATS so older readers still parse.
 *
 * ArpRouted   -- ARP frame (ethertype 0x0806, exactly 60 bytes) queued
 *                through a CANNED RxSlot instead of the raw ring.
 * ArpRejected -- ARP-ethertyped frame that was not exactly 60 bytes.
 * ArpBusy     -- every RxSlot was busy at ARP-inject time.
 * RawAdjustedObserved -- the buffer length NdisQueryBuffer reported right
 *                after NdisAdjustBufferLength in the DPC; a slot-size value
 *                (1536) would mean the adjust is a no-op on 9x and every
 *                raw frame indicates at the wrong length.
 */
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
} TS98_RAW_STATS2, *PTS98_RAW_STATS2;

/* g98#142: TS98_IOC_LIFESTATS output. LastEvent: 1=init 2=halt 3=reset. */
typedef struct _TS98_LIFE_STATS {
    ULONG InitCount;
    ULONG HaltCount;
    ULONG ResetCount;
    ULONG LastEvent;
} TS98_LIFE_STATS, *PTS98_LIFE_STATS;

static TS98_LIFE_STATS Ts98Life;

/*
 * TS98_IOC_GET_MAC output: the address plus its provenance. The provenance
 * is the point — the default address is indistinguishable from an
 * unconfigured fallback without Source/RawLen/Raw/MacStatus saying what the
 * configuration read actually returned.
 */
typedef struct _TS98_MAC_INFO {
    unsigned char Mac[6];
    unsigned char Pad[2];
    ULONG         Source;      /* 0 = built-in default, 1 = from configuration */
    ULONG         RawLen;      /* bytes NdisReadNetworkAddress reported */
    unsigned char Raw[16];     /* up to the first 16 of them, verbatim */
    ULONG         MacStatus;   /* the NDIS_STATUS it returned */
} TS98_MAC_INFO, *PTS98_MAC_INFO;

/*
 * OID trace. A ring, not a histogram: the ORDER is the information. "ARP set
 * the filter and TCP/IP never queried media status" and "TCP/IP queried media
 * status forty times" look identical in a histogram and obvious here.
 */
#define TS98_OIDLOG    64

typedef struct _TS98_OID_ENTRY {
    ULONG Oid;
    ULONG Dir;        /* 0 = QueryInformation, 1 = SetInformation */
    ULONG Reserved;   /* recorded at ENTRY, so this is not the returned
                       * status - what we answer is deterministic from the
                       * code and does not need to be logged. */
    ULONG Len;        /* bytes of the information buffer offered */
} TS98_OID_ENTRY, *PTS98_OID_ENTRY;

typedef struct _TS98_OID_DUMP {
    ULONG           Total;
    ULONG           Entries;
    TS98_OID_ENTRY  E[TS98_OIDLOG];
} TS98_OID_DUMP, *PTS98_OID_DUMP;

/* Reading back what we transmitted is ordinary for a virtual miniport -- that
 * is what transmitting means. Two constraints settled from binaries, not
 * headers: `NdisQueryBuffer` (plain prototype in the BINARY_COMPATIBLE branch,
 * ndis.h) is safe on 9x where `NdisQueryBufferSafe` is an NT-only macro, and
 * `NdisGetFirstBufferFromPacket` is deliberately NOT imported -- proven-loading
 * 9x drivers do not import it, and an import there means the driver does not
 * load at all. Round-trip measurement watches for the stack's REPLY back down
 * SendHandler, never our own call counts. Capture stays off unless a probe
 * turns it on. */

/*
 * Device names live in static buffers so the UNICODE_STRING lengths are
 * compile-time constants. wcscpy/wcslen would be library calls, and we link
 * with /nodefaultlib — there is no CRT to resolve them against.
 */
static WCHAR Ts98DevNameBuf[]  = L"\\Device\\Ts98Miniport";
static WCHAR Ts98SymNameBuf[]  = L"\\DosDevices\\Ts98Miniport";

/*
 * KB Q224784 requires that a VIRTUAL miniport - one with no hardware
 * interrupt for NDIS to raise - indicate received packets from a DPC, not from
 * the calling thread. We queue each injected frame and let the timer DPC
 * indicate it. Fixed slot array, no dynamic allocation in the inject path.
 *
 * Lock-free by design: on single-CPU 9x the DPC cannot corrupt this. The
 * inject side only ever writes a slot whose Queued flag is 0, and sets the
 * flag only after the frame is fully written; the DPC side only reads and
 * clears slots whose flag is 1. x86 store order makes the frame visible
 * before the flag on the same CPU. (The build has no USE_KLOCKS, so an NDIS
 * spinlock would be a no-op anyway.)
 */
#define TS98_RX_SLOTS  32

typedef struct _TS98_RX_SLOT {
    unsigned char Frame[TS98_FRAME_LEN];
    /* Buffer is a PERSISTENT descriptor (allocated once in
     * MiniportInitialize) describing the Frame bytes above. Packet is the
     * in-flight injection's descriptor: valid from queue time until the
     * protocol returns it through Ts98MiniportReturnPacket. */
    PNDIS_BUFFER  Buffer;
    PNDIS_PACKET  Packet;
    volatile LONG Queued;              /* 0 = free, 1 = waiting for the DPC */
} TS98_RX_SLOT;

typedef struct _TS98_ADAPTER {
    NDIS_HANDLE    AdapterHandle;
    PDEVICE_OBJECT DeviceObject;
    NDIS_HANDLE    NdisDeviceHandle;
    ULONG          FramesIndicated;  /* we pushed these UP   */
    ULONG          FramesSent;       /* the OS pushed these DOWN */
    ULONG          LastId;           /* marker of the last inject */
    /*
     * NdisMediaStateConnected / NdisMediaStateDisconnected. This is the value
     * OID_GEN_MEDIA_CONNECT_STATUS must return, so it is the enum and NOT a
     * boolean.
     */
    ULONG          MediaState;
    /* The packet filter the bound protocol last set via SetInformation;
     * zero until a protocol sets it. */
    ULONG          PacketFilter;
    /* Diagnostic counters, all written from contexts that already touch A,
     * so none needs synchronisation beyond what the queue already relies on:
     * FilterSetCount/MediaQueryCount distinguish "TCP/IP is talking to us"
     * from "only ARP bound"; ReturnPacketCount/PacketPoolFails expose pool
     * health, which otherwise fails silently after 32 unreturned frames. */
    ULONG          FilterSetCount;
    ULONG          MediaQueryCount;
    ULONG          ReturnPacketCount;
    ULONG          PacketPoolFails;
    ULONG          OidQueryCount;
    ULONG          OidSetCount;
    ULONG          SendCaptureCount;
    ULONG          SendCaptureMisses;
    ULONG          CaptureEnabled;   /* TS98_IOC_SET_CAPTURE; off by default */
    ULONG          TxTotal;
    TS98_TX_ENTRY  TxRing[TS98_TX_RING];
    /* Delivery ring (see TS98_TXQ_SLOT): written at DISPATCH_LEVEL in the
     * send path, read at PASSIVE_LEVEL by READ_FRAME, synchronised by the
     * slot's Seq field alone -- no lock primitive, and NDIS spin locks are
     * no-ops on 9x without USE_KLOCKS anyway. TxqDeliver is the NEXT Seq to
     * hand out (the first captured frame is Seq 1); TxqDrops counts frames
     * overwritten before any reader asked for them. */
    TS98_TXQ_SLOT  TxQ[TS98_TXQ];
    ULONG          TxqDeliver;
    ULONG          TxqDelivered;
    ULONG          TxqDrops;
    ULONG          TxqFails;      /* send accepted for capture but no buffer */
    ULONG          OidTotal;
    TS98_OID_ENTRY OidLog[TS98_OIDLOG];
    /* The receive-indication timer; its DPC is the ONLY place frames are
     * indicated upward, from DPC context (see Ts98RecvIndicateDpc). */
    NDIS_TIMER     RecvTimer;
    /* RecvPacketPool hands out packet descriptors for receive indication;
     * BufferPool the descriptors pointing at each slot's Frame bytes.
     * Both sized to the slot count. */
    NDIS_HANDLE    RecvPacketPool;
    NDIS_HANDLE    BufferPool;
    TS98_RX_SLOT   RxSlots[TS98_RX_SLOTS];
    /* the raw full-frame receive ring, its own pools and counters */
    NDIS_HANDLE    RawBufferPool;
    NDIS_HANDLE    RawPacketPool;
    TS98_RAW_SLOT  RawSlots[TS98_RAW_SLOTS];
    ULONG          RawInjected;
    ULONG          RawIndicated;
    ULONG          RawBusy;
    ULONG          RawRejected;
    ULONG          RawLastLen;
    ULONG          RawMaxLen;
    /* ARP-routed-through-canned-slot counters + the adjust measurement */
    ULONG          ArpRouted;
    ULONG          ArpRejected;
    ULONG          ArpBusy;
    ULONG          RawAdjustedObserved;
    /* The station address this adapter actually uses, and how it got it:
     * MacFromConfig says INF parameter vs built-in default; MacRaw keeps what
     * NdisReadNetworkAddress returned verbatim (9x stores the address as a
     * STRING, NT six bytes -- measured here, not assumed); MacStatus is the
     * NDIS_STATUS. All ride out on TS98_IOC_GET_MAC. */
    unsigned char  StationMac[6];
    ULONG          MacFromConfig;
    ULONG          MacRawLen;
    unsigned char  MacRaw[16];
    ULONG          MacStatus;
} TS98_ADAPTER, *PTS98_ADAPTER;

/*
 * Payload we can accept, excluding the Ethernet header. 1400, not 1500,
 * because that is what the tunnel carries (the client hands tsnet
 * DefaultMTU 1400, ts98 net/ts98tun/dev_windows.go) — advertising 1500
 * would promise Windows frames the tunnel cannot carry. The two numbers
 * must agree.
 *
 * OID_GEN_MAXIMUM_FRAME_SIZE = 1400 and OID_GEN_MAXIMUM_TOTAL_SIZE = 1414
 * (TOTAL includes the Ethernet header, the NDIS meaning). TS98_TXQ_FRAME and
 * TS98_RAW_FRAME stay at 1536: a bigger buffer is harmless, a smaller one
 * is not.
 */
#define TS98_MTU  1400

/*
 * The NDIS wrapper handle, obtained in DriverEntry from NdisMInitializeWrapper
 * and needed again by NdisMRegisterDevice inside MiniportInitialize.
 *
 * It is NOT the InitializeHandler's 6th parameter (WrapperConfigurationContext)
 * and NOT DriverObject. NdisMRegisterDevice wants the wrapper handle; keep it
 * in a global for exactly this reason.
 */
static NDIS_HANDLE Ts98Wrapper = NULL;

static PTS98_ADAPTER Ts98CurrentAdapter = NULL;

/* checksums — RFC 1071. Pure arithmetic; there is no CRT to call. */

static USHORT Ts98Checksum(IN const unsigned char *p, IN UINT len)
{
    ULONG sum = 0;

    while (len > 1) {
        sum += (ULONG)(((ULONG)p[0] << 8) | (ULONG)p[1]);
        p   += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += (ULONG)((ULONG)p[0] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFul) + (sum >> 16);
    }
    return (USHORT)(~sum & 0xFFFFul);
}

/* frame construction */

/*
 * The FALLBACK station MAC, for a never-provisioned machine. The per-adapter
 * address (TS98_ADAPTER.StationMac, from the INF's NetworkAddress) is the
 * real one: a shared fallback MAC would put two machines on one LAN on the
 * same address. A station address must not be zero either -- replies to
 * 00:00:00:00:00:00 get dropped by the RX filter. Nothing reads this array
 * directly; Ts98StationMac() picks adapter-or-fallback so the frame builder
 * and the OID answer can never disagree.
 */
static const unsigned char Ts98MacDefault[6] = { 0x02, 0x54, 0x39, 0x38, 0x00, 0x01 };

/*
 * The MAC of the peer an injected ARP request claims to come from. It MUST
 * differ from the station MAC: a request whose sender hardware address is
 * our own says both addresses live at one MAC, which no stack can answer
 * sanely. Locally administered, unicast, same prefix as ours.
 */
static const unsigned char Ts98PeerMac[6] = { 0x02, 0x54, 0x39, 0x38, 0x00, 0x02 };

/*
 * The station address to stamp on a frame. Every builder and every OID that
 * answers with "our" address goes through here, so the wire bytes and the OID
 * answer share one source by construction.
 */
static const unsigned char *Ts98StationMac(VOID)
{
    if (Ts98CurrentAdapter != NULL) {
        return Ts98CurrentAdapter->StationMac;
    }
    return Ts98MacDefault;
}

/*
 * Accept whatever NdisReadNetworkAddress handed us and produce six bytes.
 *
 * Two forms parse: Len == 6 (the NT layout, six raw bytes) and 12..32 hex
 * digits with optional separators (what Windows 9x keeps — measured, the
 * registry value is the STRING "02-54-39-38-00-01"; whether the NDI layer
 * converts before a miniport sees it is what TS98_MAC_INFO reports).
 *
 * Rejected: a multicast address (bit 0 of byte 0 -- a station address cannot
 * be a group address) and all-zero.
 *
 * The locally-administered bit is NOT forced on: forcing it would silently
 * corrupt a real registered address typed into the adapter's Advanced page.
 */
static BOOLEAN Ts98ParseMac(IN PVOID Addr, IN UINT Len, OUT unsigned char Out[6])
{
    unsigned char m[6];
    const unsigned char *p = (const unsigned char *)Addr;
    UINT i, digits, v, hi;

    if (Addr == NULL || Len == 0) {
        return FALSE;
    }
    if (Len == 6) {
        NdisMoveMemory(m, p, 6);
    } else if (Len >= 12 && Len <= 32) {
        digits = 0; hi = 0;
        memset(m, 0, sizeof(m));
        for (i = 0; i < Len; i++) {
            unsigned char c = p[i];
            if (c == '-' || c == ':' || c == ' ' || c == '\0') {
                continue;
            }
            if (c >= '0' && c <= '9')      { v = (UINT)(c - '0'); }
            else if (c >= 'A' && c <= 'F') { v = (UINT)(c - 'A' + 10); }
            else if (c >= 'a' && c <= 'f') { v = (UINT)(c - 'a' + 10); }
            else { return FALSE; }
            if (digits >= 12) {
                return FALSE;            /* more than six bytes of hex */
            }
            if ((digits & 1) == 0) { hi = v; }
            else { m[digits / 2] = (unsigned char)((hi << 4) | v); }
            digits++;
        }
        if (digits != 12) {
            return FALSE;
        }
    } else {
        return FALSE;
    }

    if ((m[0] & 0x01) != 0) {
        return FALSE;                    /* multicast cannot be a station addr */
    }
    if (m[0] == 0 && m[1] == 0 && m[2] == 0 && m[3] == 0 && m[4] == 0 && m[5] == 0) {
        return FALSE;
    }
    NdisMoveMemory(Out, m, 6);
    return TRUE;
}

/*
 * Seed the adapter's station address from the INF's NetworkAddress parameter.
 * The open/read/close trio is the documented, Win98SE-supported path.
 *
 * THE BUFFER IS NOT OURS: NdisReadNetworkAddress hands back storage NDIS
 * allocated and NdisCloseConfiguration frees it (contract and links at
 * TS98_BUILD_TAG). Freeing it ourselves is a double free that corrupts the
 * pool free-list and faults at boot on 9x. Everything we keep is copied
 * BEFORE the close.
 *
 * Every failure path leaves the default in place and the reason recorded: a
 * machine with a malformed MAC should still come up and say so.
 */
static VOID Ts98ReadStationMac(IN PTS98_ADAPTER A,
                               IN NDIS_HANDLE WrapperConfigurationContext)
{
    NDIS_STATUS Status = NDIS_STATUS_SUCCESS;
    NDIS_HANDLE Cfg    = NULL;
    PVOID       Addr   = NULL;
    UINT        Len    = 0;

    NdisMoveMemory(A->StationMac, Ts98MacDefault, 6);
    A->MacFromConfig = 0;
    A->MacRawLen     = 0;
    A->MacStatus     = 0;
    memset(A->MacRaw, 0, sizeof(A->MacRaw));

    NdisOpenConfiguration(&Status, &Cfg, WrapperConfigurationContext);
    A->MacStatus = (ULONG)Status;
    if (Status != NDIS_STATUS_SUCCESS || Cfg == NULL) {
        return;
    }

    NdisReadNetworkAddress(&Status, &Addr, &Len, Cfg);
    A->MacStatus = (ULONG)Status;
    if (Status == NDIS_STATUS_SUCCESS && Addr != NULL && Len > 0) {
        unsigned char m[6];
        A->MacRawLen = Len;
        NdisMoveMemory(A->MacRaw, Addr, (Len < 16) ? Len : 16);
        if (Ts98ParseMac(Addr, Len, m)) {
            NdisMoveMemory(A->StationMac, m, 6);
            A->MacFromConfig = 1;
        }
    }
    /* No NdisFreeMemory(Addr) here -- deliberately. NDIS owns the buffer and
     * frees it in the close below; freeing early is the boot-time double free
     * described at TS98_BUILD_TAG, and Addr is invalid after the close. */
    NdisCloseConfiguration(Cfg);
}

/*
 * Build one ICMP echo request aimed at Req->DstAddr. Both checksums must be
 * real: a frame that fails validation is dropped silently, which is
 * indistinguishable from "indication does not work". Ethernet destination
 * stays broadcast — the IP layer decides whether to accept, not the MAC.
 */
static VOID Ts98BuildFrame(IN OUT unsigned char *f,
                           IN const TS98_INJECT_REQ *Req)
{
    ULONG ipTotal = (ULONG)(TS98_IP_HLEN + TS98_ICMP_HLEN + TS98_PAYLOAD_LEN);
    USHORT csum;

    /* --- Ethernet II, 14 bytes: broadcast to our own source MAC --- */
    f[0] = 0xFF; f[1] = 0xFF; f[2] = 0xFF; f[3] = 0xFF; f[4] = 0xFF; f[5] = 0xFF;
    {
        const unsigned char *our = Ts98StationMac();
        f[6] = our[0]; f[7] = our[1]; f[8] = our[2];
        f[9] = our[3]; f[10] = our[4]; f[11] = our[5];
    }
    f[12] = 0x08; f[13] = 0x00;                       /* EtherType: IPv4 */

    /* --- IPv4, 20 bytes --- */
    f[14] = 0x45;                                     /* version 4, IHL 5 */
    f[15] = 0x00;                                     /* TOS */
    f[16] = (unsigned char)((ipTotal >> 8) & 0xFF);
    f[17] = (unsigned char)(ipTotal & 0xFF);          /* total length */
    f[18] = 0x00; f[19] = 0x00;                       /* identification */
    f[20] = 0x40; f[21] = 0x00;                       /* don't fragment */
    f[22] = 0x40;                                     /* TTL 64 */
    f[23] = 0x01;                                     /* protocol: ICMP */
    f[24] = 0x00; f[25] = 0x00;                       /* checksum, set below */
    f[26] = Req->SrcAddr[0]; f[27] = Req->SrcAddr[1];
    f[28] = Req->SrcAddr[2]; f[29] = Req->SrcAddr[3];
    f[30] = Req->DstAddr[0]; f[31] = Req->DstAddr[1];
    f[32] = Req->DstAddr[2]; f[33] = Req->DstAddr[3];

    csum = Ts98Checksum(&f[14], TS98_IP_HLEN);
    f[24] = (unsigned char)((csum >> 8) & 0xFF);
    f[25] = (unsigned char)(csum & 0xFF);

    /* --- ICMP echo request, 8 bytes + payload --- */
    f[34] = 0x08;                                     /* type 8: echo request */
    f[35] = 0x00;                                     /* code 0 */
    f[36] = 0x00; f[37] = 0x00;                       /* checksum, set below */
    f[38] = (unsigned char)((Req->Id >> 8) & 0xFF);   /* identifier */
    f[39] = (unsigned char)(Req->Id & 0xFF);
    f[40] = 0x00; f[41] = 0x01;                       /* sequence 1 */
    f[42] = 't'; f[43] = 's'; f[44] = '9'; f[45] = '8';

    /* pad to the 60-byte Ethernet minimum so the frame is never a runt */
    {
        ULONG k;
        for (k = 46; k < TS98_FRAME_LEN; k++) {
            f[k] = 0;
        }
    }

    csum = Ts98Checksum(&f[34], TS98_ICMP_HLEN + TS98_PAYLOAD_LEN);
    f[36] = (unsigned char)((csum >> 8) & 0xFF);
    f[37] = (unsigned char)(csum & 0xFF);
}

/*
 * An ARP request — "who-has <DstAddr> tell <SrcAddr>" (RFC 826), big-endian
 * fields written byte by byte so there is no endianness guess. Ethernet
 * destination is broadcast: what a real request does, and the packet type a
 * bound protocol accepts by default. 42 bytes padded to the 60-byte Ethernet
 * minimum; ARP's own hlen/plen describe the real length.
 */
static VOID Ts98BuildArpFrame(IN OUT unsigned char *f,
                              IN const TS98_INJECT_REQ *Req)
{
    ULONG k;

    /* --- Ethernet II: broadcast, sender = the PEER's MAC, EtherType ARP --- */
    f[0]  = 0xFF; f[1]  = 0xFF; f[2]  = 0xFF;
    f[3]  = 0xFF; f[4]  = 0xFF; f[5]  = 0xFF;
    f[6]  = Ts98PeerMac[0]; f[7]  = Ts98PeerMac[1]; f[8]  = Ts98PeerMac[2];
    f[9]  = Ts98PeerMac[3]; f[10] = Ts98PeerMac[4]; f[11] = Ts98PeerMac[5];
    f[12] = 0x08; f[13] = 0x06;                   /* EtherType: ARP   */

    /* --- ARP, 28 bytes --- */
    f[14] = 0x00; f[15] = 0x01;                   /* htype: Ethernet  */
    f[16] = 0x08; f[17] = 0x00;                   /* ptype: IPv4      */
    f[18] = 0x06;                                 /* hlen             */
    f[19] = 0x04;                                 /* plen             */
    f[20] = 0x00; f[21] = 0x01;                   /* oper: request    */
    for (k = 0; k < 6; k++) {
        f[22 + k] = Ts98PeerMac[k];               /* sender MAC       */
    }
    f[28] = Req->SrcAddr[0]; f[29] = Req->SrcAddr[1];
    f[30] = Req->SrcAddr[2]; f[31] = Req->SrcAddr[3];  /* sender IP    */
    for (k = 0; k < 6; k++) {
        f[32 + k] = 0x00;                         /* target MAC: unset */
    }
    f[38] = Req->DstAddr[0]; f[39] = Req->DstAddr[1];
    f[40] = Req->DstAddr[2]; f[41] = Req->DstAddr[3];  /* target IP    */

    /* --- zero pad out to the 60-byte Ethernet minimum --- */
    for (k = 42; k < TS98_FRAME_LEN; k++) {
        f[k] = 0;
    }
}

/* The parameterised frame builder: modes 0 and 1 reproduce the proven
 * control frames byte for byte (if a control stops passing, nothing else in
 * a run means anything); every other mode is one deliberate difference from
 * mode 1, so a changed outcome names the field that caused it. Frames land
 * in a zeroed 60-byte buffer — padding is not a corruption vector because IP
 * reads TotalLength. */

static const unsigned char Ts98BcastMac[6] =
    { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
static const unsigned char Ts98ZeroMac[6] =
    { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

static BOOLEAN Ts98MacIsZero(IN const unsigned char *m)
{
    int i;
    for (i = 0; i < 6; i++) {
        if (m[i] != 0) {
            return FALSE;
        }
    }
    return TRUE;
}

static VOID Ts98PutMac(OUT unsigned char *d, IN const unsigned char *s)
{
    int i;
    for (i = 0; i < 6; i++) {
        d[i] = s[i];
    }
}

static VOID Ts98EthHead(OUT unsigned char *f,
                        IN const unsigned char *dst,
                        IN const unsigned char *src,
                        IN USHORT type)
{
    Ts98PutMac(f, dst);
    Ts98PutMac(f + 6, src);
    f[12] = (unsigned char)((type >> 8) & 0xFF);
    f[13] = (unsigned char)(type & 0xFF);
}

/* IPv4 header at f[14], l4len bytes of payload following it. */
static VOID Ts98IpHead(OUT unsigned char *f,
                       IN const unsigned char *src,
                       IN const unsigned char *dst,
                       IN unsigned char proto,
                       IN unsigned char ttl,
                       IN USHORT l4len,
                       IN BOOLEAN badCsum)
{
    USHORT ipTotal = (USHORT)(TS98_IP_HLEN + l4len);
    USHORT csum;
    int    i;

    f[14] = 0x45;                                     /* v4, IHL 5 */
    f[15] = 0x00;                                     /* TOS */
    f[16] = (unsigned char)((ipTotal >> 8) & 0xFF);
    f[17] = (unsigned char)(ipTotal & 0xFF);           /* total length */
    f[18] = 0x00; f[19] = 0x00;                       /* identification */
    f[20] = 0x40; f[21] = 0x00;                       /* don't fragment */
    f[22] = ttl;
    f[23] = proto;
    f[24] = 0x00; f[25] = 0x00;
    for (i = 0; i < 4; i++) {
        f[26 + i] = src[i];
        f[30 + i] = dst[i];
    }

    csum = Ts98Checksum(&f[14], TS98_IP_HLEN);
    if (badCsum) {
        /* Deterministically wrong rather than random: a negative control has
         * to be reliably bad, and it has to be obviously bad so that a +N
         * against it reads as "the counter is wrong", not "close enough". */
        csum = (USHORT)(csum ^ 0xFFFFu);
    }
    f[24] = (unsigned char)((csum >> 8) & 0xFF);
    f[25] = (unsigned char)(csum & 0xFF);
}

/* ARP packet at f[14..41], 28 bytes. */
static VOID Ts98ArpAt(OUT unsigned char *f,
                      IN USHORT oper,
                      IN const unsigned char *senderMac,
                      IN const unsigned char *senderIp,
                      IN const unsigned char *targetMac,
                      IN const unsigned char *targetIp)
{
    int i;

    f[14] = 0x00; f[15] = 0x01;                   /* htype Ethernet */
    f[16] = 0x08; f[17] = 0x00;                   /* ptype IPv4     */
    f[18] = 0x06;                                 /* hlen           */
    f[19] = 0x04;                                 /* plen           */
    f[20] = (unsigned char)((oper >> 8) & 0xFF);
    f[21] = (unsigned char)(oper & 0xFF);
    Ts98PutMac(&f[22], senderMac);
    for (i = 0; i < 4; i++) {
        f[28 + i] = senderIp[i];
    }
    Ts98PutMac(&f[32], targetMac);
    for (i = 0; i < 4; i++) {
        f[38 + i] = targetIp[i];
    }
}

static VOID Ts98BuildFrameV2(IN OUT unsigned char *f,
                             IN const TS98_INJECT_REQ2 *Req)
{
    unsigned char dm[6], sm[6];
    ULONG   mode = Req->Mode;
    ULONG   k;
    USHORT  l4   = 0;
    UCHAR   proto = 0;
    UCHAR   ttl  = 64;
    BOOLEAN badIp = FALSE;

    for (k = 0; k < TS98_FRAME_LEN; k++) {
        f[k] = 0;
    }
    if (mode >= TS98_MODE_MAX) {
        mode = TS98_MODE_ARP_REQ;
    }

    /* --- per-mode addressing defaults, then any caller override ---
     *
     * MEASURED: an 0x0800 frame whose ETHERNET destination is broadcast is
     * discarded before IP input; the byte-identical frame addressed to our
     * own unicast station MAC is consumed and answered. That is correct
     * stack behaviour, and a real tunnel never delivers a directed unicast
     * as L2 broadcast, so unicast-to-our-MAC is the default for IP modes.
     * Mode 1 deliberately keeps the broadcast destination as a negative
     * control (it must stay silent); mode 3 keeps unicast dst so it varies
     * only the source MAC.
     */
    Ts98PutMac(dm, Ts98BcastMac);
    Ts98PutMac(sm, Ts98PeerMac);          /* ARP: the peer's MAC */
    if (mode != TS98_MODE_ARP_REQ &&
        mode != TS98_MODE_ARP_REQ_FOREIGN &&
        mode != TS98_MODE_ARP_REPLY) {
        Ts98PutMac(sm, Ts98StationMac()); /* IP: our own station MAC */
        if (mode != TS98_MODE_ICMP_ECHO) {
            Ts98PutMac(dm, Ts98StationMac()); /* unicast: see the note above */
        }
    }
    if (mode == TS98_MODE_ICMP_UNI_OURMAC) {
        Ts98PutMac(dm, Ts98StationMac());
    }
    if (mode == TS98_MODE_ICMP_SRC_PEER) {
        Ts98PutMac(sm, Ts98PeerMac);
    }
    if (!Ts98MacIsZero(Req->DstMac)) {
        Ts98PutMac(dm, Req->DstMac);
    }
    if (!Ts98MacIsZero(Req->SrcMac)) {
        Ts98PutMac(sm, Req->SrcMac);
    }

    if (mode == TS98_MODE_ARP_REQ || mode == TS98_MODE_ARP_REQ_FOREIGN) {
        Ts98EthHead(f, dm, sm, 0x0806);
        Ts98ArpAt(f, 1, sm, Req->SrcAddr, Ts98ZeroMac, Req->DstAddr);
        return;
    }
    if (mode == TS98_MODE_ARP_REPLY) {
        Ts98EthHead(f, dm, sm, 0x0806);
        Ts98ArpAt(f, 2, sm, Req->SrcAddr, Ts98StationMac(), Req->DstAddr);
        return;
    }

    /* --- IP modes --- */
    switch (mode) {
    case TS98_MODE_ICMP_BADIPCSUM:
        badIp = TRUE;
        /* fallthrough: same frame, one flipped bit in the header checksum */
    case TS98_MODE_ICMP_ECHO:
    case TS98_MODE_ICMP_UNI_OURMAC:
    case TS98_MODE_ICMP_SRC_PEER:
    case TS98_MODE_ICMP_BADICMPSUM:
    case TS98_MODE_ICMP_TTL0:
    case TS98_MODE_ICMP_TTL1:
        proto = 1;
        l4    = (USHORT)(TS98_ICMP_HLEN + TS98_PAYLOAD_LEN);
        break;
    case TS98_MODE_PROTO253:
        proto = 253;   /* unassigned: nothing above IP can answer, so a reply
                        * can only have come out of IP input itself */
        l4    = TS98_L4_LEN;
        break;
    case TS98_MODE_TCP_SYN139:
        proto = 6;
        l4    = TS98_L4_LEN;   /* 20-byte header + 6 payload bytes */
        break;
    case TS98_MODE_UDP7:
        proto = 17;
        l4    = TS98_L4_LEN;   /* 8-byte header + 18 payload bytes */
        break;
    default:
        proto = 1;
        l4    = (USHORT)(TS98_ICMP_HLEN + TS98_PAYLOAD_LEN);
        break;
    }
    if (mode == TS98_MODE_ICMP_TTL0) {
        ttl = 0;
    }
    if (mode == TS98_MODE_ICMP_TTL1) {
        ttl = 1;
    }

    Ts98EthHead(f, dm, sm, 0x0800);
    Ts98IpHead(f, Req->SrcAddr, Req->DstAddr, proto, ttl, l4, badIp);

    if (proto == 1) {
        BOOLEAN badIcmp = (mode == TS98_MODE_ICMP_BADICMPSUM);
        USHORT  c;
        int     i;

        f[34] = 0x08;                                 /* type 8 echo request */
        f[35] = 0x00;                                 /* code 0 */
        f[36] = 0x00; f[37] = 0x00;
        f[38] = (unsigned char)((Req->Id >> 8) & 0xFF);
        f[39] = (unsigned char)(Req->Id & 0xFF);
        f[40] = 0x00; f[41] = 0x01;                   /* sequence 1 */
        f[42] = 't'; f[43] = 's'; f[44] = '9'; f[45] = '8';
        for (i = 46; i < 14 + (int)(TS98_IP_HLEN + l4); i++) {
            f[i] = 0;                                 /* payload zeros */
        }
        c = Ts98Checksum(&f[34], TS98_ICMP_HLEN + TS98_PAYLOAD_LEN);
        if (badIcmp) {
            c = (USHORT)(c ^ 0xFFFFu);
        }
        f[36] = (unsigned char)((c >> 8) & 0xFF);
        f[37] = (unsigned char)(c & 0xFF);
    } else if (proto == 6) {
        /*
         * TCP SYN to 139. The checksum is deliberately left ZERO, which for
         * TCP over IPv4 means "not computed" and a receiver MUST accept it
         * (RFC 793). That is not laziness: it removes my pseudo-header
         * arithmetic as a possible cause of a negative result, which is the
         * whole reason to include a third protocol.
         */
        f[34] = 0xC1; f[35] = 0xDE;                   /* sport 49630 */
        f[36] = 0x00; f[37] = 139;                    /* dport 139 */
        /* seq 0, ack 0 - already zero */
        f[42] = 0x50;                                 /* data offset 5 */
        f[43] = 0x02;                                 /* SYN */
        f[44] = 0x20; f[45] = 0x00;                   /* window 8192 */
        /* checksum and urgent pointer stay 0 */
    } else if (proto == 17) {
        f[34] = 0xC1; f[35] = 0xDE;                   /* sport */
        f[36] = 0x00; f[37] = 0x07;                   /* dport 7 echo */
        f[38] = 0x00; f[39] = (unsigned char)TS98_L4_LEN; /* UDP length 26 */
        /* checksum 0 = not computed, legal for UDP over IPv4 */
        f[40] = 't'; f[41] = 's'; f[42] = '9'; f[43] = '8';
        /* bytes 44..59 stay zero: the 18 payload bytes that make the frame 60 */
    }
    /* proto 253: TS98_L4_LEN zero bytes of payload, already zeroed. */
}

/* upward indication — the entire point of the exercise */

/*
 * The receive-indication DPC. THIS is where frames go upward, from DPC
 * context, drained off the queue the inject path filled: a virtual miniport
 * has no hardware interrupt, so NDIS raises no DPC for you and you fire
 * your own timer. Indication is the PACKET form
 * (NdisMIndicateReceivePacket on a pooled NDIS_PACKET with a chained
 * buffer) — the raw-buffer NdisMEthIndicateReceive form returned cleanly
 * but never reached the bound protocol on 9x.
 */
static VOID NTAPI Ts98RecvIndicateDpc(IN PVOID SystemSpecific1,
                                      IN PVOID FunctionContext,
                                      IN PVOID SystemSpecific2,
                                      IN PVOID SystemSpecific3)
{
    PTS98_ADAPTER A = (PTS98_ADAPTER)FunctionContext;
    ULONG i;

    UNREFERENCED_PARAMETER(SystemSpecific1);
    UNREFERENCED_PARAMETER(SystemSpecific2);
    UNREFERENCED_PARAMETER(SystemSpecific3);

    if (A == NULL || A != Ts98CurrentAdapter) {
        return;
    }

    for (i = 0; i < TS98_RX_SLOTS; i++) {
        TS98_RX_SLOT *S = &A->RxSlots[i];

        if (S->Queued) {
            /* NdisMIndicateReceivePacket is a macro, not an NDIS export
             * (ndis.h:10856 calls PacketIndicateHandler through the block),
             * so the import table stays clean but /Zp8 must hold. We do NOT
             * free the packet here: the protocol owns it until it comes back
             * through Ts98MiniportReturnPacket. */
            NdisMIndicateReceivePacket(A->AdapterHandle,
                                       &S->Packet,
                                       1);

            A->FramesIndicated++;
            S->Queued = 0;
        }
    }

    /* Drain the raw ring after the canned one, from the SAME DPC.
     *
     * NdisAdjustBufferLength is a PROTOTYPE (a real import) under our
     * `#if BINARY_COMPATIBLE` flag set — the macro spellings live on the
     * NDIS_NT side of ndis.h:6610-6630 — so the driver imports 25 ndis
     * names, not 24. Verified loading on 98 SE; the import gate from here
     * on is 25. Do not "restore" 24.
     *
     * Adjust immediately before indicating, every time: the buffer is
     * persistent and shared by the slot, so its length is a per-indication
     * property, not a per-slot one.
     */
    for (i = 0; i < TS98_RAW_SLOTS; i++) {
        TS98_RAW_SLOT *R = &A->RawSlots[i];

        if (R->Queued) {
            NdisAdjustBufferLength(R->Buffer, R->Len);
            /* Record the length the buffer reports AFTER the adjust (every
             * raw indication, so the last one before a read is the answer);
             * it rides out on RAWSTATS2.RawAdjustedObserved. NdisQueryBuffer
             * is already imported, so this costs no new import. */
            {
                PVOID qVa  = NULL;
                UINT  qLen = 0;
                NdisQueryBuffer(R->Buffer, &qVa, &qLen);
                A->RawAdjustedObserved = (ULONG)qLen;
            }
            NdisMIndicateReceivePacket(A->AdapterHandle,
                                       &R->Packet,
                                       1);
            A->FramesIndicated++;
            A->RawIndicated++;
            R->Queued = 0;
        }
    }
}

/* link state */

/*
 * No media-connect INDICATION in this build: NdisMIndicateStatus is never
 * called; link state lives entirely in the OID_GEN_MEDIA_CONNECT_STATUS
 * query, which answers "connected" from t=0 because MiniportInitialize
 * seeds MediaState.
 */

/* Outbound frame capture and the OID trace */

/*
 * Copy the front of an outbound frame into the capture ring.
 *
 * Called from MiniportSend, so at DISPATCH_LEVEL, on a protocol-owned
 * buffer — which is why it is behind CaptureEnabled and off by default.
 * No allocation, no paging call, no write outside our own adapter block;
 * the copy is byte-at-a-time and capped, so a misreported buffer length
 * cannot run past the entry.
 *
 * It walks the packet's WHOLE buffer chain, not just the first buffer: a
 * frame the stack builds keeps its IP header and payload in a second MDL,
 * so a first-buffer-only capture never shows the payload.
 */
static VOID Ts98CaptureSend(IN PTS98_ADAPTER A, IN PNDIS_PACKET Packet)
{
    PNDIS_BUFFER Buf = NULL;
    PNDIS_BUFFER Next = NULL;
    PVOID        Va = NULL;
    UINT         BufLen = 0;
    UINT         n, i, k;
    ULONG        total = 0;
    ULONG        buffers = 0;
    ULONG        unmapped = 0;
    PTS98_TX_ENTRY E;
    unsigned char *p;

    if (Packet == NULL) {
        A->SendCaptureMisses++;
        return;
    }

    /*
     * Reading a packet's first buffer without adding imports:
     * NdisGetFirstBufferFromPacket is a real function under this DDK's
     * BINARY_COMPATIBLE branch (ndis.h:6329) and proven-loading Win9x
     * miniports never import it — an NDIS export 98 lacks makes the driver
     * refuse to load. NdisQueryPacket IS a macro here (ndis.h:6548, reads
     * Packet->Private.Head); NdisQueryBuffer is a genuine 9x import. NULL
     * count outputs keep the macro off its own chain walk.
     */
    Buf  = NULL;
    Next = NULL;
    NdisQueryPacket(Packet, NULL, NULL, &Buf, NULL);
    if (Buf == NULL) {
        /* Never hand NdisQueryBuffer a NULL descriptor: kernel NULL
         * dereference — the class of bug behind 9x protection errors. */
        A->SendCaptureMisses++;
        return;
    }

    A->TxTotal++;
    E = &A->TxRing[(A->TxTotal - 1) % TS98_TX_RING];
    E->Seq       = A->TxTotal;
    E->Len       = 0;
    E->Truncated = 0;
    E->Reserved  = 0;

    /*
     * Walk the whole chain: a frame the STACK builds arrives as an MDL chain
     * (14 bytes of Ethernet header in buffer one, IP header and payload in
     * the next), so reading only the first buffer misses the payload.
     *
     * NdisGetNextBuffer is an UNCONDITIONAL macro in this DDK (ndis.h:6610,
     * a plain pointer read) so the walk adds no import — unlike
     * NdisGetFirstBufferFromPacket, a function on the BINARY_COMPATIBLE side
     * (ndis.h:6329) that must not be imported. NdisQueryBuffer maps each MDL
     * (MmGetSystemAddressForMdl + MmGetMdlByteCount, ndis.h:6359), so
     * per-buffer calls are the intended usage.
     */
    n        = 0;
    total    = 0;
    buffers  = 0;
    unmapped = 0;
    for (k = 0; Buf != NULL && k < (UINT)TS98_TX_MAX_CHAIN; k++) {
        Va     = NULL;
        BufLen = 0;
        NdisQueryBuffer(Buf, &Va, &BufLen);
        if (Va != NULL && BufLen > 0) {
            p = (unsigned char *)Va;
            for (i = 0; i < BufLen; i++) {
                if (n < (UINT)TS98_TX_SNAP) {
                    E->Bytes[n] = p[i];
                }
                n++;
            }
            total += (ULONG)BufLen;
        } else {
            /* A zero-length or unmappable buffer is normal NDIS (trailer or
             * padding). Counted, not fatal. */
            unmapped++;
        }
        buffers++;

        Next = NULL;
        NdisGetNextBuffer(Buf, &Next);
        if (Next == Buf) {
            /* Self-linked chain. Stop: spinning at DISPATCH_LEVEL is a dead
             * machine, and a truncated capture is only a bad log line. */
            E->Truncated = 1;
            Buf = NULL;
            break;
        }
        Buf = Next;
    }
    if (Buf != NULL) {
        E->Truncated = 1;                    /* chain longer than our cap */
    }
    if (total > (ULONG)TS98_TX_SNAP) {
        E->Truncated = 1;                    /* frame longer than our snapshot */
    }

    if (n > (UINT)TS98_TX_SNAP) {
        n = (UINT)TS98_TX_SNAP;
    }
    for (i = n; i < (UINT)TS98_TX_SNAP; i++) {
        E->Bytes[i] = 0;
    }

    E->Len      = (ULONG)n;                  /* contiguous bytes we hold */
    E->Reserved = (buffers & 0xFFFFu) | ((unmapped & 0xFFFFu) << 16);

    if (E->Len == 0) {
        /* Nothing mapped. The entry still occupies its Seq so the ring cannot
         * silently skip a send, and the sweep will print Len 0 rather than
         * losing the frame -- a capture that failed has to be visible. */
        A->SendCaptureMisses++;
        return;
    }
    A->SendCaptureCount++;
}

/* Copy the frame into the delivery ring for a user process to read. A
 * second walk of the buffer chain rather than a merge into the capture walk:
 * an off-by-one at DISPATCH_LEVEL is a machine that does not boot, so the
 * extra risk stays inside the new function.
 *
 * No lock: single producer (this function, DISPATCH), single consumer
 * (READ_FRAME, PASSIVE), and the slot's Seq field is the whole protocol --
 *   producer: Seq = 0; fill Len/Data; Seq = this frame's seq   (publish LAST)
 *   consumer: read Seq; copy; re-read Seq; if it moved, throw the copy away.
 * A slot caught mid-write reads Seq 0; on x86 with one producer there is no
 * store-reordering hazard. NdisAcquireSpinLock would need USE_KLOCKS exactly
 * right and add a primitive this driver has never used. */
static VOID Ts98QueueSend(IN PTS98_ADAPTER A,
                          IN PNDIS_PACKET Packet,
                          IN ULONG        Seq)
{
    PNDIS_BUFFER   Buf   = NULL;
    PNDIS_BUFFER   Next  = NULL;
    PVOID          Va    = NULL;
    UINT           BufLen = 0;
    UINT           k, i;
    ULONG          n     = 0;
    ULONG          total = 0;
    PTS98_TXQ_SLOT S;

    /*
     * NdisQueryPacket is a MACRO in this DDK (ndis.h:6548) reading
     * Packet->Private.Head -- no import, same call the capture path already
     * makes. Passing NULL for the count outputs keeps it off its own walk.
     */
    Buf = NULL;
    NdisQueryPacket(Packet, NULL, NULL, &Buf, NULL);
    if (Buf == NULL) {
        A->TxqFails++;
        return;
    }

    S = &A->TxQ[Seq % (ULONG)TS98_TXQ];

    /*
     * Overwriting a slot whose frame was never handed out is a LOSS, and it
     * gets counted here rather than discovered later as "the peer never
     * answered". Counted BEFORE Seq is cleared, because clearing it is what
     * destroys the evidence.
     */
    if (S->Seq != 0 && S->Seq >= A->TxqDeliver) {
        A->TxqDrops++;
    }

    S->Seq = 0;                    /* hide the slot from a reader mid-write */
    S->Truncated = 0;

    for (k = 0; Buf != NULL && k < (UINT)TS98_TX_MAX_CHAIN; k++) {
        Va     = NULL;
        BufLen = 0;
        NdisQueryBuffer(Buf, &Va, &BufLen);
        if (Va != NULL && BufLen > 0) {
            unsigned char *p = (unsigned char *)Va;
            for (i = 0; i < BufLen; i++) {
                if (n < (UINT)TS98_TXQ_FRAME) {
                    S->Data[n] = p[i];
                }
                n++;
            }
            total += (ULONG)BufLen;
        }
        /* A zero-length or unmappable buffer is normal NDIS (trailer/padding);
         * counted by the capture path, skipped here the same way. */

        Next = NULL;
        NdisGetNextBuffer(Buf, &Next);        /* macro: a pointer read */
        if (Next == Buf) {
            /* Self-linked chain: stop. Spinning at DISPATCH is a dead box. */
            S->Truncated = 1;
            Buf = NULL;
            break;
        }
        Buf = Next;
    }
    if (Buf != NULL) {
        S->Truncated = 1;                     /* chain longer than our cap */
    }
    if (total > (ULONG)TS98_TXQ_FRAME) {
        S->Truncated = 1;                     /* frame longer than the slot */
    }
    if (n > (UINT)TS98_TXQ_FRAME) {
        n = (UINT)TS98_TXQ_FRAME;
    }

    S->Len = (ULONG)n;
    S->Seq = Seq;                  /* PUBLISH -- last write of the slot */
}

/*
 * Record an OID operation. Written at ENTRY, before the handler decides
 * anything, so an OID that would have been answered from the default case is
 * still visible. What matters here is who asked and in what order - whether
 * TCP/IP ever comes back to poll this adapter, and whether anything ever SET
 * the packet filter.
 */
static VOID Ts98TraceOid(IN PTS98_ADAPTER A,
                         IN NDIS_OID Oid,
                         IN ULONG Dir,
                         IN ULONG Len)
{
    ULONG idx;

    if (A == NULL) {
        return;
    }
    if (Dir == 0) {
        A->OidQueryCount++;
        if (Oid == OID_GEN_MEDIA_CONNECT_STATUS) {
            A->MediaQueryCount++;
        }
    } else {
        A->OidSetCount++;
    }
    idx = A->OidTotal % TS98_OIDLOG;
    A->OidTotal++;
    A->OidLog[idx].Oid      = (ULONG)Oid;
    A->OidLog[idx].Dir      = Dir;
    A->OidLog[idx].Reserved = 0;
    A->OidLog[idx].Len      = Len;
}

/*
 * Write a ULONG result to a METHOD_BUFFERED caller and set
 * IoStatus.Information to the number of bytes ACTUALLY written.
 *
 * Setting Information without writing is a trap: under METHOD_BUFFERED the
 * completion copies min(Information, OutputBufferLength) bytes out of
 * SystemBuffer, which still holds the caller's own INPUT when input exceeds
 * output — the caller reads back a byte of its own request and calls it a
 * success flag (measured: a run's "queued" values were ten copies of one IP
 * octet).
 *
 * If the caller offered no room, report 0 bytes and write nothing.
 */
static VOID Ts98WriteUlong(IN PIRP Irp,
                           IN PIO_STACK_LOCATION Stack,
                           IN ULONG Value)
{
    if (Irp->AssociatedIrp.SystemBuffer != NULL &&
        Stack->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ULONG)) {
        *(PULONG)Irp->AssociatedIrp.SystemBuffer = Value;
        Irp->IoStatus.Information = sizeof(ULONG);
    } else {
        Irp->IoStatus.Information = 0;
    }
}

/*
 * g98#143: the delivery-ring extraction, shared by READ_FRAME and
 * READ_FRAME_BATCH so the proven single-frame path and the bulk path cannot
 * drift. F is pre-zeroed by the caller; returns TRUE when a frame was handed
 * over (F->Seq != 0), FALSE for "empty right now" or "mid-write".
 */
static BOOLEAN Ts98TxqDeliverOne(PTS98_ADAPTER A, PTS98_FRAME_OUT F)
{
    ULONG          want, seq, tries;
    PTS98_TXQ_SLOT S;

    F->TxTotal   = A->TxTotal;
    F->Delivered = A->TxqDelivered;
    F->Drops     = A->TxqDrops;

    for (tries = 0; tries < 4; tries++) {
        want = A->TxqDeliver;
        if (want == 0) {
            want = 1;               /* first frame is Seq 1 */
        }
        if (want > A->TxTotal) {
            return FALSE;           /* nothing sent yet */
        }
        S  = &A->TxQ[want % (ULONG)TS98_TXQ];
        seq = S->Seq;
        if (seq == 0) {
            return FALSE;           /* mid-write; poll again */
        }
        if (seq != want) {
            /*
             * The frame we wanted is gone -- the producer wrapped
             * the ring before anyone asked for it. Skip forward and
             * account for it, rather than silently resynchronising.
             */
            if (seq > want) {
                F->Gap += seq - want;
                A->TxqDeliver = seq;
            } else {
                /* seq behind us after a wrap: jump past everything */
                F->Gap += A->TxTotal - want + 1;
                A->TxqDeliver = A->TxTotal + 1;
            }
            continue;
        }

        F->Len = S->Len;
        if (F->Len > (ULONG)TS98_TXQ_FRAME) {
            F->Len = (ULONG)TS98_TXQ_FRAME;
        }
        memcpy(F->Data, S->Data, F->Len);

        if (S->Seq != seq) {
            /* Producer rewrote it mid-copy: the bytes are junk. */
            F->Len = 0;
            continue;
        }

        F->Seq       = seq;
        F->Truncated = S->Truncated;
        A->TxqDeliver    = want + 1;
        A->TxqDelivered++;
        return TRUE;
    }
    return FALSE;
}

/* the control device — on-demand, non-DPC, and needed anyway later */

static NTSTATUS Ts98DispatchHandler(IN PDEVICE_OBJECT DeviceObject,
                                    IN PIRP Irp)
{
    PIO_STACK_LOCATION Stack;
    ULONG              Code;

    UNREFERENCED_PARAMETER(DeviceObject);

    Stack = IoGetCurrentIrpStackLocation(Irp);
    Code  = Stack->Parameters.DeviceIoControl.IoControlCode;

    Irp->IoStatus.Information = 0;

    /*
     * CREATE and CLOSE must succeed or the test program can never open the
     * symbolic link. Pointing every major function at one dispatcher is only
     * safe because these two are handled here.
     */
    switch (Stack->MajorFunction) {
    case IRP_MJ_CREATE:
    case IRP_MJ_CLOSE:
        Irp->IoStatus.Status = STATUS_SUCCESS;
        break;

    case IRP_MJ_DEVICE_CONTROL:
        if (Code == TS98_IOC_INJECT || Code == TS98_IOC_INJECT_ARP) {
            ULONG InLen = Stack->Parameters.DeviceIoControl.InputBufferLength;
            PTS98_INJECT_REQ Req;

            /*
             * METHOD_BUFFERED means the I/O manager has already copied the
             * caller's input into SystemBuffer for us, so there is nothing to
             * copy here - just validate the length before trusting it.
             */
            Req = (PTS98_INJECT_REQ)Irp->AssociatedIrp.SystemBuffer;
            if (Req == NULL || InLen < sizeof(TS98_INJECT_REQ)) {
                Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
                break;
            }

            {
                PTS98_ADAPTER A = Ts98CurrentAdapter;
                ULONG i;
                BOOLEAN queued = FALSE;
                BOOLEAN isArp  = (Code == TS98_IOC_INJECT_ARP);

                /*
                 * Queue the frame; the DPC indicates it. Indicating directly
                 * from here returns cleanly but never reaches the bound
                 * protocol on 9x (measured).
                 *
                 * First free slot only: a full queue means the DPC has not
                 * drained, and dropping the newest frame is safer than
                 * overwriting one still pending. The Queued protocol in the
                 * TS98_RX_SLOT comment is what makes this safe without a
                 * spinlock on single-CPU 9x.
                 */
                if (A != NULL) {
                    for (i = 0; i < TS98_RX_SLOTS; i++) {
                        TS98_RX_SLOT  *S = &A->RxSlots[i];
                        NDIS_STATUS    PktStatus = NDIS_STATUS_SUCCESS;
                        PNDIS_PACKET   Pkt = NULL;

                        if (S->Queued != 0) {
                            continue;
                        }

                        /*
                         * Build the packet: fresh descriptor from the pool;
                         * OOB header stamped (NDIS_SET_PACKET_STATUS
                         * sendrcv.c:393, NDIS_SET_PACKET_HEADER_SIZE
                         * init.c:126); frame built into the slot's persistent
                         * bytes; that slot's persistent buffer chained front.
                         */
                        NdisAllocatePacket(&PktStatus, &Pkt,
                                           A->RecvPacketPool);
                        if (PktStatus != NDIS_STATUS_SUCCESS || Pkt == NULL) {
                            continue;
                        }
                        NdisReinitializePacket(Pkt);
                        NDIS_SET_PACKET_HEADER_SIZE(Pkt, TS98_ETH_HLEN);
                        NDIS_SET_PACKET_STATUS(Pkt, NDIS_STATUS_SUCCESS);

                        if (isArp) {
                            Ts98BuildArpFrame(S->Frame, Req);
                        } else {
                            Ts98BuildFrame(S->Frame, Req);
                        }
                        /*
                         * The macro takes the buffer VALUE, not its address
                         * (ndis.h:6468 assigns it straight to a PNDIS_BUFFER;
                         * the sample passes pTCB->Buffer, sendrcv.c:373). It
                         * writes Next on our persistent descriptor - to NULL,
                         * since we reinitialized the packet first.
                         */
                        NdisChainBufferAtFront(Pkt, S->Buffer);

                        S->Packet = Pkt;
                        S->Queued = 1;
                        A->LastId = Req->Id;
                        queued    = TRUE;
                        break;
                    }
                    if (queued) {
                        NdisSetTimer(&A->RecvTimer, 0);
                    }
                }

                /* Report QUEUED, not merely accepted -- a pass must not be
                 * confusable with a silent early return (see Ts98WriteUlong
                 * for why Information must equal the bytes actually
                 * written). */
                Ts98WriteUlong(Irp, Stack, queued ? 1ul : 0ul);
            }
            Irp->IoStatus.Status = STATUS_SUCCESS;

        } else if (Code == TS98_IOC_STATS) {
            ULONG OutLen = Stack->Parameters.DeviceIoControl.OutputBufferLength;
            PTS98_STATS Stats = (PTS98_STATS)Irp->AssociatedIrp.SystemBuffer;

            if (Stats == NULL || OutLen < sizeof(TS98_STATS)) {
                Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            Stats->FramesIndicated = 0;
            Stats->FramesSent      = 0;
            Stats->LastId          = 0;
            Stats->Reserved        = 0;
            if (Ts98CurrentAdapter != NULL) {
                Stats->FramesIndicated = Ts98CurrentAdapter->FramesIndicated;
                Stats->FramesSent      = Ts98CurrentAdapter->FramesSent;
                Stats->LastId          = Ts98CurrentAdapter->LastId;
            }
            Irp->IoStatus.Information = sizeof(TS98_STATS);
            Irp->IoStatus.Status      = STATUS_SUCCESS;

        } else if (Code == TS98_IOC_INJECT_V2) {
            ULONG InLen = Stack->Parameters.DeviceIoControl.InputBufferLength;
            PTS98_INJECT_REQ2 Req2 =
                (PTS98_INJECT_REQ2)Irp->AssociatedIrp.SystemBuffer;
            PTS98_ADAPTER A = Ts98CurrentAdapter;
            BOOLEAN queued = FALSE;

            if (Req2 == NULL || InLen < sizeof(TS98_INJECT_REQ2)) {
                Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
                break;
            }
            if (A != NULL) {
                ULONG i;
                for (i = 0; i < TS98_RX_SLOTS; i++) {
                    TS98_RX_SLOT *S = &A->RxSlots[i];
                    PNDIS_PACKET  Pkt = NULL;

                    if (S->Queued != 0) {
                        continue;
                    }
                    /*
                     * Reuse the slot's own descriptor, allocated once in
                     * MiniportInitialize — a fresh NdisAllocatePacket per
                     * frame drains the pool, because 9x protocols never
                     * return them.
                     *
                     * Reinitialising a descriptor a protocol might still hold
                     * is normally wrong. It is safe HERE because indication on
                     * 9x is synchronous and measured ReturnPacketCount=0 shows
                     * no protocol takes long-lived ownership. A production
                     * driver would recycle on ReturnPacketHandler instead.
                     */
                    Pkt = S->Packet;
                    if (Pkt == NULL) {
                        A->PacketPoolFails++;
                        continue;
                    }
                    NdisReinitializePacket(Pkt);
                    NDIS_SET_PACKET_HEADER_SIZE(Pkt, TS98_ETH_HLEN);
                    NDIS_SET_PACKET_STATUS(Pkt, NDIS_STATUS_SUCCESS);

                    Ts98BuildFrameV2(S->Frame, Req2);
                    NdisChainBufferAtFront(Pkt, S->Buffer);

                    S->Packet = Pkt;
                    S->Queued = 1;
                    A->LastId = Req2->Id;
                    queued    = TRUE;
                    break;
                }
                if (queued) {
                    NdisSetTimer(&A->RecvTimer, 0);
                }
            }
            Ts98WriteUlong(Irp, Stack, queued ? 1ul : 0ul);
            Irp->IoStatus.Status      = STATUS_SUCCESS;

        } else if (Code == TS98_IOC_INJECT_RAW) {
            ULONG InLen = Stack->Parameters.DeviceIoControl.InputBufferLength;
            PTS98_INJECT_RAW Req = (PTS98_INJECT_RAW)Irp->AssociatedIrp.SystemBuffer;
            PTS98_ADAPTER A = Ts98CurrentAdapter;
            BOOLEAN queued = FALSE;
            ULONG need;

            /*
             * The length test is deliberately NOT sizeof(TS98_INJECT_RAW):
             * that is 1544 and would demand a full slot for a 60-byte frame.
             * METHOD_BUFFERED has already copied InLen bytes in, so what must
             * be present is the header plus however much the caller says is
             * valid -- and Len is range-checked before it is ever used as a
             * loop bound, so a hostile or buggy caller cannot walk past the
             * buffer the I/O manager allocated.
             */
            need = (ULONG)(sizeof(ULONG) * 2 + TS98_RAW_MINLEN);
            if (Req == NULL || InLen < need) {
                Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
                break;
            }
            if (A == NULL) {
                Irp->IoStatus.Status = STATUS_DEVICE_NOT_READY;
                break;
            }
            if (Req->Len < TS98_RAW_MINLEN || Req->Len > TS98_RAW_FRAME) {
                A->RawRejected++;
                Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
                break;
            }
            /*
             * ARP ethertyped frames take the CANNED path, not the raw ring:
             * if NdisAdjustBufferLength is ever a no-op, raw frames indicate
             * at the buffer's ALLOCATED length, and IP input tolerates that
             * (it trusts TotalLength) while length-strict ARP input drops
             * them. Routing ARP through the canned queue — the frame must be
             * exactly 60 bytes, gets copied into a free RxSlot and indicated
             * through the 60-byte persistent buffer — works regardless.
             * RawAdjustedObserved on RAWSTATS2 measures whether the adjust
             * takes effect on 9x either way.
             */
            if (Req->Data[12] == 0x08 && Req->Data[13] == 0x06) {
                ULONG   i;
                BOOLEAN aqueued = FALSE;

                if (Req->Len != (ULONG)TS98_FRAME_LEN) {
                    A->ArpRejected++;
                    Ts98WriteUlong(Irp, Stack, 0ul);
                    Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
                    break;
                }
                for (i = 0; i < TS98_RX_SLOTS; i++) {
                    TS98_RX_SLOT *S = &A->RxSlots[i];
                    PNDIS_PACKET  Pkt;
                    ULONG         k;

                    if (S->Queued != 0) {
                        continue;
                    }
                    Pkt = S->Packet;
                    if (Pkt == NULL) {
                        A->PacketPoolFails++;
                        continue;
                    }
                    /* Exactly TS98_FRAME_LEN bytes; Req->Len == 60 is
                     * already guaranteed above, and S->Frame is that size. */
                    for (k = 0; k < (ULONG)TS98_FRAME_LEN; k++) {
                        S->Frame[k] = Req->Data[k];
                    }
                    NdisReinitializePacket(Pkt);
                    NDIS_SET_PACKET_HEADER_SIZE(Pkt, TS98_ETH_HLEN);
                    NDIS_SET_PACKET_STATUS(Pkt, NDIS_STATUS_SUCCESS);
                    NdisChainBufferAtFront(Pkt, S->Buffer);

                    S->Packet  = Pkt;
                    S->Queued = 1;      /* set LAST, same rule as everywhere */
                    A->LastId = Req->Id;
                    aqueued   = TRUE;
                    break;
                }
                if (!aqueued) {
                    A->ArpBusy++;
                } else {
                    A->ArpRouted++;
                }
                if (aqueued) {
                    NdisSetTimer(&A->RecvTimer, 0);
                }
                Ts98WriteUlong(Irp, Stack, aqueued ? 1ul : 0ul);
                Irp->IoStatus.Status = STATUS_SUCCESS;
                break;
            }
            {
                ULONG i;
                /*
                 * Same discipline as the INJECT_V2 path: reuse the slot's
                 * persistent descriptor, stamp the OOB header and status,
                 * chain the persistent buffer, set Queued LAST, and arm the
                 * receive timer from THIS context -- armed from
                 * MiniportInitialize it never fires.
                 */
                for (i = 0; i < TS98_RAW_SLOTS; i++) {
                    TS98_RAW_SLOT *R = &A->RawSlots[i];
                    PNDIS_PACKET   Pkt;
                    ULONG k;

                    if (R->Queued != 0) {
                        A->RawBusy++;
                        continue;
                    }
                    Pkt = R->Packet;
                    if (Pkt == NULL) {
                        A->PacketPoolFails++;
                        continue;
                    }
                    /*
                     * Byte-at-a-time and capped by the validated Len: there
                     * is no CRT memcpy to trust here, and this way a bad Len
                     * cannot write outside the slot it is bounded by.
                     */
                    for (k = 0; k < Req->Len; k++) {
                        R->Frame[k] = Req->Data[k];
                    }
                    R->Len = Req->Len;
                    NdisReinitializePacket(Pkt);
                    NDIS_SET_PACKET_HEADER_SIZE(Pkt, TS98_ETH_HLEN);
                    NDIS_SET_PACKET_STATUS(Pkt, NDIS_STATUS_SUCCESS);
                    NdisChainBufferAtFront(Pkt, R->Buffer);

                    R->Queued   = 1;
                    A->RawInjected++;
                    A->RawLastLen = Req->Len;
                    if (Req->Len > A->RawMaxLen) {
                        A->RawMaxLen = Req->Len;
                    }
                    A->LastId = Req->Id;
                    queued    = TRUE;
                    break;
                }
                if (queued) {
                    NdisSetTimer(&A->RecvTimer, 0);
                }
            }
            /* Report QUEUED, not merely accepted -- same rule as every other
             * inject here: a pass must not be confusable with a silent
             * early return. */
            Ts98WriteUlong(Irp, Stack, queued ? 1ul : 0ul);
            Irp->IoStatus.Status = STATUS_SUCCESS;

        } else if (Code == TS98_IOC_RAWSTATS) {
            ULONG OutLen = Stack->Parameters.DeviceIoControl.OutputBufferLength;
            PTS98_RAW_STATS RS = (PTS98_RAW_STATS)Irp->AssociatedIrp.SystemBuffer;
            PTS98_ADAPTER A = Ts98CurrentAdapter;

            if (RS == NULL || OutLen < sizeof(TS98_RAW_STATS)) {
                Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            memset(RS, 0, sizeof(*RS));
            if (A != NULL) {
                RS->RawInjected  = A->RawInjected;
                RS->RawIndicated = A->RawIndicated;
                RS->RawBusy      = A->RawBusy;
                RS->RawRejected  = A->RawRejected;
                RS->RawLastLen   = A->RawLastLen;
                RS->RawMaxLen    = A->RawMaxLen;
            }
            Irp->IoStatus.Information = sizeof(TS98_RAW_STATS);
            Irp->IoStatus.Status      = STATUS_SUCCESS;

        } else if (Code == TS98_IOC_RAWSTATS2) {
            ULONG OutLen = Stack->Parameters.DeviceIoControl.OutputBufferLength;
            PTS98_RAW_STATS2 RS2 = (PTS98_RAW_STATS2)Irp->AssociatedIrp.SystemBuffer;
            PTS98_ADAPTER    A   = Ts98CurrentAdapter;

            if (RS2 == NULL || OutLen < sizeof(TS98_RAW_STATS2)) {
                Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            memset(RS2, 0, sizeof(*RS2));
            if (A != NULL) {
                RS2->RawInjected         = A->RawInjected;
                RS2->RawIndicated        = A->RawIndicated;
                RS2->RawBusy             = A->RawBusy;
                RS2->RawRejected         = A->RawRejected;
                RS2->RawLastLen          = A->RawLastLen;
                RS2->RawMaxLen           = A->RawMaxLen;
                RS2->ArpRouted           = A->ArpRouted;
                RS2->ArpRejected         = A->ArpRejected;
                RS2->ArpBusy             = A->ArpBusy;
                RS2->RawAdjustedObserved = A->RawAdjustedObserved;
            }
            Irp->IoStatus.Information = sizeof(TS98_RAW_STATS2);
            Irp->IoStatus.Status      = STATUS_SUCCESS;

        } else if (Code == TS98_IOC_LIFESTATS) {
            ULONG OutLen = Stack->Parameters.DeviceIoControl.OutputBufferLength;
            PTS98_LIFE_STATS LS = (PTS98_LIFE_STATS)Irp->AssociatedIrp.SystemBuffer;

            if (LS == NULL || OutLen < sizeof(TS98_LIFE_STATS)) {
                Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            NdisMoveMemory(LS, &Ts98Life, sizeof(TS98_LIFE_STATS));
            Irp->IoStatus.Information = sizeof(TS98_LIFE_STATS);
            Irp->IoStatus.Status      = STATUS_SUCCESS;

        } else if (Code == TS98_IOC_GET_MAC) {
            ULONG OutLen = Stack->Parameters.DeviceIoControl.OutputBufferLength;
            PTS98_MAC_INFO MI = (PTS98_MAC_INFO)Irp->AssociatedIrp.SystemBuffer;
            PTS98_ADAPTER  A  = Ts98CurrentAdapter;

            if (MI == NULL || OutLen < sizeof(TS98_MAC_INFO)) {
                Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            memset(MI, 0, sizeof(*MI));
            if (A != NULL) {
                NdisMoveMemory(MI->Mac, A->StationMac, 6);
                MI->Source    = A->MacFromConfig;
                MI->RawLen    = A->MacRawLen;
                NdisMoveMemory(MI->Raw, A->MacRaw, 16);
                MI->MacStatus = A->MacStatus;
            } else {
                /* No adapter yet: report the fallback honestly as source 0. */
                NdisMoveMemory(MI->Mac, Ts98MacDefault, 6);
            }
            Irp->IoStatus.Information = sizeof(TS98_MAC_INFO);
            Irp->IoStatus.Status      = STATUS_SUCCESS;

        } else if (Code == TS98_IOC_STATS2) {
            ULONG OutLen = Stack->Parameters.DeviceIoControl.OutputBufferLength;
            PTS98_STATS2 S2 = (PTS98_STATS2)Irp->AssociatedIrp.SystemBuffer;
            PTS98_ADAPTER A = Ts98CurrentAdapter;

            if (S2 == NULL || OutLen < sizeof(TS98_STATS2)) {
                Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            memset(S2, 0, sizeof(*S2));
            S2->BuildTag = TS98_BUILD_TAG;
            if (A != NULL) {
                S2->FramesIndicated   = A->FramesIndicated;
                S2->FramesSent        = A->FramesSent;
                S2->LastId            = A->LastId;
                S2->PacketFilter      = A->PacketFilter;
                S2->FilterSetCount    = A->FilterSetCount;
                S2->MediaQueryCount   = A->MediaQueryCount;
                S2->ReturnPacketCount = A->ReturnPacketCount;
                S2->PacketPoolFails   = A->PacketPoolFails;
                S2->OidQueryCount     = A->OidQueryCount;
                S2->OidSetCount       = A->OidSetCount;
                S2->SendCaptureCount  = A->SendCaptureCount;
                S2->SendCaptureMisses = A->SendCaptureMisses;
                S2->CaptureEnabled    = A->CaptureEnabled;
                S2->MediaState        = A->MediaState;
                S2->TxTotal           = A->TxTotal;
                /* Delivery-ring health; TxqDrops matters most -- a consumer
                 * that fell behind must never report a clean run. */
                S2->TxqDepth          = (ULONG)TS98_TXQ;
                S2->TxqDelivered      = A->TxqDelivered;
                S2->TxqDrops          = A->TxqDrops;
                S2->TxqFails          = A->TxqFails;
            }
            Irp->IoStatus.Information = sizeof(TS98_STATS2);
            Irp->IoStatus.Status      = STATUS_SUCCESS;

        } else if (Code == TS98_IOC_READ_RING) {
            ULONG OutLen = Stack->Parameters.DeviceIoControl.OutputBufferLength;
            PTS98_RING_DUMP D = (PTS98_RING_DUMP)Irp->AssociatedIrp.SystemBuffer;
            PTS98_ADAPTER A = Ts98CurrentAdapter;
            ULONG n, i, start;

            if (D == NULL || OutLen < sizeof(TS98_RING_DUMP)) {
                Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            memset(D, 0, sizeof(*D));
            if (A != NULL) {
                D->Total = A->TxTotal;
                n = (A->TxTotal < (ULONG)TS98_TX_RING)
                        ? A->TxTotal : (ULONG)TS98_TX_RING;
                start = (A->TxTotal < (ULONG)TS98_TX_RING)
                        ? 0 : (A->TxTotal % (ULONG)TS98_TX_RING);
                for (i = 0; i < n; i++) {
                    D->E[i] = A->TxRing[(start + i) % (ULONG)TS98_TX_RING];
                }
                D->Entries = n;
            }
            Irp->IoStatus.Information = sizeof(TS98_RING_DUMP);
            Irp->IoStatus.Status      = STATUS_SUCCESS;

        } else if (Code == TS98_IOC_READ_FRAME) {
            /*
             * Hand the caller the oldest frame no one has read yet. See
             * TS98_FRAME_OUT for the contract and Ts98QueueSend for the
             * seqlock this pairs with.
             *
             * Nothing blocks: Seq 0 with STATUS_SUCCESS means "empty right
             * now". Gap counts frames lost getting here and is reported on
             * every call, including the empty ones, so a slow consumer is
             * visible even in a run that looks like it received nothing.
             */
            ULONG            OutLen = Stack->Parameters.DeviceIoControl.OutputBufferLength;
            PTS98_FRAME_OUT  F      = (PTS98_FRAME_OUT)Irp->AssociatedIrp.SystemBuffer;
            PTS98_ADAPTER    A      = Ts98CurrentAdapter;

            if (F == NULL || OutLen < sizeof(TS98_FRAME_OUT)) {
                Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            memset(F, 0, sizeof(*F));

            if (A != NULL) {
                Ts98TxqDeliverOne(A, F);
            }
            Irp->IoStatus.Information = sizeof(TS98_FRAME_OUT);
            Irp->IoStatus.Status      = STATUS_SUCCESS;

        } else if (Code == TS98_IOC_READ_FRAME_BATCH) {
            ULONG          InLen    = Stack->Parameters.DeviceIoControl.InputBufferLength;
            ULONG          OutLen   = Stack->Parameters.DeviceIoControl.OutputBufferLength;
            PUCHAR         Buf      = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
            PTS98_ADAPTER  A        = Ts98CurrentAdapter;
            ULONG          maxCount, count = 0, slot;
            PTS98_FRAME_OUT F;

            if (Buf == NULL || InLen < sizeof(ULONG)) {
                Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
                break;
            }
            if (OutLen < sizeof(ULONG)) {
                Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            maxCount = *(PULONG)Buf;
            if (maxCount == 0 || maxCount > (ULONG)TS98_TXQ) {
                maxCount = (ULONG)TS98_TXQ;
            }
            memset(Buf, 0, OutLen);
            if (A != NULL) {
                while (count < maxCount) {
                    slot = (ULONG)sizeof(ULONG) + count * (ULONG)sizeof(TS98_FRAME_OUT);
                    if (slot + (ULONG)sizeof(TS98_FRAME_OUT) > OutLen) {
                        break;              /* caller's buffer ran out */
                    }
                    F = (PTS98_FRAME_OUT)(Buf + slot);
                    if (!Ts98TxqDeliverOne(A, F)) {
                        break;
                    }
                    count++;
                }
            }
            *(PULONG)Buf = count;
            Irp->IoStatus.Information = (ULONG)sizeof(ULONG) + count * (ULONG)sizeof(TS98_FRAME_OUT);
            Irp->IoStatus.Status      = STATUS_SUCCESS;

        } else if (Code == TS98_IOC_READ_OIDLOG) {
            ULONG OutLen = Stack->Parameters.DeviceIoControl.OutputBufferLength;
            PTS98_OID_DUMP D = (PTS98_OID_DUMP)Irp->AssociatedIrp.SystemBuffer;
            PTS98_ADAPTER A = Ts98CurrentAdapter;
            ULONG n, i, start;

            if (D == NULL || OutLen < sizeof(TS98_OID_DUMP)) {
                Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            memset(D, 0, sizeof(*D));
            if (A != NULL) {
                D->Total = A->OidTotal;
                n = (A->OidTotal < (ULONG)TS98_OIDLOG)
                        ? A->OidTotal : (ULONG)TS98_OIDLOG;
                start = (A->OidTotal < (ULONG)TS98_OIDLOG)
                        ? 0 : (A->OidTotal % (ULONG)TS98_OIDLOG);
                for (i = 0; i < n; i++) {
                    D->E[i] = A->OidLog[(start + i) % (ULONG)TS98_OIDLOG];
                }
                D->Entries = n;
            }
            Irp->IoStatus.Information = sizeof(TS98_OID_DUMP);
            Irp->IoStatus.Status      = STATUS_SUCCESS;

        } else if (Code == TS98_IOC_SET_CAPTURE) {
            ULONG  InLen = Stack->Parameters.DeviceIoControl.InputBufferLength;
            PULONG V     = (PULONG)Irp->AssociatedIrp.SystemBuffer;
            PTS98_ADAPTER A = Ts98CurrentAdapter;

            if (V == NULL || InLen < sizeof(ULONG)) {
                Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
                break;
            }
            if (A != NULL) {
                A->CaptureEnabled = (*V != 0) ? 1u : 0u;
            }
            Irp->IoStatus.Information = 0;
            Irp->IoStatus.Status      = STATUS_SUCCESS;

        } else {
            Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        }
        break;

    default:
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Irp->IoStatus.Status;
}

static PDRIVER_DISPATCH Ts98Dispatch[IRP_MJ_MAXIMUM_FUNCTION + 1];

static VOID Ts98FillDispatchTable(VOID)
{
    ULONG i;
    for (i = 0; i < ARRAYSIZE(Ts98Dispatch); i++) {
        Ts98Dispatch[i] = Ts98DispatchHandler;
    }
}

/* miniport handlers */

NDIS_STATUS Ts98MiniportInitialize(
    OUT PNDIS_STATUS OpenErrorStatus,
    OUT PUINT        SelectedMediumIndex,
    IN  PNDIS_MEDIUM MediumArray,
    IN  UINT         MediumArraySize,
    IN  NDIS_HANDLE  AdapterHandle,
    IN  NDIS_HANDLE  WrapperConfigurationContext)
{
    PTS98_ADAPTER  A;
    NDIS_STATUS    Status;
    UNICODE_STRING DevName;
    UNICODE_STRING SymName;

    UNREFERENCED_PARAMETER(OpenErrorStatus);
    UNREFERENCED_PARAMETER(MediumArray);
    UNREFERENCED_PARAMETER(MediumArraySize);

    if (SelectedMediumIndex != NULL) {
        *SelectedMediumIndex = 0;
    }

    /*
     * NdisAllocateMemoryWithTag is (OUT PVOID*, Length, Tag) and RETURNS the
     * status — it does not return the pointer. ndis.h:6656.
     */
    A = NULL;
    Status = NdisAllocateMemoryWithTag((PVOID *)&A, sizeof(*A), TS98_MEM_TAG);
    if (Status != NDIS_STATUS_SUCCESS || A == NULL) {
        return NDIS_STATUS_RESOURCES;
    }
    memset(A, 0, sizeof(*A));

    /*
     * NOTE the parameter naming. ndis.h calls this fifth argument
     * MiniportAdapterContext, but it is what NdisMSetAttributesEx wants as
     * its MiniportAdapterHandle — every working NDIS 5 miniport passes it
     * straight through. Trust the usage, not the header's name.
     */
    A->AdapterHandle = AdapterHandle;

    /*
     * The link is connected from the instant the adapter exists - that is the
     * honest answer for a virtual adapter with no cable. Seeding the enum
     * here means OID_GEN_MEDIA_CONNECT_STATUS says "connected" from t=0,
     * instead of the memset zero (which reads as NdisMediaStateDisconnected).
     * The seed IS the link state: this build sends no
     * media-connect indication at all (see the link-state note above).
     */
    A->MediaState = NdisMediaStateConnected;

    /*
     * The station address, from the INF's NetworkAddress parameter, before
     * anything can query it or stamp a frame — the same connection key the
     * adapter's Advanced page writes.
     */
    Ts98ReadStationMac(A, WrapperConfigurationContext);

    /*
     * NdisInterfaceInternal, NOT NdisInterfacePci: we are a root-enumerated
     * virtual adapter and there is no bus to claim.
     *
     * NdisMSetAttributesEx returns VOID (ndis.h:10778). It cannot fail, so
     * there is nothing to check here.
     */
    NdisMSetAttributesEx(A->AdapterHandle,
                         (NDIS_HANDLE)A,
                         0,
                         NDIS_ATTRIBUTE_IGNORE_PACKET_TIMEOUT |
                         NDIS_ATTRIBUTE_IGNORE_REQUEST_TIMEOUT,
                         NdisInterfaceInternal);

    Ts98CurrentAdapter = A;
    Ts98Life.InitCount++;
    Ts98Life.LastEvent = 1;
    Ts98FillDispatchTable();

    DevName.Buffer        = Ts98DevNameBuf;
    DevName.Length        = (USHORT)(sizeof(Ts98DevNameBuf) - sizeof(WCHAR));
    DevName.MaximumLength = (USHORT)sizeof(Ts98DevNameBuf);

    SymName.Buffer        = Ts98SymNameBuf;
    SymName.Length        = (USHORT)(sizeof(Ts98SymNameBuf) - sizeof(WCHAR));
    SymName.MaximumLength = (USHORT)sizeof(Ts98SymNameBuf);

    /*
     * First argument is the WRAPPER handle from DriverEntry, not the adapter
     * and not the wrapper-configuration context. ndis.h:10405.
     *
     * A failure here is not fatal for the load test — the indication path
     * still works — but it IS fatal for step 3, because then nothing can
     * trigger the injection. Record it and keep going.
     */
    Status = NdisMRegisterDevice(Ts98Wrapper,
                                 &DevName,
                                 &SymName,
                                 Ts98Dispatch,
                                 &A->DeviceObject,
                                 &A->NdisDeviceHandle);
    if (Status != NDIS_STATUS_SUCCESS) {
        A->DeviceObject     = NULL;
        A->NdisDeviceHandle = NULL;
    }

    /*
     * Initialize the receive-indication timer, NOT armed here — the inject
     * path fires it when a frame is queued. NdisInitializeTimer (3-arg,
     * NDIS_TIMER). No indication happens in Initialize itself: forbidden for
     * a serialized miniport (kills the guest at the next boot, measured);
     * initializing a timer is setup, not indication.
     */
    NdisInitializeTimer(&A->RecvTimer,
                        (PNDIS_TIMER_FUNCTION)Ts98RecvIndicateDpc,
                        (PVOID)A);

    /*
     * The packet-indication form needs two pools.
     *
     * RecvPacketPool: packet descriptors with room for the OOB
     * header/status the protocols read — PROTOCOL_RESERVED_SIZE_IN_PACKET
     * (ndis.h:8319) is the documented minimum for
     * NdisMIndicateReceivePacket indications.
     *
     * BufferPool: one descriptor per slot pointing at that slot's
     * persistent Frame bytes (inside the adapter allocation, so they
     * outlive every packet chained to them).
     */
    Status = NDIS_STATUS_SUCCESS;
    NdisAllocateBufferPool(&Status, &A->BufferPool, TS98_RX_SLOTS);
    if (Status != NDIS_STATUS_SUCCESS) {
        return NDIS_STATUS_RESOURCES;
    }

    Status = NDIS_STATUS_SUCCESS;
    NdisAllocatePacketPool(&Status, &A->RecvPacketPool, TS98_RX_SLOTS,
                           PROTOCOL_RESERVED_SIZE_IN_PACKET);
    if (Status != NDIS_STATUS_SUCCESS) {
        NdisFreeBufferPool(A->BufferPool);
        A->BufferPool = NULL;
        return NDIS_STATUS_RESOURCES;
    }

    {
        ULONG j;
        for (j = 0; j < TS98_RX_SLOTS; j++) {
            TS98_RX_SLOT *S = &A->RxSlots[j];

            Status = NDIS_STATUS_SUCCESS;
            NdisAllocateBuffer(&Status, &S->Buffer, A->BufferPool,
                               (PVOID)S->Frame, TS98_FRAME_LEN);
            if (Status == NDIS_STATUS_SUCCESS && S->Buffer != NULL) {
                /*
                 * ONE packet descriptor per slot, allocated here once and
                 * reused for the life of the bind. A fresh NdisAllocatePacket
                 * per frame on the NDIS 5 rule that protocols hand packets
                 * back through ReturnPacketHandler drains the pool instead:
                 * ReturnPacketCount measured 0 on 98 SE, so injection would
                 * stop dead at the pool depth. Reusing one descriptor per
                 * slot makes pool depth irrelevant to the inject count.
                 */
                Status = NDIS_STATUS_SUCCESS;
                NdisAllocatePacket(&Status, &S->Packet, A->RecvPacketPool);
            }
            if (Status != NDIS_STATUS_SUCCESS || S->Buffer == NULL ||
                S->Packet == NULL) {
                /*
                 * Partial failure: give back every descriptor we do have,
                 * then the pools, then fail the bind. Init failure means NDIS
                 * will NOT call Halt, so cleanup has to be complete here.
                 */
                ULONG k;
                for (k = 0; k <= j; k++) {
                    if (A->RxSlots[k].Packet != NULL) {
                        NdisFreePacket(A->RxSlots[k].Packet);
                        A->RxSlots[k].Packet = NULL;
                    }
                    if (A->RxSlots[k].Buffer != NULL) {
                        NdisFreeBuffer(A->RxSlots[k].Buffer);
                        A->RxSlots[k].Buffer = NULL;
                    }
                }
                NdisFreeBufferPool(A->BufferPool);
                A->BufferPool = NULL;
                NdisFreePacketPool(A->RecvPacketPool);
                A->RecvPacketPool = NULL;
                return NDIS_STATUS_RESOURCES;
            }
        }
    }

    /*
     * The raw full-frame receive ring: its own pools and descriptors,
     * allocated once for the life of the bind, exactly like the canned ring
     * — including the partial-failure cleanup, because a failed Initialize
     * means NDIS will NOT call Halt, so anything allocated here must be
     * given back here or it leaks for the session.
     *
     * The buffer is described as TS98_RAW_FRAME bytes and its length is
     * adjusted per indication in the DPC, so one descriptor serves every
     * frame size.
     */
    Status = NDIS_STATUS_SUCCESS;
    NdisAllocateBufferPool(&Status, &A->RawBufferPool, TS98_RAW_SLOTS);
    if (Status != NDIS_STATUS_SUCCESS) {
        return NDIS_STATUS_RESOURCES;
    }

    Status = NDIS_STATUS_SUCCESS;
    NdisAllocatePacketPool(&Status, &A->RawPacketPool, TS98_RAW_SLOTS,
                           PROTOCOL_RESERVED_SIZE_IN_PACKET);
    if (Status != NDIS_STATUS_SUCCESS) {
        NdisFreeBufferPool(A->RawBufferPool);
        A->RawBufferPool = NULL;
        return NDIS_STATUS_RESOURCES;
    }

    {
        ULONG j;
        for (j = 0; j < TS98_RAW_SLOTS; j++) {
            TS98_RAW_SLOT *R = &A->RawSlots[j];

            Status = NDIS_STATUS_SUCCESS;
            NdisAllocateBuffer(&Status, &R->Buffer, A->RawBufferPool,
                               (PVOID)R->Frame, TS98_RAW_FRAME);
            if (Status == NDIS_STATUS_SUCCESS && R->Buffer != NULL) {
                Status = NDIS_STATUS_SUCCESS;
                NdisAllocatePacket(&Status, &R->Packet, A->RawPacketPool);
            }
            if (Status != NDIS_STATUS_SUCCESS || R->Buffer == NULL ||
                R->Packet == NULL) {
                ULONG k;
                for (k = 0; k <= j; k++) {
                    if (A->RawSlots[k].Packet != NULL) {
                        NdisFreePacket(A->RawSlots[k].Packet);
                        A->RawSlots[k].Packet = NULL;
                    }
                    if (A->RawSlots[k].Buffer != NULL) {
                        NdisFreeBuffer(A->RawSlots[k].Buffer);
                        A->RawSlots[k].Buffer = NULL;
                    }
                }
                NdisFreeBufferPool(A->RawBufferPool);
                A->RawBufferPool = NULL;
                NdisFreePacketPool(A->RawPacketPool);
                A->RawPacketPool = NULL;
                return NDIS_STATUS_RESOURCES;
            }
        }
    }

    return NDIS_STATUS_SUCCESS;
}

/* NDIS calls this on a protocol rebind, parameter change, or media
 * renegotiation; we have no link state to read, so plain success loses
 * nothing -- the OID path still answers "connected" honestly.
 *
 * Do NOT indicate link status from here (or Initialize/Halt): a previous
 * build did, and the guest died at the next boot. Link state lives in
 * QueryInformation only.
 *
 * The handler is ReconfigureHandler, NOT RestartHandler (the NDIS 5.1 name
 * does not exist in this NDIS 5.0 DDK), and W_RECONFIGURE_HANDLER has no
 * PBOOLEAN -- it looks like Reset's signature but is not. */
NDIS_STATUS Ts98MiniportReconfigure(OUT PNDIS_STATUS OpenErrorStatus,
                                    IN  NDIS_HANDLE MiniportAdapterContext,
                                    IN  NDIS_HANDLE WrapperConfigurationContext)
{
    PTS98_ADAPTER A = (PTS98_ADAPTER)MiniportAdapterContext;

    UNREFERENCED_PARAMETER(WrapperConfigurationContext);

    if (OpenErrorStatus != NULL) {
        *OpenErrorStatus = NDIS_STATUS_SUCCESS;
    }

    UNREFERENCED_PARAMETER(A);
    return NDIS_STATUS_SUCCESS;
}

VOID Ts98MiniportHalt(IN NDIS_HANDLE MiniportAdapterContext)
{
    PTS98_ADAPTER A = (PTS98_ADAPTER)MiniportAdapterContext;

    if (A == NULL) {
        return;
    }

    /*
     * Cancel the receive timer FIRST — so its DPC can never fire against
     * freed memory. No NdisMIndicateStatus here either: forbidden in Halt
     * for serialized AND deserialized miniports.
     */
    {
        BOOLEAN bCancelled;
        NdisCancelTimer(&A->RecvTimer, &bCancelled);
    }

    /*
     * Packets queued but NOT yet indicated are ours to free; ones already
     * indicated belong to the protocols until ReturnPacket — by Halt time
     * NDIS is tearing the binding down, so we must not touch them. Then the
     * pools.
     */
    {
        ULONG i;
        for (i = 0; i < TS98_RX_SLOTS; i++) {
            TS98_RX_SLOT *S = &A->RxSlots[i];
            /* Every slot owns its descriptor for the whole bind, so all
             * TS98_RX_SLOTS are ours to free here. */
            if (S->Packet != NULL) {
                NdisFreePacket(S->Packet);
            }
            S->Packet = NULL;
            S->Queued = 0;
        }
    }
    /*
     * Same discipline as the canned ring: every raw slot owns its
     * descriptor for the whole bind, so all TS98_RAW_SLOTS are ours to free
     * here; indicated packets are the protocols' business and are left
     * alone.
     */
    {
        ULONG i;
        for (i = 0; i < TS98_RAW_SLOTS; i++) {
            if (A->RawSlots[i].Packet != NULL) {
                NdisFreePacket(A->RawSlots[i].Packet);
            }
            A->RawSlots[i].Packet = NULL;
            A->RawSlots[i].Queued = 0;
        }
    }
    if (A->RawBufferPool != NULL) {
        NdisFreeBufferPool(A->RawBufferPool);
        A->RawBufferPool = NULL;
    }
    if (A->RawPacketPool != NULL) {
        NdisFreePacketPool(A->RawPacketPool);
        A->RawPacketPool = NULL;
    }

    if (A->BufferPool != NULL) {
        NdisFreeBufferPool(A->BufferPool);
        A->BufferPool = NULL;
    }
    if (A->RecvPacketPool != NULL) {
        NdisFreePacketPool(A->RecvPacketPool);
        A->RecvPacketPool = NULL;
    }

    if (A->NdisDeviceHandle != NULL) {
        NdisMDeregisterDevice(A->NdisDeviceHandle);
        A->NdisDeviceHandle = NULL;
    }
    if (Ts98CurrentAdapter == A) {
        Ts98CurrentAdapter = NULL;
    }
    Ts98Life.HaltCount++;
    Ts98Life.LastEvent = 2;
    NdisFreeMemory(A, sizeof(*A), 0);
}

/*
 * The protocol is done with a packet we indicated — hand it back to the
 * pool. NdisReturnPacket (singular) does not exist in this DDK; the export
 * is NdisReturnPackets (ndis.h:8323), an array form, so we pass the address
 * of our one packet and a count of 1.
 *
 * The packet's buffer chain still points at the slot's persistent Frame
 * bytes; deliberate — the next NdisReinitializePacket on a recycled
 * descriptor detaches it, and the descriptor is never freed until Halt.
 */
VOID Ts98MiniportReturnPacket(IN NDIS_HANDLE MiniportAdapterContext,
                              IN PNDIS_PACKET Packet)
{
    PNDIS_PACKET  P = Packet;
    PTS98_ADAPTER A = (PTS98_ADAPTER)MiniportAdapterContext;

    /*
     * Count returns: if protocols never give packets back, the pool drains
     * and injection stops succeeding silently after enough frames.
     * PacketPoolFails is the other half of that.
     */
    if (A != NULL) {
        A->ReturnPacketCount++;
    }

    if (P != NULL) {
        NdisReturnPackets(&P, 1);
    }
}

NDIS_STATUS Ts98MiniportReset(OUT PBOOLEAN AddressingReset,
                              IN  NDIS_HANDLE MiniportAdapterContext)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    Ts98Life.ResetCount++;
    Ts98Life.LastEvent = 3;
    if (AddressingReset != NULL) {
        *AddressingReset = FALSE;
    }
    return NDIS_STATUS_SUCCESS;
}

/*
 * Accept and drop. Completing SYNCHRONOUSLY is deliberate: calling
 * NdisMSendComplete later, from a DPC, resets NDIS.VXD on 9x.
 */
NDIS_STATUS Ts98MiniportSend(IN NDIS_HANDLE MiniportAdapterContext,
                             IN PNDIS_PACKET Packet,
                             IN UINT Flags)
{
    PTS98_ADAPTER A = (PTS98_ADAPTER)MiniportAdapterContext;

    UNREFERENCED_PARAMETER(Flags);

    /*
     * The counter is the round-trip signal: a frame appearing here after an
     * inject means the OS accepted the upward indication and transmitted a
     * reply down through us (read against an idle baseline). When capture is
     * enabled the bytes are kept too, so a count can be turned into a frame.
     *
     * Completing SYNCHRONOUSLY (returning SUCCESS, never deferring) is
     * deliberate: calling NdisMSendComplete later, from a DPC, resets
     * NDIS.VXD on 9x.
     */
    if (A != NULL) {
        A->FramesSent++;
        if (A->CaptureEnabled) {
            /*
             * TxTotal is incremented INSIDE Ts98CaptureSend, and only when it
             * actually got a first buffer. Comparing it before and after is how
             * the queue path learns "this send was captured, Seq is this" --
             * without changing the proven capture function's signature.
             */
            ULONG seqBefore = A->TxTotal;
            Ts98CaptureSend(A, Packet);
            if (A->TxTotal != seqBefore) {
                Ts98QueueSend(A, Packet, A->TxTotal);
            }
        }
    }
    return NDIS_STATUS_SUCCESS;
}

/*
 * The OIDs this driver answers with real values, in this order. Everything
 * NOT in this list keeps the default-case answer (see the query handler).
 */
static const NDIS_OID Ts98SupportedOids[] = {
    OID_GEN_SUPPORTED_LIST,
    OID_GEN_HARDWARE_STATUS,
    OID_GEN_MEDIA_SUPPORTED,
    OID_GEN_MEDIA_IN_USE,
    OID_GEN_MAXIMUM_LOOKAHEAD,
    OID_GEN_CURRENT_LOOKAHEAD,
    OID_GEN_MAXIMUM_FRAME_SIZE,
    OID_GEN_MAXIMUM_TOTAL_SIZE,
    OID_GEN_LINK_SPEED,
    OID_GEN_TRANSMIT_BUFFER_SPACE,
    OID_GEN_RECEIVE_BUFFER_SPACE,
    OID_GEN_TRANSMIT_BLOCK_SIZE,
    OID_GEN_RECEIVE_BLOCK_SIZE,
    OID_GEN_CURRENT_PACKET_FILTER,
    OID_GEN_PROTOCOL_OPTIONS,
    OID_GEN_MAC_OPTIONS,
    OID_GEN_MEDIA_CONNECT_STATUS,
    OID_802_3_PERMANENT_ADDRESS,
    OID_802_3_CURRENT_ADDRESS,
    OID_802_3_MULTICAST_LIST,
    OID_802_3_MAC_OPTIONS,
    OID_802_3_RCV_ERROR_ALIGNMENT,
    OID_802_3_XMIT_ONE_COLLISION,
    OID_802_3_XMIT_MORE_COLLISIONS,
    OID_802_3_XMIT_DEFERRED,
    OID_802_3_XMIT_MAX_COLLISIONS,
    OID_802_3_RCV_OVERRUN,
    OID_802_3_XMIT_UNDERRUN,
    OID_802_3_XMIT_HEARTBEAT_FAILURE,
    OID_802_3_XMIT_TIMES_CRS_LOST,
    OID_802_3_XMIT_LATE_COLLISIONS,
};

/*
 * Answer the full well-formed OID set instead of a zero-byte default:
 * SUPPORTED_LIST, HARDWARE_STATUS=Ready, MEDIA=NdisMedium802_3, the station
 * MAC (a zero MAC breaks the stack's RX filtering), LOOKAHEAD/BLOCK sizes,
 * and the STORED packet filter. OIDs OUTSIDE Ts98SupportedOids keep the
 * zero-byte default — NOT_SUPPORTED for them crashed the guest at boot in
 * three builds, and it is not portable to this 9x wrapper.
 */
NDIS_STATUS Ts98MiniportQueryInformation(
    IN  NDIS_HANDLE MiniportAdapterContext,
    IN  NDIS_OID    Oid,
    IN  PVOID       InformationBuffer,
    IN  ULONG       InformationBufferLength,
    OUT PULONG      BytesWritten,
    OUT PULONG      BytesNeeded)
{
    PTS98_ADAPTER A = (PTS98_ADAPTER)MiniportAdapterContext;
    ULONG         Value;
    NDIS_MEDIUM   Medium;
    PVOID         pInfo;
    ULONG         CopyLen;

    if (BytesWritten != NULL) {
        *BytesWritten = 0;
    }
    if (BytesNeeded != NULL) {
        *BytesNeeded = 0;
    }
    if (A == NULL) {
        return NDIS_STATUS_NOT_SUPPORTED;
    }

    /* Record the ask before answering it. */
    Ts98TraceOid(A, Oid, 0, (ULONG)InformationBufferLength);

    pInfo   = NULL;
    CopyLen = 0;

    switch (Oid) {
    case OID_GEN_SUPPORTED_LIST:
        pInfo   = (PVOID)Ts98SupportedOids;
        CopyLen = (ULONG)sizeof(Ts98SupportedOids);
        break;

    case OID_GEN_HARDWARE_STATUS:
        Value   = (ULONG)NdisHardwareStatusReady;
        pInfo   = &Value;
        CopyLen = sizeof(Value);
        break;

    case OID_GEN_MEDIA_SUPPORTED:
    case OID_GEN_MEDIA_IN_USE:
        /*
         * NdisMedium802_3 — the NDIS_MEDIUM enum name present in this DDK's
         * ntddndis.h; NDIS_MEDIA_802_3 / NdisPhysicalMedium802_3 do not exist.
         */
        Medium  = NdisMedium802_3;
        pInfo   = &Medium;
        CopyLen = sizeof(Medium);
        break;

    case OID_GEN_MEDIA_CONNECT_STATUS:
        Value   = A->MediaState;
        pInfo   = &Value;
        CopyLen = sizeof(Value);
        break;

    case OID_GEN_CURRENT_LOOKAHEAD:
    case OID_GEN_MAXIMUM_LOOKAHEAD:
    case OID_GEN_TRANSMIT_BLOCK_SIZE:
    case OID_GEN_RECEIVE_BLOCK_SIZE:
        /*
         * A packet-form driver gives the maximum total packet size
         * excluding the Ethernet header: the MTU we advertise.
         */
        Value   = TS98_MTU;
        pInfo   = &Value;
        CopyLen = sizeof(Value);
        break;

    case OID_GEN_TRANSMIT_BUFFER_SPACE:
    case OID_GEN_RECEIVE_BUFFER_SPACE:
        Value   = TS98_RX_SLOTS;   /* honest: one queue slot each */
        pInfo   = &Value;
        CopyLen = sizeof(Value);
        break;

    case OID_GEN_LINK_SPEED:
        Value   = 1000000;   /* 100-bps units */
        pInfo   = &Value;
        CopyLen = sizeof(Value);
        break;

    case OID_GEN_CURRENT_PACKET_FILTER:
        Value   = A->PacketFilter;
        pInfo   = &Value;
        CopyLen = sizeof(Value);
        break;

    case OID_GEN_PROTOCOL_OPTIONS:
    case OID_GEN_MAC_OPTIONS:
    case OID_802_3_MAC_OPTIONS:
        Value   = 0;         /* honest: no special options */
        pInfo   = &Value;
        CopyLen = sizeof(Value);
        break;

    case OID_GEN_MAXIMUM_FRAME_SIZE:
        Value   = TS98_MTU;
        pInfo   = &Value;
        CopyLen = sizeof(Value);
        break;

    case OID_GEN_MAXIMUM_TOTAL_SIZE:
        Value   = TS98_MTU + TS98_ETH_HLEN;
        pInfo   = &Value;
        CopyLen = sizeof(Value);
        break;

    case OID_802_3_PERMANENT_ADDRESS:
    case OID_802_3_CURRENT_ADDRESS:
        /* Per-adapter. The adapter outlives the request, so pointing into
         * it is safe -- and it is the only copy of the truth. */
        pInfo   = (PVOID)A->StationMac;
        CopyLen = 6;
        break;

    case OID_802_3_MULTICAST_LIST:
        /*
         * Honest empty list: we store no multicast entries, so the answer
         * is SUCCESS + 0 bytes - a true "empty", not the default-case lie.
         */
        break;

    /* 802.3 counters: honest zeros - a virtual adapter has no errors. */
    case OID_802_3_RCV_ERROR_ALIGNMENT:
    case OID_802_3_XMIT_ONE_COLLISION:
    case OID_802_3_XMIT_MORE_COLLISIONS:
    case OID_802_3_XMIT_DEFERRED:
    case OID_802_3_XMIT_MAX_COLLISIONS:
    case OID_802_3_RCV_OVERRUN:
    case OID_802_3_XMIT_UNDERRUN:
    case OID_802_3_XMIT_HEARTBEAT_FAILURE:
    case OID_802_3_XMIT_TIMES_CRS_LOST:
    case OID_802_3_XMIT_LATE_COLLISIONS:
        Value   = 0;
        pInfo   = &Value;
        CopyLen = sizeof(Value);
        break;

    default:
        /*
         * SUCCESS with zero bytes written. NOT_SUPPORTED here crashed the
         * guest at every boot across three builds — the 9x wrapper does not
         * tolerate it.
         */
        return NDIS_STATUS_SUCCESS;
    }

    if (InformationBuffer == NULL || InformationBufferLength < CopyLen) {
        if (BytesNeeded != NULL) {
            *BytesNeeded = CopyLen;
        }
        return NDIS_STATUS_BUFFER_TOO_SHORT;
    }

    if (CopyLen != 0) {
        memcpy(InformationBuffer, pInfo, CopyLen);
    }
    if (BytesWritten != NULL) {
        *BytesWritten = CopyLen;
    }
    return NDIS_STATUS_SUCCESS;
}

/*
 * W_SET_INFORMATION_HANDLER's last two parameters are PULONG, NOT ULONG
 * (ndis.h:9412) — NDIS writes through a pointer, so passing ULONG is a
 * stack-corruption bug.
 *
 * The packet filter is STORED: the protocol sets this OID so the miniport
 * will indicate receive packets to it, and answering the query with zero
 * would tell the 9x wrapper "indicate nothing". We still indicate every
 * frame rather than filtering by the stored value — over-indicating is
 * safe, under-indicating is the failure mode to avoid.
 */
NDIS_STATUS Ts98MiniportSetInformation(
    IN  NDIS_HANDLE MiniportAdapterContext,
    IN  NDIS_OID    Oid,
    IN  PVOID       InformationBuffer,
    IN  ULONG       InformationBufferLength,
    OUT PULONG      BytesRead,
    OUT PULONG      BytesNeeded)
{
    PTS98_ADAPTER A = (PTS98_ADAPTER)MiniportAdapterContext;

    if (BytesRead != NULL) {
        *BytesRead = 0;
    }
    if (BytesNeeded != NULL) {
        *BytesNeeded = 0;
    }

    if (A == NULL) {
        return NDIS_STATUS_SUCCESS;
    }

    /* Record the ask before answering it. */
    Ts98TraceOid(A, Oid, 1, (ULONG)InformationBufferLength);

    if (Oid == OID_GEN_CURRENT_PACKET_FILTER &&
        InformationBuffer != NULL &&
        InformationBufferLength >= sizeof(ULONG)) {
        A->PacketFilter = *(PULONG)InformationBuffer;
        A->FilterSetCount++;
        *BytesRead = (ULONG)sizeof(ULONG);
    }

    return NDIS_STATUS_SUCCESS;
}


NDIS_STATUS NTAPI DriverEntry(PDRIVER_OBJECT DriverObject,
                              PUNICODE_STRING RegistryPath)
{
    NDIS_MINIPORT_CHARACTERISTICS Chars;
    NDIS_STATUS                   Status;

    UNREFERENCED_PARAMETER(RegistryPath);

    memset(&Chars, 0, sizeof(Chars));

    Chars.MajorNdisVersion = 5;
    Chars.MinorNdisVersion = 0;

    Chars.InitializeHandler       = Ts98MiniportInitialize;
    Chars.HaltHandler             = Ts98MiniportHalt;
    Chars.ResetHandler            = Ts98MiniportReset;
    /* Required once we indicate via NdisMIndicateReceivePacket: the
     * protocols return indicated packets through this handler. */
    Chars.ReturnPacketHandler     = Ts98MiniportReturnPacket;
    /* ReconfigureHandler deliberately NOT registered; the handler below is
     * compiled but unwired. */
    Chars.SendHandler             = Ts98MiniportSend;
    Chars.QueryInformationHandler = Ts98MiniportQueryInformation;
    Chars.SetInformationHandler   = Ts98MiniportSetInformation;

    /*
     * NdisMRegisterMiniport takes THREE arguments and its first is the
     * wrapper handle from NdisInitializeWrapper — not DriverObject, and there
     * is no out-parameter for a driver handle. ndis.h:10700.
     */
    NdisMInitializeWrapper(&Ts98Wrapper, DriverObject, RegistryPath, NULL);
    if (Ts98Wrapper == NULL) {
        return NDIS_STATUS_FAILURE;
    }

    Status = NdisMRegisterMiniport(Ts98Wrapper, &Chars, sizeof(Chars));
    if (Status != NDIS_STATUS_SUCCESS) {
        NdisTerminateWrapper(Ts98Wrapper, NULL);
        Ts98Wrapper = NULL;
        return Status;
    }

    return NDIS_STATUS_SUCCESS;
}