/*
 * ts98min.c — minimal NDIS 5.0 VIRTUAL miniport for Windows 98 SE.
 *
 * WHAT THIS IS FOR
 *
 * One question: can a root-enumerated VIRTUAL miniport indicate a received
 * frame UP to the OS stack on Windows 98 SE, from a context that is not an
 * interrupt DPC?
 *
 * Neither reference answers it. I217 indicates from its ISR/DPC on real
 * silicon; SoftEther's shipped 9x binary imports no NdisMIndicate* at all and
 * so cannot indicate at all. This driver exists to find out.
 *
 * Everything else is deliberately absent: no hardware, no DMA, no interrupt,
 * no ring, no peer. There is one IOCTL that injects one canned Ethernet frame.
 * MiniportSend accepts and drops.
 *
 * IMPORT BUDGET
 *
 * Target is NDIS.SYS, plus exactly ONE NTOSKRNL import: IofCompleteRequest,
 * which IoCompleteRequest expands to and which is unavoidable if we complete
 * an IRP at all. SoftEther's Neo9x imports that same symbol among five NT
 * imports and does load on 98 SE, so the shape is proven tolerated. Measure
 * the real import table after the build rather than trusting this comment.
 *
 * There is deliberately no CRT: w9xmem.c supplies memset/memcpy, and no
 * <string.h>/<wchar.h> function is called from here.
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
/*
 * Test G: inject an ARP REQUEST instead of an ICMP echo. Same input struct,
 * same queue, same DPC, same packet form - only the frame differs.
 *
 * WHY. Tests A-F injected an ICMP echo request and waited for an echo reply.
 * That asks the 9x stack to survive the whole path - link input, IP input,
 * route lookup, ARP for the source, ICMP reply - and every one of those steps
 * can drop the frame silently. "indicated +10 / sent +0" therefore does not
 * localize the failure: it is equally consistent with "the protocol never got
 * the frame" and with "the protocol got it and disliked the payload."
 *
 * An ARP request for our own address needs exactly TWO layers: the frame must
 * reach ARP, and ARP must answer. The answer comes straight back down
 * SendHandler. So this is the discriminator:
 *   sent +N  -> frames DO cross the NDIS/protocol boundary; the ICMP payload
 *               or a higher layer is what we had wrong.
 *   sent +0  -> nothing crosses the boundary at all, and no payload change
 *               will ever fix it. That is the platform answer, measured.
 */
#define TS98_IOC_INJECT_ARP \
                          CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, \
                                   METHOD_BUFFERED, FILE_ANY_ACCESS)

/* ==================================================================
 * TEST H — instrumentation and variant injection.
 *
 * Test G proved a frame can cross the boundary: an injected ARP request
 * produced an ARP reply back down SendHandler, 10 in / 10 out. ICMP on the
 * SAME code path still gets sent +0, so the difference is in the BYTES, and
 * counting frames is no longer enough to say which byte.
 *
 * This build adds three instruments and changes no behaviour that Test G
 * depends on:
 *
 *   1. an OID trace — every Query/SetInformation NDIS and the bound protocols
 *      make, recorded. This is the first direct read of whether TCP/IP is
 *      actually talking to us or only ARP is.
 *   2. a transmit ring — the first 64 bytes of frames the OS hands down,
 *      captured in MiniportSend. Turns "sent +N" into "here is the frame".
 *      OFF by default and enabled by IOCTL, because reading a protocol's send
 *      buffer at DISPATCH is the one genuinely new kernel behaviour here: if
 *      it is unsafe the sweep can still run without it.
 *   3. a parameterised frame builder, so one guest run can test a matrix of
 *      frame shapes instead of one shape per reboot.
 *
 * Nothing in the OID answer set, the indication path, or the packet form
 * changed. If ARP stops passing, this build is wrong and every other reading
 * from it is void — the probe asserts that as a gate, not a footnote.
 * ================================================================== */

/* The probe refuses to trust a driver whose tag it did not ask for. */
/* MUST be bumped together with TS98_BUILD_TAG in ts98sweep.c -- the probe
 * aborts on a mismatch, and on 2026-12-10 a bump made only here caused the
 * first TSH4 pull run to be thrown away as "INVALID". */
#define TS98_BUILD_TAG    0x54534838ul      /* 'T' 'S' 'H' '8' */
/*
 * TSH7 = TSH6 minus ONE call, and that call was a double free.
 *
 * TSH6 read the per-adapter MAC and then did, in this order:
 *
 *      NdisFreeMemory(Addr, 0, 0);     <- ours: frees the MAC buffer
 *      NdisCloseConfiguration(Cfg);    <- NDIS frees the SAME buffer
 *
 * That buffer was never ours to free. MS Learn, NdisReadNetworkAddress remarks:
 * "The storage that NDIS allocates for such an address remains valid until the
 * miniport driver calls the NdisCloseConfiguration function, which frees the
 * memory."
 * (https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndisreadnetworkaddress)
 * and NdisCloseConfiguration: "This function frees any temporary storage
 * allocated in calls to other Ndis_Xxx functions that required the returned
 * ConfigurationHandle as a parameter."
 * (https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndiscloseconfiguration)
 * So we freed an NDIS-owned pool block and then had NDIS free it again.
 *
 * This is the leading candidate for the Windows protection error at boot that
 * TSH6 produced on `ts98-dev` on 2026-12-11: a corrupted pool free-list faults
 * inside the allocator during init/bind, and a fault there on 9x is a WPE, not
 * a stop screen. It fits the A/B too -- TSH5 has no configuration read, so it
 * has nothing to double-free, and the same TSH5 .sys installed on the same
 * guest without a WPE. The three imports it added are all on the Win98SE
 * supported list (NdisOpenConfiguration, NdisReadNetworkAddress,
 * NdisCloseConfiguration), so this was never an unresolved-import failure:
 * https://community.osr.com/t/ndis-binary-compatibility-on-windows-98-and-windows-2000/9113
 *
 * Nothing else changed. The MAC feature is intact: the bytes we keep are
 * COPIES taken into A->MacRaw / A->StationMac before the close, so dropping our
 * free loses no data and leaks nothing -- NDIS was already going to free it.
 * The import set is deliberately UNCHANGED (NdisFreeMemory is still imported,
 * for the adapter block freed in the halt path), so the 28-name gate must pass
 * with no delta against TSH6.
 */

/*
 * TSH4 = TSH3 + a full-frame DELIVERY ring and one IOCTL to read it
 * incrementally (TS98_IOC_READ_FRAME). That is the read side of a tunnel: a
 * user process can now pull the frames the OS stack sent, complete and in
 * order, and can tell when one was lost.
 *
 * It is ADDITIVE by design. The TSH3 diagnostic ring, its 64-byte snapshots and
 * READ_RING are untouched, so every Test H/J/K reading still reproduces; the
 * new ring is filled by a second copy of the already-proven MDL walk, and it
 * is only written when capture is on, exactly like the diagnostic ring.
 *
 * No NDIS export was added -- same calls, one more copy -- so the import-set
 * gate (24 names, byte-identical to TSH1/TSH2/TSH3) still has to pass. If this
 * build's imports differ, something here was not free.
 */

/*
 * TSH3 = TSH2 + the defect-5 buffer-chain walk in Ts98CaptureSend, so a frame
 * the stack builds reports the contiguous bytes we actually hold instead of
 * 14. No NDIS export was added: NdisGetNextBuffer is a macro in this DDK.
 * The import-set gate is what proves that claim -- if this build's imports
 * differ from TSH1/TSH2's 24 names, the chain walk did not come free.
 */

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
 * PHASE 2 -- the read side of the tunnel. METHOD_BUFFERED, output only:
 * hands out the OLDEST frame not yet delivered (driver-side cursor), one per
 * call, and says so with Seq=0 when there is nothing to hand over, so the
 * caller can poll without an error path. See TS98_FRAME_OUT.
 */
#define TS98_IOC_READ_FRAME \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x815, METHOD_BUFFERED, FILE_ANY_ACCESS)
/*
 * TSH5 -- the INBOUND direction at real size.
 *
 * Everything before this could only inject a CANNED frame: TS98_FRAME_LEN is
 * 60 and every receive slot is that size, so the largest thing that ever went
 * up the stack was an ICMP echo with no payload. A game's inbound packet is
 * ~1400 bytes, so "the receive path works" was only ever proven for frames no
 * real peer sends. INJECT_RAW takes a complete Ethernet frame of the caller's
 * own making, up to a full 1500-byte-MTU frame (1514 on the wire, 1536 in our
 * slot), and indicates it exactly the way the canned path does.
 *
 * RAWSTATS is a separate small IOCTL rather than four more fields on STATS2:
 * STATS2 is exactly full at 80 bytes, and growing it would make an older probe
 * (which passes 80 as its output length into a buffered IOCTL) overflow the
 * I/O manager's buffer in the kernel. New struct, new code, old struct frozen.
 */
#define TS98_IOC_INJECT_RAW \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x817, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define TS98_IOC_RAWSTATS \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x819, METHOD_BUFFERED, FILE_ANY_ACCESS)
/*
 * TSH6 -- "what address do you actually have, and where did it come from".
 * Output only, TS98_MAC_INFO. The client asks at Open and stamps its injected
 * frames with the answer, so the address the stack believes and the address on
 * the wire are one value by construction, not two source files agreeing on a
 * literal.
 */
#define TS98_IOC_GET_MAC \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81B, METHOD_BUFFERED, FILE_ANY_ACCESS)
/*
 * TSH8 -- RAWSTATS2. Same "new struct, new code, old struct frozen" rule as
 * RAWSTATS over STATS2: the RAW_STATS struct is already 24 bytes and an
 * older probe passes exactly that as its output length, so growing it in
 * place would overflow the caller's buffer. RAWSTATS2 carries the six
 * original fields plus the TSH8 ARP-routing counters and the
 * RawAdjustedObserved measurement (see TS98_RAW_STATS2).
 */
#define TS98_IOC_RAWSTATS2 \
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x81D, METHOD_BUFFERED, FILE_ANY_ACCESS)

/*
 * Frame shapes the sweep can ask for. Each is one hypothesis about why an
 * IP-framed frame dies while an ARP frame lives. Modes 0 and 1 reproduce the
 * Test G and Test F frames exactly, so they are the control and the anchor.
 */
#define TS98_MODE_ARP_REQ          0   /* Test G — known good, must answer   */
#define TS98_MODE_ICMP_ECHO        1   /* Test F — known sent +0             */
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
 * Test F: 18, not 4. The whole frame is then 60 bytes - the Ethernet
 * minimum without FCS. A 46-byte frame is a RUNT: real hardware drops
 * short frames before the stack ever sees them, so the 9x protocol has no
 * defined behavior for one. The extra payload bytes are zeros; the IP
 * total-length field and both checksums are computed from these constants,
 * so they stay consistent automatically.
 */
#define TS98_PAYLOAD_LEN  18
#define TS98_FRAME_LEN    (TS98_ETH_HLEN + TS98_IP_HLEN + TS98_ICMP_HLEN + \
                           TS98_PAYLOAD_LEN)
/*
 * Every IP variant carries exactly this many bytes above the IP header, so
 * every IP frame is exactly TS98_FRAME_LEN (60) bytes and the IP TotalLength
 * field (46) equals 60 - 14.
 *
 * WHY THIS IS FORCED AND NOT COSMETIC. The persistent buffer descriptor for
 * each receive slot is 60 bytes long and is indicated at that length for EVERY
 * frame. ARP has no length field, so an ARP frame padded from 42 to 60 is
 * still read correctly - which is exactly why Test G worked. IP has a length
 * field, and a stack that derived the payload length from the BUFFER instead of
 * from TotalLength would compute a different L4 length than we did and then
 * fail the L4 checksum it computed over its own length. ICMP echo happened to
 * be consistent by accident (14+20+8+18 = 60); the first drafts of the
 * proto-253 (42), TCP (54) and UDP (46) variants were NOT, so a silent result
 * from the run's KEY variant would have been unattributable.
 *
 * Making all four IP shapes land on 60 bytes with TotalLength 46 removes the
 * buffer-length-vs-TotalLength ambiguity by construction instead of adding a
 * variant to detect it.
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
 * Test H input. One struct, one IOCTL, every frame shape — a new variant is
 * a new Mode value, not a new code, so the matrix can grow without touching
 * the dispatch table.
 *
 * DstMac / SrcMac all-zero means "use the mode's default", which keeps the
 * controls byte-identical to the frames Test G and Test F already sent.
 *
 * Layout discipline is the same as TS98_INJECT_REQ: every field ULONG or a
 * byte array padded to a multiple of 4, so the driver (/Zp8) and the probe
 * (default packing) agree on every offset. 40 bytes both sides.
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
 * Test H stats. The whole point is the fields Test G could not report:
 * PacketFilter and FilterSetCount say whether a protocol ever configured us;
 * MediaQueryCount says whether TCP/IP is polling us at all; ReturnPacketCount
 * and PacketPoolFails expose pool exhaustion, which would make injection stop
 * working silently after enough runs.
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
    /*
     * TSH4. These four REPLACE Reserved[4] and the struct size does not
     * change, so a probe built against TSH3 still gets a valid STATS2 -- it
     * just reads these as Reserved.
     */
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
                                               * chain, capped at TS98_TX_SNAP.
                                               * Was: first-buffer length only,
                                               * which read 14 for every frame
                                               * the stack built -- docs/20
                                               * 10.13 defect 5. */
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
 * ---------------------------------------------------------------------------
 * PHASE 2: the DELIVERY ring. Same source of frames as the diagnostic ring
 * above, but complete frames, and consumed one at a time by a user process
 * through a cursor the DRIVER owns.
 *
 * Why a second ring instead of widening TS98_TX_SNAP: widening it would change
 * TS98_RING_DUMP's size, and every probe on the guest passes sizeof() of that
 * struct into a buffered IOCTL. A second ring leaves the proven diagnostic path
 * byte-for-byte alone and confines the new behaviour to new code.
 *
 * Why the sizes: TS98_TXQ_FRAME 1536 covers an Ethernet frame with a 1500-byte
 * MTU (14 + 1500 = 1514, rounded up). TS98_TXQ 8 slots is 12 KB of the adapter
 * block -- deliberately small on a 128 MB Windows 98 box, and deliberately
 * shallow enough that falling behind is VISIBLE (TxqDrops) rather than silent.
 * A ring that silently loses frames is the failure mode this project has been
 * bitten by four times.
 * ---------------------------------------------------------------------------
 */
#define TS98_TXQ         8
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
 * Seq 0 means "nothing to give you right now" and is a SUCCESS, not an error:
 * the caller sleeps ~10 ms and asks again. The alternative (pending the IRP
 * and completing it from the send path) is the textbook design and needs a
 * cancel routine plus a queue we do not have yet; polling is what we can prove
 * safe today, and it is the thing to replace once the round trip works.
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

/* ==================================================================
 * TSH5 -- the raw receive ring: full-frame inbound.
 *
 * A SECOND ring, deliberately. The 60-byte canned slots and their whole
 * inject/indicate path are the most-tested thing in this driver and they are
 * what makes the round trip measurable, so they are not touched. Anything
 * that breaks here breaks only the new path.
 *
 * Sizes: TS98_RAW_FRAME 1536 covers 14 + 1500 with room to spare, matching
 * the transmit side's TS98_TXQ_FRAME so both directions carry the same
 * maximum frame. TS98_RAW_MINLEN 60 is the smallest legal Ethernet frame without FCS;
 * anything shorter is a caller bug and is rejected rather than indicated.
 * 8 slots is 12 KB in the adapter block -- shallow on purpose, so a consumer
 * that stops reading shows up as RawBusy instead of silently eating frames.
 * ==================================================================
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
 * TSH8: RAWSTATS plus the ARP-routing counters and the buffer-length
 * measurement. The first six fields MUST stay in the same order as
 * TS98_RAW_STATS so a reader can copy the old dump code forward; the
 * four appended fields are the new information.
 *
 * ArpRouted     -- ARP reply (ethertype 0x0806, exactly 60 bytes) queued
 *                  through a CANNED RxSlot instead of the raw ring.
 * ArpRejected   -- ARP-ethertyped frame that was not exactly 60 bytes.
 * ArpBusy       -- every RxSlot was busy at ARP-inject time.
 * RawAdjustedObserved -- what NdisQueryBuffer reported as the buffer length
 *                  right after NdisAdjustBufferLength(R->Buffer, R->Len) in
 *                  the DPC. If NdisAdjustBufferLength is a no-op on 9x this
 *                  stays at the slot's ALLOCATED size (1536) forever, which
 *                  is the measurement behind the raw-ARP hypothesis; if it
 *                  reads back R->Len (60), the adjust works and the raw-ARP
 *                  failure had some other cause.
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

/*
 * TS98_IOC_GET_MAC output: the address plus its provenance.
 *
 * The provenance is the point. "The adapter reports 02-54-39-38-00-01" is
 * worthless on its own, because that is BOTH the configured default AND the
 * never-configured fallback. Source says which; RawLen/Raw/MacStatus say what
 * the configuration read actually returned, so the first guest run tells us
 * whether NdisReadNetworkAddress works on 9x at all.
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

/*
 * WHY THE ROUND TRIP WAS COUNTERS, AND WHY TEST H REPLACES THAT WITH BYTES.
 *
 * "Did the frame reach the stack?" is answered by watching for the stack's
 * REPLY arriving back down SendHandler, not by counting our own calls — a
 * counter of calls only re-measures that we called. Tests A-F had to make do
 * with counts, and counts leave the confound that the OS transmits for its own
 * reasons, so those probes measure an IDLE window first and only trust a delta
 * against it. That differential is what made Test G's `sent +10` mean
 * something, and it stays in place.
 *
 * The old note here claimed reading the packet "would need the MDL-based
 * NdisQueryBufferSafe form, which is an NT concept on a platform with no
 * MDLs". **That was wrong, and Test H corrects it.** `NdisQueryBufferSafe` is
 * indeed the NT-only macro; plain `NdisQueryBuffer` is an ordinary prototype
 * inside the `#if BINARY_COMPATIBLE` branch (ndis.h:6291–6355) and the macro
 * spelling appears only after the `#else` at 6355.
 *
 * Which NDIS exports are safe to reference is the whole question, so it is
 * settled from binaries rather than from headers — see Ts98CaptureSend, which
 * spells the read as `NdisQueryPacket` (a macro here, so no import) plus
 * `NdisQueryBuffer` (proven present on 9x: it is in Neo9x_x86.sys's own import
 * table, §10.6u, and I217-LM_W98 calls it in a driver that runs on 98 SE).
 * `NdisGetFirstBufferFromPacket` is deliberately NOT used even though this DDK
 * would happily compile it: neither proven driver imports it, and a missing
 * import on 9x means the driver does not load at all.
 *
 * A virtual miniport has to read the frames it is told to transmit — that is
 * what transmitting means — so this is an ordinary thing for us to do.
 *
 * Capture is still OFF unless the probe turns it on, so a run that does not
 * want to take the risk of it need not.
 */

/*
 * Device names live in static buffers so the UNICODE_STRING lengths are
 * compile-time constants. wcscpy/wcslen would be library calls, and we link
 * with /nodefaultlib — there is no CRT to resolve them against.
 */
static WCHAR Ts98DevNameBuf[]  = L"\\Device\\Ts98Miniport";
static WCHAR Ts98SymNameBuf[]  = L"\\DosDevices\\Ts98Miniport";

/*
 * Test D: the receive queue. The VMini sample (DDK src\network\ndis\netvmini)
 * and KB Q224784 both require that a VIRTUAL miniport - one with no hardware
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
    /*
     * Test E: Buffer is a PERSISTENT descriptor (allocated once in
     * MiniportInitialize from the adapter's buffer pool) that describes
     * the Frame bytes above and gets chained into each packet. Packet is
     * the descriptor for the in-flight injection: valid from queue time
     * until the protocol returns it through Ts98MiniportReturnPacket.
     */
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
     * boolean - I217 stores and returns the same enum (i217/src/nic.h:78).
     */
    ULONG          MediaState;
    /*
     * Test F: the packet filter the bound protocol last set. Stored by
     * SetInformation, reported by the OID query - VMini's comment
     * (request.c:359ff) says the protocol sets this OID to "enable the
     * miniport driver to indicate receive packets to that protocol".
     * Zero until a protocol sets it.
     */
    ULONG          PacketFilter;
    /*
     * Test H counters. All diagnostic-only, all written from contexts that
     * already touch A, so none needs synchronisation beyond what the existing
     * queue already relies on.
     *
     * FilterSetCount  — how many times a protocol SET the packet filter.
     * MediaQueryCount — how many times anything queried media connect status.
     *   Together these distinguish "TCP/IP is bound and talking to us" from
     *   "only ARP bound, TCP/IP never came back" — the question the applet's
     *   component list can raise but not answer.
     * ReturnPacketCount / PacketPoolFails — pool health. A 32-descriptor pool
     *   that never gets returned silently stops injection after 32 frames,
     *   which would look exactly like "the platform stopped working".
     * TxRing / TxTotal — captured outbound frames (see TS98_TX_ENTRY).
     * OidLog / OidTotal — the Query/Set trace (see TS98_OID_ENTRY).
     */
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
    /*
     * PHASE 2 delivery ring (see TS98_TXQ_SLOT). Written at DISPATCH_LEVEL in
     * the send path, read at PASSIVE_LEVEL by READ_FRAME, synchronised by the
     * slot's Seq field alone -- no new lock primitive, and therefore no new
     * thing to get wrong on a machine where NDIS spin locks are no-ops unless
     * USE_KLOCKS says otherwise.
     *
     * TxqDeliver is the NEXT Seq to hand out (starts at 1, because the first
     * captured frame is Seq 1). TxqDrops counts frames the producer overwrote
     * before any reader asked for them.
     */
    TS98_TXQ_SLOT  TxQ[TS98_TXQ];
    ULONG          TxqDeliver;
    ULONG          TxqDelivered;
    ULONG          TxqDrops;
    ULONG          TxqFails;      /* send accepted for capture but no buffer */
    ULONG          OidTotal;
    TS98_OID_ENTRY OidLog[TS98_OIDLOG];
    /*
     * Test D: the receive-indication timer + queue. Its DPC is the ONLY place
     * frames are indicated upward, from DPC context (see Ts98RecvIndicateDpc).
     * NdisInitializeTimer/NdisSetTimer/NdisCancelTimer - the VMini sample's
     * exact API (miniport.c:316, sendrcv.c:425, miniport.c:436).
     */
    NDIS_TIMER     RecvTimer;
    /*
     * Test E pools: RecvPacketPool hands out the packet descriptors for
     * receive indication; BufferPool hands out the descriptors that point
     * at each slot's Frame bytes. Both sized to the slot count.
     */
    NDIS_HANDLE    RecvPacketPool;
    NDIS_HANDLE    BufferPool;
    TS98_RX_SLOT   RxSlots[TS98_RX_SLOTS];
    /* TSH5: the raw full-frame receive ring, its own pools, its own counters */
    NDIS_HANDLE    RawBufferPool;
    NDIS_HANDLE    RawPacketPool;
    TS98_RAW_SLOT  RawSlots[TS98_RAW_SLOTS];
    ULONG          RawInjected;
    ULONG          RawIndicated;
    ULONG          RawBusy;
    ULONG          RawRejected;
    ULONG          RawLastLen;
    ULONG          RawMaxLen;
    /* TSH8: ARP-routed-through-canned-slot counters + the adjust measurement */
    ULONG          ArpRouted;
    ULONG          ArpRejected;
    ULONG          ArpBusy;
    ULONG          RawAdjustedObserved;
    /*
     * TSH6: the station address this adapter actually uses, and how it got it.
     *
     * MacFromConfig answers "did the INF parameter arrive, or did we fall back
     * to the built-in default?" -- two very different statements that both look
     * like a plausible MAC. MacRawLen/MacRaw keep what NdisReadNetworkAddress
     * handed back verbatim (Windows 9x stores the address as the STRING
     * "02-54-39-38-00-01"; NT stores six bytes; which one reaches a 9x miniport
     * is measured here rather than assumed) and MacStatus is the NDIS_STATUS it
     * returned. All three ride out on TS98_IOC_GET_MAC.
     */
    unsigned char  StationMac[6];
    ULONG          MacFromConfig;
    ULONG          MacRawLen;
    unsigned char  MacRaw[16];
    ULONG          MacStatus;
} TS98_ADAPTER, *PTS98_ADAPTER;

/*
 * Payload we can accept, in bytes, excluding the Ethernet header.
 *
 * 1400, not 1500, because that is what the tunnel can carry: the client hands
 * tsnet DefaultMTU 1400 (ts98 net/ts98tun/dev_windows.go), and a real tailscaled
 * uses ~1280. Advertising 1500 told Windows it could hand us 1500-byte IP packets
 * the tunnel had nowhere to put -- the frame is larger than the tunnel. Nothing
 * was observably lost at 1500 (UDP 64..2000 went through both ways), which is why
 * this is a correctness fix rather than a bug fix; but the two numbers must agree,
 * or the mismatch is a standing surprise for whoever reads this next.
 *
 * What 9x is now told: OID_GEN_MAXIMUM_FRAME_SIZE = 1400, and
 * OID_GEN_MAXIMUM_TOTAL_SIZE = 1414 (1400 + TS98_ETH_HLEN), which is the NDIS
 * meaning of those OIDs -- TOTAL includes the Ethernet header. TS98_TXQ_FRAME and
 * TS98_RAW_FRAME stay at 1536: a buffer bigger than we need is harmless, a small
 * one is not.
 */
#define TS98_MTU  1400

/*
 * The NDIS wrapper handle, obtained in DriverEntry from NdisMInitializeWrapper
 * and needed again by NdisMRegisterDevice inside MiniportInitialize.
 *
 * It is NOT the InitializeHandler's 6th parameter (WrapperConfigurationContext)
 * and NOT DriverObject. NdisMRegisterDevice wants the wrapper handle; Neo9x
 * keeps one in a global for exactly this reason (se/src/Neo/NDIS5.c:59,544).
 */
static NDIS_HANDLE Ts98Wrapper = NULL;

static PTS98_ADAPTER Ts98CurrentAdapter = NULL;

/* ------------------------------------------------------------------ */
/* checksums — RFC 1071. Pure arithmetic; there is no CRT to call.     */
/* ------------------------------------------------------------------ */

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

/* ------------------------------------------------------------------ */
/* frame construction                                                   */
/* ------------------------------------------------------------------ */

/*
 * The FALLBACK station MAC -- not "our" address. i217 (info.c:215ff) documents
 * why a station address must not be zero: "if it is zero, replies come back
 * addressed to 00:00:00:00:00:00 and the RX filter drops them".
 *
 * TSH6 makes the station address PER ADAPTER (TS98_ADAPTER.StationMac), read
 * from the INF's NetworkAddress parameter during MiniportInitialize. Until
 * then every ts98 machine presented this same address, which is two machines
 * on one LAN sharing a MAC -- invisible while each guest is its own L2 island
 * (the client strips and rebuilds L2 per guest), and wrong the moment they are
 * not. `ts98 setup` now writes a per-machine value into the adapter's registry
 * key; this array is what a never-provisioned machine falls back on.
 *
 * Nothing reads this array directly any more. Ts98StationMac() returns the
 * adapter's address when one exists, so the frame builder and the OID answer
 * still can never disagree -- the invariant the original comment asked for.
 */
static const unsigned char Ts98MacDefault[6] = { 0x02, 0x54, 0x39, 0x38, 0x00, 0x01 };

/*
 * Test G: the MAC of the PEER the injected ARP request claims to come from
 * (10.99.0.2). It MUST differ from the station MAC: an ARP request whose sender
 * hardware address is our own station address says "10.99.0.2 lives at the
 * same MAC as 10.99.0.1", which is not a request the stack can answer sanely.
 * Locally administered (bit 1 of byte 0), unicast (bit 0 clear), same prefix
 * as ours so the two read as one family in any dump.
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
 * Two forms parse, because only one of them is documented:
 *
 *   Len == 6                the NT layout: six raw bytes.
 *   12..32 hex digits,      what Windows 9x keeps. Measured on the guest,
 *   separators optional     Class\Net\0005\NetworkAddress is the REG_SZ
 *                           "02-54-39-38-00-01" (docs/20 11). Whether the NDI
 *                           layer converts that to binary before a miniport
 *                           sees it is precisely what TS98_MAC_INFO exists to
 *                           find out, so both parse and the run says which
 *                           one happened.
 *
 * Rejected: a multicast address (bit 0 of byte 0 -- a station address cannot be
 * a group address) and all-zero (i217's warning above).
 *
 * The locally-administered bit is NOT forced on. Our generated addresses carry
 * it already, and forcing it would silently corrupt a real registered address
 * somebody typed into the adapter's Advanced page.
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
 *
 * NdisOpenConfiguration / NdisReadNetworkAddress / NdisCloseConfiguration are
 * the documented trio (ndis.h 5988/6040 in the DDK this builds with), all three
 * are on the Win98SE supported list, and nothing here reaches for an unproven
 * export.
 *
 * THE BUFFER IS NOT OURS. NdisReadNetworkAddress hands back storage NDIS
 * allocated, and NdisCloseConfiguration frees it -- see the TSH7 note at
 * TS98_BUILD_TAG. TSH6 called NdisFreeMemory on it before closing, which is a
 * double free; TSH7 does not. Anything we want out of it has to be copied
 * BEFORE the close, which is what this function does.
 *
 * Every failure path leaves the default in place and the reason recorded: a
 * machine with a malformed MAC should still come up and say so, which beats a
 * driver that refuses to load and says nothing.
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
    /*
     * NO NdisFreeMemory(Addr) HERE -- deliberately, and it is the whole of
     * TSH7. NDIS owns that buffer and releases it in the NdisCloseConfiguration
     * below; freeing it first is the double free that is the leading candidate
     * for TSH6's Windows protection error at boot (the two MS Learn pages that
     * state the contract are cited at TS98_BUILD_TAG). Addr must not be touched
     * after the close either -- it is invalid the moment NDIS frees it.
     * Everything we keep was copied into A->MacRaw and A->StationMac above.
     */
    NdisCloseConfiguration(Cfg);
}

/*
 * Build one ICMP echo request aimed at Req->DstAddr into the caller's buffer.
 *
 * The previous version was a HARDCODED frame with a ZERO IP checksum and a
 * ZERO ICMP checksum, addressed to the multicast 224.0.0.1. Both checksums
 * were wrong, so any stack that validated them would have dropped the frame
 * without a word — which is indistinguishable from "indication does not work
 * on 9x". That false negative is exactly what this test exists to avoid, so
 * the checksums are now real and the destination is chosen by the caller.
 *
 * Ethernet destination stays broadcast: there is no peer to address, and the
 * IP layer decides whether to accept the frame, not the MAC.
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

    /* Test F: pad the payload with zeros out to the 60-byte Ethernet
     * minimum so the frame is never a runt (see TS98_PAYLOAD_LEN). */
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
 * Test G: an ARP request - "who-has <DstAddr> tell <SrcAddr>".
 *
 * No checksum: ARP has none. Layout is the 28-byte ARP packet straight onto
 * the wire (RFC 826), big-endian fields written byte by byte for the same
 * reason the IP header is: no host-to-network calls, no endianness guess.
 *
 * Ethernet destination is broadcast, which is what a real ARP request does,
 * and it also keeps the frame inside the broadcast packet type that a bound
 * protocol accepts by default - we are testing the boundary, not the filter.
 *
 * Total is 14 + 28 = 42 bytes, padded with zeros out to the 60-byte Ethernet
 * minimum like every other frame here. Padding past the ARP payload is
 * ignored by the receiver; ARP's own hlen/plen describe the real length.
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

/* ================================================================== */
/* Test H: the parameterised frame builder                             */
/*                                                                     */
/* Modes 0 (ARP request) and 1 (ICMP echo) reproduce the Test G and     */
/* Test F frames BYTE FOR BYTE, because if the control stops passing    */
/* nothing else in the run means anything. Everything else is one       */
/* deliberate difference from mode 1, so a change in outcome names the  */
/* field that caused it.                                                */
/*                                                                     */
/* Every frame is written into a TS98_FRAME_LEN (60-byte) buffer that   */
/* is zeroed first, so any frame under the Ethernet minimum is padded   */
/* without extra code. That padding is NOT a suspect: a real NIC pads   */
/* every small frame this way and IP reads TotalLength, not the buffer  */
/* length, so "buffer longer than TotalLength" cannot be what killed    */
/* mode 1 - the ARP control is padded the same way and gets through.    */
/* ================================================================== */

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
     * MEASURED 2026-12-10 (Test H sweep, docs/20 §10.12): an 0x0800 frame
     * whose ETHERNET destination is broadcast is discarded before IP input,
     * while the byte-identical frame addressed to our own unicast station MAC
     * is consumed and answered. Every IP variant except mode 2 was built with
     * a broadcast L2 destination, so mode 2 was the only one that ever reached
     * IP input -- which is why six "IP" variants all read sent +0 and why Test
     * F's frame never got a reply. That is correct stack behaviour, not a
     * Windows bug: a directed unicast IP destination must not arrive as an L2
     * broadcast, and a real tunnel never delivers one (the peer sends to our
     * MAC). Unicast-to-our-MAC is therefore the DEFAULT for IP modes now.
     *
     * One mode deliberately keeps the broadcast L2 destination as a control:
     *   mode 1 TS98_MODE_ICMP_ECHO -- the historical Test F anchor, and now a
     *   named negative control: it must stay silent.
     * mode 3 keeps unicast dst so it varies ONLY the source MAC and stays a
     * single-variable diff against mode 2.
     */
    Ts98PutMac(dm, Ts98BcastMac);
    Ts98PutMac(sm, Ts98PeerMac);          /* ARP: the peer's MAC, as Test G */
    if (mode != TS98_MODE_ARP_REQ &&
        mode != TS98_MODE_ARP_REQ_FOREIGN &&
        mode != TS98_MODE_ARP_REPLY) {
        Ts98PutMac(sm, Ts98StationMac()); /* IP: our own station MAC, as Test F */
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

/* ------------------------------------------------------------------ */
/* upward indication — the entire point of the exercise                */
/* ------------------------------------------------------------------ */

/*
 * The receive-indication DPC. THIS is where frames go upward - from DPC
 * context, drained off the queue the inject path filled. The VMini sample
 * does exactly this (sendrcv.c: NICIndicateReceiveTimerDpc): for a virtual
 * miniport with no hardware interrupt, NDIS does not raise a DPC for you, so
 * you fire your own timer and indicate from it.
 *
 * Test E: the indication itself is now the VMini PACKET form -
 * NdisMIndicateReceivePacket on a real pooled NDIS_PACKET with a chained
 * buffer - instead of Test D's raw-buffer NdisMEthIndicateReceive, which
 * returned cleanly from DPC context (indicated +10) but never reached the
 * bound protocol (sent +0).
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
            /*
             * Test E: the packet form. NdisMIndicateReceivePacket is NOT an
             * NDIS export either - ndis.h:10856 is a macro calling
             * (*((PNDIS_MINIPORT_BLOCK)(_H))->PacketIndicateHandler), so the
             * import table stays clean but /Zp8 must hold.
             *
             * We do NOT free the packet here: the protocol owns it from this
             * call until it comes back through Ts98MiniportReturnPacket.
             */
            NdisMIndicateReceivePacket(A->AdapterHandle,
                                       &S->Packet,
                                       1);

            A->FramesIndicated++;
            S->Queued = 0;
        }
    }

    /*
     * TSH5: drain the raw ring after the canned one, from the SAME DPC. The
     * indication call is identical; the only new thing is
     * NdisAdjustBufferLength.
     *
     * CORRECTION (2026-12-10, comment-only commit -- the installed TSH5 binary
     * was built before this paragraph was fixed and its behaviour is
     * unchanged). An earlier version of this comment said NdisAdjustBufferLength
     * "is a MACRO ... so it costs NO import and the 24-name gate still has to
     * pass unchanged". That was read off the WRONG BRANCH of ndis.h:6610-6630.
     * Under our flag set (`#if BINARY_COMPATIBLE`) it is a PROTOTYPE, i.e. a
     * real import; the `->ByteCount` / `->Length` macro forms live on the
     * `#else` / NDIS_NT side. TSH5 therefore imports 25 names, not 24, and the
     * extra one is `ndis.sys!NdisAdjustBufferLength`. Confirmed on 98 SE: TSH5
     * loads and reports its build tag (RT1.LOG, tag 54534835 OK), and
     * SoftEther's shipping 9x miniport imports the same symbol. The gate for
     * TSH5 onward is 25. Do not "restore" 24.
     *
     * Adjust immediately before indicating, every time: the buffer is
     * persistent and shared by the slot, so its length is a per-indication
     * property, not a per-slot one.
     */
    for (i = 0; i < TS98_RAW_SLOTS; i++) {
        TS98_RAW_SLOT *R = &A->RawSlots[i];

        if (R->Queued) {
            NdisAdjustBufferLength(R->Buffer, R->Len);
            /*
             * TSH8 measurement: what length does the buffer actually report
             * AFTER the adjust? NdisQueryBuffer is already imported (the
             * capture path uses it), so this costs no new import. The value
             * rides out on RAWSTATS2.RawAdjustedObserved. Recorded on every
             * raw indication, so the last one before a read is the answer.
             */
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

/* ------------------------------------------------------------------ */
/* link state                                                          */
/* ------------------------------------------------------------------ */

/*
 * Test D: no media-connect INDICATION in this build at all.
 *
 * The VMini virtual-miniport sample (DDK src\network\ndis\netvmini) never
 * calls NdisMIndicateStatus - it only answers the OID_GEN_MEDIA_CONNECT_STATUS
 * QUERY (request.c:350 -> NICGetMediaConnectStatus at :674). Link state lives
 * entirely in QueryInformation, which answers "connected" from t=0 because
 * MiniportInitialize seeds MediaState.
 *
 * Test C (2026-12-09) proved the media-connect timer DPC was not the missing
 * piece: WITH the indication present the probe still read indicated +10 /
 * sent +0, identical to Test B WITHOUT it. Test C's LinkTimer,
 * Ts98AnnounceMedia and Ts98LinkTimerDpc are deleted with it.
 */

/* ------------------------------------------------------------------ */
/* Test H instruments: outbound frame capture and the OID trace        */
/* ------------------------------------------------------------------ */

/*
 * Copy the front of an outbound frame into the ring.
 *
 * Called from MiniportSend, so at DISPATCH_LEVEL, on a buffer the protocol
 * owns. That is why this is behind CaptureEnabled and off by default: it is
 * the only genuinely new kernel behaviour in this build, and a run that does
 * not want to take the risk of it can leave it off and still get every
 * variant result from the counters.
 *
 * No allocation, no paging call, no write outside our own adapter block. The
 * copy is byte-at-a-time and capped, so a misreported buffer length cannot
 * run past the entry.
 *
 * It walks the packet's WHOLE buffer chain, not just the first buffer. That is
 * the defect-5 fix from docs/20 10.13: a frame the stack builds keeps its IP
 * header and payload in a second MDL, so a first-buffer-only capture could
 * never show an ICMP type no matter what the stack actually sent.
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
     * HOW TO READ A PACKET'S FIRST BUFFER ON 9x — and why not the obvious way.
     *
     * The obvious call is NdisGetFirstBufferFromPacket(). In THIS DDK it is a
     * real function inside the BINARY_COMPATIBLE branch (ndis.h:6329; the macro
     * spelling is on the far side of the #else at 6355), so calling it puts a
     * NEW import in the .sys. Checked against both proven Win9x NDIS 5 drivers
     * we hold: SoftEther's Neo9x_x86.sys does not import it, and I217-LM_W98
     * (a working Win98 SE miniport, GPL — read, not copied) never calls it.
     * An NDIS export that 98's NDIS does not provide does not fail politely:
     * the driver simply will not load (skill §3, VxDLDR "can't find export").
     * Trading one diagnostic ring for a driver that will not load is a bad trade.
     *
     * So use the two calls that ARE proven on 9x:
     *   NdisQueryPacket  — in this DDK a MACRO (ndis.h:6548) that reads
     *                      Packet->Private.Head; it adds no import, and I217
     *                      uses it in a driver that runs on 98 SE.
     *   NdisQueryBuffer  — a genuine NDIS import, and it IS in Neo9x's import
     *                      table (docs/20 §10.6u), so 98's NDIS exports it.
     * Passing NULL for the three count outputs keeps the macro off its chain
     * walk (it only walks when a count or the total length is asked for), so
     * this adds exactly one import to the binary: NdisQueryBuffer.
     */
    Buf  = NULL;
    Next = NULL;
    NdisQueryPacket(Packet, NULL, NULL, &Buf, NULL);
    if (Buf == NULL) {
        /*
         * Never hand NdisQueryBuffer a NULL descriptor: that is a kernel
         * dereference of NULL, which is the class of bug behind every "Windows
         * protection error" this project has eaten.
         */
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
     * WALK THE BUFFER CHAIN -- the defect-5 fix (docs/20 10.13).
     *
     * Test I proved a frame the STACK builds arrives as an MDL chain: 14 bytes
     * of Ethernet header in buffer one, the IP header and ICMP payload in the
     * next. Reading only buffer one reported Len=14 for every stack-built
     * frame, and the sweep's classifier needs 35 bytes, so the ICMP echo-reply
     * counter could never fire whatever the frame contained.
     *
     * Why this adds NO import, which is the only reason it is safe here:
     *   NdisGetNextBuffer is an UNCONDITIONAL macro in this DDK, defined once
     *   outside any #if BINARY_COMPATIBLE --
     *     #define NdisGetNextBuffer(C,N) { *(N) = (C)->Next; }   ndis.h:6610
     *   so it compiles to a pointer read. (Contrast NdisGetFirstBufferFromPacket,
     *   which IS a function on the BINARY_COMPATIBLE side at ndis.h:6329 and put
     *   a new import in the binary -- the 10.11 lesson.) NDIS_BUFFER is MDL
     *   (typedef MDL NDIS_BUFFER, *PNDIS_BUFFER, ndis.h:4856), so ->Next is the
     *   list link, and the DDK's own NdisGetFirstBufferFromPacket macro walks
     *   _pBuf->Next exactly this way.
     *
     * NdisQueryBuffer maps each MDL we hand it -- its NT-side macro body is
     * MmGetSystemAddressForMdl + MmGetMdlByteCount (ndis.h:6359) -- so calling
     * it per buffer is the intended usage. We already called it once in this
     * same path, so this is N calls of a call we already make, not a new class
     * of risk at DISPATCH_LEVEL.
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
             * padding) and I217 skips those the same way. Counted, not fatal. */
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

/*
 * PHASE 2 (TSH4): copy the SAME frame, in full, into the delivery ring so a
 * user process can read it. Called straight after Ts98CaptureSend, from
 * MiniportSend, so at DISPATCH_LEVEL on a buffer the protocol owns.
 *
 * This is a SECOND walk of the same buffer chain rather than a merge into the
 * first one. Deliberate: Ts98CaptureSend is proven on the guest (Tests J and
 * K ran on it) and a chain walk is exactly the kind of code where an
 * off-by-one at DISPATCH_LEVEL is a machine that does not boot. Copying proven
 * code into a new function keeps the new risk inside the new function. The
 * chain is two MDLs for a stack-built frame, so the extra walk costs nothing
 * measurable on a 300 MHz box at our frame rates.
 *
 * SYNCHRONISATION, and why there is no lock. Single producer (this function,
 * always the same thread at DISPATCH), single consumer (READ_FRAME at
 * PASSIVE). The slot's Seq field is the whole protocol:
 *
 *   producer: Seq = 0; fill Len/Data; Seq = this frame's seq   (publish LAST)
 *   consumer: read Seq; copy; re-read Seq; if it moved, the copy is junk,
 *             so throw it away and retry.
 *
 * A slot caught mid-write reads Seq 0, which the consumer treats as "nothing
 * yet" -- the same answer as an empty ring, and it polls again in ~10 ms. On
 * an x86 with one producer there is no store-reordering hazard to paper over,
 * and the re-check catches the case that matters: the producer wrapped the
 * ring and overwrote the frame while the consumer was copying it.
 *
 * The alternative -- NdisAcquireSpinLock -- needs USE_KLOCKS to be exactly
 * right and adds a primitive this driver has never used on 98. Not worth it
 * for a ring this shape, and it would break the import-set gate's value as a
 * "nothing new was added" proof.
 */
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
 * Write a ULONG result back to a METHOD_BUFFERED caller, and set
 * IoStatus.Information to the number of bytes ACTUALLY written.
 *
 * This exists because the inject path used to set Information = 1 without
 * writing anything, and under METHOD_BUFFERED that makes the I/O manager copy
 * one byte of SystemBuffer to the caller - SystemBuffer being the buffer that
 * still contains the caller's own INPUT when the input is larger than the
 * output. The caller read back a byte of its own request and called it a
 * success flag. Measured, not theorised: Test G's `queued=100` is ten copies
 * of 10.99.0.1's first byte. See docs/20 §10.10, corrected.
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

/* ------------------------------------------------------------------ */
/* the control device — on-demand, non-DPC, and needed anyway later    */
/* ------------------------------------------------------------------ */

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
     * safe because these two are handled here — Neo9x does the same.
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
                /* Test G: which frame the caller asked for. */
                BOOLEAN isArp  = (Code == TS98_IOC_INJECT_ARP);

                /*
                 * Test D: queue the frame; the DPC indicates it. Indicating
                 * directly from here - what every build before Test D did -
                 * returns cleanly but never reaches the bound protocol on 9x
                 * (indicated +10 / sent +0, docs/20 10.6m).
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
                         * Test E: build a real packet. Fresh descriptor from
                         * the pool; OOB header stamped (the sample sets both:
                         * NDIS_SET_PACKET_STATUS sendrcv.c:393,
                         * NDIS_SET_PACKET_HEADER_SIZE init.c:126); frame built
                         * into the slot's persistent bytes; that slot's
                         * persistent buffer chained in front.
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

                /*
                 * Report whether the frame was QUEUED, not merely accepted: the
                 * old dispatcher returned SUCCESS unconditionally, so a pass
                 * could not be told apart from a silent early return.
                 *
                 * FIX 2026-12-10. This used to set Information = 1 WITHOUT
                 * writing anything to the output buffer, and that is not a
                 * harmless omission. Under METHOD_BUFFERED the completion
                 * copies min(Information, OutputBufferLength) bytes out of
                 * SystemBuffer - and SystemBuffer still holds the CALLER'S
                 * INPUT, because input (40 B) is larger than output (4 B) so
                 * they share one buffer and we never overwrote it. The caller
                 * therefore got back our request's first byte, not a flag.
                 * That is exactly what the Test G log shows: 10 injects of a
                 * frame addressed to 10.99.0.1 summed to queued=100, i.e. ten
                 * copies of the byte 10. The correct contract is to write the
                 * value and set Information to the number of bytes written.
                 */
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
                     * MiniportInitialize -- see the note there for why a fresh
                     * NdisAllocatePacket per frame drained the pool.
                     *
                     * Reinitialising a descriptor a protocol might still hold
                     * is normally wrong. It is safe HERE because indication on
                     * 9x is synchronous: the stack's reply to an injected frame
                     * is already in the TX ring inside the same 1.5 s window the
                     * sweep waits, and ReturnPacketCount=0 shows no protocol
                     * takes long-lived ownership. A production driver would
                     * recycle on ReturnPacketHandler instead of here.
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
             * TSH8: ARP takes the CANNED path, not the raw ring.
             *
             * Hypothesis (docs/20 old 10.20): raw-injected frames are
             * indicated at the buffer's ALLOCATED length when
             * NdisAdjustBufferLength is a no-op on 9x -- every raw frame
             * arrives as a 1536-byte indication. IP input tolerates that
             * (it trusts the IP total-length field); ARP input is
             * length-strict and drops. The canned mode-12 path works
             * precisely because RxSlot buffers are allocated at exactly
             * TS98_FRAME_LEN (60). L2 destination (broadcast vs unicast)
             * was already ruled out as a variable by SWP9.
             *
             * Rather than gamble on the hypothesis, ARP ethertyped frames
             * are routed through the proven canned queue regardless: the
             * frame must be exactly 60 bytes (an ARP-over-Ethernet frame is
             * 42 bytes of content padded to the 60-byte minimum), gets
             * copied into a free RxSlot, and is indicated through the
             * 60-byte-allocated persistent buffer. Non-ARP frames keep the
             * raw ring untouched. RawAdjustedObserved on RAWSTATS2 measures
             * whether the underlying hypothesis was true either way.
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
                 * Queueing is copied from the proven INJECT_V2 path on
                 * purpose: reuse the slot's persistent descriptor (a fresh
                 * NdisAllocatePacket per frame drained the pool, because 9x
                 * protocols never return them), stamp the OOB header and
                 * status, chain the persistent buffer, set Queued LAST, and
                 * arm the receive timer from THIS context -- armed from
                 * MiniportInitialize it never fires (docs/20 10.6n).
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
                /* TSH4: the delivery ring's health. TxqDrops is the one that
                 * matters -- a consumer that fell behind must never be able to
                 * report a clean run. */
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
             * PHASE 2: hand the caller the oldest frame no one has read yet.
             * See TS98_FRAME_OUT for the contract and Ts98QueueSend for the
             * seqlock this pairs with.
             *
             * Nothing here blocks. Seq 0 with STATUS_SUCCESS means "empty
             * right now"; the caller sleeps a few ms and asks again. Gap is
             * how many frames were lost getting here, and it is reported on
             * every call, including the empty ones, so a slow consumer is
             * visible even in a run that looks like it received nothing.
             */
            ULONG            OutLen = Stack->Parameters.DeviceIoControl.OutputBufferLength;
            PTS98_FRAME_OUT  F      = (PTS98_FRAME_OUT)Irp->AssociatedIrp.SystemBuffer;
            PTS98_ADAPTER    A      = Ts98CurrentAdapter;
            ULONG            want, seq, tries;
            PTS98_TXQ_SLOT   S;

            if (F == NULL || OutLen < sizeof(TS98_FRAME_OUT)) {
                Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            memset(F, 0, sizeof(*F));

            if (A != NULL) {
                F->TxTotal   = A->TxTotal;
                F->Delivered = A->TxqDelivered;
                F->Drops     = A->TxqDrops;

                for (tries = 0; tries < 4; tries++) {
                    want = A->TxqDeliver;
                    if (want == 0) {
                        want = 1;               /* first frame is Seq 1 */
                    }
                    if (want > A->TxTotal) {
                        F->Seq = 0;             /* nothing sent yet */
                        break;
                    }
                    S  = &A->TxQ[want % (ULONG)TS98_TXQ];
                    seq = S->Seq;
                    if (seq == 0) {
                        F->Seq = 0;             /* mid-write; poll again */
                        break;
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
                    break;
                }
            }
            Irp->IoStatus.Information = sizeof(TS98_FRAME_OUT);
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

/* ------------------------------------------------------------------ */
/* miniport handlers                                                   */
/* ------------------------------------------------------------------ */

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
     * straight through. I217 names it MiniportAdapterHandle for the same
     * reason. Trust the usage, not the header's name.
     */
    A->AdapterHandle = AdapterHandle;

    /*
     * The link is connected from the instant the adapter exists - that is the
     * honest answer for a virtual adapter with no cable. Seeding the enum
     * here means OID_GEN_MEDIA_CONNECT_STATUS says "connected" from t=0,
     * instead of the memset zero (which reads as NdisMediaStateDisconnected).
     * The seed IS the link state: like the VMini sample, this build sends no
     * media-connect indication at all (see the link-state note above).
     */
    A->MediaState = NdisMediaStateConnected;

    /*
     * TSH6: the station address, from the INF's NetworkAddress parameter,
     * before anything can query it or stamp a frame. That is the same
     * connection key the adapter's Advanced page writes, so Control Panel and
     * `ts98 setup` are both real configuration paths for it.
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
     * Test D: initialize the receive-indication timer. NOT armed here - the
     * inject path fires it with NdisSetTimer(&A->RecvTimer, 0) when a frame
     * is queued. NdisInitializeTimer (3-arg, NDIS_TIMER) is the VMini
     * sample's exact call (miniport.c:316), NOT the NdisMInitializeTimer
     * adapter-timer form this build no longer uses.
     *
     * No indication happens in Initialize itself (forbidden for a serialized
     * miniport - that is what killed build 1); initializing a timer is setup,
     * not indication.
     */
    NdisInitializeTimer(&A->RecvTimer,
                        (PNDIS_TIMER_FUNCTION)Ts98RecvIndicateDpc,
                        (PVOID)A);

    /*
     * Test E: the VMini packet form needs two pools.
     *
     * RecvPacketPool: packet descriptors with room for the OOB
     * header/status the protocols read - PROTOCOL_RESERVED_SIZE_IN_PACKET
     * (ndis.h:8319) is the sample's exact constant and the documented
     * minimum for NdisMIndicateReceivePacket indications.
     *
     * BufferPool: one descriptor per slot, each pointing at that slot's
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
                 * reused for the life of the bind. Test H proved why.
                 *
                 * The inject path used to NdisAllocatePacket a fresh
                 * descriptor per frame and free none of them, on the NDIS 5
                 * rule that the protocol hands the packet back through
                 * ReturnPacketHandler. ReturnPacketCount measured 0 on 98 SE:
                 * nothing ever came back. The pool is TS98_RX_SLOTS (32) deep,
                 * so the sweep's 39 injects stopped dead at exactly 32 with
                 * PacketPoolFails climbing and variants 10-12 never being
                 * enqueued at all. Injection did not "stop working" -- we
                 * drained our own pool. Reusing one descriptor per slot makes
                 * the pool depth irrelevant to how many frames we can inject.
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
     * TSH5: the raw full-frame receive ring. Its own pools and its own
     * descriptors, allocated once for the life of the bind, exactly like the
     * canned ring -- including the partial-failure cleanup, because a failed
     * Initialize means NDIS will NOT call Halt, so anything we allocated has
     * to be given back here or it leaks in the kernel for the session.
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

/*
 * Reconfigure.
 *
 * NDIS calls this when the adapter is reconfigured - a protocol rebind, a
 * change of parameters, a media renegotiation. A real NIC re-reads its link
 * state here; we have nothing to read.
 *
 * This handler used to re-announce the link here. It no longer does: the
 * previous build indicated status from Initialize, Reconfigure and Halt, and
 * the guest died at the next boot (docs/20 10.6k). Test D sends no status
 * indication at all - link state lives in QueryInformation only (see the
 * link-state note). The OID path still answers "connected" honestly at any
 * point in the lifecycle, which is what a reconfiguring stack actually
 * queries - so a plain success here loses nothing.
 *
 * THE NAME. This is ReconfigureHandler, NOT RestartHandler. RestartHandler is
 * the NDIS 5.1 name and does not exist in this DDK: the compiler rejected it
 * with "'RestartHandler' is not a member of _NDIS50_MINIPORT_CHARACTERISTICS".
 * We declare NDIS 5.0, and the handler lives in the NDIS30 struct that the 40
 * and 50 structs embed (ndis.h: W_RECONFIGURE_HANDLER).
 *
 * THE SIGNATURE is also different from Reset's, and easy to get wrong because
 * it LOOKS like the reset one. W_RECONFIGURE_HANDLER is
 * (PNDIS_STATUS OpenErrorStatus, NDIS_HANDLE MiniportAdapterContext,
 *  NDIS_HANDLE WrapperConfigurationContext) - there is no PBOOLEAN here.
 */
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
     * Test D: cancel the receive timer FIRST - NdisCancelTimer with the
     * cancelled-flag out-param, the sample's own pattern (miniport.c:436) -
     * so its DPC can never fire against freed memory. No NdisMIndicateStatus
     * here either - forbidden in Halt for serialized AND deserialized
     * miniports (docs/20 10.6k).
     */
    {
        BOOLEAN bCancelled;
        NdisCancelTimer(&A->RecvTimer, &bCancelled);
    }

    /*
     * Test E: packets queued but NOT yet indicated are ours to free. The
     * ones already indicated belong to the protocols until they come back
     * through ReturnPacket - by Halt time NDIS is tearing the binding down
     * and our dispatch table is about to vanish, so we must not touch them.
     * Then the pools (the slot buffers are descriptors FROM BufferPool;
     * nothing references them once the queued packets are freed).
     */
    {
        ULONG i;
        for (i = 0; i < TS98_RX_SLOTS; i++) {
            TS98_RX_SLOT *S = &A->RxSlots[i];
            /*
             * Every slot owns its descriptor for the whole bind now, so all
             * TS98_RX_SLOTS of them are ours to free here -- not just the ones
             * still flagged queued.
             */
            if (S->Packet != NULL) {
                NdisFreePacket(S->Packet);
            }
            S->Packet = NULL;
            S->Queued = 0;
        }
    }
    /*
     * TSH5: same discipline as the canned ring. Every raw slot owns its
     * descriptor for the whole bind, so all TS98_RAW_SLOTS of them are ours
     * to free here -- not just the ones still flagged queued. Indicated
     * packets are the protocols' business, and by Halt NDIS is tearing the
     * binding down, so they are left alone exactly as above.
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
    NdisFreeMemory(A, sizeof(*A), 0);
}

/*
 * Test E: the protocol is done with a packet we indicated - hand it back to
 * the pool. NdisReturnPacket (singular) does not exist in this DDK; the
 * export is NdisReturnPackets (ndis.h:8323), an array form, so we pass the
 * address of our one packet and a count of 1.
 *
 * The packet's buffer chain still points at the slot's persistent Frame
 * bytes; that is deliberate - the next NdisReinitializePacket on a recycled
 * descriptor detaches it, and the descriptor itself is never freed until
 * Halt.
 */
VOID Ts98MiniportReturnPacket(IN NDIS_HANDLE MiniportAdapterContext,
                              IN PNDIS_PACKET Packet)
{
    PNDIS_PACKET  P = Packet;
    PTS98_ADAPTER A = (PTS98_ADAPTER)MiniportAdapterContext;

    /*
     * Test H: count returns. If protocols never give our packets back, the
     * 32-descriptor pool drains and injection stops succeeding - silently,
     * after enough frames, in a way that looks exactly like the platform
     * having stopped working. PacketPoolFails is the other half of that.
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
     * reply down through us. Test G proved that signal means something when it
     * is read against an idle baseline.
     *
     * Test H additionally keeps the bytes, when the probe has enabled capture,
     * so "sent +N" can be turned into "here is frame N, and this is what it
     * is". Capture is opt-in because it is the only new kernel behaviour here;
     * with it off, this function does exactly what it did in Test G.
     *
     * Completing SYNCHRONOUSLY (returning SUCCESS, never deferring) is
     * deliberate and unchanged: calling NdisMSendComplete later, from a DPC,
     * resets NDIS.VXD on 9x.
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
 * Test F: the OID set this driver answers with real values, and in which
 * order. Mirrors the honest-answer set of both references - i217
 * (info.c:15ff, the field-proven 9x miniport) and the DDK's VMini sample
 * (request.c:30ff). Everything NOT in this list keeps the Test B lie.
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
 * Test F: answer the FULL well-formed set instead of three OIDs and a lie.
 *
 * Every build through Test E answered most OIDs with the known-good driver's
 * lie (SUCCESS + 0 bytes). That is safe to boot with - the crash ladder
 * proved NOT_SUPPORTED is what kills the guest - but it means every layer
 * that consults the miniport (binding, filtering, indication setup) gets
 * empty or zero where a real NIC provides values. Both references answer
 * honestly and completely:
 *
 *   - i217 (info.c): SUPPORTED_LIST array, HARDWARE_STATUS=Ready,
 *     MEDIA=NdisMedium802_3, the station MAC (with the documented warning
 *     that a zero MAC breaks the stack's RX filtering), LOOKAHEAD/BLOCK
 *     sizes, and it STORES the protocol's packet filter (info.c:352).
 *   - VMini (request.c): the same shape, plus the comment that the protocol
 *     sets OID_GEN_CURRENT_PACKET_FILTER to "enable the miniport driver to
 *     indicate receive packets to that protocol".
 *
 * Test F therefore stores and reports the filter, answers the station MAC
 * with the frame's own source MAC (Ts98StationMac()), and fills in the rest of
 * the set with defensible values. OIDs OUTSIDE this list keep the lie -
 * NOT_SUPPORTED for them crashed the guest at boot in three builds
 * (docs/20 10.6l), and VMini's own NOT_SUPPORTED default is not portable
 * to this 9x wrapper.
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

    /* Test H: record the ask before answering it. */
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
         * NdisMedium802_3 (the NDIS_MEDIUM enum) - verified present in this
         * DDK's ntddndis.h. The constants an earlier build reached for
         * (NDIS_MEDIA_802_3 / NdisPhysicalMedium802_3) are DIFFERENT names
         * that genuinely do not exist here; this one does.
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
         * i217 answers these with MAXIMUM_FRAME_SIZE minus the Ethernet
         * header; VMini's comment says a packet-form driver should give the
         * maximum total packet size excluding the header. Same idea: the
         * MTU we advertise.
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
        Value   = 1000000;   /* 100-bps units - VMini's NIC_LINK_SPEED */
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
        /* Per-adapter (TSH6). The adapter outlives the request, so pointing
         * into it is safe -- and it is the only copy of the truth. */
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
         * TEST B: the known-good driver's behavior - SUCCESS with zero bytes
         * written. NOT_SUPPORTED here crashed the guest at every boot across
         * three builds (docs/20 10.6l). The 9x wrapper does not tolerate it.
         * BytesWritten was set to 0 at the top of the function; leave it.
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
 * (ndis.h:9412). Passing ULONG here is a real stack-corruption bug, not a
 * cosmetic mismatch — NDIS writes through a pointer we never gave it.
 *
 * Test F: the packet filter is now STORED, not swallowed. VMini's comment
 * (request.c:359ff): the protocol sets this OID to "enable the miniport
 * driver to indicate receive packets to that protocol". i217 stores it too
 * (info.c:352). Every build through Test E accepted the set and kept
 * nothing, then answered the query with the zero-byte lie - if the 9x
 * wrapper consults that state, we were telling it "indicate nothing".
 *
 * We still indicate every frame we are handed rather than filtering by the
 * stored value: over-indicating is safe, under-indicating is the failure
 * mode this whole thread exists to remove.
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

    /* Test H: record the ask before answering it. */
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

/* ------------------------------------------------------------------ */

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
    /* Test E: required once we indicate via NdisMIndicateReceivePacket -
     * the protocols return indicated packets through this handler. */
    Chars.ReturnPacketHandler     = Ts98MiniportReturnPacket;
    /* TEST A: ReconfigureHandler deliberately NOT registered (one variable
     * removed; the handler is still compiled in, see the Test A note). */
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