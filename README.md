# ts98-driver

Windows 98 / ME **NDIS 5.0 miniport** ("ts98 Virtual Network Adapter") plus the
user-mode probes used to bring it up. This is the virtual network adapter half
of ts98 — the piece that has to look to Windows 98 like a real NIC so a game can
send IP traffic over a Tailscale tailnet.

It lives in its **own repository, separate from `ts98`**, because the licensing
of this tree has **not been decided** (see *Licensing*). `ts98` is MIT and stays
that way. **No driver code is in `ts98`.**

## Licensing — UNDECIDED, do not publish

**There is deliberately no `LICENSE` file here.** The repo is private. Do not add
a license, change visibility, or copy any file from here into another repository
until the licensing question is settled.

Provenance: every file in this tree was **written by us**. `TS98_9X.inf` was
rewritten in the documented 9x INF format from the Windows 98 DDK
samples (VPACKET.INF, BULKUSB.INF) and the 98 SE system INFs — no third-party
INF text remains. The DDK sample code itself is covered by the DDK license's
sample-code redistribution clause (ship with the app, no MS endorsement,
copyright notice); see the DDK LICENSE for the exact terms.

## Status

A working Win98 SE NDIS 5.0 miniport: it binds to TCP/IP, reports media
connected, and **both directions of the NDIS boundary have been measured working
on a real guest**.

Closed, on emulated 98 SE (P II Klamath, no SSE):

- **Receive:** a frame injected from user mode survives link input, IP input,
  route lookup and ICMP, and the reply comes back down through `MiniportSend`.
  Measured requirement: the Ethernet destination must be **unicast to our MAC** —
  a broadcast-destined frame carrying a unicast IP destination is discarded
  before IP input.
- **Transmit:** a locally originated `ping` reaches `MiniportSend` — 4 ARP
  requests, and after `arp -s` 4 unicast ICMP echo-request frames with the
  correct source MAC. `FramesSent` tracks the capture ring 1:1.
- **Transmit all the way out to user mode (TSH4):** a user process
  called `TS98_IOC_READ_FRAME` and received **every** frame the stack sent —
  6 sent, 6 delivered, 0 dropped, 0 out of order, 0 duplicates, 0 truncated —
  ARP requests and unicast ICMP echo requests decoded correctly. Outbound slots
  are 1536 B, so **the outbound path is already full-MTU capable**. That is the
  read side of a `tun.Device`.
- A userspace device object (`NdisMRegisterDevice`, `\\.\TS98MINIPORT`) works on
  9x, contrary to what current Microsoft docs claim.

Open:

- **Inbound frames are capped at 60 bytes.** `TS98_FRAME_LEN` is 60 and receive
  slots are that size, so injection cannot yet deliver a ~1400-byte game packet.
  This is now the single blocking item in this tree — outbound is done.
- **MTU.** `TS98_MTU` is 1500; the tunnel is ~1280. 98 reads the interface MTU
  from `OID_GEN_MAXIMUM_TOTAL_SIZE`.
- **The read side is polled**, not pending-IRP driven. `READ_FRAME` hands out one
  frame per call with a driver-side cursor. Deliberate, and the first thing to
  replace once the round trip works.
- Nothing here connects to the tailnet yet. The Go side implements
  `wireguard-go/tun.Device` over `\\.\TS98MINIPORT` and hands it to
  `tsnet.Server.Tun`.

## Releases

Released versions carry an INF `DriverVer` version (1.0.0.x); the latest
notes live in [RELEASE_NOTES.md](RELEASE_NOTES.md) and are repeated there.

### 1.0.0.2

The ts98 virtual network adapter: an NDIS 5.0 miniport that makes a Windows
98/ME or Windows 2000/XP machine look like it has a real NIC, so the TS98
Tailscale client can run a tailnet over it. One driver binary serves every
supported OS; each platform installs from its own INF.

- Full-size Ethernet in both directions, up to 1500-byte-MTU frames —
  game-verified (Age of Empires II over a real tailnet).
- A 32-slot outbound delivery ring that absorbs game-scale traffic bursts.
- Station MAC configurable per adapter from the Device Manager Advanced tab.
- Automatic ARP handling for tailnet peers — no manual `arp -s` anywhere.
- Client-readable diagnostics: frame counters, on-demand frame capture, and
  adapter lifecycle counters (bind/unbind/reset).
- Windows 2000/XP installs upgrade in place; 9x installs add an adapter
  instance (in-place 9x upgrade is future work).

## Files

| File | What it is |
|---|---|
| `ts98min.c` | the miniport: entry points, OIDs, device object + IOCTL dispatch, capture ring, TX delivery ring, receive queue + timer DPC |
| `w9xmem.c` | `memset`/`memcpy` — we link `/nodefaultlib`, so there is no CRT |
| `compat.h` | forced include bridging the W2K DDK headers and what 9x needs |
| `TS98_9X.inf` | setup file — written from the 98 DDK sample INF format |
| `ts98probe.c` | single-shot capability/state probe |
| `ts98sweep.c` | test harness: `peek`, `pull`, inject and capture modes |
| `build.bat` / `buildprobe.bat` / `buildsweep.bat` / `buildall.bat` | VC6 + DDK command-line builds |

## Build environment

Built on a **Windows 2000** VM with:

- **Visual C++ 6.0 Professional** — `C:\Program Files\Microsoft Visual Studio\VC98`
- **Windows Server 2003 SP1 DDK 3790.1830**, using its Windows 2000 build
  environment — `C:\WINDDK\3790.1830`. That layout splits DDK headers
  (`inc\ddk\w2k`) from platform headers (`inc\w2k`, where `guiddef.h` lives),
  puts `wdm.h` under `inc\ddk\wdm\w2k`, and libs under `lib\w2k\i386`. A flat
  W2K DDK needs different paths.

Compile:

```
-DNDIS50_MINIPORT -DNDIS_MINIPORT_DRIVER -DBINARY_COMPATIBLE=1 -DNDIS_WDM=1
/FIcompat.h  /Zp8  /Gz
```

Link:

```
/release /driver /align:512 /base:0x10000 /nodefaultlib
```

Load-bearing, not stylistic:

- **`/Zp8`** — `NdisMEthIndicateReceive` is a macro that casts the handle to
  `PNDIS_MINIPORT_BLOCK` and dereferences fields at fixed offsets. Wrong packing
  calls through garbage.
- **`NDIS_WDM=1`** — with `BINARY_COMPATIBLE=1` and `NDIS_WDM` undefined,
  `ndis.h:47` installs a *stub* typedef set that defines `PDEVICE_OBJECT` but not
  `PIRP` / `IO_STACK_LOCATION` / `CTL_CODE`, and `#define`s `_NTDDK_` so
  `ntddk.h` cannot be included afterwards. `NDIS_WDM=1` takes the `#else` branch,
  which includes the real `wdm.h`. `BINARY_COMPATIBLE=1` stays — that is what
  selects the 9x-compatible NDIS subset.
- **`/nodefaultlib`** — no CRT; `w9xmem.c` supplies the two intrinsics the
  compiler emits calls for.
- `ntoskrnl.lib` is linked **only** because `IoCompleteRequest` expands to
  `IofCompleteRequest`, an NTOSKRNL export. That costs exactly one import —
  verify with dumpbin after every build rather than assuming it.

## Per-build gate list

Checked before a build goes anywhere near a guest. Fail a gate, do not stage it.

1. Import set **byte-identical to known-good: 25 names** — 24 from `ndis.sys`,
   1 from `ntoskrnl.exe` (`IofCompleteRequest`). Any new import means the change
   was not free; on 9x an import `ndis.sys` does not export is a **load failure**
   (`VxDLDR: can't find export in module`), not a runtime error.

   The set was 24 through TSH4 and gained `ndis.sys!NdisAdjustBufferLength` at
   TSH5. That addition is evidenced, not assumed: under `BINARY_COMPATIBLE` the
   DDK declares it as a real function (the macro form exists only on the NT
   branch), and a proven-loading 9x miniport imports it. **Do not "restore"
   24.** Resolve any import question by comparing against a driver already
   known to load on 9x — never against documentation alone.
2. Machine `i386`, subsystem 1 (native), `DllCharacteristics` 0x0.
3. OS / image / subsystem version stamps **4.0 / 4.0 / 6.0**.
4. `FileAlignment` / `SectionAlignment` 512.
5. **SSE scan: 0 hits.** The guest CPU has no SSE and 86Box cannot emulate one.
6. No warnings from `cl`.
7. md5 + size recorded, and the previous build kept as a rollback.

## Userspace ABI

Device `\\.\TS98MINIPORT` (`\Device\Ts98Miniport`, `FILE_DEVICE_UNKNOWN`,
`METHOD_BUFFERED`, `FILE_ANY_ACCESS`).

| IOCTL | Code | Dir | Purpose |
|---|---|---|---|
| `TS98_IOC_INJECT` | `0x801` | in | queue a canned ICMP echo frame |
| `TS98_IOC_STATS` | `0x803` | out | counters |
| `TS98_IOC_INJECT_ARP` | `0x805` | in | queue an ARP request (the Test A–G discriminator) |
| `TS98_IOC_INJECT_V2` | `0x80B` | in | variant frame shapes (`TS98_INJECT_REQ2`) |
| `TS98_IOC_STATS2` | `0x80D` | out | extended counters, 80 bytes (extra counters folded into `Reserved[4]` to hold the size) |
| `TS98_IOC_READ_RING` | `0x80F` | out | dump the diagnostic capture ring (`TS98_RING_DUMP`) |
| `TS98_IOC_READ_OIDLOG` | `0x811` | out | OID call log |
| `TS98_IOC_SET_CAPTURE` | `0x813` | in | enable/disable capture |
| `TS98_IOC_READ_FRAME` | `0x815` | out | oldest undelivered TX frame (`TS98_FRAME_OUT`); `Seq=0` means "nothing now" — poll, no error path |

Structures are defined in `ts98min.c`; `ts98sweep.c` mirrors them. Probes pass
`sizeof(TS98_RING_DUMP)` into a buffered IOCTL, so **widening `TS98_TX_SNAP`
breaks every existing probe** — which is why the read side is a second ring
rather than a bigger first one.

## Install / upgrade

Installed once through the Network applet with `TS98_9X.inf` ("Have Disk"),
landing at `C:\WINDOWS\SYSTEM\TS98MIN.SYS`, bound to TCP/IP.

**Upgrading a build is a file swap, not a reinstall:** copy the new `.sys` over
`C:\WINDOWS\SYSTEM\TS98MIN.SYS` and reboot. No INF reinstall, no hardware
re-scan — the binding already points at that path. Keep the previous `.sys`
(`TS98MINJ.SYS`-style rotation, three max) so a bad build rolls back from Safe
Mode or a DOS prompt. A build that crashes at init can produce a "Windows
protection error" at boot — that is why the rollback copy matters.

Guest-side files live in `C:\TS98\`. All staged filenames must be 8.3, including
EXEs; batch files need CRLF.

## Design trail

The measured reasoning behind all of this, including the failures and why the
WAN/RAS approach was abandoned, is in the project's
`docs/20-wdm-driver-research.md`, which is **not in this repo** — project notes
are kept off GitHub.

## Build-tag discipline (a false negative that cost a run)

`TS98_BUILD_TAG` is defined **twice**: in `ts98min.c` (what the driver reports)
and in `ts98sweep.c` (what the probe will accept). Nothing makes them agree. On
The driver was bumped to TSH4 and the probe was left at TSH3, so the
first pull run against the new driver aborted with *"the loaded driver is not the
build this probe was written against"* — the driver was correct and the probe was
wrong. Bump both, in the same edit, every time. The check stays fatal: catching a
stale `.sys` is worth one wasted run.
