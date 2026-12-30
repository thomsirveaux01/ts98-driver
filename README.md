# ts98-driver

The **ts98 virtual network adapter** — an NDIS 5.0 miniport that makes a
Windows 98 SE / ME / 2000 machine look like it has a real NIC, so the TS98
Tailscale client can run a tailnet over it. One driver binary serves every
supported OS; each platform installs from its own INF. Game-verified: *Age of
Empires II* over a real tailnet.

Provenance: every file in this tree is ours, written from the documented DDK
INF/driver formats — no third-party code.

## Files

| File | What it is |
|---|---|
| `ts98min.c` | the miniport: entry points, OIDs, IOCTL dispatch, TX delivery ring, capture ring, ARP handling |
| `w9xmem.c` | `memset`/`memcpy` for the `/nodefaultlib` build (no CRT) |
| `compat.h` | forced-include header bridging the W2K DDK headers to what 9x needs |
| `TS98_9X.inf` | install file, Windows 98/ME |
| `TS98_NT.inf` | install file, Windows 2000 |
| `ts98probe.c` | single-shot driver state probe |
| `ts98sweep.c` | test harness: peek, pull, inject, capture modes |
| `build.bat` / `buildprobe.bat` / `buildsweep.bat` / `buildall.bat` | command-line builds (driver / probe / sweep / all) |
| `RELEASE_NOTES.md` | per-release notes |
| `LICENSE` | MIT |

## Building

A Windows 2000 machine with **Visual C++ 6.0 Professional** and the **Windows
Server 2003 SP1 DDK** (using its Windows 2000 build environment), then:

    buildall.bat    (or individually: build.bat, buildprobe.bat, buildsweep.bat)

The compile/link flags — and why each one is load-bearing — are in
`build.bat`. When the build tag changes it must move in `ts98min.c` and
`ts98sweep.c` in the same edit (the client checks it at startup and refuses a
mismatched driver).

## Releases

Releases carry an INF `DriverVer` version (1.0.0.x). Each tagged release on
GitHub carries a zip of the driver files: `TS98MIN.SYS` plus both INFs, the
same set the TS98 installer ships. Notes are in
[RELEASE_NOTES.md](RELEASE_NOTES.md).

### 1.0.0.3

Both platforms:

- Delivery ring 32 → 64 slots.
- Bulk ring drain: the client empties the ring per burst instead of one
  frame per call (new `READ_FRAME_BATCH` ioctl; older clients keep working).

### 1.0.0.2

The ts98 virtual network adapter: an NDIS 5.0 miniport that makes a Windows
98/ME or Windows 2000 machine look like it has a real NIC, so the TS98
Tailscale client can connect to a tailnet with it. One driver binary serves every
supported OS; each platform installs from its own INF.

- Full-size Ethernet in both directions, up to 1500-byte-MTU frames —
  game-verified (*Age of Empires II* over a real tailnet).
- A 32-slot outbound delivery ring that absorbs game-scale traffic bursts.
- Station MAC configurable per adapter from the Device Manager Advanced tab.
- Automatic ARP handling for tailnet peers — no manual `arp -s` anywhere.
- Client-readable diagnostics: frame counters, on-demand frame capture, and
  adapter lifecycle counters (bind/unbind/reset).
- Windows 2000 installs upgrade in place; 9x installs add an adapter
  instance (in-place 9x upgrade is future work).

## License

MIT — see [LICENSE](LICENSE).