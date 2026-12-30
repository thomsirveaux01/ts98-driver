# Release notes

## 1.0.0.3

Both platforms:

- Delivery ring 32 → 64 slots.
- Bulk ring drain: the client empties the ring per burst instead of one
  frame per call (new `READ_FRAME_BATCH` ioctl; older clients keep working).

## 1.0.0.2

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