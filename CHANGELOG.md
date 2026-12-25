# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
once a `1.0.0` release is cut. While the version is still in the `0.x` range,
**minor version bumps may include breaking changes** — pin to a specific tag
(not `ref: main`) in your `packages:` block if you need stability.

## [Unreleased]

## [0.5.52] — 2026-12-25

### Fixed

- **Connections the device starts itself now reach peers whose home relay is in another region (boards with PSRAM).** A DERP relay region only forwards to clients connected to it, and the device kept a single relay connection, to its own home region. A packet for a peer homed elsewhere was dropped unless that peer had already connected to our region, so a connection started from the device (a client on the device opening a connection to a tailnet address, or the first probe towards a peer) could stay dead until the other side sent something first. Like the reference client, the device now sends to the relay the peer was last heard from, else over an extra relay connection to the peer's home region, opened on demand: at most two, each closed after 60 s without use and not opened for a peer the tailnet reports offline. An open one takes about 11 KB of internal RAM (measured on an ESP32-S3). The home relay and the region the device reports are unchanged. While an extra connection is being opened, relay traffic waits for it: about 3 s measured on an ESP32-S3, at most 4 s per step, and a region that could not be reached is not tried again for a minute. A connection that is in use but hears nothing from its relay for 90 s is closed and the peer goes back to the home relay. Taken from our microlink fork.
- Boards without PSRAM keep the single relay connection. Measured on an ESP32-C3, one extra TLS connection took 23 KB of the 49 KB that were free and a second one failed to allocate, so there is no room for it.

## [0.5.51] — 2026-12-24

### Fixed

- **Without PSRAM, the rare reboot after a VPN restart has a cause and a fix.** The task that stops the old VPN instance deleted itself, and FreeRTOS frees the stack of such a task only later. Its 4 KB were therefore still allocated when the new instance started, at a different place after every restart. In the wrong place they left no free block large enough for the tailnet map (33 KB for 16 peers), the map could not be fetched, and the board rebooted after 90 seconds (2 of 154 restarts measured on an ESP32-C3, see the known issue under 0.5.49). The main loop now deletes the finished task, which frees the stack before the new instance starts. Measured on the ESP32-C3 at the start of the new instance: the largest free block was 34–50 KB before (34.4 KB in 6 of 45 restarts, with 33.9 KB needed) and is 49–84 KB now (66 restarts).

## [0.5.50] — 2026-12-24

### Fixed

- **Several devices behind one router no longer get in each other's way.** Every device used the same local UDP port (51820). A router keeps that port for the first device only and gives the others a different external port for every destination. Those devices then reported a symmetric NAT ("direct connections unlikely"), and the address they learned and advertised for direct connections was the one of the first device, so packets meant for them arrived there (`DISCO decrypt failed` in its log). Each device now uses a port derived from its MAC address (49152–65535, the same after every boot), so two devices have the same one only by rare chance (about 1 in 300 with ten devices; set `wireguard_port` on one of them then). With two boards behind one NAT the second one reported a symmetric NAT on every reconnect before, and a cone NAT with the change.

### Added

- `wireguard_port`: sets the local UDP port yourself (1024–65535), for firewalls that need a known port. `wireguard_port: 51820` gives the old behaviour.

### Changed

- The local UDP port is no longer 51820 (see above). If a firewall rule or a port forward on your router names that port, set `wireguard_port: 51820` or update the rule. The port in use is in the boot log (`WireGuard Port`).

## [0.5.49] — 2026-12-24

### Fixed

- **Boards without PSRAM register on the first try after a reconnect.** The registration asked for a 16 KB and an 8 KB receive buffer for a response of about 0.5 KB. Without PSRAM a 16 KB block was often not free right after a connect, so the registration failed and was retried every second until it fit. Both buffers are 4 KB there now (unchanged with PSRAM). ESP32-C3, 16 peers, 40 reconnects: 54 failed registrations before, none after; the VPN is back in 9.3 s (median, 10.2 s before) and in 10.6 s in 9 of 10 cases (15.7 s before).
- A registration response that does not fit its buffer is an error now and the registration is tried again; it used to be cut and taken as it was.

### Known issues

- **A board without PSRAM on a large tailnet can still reboot after a VPN restart, about once in 100 restarts.** v0.5.48 said this no longer happens; more restarts showed it still does, only much less often (ESP32-C3, 16 peers: 2 of 257 restarts, 3 of 18 before v0.5.48). In these cases no free block as large as the tailnet map (33 KB) is left even with the VPN stopped, so the buffer cannot be taken in advance. The device comes back by itself after the reboot.

## [0.5.48] — 2026-12-24

### Fixed

- **Boards without PSRAM no longer reboot after some VPN restarts.** After a restart of the VPN (a reconnect that needs the tailnet map again, the VPN switch, a replaced node key) the free memory was split into pieces: the first tailnet map of the new instance needs one block as large as the map (33 KB with 16 peers), and the largest free block could be half of that. The map could not be received, and after 90 seconds the component rebooted the device as its last resort. On an ESP32-C3 with 16 peers this happened in 3 of 18 restarts. The new instance now takes the buffer for the map first, before anything else is allocated, and the registration uses the same buffer: 40 restarts in a row, no reboot. Boards with PSRAM are not affected and work as before.
- A registration that failed because its 16 KB receive buffer could not be allocated is now logged with the reason; it used to say only "Registration failed".

## [0.5.47] — 2026-12-23

### Fixed

- **A restart of the VPN no longer starts the new instance while the old one is still being torn down.** The wait for the old instance was limited to 30 s, but stopping it can take about 35 s when a task is slow to exit (up to 15 s to stop, 5 s to settle, up to 15 s more in the final cleanup). After 30 s the component went ahead, so for a few seconds two instances could run at the same time. The limit is now 45 s.
- **A device identity that could not be saved to flash is reported instead of logged as saved.** The results of the NVS writes were ignored: with a full or failing NVS the log said "Keys saved to NVS", and after the next reboot the device came up as a new node. Each failed save is now logged as an error that says the identity will not survive a reboot. The public keys are also computed from the private keys at boot, so one that is missing in flash, or belongs to an older key because a save was cut short, no longer matters. Existing identities are kept.
- **The NAT type is checked again after each reconnect to the control plane.** Once the check had finished, its result was kept until the VPN was restarted. A device that moved to another uplink (Wi-Fi to cellular, for example) went on reporting the NAT type of the network it had left. Until the new check finishes, no NAT type is reported. Only the NAT type reported to the control plane is affected.

## [0.5.46] — 2026-12-23

### Fixed

- **A symmetric NAT is no longer reported as a cone NAT when a STUN reply is lost or the first STUN server is unreachable.** The NAT type sent to the control plane comes from comparing the port two different STUN servers see. The device took the second reply it received for the second server's, whichever server it came from: when the one probe to the second server (or its reply) was lost, the comparison was made between two replies of the same server and always said "cone NAT". The same happened when the first server did not answer and both replies came from the fallback. Replies are now matched to their server by source address, and the second server is asked again (up to 5 times, with the periodic STUN probe, and again after each reconnect to the control plane) until it answers; until then no NAT type is reported instead of a wrong one. Only the NAT type reported to the control plane is affected.

## [0.5.45] — 2026-12-23

### Changed

- **Traffic through the tunnel is faster.** Three changes taken from the Csontikka/microlink fork (contributed there by tburman): a burst of WireGuard packets is received without a `select()` call per packet; the WireGuard task wakes for the next packet instead of sleeping a fixed 10 ms, which had delayed every received packet and the acknowledgements of an upload; and ChaCha20-Poly1305 is faster (leaner C code, plus an assembly ChaCha20 block on the ESP32-S3). Measured with ESPHome 2026.12.2 on ESP-IDF 6.1.1, an upload through the tunnel (an OTA update over the tailnet): 58 → 63–66 KB/s on an ESP32-S3 and 72–78 → 82–86 KB/s on an ESP32-C3; under a ping flood more packets get through (S3 +17 %, C3 +28 %) and the average reply time drops (S3 about 217 → 194 ms, C3 about 230 → 143 ms). So that the faster wake-up cannot starve the rest of the firmware, the WireGuard task now rests 3 ms whenever it has gone 30 ms without a rest, and a receive burst ends after 40 ms at the latest.

## [0.5.44] — 2026-12-23

### Changed

- **The peer cache is written to flash only when a peer changed.** Every peer of every peer list received from the control plane rewrote the whole cache in flash, even when nothing in it was different: measured on an ESP32-S3 with 8 peers, one reconnect caused up to 48 flash writes. Now an unchanged peer only moves its place in the most-recently-used order in memory, and that order reaches the flash with the next real change (measured: 2 writes over three reconnects). Less flash wear and less work while a peer list is processed. Taken from the Csontikka/microlink fork (originally from upstream microlink).
- **A saved relay TLS session is only offered to the relay it came from.** After a change of relay (another node of the region, or another region) the device offered the previous relay's session first, which that relay could only refuse. Taken from the Csontikka/microlink fork.

## [0.5.43] — 2026-12-23

### Fixed

- **Reconnecting to the DERP relay is fast again with current ESPHome versions.** Since v0.5.20 a reconnect resumes the previous TLS session instead of doing a full handshake. Tailscale's relays resume by session ticket only, and newer ESPHome versions build without the client side of that unless a component asks for it, so every reconnect silently went back to a full handshake with certificate check (measured with ESPHome 2026.12.2, on ESP-IDF 5.5.6 and 6.1.1 alike). The component now switches session tickets on itself. Measured TLS handshake on a reconnect: 3.3 to 3.9 s before, 36 to 62 ms after, on an ESP32-S3 and an ESP32-C3.

## [0.5.42] — 2026-12-23

### Added

- **ESP-IDF 6 support** ([#96](https://github.com/Csontikka/esphome-tailscale/issues/96)). ESPHome 2026.12 builds with ESP-IDF 6.1.1 by default; the `version: 5.5.6` pin is no longer needed, and the config check no longer refuses ESP-IDF 6. Tested on an ESP32-S3 with PSRAM and an ESP32-C3 without, on ESP-IDF 5.5.6 and 6.1.1, against Tailscale and Headscale (Headscale on the S3 only). A device updated from an ESP-IDF 5 build keeps its keys and its tailnet address. What changed underneath: cJSON comes from the component registry on ESP-IDF 6; the WireGuard device is no longer kept in `netif->state`, which ESP-IDF 6.1 misreads on interfaces it did not create ([espressif/esp-idf#19263](https://github.com/espressif/esp-idf/issues/19263)); the control task has 2 KB more stack on ESP-IDF 6. The component side (config check, telemetry hash, examples, README, CI) was contributed by @aviadra ([#103](https://github.com/Csontikka/esphome-tailscale/pull/103)); the library side is taken from the Csontikka/microlink fork.

### Changed

- **The control channel no longer uses mbedTLS for its encryption, on ESP-IDF 5 too.** The control channel (Noise) now uses the ChaCha20-Poly1305 code that WireGuard already uses, so one code path works on mbedTLS 3 (ESP-IDF 5) and mbedTLS 4 (ESP-IDF 6). On ESP-IDF 5 the relay (DERP) TLS connection now takes its random bytes from the chip's hardware generator instead of a separate mbedTLS random-number generator; the TLS itself is still mbedTLS. The WireGuard device is looked up from a small table instead of `netif->state` on ESP-IDF 5 as well. Nothing changes on the wire. Taken from the Csontikka/microlink fork.

### Fixed

- **A control-plane handshake reply of the wrong length is rejected.** The reply must be exactly 48 bytes; a longer one is now refused before it is decrypted. Taken from the Csontikka/microlink fork.

## [0.5.41] — 2026-12-22

### Changed

- **WireGuard allowed ranges are replaced as a whole.** A peer's list of allowed ranges is now set in one step on the network thread, so a range the peer no longer advertises goes away while running instead of staying until the next restart. The number of ranges per peer stays 2 (the peer's address and one more): this component does not route traffic to a peer's subnets. Taken from the Csontikka/microlink fork.
- **Peer list log lines say more.** The summary line of a full peer list counts only the peers that were newly left waiting for a free slot, and a list closed without its end marker says whether it went quiet or was still receiving entries. Taken from the Csontikka/microlink fork.

### Fixed

- **The peer cache keeps its most-recently-used order on a long-running device.** Its 16-bit use counter is renumbered halfway instead of being left to wrap, so the order no longer depends on a comparison across the wrap. Taken from the Csontikka/microlink fork.
- **Peers no longer ignore the device after a restart.** WireGuard peers drop a handshake whose timestamp is not newer than the last one they saw from the device. The device stored the time its previous run had *started* from, not how far it got. A restart could therefore begin with timestamps the peers had already seen: when the device's handshake clock was ahead of real time (after any boot without a clock, for example after a power cut), or after a run longer than a day on a device that has no clock at start. Peers with a recent session then ignored its handshakes, session renewals included, for up to as long as the previous run had lasted. The stored time is now kept ahead of the timestamps in use (one more flash write per hour, and a warning in the log if it cannot be written). On the first boot after the update the handshake clock jumps 30 days ahead once; this is harmless. Contributed by @aviadra ([#104](https://github.com/Csontikka/esphome-tailscale/pull/104)).

## [0.5.40] — 2026-12-22

### Fixed

- **An empty peer list received while the node key is expired no longer clears the peers.** The control plane does not show the tailnet to an expired key. If it answers with an empty list, the device no longer removes the known peers, neither from the peer table and its cache nor from the peers waiting for a free slot (v0.5.39). Partly taken from the Csontikka/microlink fork.
- **Boards without PSRAM (e.g. ESP32-C3) notice an expired node key when its date passes.** The key replacement added in v0.5.17 did not work there, because the control plane's clock was not read in the small-memory mode. An expiry changed while connected may still only be noticed at the next registration, if the update does not fit in memory. If the known date passes after such an update, the VPN restarts once to read the current state instead of replacing the key.
- **A key expiry that was switched off is forgotten.** If the control plane stopped sending an expiry date, the device kept the old one until its next reboot and could replace a valid key when that date passed.
- **The key expiry date is compared correctly when the control plane sends its time with a time zone offset.** The offset was ignored, so with a Headscale server not running in UTC the key could be replaced hours early or late.

## [0.5.39] — 2026-12-21

### Fixed

- **Builds with ESPHome 2026.12 again, with ESP-IDF 5.5 pinned.** ESPHome 2026.12 leaves ESP-IDF's cJSON component out of the build, so the component failed with `Failed to resolve component 'json' required by component 'microlink'`; it is now added back. ESPHome 2026.12 also builds with ESP-IDF 6 by default, which this component does not support yet (ESP-IDF 6 removed mbedTLS functions it uses): pin `version: 5.5.6` under `esp32:` → `framework:`. The config check now says so instead of failing later in the compiler. `example.yaml` and `example-dev.yaml` pin it; see the README requirements.
- **A peer that comes online is no longer left out when the peer table (`max_peers`) is full.** The slots used to stay with whoever got them first: peers restored from the device's cache at boot, peers that had gone offline long ago and peers removed from the tailnet kept the table full, so a peer that came online later was never added and the log said `Peer table full`. Now a peer removed from the tailnet frees its slot before new peers are added, and when the table is still full an online peer takes the slot of a peer that the control plane reports offline, or else of a cached peer that the control plane has not listed yet. A peer left without a slot is kept in a short waiting list: it is added when the control plane reports it online again, when a slot is freed, or when a peer in the table goes offline (a slot goes to the peer that waited for it most recently). The waiting list holds 16 peers on chips that support PSRAM (ESP32, ESP32-S3; also on boards without the PSRAM chip) and 4 on chips without PSRAM support (ESP32-C3, ESP32-C6), 184 bytes each, allocated the first time the table is full; when it is full, an offline peer is dropped from it first, and a dropped peer is added again with the next full peer list. A waiting peer that leaves the tailnet is dropped from the device's cache too. At boot the cache restores the most recently used peers first. Taken from the Csontikka/microlink fork.
- **Peers removed from the tailnet no longer show up in the peer sensors.** A peer removed from a table slot below the last used one was still reported with its last online state, so `VPN Peers Online` / `Direct` / `DERP` could count it and the `peer_list` text sensor could list it. Now only the peers in the table are reported. Taken from the Csontikka/microlink fork (originally from tburman).

### Documentation
- **README: with self-hosted Headscale, use 0.29.8 or newer if any device on the tailnet runs Tailscale 1.106 or newer.** Older Headscale versions make those clients try a hybrid (post-quantum) WireGuard handshake that this device cannot answer, so they cannot reach the device. Tailscale SaaS is not affected.

## [0.5.38] — 2026-12-06

### Changed

- **Without `netcheck_override` the device no longer measures the latency to every DERP region** ([#87](https://github.com/Csontikka/esphome-tailscale/issues/87)). With `derp_region` set, or with neither option set, the home region is fixed and the measured latencies were not used; the device now connects a few seconds sooner (about 4 s on an ESP32-S3), and the log no longer lists a STUN probe to every region. With `netcheck_override: true` the measurement runs as before.

### Fixed

- **The NAT type is no longer reported as symmetric after every start on Tailscale.** The latency measurement stored the public IP address it saw without a port, so the answer of the real STUN probe looked like a second, different mapping: the log said `Symmetric NAT detected: port 0 vs N` on any network, the control plane was told for the rest of the run that the mapping varies by destination, and the first endpoint sent to the control plane and to the peers was the public IP with the local port. A control plane with a single relay region (Headscale with its embedded relay) was not affected. The measurement no longer records an address; the public endpoint comes from the STUN probe sent from the socket that carries the traffic. The NAT type is now decided as intended, by comparing the answers of two STUN servers.

## [0.5.37] — 2026-12-02

### Fixed

Edge cases in how the home DERP region is chosen when the control plane marks a region as "not to be used as a home region" ([#92](https://github.com/Csontikka/esphome-tailscale/issues/92)). They only show with a DERP map that uses that mark (a custom map on Headscale, or Tailscale taking a region out of rotation), and none of them broke the connection.

- **With `netcheck_override` on, a home region that the control plane newly marks that way is left at once.** Two things kept the device on it. The latency measurement is reused for 30 minutes while the DERP map is unchanged, and "unchanged" did not look at the mark (nor at a relay node turning STUN-only, or a changed relay port). And once a fresh measurement did run, the region in use was still kept unless another one was clearly faster. Now the change triggers a new measurement and the device moves to the fastest region that may be used (it stays only when no other region answers). The same applies to a home region whose relay nodes become STUN-only.
- **When the home region is not in the DERP map, the replacement is no longer a region carrying that mark** as long as the map has another usable one.

### Changed

- **`Home DERP region 4 (built-in default) not in DERPMap — using region N` is now logged as information, not as a warning.** On a self-hosted control plane that has only its own relay region this happens at every start and is the expected outcome. With `derp_region` set it stays a warning, because then the region you asked for is missing.

## [0.5.36] — 2026-12-01

### Fixed

- **Without PSRAM, the control connection now recovers after a reconnect** ([#90](https://github.com/Csontikka/esphome-tailscale/issues/90)). On a chip without PSRAM (the experimental mode, measured on an ESP32-C3 with a 9-peer tailnet) any control-connection reconnect - the `VPN Reconnect` button, a lost connection, a Wi-Fi change - could leave the device retrying forever with `control-plane receive buffer: cannot allocate ...`: the whole tailnet map was fetched again while everything was running, and the one contiguous block it needs (31 KB there, against a 29 KB largest free block) no longer existed. The tunnel kept working, but the device stopped learning about peer, key and relay changes until it was rebooted. Now the device keeps the map it has and reopens the update stream, which takes about two seconds. The stream's first message is the full map: if it fits the free memory it is applied and that is all; if it does not, the VPN stack is restarted once, which fetches a fresh map with a free heap the way a start does (the tunnel is down for about ten seconds). Either way the device ends up connected with a current map. Boards with PSRAM fetch the map again as before.
- **Without PSRAM, a control connection that keeps ending for lack of memory restarts the VPN stack instead of retrying forever.** After three such sessions in a row on an instance that had been connected before, the stack is stopped and started again, which fetches the map with a free heap the way a boot does. This is a safety net; a board that can never fit the map at its first connect is not restarted in a loop, and boards with PSRAM are unchanged.
- **The `VPN Reconnect` button no longer reports success before anything has reconnected.** It used to check whether the device was "connected", which stays true while the control connection is being rebuilt, so `Reconnect: rebind succeeded` was logged at once and the later steps (full restart, reboot) could never run. It now waits for the control connection to come back: 30 s for the rebind (was 15), then a full restart with 90 s to connect (was 30), then a reboot. Note that the later steps now really run: pressing the button while the internet connection is down ends in a reboot.
- **The out-of-memory message no longer suggests freeing PSRAM on a board that has none.**

## [0.5.35] — 2026-12-01

### Changed

- **`netcheck_override` now picks the home DERP region the way the official Tailscale client does.** Until now it only moved away from the region in use when another one measured at least 50 ms faster, so a device in Europe practically never left the built-in Frankfurt default: the European regions are 10–30 ms apart. Now the first measurement after a start takes the fastest region as it is. After that the region in use is sticky and is left only for a region that is at least `netcheck_override_threshold` **and** a third faster, or when it no longer answers. Regions the control plane marks as not to be used as a home region, and regions without a relay node, are no longer picked. The default of `netcheck_override_threshold` drops from `50ms` to `10ms` (the official client's value); a threshold set in your YAML keeps its value but no longer holds back the first pick. Nothing changes with `netcheck_override` off, which is still the default, or with `derp_region` set.

## [0.5.34] — 2026-12-01

### Added

- **`derp_region`: set the home DERP relay region yourself** ([#87](https://github.com/Csontikka/esphome-tailscale/issues/87)). Until now the home region was region 4 (Frankfurt) unless `netcheck_override` moved it, and `netcheck_override` only moves when another region is at least 50 ms faster, so a device in France stayed on Frankfurt while every other device of the tailnet sat on Paris. `derp_region: 18` puts it on Paris from the first connection. A device on the same region as its peers needs one relay connection where it needed two. A region the tailnet's DERP map does not have falls back to one it has, with a warning in the log. `derp_region` and `netcheck_override` cannot be combined. Unset, nothing changes.

## [0.5.33] — 2026-11-24

### Fixed
- **A burst of failed sends no longer logs one warning per packet.** When the device cannot hand packets to WiFi fast enough (the transmit queue is full), every packet of the burst fails, and each one used to log a `[WG_OUT_FAIL]` warning from the network thread — hundreds of lines per second, with the debug-log switch off as well. On a single-core chip that starved ESPHome's main loop into the task watchdog: an ESP32-C3 built with ESPHome 2026.11.0 rebooted in 2 of 2 runs of a 30-second ping flood over the tailnet combined with REST requests and SSE reconnects on the LAN (the same firmware source built with ESPHome 2026.6.5 survived the one run tried). The warning is now logged once per 10 seconds, with the number of failures it stands for; with that the same test passed 3 of 3 runs on ESPHome 2026.11.0, with 5–8 warning lines per run.

### Documentation
- **README: ESPHome 2026.11.0 or newer is recommended when `web_server:` is used.** Older ESPHome versions leave the HTTP server task almost no stack: on an ESP32-S3 with the full entity package a single REST request left 216 of 4352 bytes free on ESPHome 2026.6.5 (104 bytes under a ping flood over the tailnet, and 256–400 bytes on the same board with no Tailscale in the config), which is how a `stack overflow in task httpd` reboot comes about. ESPHome 2026.11.0 leaves 736 bytes in the same test. Nothing changed in the component; there is a new Troubleshooting entry.

## [0.5.32] — 2026-11-17

### Changed
- **Outgoing WireGuard packets are encrypted in place in the buffer that goes out on the wire.** A data packet used to be built and encrypted in an lwIP buffer on the internal heap, copied into a linearise buffer and copied again into the buffer handed to the socket layer: three ~1.3 KB allocations and two copies per packet. It is now built and encrypted directly in the outgoing buffer (in PSRAM where the board has it): one allocation of that size, no copy. Handshake packets take the same path. Measured on an ESP32-S3 in the same boot with a runtime switch between the two paths: CPU time per sent packet 1714 → 1666 µs (−2.8 %) and 192 → 196 KB/s on a 2 MB TCP download from the device over the tailnet (4 runs each); under an ICMP flood the cost per packet is 3–5 % lower and heap minima, drops and send failures are the same. On an ESP32-C3 without PSRAM: 2067 → 1994 µs per packet (−3.5 %), throughput and the free-heap minimum unchanged, the largest free block during the download a little higher (8–9 KB → 10.7 KB). Ported from the Csontikka/microlink fork (a85e8c4).

## [0.5.31] — 2026-11-09

### Fixed
- **The tunnel interface uses Tailscale's 1280-byte MTU instead of WireGuard's generic 1420.** Every other Tailscale node sizes its packets for a 1280-byte tunnel, but this device advertised a TCP MSS of 1380 (1420 − 40) in its SYN/SYN-ACK, so a peer that trusted that value — typically a client behind a subnet router or NAT, whose own link is 1500 bytes — built 1420-byte packets that do not fit the tunnel and had to be shrunk by ICMP path-MTU discovery; where ICMP is filtered, an upload to the device (an OTA update over the tailnet, a POST body) stalled. The interface MTU is now 1280, so the device advertises 1240 and both sides agree from the first packet (upstream microlink issue #34). Measured from a tailnet member behind NAT with a 1500-byte link: the SYN-ACK carries `mss 1240` instead of `mss 1380`; OTA upload over the tailnet 71–72 KB/s vs. 68–71 KB/s before, ping sizes and the event stream unchanged.

## [0.5.30] — 2026-11-09

### Fixed
- **Single-core chips (ESP32-C3, C6) no longer trip the task watchdog while the VPN connects, so a first boot after an OTA update is no longer rolled back.** All VPN tasks run above ESPHome's main loop, and on a chip with one core two long computations right after the network map arrives took the core for 5 s or more: setting up the WireGuard peers (~37 ms of X25519 each, ~1.5 s for 16 peers) followed by the relay's TLS handshake (~4 s of key exchange and certificate verification). The main loop did not run, the 5 s task watchdog reset the chip, and on the first boot after an OTA the bootloader then rolled back to the previous firmware. Both computations now run at the main loop's priority on single-core chips, so the two share the core. Measured on an ESP32-C3 with 16 peers and the debug log on: the watchdog fired in 3 of 5 boots before and in none of 5 after, the longest stretch the main loop got no CPU went from 4.5–5 s to none, and 4 of 4 OTA updates booted without a rollback. The relay connect takes about 1 s longer there. Dual-core chips are unchanged.

## [0.5.29] — 2026-11-08

### Fixed
- **A direct path confirmed on the previous uplink no longer outlives a roam.** When the device moved to another Wi-Fi network (home LAN to a phone hotspot), a peer that had a direct path to it on the old network could not reach it again until a reboot. The peer falls back to the relay and its packets keep arriving, but they also kept the WireGuard `last_rx` fresh, so the trust-expiry check took them as proof that the direct endpoint still worked, kept it, and cleared `has_direct_path`, after which the check never looked at that peer again. Every reply went to an address the new uplink cannot reach; `request_reconnect()` did not help because a rebind keeps the peer table. WireGuard now stamps `last_rx_direct` only for authenticated packets from a real UDP source, the direct-data check uses it, and a direct endpoint kept by that check is re-checked on every tick and reverted to the relay once no direct packet has arrived for 30 s. A direct path that carries data keeps its endpoint as before (the throughput-collapse fix is unchanged). `[WG_SNAP]` gains a trailing `lastrx_direct=` field.
- **With the VPN Debug Log switch off, the log is quiet again (#73).** Routine diagnostics were logged at WARNING, which the switch (off = WARNING and above for the VPN tags) lets through: a relay heartbeat every 2 s (a leftover from a throughput investigation), a relay status line and a per-peer WireGuard state dump every 10 s, slow-tick timings, and every WireGuard handshake and session event. They are INFO now and shown only with the switch on; the heartbeat and relay status come once a minute. Failures stay at WARNING. The switch now also covers the WireGuard layer's own `wg` log tag, which it previously left at the default level.

## [0.5.28] — 2026-10-20

### Fixed
- **The relay region reported to the control plane is the one the device actually uses.** `Hostinfo.NetInfo.PreferredDERP` carried the configured default region even when `netcheck_override` had moved the relay connection to a faster one; the control plane echoes that value to every peer as our home relay, so a peer without a direct path sent its WireGuard packets to a relay we were not connected to. The measured home region is now reported; the server's echo only seeds a region we do not have yet instead of undoing the measured pick on every full netmap; and when the pick changes, the new NetInfo goes out at once and the relay connection moves with it. Ported from the Csontikka/microlink fork (21929f5).
- **A peer that went silent after we sent it data gets a new handshake after 15 seconds.** wireguard-go's `timerNewHandshake`: data sent on a valid key with nothing authenticated back for REKEY_TIMEOUT + KEEPALIVE_TIMEOUT starts a new handshake. A peer that restarted drops our packets silently and, with no traffic of its own, never initiates, so the tunnel to it used to stay dead until the key aged out (up to 180 s). Keepalives do not arm the timer, any authenticated packet from the peer disarms it, and it is one-shot, so a live peer never triggers it. Ported from the Csontikka/microlink fork (21929f5).

## [0.5.27] — 2026-10-20

### Fixed
- **The WireGuard interface is created and torn down on the lwIP thread, and the stop waits for it.** The interface's init (its UDP control block and periodic timer), its link into lwIP's interface list and its bring-up were posted to the TCPIP thread without waiting for them, and the take-down (link down, removal from the list, freeing the WireGuard device) ran inline on the manager task while the TCPIP thread walks that list for every forwarded packet and owns the timer and control-block lists. With lwIP core locking off these were races; the fork saw them as heap corruption and a panic in the TCPIP task on uplink roams. All four steps now run on the TCPIP thread through `esp_netif_tcpip_exec`, which returns only after the step has completed, so nothing frees an interface the stack may still be looking at. Ported from the Csontikka/microlink fork (ee47277, a85e8c4).
- **A control-plane read that stalls mid-frame now gives up after 5 seconds, not hours.** A Noise frame is read in two parts; if the server went away between header and payload, the retry counter was measured in multiples of the socket timeout (60 s on the long poll), so the coord task could sit in the read for up to five hours, with the stream watchdog it drives waiting with it. The stall is now bounded by the clock and reported as a transport error, which triggers the normal reconnect. Ported from the Csontikka/microlink fork (ee47277).
- **A stop that times out with a task still running leaves the client out of service instead of idle.** The idle state let a following start build a second set of tasks on top of the old ones; the instance is now marked as errored and the stop reports a timeout. Ported from the Csontikka/microlink fork (ee47277).

## [0.5.26] — 2026-10-19

### Fixed
- **WireGuard session handling follows the protocol's key and handshake lifetimes.** A set of fixes to the vendored WireGuard implementation, ported from the Csontikka/microlink fork (9e07d8f): the anti-replay window compared counters in 32 bits, so a counter jump beyond 2^32 let an old packet back in; replay is now checked after authentication and before any peer state changes, keepalives included; a packet whose counter has passed the per-key message limit is rejected before decryption; the previous and next transport keys expire on their own clock (REJECT_AFTER_TIME), and unfinished handshake state is dropped after three times that, so a stale half-handshake can no longer be completed days later; a peer whose only keys have expired now counts as down, which is what triggers a fresh handshake; the handshake rate limiter had its subtraction backwards and never fired; the session-index allocator could pick an index another peer already used; the `keypair_update` caller kept a pointer to a slot that had just been zeroed; X25519 ignored RFC 7748's bit-255 masking on the input coordinate; our incoming-packet check no longer confuses our own sending counter with what we may still receive.
- **Handshakes after an unsynced reboot are no longer rejected as replays.** The TAI64N timestamp base is now persisted on time-synced boots too, so a boot without SNTP continues from above the stamps peers have already seen instead of a counter far in the past. Ported from the Csontikka/microlink fork (9e07d8f).
- **A malformed node or disco key in the netmap is skipped, not half-decoded.** The hex decoder used to stop early on a short or malformed key and leave a partially written buffer behind, which then went into peer comparisons; a key is now decoded all-or-nothing and such a peer is skipped with a warning. Ported from the Csontikka/microlink fork (9e07d8f).

## [0.5.25] — 2026-10-19

### Changed
- **WireGuard packets go only to an address DISCO has confirmed.** A new peer's WireGuard endpoint was seeded from the first endpoint in the netmap, an address nobody had verified: often the peer's LAN or container address, or a port its NAT no longer mapped, so the first handshake went into the void and the connection waited for the retry. The endpoint now stays blank until a DISCO pong confirms a direct path, and WireGuard traffic goes over the relay until then, which is what the official client does. The netmap endpoints are still probed. Ported from the Csontikka/microlink fork (6fe1cc8).

## [0.5.24] — 2026-10-19

### Fixed
- **The relay latency check measures what it says.** It sent one STUN probe per region 50 ms apart and only then started reading, but lwIP's UDP mailbox holds six datagrams: most of a 28-region burst was dropped before it was read, and the survivors' round-trip time was "time of the late read minus their send time", a value that fell by exactly the send gap from region to region, so the "fastest" region was simply the one probed last (our own log: 9 of 28 regions answering, Dallas chosen for a node in Hungary). Replies are now read while probing, each region gets two samples with the lower kept, and the check ends as soon as everything has answered, about 2 s. The home-region decision also compares the measured best with the region in use, not with the configured default, so two regions that both beat the default no longer alternate from netmap to netmap. This matters with `netcheck_override: true`. Ported from the Csontikka/microlink fork (7a099c1).
- **A map session the server ends is noticed at once, in two more cases.** `GOAWAY` and `RST_STREAM` have been handled since 0.5.19; an `END_STREAM` on the map stream and an orderly close of the socket were still skipped - after the close, `recv()` returned 0 with a stale EAGAIN in errno, which read as "no data yet", and the dead session was kept until the stream watchdog gave up. Ported from the Csontikka/microlink fork (eb63b97).

## [0.5.23] — 2026-10-13

### Changed
- **An unchanged DERP map no longer repeats the relay latency check.** The control plane re-sends the DERP map on the map stream (the first update after the initial map on Tailscale, every map on Headscale), and each arrival ran the full STUN sweep on the control task, holding the map stream for 5–7 s about ten seconds after every connect. A map whose regions, node hostnames and STUN ports are unchanged within the last 30 minutes now reuses the previous measurement; a changed map still gets a fresh sweep.
- **Headscale connects about 25 s faster.** With a single relay region (Headscale's embedded DERP) there is nothing for the latency check to choose between, and the relay's STUN port is often not reachable at all, so the check ran its whole 25 s budget on every connect for a result that was never used: `MapResponse recv+parse: 26128 ms` on an ESP32-S3 against Headscale even after 0.5.21. A single-region map skips the check; and when nothing answers on a multi-region map the check now gives up after one retry (10 s) instead of 25 s.

### Documentation
- **README: "Related projects" section** placing this component next to the microlink forks (TailTiny, fugo101), the alfs/tailscale-iot proof of concept, the Rust implementations and the sibling subnet-router project, and a note in Development on which fixes were ported from the forks and upstream pull requests, with credits. The GitHub repository now has a description and topics.

## [0.5.22] — 2026-10-13

### Security
- **The relay's TLS certificate is verified.** The DERP connection was made with certificate verification off; the reference client verifies, and the ESP-IDF certificate bundle that already verifies the control plane covers Tailscale's and any Let's Encrypt-backed Headscale relay. New option `derp_tls_verify` (default `true`); set it to `false` for a self-hosted relay with a private CA - a failed check says so in the log. The relay connection is authenticated by the node key either way; this closes the TLS layer itself. Idea from the TimelyToga/microlink fork.

## [0.5.21] — 2026-10-13

### Changed
- **Connecting is about 20 s faster.** The relay latency check (STUN probes to every DERP region) ran for its whole 25 s budget on every connect even when the regions had long answered, and it runs on the control task before the relay connect and the map stream: 27 s of every connect, on an ESP32-S3 and a C3 alike. It now stops as soon as every region has answered, or at the first retry (5 s) when at least one has; the full budget remains for the case where nothing answers. The control task also no longer waits up to 15 s for the relay before starting the map stream and reporting "connected": it waits half a second and the relay keeps connecting in the background, so a relay that is down does not hold the whole connect either (the latter from the TimelyToga/microlink fork). Measured: see the pull request.
- **The relay latency check logs with the debug switch.** Its lines (probes sent, per-region RTT, best region, how long it took) were never shown because the `ml_netcheck` tag was missing from the list the `VPN Debug Log` switch controls.

## [0.5.20] — 2026-10-13

### Changed
- **A DERP reconnect resumes the previous TLS session.** The session (ticket) negotiated by a successful DERP connect is kept and offered on the next one, so the relay reconnect after a rebind, a network change or a dropped relay skips the key exchange and the certificate chain. Measured on an ESP32-S3 against Tailscale's relay: the TLS handshake went from 620–690 ms to 40–60 ms and the whole relay reconnect from about 0.8 s to 0.3 s; on an ESP32-C3 (no PSRAM, single core) from 800–1540 ms to 36–69 ms. A full handshake is done whenever the relay declines the ticket. From the cplewes/microlink fork.

## [0.5.19] — 2026-10-13

### Fixed
- **A closed map session is noticed at once.** When the control plane closes the long-poll stream (`RST_STREAM`) or the whole connection (`GOAWAY`), the admin console shows the node offline from that moment; the component did not recognise either frame and kept the session until the stream-liveness watchdog gave up minutes later, with pings on the other streams keeping the transport looking alive. Both frames now trigger an immediate reconnect. Ported from upstream microlink PR #40 (antonmeyer).
- **Netmap buffers below 64 KB no longer break the connection.** With `CONFIG_ML_H2_BUFFER_SIZE_KB` set below 64 through `sdkconfig_options` the connection-window update underflowed to a ~4 GB delta and the control plane answered with `GOAWAY` right after registration; the proactive window update also never fired below 64 KB and a netmap that did not fit the buffer was silently stitched together from non-contiguous frames instead of being cut off with a warning. Ported from upstream microlink PR #35 (ViniciusDev26). The YAML option `netmap_buffer_kb` always had a 64 KB minimum and was not affected.
- **WireGuard link state and handshake sends happen on the lwIP thread.** `netif_set_link_up/down` and the raw `udp_sendto` of handshake, keepalive and housekeeping packets ran on the WireGuard task, which lwIP's core-locking contract forbids (`CONFIG_LWIP_CHECK_THREAD_SAFETY` asserts on it); they are now dispatched to the TCP/IP thread, and the WireGuard interface is added to lwIP's interface list there too. Application traffic already took the TCP/IP-thread path and is unchanged. Ported from upstream microlink PR #28 (antonmeyer).
- **Two WireGuard packets can no longer share a nonce.** Application traffic (TCP/IP thread) and keepalives (WireGuard task) are encrypted through the same function; without a lock two packets could take the same send counter, which is nonce reuse under ChaCha20-Poly1305. The counter and the encryption are now serialised. From the TimelyToga/microlink fork.
- **A malformed Noise handshake reply is rejected instead of decrypted into nothing.** The control plane's msg2 is always 48 bytes; a longer payload made the Noise code decrypt into a NULL buffer. From the TimelyToga/microlink fork.
- **A DERP connect no longer trips over the mbedTLS state of a previous failed one.** The TLS contexts are freed before being initialised again; a connect that failed part-way (DNS failures behind a captive portal in the reporter's case) used to leave buffers that the next handshake dereferenced. From the cplewes/microlink fork.

## [0.5.18] — 2026-10-13

### Fixed
- **Incoming WireGuard packets are queued in PSRAM, not in internal RAM.** The UDP socket that carries disco also carries the WireGuard data plane; every received packet was copied with a plain `malloc()` before being handed to the WireGuard task, and in an ESPHome build `malloc()` never goes to PSRAM - so under load the 32-deep receive queue held up to ~45 KB of the internal RAM the WiFi driver and TLS allocate from. The copies now come from PSRAM (with the usual fallback to internal RAM on boards without it). Measured on an ESP32-S3 flooded through the tunnel: the lowest free internal RAM during the flood went from 58 KB to 105 KB and the largest free block no longer collapsed from 32 KB to 8 KB; throughput and loss unchanged. Ported from the microlink fork (commit `b3d56f9`).

## [0.5.17] — 2026-10-12

### Fixed
- **A node key that expires while the device is running is replaced right away.** The control plane does not flag the expiry; the reference client works it out from the node's `KeyExpiry` and the control plane's own clock (`ControlTime`) so that no synced local clock is needed - the component now does the same, on the initial map, on every stream update, and every 10 s in between. Before, the device sat "connected" with the peers already gone until the control plane dropped the map session (about two minutes on Tailscale SaaS) and only the re-registration after that found out. Measured on an ESP32-S3 with the key expired through the API: `VPN Connected` off within a second, new key registered, tunnel back in 37 s.

## [0.5.16] — 2026-10-12

### Fixed
- **An expired node key is replaced, not fatal.** When the control plane answered a registration with `NodeKeyExpired` (Tailscale expires node keys after 180 days by default unless "Disable key expiry" is set), the component gave up with a log line that sent you to the auth key — which was fine — and to a factory reset. The reference client simply generates a new node key and registers it again; the component now does the same with the auth key from the config. That brings the device back if the key is reusable or still unused; an exhausted single-use key fails the retry with the control plane's own error, which then is the right hint. If the key expires while the device is running, the instance is restarted so the new key reaches the WireGuard interface and the DERP session too.

### Changed
- **`DISCO decrypt failed` is one line a minute, and says what it usually is.** Two nodes behind the same NAT can advertise the same public endpoint at different times (port-preserving NAT hands `:51820` to whichever asked first); a peer keeps probing the stale one, and a disco message sealed for the *other* node lands here. That is harmless and the reference client drops it silently - the component logged a warning per probe, which looked like a key problem. The line now names the likely cause and is rate-limited; a real key-material mismatch still shows up the same way.

## [0.5.15] — 2026-10-12

### Fixed
- **A failed start no longer takes the VPN down until the next reboot.** When the instance could not be started — in practice: not enough free memory at that moment — the component marked itself failed, which stops ESPHome from running it at all; nothing short of a reboot brought the VPN back, even once the memory was there again. It now retries with a backoff (5, 10, 20, 40, then every 60 s) and logs each attempt with the free heap. Two things on the way there were worse than "failed": if memory ran out while the instance was being set up, its own cleanup read from a queue that had never been created and the device rebooted on an assert; and if it ran out while the tasks were being created, the ones already running were abandoned along with the instance's memory. Both are cleaned up properly now. Measured on an ESP32-C3 with the heap squeezed on purpose: four failed attempts, heap unchanged between them, device reachable throughout, tunnel back about 40 s after the memory was released; the released 0.5.14 rebooted in the same test.
- **`VPN Connected` no longer shows a connection that is gone.** The component caches the connection state and only the running instance updates it. Switching the VPN off reset the cache, but a restart for a new auth key or after a failed rebind did not, so the sensor kept saying "on" until the new instance reported in — and for good if it never started. Every path that stops the instance now resets it: after an auth-key restart the sensor turns off in 0.2 s (it never did within 12 s before).

## [0.5.14] — 2026-10-05

### Fixed
- **A full restart shortly after a connect leaked the whole instance** (microlink). Right after the first netmap the coord task runs the netcheck — a DNS lookup and a STUN probe per DERP region plus retry sweeps, up to 25 s — and then waits up to 15 s for the DERP connection. Neither looked at the stop request. `microlink_stop()` waited its 15 s, found the coord task still alive and marked the stop incomplete, and `microlink_destroy()` then skipped the free on purpose; the task did exit moments later, but the flag was never cleared. Anything that fully stops the instance inside that window was affected: setting or clearing the runtime auth key, switching the VPN off, a reconnect whose rebind fails and escalates to a full restart. (The *Reconnect* button alone only rebinds and was not.) Measured with two restarts 20 s apart, three times over: an ESP32-S3 lost ~8 KB of internal RAM and ~31 KB of PSRAM each time; an ESP32-C3 without PSRAM could no longer fetch the netmap after the first and failed to start at all after the second, staying down until a reboot. Now the netcheck gives up as soon as a stop is requested (it waits in slices of at most 250 ms), the DERP wait wakes on the stop request too, and a stop that does see every task sign off clears the flag so a late clean stop still frees the instance. Same test afterwards: no memory lost on either board, and the stop completes in under 300 ms instead of timing out at 15 s. The netcheck and stop-flag part comes from the microlink fork (`ff1b3f9`).

## [0.5.13] — 2026-10-05

### Added
- **Experimental no-PSRAM mode** ([#48](https://github.com/Csontikka/esphome-tailscale/issues/48)). A board without PSRAM used to be a dead end three times over: the component did not link on chips without PSRAM support (ESP32-C3/C6), microlink pinned tasks to a second core that a single-core chip does not have (assert at boot), and the WireGuard send path allocated from PSRAM only - and behind those, the netmap fetch wanted three 64 KB blocks at once and the long-poll a 96 KB one. None of that applies any more when there is no PSRAM: the receive buffers are sized from what arrives, the HTTP/2 payload is compacted in place, and the map is parsed one peer and one DERP region at a time, skipping the members the component never reads. Measured on an ESP32-C3 SuperMini: connected to Headscale and to a 14-node Tailscale SaaS tailnet (29 KB map, 28 DERP regions), reachable over the tailnet from another node, 32-74 KB of internal heap free depending on `max_peers`. The map is still buffered whole before it is parsed: a full map update that finds no contiguous block of its size is skipped (logged, session kept) rather than applied. Tight, small tailnets only, and a classic ESP32 without PSRAM is still not expected to fit - see the README FAQ. **Boards with PSRAM are unaffected**: buffer sizes and the single-pass parser are unchanged there. The buffer handling follows a reference patch contributed by @gbertsch.

### Fixed
- **The netmap-buffer allocation error no longer loses its tail in the log.** The message added in 0.5.7 was ~270 characters; ESPHome truncates log lines coming from a background task at 255, so the advice at the end was cut off. Shortened to fit, the numbers and the `netmap_buffer_kb` hint are unchanged.

### Changed
- **The initial netmap fetch uses one buffer instead of three** (all boards). Noise frames are decrypted straight into the receive buffer and the HTTP/2 DATA payloads are compacted in place, so the second, equally large JSON buffer and the 64 KB per-frame scratch buffer are gone. On a PSRAM board the fetch now needs one contiguous `netmap_buffer_kb` block rather than two, which also helps small-PSRAM boards (#45).
- **One Hostinfo builder** (microlink, internal). The four messages that carry a Hostinfo — RegisterRequest, the initial MapRequest, the long-poll MapRequest, the endpoint update — built it from four hand-copied blocks, which is how `IPNVersion` ended up in only two of them (fixed by hand in 0.5.10 / 0.1.23). They now share one `build_hostinfo()` and cannot drift. No change on the wire for the three map-family messages; the RegisterRequest's Hostinfo only has its keys in the same order as the others and carries the NAT flag when STUN already ran. Verified: admin API hostname / OS / routes unchanged, client version round trip and endpoint updates on both reference devices.

## [0.5.12] — 2026-09-10

### Fixed
- **Every reconnect still leaked ~15 KB of PSRAM** (microlink). After the 650 KB fix each stop/start cycle lost a further 14.6–15.2 KB: the lwIP WireGuard device (`struct wireguard_device`, 14 664 bytes on this build — every peer's keypairs and handshake state) was never freed. `wireguardif_shutdown()` only cancels its timer, and the teardown freed the 260-byte netif around the device and nothing else. The device is now released on stop, key material zeroed first, and packets or peer updates still queued when the instance is destroyed are freed with it. Seven reconnects on the reference node: −656 B net (−94 B per cycle, noise), previously −14.6 KB each.

## [0.5.11] — 2026-09-10

### Fixed
- **A reconnect could crash the node, and every reconnect leaked ~650 KB of PSRAM.** `microlink_stop()` slept a fixed 3 s and then let `microlink_destroy()` free the instance under any task still running — a coord task still inside the map long-poll after those 3 s died in the freed memory (PANIC in `poll_map_update`). And `destroy` never released the long-poll accumulators (two netmap-sized PSRAM buffers) nor the DERP TLS state, so each stop/start cycle — the *Reconnect* button, a WiFi flap — lost ~650 KB; measured on the reference router: 5.12 → 4.27 → 3.62 → 2.97 MB free over three clean reconnects, about eight flaps from an out-of-memory device. Every task now signs off before it exits, `stop` waits for all of them (bounded at 15 s; if one is still running the instance is leaked deliberately instead of freed under it), and `destroy` frees the buffers and the TLS state once they are quiescent.

## [0.5.10] — 2026-09-10

### Fixed
- **The admin console lost the client version after every reconnect.** `ipn_version` was only put into two of the four Hostinfo messages (register, initial map); the long-poll MapRequest and the endpoint update carried a Hostinfo without `IPNVersion`, and the control plane keeps the last Hostinfo it receives — so the version set in YAML showed up briefly and then vanished, re-arming the console's "Device is too old" gate. All four now carry it.

## [0.5.9] — 2026-09-10

### Changed
- **Endpoint updates reach the control plane only when the endpoints changed** (reference client: `setEndpoints` gates the update with `endpointSetsEqual`). The 23 s re-STUN used to re-send an identical update every time — a fresh HTTP/2 stream for the node and a peer-change patch pushed to every peer on the tailnet — with nothing new in it. Still sent once per (re)connect regardless.
- **One PONG per PING, back to where it came from** (reference client: `handlePingLocked`). The fan-out — the source, every LAN endpoint of the peer, plus always a copy via DERP — cost the pinger an unmatched PONG per extra copy and a DERP round trip per PING for nothing: a direct PING already proves the direct return path. DERP is used only when the direct send itself fails.

## [0.5.8] — 2026-09-10

### Changed
- **DISCO probing backs off the way `tailscaled` does** ([#46](https://github.com/Csontikka/esphome-tailscale/issues/46), the protocol direction). Three things in the DISCO manager had no bound. A CallMeMaybe was answered with a CallMeMaybe — the reference client never does that — so two microlink nodes without a WireGuard session bounced CallMeMaybe → ping burst → CallMeMaybe between each other indefinitely; that exchange is the ~9 packets/s storm behind #46 (51 CallMeMaybe in 150 s on the bench capture, each one costing an X25519 per endpoint on both sides). Every peer with a direct path was heartbeat-pinged every 3 s for ever, session or not. And a CallMeMaybe-triggered ping burst could be re-triggered as fast as the messages arrived. Now: no CallMeMaybe echo; the heartbeat runs only behind a live WireGuard session, a session-less peer is re-probed once a minute; CallMeMaybe bursts are spaced at least 2.5 s apart per peer. Direct paths are still found the way they were meant to be: each side probes the other's netmap endpoints and takes the address the PONG comes back from (on the bench, all six peers direct on both microlink nodes, with a WireGuard session between them). Idle peers **with** a live session keep their 3 s heartbeat: unlike `tailscaled`, this stack has one data-plane endpoint per peer and cannot send on two paths while it re-discovers, so the heartbeat is what keeps a quiet session on its direct path. Peers the netmap marks **offline** get neither the 15 s upgrade probe nor the 30 s DERP handshake retry any more (the reference client sends an idle peer nothing at all); on a router with 13 peers of which 8 were offline, those probes alone kept every 1 s manager tick above its 30 ms `SLOW` mark. The v0.5.7 work budget stays as the safety net; this change removes the load it was budgeting.
- **One X25519 per peer, not per DISCO packet.** Every DISCO ping, pong and CallMeMaybe — sent or received — recomputed the NaCl box shared secret from scratch, one X25519 each, ~16 ms on an ESP32-S3; with six session-ful peers' heartbeats that alone kept every 1 s manager tick above its 30 ms `SLOW` mark, and it is what made each packet of a storm expensive in the first place. The secret is now derived once per peer and cached (reference client: `discoInfo.sharedKey`), re-derived only when the peer's disco key changes. Inbound packets whose disco key belongs to no peer are dropped before any crypto, as the reference client does.

### Fixed
- **A dual-homed peer no longer forces a WireGuard handshake every 3 s.** Two things conspired. The best direct path followed *every* PONG, so a peer that answers from two addresses (its LAN address and its public NAT mapping are both in the netmap and both get our ping; a NAT that flips ports does the same) had its DISCO best flap; and an endpoint change on a live session with no recent data *forced a handshake*. On such a peer DISCO's best said one address while its WireGuard packets arrived from the other, wireguardif roamed the endpoint back on every reply, and the next heartbeat "switched" it again — one handshake per 3 s, indefinitely (measured on the router). Now the current best is kept while it answered within the last 6.5 s (the reference client's `trustUDPAddrDuration`), another address takes over only once the best has gone quiet, and an endpoint change never forces a handshake: WireGuard authenticates by key and roams by design, the existing keypair keeps working at the new address, and a peer that really lost the session is caught by the WireGuard timers and the DERP retry. The reference client never handshakes on an endpoint change either.

## [0.5.7] — 2026-09-09

### Added
- **`netmap_buffer_kb`: fit the netmap fetch on a small-PSRAM board** ([#45](https://github.com/Csontikka/esphome-tailscale/issues/45)). Fetching the tailnet map allocates two PSRAM buffers — HTTP/2 receive and JSON parse — sized by a compile-time Kconfig default of 512 KB each, chosen for 300+ peer tailnets. On a 2 MB-PSRAM board, or one sharing PSRAM with a display/audio pipeline, ~1 MB of contiguous PSRAM is not there: the allocation returns NULL and every netmap fetch fails, so the device registers successfully and then never connects. The new option sets both buffers from YAML (`netmap_buffer_kb: 128` is ample below ~50 peers). **Unset by default** — existing builds keep the 512 KB sizing and a manual `sdkconfig_options` override still wins, so nothing changes for anyone not setting it.

### Fixed
- **Headscale ≥ 0.29 refused every connection at the first step: `unsupported client version`.** The Noise public-key fetch sent a hardcoded `GET /key?v=88` (the capability version of Tailscale 1.62) while every other request already declared version 131; Headscale 0.29 raised its minimum supported client version above 88 and answered HTTP 400, so the device never got past `Fetching Noise server pubkey` (SaaS accepted both). The `/key` request now carries the same `ML_CTRL_PROTOCOL_VER` as the rest, which is what `tailscaled` does. Verified against Headscale 0.29.3 (accepts 120–140) and Tailscale SaaS.
- **Task-watchdog reboot loop under a sustained DISCO exchange** ([#46](https://github.com/Csontikka/esphome-tailscale/issues/46)). When a peer keeps probing — the observed case is another microlink node whose WireGuard session with this one never completes, so neither side backs off — the DISCO/WireGuard manager task (priority 7, same core as ESPHome's priority-1 main loop) drained its queues until they were empty before sleeping, and under that load they never were: each packet costs an X25519 decrypt plus a reply and several log lines, packets arrived faster than that, the main loop got no CPU for more than 5 s, and the task watchdog aborted the device. Because the abort lands before app-verify, ESP-IDF then rolled the OTA back, so the visible symptom was "the update reverted itself" with a crash decoder blaming whatever the core happened to be executing (usually the DISCO decrypt). Two changes: the manager now bounds each queue drain by a burst count and a time window (DISCO: 8 packets / 40 ms; each WireGuard drain: 64 packets / 30 ms, with its own window so discovery work can never starve the data plane) and always reaches its 10 ms sleep, so lower-priority tasks are guaranteed a share of the core no matter what a peer sends; and the per-packet DISCO lines (`DISCO RX`, `DISCO PING`/`PONG`, `CallMeMaybe`, `CMM endpoint`/`probe`, `WG endpoint stored`, `UDP RX`, `DERP RecvPacket`) moved from INFO to DEBUG — the same treatment v0.5.6 gave `PONG sent` / `DERP TX` — replaced by one INFO line per 10 s (`DISCO: N packets in 10 s, M iterations budget-capped`) that keeps a storm visible. Diagnosed with a wired UART capture: the ESPHome API log stream loses the last lines before an abort, and those lines are the task-watchdog report. Reproduces on the released v0.5.6, so this is not a regression; the never-completing session between two microlink nodes is a separate defect tracked in the same issue.
- **A failed netmap-buffer allocation now says so, instead of looping on "MapRequest failed, will retry"** ([#45](https://github.com/Csontikka/esphome-tailscale/issues/45)). `ml_psram_malloc()` returning NULL was completely silent: the caller returned `-1` and the state machine logged the same generic retry line it logs for a network failure — except it fired a millisecond after the request was sent, which no round-trip failure can do. Diagnosing it needed the source. All four control-plane allocation sites (HTTP/2 receive, JSON parse, per-frame buffer, long-poll accumulator) now log what was requested against the PSRAM and internal free size *and* the largest free block, and name the knob to lower. The component additionally checks the configured buffer sizes against free PSRAM at boot and warns before the first fetch, since by the time the fetch fails the device looks healthy in every other respect.
- **Peers removed by the control plane now disappear immediately instead of at the next full netmap** ([#42](https://github.com/Csontikka/esphome-tailscale/issues/42)). `MapResponse.PeersRemoved` is an array of NodeIDs (integers) per `tailcfg`, and that is what both Tailscale and Headscale send — but the parser expected `nodekey:` strings and silently skipped every element. A node deleted from the tailnet (or otherwise removed) therefore stayed in the peer table, kept being probed and DISCO-pinged, and only went away when a full netmap arrived (reconnect or reboot) and the v0.5.5 authoritative sweep caught it — which on a stable connection can take days. Numeric entries are now resolved by NodeID (the string form is kept as a fallback). Verified on Headscale: deleting a node while the device is connected now removes the peer and its NVS cache entry within a second (`Peer removed: … ` + `Removing cached peer: …`), with no reconnect needed, and it stays gone across a reboot. Found running the v0.5.6 release tests; the handler has been like this since the initial vendoring, so every earlier release is affected.

## [0.5.6] — 2026-09-01

### Added
- **`ipn_version`: opt-in client-version string for the admin console** ([#39](https://github.com/Csontikka/esphome-tailscale/pull/39), by [@timmills](https://github.com/timmills)). The Tailscale admin console gates some device operations (reassigning a node's address, for one) on the reported client version, and with the field empty a perfectly healthy node gets "Device is too old, please upgrade it". The component still reports **no version by default** — a public client should not claim a version it is not — but setting `ipn_version: "1.98.9"` clears the gate; bare semvers get the `version.Long()` hash suffix appended automatically so the console actually displays them (verified on the wire: `1.98.9` is sent as `1.98.9-t00000000000-g00000000000`). Documented in the README with a "Device is too old" troubleshooting note. Headscale users need none of this.
- **`netcheck_override`: let the device pick its DERP home region by measured latency.** The node reports a home relay to the control plane — the region every peer dials when it can't reach the device directly — and until now that was always whatever the control plane echoed back, with a compile-time fallback of region 4 (Frankfurt). A device far from that region relays every connection across a continent (measured on a board in Australia: ~700–900 ms to Frankfurt versus ~50 ms to Sydney, and an OTA over the relay taking 498 s instead of 26 s). The measurement code existed but had no way to reach it: `netcheck_override_enabled` was never set by the component, so it was permanently off. It is now a YAML option (`netcheck_override`, default `false`, with `netcheck_override_threshold` defaulting to `50ms` to prevent flapping between near-identical regions), documented under *Picking the DERP region*. Default-off is deliberate: a home-region change must be announced to every peer before it takes effect, so it is disruptive, and a device near the default region gains nothing.

### Fixed
- **A refused registration now says why, and healthy nodes stop being told they're broken** ([#38](https://github.com/Csontikka/esphome-tailscale/pull/38), by [@timmills](https://github.com/timmills)). The startup check looked at `User.ID` and `User.DisplayName`, neither of which indicates health: `DisplayName` is documented as an override (empty is normal), and auth-key or tag-owned nodes legitimately have no bound user — so perfectly healthy devices logged a red "the control plane didn't bind us to a real user" on every boot, recommending a factory reset that would not have helped. Meanwhile the fields the reference client actually acts on (`Error`, `NodeKeyExpired`, `AuthURL`) were never read, so a genuinely refused registration said nothing and surfaced later as a confusing "node not found". The component now reports the control plane's own error text, treats an expired node key and a pending authorization URL explicitly, and takes the identity only for display. Verified on hardware in both directions — a deliberately malformed key now yields `RegisterResponse.Error: … failed to parse auth-key: key too short, expected at least 77 chars after prefix, got 53` instead of a misleading identity warning.
- **Log flood under a DISCO storm no longer starves the watchdog.** When an aggressive peer keeps probing (or the device's own probe table saturates), the per-event `DISCO PONG unmatched` / `DISCO probe table full` warnings fired many times a second — and on a constrained device the logging itself contributed to task-watchdog starvation and reboot loops (field-reproduced on the bench: the node died within minutes whenever one busy peer targeted it, and the fast reboot even triggered an OTA rollback to the previous firmware when it hit before app-verify). Both warnings are now rate-limited to one line per 10 s with a suppressed-event count (log-throttle pattern adopted from [@timmills](https://github.com/timmills)' work in [#36](https://github.com/Csontikka/esphome-tailscale/pull/36)), and the per-packet chatter on the hot path (`PONG sent`, `DERP TX: SendPacket`, `Probe registered`) moved from INFO to DEBUG, so it only costs anything with the debug-log switch on. This measurably extends survival under sustained extreme fire and removes the log-driven part of the starvation; a residual stall in the status path under the same extreme conditions is identified and tracked separately.
- **Large tailnets: netmap updates spanning multiple HTTP/2 frames are no longer corrupted or silently lost** ([#35](https://github.com/Csontikka/esphome-tailscale/pull/35), by [@timmills](https://github.com/timmills)). A MapResponse large enough to span DATA frames (or arrive split across socket reads — routine, since compression is disabled) desynchronised the long-poll reader: frames split across reads were dropped, only the last DATA frame in a read was kept, and the initial netmap's trailing bytes were discarded — producing deterministic `implausible message size` errors and silently lost peer updates on tailnets past a few dozen nodes. The long-poll reader now reassembles HTTP/2 frames across reads, accumulates every stream-5 DATA frame, and both map paths share one length-prefixed (4-byte little-endian, per the reference client) framed stream. The series also fixes six defects found reviewing it against the reference: a one-byte out-of-bounds write, bytes lost when a read ended mid-frame-header, unbounded frame lengths stalling the reader, reassembly state surviving reconnects, an oversized-frame guard that re-injected rejected bytes, and a completion detector that probed both endiannesses. Verified on hardware with a 53-node netmap (43.5 KB across 14 Noise frames, byte-exact). Follow-up hardening: an implausible length prefix now drops the session and reconnects instead of discarding the buffer — once the framed stream is out of sync there is no recovery within the session, and discarding alone left the node wedged with every liveness signal green.

## [0.5.5] — 2026-08-06

### Fixed
- **A failed DERP relay connection now recovers instead of staying dead for the rest of the boot** ([#33](https://github.com/Csontikka/esphome-tailscale/issues/33)). Both the connect and reconnect paths gave up after 3 attempts, and nothing ever re-armed them while the control plane sat healthy in its long-poll — a ~10 s transient at the wrong moment killed the relay path permanently while `VPN Connected` stayed true. The relay task now retries indefinitely on exponential backoff (5 s doubling to a 60 s cap, mirroring the control-plane reconnect policy), and a new RX-liveness watchdog reconnects when a "connected" relay has been silent for 90 s (DERP servers keepalive every ~15–60 s), instead of trusting a liveness stamp the task refreshed itself. Fixing the retry exposed a second, worse bug on the same path: every failed connect attempt leaked the full TLS state (~17 KB), so repeated failures exhausted the heap until every later TLS handshake died instantly (`SSL - Bad input parameters`) — retrying forever would have been useless without also fixing this; all failure paths now tear down the TLS context completely.
- **Self-hosted Headscale with embedded DERP: the relay now actually connects.** When the device's home DERP region isn't present in the tailnet's DERPMap (typical on Headscale, which serves only its embedded region), the component dialed a hardcoded public Tailscale relay that none of the tailnet's peers use. It now picks the first usable region from the tailnet's own DERPMap and makes it home.
- **ACL revocation (and any other silent peer omission) now reaches the device** (reported in [#32](https://github.com/Csontikka/esphome-tailscale/issues/32)). Peers were only ever dropped on an explicit `PeersRemoved`, but the control plane expresses ACL revocation by simply omitting the peer from the next full netmap — so revoked peers were probed and handshaked forever, and the NVS fast-boot cache resurrected them (and even peers from a *previous control plane*) at every reboot. A full `Peers` list is now treated as authoritative: table entries absent from it are removed, and removals also drop the peer's NVS cache entry so it stays gone across reboots.

### Changed
- `DISCO decrypt failed` now names the claimed sender (peer hostname when the disco key is known, `unknown peer` + key prefix otherwise) and the path it arrived on (DERP/direct), so the failure can be attributed to a specific peer ([#31](https://github.com/Csontikka/esphome-tailscale/issues/31)).

## [0.5.4] — 2026-07-29

### Fixed
- **The device now detects and recovers from a silently dead control-plane session** ([#32](https://github.com/Csontikka/esphome-tailscale/issues/32)). The control plane's front end can keep the HTTP/2 connection perfectly healthy (our keepalive PINGs keep being answered) while the server-side map session is already gone: the admin console shows the node *offline*, netmap updates stop, and new peers can't reach the device — while `VPN Connected` stays true and existing tunnels keep working, so nothing noticed. A new stream-liveness watchdog tracks actual map-stream traffic (real `MapResponse`s and the control plane's ~60 s keepalives, not transport chatter): after 5 minutes of stream silence the component logs `Control-plane map stream silent … reconnecting` and drives the normal reconnect path (~40 s full re-register). Verified live: a simulated dead map session behind a healthy TLS front end was detected at exactly 300 s and the device recovered by itself ~20 s after the control plane returned; `VPN Connect Count` increments on each such recovery, so automations can observe it.

## [0.5.3] — 2026-07-16

### Fixed
- **Builds again on ESPHome 2026.7.** 2026.7 reworked the ESP-IDF build generation and stopped routing component options through `platformio.ini` — the mechanism the component used to wire in the vendored `microlink` library (a generated `patch_cmake.py` registered via `extra_scripts`, plus `-I` include flags) silently no longer ran, so the build failed with `fatal error: microlink.h: No such file or directory` ([#28](https://github.com/Csontikka/esphome-tailscale/issues/28)). microlink (and its nested `wireguard_lwip`) are now registered through ESPHome's official `add_idf_component()` (local `path`), which works the same on 2026.6.x and 2026.7. Verified building clean on both.

## [0.5.2] — 2026-07-16

### Fixed
- **`max_peers` above 16 silently left peers unreachable over TCP.** The YAML option accepted 1–64 and sized microlink's peer table accordingly, but the WireGuard peer table underneath was hardcoded to 16 — peers 17+ got discovery (Tailscale `ping` answered!) but never a WireGuard session, so every TCP connection to/from them timed out; which 16 peers won was MapResponse arrival-order lottery, reshuffled per boot. The WireGuard table is now sized from the same `max_peers` value (each slot costs ~0.9 KB). Found investigating [#27](https://github.com/Csontikka/esphome-tailscale/issues/27); the probable cause of [#20](https://github.com/Csontikka/esphome-tailscale/issues/20). The `Peer limit FULL` warning now reflects the real ceiling too.
- **NVS-cached peers were not registered into WireGuard at boot.** The fast-boot peer cache pre-loads peers before the WireGuard interface exists (`wg_peer_index = -1`) and nothing re-registered them afterwards — until a full netmap happened to re-deliver a peer it stayed DISCO-visible but WireGuard-dead. A reconciliation pass now registers all cached peers right after the interface comes up.
- **Headscale ≥ 0.26: all inbound TCP was dropped (v0.5.0 regression).** On the streamed-netmap path the WireGuard interface was brought up before the VPN IP was known, leaving the netif on a temporary address forever — inbound packets to the real tailnet IP were silently discarded while outbound traffic, DISCO and the control plane all kept working. Registration is now signalled only after the initial netmap is read, and the netif address self-heals every 10 s if the control plane ever re-assigns the IP.

## [0.5.1] — 2026-07-06

### Fixed
- **Compile error with the `tailscale-core` package (or any config without a `switch:`).** `tailscale.h` referenced `switch_::Switch` in the `set_debug_log_switch` setter (and `setup()` read the debug-log switch) without the `#ifdef USE_SWITCH` guard, so builds that include no switch platform at all failed with `'switch_' has not been declared` ([#26](https://github.com/Csontikka/esphome-tailscale/issues/26)). Both sites are now guarded; entity-less builds compile again.

### Documentation
- **Troubleshooting:** added the `Found multiple SNTP configurations but id is inconsistent` entry — the package ships its own SNTP (`id: tailscale_time`); extend it with `id: !extend tailscale_time` instead of declaring a second SNTP block ([#26](https://github.com/Csontikka/esphome-tailscale/issues/26)).

## [0.5.0] — 2026-07-02

### Added
- **`login_server` now accepts `https://` URLs** — Headscale (or any Tailscale-compatible coordinator) behind TLS works, including reverse-proxy setups that force HTTPS with a 308 redirect ([#23](https://github.com/Csontikka/esphome-tailscale/issues/23)). The control-plane connection (`/key` fetch, Noise upgrade, register, long-poll) runs inside an `esp_tls` session validated against the ESP-IDF public-CA certificate bundle, so Let's Encrypt and other public-CA certs work out of the box; **self-signed / private-CA certs are not supported yet**. Based on [@jonny190](https://github.com/jonny190)'s work in [#18](https://github.com/Csontikka/esphome-tailscale/pull/18), re-ported onto the current vendored microlink line with fixes (deterministic `errno` mapping for the TLS read path, TLS-buffer peek before `select()`, scheme-flag reset in URL parsing).

- **Material Design icons on every default-package entity.** Each entity in `packages/tailscale/tailscale.yaml` now ships a sensible `icon:` (e.g. `mdi:shield-check` for VPN Connected, `mdi:account-network` for Peers Online, `mdi:calendar-clock` for Node Key Expiry), so the Tailscale entities show meaningful glyphs in Home Assistant out of the box. Inspired by [@sorrypqa](https://github.com/sorrypqa)'s fork. Not a breaking change — the entity `name`/`id`/`unique_id` are unchanged, and you can still override any icon in HA per entity.

### Fixed
- **Works with the current Headscale (≥ 0.26) map protocol.** Newer Headscale answers the classic non-streaming netmap fetch with an empty body — the netmap is only delivered on the streaming long-poll. The component now detects the empty answer instantly (no 60-second stall and no misleading "check auth_key" hint) and reads the initial netmap — VPN IP, peers and the DERP map — from the stream instead of failing with `Empty MapResponse` and reconnect-looping. Verified live against Headscale 0.28. Tailscale SaaS behaviour is unchanged.
- **Custom control-plane (Headscale) support regressed in 0.3.0 — restored.** The 0.3.0 vendored-library resync silently dropped both the `login_server` URL parsing (scheme/port were handed raw to the DNS resolver and the port was hardcoded to 80 — the "DNS error" in [#23](https://github.com/Csontikka/esphome-tailscale/issues/23)) and the Noise server-key fetch (`GET /key?v=88`), without which every Headscale handshake failed against the baked-in Tailscale SaaS key. Versions 0.3.0–0.4.2 could therefore only connect to Tailscale SaaS; `host`, `host:port`, `http://…` and (new) `https://…` login servers all work again.

### Documentation
- **Troubleshooting:** added an entry explaining that PSRAM is a hard requirement and that forcing the PSRAM check off (as a few forks do by hardcoding the detected size to `0`) does **not** enable a working no-PSRAM mode — that small-buffer path was never implemented, so it only stops the device from connecting ([#9](https://github.com/Csontikka/esphome-tailscale/issues/9)).

## [0.4.2] — 2026-06-03

### Changed
- **Telemetry device id now carries a 2-character integrity check.** The on-the-wire id is 18 hex chars: the same one-way 16-hex anonymous id plus a 2-hex check (`SHA-256(salt + id)[0]`). The receiving Worker recomputes the check from the id and drops random/garbage posts — cheap anti-abuse friction, not authentication. **Backward compatible:** firmware ≤ 0.4.1 (bare 16-hex id, no check) is still accepted through **2026-08-31 UTC**; from 2026-09-01 only the 18-hex form is accepted, so update before then. The stored anonymous id is unchanged (still the 16-hex hash) — no new data is collected (`components/tailscale/telemetry.{h,cpp}`, `telemetry/worker.js`).
- **Telemetry status now logs through the standard ESPHome logger** instead of raw ESP-IDF logging (which was invisible at default log levels) — init and send results now show under the `tailscale.telemetry` tag.

### Backend (telemetry Worker — no device firmware change required)
- Replaced the per-source-IP rate limit with an **accept-always policy plus a per-device storage cap** (the most recent ~200 events per device are kept; older rows age out). A crash-looping device's boot reports — exactly the signal worth seeing — are never dropped, while no single device can grow the database unbounded.
- Added a **`device_versions` rollup** (one row per device+version with first/last-seen and a count, never pruned) so each device's version-upgrade timeline survives the per-device events cap.
- **`/v1/stats` is now behind the same HTTP Basic admin auth as `/admin`** (it was previously publicly readable).
- Worker responses now send `cache-control: no-store` so the Cloudflare edge no longer serves stale cached telemetry responses.

## [0.4.1] — 2026-06-03

### Changed
- **Telemetry admin dashboard:** the Recent activity and Top devices tables now have client-side per-column filters, click-a-header sorting, and a row-limit selector (50–1000) with a "showing X of Y" counter (`telemetry/worker.js`). Backend/admin only — **no device firmware change** from 0.4.0.

## [0.4.0] — 2026-06-03

### Added
- **Anonymous telemetry (on by default; one YAML line to opt out).** On boot, then roughly once a day, the component POSTs a small anonymous JSON event to a Cloudflare Worker over HTTPS. The entire payload: an anonymous device id (`SHA-256(WiFi MAC + salt)[0..7]`, one-way), component version, event type, chip model, uptime, boot count, reset reason, PSRAM-present flag, and tailnet-connected flag — never the MAC, SSID, IP, tailnet name, peers, or auth key. The device sends no IP; the Worker stores only coarse geo (country/region from the Cloudflare edge), never the IP. Turn it off with `disable_telemetry: true`. Implementation: `components/tailscale/telemetry.{h,cpp}`; backend: `telemetry/worker.js`. See the [Telemetry](README.md#telemetry) section.

## [0.3.0] — 2026-06-03

### Breaking
- **PSRAM is now a hard requirement.** Boards without PSRAM never actually worked — the HTTP/2 + JSON control-plane buffers are a fixed 512 KB each and cannot be allocated from internal RAM, so a no-PSRAM board never fetches the tailnet map and never connects ([#9](https://github.com/Csontikka/esphome-tailscale/issues/9)) — but earlier docs wrongly implied a small-buffer no-PSRAM fallback. If your board has no PSRAM it will not connect; the boot log now says so explicitly (`ESP_LOGE`). The large microlink update in this release also changes memory/timing behaviour, so **re-verify after updating** and pin `packages:` to a tag rather than `ref: main` if you need stability.

### Changed
- **Updated the vendored microlink library to the consolidated dev line (`058b374`).** Large upstream jump that brings the DERP / WireGuard work which previously lived only on feature branches:
  - DERP relay client split into concurrent reader + writer tasks, and the exit-node throughput collapse eliminated (TLS-write backpressure no longer forces a reconnect; `TCP_NODELAY` + frame coalescing; fixed the non-blocking-socket I/O hot-spin that starved other tasks).
  - WireGuard DERP fallback is now gated on the WG data plane (`wireguardif_peer_is_up()`) instead of the DISCO has-direct-path latch — fixes the after-roam/reboot wedge where a peer with live DISCO pongs but no completed WG handshake was never relayed.
  - control-plane + DERP sockets pinned to the upstream STA netif so they don't blackhole when an exit node flips `netif_default` to the tunnel.
  - new netcheck module (DERP-region RTT measurement) plus assorted WG/heap/stability fixes and a coord/DERP teardown use-after-free fix.
  - Validated end-to-end on ESP32-S3 (8 MB octal PSRAM) via the HA ESPHome builder: clean build, OTA, HA API handshake over Tailscale, full peer list, DERP connected, stable.
- microlink's bundled x25519 is namespaced to `ml_x25519` so it no longer clashes with wireguard_lwip's identical `x25519` in the vendored build (object-file/symbol de-duplication; no functional change).
- The "No PSRAM detected" boot log is now an honest `ESP_LOGE` stating the device will not connect without PSRAM (was a misleading "using small buffers (max ~30 peers)" warning).

### Documentation
- **PSRAM is now documented as required, not "recommended".** The previous docs claimed the component falls back to small buffers and works without PSRAM (~30 peers) — that small-buffer mode was never actually implemented: the HTTP/2 + JSON control-plane buffers are a fixed 512 KB each and cannot be allocated from internal RAM, so a no-PSRAM board fails to fetch the tailnet map and never connects (this is [#9](https://github.com/Csontikka/esphome-tailscale/issues/9)). README and the `Device Memory` "Internal RAM" description updated to state PSRAM is a hard requirement.

## [0.2.2] — 2026-06-02

### Added
- **Ethernet support.** The `tailscale:` component no longer hard-requires `wifi:` — it now depends on the generic ESPHome `network` layer, so it works on Ethernet-equipped ESP32 boards (e.g. Waveshare ESP32-S3-ETH / W5500). A `wifi:` **or** an `ethernet:` block is still required; a config with neither is rejected at validation with a clear message. Contributed by @DylanSallee ([#22](https://github.com/Csontikka/esphome-tailscale/pull/22), closes [#21](https://github.com/Csontikka/esphome-tailscale/issues/21)).

## [0.2.1] — 2026-05-19

### Added
- Stable `tailscale_*` IDs on every entity in the default `packages/tailscale/tailscale.yaml` so they can be referenced from lambdas, `on_*` triggers, and conditions inside ESPHome ([#17](https://github.com/Csontikka/esphome-tailscale/issues/17)). HA-side `entity_id`s, `unique_id`s, and the web_server URLs are unchanged (derived from each entity's `name:`, not `id:`), so this is **not** a breaking change — existing HA history and automations keep working.

### Documentation
- FAQ entry clarifying the ESP is not a subnet router / connector / TCP forwarder ([#16](https://github.com/Csontikka/esphome-tailscale/issues/16))
- Entity Reference note pointing out the `tailscale_*` IDs and how to use them in lambdas / `on_*` triggers ([#17](https://github.com/Csontikka/esphome-tailscale/issues/17))

## [0.2.0] — 2026-05-03

### Added

- **Minimal-install package variant: `tailscale-core.yaml`.** New
  alternative import file that loads the Tailscale component, its
  ESP-IDF lwIP tweaks, the NTP time source, and the logger baud rate
  — but does NOT auto-register any of the diagnostic entities
  (binary_sensor, text_sensor, sensor, switch, text, button). The
  user then declares only the entities they want. Requested in
  [#14](https://github.com/Csontikka/esphome-tailscale/issues/14) by
  @tybord, who wanted a clean device web UI focused on their own
  sensors and switches. The regular `tailscale.yaml` package still
  registers the full entity set as before — backward-compatible.

### Changed

- **Per-platform schema defaults removed (breaking for direct
  `external_components` users only).** The component's per-platform
  Python schemas (`binary_sensor.py`, `text_sensor.py`, `sensor.py`,
  `switch.py`, `text.py`, `button.py`) previously declared
  `cv.Optional("entity_name", default={"name": "..."})` for every
  Tailscale-platform entity, which silently auto-registered the
  full default entity set even when the user listed only a few.
  This blocked the per-entity opt-in that the new
  `tailscale-core.yaml` package needed. Defaults are now removed —
  every entity must be explicitly listed in the user YAML to be
  registered. **No effect on users who import `tailscale.yaml` via
  `packages:` — that package YAML still spells out every default
  entity verbatim, so behavior is unchanged.** Direct
  `external_components: source:` users who relied on the implicit
  defaults need to add the entities they want explicitly.

## [0.1.6] — 2026-04-29

### Added

- **Runtime PSRAM hint with concrete YAML config.** When the firmware
  boots and `esp_psram_get_size()` returns 0 on an ESP32-S3, it now
  emits a multi-line WARN log with a copy-pasteable `psram:` block for
  both common variants (`N8R8` / `N16R8` octal/80MHz and
  `N8R2` / `N16R2` quad/40MHz), explicitly noting that ESPHome's
  `psram:` block forces the configured mode. Users hitting the
  Dylan-style "PSRAM not detected even though it's there" case now
  get the fix from the serial log alone, without needing to read the
  Troubleshooting docs.
- **Tailscale tag now respects the debug-log level switch.**
  `esp_log_level_set("tailscale", level)` is now called alongside the
  microlink (`ml_*`) tags in `apply_debug_log()`. Previously the
  tailscale-tagged warnings (including "No PSRAM detected") were
  silently dropped because the tag stayed at the ESP-IDF default
  level. With this fix, WARN-level logs from this component
  propagate at default config and INFO when the debug switch is on.

### Documentation

- **Hardware compatibility: AI-Thinker ESP32-CAM added to verified
  boards.** Community-confirmed in
  [#15](https://github.com/Csontikka/esphome-tailscale/issues/15) by
  @gastonc on the 8 MB PSRAM revision of the AI-Thinker ESP32-CAM
  with `psram: mode: quad speed: 80MHz` (classic ESP32 has no octal
  PSRAM). Verified to run alongside the ESPHome `esp32_camera`
  component on the same device with 4 peers online over a direct
  Tailscale route — first non-S3 board with a confirmed-working
  setup, demonstrating RAM and task-scheduling headroom is sufficient
  on classic ESP32 once PSRAM is enabled.
- **Step #4 warning: don't use `web.esphome.io` for repeated flashes.**
  In response to
  [#13](https://github.com/Csontikka/esphome-tailscale/issues/13) by
  @TimDowker, the README now warns at the `use_address` pinning step
  that the browser-based ESPHome flasher erases the full flash on
  every write, which wipes the NVS partition where the Tailscale
  identity (machine_key + WireGuard keypair + disco keypair) lives.
  Each re-flash with `web.esphome.io` therefore registers as a
  brand-new node and gets a new `100.x` IP, breaking the just-pinned
  `use_address`. Recommended alternatives that preserve NVS: the
  ESPHome HA add-on, the ESPHome CLI (`esphome run`), or OTA from
  the dashboard once the first pinning has succeeded.
- **Tailnet lock: pre-signed auth key path documented as not-a-shortcut.**
  In response to
  [#12](https://github.com/Csontikka/esphome-tailscale/issues/12) by
  @TimDowker, the *Known limitations → Tailnet lock* section now
  explains why the `tailscale lock sign $AUTH_KEY` (pre-signed auth
  key) flow does not bypass the lock barrier on its own: the wrapped
  `tskey-auth-XXXXXXX--TL{...}` form carries a client-side crypto
  payload (a `SigCredential` + single-use Ed25519 private key) that
  the client must unwrap and use to Ed25519-sign its own node key
  before sending a full `NodeKeySignature` chain in `RegisterRequest`
  — the same crypto stack microlink does not implement (no Ed25519
  primitive, no NKS struct, no register-side field). Wire-format
  reference: [tailscale/tailscale#7431](https://github.com/tailscale/tailscale/pull/7431).
- **Fixed misleading advice in the PSRAM troubleshooting section.** The
  v0.1.3 entry told users "if unsure of variant, try `mode: quad
  speed: 40MHz` first because octal chips can run in quad mode at
  lower bandwidth" — that turned out to be **wrong** (verified during
  v0.1.4 testing). ESPHome's `psram:` block forces the configured
  mode and an octal chip configured for quad mode does NOT initialize
  PSRAM. Replaced with honest trial-and-error guidance: try
  `mode: octal speed: 80MHz` first (the most common variant on
  ESP32-S3 dev boards), and if PSRAM stays undetected switch to
  `mode: quad speed: 40MHz`. One of the two will work; the YAML
  block must match the chip variant exactly.

## [0.1.5] — 2026-04-26

### Reverted

- **Reverted v0.1.4's PSRAM-default-on change.** Post-publication
  testing showed that an explicit `psram: mode: quad speed: 40MHz`
  block does NOT work on octal-PSRAM hardware (`N8R8` / `N16R8`) —
  ESPHome's `psram:` component **forces the configured mode** rather
  than auto-detecting, so an octal chip configured for quad mode
  fails to initialize and `esp_psram_get_size()` returns 0
  (`Available: NO`, `Device Memory: Internal RAM`). The v0.1.4
  default would have broken the most common ESP32-S3 dev board
  (N16R8) for users who copied the example. `example.yaml` is back to
  a commented `psram:` hint that lists the matching block for each
  variant. The README "Why PSRAM?" and "Memory modes" sections are
  back to their v0.1.3 wording. The Troubleshooting entry that
  explains the per-variant `psram:` block (added in v0.1.3) remains
  the correct path: there is no universal default that works for
  both quad and octal chips.

  Lesson: ESPHome's `psram:` block is hardware-specific, not
  fallback-tolerant. Don't ship YAML defaults that lock to a single
  chip mode. **If you're already on v0.1.4 and your board worked,
  staying on v0.1.4 is fine** — this revert only matters for users
  copying the new example.

## [0.1.4] — 2026-04-26

### Changed

- **PSRAM is now enabled by default in the example YAMLs.**
  `example.yaml` and `example-dev.yaml` ship with an active `psram:`
  block instead of leaving it commented. `example.yaml` uses
  `mode: quad speed: 40MHz` — the safe combination that works on every
  ESP32-S3 PSRAM variant (Quad `N8R2`/`N16R2` chips run at native
  speed; Octal `N8R8`/`N16R8` chips run at reduced bandwidth, still
  ample for the Tailscale workload because the network is the
  bottleneck). `example-dev.yaml` uses `mode: octal speed: 80MHz` to
  match the maintainer's reference hardware. This eliminates the most
  common first-boot frustration where a PSRAM-equipped board reported
  `Device Memory: Internal RAM` because no `psram:` block was active
  and the board defaults didn't match the chip variant. Octal users
  who want maximum throughput should override to
  `mode: octal speed: 80MHz`.

### Documentation

- **README "Why PSRAM?" and "Memory modes" sections aligned with the
  new default.** Both now reflect that PSRAM mode is the path users
  land on when following the example YAML, with internal-RAM mode
  treated as an explicit opt-out for boards without PSRAM hardware
  or configurations where the user removed the `psram:` block. Cross
  link to the existing Troubleshooting entry for the
  detection-mismatch case.

## [0.1.3] — 2026-04-26

### Documentation

- **PSRAM detection troubleshooting** — Reported in
  [#9](https://github.com/Csontikka/esphome-tailscale/issues/9) by
  @Martian-Dylan3. When the user's board ships with quad PSRAM (e.g.
  `N8R2` / `N16R2`) instead of the more common octal variant
  (`N8R8` / `N16R8`), ESPHome's `psram:` component fails to initialize
  because the `esp32-s3-devkitc-1` board defaults assume octal/80MHz.
  The result is `Device Memory: Internal RAM` even though the board
  has PSRAM, the MapResponse buffers fall back to 64 KB internal-RAM
  allocations, and the VPN never connects. Documented as a
  Troubleshooting entry in the README plus a commented `psram:` hint
  in the example YAMLs, since we can't predict the user's hardware
  variant from the package side.

### Diagnostics

- **`do_fetch_peers` failure-path logging expanded.** Previously the
  outer `MapRequest failed, will retry` warning fired for any silent
  `return -1` inside `do_fetch_peers`, with no way to tell which step
  actually failed. Added WARN-level logs at the most informative exit
  points so user reports can distinguish: `noise_send` transport
  failure (with elapsed time since MapRequest start), `frame_buf` /
  `h2_recv` / `resp_buf` allocation failures (with `free_heap` and
  `largest_free_block` so the heap-fragmentation case is visible),
  and incomplete MapResponse after the recv loop exits (with iter
  count, last `noise_recv` return code, body bytes received vs
  expected, and a 32-byte hex dump of the H2 buffer to identify
  `RST_STREAM`, `GOAWAY`, etc.).

## [0.1.2] — 2026-04-24

### Documentation

- **Tailnet lock is not supported** — reported in
  [#10](https://github.com/Csontikka/esphome-tailscale/issues/10) by
  @TimDowker. Added a "Known limitations" section to the README that
  spells out the gap: the upstream microlink library this component
  wraps does not implement the client side of tailnet lock — no
  `NodeKeySignature` field in `/machine/register`, no Ed25519 verifier
  in the crypto stack, no NKS validation when parsing
  `MapResponse`. Neither the "Sign machine" admin-panel flow nor the
  pre-signed auth key flow will work for an ESP32 node joining a
  locked tailnet. Workarounds documented: disable lock if it was
  enabled exploratorily, run embedded devices on a separate unlocked
  tailnet, or track the feature upstream on the microlink repo.

### Fixed

- **`max_peers` YAML option silently capped at 16** — reported in
  [#11](https://github.com/Csontikka/esphome-tailscale/issues/11). The
  option accepted values up to 64 at codegen time, but microlink's
  `ml_peer_t peers[ML_MAX_PEERS]` array is sized at compile time from
  the `CONFIG_ML_MAX_PEERS` Kconfig symbol (default 16), and
  `microlink_init()` clamped the runtime `config.max_peers` to that
  ceiling. Result: setting `max_peers: 64` in YAML produced a firmware
  that still capped peers at 16, with no warning. The Python codegen
  now propagates `max_peers` into `sdkconfig` via
  `add_idf_sdkconfig_option("CONFIG_ML_MAX_PEERS", ...)`, so the
  compiled ceiling matches the YAML value. Verified on ESP32-S3 with
  PSRAM: `max_peers: 32` → `VPN Peers Max` sensor reports `32` and
  `VPN Peer Status` flips from `Warning` (15/16) to `OK` (15/32).

## [0.1.1] — 2026-04-21

### Added

- **Automatic CGNAT self-heal** — merged
  [#8](https://github.com/Csontikka/esphome-tailscale/pull/8) from
  @aviadra. When the device is behind carrier-grade NAT (phone
  hotspot, cellular, hotel WiFi), Tailscale's coordinator still
  advertises each peer's direct UDP endpoint but packets sent there
  are silently dropped. WireGuard's cached direct path then fails with
  `errno=113` (ESP-IDF lwIP surfaces `ERR_CONN` as errno 113, which is
  not always aliased to `EHOSTUNREACH` in newlib) until it eventually
  rotates to DERP on its own — tens of seconds to minutes of dead
  outbound traffic. `ml_tcp`'s retriable-errno set now includes literal
  113 and `ECONNABORTED`; when a connect fails with 113 and the WG
  output is not already pinned to DERP, the TCP layer flips
  `force_derp_output` on before the retry so the second attempt rides
  DERP and succeeds (~3 s total instead of tens of seconds). Home-WiFi
  paths are unaffected (first connect wins, branch never taken).

  Verified on ESP32-S3 hotspot cold boot: no `errno=113` storm, first
  outbound TCP connection lands via DERP on its first attempt.

### Changed

- **Named the WG `ERR_CONN` errno constant.** `ml_tcp.c` now defines
  `ML_ERRNO_WG_ERR_CONN` (value 113) and matches against it by name
  instead of the literal, with an inline comment explaining the
  ESP-IDF lwIP + wireguardif / newlib interaction so the magic number
  no longer needs re-deriving from commit archaeology.

### Documentation

- **HAOS Tailscale add-on userspace networking prerequisite** — merged
  [#7](https://github.com/Csontikka/esphome-tailscale/pull/7) from
  @aviadra documenting that the Tailscale add-on must be switched out
  of userspace networking mode so other add-ons (ESPHome etc.) can
  reach tailnet peers. Includes a Quick Start callout, a Step 6 note
  about updating the ESPHome integration host address after switching
  from LAN IP to tailnet IP, and a Troubleshooting entry. Closes
  [#6](https://github.com/Csontikka/esphome-tailscale/issues/6).
- **Userspace networking follow-up** — added a disambiguation note
  between the new Troubleshooting entry and the existing "Userspace
  WireGuard" section (which is about the ESP's microlink stack, not
  the HA add-on checkbox), plus a short trade-off note on what is
  actually given up by disabling userspace mode on HAOS.
- **Mobile hotspots and CGNAT** — new README subsection under "Direct
  connections versus DERP relays" explaining the automatic
  `errno=113` self-heal: no configuration needed, ~3 s to first
  useful connection on hotspots, home WiFi unaffected.

## [0.1.0] — 2026-04-13

### Added

- **Runtime auth key override** — new `VPN Auth Key Override` text entity
  (password mode) lets you change the Tailscale auth key from HA without
  reflashing. Empty submit reverts to the YAML default. Key is persisted
  in NVS across reboots. New `VPN Auth Key Source` text sensor shows
  `Default (YAML)` or `Override (YYYY-MM-DD HH:MM)` with the timestamp.
- **VPN Auto-Rollback binary sensor** — shows whether turning off VPN would
  trigger the 60 s dead-man's-switch rollback (i.e. HA is connected via
  Tailscale).
- **Registration failure detection** — if the device fails to reach
  `CONNECTED` within 60 seconds of starting, the setup hint sensor shows
  an auth-source-aware message: either "Check your YAML auth key" or
  "Check your Override auth key" depending on which key is active.
- **Node key expiry date in setup hint** — when node key expiry is enabled,
  the hint now shows the actual deadline date (e.g. "Disable node key
  expiry … before: 2026-10-08 14:30") instead of a generic warning.
- **Headscale FAQ** — three new FAQ entries: self-hosted setup,
  Headscale key expiry differences, switching between control planes.
- **Consistent "Unknown" sensor states** — when VPN is disconnected, all
  dynamic text sensors, numeric sensors, HA route/IP sensors, and the key
  expiry warning binary sensor now show HA-native "Unknown" instead of blank
  or stale values. Static config values (Control Plane, Login Server, Peers
  Max) and lifetime counters (Connect Count) remain visible.
- **VPN switch OFF/ON reliability** — fixed use-after-free in microlink's
  zombie coord task that caused VPN to auto-reconnect ~18 s after switch OFF.
  Stop/destroy now runs on a background FreeRTOS task to avoid blocking
  loopTask and triggering WDT. Added atomic pointer guard (`s_active_ml`)
  in callbacks and sequencing gate (`s_stop_in_progress`) to prevent
  resource contention during OFF/ON cycles.
- **Pre-publish sensor clearing** — when HA is connected via Tailscale and
  VPN is turned off, sensor clear values are published before the tunnel
  dies (while API is still alive), so HA sees the state change.
- **HA API sensors accuracy** — HA API Connected, Connection Route, and
  Connection IP now correctly reflect real-time API state during VPN
  shutdown (detect Tailscale route and show disconnected).
### Removed

- **`example-dev-tailscale.yaml`** and **`example-dev-headscale.yaml`** —
  consolidated into `example-dev.yaml` (use the commented `login_server`
  line to switch between Tailscale SaaS and Headscale).

### Fixed

- **Debug log switch not restoring after reboot** — the VPN Debug Log
  switch state was correctly restored by ESPHome, but
  `TailscaleComponent::setup()` unconditionally reset the log level to
  OFF (priority 200 runs after the switch's priority 600 restore).
  Now reads the switch's already-restored state at setup time.
- **Microlink logs missing in package builds** — ESPHome defaults
  `CONFIG_LOG_MAXIMUM_LEVEL` to ERROR, which compiles out all ESP_LOGI/ESP_LOGW
  at the preprocessor level. The component now sets
  `CONFIG_LOG_MAXIMUM_LEVEL_INFO` automatically so the debug log switch works
  in all builds (including HA dashboard package installs), not just dev builds.
- **State-aware VPN Setup Hint** — when disconnected, the setup hint sensor now
  shows the current microlink state (Connecting, Registering, Reconnecting,
  Error) instead of a generic "Waiting for VPN..." message, giving users
  actionable feedback when auth_key is wrong or network is unreachable.
- **Reboot crash** — `microlink_stop()` is now skipped during
  `safe_reboot()`. Previously the stop path's FreeRTOS cleanup could
  race with the reboot sequence, triggering an idle-task WDT reset
  instead of a clean restart.
- **HA API Connection IP dedup** — when multiple HA API clients connect
  simultaneously, the sensor now shows only the unique IPs instead of
  duplicated entries.
- **Static sensors blank on boot** — `Peers Max`, `Memory Mode`,
  `Control Plane`, `Login Server`, and `Auth Key Source` are now
  published during `setup()` even when VPN is disconnected, so they
  never show as "Unknown" after a fresh boot.
- **Periodic sensor refresh when VPN disconnected** — a 10 s fallback
  publish cycle keeps static and cleared sensors up-to-date during
  extended disconnected periods.
- **Stop task timeout** — the background FreeRTOS stop task now has a
  timeout and rate-limited cleanup logging instead of potentially
  hanging indefinitely.
- **Node key expiry warning stuck Unknown** — after a reconnect,
  `invalidate_state()` cleared the `has_state` flag but kept the old
  boolean value. If the new value matched the pre-invalidation value,
  the publish was silently skipped. All four binary sensors now check
  `!has_state() || state != new_value` to guarantee re-publish.
- **Auth key empty submit** — submitting an empty value in the
  `VPN Auth Key Override` text entity now correctly reverts to the
  YAML default. Previously HA skipped the `control()` call because
  the published state was already empty; the entity now publishes
  `"********"` when a custom key is active.
- **VPN Uptime log spam** — publish frequency reduced from every 5 s
  to a delta threshold: 5 s for the first 5 minutes (responsive
  during startup), then 60 s thereafter.
- **VPN Auto-Rollback false positive on Local** — the rollback was
  incorrectly arming when HA was connected via LAN. Now only arms
  when `detect_ha_route_()` reports a Tailscale route.

### Changed

- **VPN Connect Count** — renamed from "VPN Connections" for clarity.
- **VPN Debug Log switch** — runtime-togglable switch (persisted across
  reboots via NVS) replaces the old `debug_log` YAML option. When OFF
  (default), all microlink INFO logs are suppressed to WARN for a quiet
  serial console; when ON, full diagnostic output is restored. Requires
  `CONFIG_LOG_TAG_LEVEL_IMPL_LINKED_LIST` sdkconfig (auto-set by the
  component).
- **WireGuard printf noise eliminated** — converted raw `printf("[WG_...")`
  calls in the WireGuard lwIP layer to `WG_DEBUG()` macro, which compiles
  to a no-op when `WG_DEBUG_LOGGING=0` (default).
- **Setup Hint URLs** — the VPN Setup Hint sensor now includes clickable
  GitHub README links: key expiry warning points to `#disable-key-expiry`,
  wifi use_address hint points to `#wifi-use-address`. Key expiry warning
  takes priority over the use_address hint.
- **Package YAML updated** — added all missing entities (HA API Connected,
  VPN Auto-Rollback, VPN Hostname, HA API Connection IP, VPN Control Plane,
  VPN Login Server, VPN Network, VPN Connect Count, VPN Debug Log switch)
  and fixed stale key names (`tailscale_enabled` → `vpn_enabled`,
  `tailscale_hostname` → `vpn_hostname`, `tailnet_name` → `network_name`).
- **Key Expiry → Node Key Expiry** — the `key_expiry` text sensor and
  `key_expiry_warning` binary sensor default names now include "Node" to
  clearly distinguish the per-device node key lifecycle from the one-time
  auth key. Entity IDs are unchanged.
- **Auth key entity naming** — the text input entity is now called
  `VPN Auth Key Override` (was `VPN Auth Key`) and its status sensor is
  `VPN Auth Key Source` (was `VPN Auth Key Status`). Override status
  shows `Override (YYYY-MM-DD HH:MM)` instead of `Custom (...)`.
- **Auth-source-aware failure hints** — the 60 s connection-failure
  hint now tells you which key to check (YAML default vs runtime
  override) and resets the reconnect phase so the next attempt starts
  clean.
- **Improved hint wording** — node key expiry hint shows the actual
  deadline date; wifi `use_address` hint uses clearer conditional
  phrasing ("If ESPHome is offline from builder…").
- **Package `refresh: 0s`** — the external_components block in the
  package YAML now bypasses GitHub's 24 h cache by default.
- **Scrubbed personal infrastructure details** — removed real LAN IP,
  Proxmox container reference, and local filesystem path from
  example-dev.yaml, CHANGELOG, and scripts.

- **Tailscale VPN on ESP32** as a drop-in ESPHome external component. The
  device joins your tailnet as a real Tailscale node — no subnet router,
  reverse proxy, or middleman. Built on the
  [microlink](https://github.com/CamM2325/microlink) protocol implementation.
- **Home Assistant entity surface** exposing the live state of the tunnel:
  - **Binary sensors:** `connected`, `key_expiry_warning`
  - **Text sensors:** `ip_address`, `hostname`, `memory_mode`, `setup_status`,
    `peer_status`, `magicdns`, `tailnet_name`, `key_expiry`,
    `ha_connection_route`, `ha_connection_ip`
  - **Numeric sensors:** `peers_online`, `peers_direct`, `peers_derp`,
    `peers_max`, `uptime`
  - **Buttons:** `reconnect` (multi-phase rebind → full restart → safe reboot)
  - **Switches:** `tailscale_enabled` (with 60 s dead-man's-switch rollback
    that restores the previous state if Home Assistant can no longer reach
    the device after the change)
- **Runtime PSRAM detection** — large buffers are enabled automatically when
  PSRAM is present, falling back to small buffers (~30 peers) otherwise.
- **Automatic `wifi: use_address` handling** — the component detects whether
  the configured address matches the actual Tailscale VPN IP at runtime and
  logs a hint if they diverge, so you don't have to hardcode it on first boot.
- **HA API connection route detection** — walks lwIP's TCP pcb table to show
  whether Home Assistant is reaching the device via LAN or via Tailscale, and
  exposes the HA-side IP as a separate sensor.
- **Reconnect state machine** with three escalating phases (rebind, full
  microlink restart, safe reboot) triggered by the `reconnect` button or
  automatic state transitions.
- **Peer capacity warnings** — periodic log lines warn when online peers
  approach or exceed `max_peers`.
- **Periodic diagnostic log summary** every 10 minutes: connection state,
  peer counts by type (direct vs DERP), heap, PSRAM, uptime.
- **SNTP time sync** included in the package so key-expiry timestamps render
  correctly in Home Assistant.
- **Headscale support via `login_server`** — the YAML option points the
  node at a custom control plane (Headscale, or any other Tailscale-
  compatible coordinator) instead of Tailscale SaaS. Empty keeps the
  default. The value may be a bare hostname, an IP, `host:port`, or a
  full `http://host[:port]` URL; `https://` is rejected. The setter
  reaches microlink via a new public `ctrl_host` field on
  `microlink_config_t` (vendored microlink fork change); config-
  supplied values take priority over the NVS-persisted override
  microlink already supported. Authentication, node registration, and
  the streaming MapResponse long-poll against a Headscale 0.23.0 instance
  are verified end-to-end (see *Confirmed working* below). Tailscale
  SaaS remains the default.
- **`contrib/headscale-test/`** — docker-compose harness, minimal
  `config.yaml`, and step-by-step README for standing up a local
  Headscale instance against which the component's auth and register
  flow can be reproduced end-to-end. Not shipped via `packages:`.
- **Packages-based distribution** — end users can drop a one-line
  `packages:` import into their YAML (see `example.yaml`) instead of hand-
  wiring every entity.
- **`example.yaml`** — end-user reference config using the GitHub package.
- **`example-dev.yaml`** — self-contained development config that points at
  the local component checkout and inlines all entity definitions, for
  contributors iterating on the component itself.
- **Comprehensive README** with quick-start, entity reference, configuration
  table, hardware requirements, troubleshooting, how-it-works, credits,
  and a dedicated *Deployment Notes* section covering real-world lessons:
  subnet routers vs userspace WireGuard, auth-key vs node-key expiry, NAT
  traversal realities, the ESPHome package cache footgun, and hardware
  expectations.
- **Screenshots** throughout the README: Home Assistant dashboard, device
  page, auth-key dialog, key-expiry states, web flasher.
- **`SECURITY.md`** describing the vulnerability reporting process.
- **`LICENSE`** (MIT) with proper attribution for microlink, WireGuard,
  Tailscale, and X25519.
- **GitHub Actions workflows:**
  - `validate.yml` — ESPHome config validation on every push and PR.
  - `check-microlink-update.yml` — alerts when the vendored microlink copy
    falls behind its upstream release.
  - `codeql.yml` — GitHub CodeQL static analysis for the Python codegen layer.
- **Dependabot** configuration for automated dependency updates.

### Changed

- **⚠ Breaking — removed the `update_interval` config option.** The
  component is now fully event-driven: sensors publish only when the
  underlying state actually changes, driven by microlink callbacks,
  reconnect transitions, and switch changes. If you had `update_interval:`
  set under `tailscale:`, delete that line — it is now a schema error.
  Diagnostic log cadence (10 min) is now independent of any polling
  interval.
- **⚠ Breaking — auth-key sensors renamed to `key_*`.** The entities
  previously named `auth_key_*` now live under `key_*` (e.g.,
  `key_expiry`, `key_expiry_warning`). This matches the underlying
  Tailscale concept: what the sensor exposes is the *node key* lifecycle,
  not the original auth key. If you had automations referencing
  `sensor.*_auth_key_*`, update them to `sensor.*_key_*`.
- **⚠ Breaking — `Tailscale Peers Total` sensor removed.** It was
  redundant with `Tailscale Peers Online`. Remove any automations that
  referenced it.
- **⚠ Breaking — `Tailscale DERP` switch removed.** Toggling DERP at
  runtime never worked reliably and added confusing state. The reboot
  button added in the same commit provides a cleaner recovery path.
- The default **node-key lifetime is now 180 days** (previously 90 days)
  to match Tailscale's own default.
- **Event-driven sensor publishing** replaced the earlier 30 s polled
  force-publish behaviour. Prior iterations used polling to keep the
  web-server SSE stream alive, but the underlying state-change paths now
  cover every case, and the polling path was pure noise.
- **Thread safety reworked** for the microlink ↔ ESPHome boundary:
  shared state uses `std::atomic`, and all lwIP netif operations are
  wrapped in `LOCK_TCPIP_CORE`.
- `Setup Status` sensor renamed to `Setup Hint` to better reflect its
  purpose (a hint about how to configure `wifi: use_address`).
- The component now uses the
  [Csontikka/microlink](https://github.com/Csontikka/microlink) fork as
  its tracked upstream, vendored as a direct copy into the repo rather
  than a git submodule.
- `example.yaml` now pulls the component + entities via `packages:`
  from GitHub so the build output exactly matches what end users get.
- README badge renames, screenshots refreshed, key-expiry documentation
  rewritten to clarify the relationship between auth keys and node keys.
- Hardware guidance generalised from "ESP32-S3 only" to "ESP32 with a
  currently-tested-on-S3 note," with an explicit acknowledgment that
  only ESP32-S3 + PSRAM has been verified end-to-end.

### Fixed

- **`web_server` + microlink ringbuf assert resolved.** Enabling
  ESPHome's `web_server:` block would reliably crash the device at
  ~50 s uptime with
  `assert failed: prvSendItemDoneNoSplit ringbuf.c:367
  ((pxCurHeader->uxItemFlags & rbITEM_WRITTEN) == 0)`, hit from
  `xRingbufferSendComplete` → `TaskLogBuffer::send_message_thread_safe`
  → `Logger::log_vprintf_non_main_thread_` → `esp_log_va` on the
  `ml_derp_tx_task` path. Root cause: ESPHome's non-main-thread log
  buffer (TaskLogBuffer) races between microlink's high-rate
  `esp_log` calls from `ml_derp_tx_task` / `ml_wg_mgr` and the
  `/events` SSE subscriber that `web_server` adds to the log
  consumer list, corrupting the ringbuf item header. Workaround in
  `example-dev.yaml`: `logger: task_log_buffer_size: 0` disables
  TaskLogBuffer entirely so `esp_log` routes straight to UART. The
  trade-off is that non-main-thread logs no longer reach the HA API
  `/events` stream or the web_server `/events` stream — UART
  (921 600 baud) remains the source of truth for microlink diagnostics.
  Verified 372 s clean with full WireGuard traffic + `web_server: port: 80`
  + 37 tailnet peers. The underlying TaskLogBuffer ringbuf race is an
  ESPHome-core issue and deserves an upstream report separately.
- **~40 s boot-time crash storm resolved.** Under stock settings the
  device would reliably reboot between ~35-45 s uptime with one of
  three symptoms: `task_wdt: loopTask (CPU 1)` watchdog reset,
  `sys_mutex_unlock: failed to give the mutex sys_arch.c:79` from the
  Logger → API log-forward path, or
  `assert failed: lwip_netconn_do_writemore api_msg.c:1738 (offset <
  len)` from `sent_tcp` on the tcpip_thread. Root cause: ESPHome's
  logger calls `uart_write_bytes` on the ESP-IDF UART driver, which
  is installed with `tx_buffer_size=0` and therefore blocks the
  calling task on the hardware-FIFO semaphore whenever the FIFO is
  full. At the default 115 200 baud (~11.5 KB/s) the microlink
  INFO-level log bursts around peer setup / initial MapResponse
  saturate the FIFO, `loopTask` stalls inside `uart_write_bytes`
  for multiple seconds, and the watchdog fires. With
  `LWIP_TCPIP_CORE_LOCKING=y` the stalled `loopTask` was also
  holding the lwIP core lock during the stall, which in turn
  exposed a latent race between `lwip_netconn_do_write`'s
  partial-write UNLOCK/sem_wait/LOCK dance (api_msg.c:1913-1919)
  and the `sent_tcp` callback re-entering `do_writemore` on
  tcpip_thread — the `api_msg.c:1738` assert and the stray mutex
  give failures. The fix has four parts, all in `example-dev.yaml`
  (and any user YAML targeting the same profile) plus one
  microlink change:
  - `logger: baud_rate: 921600` — eight times the throughput of
    the 115 200 default so `uart_write_bytes` drains the FIFO fast
    enough to never block under realistic log volume.
  - `sdkconfig_options: CONFIG_LWIP_TCPIP_CORE_LOCKING: n` — switch
    lwIP from core-locking to the mbox-based api message path so
    the partial-write race window cannot re-appear even if
    `loopTask` stalls briefly for any reason.
  - `sdkconfig_options: CONFIG_LWIP_TCPIP_TASK_STACK_SIZE: "6144"`
    — raise tcpip_thread's stack above the ESP-IDF default 3 072
    so API log-streaming and WireGuard callbacks have headroom
    and cannot silently corrupt adjacent heap objects.
  - `ml_udp.c:201`: `ml_udp_rx` priority lowered from
    `configMAX_PRIORITIES - 2` (23 on a stock build) to `5`. At
    priority 23 pinned to CPU 1 the task could preempt ESPHome's
    priority-1 `loopTask` on the same core; at priority 5 it
    sits in the same tier as other microlink worker tasks and
    can no longer starve the main loop. Not strictly required
    after the baud-rate fix but removes an entire future
    starvation class.
  Verification: 179 s continuous INFO-level stability run against
  the Tailscale SaaS control plane (`controlplane.tailscale.com`)
  with full microlink WireGuard traffic — zero reboots, zero
  asserts, zero `task_wdt` hits. The fix is on the logger UART
  path so it is control-plane-independent; a Headscale endurance
  re-run under the same profile is pending.
- **Headscale initial peer fetch works against non-streaming `serve()`.**
  Headscale v0.28's non-streaming `serve()` path does not write a
  `MapResponse` body for `OmitPeers=false`, so the old two-phase
  `MapRequest` flow (a `Stream=false` peer fetch on stream 3 followed
  by a `Stream=true` long-poll on stream 5) silently hung on stream 3
  and never populated peers. `do_fetch_peers` now sends a single
  `Stream=true` `MapRequest` on stream 5 and reads the initial
  `MapResponse` as the first length-prefixed chunk of the long-poll
  body. The parser was rewritten to use the deterministic 4-byte
  little-endian length prefix instead of the old "scan the first few
  bytes for `{`" heuristic, and to track `h2_parsed` incrementally
  so each Noise frame is parsed once. `do_start_long_poll` is gone —
  the single long-poll is the same connection the initial fetch used.
- **Bulk peer ingest no longer starves IDLE.** On first `MapResponse`
  with ~14 peers, `process_peer_updates` used to drain the entire
  queue in a tight loop. Each `ML_PEER_ADD` does a synchronous NVS
  flash write (~200 ms with NVS cache disabled) plus WireGuard peer
  setup plus a NaCl `box_beforenm` x25519 scalar-mult, so draining
  14 peers back-to-back blocked the `ml_wg_mgr` task for ~3 s and
  tripped `task_wdt` against the IDLE task on its core. Fix: the
  dispatcher now processes **at most one `ML_PEER_ADD` per call**
  and returns so the outer loop's `vTaskDelay(10)` yields. Cheap
  ops (`REMOVE`, `UPDATE_ENDPOINT`) still drain fully per tick.
- **`ml_wg_mgr` moved to CPU 0.** Previously pinned to CPU 1, which
  is also where ESPHome's `loopTask` runs. The WireGuard handshake
  init path calls `x25519` scalar-mult twice (~500 ms each on refc),
  and peer init calls it once more; concentrating all of that on
  CPU 1 starved `loopTask` long enough to trip `task_wdt` on the
  initial MapResponse burst. Moving `ml_wg_mgr` to CPU 0 leaves
  `loopTask` alone on CPU 1.
- **DISCO ping/pong encryption cost reduced ~500 ms → sub-ms.**
  `add_peer` now precomputes the per-peer NaCl `box_beforenm`
  shared secret once at peer-add time and caches it on the peer
  struct. Subsequent `disco_build_ping`, `disco_build_pong`,
  `disco_send_call_me_maybe`, and `process_disco_packet` use
  `box_afternm`/`box_open_afternm`, skipping the x25519 scalar
  multiply on every DISCO packet. Large tailnets that used to
  stutter during periodic DISCO pings now run smoothly.
- **lwIP thread safety** — replaced `ip_input` with `tcpip_input` in the
  WireGuard data path and added `LOCK_TCPIP_CORE` around netif
  operations, eliminating a class of crashes under traffic.
- **Reply routing** — peer reply traffic now tracks per-peer source IPs
  instead of relying on a single `last_rx` fallback, which broke when
  multiple peers were talking to the device simultaneously.
- **`wifi: use_address` injection** — now emitted via `RawExpression`
  C++ code so the ESPHome codegen can safely override the WiFi
  component's configured address at the right point in the init order.
- **`web_server` SSE crashes** — publish sensors only on value change,
  raised `LWIP_MAX_SOCKETS` to 24 to avoid httpd accept errors under the
  additional SSE load.
- **Peers Max sensor** now uses `PEER_SCHEMA` with `accuracy_decimals=0`
  so Home Assistant renders it as an integer count.
- **DERP/Enable switches** — full microlink restart on toggle, switch UI
  rollback if the change fails, HA-API auto-confirm after 30 s if the
  device remained reachable.
- **HA route byte order** — corrected a little-endian / big-endian mixup
  in the HA connection detection logic.
- **Setup Status / Setup Hint** — compares the configured IP with the
  actual VPN IP, not a stale copy.
- **Node-key expiry detection** — values below a sane epoch baseline
  (`2020-01-01 UTC`) are treated as "expiry disabled" (the Tailscale
  control plane sends Go's zero time when an admin disables expiry for
  a node). The `key_expiry` text sensor renders as empty in that state
  so Home Assistant shows "unknown," which is the correct state for a
  timestamp that does not exist. Both "Unknown + OK" and "valid
  timestamp + Warning" are explicitly documented as correct pairs.
- **Auth key no longer logged in plaintext.** Previously the full
  Tailscale auth key was emitted at INFO level inside
  `start_microlink_()`, which meant it landed in the serial console,
  the HA log stream, and any remote log collector the user had wired
  up. The log line now masks the key to its first 12 characters plus
  ellipsis, which is enough to distinguish `tskey-auth-` from
  `tskey-client-` and similar variants during debugging without
  exposing the secret portion.
- **Headscale Noise handshake** — microlink now fetches the server's
  Noise static public key from the Tailscale-compatible `/key?v=88`
  HTTP endpoint at setup time and passes it into `ml_noise_init` as
  the remote static key, replacing the previous behavior of always
  using Tailscale SaaS's hardcoded pubkey. Applies only when
  `login_server` is set; the SaaS path is unchanged. Implemented in
  `microlink/components/microlink/src/ml_coord.c` as a new
  `fetch_server_pubkey()` helper that parses the JSON response,
  extracts the `publicKey` field, strips the `mkey:` prefix, and
  hex-decodes the 32 bytes into a per-instance buffer on
  `microlink_t`.
- **`login_server` URL parsing.** The microlink control-plane host is
  now parsed into host + port + HTTP-Host-header components instead
  of being passed verbatim. Accepts bare hostname, `host:port`,
  `http://host`, and `http://host:port`; the HTTP/1.1 `Host:` header
  and HTTP/2 `:authority` pseudo-header are constructed correctly
  (bare host for port 80, `host:port` otherwise). `https://` is
  rejected because TLS is not implemented in this path. Previously
  the TCP path was hardcoded to port 80 and `ctrl_host` was copied
  raw into the HTTP Host header, which Headscale rejected as
  `400 Bad Request: malformed Host header` for any URL-form value.

### Removed

- **`update_interval` config option** — replaced by the fully
  event-driven publish path (see the Breaking entry above).
- **`Tailscale Peers Total` sensor** — redundant with `Peers Online`.
- **`Tailscale DERP` switch** — runtime toggling was unreliable.
- **Dead `enable_stun` / `enable_disco` knobs** — microlink runs both
  unconditionally and has no way to disable them; the options never
  actually did anything.
- **`tailscale_ip` explicit config parameter** — replaced by runtime
  detection that reads the VPN IP directly from microlink and compares
  it against the WiFi component's `use_address`.
- **Stale "Headscale is not supported" disclaimers** throughout the
  README have been removed in favor of the new Headscale section
  that describes the verified end-to-end auth, register, and
  streaming long-poll paths.
- **SonarCloud integration** — workflow file, `sonar-project.properties`,
  README badges, and the `SONAR_TOKEN` repo secret. Replaced by GitHub's
  native CodeQL static analysis.
- **Stale scaffolding files** from early development: `.gitmodules`,
  `include_fix`, broken symlinks, leftover packages directory.
- **Real Tailscale IPs and tailnet names** scrubbed from tracked files,
  comments, and screenshots (git history was rewritten once to remove
  an earlier leak).

### Security

- **Tailscale auth key is no longer logged in plaintext** on boot
  (`tailscale.cpp:45-47` in earlier revisions). See the Fixed section
  for the full explanation of the fix. This is the reason the v0.1.0
  release is now safe to cut — the prior behavior was a real
  secret-leak path into every log surface the ESPHome runtime
  touches.
- Added `SECURITY.md` describing the vulnerability reporting channel.
- CodeQL static analysis now runs on every push via `.github/workflows/codeql.yml`.
- The CI `validate.yml` workflow now also runs a full `esphome compile`
  of `example.yaml` on every push and pull request, catching C++-level
  breakage in the component or the vendored microlink before it lands
  on `main` and reaches users via `packages: ref: main`. Prior CI only
  ran `esphome config`, which validated YAML schema but never invoked
  the toolchain.
- Git history was rewritten (and force-pushed once, with branch
  protection temporarily relaxed for that single push) to remove a
  previously committed tailnet name and an unmasked device-page
  screenshot. No secrets were in the leaked content, but the cleanup was
  done to keep the public repo free of personal identifiers.

### Known limitations

These are not bugs — they are the current boundaries of what has been
verified. Treat them as the honest answer to "can I rely on this for X?"

- **Only ESP32-S3 with PSRAM is verified end-to-end.** Other ESP32
  variants (classic ESP32, C3, C6, P4) may work via microlink, but are
  not tested by this project. If you try it on a different chip, please
  open an issue with your results.
- **Node-key auto-renewal at 180 days is not yet verified.** The
  component exposes the current expiry timestamp via the `key_expiry`
  sensor and warns via `key_expiry_warning`, but whether microlink
  renews the node key without a device reboot has not been confirmed in
  a long-running deployment. Plan to reflash / reboot the device at
  least once every 180 days until this is verified.
- **Subnet routes and exit-node functionality** are intentionally
  out of scope for this release. The ESP is a *node* on your tailnet,
  not a gateway.
- **No automated tests** beyond the ESPHome config validation CI. The
  component has been tested manually and in a live deployment.

### Confirmed working

- **OTA updates over the Tailscale IP** — flashing the device via its
  `100.x.x.x` tailnet address (while the LAN path is unavailable) has
  been verified end-to-end.
- **Headscale authentication, registration, and streaming long-poll.**
  Against a local Headscale 0.23.0 instance (see `contrib/headscale-test/`),
  the device completes the Noise IK handshake,
  registers via `/machine/register`, and the streaming `/machine/map`
  long-poll on HTTP/2 stream 5 stays open and delivers delta
  `MapResponse` chunks on every periodic endpoint update. Verified with
  both bare-IP (`login_server: "192.168.1.42"`) and URL
  (`login_server: "http://192.168.1.42:80"`) forms. `headscale nodes list`
  shows the node present with IP `100.64.0.1` and online.

---

<!-- Link references for the Keep a Changelog tooling -->
[Unreleased]: https://github.com/Csontikka/esphome-tailscale/commits/main
