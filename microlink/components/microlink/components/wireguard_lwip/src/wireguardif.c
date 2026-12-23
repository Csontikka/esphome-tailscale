/*
 * Copyright (c) 2021 Daniel Hope (www.floorsense.nz)
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *  list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice, this
 *  list of conditions and the following disclaimer in the documentation and/or
 *  other materials provided with the distribution.
 *
 * 3. Neither the name of "Floorsense Ltd", "Agile Workspace Ltd" nor the names of
 *  its contributors may be used to endorse or promote products derived from this
 *   software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * Author: Daniel Hope <daniel.hope@smartalock.com>
 */

#include "wireguardif.h"
#include "esp_timer.h"
#include "esp_idf_version.h"

#include <string.h>
#include <stdlib.h>

#include "lwip/netif.h"
#include "lwip/ip.h"
#include "lwip/udp.h"
#include "lwip/mem.h"
#include "lwip/sys.h"
#include "lwip/timeouts.h"
#include "lwip/tcpip.h"

#include "wireguard.h"
#include "crypto.h"
#include "lwip_compat.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

// Where the WireGuard device behind a netif is kept.
//
// ESP-IDF's esp_netif registers a global lwIP callback that runs for every
// netif. Unless bridge or PPP support is on, it takes a non-NULL netif->state
// for its own esp_netif_t. ESP-IDF 6.1 also acts on link and status changes
// there, so with the device in netif->state, bringing this netif up faults or
// writes into the device (espressif/esp-idf#19263). With a client data slot
// (CONFIG_LWIP_NUM_NETIF_CLIENT_DATA >= 1) the device lives there and
// netif->state stays NULL, which esp_netif skips.
#define WG_NETIF_CLIENT_DATA (CONFIG_LWIP_NUM_NETIF_CLIENT_DATA > 0)

#if !WG_NETIF_CLIENT_DATA && !LWIP_ESP_NETIF_DATA && ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(6, 1, 0)
#error "ESP-IDF 6.1 and later need CONFIG_LWIP_NUM_NETIF_CLIENT_DATA=1 (or higher) for the WireGuard netif"
#endif

#if WG_NETIF_CLIENT_DATA
#define WG_CLIENT_ID_NONE 0xFF
// Allocated once, on the TCPIP thread, by the first wireguardif_init()
static u8_t s_wg_client_id = WG_CLIENT_ID_NONE;
#endif

struct wireguard_device *wireguardif_device(const struct netif *netif) {
#if WG_NETIF_CLIENT_DATA
	if (s_wg_client_id == WG_CLIENT_ID_NONE) {
		return NULL;
	}
	return (struct wireguard_device *)netif_get_client_data(netif, s_wg_client_id);
#else
	return (struct wireguard_device *)netif->state;
#endif
}

static void wireguardif_set_device(struct netif *netif, struct wireguard_device *device) {
#if WG_NETIF_CLIENT_DATA
	if (s_wg_client_id == WG_CLIENT_ID_NONE) {
		s_wg_client_id = netif_alloc_client_data_id();
	}
	netif_set_client_data(netif, s_wg_client_id, device);
#else
	netif->state = device;
#endif
}

// Serialises the send counter + encryption in wireguardif_output_to_peer()
// (see there). Static so that it exists before the first netif is created.
static SemaphoreHandle_t wg_tx_lock;
static StaticSemaphore_t wg_tx_lock_buf;

/* TX cost counters: microseconds (esp_timer, core-independent; the two senders
 * are the TCPIP thread and the WireGuard manager task, not always on one core)
 * from the output pbuf's allocation to its release (build, encrypt, hand-over
 * to the socket layer), and the packets counted. Read/reset: wireguardif_tx_profile(). */
static volatile uint32_t s_wg_tx_prof_pkts;
static volatile uint64_t s_wg_tx_prof_us;

void wireguardif_tx_profile(uint32_t *pkts, uint64_t *us, bool reset) {
	if (pkts) *pkts = __atomic_load_n(&s_wg_tx_prof_pkts, __ATOMIC_RELAXED);
	if (us) *us = __atomic_load_n(&s_wg_tx_prof_us, __ATOMIC_RELAXED);
	if (reset) {
		__atomic_store_n(&s_wg_tx_prof_pkts, 0, __ATOMIC_RELAXED);
		__atomic_store_n(&s_wg_tx_prof_us, 0, __ATOMIC_RELAXED);
	}
}

#include <stdio.h>
#include <stdbool.h>

static const char *TAG = "wg";

// Per-packet verbose debug (data path, ~140 pps) - disable for production.
// Set to 0 to disable verbose WireGuard debug output. The low-frequency
// control/handshake-path diagnostics below are emitted via ESP_LOGW instead
// of raw printf so the SD flight-recorder (esp_log_set_vprintf hook) captures
// them; raw printf is NOT captured. Failures are WARN, routine events INFO
// (the component builds with CONFIG_LOG_MAXIMUM_LEVEL_INFO). Keep this 0: those WG_DEBUG markers sit on
// the per-packet data path and would flood both serial and the SD card.
#define WG_DEBUG_LOGGING 0

#if WG_DEBUG_LOGGING
#define WG_DEBUG(...) do { printf(__VA_ARGS__); fflush(stdout); } while(0)
#else
#define WG_DEBUG(...) do {} while(0)
#endif

/* Handshake-attempt trace. The per-attempt control logs ([WG_PERIODIC] retry,
 * [WG_OUT_OK] handshake-init egress, [WG_TX] init-sent, [WG_REKEY]) fire once
 * per handshake retry AND, for [WG_REKEY], once per *data packet* while a
 * keypair is stuck expired — i.e. a flood for offline DERP peers / stuck
 * rekeys. Gate them behind this flag (default OFF) so they don't fill the SD
 * recorder; flip to 1 to debug the handshake/DERP send path again. The rare,
 * high-value logs stay unconditional: failures (WG_OUT_FAIL, failed WG_RX
 * checks, WG_REHANDSHAKE, force_derp) at WARN; the routine handshake, session
 * and keypair-lifetime events at INFO, which the debug-log switch silences
 * when it is OFF (it sets the 'wg' tag to WARN, #73). */
#define WG_HS_TRACE 0
#if WG_HS_TRACE
#define WG_HSLOG(...) ESP_LOGW(TAG, __VA_ARGS__)
#else
#define WG_HSLOG(...) do {} while(0)
#endif

#define WIREGUARDIF_TIMER_MSECS 400

// Forward declaration for timer cancellation in wireguardif_shutdown
static void wireguardif_tmr(void *arg);

// Flag to disable internal UDP socket binding (for magicsock mode)
static bool g_disable_socket_bind = false;

void wireguardif_disable_socket_bind(void) {
	g_disable_socket_bind = true;
}

// netif_set_link_up()/netif_set_link_down() are core lwIP netif state and must
// only run on tcpip_thread (CONFIG_LWIP_CHECK_THREAD_SAFETY asserts otherwise).
// The handshake and timer paths below run on the task that feeds
// wireguardif_network_rx() / wireguardif_periodic() - the WireGuard manager
// task, or tcpip_thread itself on the zero-copy receive path - so dispatch
// through tcpip_callback() (fire-and-forget: nothing here waits for the flag).
// The flag is checked first so the per-packet call site costs one read once
// the link is up; a stale read only costs one redundant, still correct,
// dispatch. (Upstream microlink PR #28.)
static void netif_set_link_up_in_tcpip(void *arg) {
	netif_set_link_up((struct netif *)arg);
}
static void wireguardif_mark_link_up(struct netif *netif) {
	if (netif->flags & NETIF_FLAG_LINK_UP) {
		return;
	}
	tcpip_callback(netif_set_link_up_in_tcpip, netif);
}
static void netif_set_link_down_in_tcpip(void *arg) {
	netif_set_link_down((struct netif *)arg);
}
static void wireguardif_mark_link_down(struct netif *netif) {
	if (!(netif->flags & NETIF_FLAG_LINK_UP)) {
		return;
	}
	tcpip_callback(netif_set_link_down_in_tcpip, netif);
}

bool wireguardif_is_wireguard_packet(const uint8_t *data, size_t len) {
	if (len < 4) return false;
	// WireGuard message types are 1-4 in the first 32-bit LE word
	uint32_t type = data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24);
	return (type >= 1 && type <= 4);
}


// Only ever called for a packet that has just authenticated (initiation,
// response, cookie reply, transport data), so it is also where a working direct
// path is proven: stamp last_rx_direct here, never for DERP-relayed packets.
static void update_peer_addr(struct wireguard_peer *peer, const ip_addr_t *addr, u16_t port) {
	// Don't overwrite a valid endpoint with 0.0.0.0 (DERP-injected packets have no real source)
	// This bug was causing DERP routing to break after receiving the first packet
	if (ip_addr_isany(addr)) {
		WG_DEBUG("[WG] update_peer_addr: skipping DERP (0.0.0.0)\n");
		return;  // Skip updating endpoint for DERP packets
	}
	WG_DEBUG("[WG] update_peer_addr: %s:%u\n", ipaddr_ntoa(addr), port);
	peer->ip = *addr;
	peer->port = port;
	peer->last_rx_direct = wireguard_sys_now();
}

/* Count contiguous high bits in an IPv4 mask (host order). */
static int mask_prefix_len(uint32_t mask_hbo) {
	int n = 0;
	uint32_t m = mask_hbo;
	while (m & 0x80000000UL) { n++; m <<= 1; }
	return n;
}

static struct wireguard_peer *peer_lookup_by_allowed_ip(struct wireguard_device *device, const ip_addr_t *ipaddr) {
	/* Longest-prefix match across every peer's allowed_source_ips.
	 *
	 * Without this, an exit-node peer with 0.0.0.0/0 swallows ALL CGNAT
	 * destinations and prevents direct tailnet peer reachability while
	 * exit-node mode is on. Tailscale's wgcfg layer does the same LPM.
	 *
	 * Tie-break: among equally-specific matches prefer one with a valid
	 * keypair (can actually send encrypted data right now). */
	struct wireguard_peer *best = NULL;
	int best_prefix = -1;
	bool best_has_keypair = false;
	int x, y;
	for (x = 0; x < WIREGUARD_MAX_PEERS; x++) {
		struct wireguard_peer *tmp = &device->peers[x];
		if (!tmp->valid) continue;
		for (y = 0; y < WIREGUARD_MAX_SRC_IPS; y++) {
			struct wireguard_allowed_ip *aip = &tmp->allowed_source_ips[y];
			if (!aip->valid) continue;
			if (!IP_ADDR_NETCMP_COMPAT(ipaddr, &aip->ip, &aip->mask)) continue;

#if LWIP_IPV4
			uint32_t mask_hbo = lwip_ntohl(ip4_addr_get_u32(ip_2_ip4(&aip->mask)));
#else
			uint32_t mask_hbo = 0;
#endif
			int plen = mask_prefix_len(mask_hbo);
			bool has_kp = (tmp->curr_keypair.valid || tmp->prev_keypair.valid);

			if (plen > best_prefix ||
			    (plen == best_prefix && has_kp && !best_has_keypair)) {
				best = tmp;
				best_prefix = plen;
				best_has_keypair = has_kp;
			}
		}
	}
	return best;
}

static bool wireguardif_can_send_initiation(struct wireguard_peer *peer) {
	return ((peer->last_initiation_tx == 0) || (wireguard_expired(peer->last_initiation_tx, REKEY_TIMEOUT)));
}

static err_t wireguardif_peer_output(struct netif *netif, struct pbuf *q, struct wireguard_peer *peer) {
	struct wireguard_device *device = wireguardif_device(netif);

	WG_DEBUG("[WG_OUT] peer_output: endpoint=%s:%u, tot_len=%u\n",
	       ip_addr_isany(&peer->ip) ? "0.0.0.0" : ipaddr_ntoa(&peer->ip), peer->port, (unsigned)q->tot_len);

	/* Control-packet detector for the SD-captured routing trace below.
	 * WG message type byte 0: 1=init, 2=response, 3=cookie, 4=data. We only
	 * log the rare control packets (handshake/cookie) so the per-packet data
	 * path (type 4, ~140 pps) stays silent — no flood, negligible overhead. */
	uint8_t wg_mt = (q && q->tot_len >= 1) ? pbuf_get_at(q, 0) : 0;
	bool wg_ctrl = (wg_mt == 1 || wg_mt == 2 || wg_mt == 3);
	u16_t q_len = q ? q->tot_len : 0;   /* for the logs below: the copy-free send moves q's payload/len */

	const char *path = "direct-udp";
	err_t result;

	/* Throughput-fix (2026-05-24): per-packet linearise buffer goes to
	 * SPIRAM, not internal DRAM. The DERP/magicsock callbacks need a
	 * contiguous byte array but lwIP's mem_malloc() always lands in
	 * internal heap. Under sustained ~140 pps to a single peer, the
	 * 1312-byte alloc/free churn drives internal heap fragmentation;
	 * with WG + TCP buffers + DNS-relay + httpd already on internal
	 * DRAM, the alloc fails (ERR_MEM, errno=-1) and the packet drops.
	 * SPIRAM has 8 MB headroom; per-packet latency is ~10 us extra,
	 * negligible vs the rest of the WG path. */
	/* #48: a board without PSRAM has no SPIRAM heap at all and used to get
	 * ERR_MEM on every packet, handshake included - it takes the default
	 * heap instead. A PSRAM board keeps SPIRAM-only, exactly as before
	 * (no silent spill into internal DRAM when SPIRAM is exhausted). */
	static int8_t wg_out_no_spiram = -1;
	if (wg_out_no_spiram < 0) wg_out_no_spiram = (heap_caps_get_total_size(MALLOC_CAP_SPIRAM) == 0) ? 1 : 0;
	#define WG_OUT_ALLOC(sz)  heap_caps_malloc((sz), wg_out_no_spiram ? MALLOC_CAP_DEFAULT : (MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT))
	#define WG_OUT_FREE(p)    heap_caps_free(p)

	// Check if peer has a direct endpoint (non-zero IP and port)
	// If not, use DERP relay callback if available.
	// force_derp_output: cellular mode — always route through DERP.
	if (ip_addr_isany(&peer->ip) || peer->port == 0 || device->force_derp_output) {
		path = device->force_derp_output ? "DERP-forced" : "DERP";
		WG_DEBUG("[WG_OUT] No direct endpoint or force_derp, checking DERP\n");

		if (device->derp_output_fn) {
			// Linearize pbuf chain into contiguous buffer for DERP callback
			uint8_t *data = (uint8_t *)WG_OUT_ALLOC(q->tot_len);
			if (data) {
				pbuf_copy_partial(q, data, q->tot_len, 0);
				result = device->derp_output_fn(peer->public_key, data, q->tot_len, device->derp_output_ctx);
				WG_OUT_FREE(data);
				goto done;
			}
			WG_DEBUG("[WG_OUT] DERP heap_caps_malloc(SPIRAM) failed!\n");
			result = ERR_MEM;
			goto done;
		}
		// No DERP callback and no direct endpoint - can't send
		WG_DEBUG("[WG_OUT] No DERP callback, returning ERR_RTE\n");
		result = ERR_RTE;
		goto done;
	}

	// In magicsock mode, use external UDP output callback
	if (device->udp_output_fn) {
		path = "magicsock";
		WG_DEBUG("[WG_OUT] Using magicsock callback\n");

		/* Copy-free path: a contiguous pbuf (transport data built in place in a
		 * hook-allocated pbuf, or a handshake/cookie PBUF_RAM) is sent as it is.
		 * udp_sendto prepends its headers into the PBUF_TRANSPORT headroom and
		 * leaves payload/len pointing at them, so q is only freed after this. */
		if (device->udp_pbuf_output_fn && q->len == q->tot_len) {
			uint32_t dest_ip = ip4_addr_get_u32(ip_2_ip4(&peer->ip));
			result = device->udp_pbuf_output_fn(dest_ip, peer->port, q, device->tx_pbuf_ctx);
			goto done;
		}

		// Linearize pbuf chain and send via callback
		uint8_t *data = (uint8_t *)WG_OUT_ALLOC(q->tot_len);
		if (data) {
			WG_DEBUG("[WG_OUT] alloc OK, copying pbuf\n");
			pbuf_copy_partial(q, data, q->tot_len, 0);
			// Convert lwIP IP address to network byte order uint32_t
			uint32_t dest_ip = ip4_addr_get_u32(ip_2_ip4(&peer->ip));
			WG_DEBUG("[WG_OUT] Calling udp_output_fn, dest_ip=0x%08lx port=%u len=%u\n",
			       (unsigned long)dest_ip, peer->port, (unsigned)q->tot_len);

			result = device->udp_output_fn(dest_ip, peer->port, data, q->tot_len, device->udp_output_ctx);
			WG_DEBUG("[WG_OUT] udp_output_fn returned %d\n", result);
			WG_OUT_FREE(data);
			goto done;
		}
		WG_DEBUG("[WG_OUT] heap_caps_malloc(SPIRAM) FAILED for magicsock!\n");
		result = ERR_MEM;
		goto done;
	}

	#undef WG_OUT_ALLOC
	#undef WG_OUT_FREE

	WG_DEBUG("[WG_OUT] Using direct udp_sendto\n");

	// Send to last known port, not the connect port
	//TODO: Support DSCP and ECN - lwip requires this set on PCB globally, not per packet
	result = udp_sendto(device->udp_pcb, q, &peer->ip, peer->port);

done:
	/* Throughput-collapse diag: log every send failure with path + endpoint.
	 * Data-path successes stay quiet to avoid log flood; control packets
	 * (handshake/cookie) always log their routing decision so the SD recorder
	 * shows which branch a DERP-only peer takes + whether the DERP cb exists. */
	if (result != ERR_OK) {
		/* One line per 10 s, with the number of failures it stands for. A send
		 * that fails because the WiFi TX queue is full fails for every packet of
		 * the burst: a line per packet (hundreds per second, from the TCPIP
		 * thread) starved the main loop into the task watchdog on a single-core
		 * chip. Only this thread sends, so plain statics are enough. */
		static uint32_t fail_log_ms = 0;
		static uint32_t fail_suppressed = 0;
		uint32_t now_ms = sys_now();
		if (fail_log_ms == 0 || (uint32_t)(now_ms - fail_log_ms) >= 10000) {
			ESP_LOGW(TAG, "[WG_OUT_FAIL] peer=%02x%02x%02x%02x mt=%u path=%s ep=%s:%u "
			       "len=%u derp_fn=%d force_derp=%d err=%d (%lu more send failures in the last 10 s)",
			       peer->public_key[0], peer->public_key[1],
			       peer->public_key[2], peer->public_key[3],
			       wg_mt, path,
			       ip_addr_isany(&peer->ip) ? "0.0.0.0" : ipaddr_ntoa(&peer->ip),
			       peer->port, (unsigned)q_len,
			       device->derp_output_fn ? 1 : 0, device->force_derp_output, (int)result,
			       (unsigned long)fail_suppressed);
			fail_log_ms = now_ms ? now_ms : 1;
			fail_suppressed = 0;
		} else {
			fail_suppressed++;
		}
	} else if (wg_ctrl) {
		WG_HSLOG("[WG_OUT_OK] peer=%02x%02x%02x%02x mt=%u path=%s ep=%s:%u "
		       "len=%u derp_fn=%d force_derp=%d",
		       peer->public_key[0], peer->public_key[1],
		       peer->public_key[2], peer->public_key[3],
		       wg_mt, path,
		       ip_addr_isany(&peer->ip) ? "0.0.0.0" : ipaddr_ntoa(&peer->ip),
		       peer->port, (unsigned)q_len,
		       device->derp_output_fn ? 1 : 0, device->force_derp_output);
	}
	return result;
}

static err_t wireguardif_device_output(struct wireguard_device *device, struct pbuf *q, const ip_addr_t *ipaddr, u16_t port) {
	// In magicsock mode, use external UDP output callback
	if (device->udp_output_fn) {
		uint8_t *data = (uint8_t *)mem_malloc(q->tot_len);
		if (data) {
			pbuf_copy_partial(q, data, q->tot_len, 0);
			uint32_t dest_ip = ip4_addr_get_u32(ip_2_ip4(ipaddr));
			err_t result = device->udp_output_fn(dest_ip, port, data, q->tot_len, device->udp_output_ctx);
			mem_free(data);
			return result;
		}
		return ERR_MEM;
	}
	return udp_sendto(device->udp_pcb, q, ipaddr, port);
}

static err_t wireguardif_output_to_peer(struct netif *netif, struct pbuf *q, const ip4_addr_t *ipaddr, struct wireguard_peer *peer) {
	// The LWIP IP layer wants to send an IP packet out over the interface - we need to encrypt and send it to the peer
	struct message_transport_data *hdr;
	struct pbuf *pbuf;
	err_t result;
	size_t unpadded_len;
	size_t padded_len;
	size_t header_len = 16;
	uint8_t *dst;
	uint32_t now;
	struct wireguard_keypair *keypair = &peer->curr_keypair;

	// Note: We may not be able to use the current keypair if we haven't received data, may need to resort to using previous keypair
	if (keypair->valid && (!keypair->initiator) && (keypair->last_rx == 0)) {
		keypair = &peer->prev_keypair;
	}

	// DEBUG: Log keypair state for TX
	WG_DEBUG("[WG_TX_DEBUG] curr_keypair: valid=%d, initiator=%d, last_rx=%lu\n",
	       peer->curr_keypair.valid, peer->curr_keypair.initiator,
	       (unsigned long)peer->curr_keypair.last_rx);
	WG_DEBUG("[WG_TX_DEBUG] prev_keypair: valid=%d, initiator=%d, last_rx=%lu\n",
	       peer->prev_keypair.valid, peer->prev_keypair.initiator,
	       (unsigned long)peer->prev_keypair.last_rx);
	WG_DEBUG("[WG_TX_DEBUG] using keypair: valid=%d, initiator=%d, last_rx=%lu\n",
	       keypair->valid, keypair->initiator, (unsigned long)keypair->last_rx);


	if (keypair->valid && (keypair->initiator || keypair->last_rx != 0)) {
		// More debug: check expiry
		uint32_t now_ms = wireguard_sys_now();
		uint32_t age_ms = now_ms - keypair->keypair_millis;
		bool expired = wireguard_expired(keypair->keypair_millis, REJECT_AFTER_TIME);
		WG_DEBUG("[WG_TX_DEBUG] keypair_millis=%lu, now=%lu, age_ms=%lu, expired=%d, counter=%lu\n",
		       (unsigned long)keypair->keypair_millis, (unsigned long)now_ms,
		       (unsigned long)age_ms, expired, (unsigned long)keypair->sending_counter);

		if (
				!expired &&
				(keypair->sending_counter < REJECT_AFTER_MESSAGES)
		) {

			// Calculate the outgoing packet size - round up to next 16 bytes, add 16 bytes for header
			if (q) {
				// This is actual transport data
				unpadded_len = q->tot_len;
			} else {
				// This is a keep-alive
				unpadded_len = 0;
			}
			padded_len = (unpadded_len + 15) & 0xFFFFFFF0; // Round up to next 16 byte boundary
			int64_t prof_t0 = esp_timer_get_time();

			// The buffer needs to be allocated from "transport" pool to leave room for LwIP generated IP headers
			// The IP packet consists of 16 byte header (struct message_transport_data), data padded upto 16 byte boundary + encrypted auth tag (16 bytes)
			// With the copy-free hook the pbuf is the one that goes out on the wire (payload in SPIRAM on
			// the ESP32 build): built and encrypted in place, no linearise + re-copy afterwards.
			u16_t out_len = (u16_t)(header_len + padded_len + WIREGUARD_AUTHTAG_LEN);
			struct wireguard_device *tx_dev = wireguardif_device(netif);
			if (tx_dev->tx_pbuf_alloc_fn && tx_dev->udp_pbuf_output_fn) {
				pbuf = tx_dev->tx_pbuf_alloc_fn(out_len, tx_dev->tx_pbuf_ctx);
			} else {
				pbuf = pbuf_alloc(PBUF_TRANSPORT, out_len, PBUF_RAM);
			}
			if (pbuf) {
				// Note: allocating pbuf from RAM above guarantees that the pbuf is in one section and not chained
				// - i.e payload points to the contiguous memory region
				memset(pbuf->payload, 0, pbuf->tot_len);

				hdr = (struct message_transport_data *)pbuf->payload;

				hdr->type = MESSAGE_TRANSPORT_DATA;
				hdr->receiver = keypair->remote_index;
				// Alignment required... pbuf_alloc has probably aligned data, but want to be sure
				// Several tasks send through here (tcpip_thread for application
				// traffic, the WireGuard manager task for keepalives): without a
				// lock two packets can take the same counter, which is nonce
				// reuse under ChaCha20-Poly1305. Held until the packet is
				// encrypted and the counter advanced. (TimelyToga/microlink fork.)
				xSemaphoreTake(wg_tx_lock, portMAX_DELAY);
				U64TO8_LITTLE(hdr->counter, keypair->sending_counter);

				// Copy the encrypted (padded) data to the output packet - chacha20poly1305_encrypt() can encrypt data in-place which avoids call to mem_malloc
				dst = &hdr->enc_packet[0];
				if ((padded_len > 0) && q) {
					// Note: before copying make sure we have inserted the IP header checksum
					// The IP header checksum (and other checksums in the IP packet - e.g. ICMP) need to be calculated by LWIP before calling
					// The Wireguard interface always needs checksums to be generated in software but the base netif may have some checksums generated by hardware

					// Copy pbuf to memory - handles case where pbuf is chained
					pbuf_copy_partial(q, dst, unpadded_len, 0);
				}

				// Then encrypt
				wireguard_encrypt_packet(dst, dst, padded_len, keypair);
				xSemaphoreGive(wg_tx_lock);

				WG_DEBUG("[WG_TX] Sending encrypted DATA packet: %u bytes, remote_idx=%lu\n",
				       (unsigned)pbuf->tot_len, (unsigned long)hdr->receiver);
			
				result = wireguardif_peer_output(netif, pbuf, peer);
				WG_DEBUG("[WG_TX] peer_output result=%d\n", result);
			

				if (result == ERR_OK) {
					now = wireguard_sys_now();
					peer->last_tx = now;
					keypair->last_tx = now;
					if (q && peer->last_data_tx == 0) peer->last_data_tx = now;   /* keepalives (q == NULL) never arm it */
				}

				pbuf_free(pbuf);
				__atomic_fetch_add(&s_wg_tx_prof_us, (uint64_t)(esp_timer_get_time() - prof_t0), __ATOMIC_RELAXED);
				__atomic_fetch_add(&s_wg_tx_prof_pkts, 1, __ATOMIC_RELAXED);

				// Check to see if we should rekey
				if (keypair->sending_counter >= REKEY_AFTER_MESSAGES) {
					peer->send_handshake = true;
					WG_HSLOG("[WG_REKEY] peer=%02x%02x%02x%02x reason=counter "
					       "counter=%lu ep=%s:%u",
					       peer->public_key[0], peer->public_key[1],
					       peer->public_key[2], peer->public_key[3],
					       (unsigned long)keypair->sending_counter,
					       ip_addr_isany(&peer->ip) ? "DERP" : ipaddr_ntoa(&peer->ip),
					       peer->port);
				} else if (keypair->initiator && wireguard_expired(keypair->keypair_millis, REKEY_AFTER_TIME)) {
					peer->send_handshake = true;
					WG_HSLOG("[WG_REKEY] peer=%02x%02x%02x%02x reason=initiator-timer "
					       "age_ms=%lu counter=%lu ep=%s:%u",
					       peer->public_key[0], peer->public_key[1],
					       peer->public_key[2], peer->public_key[3],
					       (unsigned long)(wireguard_sys_now() - keypair->keypair_millis),
					       (unsigned long)keypair->sending_counter,
					       ip_addr_isany(&peer->ip) ? "DERP" : ipaddr_ntoa(&peer->ip),
					       peer->port);
				}

			} else {
				// Failed to allocate memory
				result = ERR_MEM;
			}
		} else {
			// key has expired...
			keypair_destroy(keypair);
			result = ERR_CONN;
		}
	} else {
		// No valid keys — trigger lazy handshake init for this peer.
		// Outgoing traffic with no keypair is the wireguard-go SendStagedPackets
		// trigger: arm `peer->active` so the periodic timer (5s-gated via
		// should_send_initiation) starts sending handshake initiations.
		// If we previously gave up after MAX_HANDSHAKE_ATTEMPTS, re-arm so
		// new traffic gets another 18 attempts. Does NOT touch peer->ip —
		// the configured endpoint / DERP path stays intact for active sessions.
		if (!peer->active || peer->handshake_attempts >= MAX_HANDSHAKE_ATTEMPTS) {
			peer->active = true;
			peer->handshake_attempts = 0;
			peer->last_initiation_tx = 0;  // bypass 5s gate for first attempt
		}
		result = ERR_CONN;
	}
	return result;
}

// This is used as the output function for the Wireguard netif
// The ipaddr here is the one inside the VPN which we use to lookup the correct peer/endpoint
static err_t wireguardif_output(struct netif *netif, struct pbuf *q, const ip4_addr_t *ipaddr) {
	struct wireguard_device *device = wireguardif_device(netif);
	// Send to peer that matches dest IP
	// Convert ip4_addr_t to ip_addr_t for lookup
	ip_addr_t addr;
	ip_addr_copy_from_ip4(addr, *ipaddr);

	WG_DEBUG("[WG_OUTPUT] Looking up peer for dest %s\n", ipaddr_ntoa(&addr));


	struct wireguard_peer *peer = peer_lookup_by_allowed_ip(device, &addr);
	if (peer) {
		WG_DEBUG("[WG_OUTPUT] Found peer, peer_index=%d, valid=%d\n",
		       (int)(peer - device->peers), peer->valid);
	
		return wireguardif_output_to_peer(netif, q, ipaddr, peer);
	} else {
		WG_DEBUG("[WG_OUTPUT] NO PEER FOUND for %s! Dumping all peers:\n", ipaddr_ntoa(&addr));
		for (int i = 0; i < WIREGUARD_MAX_PEERS; i++) {
			struct wireguard_peer *p = &device->peers[i];
			if (p->valid) {
				WG_DEBUG("  peer[%d]: valid=%d, curr_keypair.valid=%d, last_rx=%lu\n",
				       i, p->valid, p->curr_keypair.valid, (unsigned long)p->curr_keypair.last_rx);
				for (int j = 0; j < WIREGUARD_MAX_SRC_IPS; j++) {
					if (p->allowed_source_ips[j].valid) {
						WG_DEBUG("    allowed[%d]: %s/%s\n", j,
						       ipaddr_ntoa(&p->allowed_source_ips[j].ip),
						       ipaddr_ntoa(&p->allowed_source_ips[j].mask));
					}
				}
			}
		}
	
		return ERR_RTE;
	}
}

static void wireguardif_send_keepalive(struct wireguard_device *device, struct wireguard_peer *peer) {
	// Send a NULL packet as a keep-alive
	wireguardif_output_to_peer(device->netif, NULL, NULL, peer);
}

static void wireguardif_process_response_message(struct wireguard_device *device, struct wireguard_peer *peer, struct message_handshake_response *response, const ip_addr_t *addr, u16_t port) {
	WG_DEBUG("[WG] Processing handshake response from %s:%u\n",
		ip_addr_isany(addr) ? "DERP" : ipaddr_ntoa(addr), port);

	if (wireguard_process_handshake_response(device, peer, response) && wireguard_start_session(peer, true)) {
		// Packet is good — identify the peer
		uint8_t wg_idx = wireguard_peer_index(device, peer);
		ESP_LOGI(TAG, "[WG] *** HANDSHAKE COMPLETE! wg_idx=%u key=%02x%02x%02x%02x "
		       "from=%s:%u ***",
		       wg_idx,
		       peer->public_key[0], peer->public_key[1],
		       peer->public_key[2], peer->public_key[3],
		       ip_addr_isany(addr) ? "DERP" : ipaddr_ntoa(addr), port);
		// Update the peer location
		update_peer_addr(peer, addr, port);

		peer->handshake_attempts = 0;  // session up, reset retry counter
		peer->last_data_tx = 0;        // heard from the peer
		ESP_LOGI(TAG, "[WG] Session started, sending keepalive to %s:%u",
		       ip_addr_isany(&peer->ip) ? "DERP" : ipaddr_ntoa(&peer->ip), peer->port);
		wireguardif_send_keepalive(device, peer);

		// Set the IF-UP flag on netif
		wireguardif_mark_link_up(device->netif);
		ESP_LOGI(TAG, "[WG] *** WIREGUARD SESSION ESTABLISHED wg_idx=%u ***", wg_idx);
	} else {
		// Packet bad
		ESP_LOGW(TAG, "[WG] Handshake response INVALID (crypto failed)");
	}
}

static bool peer_add_ip(struct wireguard_peer *peer, ip_addr_t ip, ip_addr_t mask) {
	bool result = false;
	struct wireguard_allowed_ip *allowed;
	int x;
	// Look for existing match first
	for (x=0; x < WIREGUARD_MAX_SRC_IPS; x++) {
		allowed = &peer->allowed_source_ips[x];
		if ((allowed->valid) && ip_addr_cmp(&allowed->ip, &ip) && ip_addr_cmp(&allowed->mask, &mask)) {
			result = true;
			break;
		}
	}
	if (!result) {
		// Look for a free slot
		for (x=0; x < WIREGUARD_MAX_SRC_IPS; x++) {
			allowed = &peer->allowed_source_ips[x];
			if (!allowed->valid) {
				allowed->valid = true;
				allowed->ip = ip;
				allowed->mask = mask;
				result = true;
				break;
			}
		}
	}
	return result;
}

static void wireguardif_process_data_message(struct wireguard_device *device, struct wireguard_peer *peer, struct message_transport_data *data_hdr, size_t data_len, const ip_addr_t *addr, u16_t port) {
	struct wireguard_keypair *keypair;
	uint64_t nonce;
	uint8_t *src;
	size_t src_len;
	struct pbuf *pbuf;
	struct ip_hdr *iphdr;
	ip_addr_t dest;
	bool dest_ok = false;
	int x;
	uint32_t now;
	uint16_t header_len = 0xFFFF;
	uint32_t idx = data_hdr->receiver;

	keypair = get_peer_keypair_for_idx(peer, idx);

	if (keypair) {
		if (
				(keypair->receiving_valid) &&
				!wireguard_expired(keypair->keypair_millis, REJECT_AFTER_TIME)
				/* our own sending counter says nothing about what we may still receive */
		) {

			nonce = U8TO64_LITTLE(data_hdr->counter);
			src = &data_hdr->enc_packet[0];
			src_len = data_len;

			// We don't know the unpadded size until we have decrypted the packet and validated/inspected the IP header
			pbuf = pbuf_alloc(PBUF_TRANSPORT, src_len - WIREGUARD_AUTHTAG_LEN, PBUF_RAM);
			if (pbuf) {
				// Decrypt the packet
				memset(pbuf->payload, 0, pbuf->tot_len);
				bool decrypt_ok = wireguard_decrypt_packet(pbuf->payload, src, src_len, nonce, keypair);
				WG_DEBUG("[WG_DECRYPT] result=%d, src_len=%u, nonce=%llu\n",
				       decrypt_ok, (unsigned)src_len, (unsigned long long)nonce);
				if (decrypt_ok) {

					// 3. Since the packet has authenticated correctly, the source IP of the outer UDP/IP packet is used to update the endpoint for peer TrMv...WXX0.
					// Update the peer location
					update_peer_addr(peer, addr, port);

					now = wireguard_sys_now();
					keypair->last_rx = now;
					peer->last_rx = now;
					peer->last_data_tx = 0;   /* heard from the peer */

					// Might need to shuffle next key --> current keypair
					keypair = keypair_update(peer, keypair);

					// Check to see if we should rekey
					if (keypair->initiator && wireguard_expired(keypair->keypair_millis, REJECT_AFTER_TIME - peer->keepalive_interval - REKEY_TIMEOUT)) {
						peer->send_handshake = true;
					}

					// Make sure that link is reported as up
					wireguardif_mark_link_up(device->netif);

					if (pbuf->tot_len > 0) {
						//4a. Once the packet payload is decrypted, the interface has a plaintext packet. If this is not an IP packet, it is dropped.
						iphdr = (struct ip_hdr *)pbuf->payload;
						// Replay was checked inside wireguard_decrypt_packet; require a complete header before reading it
						if (pbuf->tot_len >= sizeof(struct ip_hdr)) {

							// 4b. Otherwise, WireGuard checks to see if the source IP address of the plaintext inner-packet routes correspondingly in the cryptokey routing table
							// Also check packet length!
#if LWIP_IPV4
							if (IPH_V(iphdr) == 4) {
								// Check SOURCE IP (where packet came from) against peer's allowed IPs
								// This is cryptokey routing: verify the inner packet source matches
								// what this peer is allowed to send as.
								ip_addr_t src_ip;
								ip_addr_copy_from_ip4(src_ip, iphdr->src);
								ip_addr_copy_from_ip4(dest, iphdr->dest);
								WG_DEBUG("[WG_RX_IP] IPv4 src=%d.%d.%d.%d dest=%d.%d.%d.%d, tot_len=%u\n",
								       ip4_addr1_16(ip_2_ip4(&src_ip)),
								       ip4_addr2_16(ip_2_ip4(&src_ip)),
								       ip4_addr3_16(ip_2_ip4(&src_ip)),
								       ip4_addr4_16(ip_2_ip4(&src_ip)),
								       ip4_addr1_16(ip_2_ip4(&dest)),
								       ip4_addr2_16(ip_2_ip4(&dest)),
								       ip4_addr3_16(ip_2_ip4(&dest)),
								       ip4_addr4_16(ip_2_ip4(&dest)),
								       (unsigned)pbuf->tot_len);
								// Check if SOURCE IP matches this peer's allowed IPs
								for (x=0; x < WIREGUARD_MAX_SRC_IPS; x++) {
									if (peer->allowed_source_ips[x].valid) {
										if (IP_ADDR_NETCMP_COMPAT(&src_ip, &peer->allowed_source_ips[x].ip, &peer->allowed_source_ips[x].mask)) {
											dest_ok = true;
											header_len = PP_NTOHS(IPH_LEN(iphdr));
											WG_DEBUG("[WG_RX_IP] Allowed by rule %d (src matches), header_len=%u\n", x, (unsigned)header_len);
											break;
										}
									}
								}
								if (!dest_ok) {
									WG_DEBUG("[WG_RX_IP] DROPPED: src IP not in peer's allowed_source_ips\n");
								}
							}
#endif /* LWIP_IPV4 */
#if LWIP_IPV6
							if (IPH_V(iphdr) == 6) {
								// TODO: IPV6 support for route filtering
								header_len = PP_NTOHS(IPH_LEN(iphdr));
								dest_ok = true;
							}
#endif /* LWIP_IPV6 */
							if (header_len <= pbuf->tot_len) {

								// 5. If the plaintext packet has not been dropped, it is inserted into the receive queue of the wg0 interface.
								if (dest_ok) {
									// Throughput-regression fix (2026-05-24): tcpip_input()
									// queues to the TCPIP thread (queue alloc + context
									// switch + sem post per packet), which on the WG RX
									// hot path caps throughput around ~30 pps and was
									// the reason post-migration throughput collapsed to
									// 10-20 KB/s versus the pre-migration 1+ Mbps. The
									// OLD repo's wireguardif.c (verified at 1 Mbps) used
									// netif->input directly here. The NULL-deref under
									// Pi-ping load is a separate ICMP issue; if it
									// re-surfaces we'll guard ip_data.current_ip4_header
									// inside icmp_input, not at this layer.
									WG_DEBUG("[WG_RX_IP] Direct input %u bytes\n", (unsigned)pbuf->tot_len);
									if (device->netif->input(pbuf, device->netif) == ERR_OK) {
										pbuf = NULL;
									} else {
										WG_DEBUG("[WG_RX_IP] DROPPED: input failed\n");
									}
								} else {
									WG_DEBUG("[WG_RX_IP] DROPPED: dest_ok=false\n");
								}
							} else {
								// IP header is corrupt or lied about packet size
								WG_DEBUG("[WG_RX_IP] DROPPED: header_len=%u > tot_len=%u\n",
								       (unsigned)header_len, (unsigned)pbuf->tot_len);
							}
						} else {
							// The decrypted packet is too short for an IP header
						}
					} else {
						// This was a keep-alive packet
					}
				}

				if (pbuf) {
					pbuf_free(pbuf);
				}
			}


		} else {
			//After Reject-After-Messages transport data messages or after the current secure session is Reject- After-Time seconds old,
			// whichever comes first, WireGuard will refuse to send or receive any more transport data messages using the current secure session,
			// until a new secure session is created through the 1-RTT handshake
			keypair_destroy(keypair);
		}

	} else {
		// Could not locate valid keypair for remote index
	}
}

static struct pbuf *wireguardif_initiate_handshake(struct wireguard_device *device, struct wireguard_peer *peer, struct message_handshake_initiation *msg, err_t *error) {
	struct pbuf *pbuf = NULL;
	err_t err = ERR_OK;
	if (wireguard_create_handshake_initiation(device, peer, msg)) {
		// Send this packet out!
		pbuf = pbuf_alloc(PBUF_TRANSPORT, sizeof(struct message_handshake_initiation), PBUF_RAM);
		if (pbuf) {
			err = pbuf_take(pbuf, msg, sizeof(struct message_handshake_initiation));
			if (err == ERR_OK) {
				// OK!
			} else {
				pbuf_free(pbuf);
				pbuf = NULL;
			}
		} else {
			err = ERR_MEM;
		}
	} else {
		err = ERR_ARG;
	}
	if (error) {
		*error = err;
	}
	return pbuf;
}

static void wireguardif_send_handshake_response(struct wireguard_device *device, struct wireguard_peer *peer) {
	struct message_handshake_response packet;
	struct pbuf *pbuf = NULL;
	err_t err = ERR_OK;

	if (wireguard_create_handshake_response(device, peer, &packet)) {

		if (!wireguard_start_session(peer, false)) return;
		peer->handshake_attempts = 0;  // session up, reset retry counter
		peer->last_data_tx = 0;        // heard from the peer

		// Send this packet out!
		pbuf = pbuf_alloc(PBUF_TRANSPORT, sizeof(struct message_handshake_response), PBUF_RAM);
		if (pbuf) {
			err = pbuf_take(pbuf, &packet, sizeof(struct message_handshake_response));
			if (err == ERR_OK) {
				// OK!
				wireguardif_peer_output(device->netif, pbuf, peer);
			}
			pbuf_free(pbuf);
		}
	}
}

static size_t get_source_addr_port(const ip_addr_t *addr, u16_t port, uint8_t *buf, size_t buflen) {
	size_t result = 0;

#if LWIP_IPV4
	if (IP_IS_V4(addr) && (buflen >= 4)) {
		U32TO8_BIG(buf + result, PP_NTOHL(ip4_addr_get_u32(IP_ADDR_TO_IP4(addr))));
		result += 4;
	}
#endif
#if LWIP_IPV6
	if (IP_IS_V6(addr) && (buflen >= result + 16)) {
		const ip6_addr_t *ip6 = ip_2_ip6(addr);
		U16TO8_BIG(buf + result + 0, IP6_ADDR_BLOCK1(ip6));
		U16TO8_BIG(buf + result + 2, IP6_ADDR_BLOCK2(ip6));
		U16TO8_BIG(buf + result + 4, IP6_ADDR_BLOCK3(ip6));
		U16TO8_BIG(buf + result + 6, IP6_ADDR_BLOCK4(ip6));
		U16TO8_BIG(buf + result + 8, IP6_ADDR_BLOCK5(ip6));
		U16TO8_BIG(buf + result + 10, IP6_ADDR_BLOCK6(ip6));
		U16TO8_BIG(buf + result + 12, IP6_ADDR_BLOCK7(ip6));
		U16TO8_BIG(buf + result + 14, IP6_ADDR_BLOCK8(ip6));
		result += 16;
	}
#endif
	if (buflen >= result + 2) {
		U16TO8_BIG(buf + result, port);
		result += 2;
	}
	return result;
}

static void wireguardif_send_handshake_cookie(struct wireguard_device *device, const uint8_t *mac1, uint32_t index, const ip_addr_t *addr, u16_t port) {
	struct message_cookie_reply packet;
	struct pbuf *pbuf = NULL;
	err_t err = ERR_OK;
	uint8_t source_buf[18];
	size_t source_len = get_source_addr_port(addr, port, source_buf, sizeof(source_buf));

	wireguard_create_cookie_reply(device, &packet, mac1, index, source_buf, source_len);

	// Send this packet out!
	pbuf = pbuf_alloc(PBUF_TRANSPORT, sizeof(struct message_cookie_reply), PBUF_RAM);
	if (pbuf) {
		err = pbuf_take(pbuf, &packet, sizeof(struct message_cookie_reply));
		if (err == ERR_OK) {
			wireguardif_device_output(device, pbuf, addr, port);
		}
		pbuf_free(pbuf);
	}
}

static bool wireguardif_check_initiation_message(struct wireguard_device *device, struct message_handshake_initiation *msg, const ip_addr_t *addr, u16_t port) {
	bool result = false;
	uint8_t *data = (uint8_t *)msg;
	uint8_t source_buf[18];
	size_t source_len;
	// We received an initiation packet check it is valid

	if (wireguard_check_mac1(device, data, sizeof(struct message_handshake_initiation) - (2 * WIREGUARD_COOKIE_LEN), msg->mac1)) {
		// mac1 is valid!
		if (!wireguard_is_under_load()) {
			// If we aren't under load we only need mac1 to be correct
			result = true;
		} else {
			// If we are under load then check mac2
			source_len = get_source_addr_port(addr, port, source_buf, sizeof(source_buf));

			result = wireguard_check_mac2(device, data, sizeof(struct message_handshake_initiation) - (WIREGUARD_COOKIE_LEN), source_buf, source_len, msg->mac2);

			if (!result) {
				// mac2 is invalid (cookie may have expired) or not present
				// 5.3 Denial of Service Mitigation & Cookies
				// If the responder receives a message with a valid msg.mac1 yet with an invalid msg.mac2, and is under load, it may respond with a cookie reply message
				wireguardif_send_handshake_cookie(device, msg->mac1, msg->sender, addr, port);
			}
		}

	} else {
		// mac1 is invalid
	}
	return result;
}

static bool wireguardif_check_response_message(struct wireguard_device *device, struct message_handshake_response *msg, const ip_addr_t *addr, u16_t port) {
	bool result = false;
	uint8_t *data = (uint8_t *)msg;
	uint8_t source_buf[18];
	size_t source_len;
	// We received an initiation packet check it is valid

	if (wireguard_check_mac1(device, data, sizeof(struct message_handshake_response) - (2 * WIREGUARD_COOKIE_LEN), msg->mac1)) {
		// mac1 is valid!
		if (!wireguard_is_under_load()) {
			// If we aren't under load we only need mac1 to be correct
			result = true;
		} else {
			// If we are under load then check mac2
			source_len = get_source_addr_port(addr, port, source_buf, sizeof(source_buf));

			result = wireguard_check_mac2(device, data, sizeof(struct message_handshake_response) - (WIREGUARD_COOKIE_LEN), source_buf, source_len, msg->mac2);

			if (!result) {
				// mac2 is invalid (cookie may have expired) or not present
				// 5.3 Denial of Service Mitigation & Cookies
				// If the responder receives a message with a valid msg.mac1 yet with an invalid msg.mac2, and is under load, it may respond with a cookie reply message
				wireguardif_send_handshake_cookie(device, msg->mac1, msg->sender, addr, port);
			}
		}

	} else {
		// mac1 is invalid
	}
	return result;
}


void wireguardif_network_rx(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port) {
	LWIP_ASSERT("wireguardif_network_rx: invalid arg", arg != NULL);
	LWIP_ASSERT("wireguardif_network_rx: invalid pbuf", p != NULL);
	// We have received a packet from the base_netif to our UDP port - process this as a possible Wireguard packet
	struct wireguard_device *device = (struct wireguard_device *)arg;
	struct wireguard_peer *peer;
	uint8_t *data = p->payload;
	size_t len = p->len; // This buf, not chained ones

	struct message_handshake_initiation *msg_initiation;
	struct message_handshake_response *msg_response;
	struct message_cookie_reply *msg_cookie;
	struct message_transport_data *msg_data;

	uint8_t type = wireguard_get_message_type(data, len);

	// Always log incoming WG packets (critical for debugging handshake issues)
	WG_DEBUG("[WG_RX] type=%d (%s) len=%u from %s:%u\n",
		type,
		type == 1 ? "INIT" : type == 2 ? "RESP" : type == 3 ? "COOKIE" : type == 4 ? "DATA" : "?",
		(unsigned)len,
		ip_addr_isany(addr) ? "DERP" : ipaddr_ntoa(addr), port);

	switch (type) {
		case MESSAGE_HANDSHAKE_INITIATION:
			msg_initiation = (struct message_handshake_initiation *)data;
			ESP_LOGI(TAG, "[WG_RX] Handshake INITIATION from peer, sender_idx=%lu",
				(unsigned long)msg_initiation->sender);

			// Check mac1 (and optionally mac2) are correct - note it may internally generate a cookie reply packet
			if (wireguardif_check_initiation_message(device, msg_initiation, addr, port)) {
				ESP_LOGI(TAG, "[WG_RX] Initiation MAC check PASSED");

				peer = wireguard_process_initiation_message(device, msg_initiation);
				if (peer) {
					ESP_LOGI(TAG, "[WG_RX] Initiation processed OK, sending response");
					// Update the peer location
					update_peer_addr(peer, addr, port);

					// If initiation arrived via DERP (addr=0.0.0.0), send response
					// via DERP too by temporarily clearing the peer endpoint.
					// The ESP32 on cellular may not reach the peer's direct endpoint.
					ip_addr_t saved_ip;
					u16_t saved_port;
					bool via_derp = ip_addr_isany(addr);
					if (via_derp) {
						saved_ip = peer->ip;
						saved_port = peer->port;
						ip_addr_set_any(false, &peer->ip);
						peer->port = 0;
						ESP_LOGI(TAG, "[WG_RX] Sending response via DERP (initiation was relayed)");
					}

					// Send back a handshake response
					wireguardif_send_handshake_response(device, peer);

					// Restore peer endpoint after sending
					if (via_derp) {
						peer->ip = saved_ip;
						peer->port = saved_port;
					}
				} else {
					ESP_LOGW(TAG, "[WG_RX] Initiation process FAILED (bad keys/timestamp?)");
				}
			} else {
				ESP_LOGW(TAG, "[WG_RX] Initiation MAC check FAILED");
			}
			break;

		case MESSAGE_HANDSHAKE_RESPONSE:
			msg_response = (struct message_handshake_response *)data;
			ESP_LOGI(TAG, "[WG_RX] Handshake RESPONSE! receiver_idx=%lu sender_idx=%lu",
				(unsigned long)msg_response->receiver, (unsigned long)msg_response->sender);

			// Check mac1 (and optionally mac2) are correct - note it may internally generate a cookie reply packet
			if (wireguardif_check_response_message(device, msg_response, addr, port)) {
				ESP_LOGI(TAG, "[WG_RX] Response MAC check PASSED");

				peer = peer_lookup_by_handshake(device, msg_response->receiver);
				if (peer) {
					ESP_LOGI(TAG, "[WG_RX] Peer found for handshake, processing response");
					// Process the handshake response
					wireguardif_process_response_message(device, peer, msg_response, addr, port);
				} else {
					// Routine: a reply to an initiation we have since replaced (each
					// retry, direct or via DERP, gets a new sender index) - INFO (#73).
					ESP_LOGI(TAG, "[WG_RX] No peer found for receiver_idx=%lu (superseded handshake)", (unsigned long)msg_response->receiver);
				}
			} else {
				ESP_LOGW(TAG, "[WG_RX] Response MAC check FAILED");
			}
			break;

		case MESSAGE_COOKIE_REPLY:
			msg_cookie = (struct message_cookie_reply *)data;
			peer = peer_lookup_by_handshake(device, msg_cookie->receiver);
			if (peer) {
				if (wireguard_process_cookie_message(device, peer, msg_cookie)) {
					// Update the peer location
					update_peer_addr(peer, addr, port);

					// Don't send anything out - we stay quiet until the next initiation message
				}
			}
			break;

		case MESSAGE_TRANSPORT_DATA:
			msg_data = (struct message_transport_data *)data;
			peer = peer_lookup_by_receiver(device, msg_data->receiver);
			if (peer) {
				// header is 16 bytes long so take that off the length
				wireguardif_process_data_message(device, peer, msg_data, len - 16, addr, port);
			}
			break;

		default:
			// Unknown or bad packet header
			break;
	}
	// Release data!
	pbuf_free(p);
}

static err_t wireguard_start_handshake(struct netif *netif, struct wireguard_peer *peer) {
	if (!netif || !wireguardif_device(netif)) {
		return ERR_ARG;
	}
	struct wireguard_device *device = wireguardif_device(netif);
	err_t result;
	struct pbuf *pbuf;
	struct message_handshake_initiation msg;

	WG_DEBUG("[WG_TX] Starting handshake to %s:%u\n",
		ip_addr_isany(&peer->ip) ? "DERP" : ipaddr_ntoa(&peer->ip), peer->port);

	pbuf = wireguardif_initiate_handshake(device, peer, &msg, &result);
	if (pbuf) {
		result = wireguardif_peer_output(netif, pbuf, peer);
		WG_HSLOG("[WG_TX] Handshake init sent, result=%d, sender_idx=%lu, to %s:%u",
			result, (unsigned long)msg.sender,
			ip_addr_isany(&peer->ip) ? "DERP" : ipaddr_ntoa(&peer->ip), peer->port);
		pbuf_free(pbuf);
		peer->send_handshake = false;
		peer->last_initiation_tx = wireguard_sys_now();
		if (peer->handshake_attempts < 0xFF) {
			peer->handshake_attempts++;
		}
		memcpy(peer->handshake_mac1, msg.mac1, WIREGUARD_COOKIE_LEN);
		peer->handshake_mac1_valid = true;
	} else {
		ESP_LOGW(TAG, "[WG_TX] FAILED to create handshake initiation, result=%d", result);
	}
	return result;
}

static err_t wireguardif_lookup_peer(struct netif *netif, u8_t peer_index, struct wireguard_peer **out) {
	LWIP_ASSERT("netif != NULL", (netif != NULL));
	LWIP_ASSERT("device != NULL", (wireguardif_device(netif) != NULL));
	struct wireguard_device *device = wireguardif_device(netif);
	struct wireguard_peer *peer = NULL;
	err_t result;

	if (device->valid) {
		peer = peer_lookup_by_peer_index(device, peer_index);
		if (peer) {
			result = ERR_OK;
		} else {
			result = ERR_ARG;
		}
	} else {
		result = ERR_ARG;
	}
	*out = peer;
	return result;
}

err_t wireguardif_connect(struct netif *netif, u8_t peer_index) {
	struct wireguard_peer *peer;
	err_t result = wireguardif_lookup_peer(netif, peer_index, &peer);
	if (result == ERR_OK) {
		// Check that a valid connect ip and port have been set
		if (!ip_addr_isany(&peer->connect_ip) && (peer->connect_port > 0)) {
			// Set the flag that we want to try connecting
			peer->active = true;
			peer->ip = peer->connect_ip;
			peer->port = peer->connect_port;
			// Force immediate handshake to the new endpoint
			peer->send_handshake = true;
			peer->last_initiation_tx = 0;
			wireguard_start_handshake(netif, peer);
			result = ERR_OK;
		} else {
			result = ERR_ARG;
		}
	}
	return result;
}

err_t wireguardif_disconnect(struct netif *netif, u8_t peer_index) {
	struct wireguard_peer *peer;
	err_t result = wireguardif_lookup_peer(netif, peer_index, &peer);
	if (result == ERR_OK) {
		// Set the flag that we want to try connecting
		peer->active = false;
		peer->send_handshake = false;
		wireguard_destroy_handshake(peer);
		// Wipe out current keys
		keypair_destroy(&peer->next_keypair);
		keypair_destroy(&peer->curr_keypair);
		keypair_destroy(&peer->prev_keypair);
		result = ERR_OK;
	}
	return result;
}

err_t wireguardif_peer_is_up(struct netif *netif, u8_t peer_index, ip_addr_t *current_ip, u16_t *current_port) {
	struct wireguard_peer *peer;
	err_t result = wireguardif_lookup_peer(netif, peer_index, &peer);
	if (result == ERR_OK) {
		if ((peer->curr_keypair.valid && !wireguard_keypair_expired(&peer->curr_keypair)) ||
		    (peer->prev_keypair.valid && !wireguard_keypair_expired(&peer->prev_keypair))) {
			result = ERR_OK;
		} else {
			result = ERR_CONN;
		}
		if (current_ip) {
			*current_ip = peer->ip;
		}
		if (current_port) {
			*current_port = peer->port;
		}
	}
	return result;
}

err_t wireguardif_remove_peer(struct netif *netif, u8_t peer_index) {
	struct wireguard_peer *peer;
	err_t result = wireguardif_lookup_peer(netif, peer_index, &peer);
	if (result == ERR_OK) {
		crypto_zero(peer, sizeof(struct wireguard_peer));
		peer->valid = false;
		result = ERR_OK;
	}
	return result;
}

void wireguardif_shutdown(struct netif *netif) {
	if (!netif || !wireguardif_device(netif)) {
		return;
	}
	struct wireguard_device *device = wireguardif_device(netif);

	// Cancel the periodic timer BEFORE freeing any resources
	// This prevents use-after-free in wireguardif_tmr callback
	sys_untimeout(wireguardif_tmr, device);
}

void wireguardif_free(struct netif *netif) {
	if (!netif || !wireguardif_device(netif)) {
		return;
	}
	struct wireguard_device *device = wireguardif_device(netif);
	wireguardif_set_device(netif, NULL);

	// Idempotent with wireguardif_shutdown: untimeout on a timer that is not
	// armed is a no-op.
	sys_untimeout(wireguardif_tmr, device);
	if (device->udp_pcb) {
		udp_remove(device->udp_pcb);
		device->udp_pcb = NULL;
	}
	// The device holds the private key and every peer's session keys.
	crypto_zero(device, sizeof(struct wireguard_device));
	mem_free(device);
}

err_t wireguardif_update_endpoint(struct netif *netif, u8_t peer_index, const ip_addr_t *ip, u16_t port) {
	struct wireguard_peer *peer;
	err_t result = wireguardif_lookup_peer(netif, peer_index, &peer);
	if (result == ERR_OK) {
		peer->connect_ip = *ip;
		peer->connect_port = port;
		result = ERR_OK;
	}
	return result;
}

int wireguardif_set_allowed_ips(struct netif *netif, u8_t peer_index,
                                const struct wireguardif_range *list, int count,
                                bool *changed) {
	struct wireguard_peer *peer;
	*changed = false;
	if (!list || wireguardif_lookup_peer(netif, peer_index, &peer) != ERR_OK) return -1;
	int n = 0;
	for (int i = 0; i < count && n < WIREGUARD_MAX_SRC_IPS; i++, n++) {
		struct wireguard_allowed_ip *a = &peer->allowed_source_ips[n];
		// An unchanged entry is left alone: a packet being received on another
		// task may be reading it.
		if (a->valid && ip_addr_cmp(&a->ip, &list[i].ip) && ip_addr_cmp(&a->mask, &list[i].mask)) continue;
		*changed = true;
		a->valid = false;
		__sync_synchronize();
		a->ip = list[i].ip;
		a->mask = list[i].mask;
		__sync_synchronize();
		a->valid = true;
	}
	for (int x = n; x < WIREGUARD_MAX_SRC_IPS; x++) {
		if (peer->allowed_source_ips[x].valid) *changed = true;
		peer->allowed_source_ips[x].valid = false;
	}
	return n;
}

err_t wireguardif_set_upstream_netif(struct netif *wg_netif,
                                      const struct netif *upstream) {
	if (!wg_netif || !wireguardif_device(wg_netif)) return ERR_ARG;
	struct wireguard_device *device = wireguardif_device(wg_netif);
	if (!device->udp_pcb) return ERR_VAL;
	udp_bind_netif(device->udp_pcb, upstream);
	return ERR_OK;
}


err_t wireguardif_add_peer(struct netif *netif, struct wireguardif_peer *p, u8_t *peer_index) {
	LWIP_ASSERT("netif != NULL", (netif != NULL));
	LWIP_ASSERT("device != NULL", (wireguardif_device(netif) != NULL));
	LWIP_ASSERT("p != NULL", (p != NULL));
	struct wireguard_device *device = wireguardif_device(netif);
	err_t result;
	uint8_t public_key[WIREGUARD_PUBLIC_KEY_LEN];
	size_t public_key_len = sizeof(public_key);
	struct wireguard_peer *peer = NULL;

	uint32_t t1 = wireguard_sys_now();

	if (wireguard_base64_decode(p->public_key, public_key, &public_key_len)
			&& (public_key_len == WIREGUARD_PUBLIC_KEY_LEN)) {

		// See if the peer is already registered
		peer = peer_lookup_by_pubkey(device, public_key);
		if (!peer) {
			// Not active - see if we have room to allocate a new one
			peer = peer_alloc(device);
			if (peer) {

				if (wireguard_peer_init(device, peer, public_key, p->preshared_key)) {

					peer->connect_ip = p->endpoint_ip;
					peer->connect_port = p->endport_port;
					peer->ip = peer->connect_ip;
					peer->port = peer->connect_port;
					if (p->keep_alive == WIREGUARDIF_KEEPALIVE_DEFAULT) {
						peer->keepalive_interval = KEEPALIVE_TIMEOUT;
					} else {
						peer->keepalive_interval = p->keep_alive;
					}
					peer_add_ip(peer, p->allowed_ip, p->allowed_mask);
					memcpy(peer->greatest_timestamp, p->greatest_timestamp, sizeof(peer->greatest_timestamp));

					result = ERR_OK;
				} else {
					result = ERR_ARG;
				}
			} else {
				result = ERR_MEM;
			}
		} else {
			result = ERR_OK;
		}
	} else {
		result = ERR_ARG;
	}

	uint32_t t2 = wireguard_sys_now();
	WG_DEBUG("Adding peer took %ldms\r\n", (t2-t1));

	if (peer_index) {
		if (peer) {
			*peer_index = wireguard_peer_index(device, peer);
		} else {
			*peer_index = WIREGUARDIF_INVALID_INDEX;
		}
	}
	return result;
}

static bool should_send_initiation(struct wireguard_peer *peer) {
	bool result = false;
	if (wireguardif_can_send_initiation(peer)) {
		if (peer->send_handshake) {
			result = true;
		} else if (peer->curr_keypair.valid && peer->last_data_tx != 0 &&
		           wireguard_expired(peer->last_data_tx, REKEY_TIMEOUT + KEEPALIVE_TIMEOUT)) {
			/* wireguard-go timerNewHandshake: we sent data on a valid key and
			 * nothing authenticated came back for 15 s. A peer that restarted
			 * (or lost its session) drops our packets silently and never
			 * initiates toward us; only a new handshake brings it back. One
			 * shot: the next data packet re-arms the timer, so a dead peer is
			 * retried every 15 s while something still sends to it. */
			peer->last_data_tx = 0;
			/* Unconditional like WG_RESET/WG_DESTROY: at most one line per 15 s of unanswered data. */
			ESP_LOGW(TAG, "[WG_REHANDSHAKE] peer=%02x%02x%02x%02x no reply for %ds after data, ep=%s:%u",
			         peer->public_key[0], peer->public_key[1], peer->public_key[2], peer->public_key[3],
			         REKEY_TIMEOUT + KEEPALIVE_TIMEOUT,
			         ip_addr_isany(&peer->ip) ? "DERP" : ipaddr_ntoa(&peer->ip), peer->port);
			result = true;
		} else if (peer->curr_keypair.valid && !peer->curr_keypair.initiator && wireguard_expired(peer->curr_keypair.keypair_millis, REJECT_AFTER_TIME - peer->keepalive_interval)) {
			result = true;
		} else if (!peer->curr_keypair.valid && peer->active &&
		           peer->handshake_attempts < MAX_HANDSHAKE_ATTEMPTS) {
			result = true;
		}
	}
	return result;
}

static bool should_send_keepalive(struct wireguard_peer *peer) {
	bool result = false;
	if (peer->keepalive_interval > 0) {
		if ((peer->curr_keypair.valid) || (peer->prev_keypair.valid)) {
			if (wireguard_expired(peer->last_tx, peer->keepalive_interval)) {
				result = true;
			}
		}
	}
	return result;
}

static bool should_destroy_current_keypair(struct wireguard_peer *peer) {
	bool result = false;
	if (peer->curr_keypair.valid &&
			(wireguard_expired(peer->curr_keypair.keypair_millis, REJECT_AFTER_TIME) ||
			(peer->curr_keypair.sending_counter >= REJECT_AFTER_MESSAGES))
		) {
		result = true;
		/* Throughput-collapse diag: this is the moment encrypted traffic
		 * actually stops flowing for a peer. Log endpoint + reason. */
		bool by_age = wireguard_expired(peer->curr_keypair.keypair_millis, REJECT_AFTER_TIME);
		ESP_LOGI(TAG, "[WG_DESTROY] peer=%02x%02x%02x%02x reason=%s "
		       "age_ms=%lu counter=%lu ep=%s:%u",
		       peer->public_key[0], peer->public_key[1],
		       peer->public_key[2], peer->public_key[3],
		       by_age ? "age" : "counter",
		       (unsigned long)(wireguard_sys_now() - peer->curr_keypair.keypair_millis),
		       (unsigned long)peer->curr_keypair.sending_counter,
		       ip_addr_isany(&peer->ip) ? "DERP" : ipaddr_ntoa(&peer->ip),
		       peer->port);
	}
	return result;
}

static bool should_reset_peer(struct wireguard_peer *peer) {
	bool result = false;
	if (peer->curr_keypair.valid && (wireguard_expired(peer->curr_keypair.keypair_millis, REJECT_AFTER_TIME * 3))) {
		result = true;
		/* Throughput-collapse diag: peer reset wipes endpoint back to connect_ip
		 * (often 0.0.0.0 for DERP-only peers). Catch this BEFORE the wipe. */
		ESP_LOGI(TAG, "[WG_RESET] peer=%02x%02x%02x%02x age_ms=%lu ep=%s:%u "
		       "-> reverting to connect_ip=%s:%u",
		       peer->public_key[0], peer->public_key[1],
		       peer->public_key[2], peer->public_key[3],
		       (unsigned long)(wireguard_sys_now() - peer->curr_keypair.keypair_millis),
		       ip_addr_isany(&peer->ip) ? "DERP" : ipaddr_ntoa(&peer->ip),
		       peer->port,
		       ip_addr_isany(&peer->connect_ip) ? "DERP" : ipaddr_ntoa(&peer->connect_ip),
		       peer->connect_port);
	}
	return result;
}

static void wireguardif_tmr(void *arg) {
	struct wireguard_device *device = (struct wireguard_device *)arg;
	if (!device || !device->netif) {
		// Device was freed or netif is invalid - don't reschedule
		return;
	}
	struct wireguard_peer *peer;
	int x;
	// Reschedule this timer
	sys_timeout(WIREGUARDIF_TIMER_MSECS, wireguardif_tmr, device);

	// Check periodic things
	bool link_up = false;
	for (x=0; x < WIREGUARD_MAX_PEERS; x++) {
		peer = &device->peers[x];
		if (peer->valid) {
			// Do we need to rekey / send a handshake?
			if (should_reset_peer(peer)) {
				// Nothing back for too long - we should wipe out all crypto state
				keypair_destroy(&peer->next_keypair);
				keypair_destroy(&peer->curr_keypair);
				keypair_destroy(&peer->prev_keypair);
				wireguard_destroy_handshake(peer);

				// Revert back to default IP/port if these were altered
				peer->ip = peer->connect_ip;
				peer->port = peer->connect_port;
			}
			if (should_destroy_current_keypair(peer)) {
				// Destroy current keypair
				keypair_destroy(&peer->curr_keypair);
			}
			wireguard_expire_keys(peer);   /* prev/next keys and a stale handshake expire on their own clock */
			if (should_send_keepalive(peer)) {
				wireguardif_send_keepalive(device, peer);
			}
			if (should_send_initiation(peer)) {
				wireguard_start_handshake(device->netif, peer);
			}

			if ((peer->curr_keypair.valid) || (peer->prev_keypair.valid)) {
				link_up = true;
			}
		}
	}

	if (!link_up) {
		// Clear the IF-UP flag on netif
		wireguardif_mark_link_down(device->netif);
	}
}

void wireguardif_periodic(struct netif *netif) {
	if (!netif || !wireguardif_device(netif)) {
		return;
	}
	struct wireguard_device *device = wireguardif_device(netif);
	struct wireguard_peer *peer;
	int x;

	// Perform the same work as wireguardif_tmr but from the caller's task context,
	// avoiding heavy crypto (X25519, ChaCha20-Poly1305) on the lwIP TCPIP thread.
	//
	// Throughput fix (2026-05-24): wireguard_start_handshake() costs ~40ms per
	// peer (X25519 + ChaCha20-Poly1305 + Curve25519 ECDH). With N peers eligible
	// for retry on the same tick (typical: broken DERP-only peers that haven't
	// seen an RX yet), the original "send to all" loop blocked the calling task
	// for N * 40ms ≈ 280ms with 7 peers. Even with exit-node OFF, this is fatal:
	// the AP→STA NAPT forward path runs on the same task (tiT / ml_wg_mgr),
	// so a 280ms blockage backlogs the AP RX queue, drops MAC-level frames, and
	// collapses phone upload throughput mid-test. Throttle to 1 init per tick +
	// round-robin so each peer still gets a chance within WIREGUARD_MAX_PEERS
	// ticks.
	static int s_next_hs_peer_idx = 0;
	int handshakes_this_tick = 0;
	const int MAX_HANDSHAKES_PER_TICK = 1;

	bool link_up = false;
	for (x = 0; x < WIREGUARD_MAX_PEERS; x++) {
		int peer_idx = (s_next_hs_peer_idx + x) % WIREGUARD_MAX_PEERS;
		peer = &device->peers[peer_idx];
		if (peer->valid) {
			if (should_reset_peer(peer)) {
				keypair_destroy(&peer->next_keypair);
				keypair_destroy(&peer->curr_keypair);
				keypair_destroy(&peer->prev_keypair);
				wireguard_destroy_handshake(peer);
				peer->ip = peer->connect_ip;
				peer->port = peer->connect_port;
			}
			if (should_destroy_current_keypair(peer)) {
				keypair_destroy(&peer->curr_keypair);
			}
			wireguard_expire_keys(peer);
			if (should_send_keepalive(peer)) {
				wireguardif_send_keepalive(device, peer);
			}
			if (should_send_initiation(peer)) {
				if (handshakes_this_tick < MAX_HANDSHAKES_PER_TICK) {
					WG_HSLOG("[WG_PERIODIC] Handshake retry wg_idx=%d key=%02x%02x%02x%02x "
					       "ip=%s:%u connect_ip=%s:%u active=%d send_hs=%d",
					       peer_idx,
					       peer->public_key[0], peer->public_key[1],
					       peer->public_key[2], peer->public_key[3],
					       ip_addr_isany(&peer->ip) ? "0.0.0.0" : ipaddr_ntoa(&peer->ip),
					       peer->port,
					       ip_addr_isany(&peer->connect_ip) ? "0.0.0.0" : ipaddr_ntoa(&peer->connect_ip),
					       peer->connect_port,
					       peer->active, peer->send_handshake);
					wireguard_start_handshake(device->netif, peer);
					handshakes_this_tick++;
					s_next_hs_peer_idx = (peer_idx + 1) % WIREGUARD_MAX_PEERS;
				}
				// else: throttled this tick, next tick (round-robin) gets the chance
			}
			if ((peer->curr_keypair.valid) || (peer->prev_keypair.valid)) {
				link_up = true;
			}
		}
	}
	if (!link_up) {
		wireguardif_mark_link_down(device->netif);
	}
}

err_t wireguardif_init(struct netif *netif) {
	err_t result;
	struct wireguardif_init_data *init_data;
	struct wireguard_device *device;
	struct udp_pcb *udp;
	uint8_t private_key[WIREGUARD_PRIVATE_KEY_LEN];
	size_t private_key_len = sizeof(private_key);

	if (!wg_tx_lock) {
		wg_tx_lock = xSemaphoreCreateMutexStatic(&wg_tx_lock_buf);
	}

	LWIP_ASSERT("netif != NULL", (netif != NULL));
	LWIP_ASSERT("state != NULL", (netif->state != NULL));

	// We need to initialise the wireguard module
	wireguard_init();

	if (netif && netif->state) {

		// The init data is passed into the netif_add call as the 'state' - we will replace this with our private state data
		init_data = (struct wireguardif_init_data *)netif->state;

		// Clear out and set if function is successful
		netif->state = NULL;

		if (wireguard_base64_decode(init_data->private_key, private_key, &private_key_len)
				&& (private_key_len == WIREGUARD_PRIVATE_KEY_LEN)) {

			// In magicsock mode, skip creating UDP socket - packets come via inject_packet
			if (g_disable_socket_bind) {
				WG_DEBUG("[WG] Socket binding disabled - using magicsock mode\n");
				device = (struct wireguard_device *)mem_calloc(1, sizeof(struct wireguard_device));
				if (device) {
					device->netif = netif;
					device->udp_pcb = NULL;  // No internal socket
					uint32_t t1 = wireguard_sys_now();
					if (wireguard_device_init(device, private_key)) {
						uint32_t t2 = wireguard_sys_now();
						WG_DEBUG("Device init took %ldms\r\n", (t2-t1));

#if LWIP_CHECKSUM_CTRL_PER_NETIF
						NETIF_SET_CHECKSUM_CTRL(netif, NETIF_CHECKSUM_ENABLE_ALL);
#endif
						wireguardif_set_device(netif, device);
						netif->name[0] = 'w';
						netif->name[1] = 'g';
						netif->output = wireguardif_output;
						netif->linkoutput = NULL;
						netif->hwaddr_len = 0;
						netif->mtu = WIREGUARDIF_MTU;
						netif->flags = 0;

						// In magicsock mode, DON'T start the periodic timer on the TCPIP thread.
						// The heavy crypto (X25519, ChaCha20-Poly1305) for handshakes can take
						// 5-20ms per peer. With 11+ peers, this monopolizes the TCPIP thread
						// for 55-220ms, blocking ALL socket operations system-wide.
						// Instead, the caller should use wireguardif_periodic() from their own task.
						// sys_timeout(WIREGUARDIF_TIMER_MSECS, wireguardif_tmr, device);

						result = ERR_OK;
					} else {
						mem_free(device);
						device = NULL;
						result = ERR_ARG;
					}
				} else {
					result = ERR_MEM;
				}
			} else {
				// Normal mode - create and bind UDP socket
				udp = udp_new();

				if (udp) {
					result = udp_bind(udp, IP_ADDR_ANY, init_data->listen_port); // Note this listens on all interfaces! Really just want the passed netif
					if (result == ERR_OK) {
						device = (struct wireguard_device *)mem_calloc(1, sizeof(struct wireguard_device));
						if (device) {
							device->netif = netif;
							if (init_data->bind_netif) {
								udp_bind_netif(udp, init_data->bind_netif);
							}
							device->udp_pcb = udp;
							// Per-wireguard netif/device setup
							uint32_t t1 = wireguard_sys_now();
							if (wireguard_device_init(device, private_key)) {
								uint32_t t2 = wireguard_sys_now();
								WG_DEBUG("Device init took %ldms\r\n", (t2-t1));

#if LWIP_CHECKSUM_CTRL_PER_NETIF
								NETIF_SET_CHECKSUM_CTRL(netif, NETIF_CHECKSUM_ENABLE_ALL);
#endif
								wireguardif_set_device(netif, device);
								netif->name[0] = 'w';
								netif->name[1] = 'g';
								netif->output = wireguardif_output;
								netif->linkoutput = NULL;
								netif->hwaddr_len = 0;
								netif->mtu = WIREGUARDIF_MTU;
								// We set up no state flags here - caller should set them
								// NETIF_FLAG_LINK_UP is automatically set/cleared when at least one peer is connected
								netif->flags = 0;

								udp_recv(udp, wireguardif_network_rx, device);

								// Start a periodic timer for this wireguard device
								sys_timeout(WIREGUARDIF_TIMER_MSECS, wireguardif_tmr, device);

								result = ERR_OK;
							} else {
								mem_free(device);
								device = NULL;
								udp_remove(udp);
								result = ERR_ARG;
							}
						} else {
							udp_remove(udp);
							result = ERR_MEM;
						}
					} else {
						udp_remove(udp);
					}

				} else {
					result = ERR_MEM;
				}
			}
		} else {
			result = ERR_ARG;
		}
	} else {
		result = ERR_ARG;
	}
	return result;
}

void wireguardif_peer_init(struct wireguardif_peer *peer) {
	LWIP_ASSERT("peer != NULL", (peer != NULL));
	memset(peer, 0, sizeof(struct wireguardif_peer));
	// Caller must provide 'public_key'
	peer->public_key = NULL;
	ip_addr_set_any(0, &peer->endpoint_ip);
	peer->endport_port = WIREGUARDIF_DEFAULT_PORT;
	peer->keep_alive = WIREGUARDIF_KEEPALIVE_DEFAULT;
	ip_addr_set_any(0, &peer->allowed_ip);
	ip_addr_set_any(0, &peer->allowed_mask);
	memset(peer->greatest_timestamp, 0, sizeof(peer->greatest_timestamp));
	peer->preshared_key = NULL;
}

void wireguardif_set_derp_output(struct netif *netif, wireguard_derp_output_fn fn, void *ctx) {
	LWIP_ASSERT("netif != NULL", (netif != NULL));
	LWIP_ASSERT("device != NULL", (wireguardif_device(netif) != NULL));
	struct wireguard_device *device = wireguardif_device(netif);
	if (device->valid) {
		device->derp_output_fn = fn;
		device->derp_output_ctx = ctx;
	}
}

void wireguardif_set_tx_pbuf_output(struct netif *netif, wireguard_tx_pbuf_alloc_fn alloc_fn,
                                    wireguard_udp_pbuf_output_fn output_fn, void *ctx) {
	LWIP_ASSERT("netif != NULL", (netif != NULL));
	LWIP_ASSERT("device != NULL", (wireguardif_device(netif) != NULL));
	struct wireguard_device *device = wireguardif_device(netif);
	if (device->valid) {
		device->tx_pbuf_alloc_fn = (alloc_fn && output_fn) ? alloc_fn : NULL;
		device->udp_pbuf_output_fn = (alloc_fn && output_fn) ? output_fn : NULL;
		device->tx_pbuf_ctx = ctx;
	}
}

void wireguardif_set_udp_output(struct netif *netif, wireguard_udp_output_fn fn, void *ctx) {
	LWIP_ASSERT("netif != NULL", (netif != NULL));
	LWIP_ASSERT("device != NULL", (wireguardif_device(netif) != NULL));
	struct wireguard_device *device = wireguardif_device(netif);
	if (device->valid) {
		device->udp_output_fn = fn;
		device->udp_output_ctx = ctx;
		WG_DEBUG("[WG] UDP output callback registered (magicsock mode)\n");
	}
}

void wireguardif_force_derp_output(struct netif *netif, bool force) {
	LWIP_ASSERT("netif != NULL", (netif != NULL));
	LWIP_ASSERT("device != NULL", (wireguardif_device(netif) != NULL));
	struct wireguard_device *device = wireguardif_device(netif);
	if (device->valid) {
		device->force_derp_output = force;
		ESP_LOGW(TAG, "[WG] force_derp_output=%d", force);
	}
}

err_t wireguardif_connect_derp(struct netif *netif, u8_t peer_index) {
	struct wireguard_peer *peer;
	err_t result = wireguardif_lookup_peer(netif, peer_index, &peer);
	if (result == ERR_OK) {
		// Mark peer as active so timer will initiate handshakes
		peer->active = true;
		// Force immediate handshake by setting send_handshake flag
		peer->send_handshake = true;
		// CRITICAL: Clear endpoint IP/port to force DERP relay output!
		// Without this, wireguardif_peer_output() will try UDP to old endpoint
		ip_addr_set_any(false, &peer->ip);
		peer->port = 0;
		// Force immediate handshake - clear last_initiation_tx to bypass REKEY_TIMEOUT
		// This is safe because DISCO has confirmed the path works
		peer->last_initiation_tx = 0;
		// Now start handshake immediately
		wireguard_start_handshake(netif, peer);
		result = ERR_OK;
	}
	return result;
}

err_t wireguardif_inject_packet(struct netif *netif, uint32_t src_ip, uint16_t src_port,
                                 const uint8_t *data, size_t len) {
	if (!netif || !wireguardif_device(netif) || !data || len == 0) {
		return ERR_ARG;
	}

	struct wireguard_device *device = wireguardif_device(netif);

	// Allocate a pbuf for the data
	struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, len, PBUF_RAM);
	if (!p) {
		return ERR_MEM;
	}

	// Copy data into pbuf
	memcpy(p->payload, data, len);

	// Build IP address from src_ip (network byte order)
	ip_addr_t addr;
	if (src_ip == 0) {
		// DERP packet - use any address
		ip_addr_set_any(false, &addr);
	} else {
		// Direct packet - src_ip is already in network byte order
		// Use ip_addr_set_ip4_u32_val which expects network byte order
		IP_SET_TYPE_VAL(addr, IPADDR_TYPE_V4);
		ip4_addr_set_u32(ip_2_ip4(&addr), src_ip);
	}

	// Call the network RX handler (which will free the pbuf)
	wireguardif_network_rx(device, NULL, p, &addr, src_port);

	return ERR_OK;
}
