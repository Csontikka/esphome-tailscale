/**
 * @file microlink_internal.h
 * @brief MicroLink v2 Internal Types and Task Communication
 *
 * Architecture: 5 FreeRTOS tasks communicating via queues and event groups.
 * No shared mutable state between tasks - each owns its data exclusively.
 *
 * Tasks:
 *   net_io   (Core 0, pri 6)  - Unified select() on all sockets
 *   derp_tx  (Core 0, pri 7)  - Sole DERP TLS writer
 *   coord    (Core 1, pri 5)  - Control plane (Noise, HTTP/2, registration)
 *   wg_mgr   (Core 1, pri 7)  - WireGuard + DISCO + peer management
 *   app      (unpinned, pri 3) - User application (external, not ours)
 */

#pragma once

#include "microlink.h"
#include "ml_config_httpd.h"
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/event_groups.h"
#include "freertos/semphr.h"
#include "mbedtls/ssl.h"
#include "esp_heap_caps.h"
#include "esp_idf_version.h"
/* Forward-declare esp_tls_t so we can hold a pointer without pulling in
 * the full esp_tls.h header (esp-tls REQUIRES added in CMakeLists). */
struct esp_tls;
typedef struct esp_tls esp_tls_t;

#ifdef CONFIG_ML_ZERO_COPY_WG
#include "lwip/udp.h"
#include "lwip/pbuf.h"
#include "lwip/tcpip.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Constants
 * ========================================================================== */

/* Task configuration.
 * Stack sizes right-sized 2026-05-26 from measured high-water marks to free
 * internal DRAM (FreeRTOS stacks are internal-only). Observed peak usage:
 * net_io ~3.0K, derp_tx ~3.7K, coord ~8.3K (TLS + a 4K on-stack recv_buf),
 * wg_mgr ~4.3K. Trimmed only the clearly-oversized ones, keeping a generous
 * margin over the observed peak (TLS handshakes can spike). coord/wg_mgr
 * left as-is — they run closer to their ceiling. */
/* #48: single-core chips (ESP32-C3/C6, ...) have no core 1; pinning a task
 * there asserts in xTaskCreatePinnedToCore at boot. ML_CORE(n) folds the
 * second core onto core 0 when the build is unicore, and is the identity on
 * dual-core chips. */
#if CONFIG_FREERTOS_UNICORE || (defined(portNUM_PROCESSORS) && portNUM_PROCESSORS == 1)
#define ML_CORE(n) 0
#else
#define ML_CORE(n) (n)
#endif

/* Single-core chips: every microlink task outranks ESPHome's loopTask
 * (priority 1), so seconds of CPU work in one of them starve it, and the
 * task watchdog (5 s) resets the chip — on the first boot after an OTA that
 * rolls the update back. Measured on an ESP32-C3 with 16 peers: the DERP TLS
 * handshake takes ~3.9 s of CPU right after ~1.5 s of WireGuard peer setup
 * (X25519 per peer), and loopTask got 0 % for 5.0 s.
 *   ml_cpu_heavy_begin()/end(): run a long computation at loopTask's
 *     priority, so the scheduler time-slices the two instead of starving
 *     loopTask. Do not hold a mutex across it (priority inheritance would
 *     undo it).
 * No-ops on dual-core chips, where loopTask has its own core. */
#if CONFIG_FREERTOS_UNICORE || (defined(portNUM_PROCESSORS) && portNUM_PROCESSORS == 1)
#define ML_CPU_HEAVY_PRIO 1  /* ESPHome loopTask priority */
static inline UBaseType_t ml_cpu_heavy_begin(void) {
    UBaseType_t prio = uxTaskPriorityGet(NULL);
    if (prio > ML_CPU_HEAVY_PRIO) vTaskPrioritySet(NULL, ML_CPU_HEAVY_PRIO);
    return prio;
}
static inline void ml_cpu_heavy_end(UBaseType_t prio) {
    if (prio != uxTaskPriorityGet(NULL)) vTaskPrioritySet(NULL, prio);
}
#else
static inline UBaseType_t ml_cpu_heavy_begin(void) { return 0; }
static inline void ml_cpu_heavy_end(UBaseType_t prio) { (void)prio; }
#endif

/* Tunnel MTU. Tailscale's tunnel interface is 1280 bytes on every platform
 * (the IPv6 minimum), and every peer sizes its TCP segments and its path-MTU
 * assumptions for that. wireguard_lwip defaults the netif to WireGuard's
 * generic 1420, which made this node advertise MSS 1380 in its SYN/SYN-ACK:
 * a peer that trusts it (anything behind a subnet router or NAT, where the
 * sender's own link is 1500) builds 1420-byte packets that do not fit the
 * tunnel and must be shrunk by ICMP path-MTU discovery, or are dropped where
 * ICMP is filtered. lwip derives the MSS it advertises from netif->mtu, so
 * setting the netif to 1280 makes both sides agree on 1240. */
#define ML_WG_MTU 1280

#define ML_TASK_NET_IO_STACK    (6 * 1024)   /* was 8K; ~3K peak observed */
#define ML_TASK_NET_IO_PRIO     7
#define ML_TASK_NET_IO_CORE     0

#define ML_TASK_DERP_TX_STACK   (10 * 1024)  /* was 14K; ~3.7K peak observed */
#define ML_TASK_DERP_TX_PRIO    5
#define ML_TASK_DERP_TX_CORE    0

/* ESP-IDF 6 (mbedTLS 4 / PSA) uses about 1 KB more of this stack during the
 * control-plane handshake: 12K left under 1 KB free against a Headscale server. */
#if ESP_IDF_VERSION_MAJOR >= 6
#define ML_TASK_COORD_STACK     (14 * 1024)
#else
#define ML_TASK_COORD_STACK     (12 * 1024)
#endif
#define ML_TASK_COORD_PRIO      5
#define ML_TASK_COORD_CORE      ML_CORE(1)

#define ML_TASK_WG_MGR_STACK    (8 * 1024)
#define ML_TASK_WG_MGR_PRIO     7
#define ML_TASK_WG_MGR_CORE     ML_CORE(1)

/* Queue depths */
/* TX 16->64 (2026-05-27): absorb speedtest bursts so packets queue instead of
 * being dropped at enqueue; relay buffers are SPIRAM-backed (ml_psram_malloc),
 * the queue control struct itself is ~64×48B internal (negligible). */
#define ML_DERP_TX_QUEUE_DEPTH  64
#define ML_DISCO_RX_QUEUE_DEPTH 8
/* WG RX 8->32 (2026-05-27): download-direction frames arrive in bursts via DERP;
 * depth 8 overflowed and silently dropped → TCP loss → exit-node throughput
 * collapse. ml_rx_packet_t is small (ptr+len+meta); 32 is ~1KB internal. */
#define ML_WG_RX_WAIT_MS        10   /* net_io: wait for the next packet of a WireGuard burst */
#define ML_WG_RX_BURST          32   /* net_io: packets before the other sockets get a look */
#define ML_WG_RX_BURST_MS       40   /* net_io: ... or this long, whichever comes first */
#define ML_WG_RX_QUEUE_DEPTH    32
#define ML_STUN_RX_QUEUE_DEPTH  4
#define ML_COORD_CMD_QUEUE_DEPTH 4
#define ML_PEER_UPDATE_QUEUE_DEPTH 400

/* Protocol limits */
#define ML_MAX_PEERS            CONFIG_ML_MAX_PEERS
#define ML_MAX_ENDPOINTS        8
#define ML_MAX_PACKET_SIZE      1500
#define ML_DERP_MAX_FRAME       (ML_MAX_PACKET_SIZE + 64)

/* DERP */
/* 2026-05-28: tried region 26 (Nuremberg, = tailscale-105's home DERP) to kill
 * the Frankfurt->Nuremberg mesh hop — but it BROKE the tailscale-105 session
 * (no WG handshake completed, both runtime-config and code-level). Frankfurt(4)
 * works (the mesh relays fine, ~0.3 Mbit). Reverted. The real fix needs proper
 * netcheck + per-peer home-region relaying, not a single hard-coded region. */
#define ML_DERP_REGION          4       /* Frankfurt (fra) - closer to EU + matches typical peer home DERP */
#define ML_DERP_HOST            "derp4.tailscale.com"
#define ML_DERP_PORT            443

/* Tailscale control plane */
#define ML_CTRL_HOST            "controlplane.tailscale.com"
#define ML_CTRL_PORT            443
#define ML_CTRL_PROTOCOL_VER    131

/* Hostinfo.IPNVersion is supplied per-device via microlink_config_t.ipn_version
 * (the ESPHome `ipn_version:` option). Empty/NULL => the field is omitted, so the
 * admin console shows no client version. tailscale parses it as version.Long()
 * ("x.y.z-t<hash>-g<hash>", version/version.go:73-82); a string missing the hash
 * suffix is silently not displayed. Left unset it can trip "Device is too old" and
 * block device operations - see README (Troubleshooting). */

/* DISCO timing (from tailscaled - MUST match for correct behavior) */
#define ML_DISCO_PING_INTERVAL_MS       5000
#define ML_DISCO_HEARTBEAT_MS           3000
/* Bumped 15000 → 60000 (2026-05-24): under sustained AP+STA radio contention
 * (phone speedtest etc.), DISCO PINGs starve before the encrypted data path
 * does. 15 s of PING silence was enough to falsely trigger "direct path
 * expired → revert to DERP" on every active peer simultaneously, which
 * zeroed working endpoints and crashed throughput. 60 s gives 20 PINGs worth
 * of trust before we even consider falling back, and the smart-fallback
 * gate in disco_periodic_probes adds a second check on peer->last_rx. */
#define ML_DISCO_TRUST_DURATION_MS      60000
#define ML_DISCO_PING_TIMEOUT_MS        5000
#define ML_DISCO_UPGRADE_INTERVAL_MS    15000
#define ML_DISCO_SESSION_ACTIVE_MS      45000
/* Per-peer DISCO backoff (esphome-tailscale#46, direction 3). The reference
 * client heartbeats a peer only while it has traffic for it
 * (sessionActiveTimeout) and never answers a CallMeMaybe with one of its own.
 * microlink used to heartbeat every peer with a direct path every 3 s for
 * ever and to echo every CallMeMaybe, so two microlink nodes that never
 * completed a WireGuard session kept each other busy indefinitely. */
#define ML_DISCO_CMM_BURST_FLOOR_MS     2500    /* min spacing of CallMeMaybe-triggered ping bursts, per peer */
#define ML_DISCO_BEST_STICKY_MS         6500    /* keep best_ip/port while it answered this recently (trustUDPAddrDuration) */

/* STUN servers (Tailscale primary, Google fallback) */
#define ML_STUN_PRIMARY_HOST    "derp9.tailscale.com"
#define ML_STUN_PRIMARY_PORT    3478
#define ML_STUN_FALLBACK_HOST   "stun.l.google.com"
#define ML_STUN_FALLBACK_PORT   19302
#define ML_STUN_MAX_RETRIES     3
#define ML_STUN_RETRY_INTERVAL_MS   2000

/* STUN timing */
#define ML_STUN_RETRANSMIT_MS           100
#define ML_STUN_TOTAL_TIMEOUT_MS        5000
#define ML_STUN_RESTUN_INTERVAL_MS      23000

/* Control plane timing */
#define ML_CTRL_WATCHDOG_MS             120000
#define ML_CTRL_BACKOFF_MAX_MS          30000
#define ML_CTRL_KEEPALIVE_MS            60000
/* Stream-liveness watchdog: the mapSession sends a KeepAlive MapResponse
 * roughly every minute (we request KeepAlive=true), so this allows ~5
 * consecutive misses before declaring the session dead. Deliberately much
 * longer than ML_CTRL_WATCHDOG_MS — that one guards the whole transport,
 * this one guards the map stream specifically (#32). */
#define ML_CTRL_STREAM_STALE_MS         300000

/* DERP relay liveness (#33). The 3-attempt connect bursts are only re-armed
 * by a coord (re)connect or an incoming DERPMap — neither fires while coord
 * sits in COORD_LONG_POLL, so the writer task must own its own recovery:
 * retry forever on exponential backoff, and treat RX silence on a
 * "connected" socket as a dead link (DERP servers keepalive every ~15-60s). */
#define ML_DERP_RETRY_MIN_MS            5000
#define ML_DERP_RETRY_MAX_MS            60000
#define ML_DERP_STALE_MS                90000

/* Large tailnet buffer sizes (PSRAM-allocated, configurable via menuconfig) */
#define ML_H2_BUFFER_SIZE       (CONFIG_ML_H2_BUFFER_SIZE_KB * 1024)
#define ML_JSON_BUFFER_SIZE     (CONFIG_ML_JSON_BUFFER_SIZE_KB * 1024)

/* Noise protocol */
#define ML_NOISE_KEY_LEN        32
#define ML_NOISE_MAC_LEN        16
#define ML_NOISE_NONCE_LEN      12
#define ML_NOISE_HASH_LEN       32

/* ============================================================================
 * Zero-Copy WG Types (Kconfig: CONFIG_ML_ZERO_COPY_WG)
 *
 * When enabled, the DISCO UDP socket uses a raw lwIP PCB callback instead of
 * a BSD socket. WG packets go directly to wireguardif_network_rx() (zero copy).
 * DISCO packets are buffered in a lock-free SPSC ring for the wg_mgr task.
 * ========================================================================== */

#ifdef CONFIG_ML_ZERO_COPY_WG

#define ML_ZC_DISCO_RING_SIZE   16      /* Must be power of 2 */
#define ML_ZC_DISCO_MAX_PKT     256     /* Max DISCO packet size in ring */
#define ML_ZC_TX_POOL_SIZE      24      /* Outbound send pool depth */

/* SPSC ring entry for DISCO packets (PCB callback → wg_mgr task) */
typedef struct {
    uint8_t data[ML_ZC_DISCO_MAX_PKT];
    uint16_t len;
    uint32_t src_ip_nbo;    /* Network byte order (from lwIP) */
    uint16_t src_port;      /* Host byte order (from lwIP) */
} ml_zc_disco_entry_t;

/* Outbound TX context for tcpip_callback send */
typedef struct {
    struct udp_pcb *pcb;
    uint8_t data[ML_MAX_PACKET_SIZE];
    uint16_t len;
    ip_addr_t dest;
    uint16_t port;
} ml_zc_tx_ctx_t;

/* Zero-copy state embedded in microlink_s */
typedef struct {
    struct udp_pcb *pcb;            /* Raw UDP PCB (replaces disco_sock4) */
    uint16_t local_port;            /* Bound port */

    /* DISCO RX ring buffer (lock-free SPSC) */
    ml_zc_disco_entry_t rx_ring[ML_ZC_DISCO_RING_SIZE];
    volatile uint8_t rx_head;       /* Written by tcpip_thread */
    volatile uint8_t rx_tail;       /* Written by wg_mgr task */

    /* TX send pool (microlink → tcpip_thread) */
    ml_zc_tx_ctx_t tx_pool[ML_ZC_TX_POOL_SIZE];
    volatile uint8_t tx_head;       /* Written by wg_mgr task */
    volatile uint8_t tx_tail;       /* Written by tcpip_thread */
} ml_zerocopy_t;

#endif /* CONFIG_ML_ZERO_COPY_WG */

/* ============================================================================
 * Event Group Bits
 * ========================================================================== */

#define ML_EVT_WIFI_CONNECTED       BIT0
#define ML_EVT_COORD_REGISTERED     BIT1
#define ML_EVT_DERP_CONNECTED       BIT2
#define ML_EVT_WG_READY             BIT3
#define ML_EVT_PEERS_AVAILABLE      BIT4
#define ML_EVT_STUN_COMPLETE        BIT5
#define ML_EVT_SHUTDOWN_REQUEST     BIT6
#define ML_EVT_DERP_RECONNECT       BIT7
#define ML_EVT_DERP_CONNECT_REQ     BIT8

/* ============================================================================
 * Queue Message Types
 * ========================================================================== */

/* DERP TX queue item - packet to send via DERP relay */
typedef struct {
    uint8_t dest_pubkey[32];    /* Destination peer's public key */
    uint8_t *data;              /* Heap-allocated payload (caller frees on failure) */
    size_t len;                 /* Payload length */
    uint8_t frame_type;         /* DERP frame type (0x04 = SendPacket) */
    uint8_t conn_idx;           /* Non-SendPacket frames: 0 = home, n = derp_extra[n-1] */
} ml_derp_tx_item_t;

/* Received packet (from net_io to disco/wg queues) */
typedef struct {
    uint8_t *data;              /* Heap-allocated packet data */
    size_t len;                 /* Packet length */
    uint32_t src_ip;            /* Source IP (for UDP packets) */
    uint16_t src_port;          /* Source port (for UDP packets) */
    uint8_t src_pubkey[32];     /* Source peer key (for DERP packets) */
    bool via_derp;              /* true if received via DERP, false if direct UDP */
} ml_rx_packet_t;

/* Coordination command */
typedef enum {
    ML_CMD_CONNECT,             /* Start registration */
    ML_CMD_DISCONNECT,          /* Graceful disconnect */
    ML_CMD_UPDATE_ENDPOINTS,    /* Send endpoint update to control plane */
    ML_CMD_FORCE_RECONNECT,     /* Force reconnection (after DERP failure, etc.) */
} ml_coord_cmd_t;

/* Peer update (from coord to wg_mgr) */
typedef struct {
    enum {
        ML_PEER_ADD,
        ML_PEER_REMOVE,
        ML_PEER_UPDATE_ENDPOINT,
        /* Bracket the peers of one MapResponse (Peers / PeersChanged and the
         * PeersRemoved / PeersChangedPatch that follow). No peer data. */
        ML_PEER_LIST_BEGIN,
        ML_PEER_LIST_END,
        /* A full netmap is in the table without a list of its own: an empty
         * tailnet ("Node" but no "Peers"), or the retry of a count whose
         * ML_PEER_LIST_END could not be queued. Never sweeps parked peers. */
        ML_PEER_NETMAP_EMPTY,
    } action;
    uint32_t vpn_ip;
    uint8_t public_key[32];
    uint8_t disco_key[32];
    char hostname[64];
    uint16_t derp_region;
    /* Endpoints */
    struct {
        uint32_t ip;
        uint16_t port;
        bool is_ipv6;
    } endpoints[ML_MAX_ENDPOINTS];
    int endpoint_count;
    bool is_exit_node;          /* Peer advertises 0.0.0.0/0 in AllowedIPs */
    /* Subnet routes advertised by the peer (non-CGNAT, non-0.0.0.0/0). */
    microlink_route_t subnet_routes[MICROLINK_MAX_PEER_ROUTES];
    uint8_t subnet_route_count;
    /* Tailscale netmap Node.Online tri-state. has_online=false means the
     * MapResponse did not include this field and the current value should be
     * preserved. has_online=true → online holds the authoritative value from
     * the control plane (true = peer is connected to tailnet, false = offline). */
    bool has_online;
    bool online;
    /* Tailscale NodeID — int64 in the wire format. Stored so PeersChangedPatch
     * deltas (which carry only NodeID, not Key) can be matched back to the
     * peer slot. has_node_id distinguishes "not parsed" from "parsed as 0". */
    bool has_node_id;
    uint64_t node_id;
    /* ML_PEER_LIST_BEGIN: the list is a full "Peers" list, so a peer missing
     * from it has left the tailnet. ML_PEER_LIST_END: the same, and every
     * listed peer was queued; only then may wg_mgr drop unlisted records. */
    bool authoritative;
    /* Which MapResponse's peer list this entry belongs to: set by coord on
     * ML_PEER_LIST_BEGIN / END and on the list's own ADDs and sweep
     * removals; 0 on everything else (PeersRemoved, patches, markers of
     * responses without a list). wg_mgr's end-of-list timer is restarted
     * only by the open list's own entries. */
    uint32_t list_seq;
} ml_peer_update_t;

/* ============================================================================
 * Peer State (owned exclusively by wg_mgr task)
 * ========================================================================== */

typedef struct {
    /* Identity */
    uint32_t vpn_ip;
    uint8_t public_key[32];
    uint8_t disco_key[32];
    char hostname[64];
    bool active;

    /* Endpoints */
    struct {
        uint32_t ip;
        uint16_t port;
        bool is_ipv6;
    } endpoints[ML_MAX_ENDPOINTS];
    int endpoint_count;
    uint16_t derp_region;

    /* DISCO state (rate limiting) */
    uint64_t last_ping_sent_ms;     /* Last DISCO ping we sent */
    uint64_t last_pong_recv_ms;     /* Last DISCO pong we received */
    uint64_t trust_until_ms;        /* Direct path trusted until */
    uint64_t last_send_ms;          /* Last data sent to this peer */
    uint64_t last_upgrade_ms;       /* Last path upgrade attempt */
    uint64_t last_cmm_rx_ms;        /* Last CallMeMaybe-triggered ping burst (floor) */
    uint64_t best_last_pong_ms;     /* Last direct PONG that came from best_ip:best_port itself */

    /* DISCO shared secret with this peer (NaCl box beforenm of our disco
     * private key and the peer's disco key), derived once and reused for
     * every DISCO packet in both directions -- reference client:
     * discoInfo.sharedKey. It used to be recomputed per packet: one X25519,
     * ~16 ms on an ESP32-S3, which is what made every DISCO packet and every
     * manager tick with two heartbeats in it expensive. disco_shared_for[]
     * remembers the disco key it was derived from, so a rotation arriving by
     * any netmap path re-derives it on next use. */
    uint8_t disco_shared[32];
    uint8_t disco_shared_for[32];
    bool disco_shared_valid;

    /* Best direct path */
    uint32_t best_ip;
    uint16_t best_port;
    bool has_direct_path;

    /* WireGuard peer index in wireguard-lwip */
    int wg_peer_index;

    /* On-demand handshake retry timestamp. When a direct DISCO PONG arrives
     * for a peer without an active WG session, we fire a one-shot handshake
     * init. The original implementation set a single boolean and never tried
     * again — a lost or unanswered init left the session forever down.
     * Now: record ml_get_time_ms() of the last attempt and re-fire after
     * INITIAL_HANDSHAKE_RETRY_MS so dropped initiations get a second chance. */
    uint64_t last_init_handshake_ms;

    /* DERP-only fallback (Phase 1.5g): for peers where direct UDP is impossible
     * (e.g. both ends behind the same NAT with no hairpin, or VLAN-isolated). */
    uint64_t peer_added_ms;        /* When this peer entered our state */
    bool derp_fallback_active;     /* Endpoint forced to DERP via update_endpoint(0) */
    uint64_t last_derp_attempt_ms; /* Last wireguardif_connect_derp() retry, for periodic re-fire */

    /* Exit-node advertisement (Phase 1.5e): true if this peer carries
     * 0.0.0.0/0 in AllowedIPs (i.e. tailscale up --advertise-exit-node). */
    bool is_exit_node;

    /* Subnet routes the peer advertises (non-CGNAT, non-default-route).
     * Parsed from AllowedIPs in the netmap and used by the project-side
     * route hook to direct matching destinations into the tunnel. */
    microlink_route_t subnet_routes[MICROLINK_MAX_PEER_ROUTES];
    uint8_t subnet_route_count;

    /* Tailnet liveness from the control plane's Node.Online flag (the same
     * signal the official Tailscale UI uses). Defaults to true on peer
     * insertion until the first MapResponse field clears it. */
    bool online;

    /* Listed in a netmap during this run. false for a peer restored from the
     * NVS cache until the control plane lists it: such a peer is the second
     * choice for eviction when the table is full (evict_offline_peer). */
    bool netmap_confirmed;

    /* Tailscale NodeID — primary key for PeersChangedPatch deltas, which
     * normally carry only NodeID (Key is only sent on key rotation). 0 means
     * we have not seen an ID for this peer yet. */
    uint64_t node_id;
} ml_peer_t;

/* ============================================================================
 * DERP Map Types (parsed from MapResponse, used by coord + STUN)
 * ========================================================================== */

/* Largest HTTP/2 frame we will attempt to reassemble. The wire field is 24-bit
 * (16 MB); anything beyond what fits in one read buffer can never complete. */
#define ML_H2_MAX_FRAME_LEN     32768

#define ML_MAX_DERP_REGIONS     32
#define ML_MAX_DERP_NODES       4

typedef struct {
    char hostname[64];
    char ipv4[16];
    char ipv6[46];
    uint16_t stun_port;     /* 0 = default 3478 */
    uint16_t derp_port;     /* 0 = default 443 */
    bool stun_only;         /* true if node only serves STUN, not DERP */
} ml_derp_node_t;

typedef struct {
    uint16_t region_id;
    char code[8];           /* e.g. "dfw", "nyc", "sfo" */
    char name[24];          /* e.g. "Frankfurt", "New York" — from DERPMap RegionName */
    ml_derp_node_t nodes[ML_MAX_DERP_NODES];
    uint8_t node_count;
    bool avoid;             /* true if region should be avoided */
} ml_derp_region_t;

/* ============================================================================
 * Noise Protocol State (owned exclusively by coord task)
 * ========================================================================== */

typedef struct {
    uint8_t h[ML_NOISE_HASH_LEN];
    uint8_t ck[ML_NOISE_HASH_LEN];
    uint8_t local_static_private[32];
    uint8_t local_static_public[32];
    uint8_t local_ephemeral_private[32];
    uint8_t local_ephemeral_public[32];
    uint8_t remote_static_public[32];
    uint8_t tx_key[ML_NOISE_KEY_LEN];
    uint8_t rx_key[ML_NOISE_KEY_LEN];
    uint64_t tx_nonce;
    uint64_t rx_nonce;
    bool handshake_complete;
} ml_noise_state_t;

/* ============================================================================
 * DERP Connection State
 * ========================================================================== */

typedef struct {
    int sockfd;                     /* Raw TCP socket */
    mbedtls_ssl_context ssl;        /* TLS context (owned exclusively by DERP I/O task) */
    mbedtls_ssl_config ssl_conf;
    volatile bool connected;        /* cleared by the writer before a teardown; the reader re-checks it */
    volatile bool rx_parked;        /* reader sets true when NOT touching the ssl context */
    uint64_t last_recv_ms;          /* For keepalive watchdog */
    /* TLS session saved from the last successful connect so that the next
     * one can be resumed (session ticket) instead of a full handshake.
     * Survives the per-connect free/init of the contexts above; freed in
     * ml_derp_free_saved_session(). */
    mbedtls_ssl_session saved_session;
    bool have_saved_session;
    char saved_session_name[64];    /* relay hostname the session was verified for */
    uint16_t region_id;             /* Extra connections: the region they are open to */
    uint64_t last_used_ms;          /* Extra connections: last RecvPacket or frame we sent */
    uint32_t pkts_tx, pkts_rx;      /* SendPacket / RecvPacket frames since the open (extra connections) */
} ml_derp_conn_t;

/* Extra relay connections to peers' home regions: a region only forwards to
 * clients connected to it (tailscale magicsock keeps one client per region). */
#define ML_DERP_EXTRA_CONNS     2
#define ML_DERP_ROUTES          32
#define ML_DERP_EXTRA_RETRIES   8

/* Which connection last delivered a RecvPacket from a peer (magicsock derpRoute). */
typedef struct {
    uint8_t key[32];
    uint8_t conn;                   /* 0 = empty, else connection index + 1 (index 0 = home, n = derp_extra[n-1]) */
} ml_derp_route_t;

/* ============================================================================
 * Main Context
 * ========================================================================== */

struct microlink_s {
    /* Configuration (immutable after init) */
    microlink_config_t config;

    /* State (atomic reads from any task, writes only from coord) */
    volatile microlink_state_t state;
    volatile uint32_t vpn_ip;

    /* True when load_or_generate_keys() found every keypair in NVS at
     * boot (i.e. this device has a persistent node identity). False
     * when at least one keypair had to be freshly generated — the
     * common case is a never-registered board or one that just went
     * through microlink_factory_reset. */
    bool identity_persistent;

    /* Set by the coord task when it had to replace an expired node key while
     * the WireGuard interface and the DERP session were already set up with
     * the old one - neither can be re-keyed in place, so the application
     * restarts the instance (the new key is in NVS by then). */
    volatile bool restart_requested;

    /* Identity from the last RegisterResponse — for display only. A failed
     * registration is detected from RegisterResponse.Error / NodeKeyExpired /
     * AuthURL (the fields the reference client acts on), NOT from this block:
     * User.ID=0 is normal for auth-key and tag-owned nodes, and DisplayName is
     * documented as an override, so empty is the usual case.
     *
     * register_user_id semantics:
     *   -1 = no RegisterResponse parsed yet this boot
     *    0 = registered with no bound user (auth-key or tag-owned) — NORMAL
     *   >0 = a real user; register_user_name holds the display name */
    int  register_user_id;
    char register_user_name[48];

    /* Event group (cross-task synchronization) */
    EventGroupHandle_t events;

    /* Task handles */
    TaskHandle_t net_io_task;
    TaskHandle_t derp_tx_task;
    TaskHandle_t derp_rx_task;
    TaskHandle_t coord_task;
    TaskHandle_t wg_mgr_task;
    /* Tasks started by microlink_start() that have not signed off yet
     * (ml_task_exiting). microlink_stop() waits for this to reach zero
     * instead of sleeping a fixed 3 s and hoping: a coord task still inside
     * poll_map_update() when microlink_destroy() freed the instance was a
     * use-after-free PANIC on the reference router (reconnect burst). */
    volatile int tasks_alive;
    bool stop_incomplete;           /* a task outlived the stop wait: destroy must not free */

    /* Queues */
    QueueHandle_t derp_tx_queue;        /* -> derp_tx task */
    QueueHandle_t disco_rx_queue;       /* net_io -> wg_mgr */
    QueueHandle_t wg_rx_queue;          /* net_io -> wg_mgr */
    QueueHandle_t stun_rx_queue;        /* net_io -> coord */
    QueueHandle_t coord_cmd_queue;      /* any -> coord */
    QueueHandle_t peer_update_queue;    /* coord -> wg_mgr */

    /* Keys (loaded at init, read-only after) */
    uint8_t machine_private_key[32];    /* Noise machine key */
    uint8_t machine_public_key[32];
    uint8_t wg_private_key[32];         /* WireGuard key */
    uint8_t wg_public_key[32];
    uint8_t disco_private_key[32];      /* DISCO key */
    uint8_t disco_public_key[32];

    /* DERP connection (owned exclusively by DERP I/O task after connect) */
    /* Connection setup by coord task, then handed to DERP I/O task */
    ml_derp_conn_t derp;
    /* Extra relay connections, opened and closed by the DERP I/O task on demand.
     * derp_route: written by the RX path and the I/O task under a spinlock.
     * derp_extra_retry: regions whose open failed, not retried until until_ms. */
    /* Allocated in microlink_init() only on boards with PSRAM, else NULL and
     * derp_extra_n is 0: without PSRAM the context lives in internal RAM,
     * where the two unused TLS contexts cost memory the tailnet map needs. */
    ml_derp_conn_t *derp_extra;         /* derp_extra_n entries */
    ml_derp_route_t *derp_route;        /* ML_DERP_ROUTES entries */
    uint8_t derp_extra_n;
    uint8_t derp_route_next;
    struct {
        uint16_t region;
        uint64_t until_ms;
    } derp_extra_retry[ML_DERP_EXTRA_RETRIES];

    /* Sockets for net_io select() loop */
    int disco_sock4;                    /* UDP socket for DISCO + direct WG */
    int disco_sock6;                    /* IPv6 UDP socket (-1 if unavailable) */
    int stun_sock;                      /* UDP socket for STUN */
    uint16_t disco_local_port;          /* Bound port for disco_sock4 */

    /* Coordination socket (owned exclusively by coord task) */
    int coord_sock;
    bool       use_tls;                 /* true if login_server URL is https:// */
    esp_tls_t *coord_tls;               /* NULL when use_tls is false */
    uint32_t h2_next_stream_id;         /* Next H2 stream ID for endpoint updates (odd, starts at 7) */

    /* WireGuard netif (owned exclusively by wg_mgr task) */
    void *wg_netif;

    /* Upstream (physical STA) netif to pin the ESP's OWN control-plane +
     * DERP sockets to, set by microlink_pin_wg_output_netif() in exit-node
     * mode. When an exit node is active main flips netif_default to the WG
     * tunnel; our self-origin control/DERP TCP must still egress the real
     * uplink (else errno EHOSTUNREACH / MBEDTLS_ERR_NET_SEND_FAILED). NULL
     * = exit-node off → netif_default is already the STA, no pin needed.
     * Mirrors tailscale Go's bindToDevice for the control + DERP dialers. */
    void *upstream_netif;

    /* Peers (owned exclusively by wg_mgr task) */
    ml_peer_t peers[ML_MAX_PEERS];
    int peer_count;
    /* Full netmaps applied to the peer table (microlink_netmaps_applied()).
     * Written by wg_mgr only. */
    volatile uint32_t netmaps_applied;
    /* coord: the count marker of an applied netmap could not be queued; it
     * is sent with the next MapResponse. */
    bool netmap_count_pending;

    /* STUN results (written by coord, read by coord only) */
    uint32_t stun_public_ip;
    uint16_t stun_public_port;
    uint32_t last_ep_update_hash;   /* FNV-1a of the last endpoint update sent to control; 0 = none this session */

    /* STUN server cache (pre-resolved IPs, host byte order) */
    uint32_t stun_primary_ip;       /* derp9.tailscale.com resolved IPv4 */
    uint32_t stun_fallback_ip;      /* stun.l.google.com resolved IPv4 */
    uint8_t stun_retry_count;       /* Retries on current server */
    bool stun_using_fallback;       /* true if probing fallback server */
    uint64_t stun_last_probe_ms;    /* Timestamp of last probe sent */

    /* IPv6 STUN */
    int stun_sock6;                 /* IPv6 UDP socket for STUN (-1 if unavailable) */
    uint8_t stun_primary_ip6[16];   /* derp9.tailscale.com resolved IPv6 */
    uint8_t stun_public_ip6[16];    /* Our public IPv6 from STUN */
    uint16_t stun_public_port6;     /* Our public IPv6 port from STUN */
    bool stun_has_ipv6;             /* true if IPv6 STUN result available */

    /* Symmetric NAT detection */
    uint16_t stun_secondary_port;   /* Mapped port from second STUN server */
    bool stun_nat_checked;          /* true if symmetric NAT check completed */
    uint32_t stun_nat_ref_ip;       /* STUN server of the first mapping the check compares against */
    uint16_t stun_nat_ref_port;     /* our mapped port as that server saw it */
    uint8_t stun_nat_tries;         /* probes sent to a second server for the check */
    bool nat_mapping_varies;        /* true = symmetric NAT (direct won't work) */

    /* DERP map (parsed from MapResponse, owned by coord task) */
    ml_derp_region_t derp_regions[ML_MAX_DERP_REGIONS];
    uint8_t derp_region_count;
    uint16_t derp_home_region;     /* Currently active region (netcheck override may have replaced the default) */
    uint16_t derp_region_default;  /* Configured default region — config.preferred_derp_region or ML_DERP_REGION fallback. The control plane itself does NOT send an independent suggestion; tailscale Go semantics. */

    /* Most recent netcheck RTT measurements per derp_regions[] slot.
     * Same index as derp_regions; 0 = no measurement / timed out. */
    uint16_t derp_rtt_ms[ML_MAX_DERP_REGIONS];
    bool netinfo_dirty;            /* derp_home_region changed since the last Hostinfo the control plane saw */
    bool wg_tx_copyfree;           /* WireGuard TX: encrypt in place in the outgoing pbuf (true) or build + copy (false) */
    /* The DERPMap the last netcheck measured (fingerprint of region ids,
     * node hostnames and STUN ports), when it ran and what it picked - a
     * DERPMap arriving again unchanged on the stream reuses the result
     * instead of blocking the coord task for another sweep. */
    uint32_t netcheck_map_fp;
    uint64_t netcheck_done_ms;
    uint16_t netcheck_best;
    bool netcheck_home_picked;     /* netcheck override has chosen the home region in this run (the first pick is not sticky) */

    /* ml_get_time_ms() value when state last transitioned to CONNECTED. 0 means
     * this instance has never been connected; it is NOT cleared when the
     * control connection drops (#90 relies on that: "a map of this run is
     * held"). Used for the GUI tailnet uptime row. */
    uint64_t connected_at_ms;
    bool lp_full_map_owed;         /* the fetch was skipped at this reconnect (#90): the stream's first full map replaces it */
    bool map_stale;                /* ...and that map did not fit either: the map held may miss what changed during the outage */
    bool node_info_stale;          /* a stream map was skipped (no memory) after our Node was last read: the key expiry held may be outdated */
    uint8_t ctrl_nomem_streak;     /* consecutive control sessions that ended because a receive buffer could not be allocated (#90) */

    /* ml_get_time_ms() captured at the top of the DERP I/O task's most
     * recent loop iteration. A frozen value means that task is wedged in
     * a socket call — external diagnostics watch the climbing age to catch
     * the silent control-plane stall. Written every loop by the DERP task,
     * read cross-task (volatile, 64-bit read may tear but a stale ms
     * sample is harmless for an age computation). */
    volatile uint64_t derp_last_heartbeat_ms;

    /* ml_get_time_ms() of the most recent frame RECEIVED from the control
     * plane on the long-poll H2 stream (PONG, server PING, SETTINGS,
     * keepalive, or a real MapResponse) — i.e. genuine proof the server is
     * still talking to us. Distinct from the coord task's last_activity_ms
     * watchdog, which is ALSO reset by our own 5 s PING *send* and therefore
     * stays fresh even when the connection has gone half-open / black-hole
     * (the 2026-05-26 wedge: web shows Connected while the control plane
     * marks us offline). The SD recorder samples now - ctrl_last_rx_ms as
     * coord_age, so a climbing value pinpoints exactly that silent stall. */
    volatile uint64_t ctrl_last_rx_ms;

    /* ml_get_time_ms() of the most recent DATA frame received on the
     * long-poll map stream (H2 stream 5) specifically — real MapResponses
     * and the ~60 s mapSession keepalives, NOTHING else. Unlike
     * ctrl_last_rx_ms this is NOT advanced by transport-level chatter
     * (PONGs to our own 5 s PINGs, SETTINGS), so it keeps climbing when a
     * front end / load balancer keeps the HTTP/2 connection alive while
     * the server-side mapSession is already gone — the #32 failure: node
     * "offline" in the admin console for hours, device thinks all is well.
     * The COORD_LONG_POLL stream watchdog reconnects off this clock. */
    volatile uint64_t ctrl_stream_rx_ms;

    /* Long-poll MapResponse reassembly buffer. The streamed map session is length-prefixed; see
     * tailscale/control/controlclient/direct.go:1304-1311, which reads a 4-byte LITTLE-ENDIAN size
     * and then exactly that many bytes. A message can span several H2 DATA frames and several Noise
     * frames, so the reader must accumulate — do_map_exchange already does, for the reason its own
     * comment gives ("a single H2 frame can span multiple Noise frames"); the long-poll path did not. */
    /* HTTP/2 frame reassembly for the long-poll socket. A DATA frame whose
     * payload is split across two reads must be completed, not dropped. */
    uint8_t *h2_acc;
    size_t   h2_acc_len;
    size_t   h2_acc_cap;     /* allocated size (#48: not fixed without PSRAM) */

    uint8_t *lp_acc;         /* PSRAM: ML_JSON_BUFFER_SIZE + 1, lazily allocated;
                              * no PSRAM (#48): grown on demand, freed when empty */
    size_t   lp_acc_len;
    size_t   lp_acc_cap;     /* allocated size */
    /* No PSRAM: the buffer for the first tailnet map, taken at init while the
     * heap is at its emptiest (see ml_coord_reserve_map_buffer). */
    uint8_t *map_reserve;
    size_t   map_reserve_cap;
    size_t   lp_skip;        /* #48, no PSRAM: bytes of a too-large message still to discard */

    /* Key expiry (parsed from MapResponse self-node) */
    int64_t key_expiry_epoch;       /* Unix epoch seconds, 0 = no expiry */
    bool key_expired;               /* Node.Expired, or KeyExpiry reached by the control clock */
    /* MapResponse.ControlTime: the control plane's clock, so that KeyExpiry
     * can be checked without a synced local clock (the reference client does
     * the same). Advanced locally from the moment it was received. */
    int64_t control_time_epoch;     /* 0 = never received */
    uint64_t control_time_rx_ms;

    /* Resolved timing (set during init from config, 0 = default) */
    uint32_t t_disco_heartbeat_ms;
    uint32_t t_stun_interval_ms;
    uint32_t t_ctrl_watchdog_ms;

    /* Callbacks */
    microlink_state_cb_t state_cb;
    void *state_cb_data;
    microlink_peer_cb_t peer_cb;
    void *peer_cb_data;
    microlink_data_cb_t data_cb;
    void *data_cb_data;

    /* HTTP Config Server (peer allowlist, runtime settings) */
    ml_config_ctx_t *config_httpd;

    /* NVS-backed config string storage (auth_key/device_name pointers in
     * microlink_config_t are redirected here when NVS settings exist) */
    char nvs_auth_key[96];
    char nvs_device_name[48];

    /* Control plane host override (empty = use ML_CTRL_HOST default).
     * Set from NVS at boot for Headscale/Ionscale/custom coordinators,
     * or from microlink_config_t.ctrl_host when supplied directly. */
    char ctrl_host[64];

    /* Parsed host and port from ctrl_host (filled lazily by do_tcp_connect).
     * ctrl_host_parsed is the bare hostname/IP, ctrl_port_str the port as
     * decimal string (default "80" http / "443" https), ctrl_host_hdr is the
     * value to use in HTTP "Host:" / HTTP/2 ":authority" (host, plus ":port"
     * iff non-default). */
    char ctrl_host_parsed[64];
    char ctrl_port_str[8];
    char ctrl_host_hdr[72];

    /* Noise server static public key fetched from the custom control plane
     * via GET /key?v=<ML_CTRL_PROTOCOL_VER>. Valid only when ctrl_noise_pubkey_valid is true;
     * otherwise ml_noise_init falls back to the hardcoded Tailscale SaaS
     * server key. */
    uint8_t ctrl_noise_pubkey[32];
    bool ctrl_noise_pubkey_valid;

    /* Subnet routes to advertise on register (Hostinfo.RoutableIPs).
     * Newline-separated CIDR string copied from microlink_config_t.advertise_routes.
     * Empty = no routes hirdetve. */
    char advertise_routes[256];

    /* Debug flags (bitmask from NVS, checked at runtime for verbose logging) */
    uint8_t debug_flags;  /* bit 0: DISCO, bit 1: WG, bit 2: DERP, bit 3: coord */

#ifdef CONFIG_ML_ZERO_COPY_WG
    /* Zero-copy WG: raw PCB replaces disco_sock4 BSD socket */
    ml_zerocopy_t zc;
#endif
};

/* ============================================================================
 * Internal Function Declarations (per-module)
 * ========================================================================== */

/* ml_net_io.c */
void ml_net_io_task(void *arg);

/* ml_derp.c */
void ml_derp_tx_task(void *arg);
void ml_derp_rx_task(void *arg);
esp_err_t ml_derp_connect(microlink_t *ml);
esp_err_t ml_wg_set_tx_copyfree(microlink_t *ml, bool on);
void ml_derp_disconnect(microlink_t *ml);

/* Every microlink task calls this as its LAST statement before
 * vTaskDelete(NULL): after it returns the task must not touch ml again,
 * because microlink_stop() may already be tearing the instance down. */
void ml_task_exiting(microlink_t *ml);
/* Keep the time stored in NVS ahead of our handshake timestamps. Called every
 * few seconds while the instance runs. */
void ml_tai64n_keep_ahead(void);
/* Generate a new WireGuard (node) keypair and persist it; the control plane
 * said the old one expired. */
void ml_rotate_node_key(microlink_t *ml);

/* ml_derp.c: drop the TLS session saved for resumption (destroy path). */
void ml_derp_free_saved_session(microlink_t *ml);
esp_err_t ml_derp_queue_send(microlink_t *ml, const uint8_t *dest_key,
                              const uint8_t *data, size_t len);

/* ml_coord.c */
void ml_coord_task(void *arg);
/* No PSRAM: take the buffer for the first tailnet map now, sized from the last map received. */
void ml_coord_reserve_map_buffer(microlink_t *ml);
/* Pin a freshly-created BSD socket (control-plane or DERP) to ml->upstream_netif
 * via SO_BINDTODEVICE so the ESP's own self-origin traffic always egresses the
 * physical uplink, never the exit-node WG tunnel. No-op when no upstream is
 * pinned (exit-node off). Defined in ml_coord.c, also called from ml_derp.c. */
void ml_bind_sock_to_upstream(microlink_t *ml, int fd);

/* ml_wg_mgr.c */
void ml_wg_mgr_task(void *arg);
void ml_wg_mgr_send_cmm(microlink_t *ml, uint32_t peer_vpn_ip);
esp_err_t ml_wg_mgr_trigger_handshake(microlink_t *ml, uint32_t dest_vpn_ip);
bool ml_wg_mgr_peer_is_up(microlink_t *ml, uint32_t vpn_ip);

/* ml_stun.c */
esp_err_t ml_stun_resolve_servers(microlink_t *ml);
esp_err_t ml_stun_send_probe(microlink_t *ml, const char *server, uint16_t port);
esp_err_t ml_stun_send_probe_to(microlink_t *ml, uint32_t server_ip, uint16_t port);
esp_err_t ml_stun_send_probe_ipv6(microlink_t *ml, const uint8_t *server_ip6, uint16_t port);

/* DERP region latency probe. Pings every region (one node each) with
 * a STUN binding request in parallel, measures RTT, returns the
 * region_id with the lowest RTT. Returns 0 if nothing responded. */
uint16_t ml_netcheck_pick_best_derp(microlink_t *ml);

/* Whether a region may be the home region: not marked Avoid by the control
 * plane and with at least one node that relays (not STUN-only). */
bool ml_netcheck_region_can_be_home(const ml_derp_region_t *r);

/* Whether the home region in use stays although another region measured
 * faster. The reference client's rule (tailscale net/netcheck,
 * addReportHistoryAndSetPreferredDERP): a region that still answers - a STUN
 * reply (cur_rtt_ms > 0) or a live relay connection - is kept unless the
 * fastest one is at least min_gain_ms AND a third faster. A home-region change
 * is a relay reconnect plus an announcement every peer has to pick up, so two
 * regions a few ms apart must not trade places with every measurement. */
static inline bool ml_netcheck_keep_current(uint16_t cur_rtt_ms, uint16_t best_rtt_ms,
                                            bool cur_reachable, uint32_t min_gain_ms) {
    if (!cur_reachable) return false;
    if ((int64_t)cur_rtt_ms - (int64_t)best_rtt_ms < (int64_t)min_gain_ms) return true;
    if ((uint32_t)best_rtt_ms * 3 > (uint32_t)cur_rtt_ms * 2) return true;
    return false;
}
bool ml_stun_parse_response(const uint8_t *data, size_t len,
                             uint32_t *out_ip, uint16_t *out_port);
bool ml_stun_parse_response_ipv6(const uint8_t *data, size_t len,
                                  uint8_t *out_ip6, uint16_t *out_port);

/* ml_noise.c */
void ml_noise_init(ml_noise_state_t *state,
                    const uint8_t *local_private, const uint8_t *local_public,
                    const uint8_t *remote_public);
esp_err_t ml_noise_write_msg1(ml_noise_state_t *state, uint8_t *out, size_t *out_len);
esp_err_t ml_noise_read_msg2(ml_noise_state_t *state, const uint8_t *msg, size_t len);
esp_err_t ml_noise_encrypt(const uint8_t *key, uint64_t nonce,
                            const uint8_t *ad, size_t ad_len,
                            const uint8_t *plaintext, size_t pt_len,
                            uint8_t *ciphertext);
esp_err_t ml_noise_decrypt(const uint8_t *key, uint64_t nonce,
                            const uint8_t *ad, size_t ad_len,
                            const uint8_t *ciphertext, size_t ct_len,
                            uint8_t *plaintext);

/* ml_h2.c */
int ml_h2_build_headers_frame(uint8_t *out, size_t out_size,
                               const char *method, const char *path,
                               const char *authority, const char *content_type,
                               uint32_t stream_id, bool end_stream);
int ml_h2_build_data_frame(uint8_t *out, size_t out_size,
                            const uint8_t *data, size_t data_len,
                            uint32_t stream_id, bool end_stream);
int ml_h2_build_preface(uint8_t *out, size_t out_size);
int ml_h2_build_settings_ack(uint8_t *out, size_t out_size);
int ml_h2_build_window_update(uint8_t *out, size_t out_size,
                               uint32_t stream_id, uint32_t increment);

/* ml_peer_nvs.c */
esp_err_t ml_peer_nvs_init(void);
void ml_peer_nvs_deinit(void);
esp_err_t ml_peer_nvs_save(const ml_peer_t *peer);
int ml_peer_nvs_load_all(ml_peer_t *peers, int max_peers);

/* Parked peer list (ml_wg_mgr.c), for microlink_get_parked_peer_*(). */
int  ml_wg_mgr_parked_slots(void);
bool ml_wg_mgr_parked_get(int index, microlink_parked_peer_info_t *out);
esp_err_t ml_peer_nvs_remove(const uint8_t public_key[32]);
esp_err_t ml_peer_nvs_clear(void);

#ifdef CONFIG_ML_ZERO_COPY_WG
/* ml_zerocopy.c */
esp_err_t ml_zerocopy_init(microlink_t *ml);
void ml_zerocopy_deinit(microlink_t *ml);
esp_err_t ml_zerocopy_send(microlink_t *ml, const uint8_t *data, size_t len,
                            uint32_t dest_ip, uint16_t dest_port);
#endif

/* Utility */
uint64_t ml_get_time_ms(void);

/* ============================================================================
 * Network Socket Wrappers — Route through AT sockets when cellular active
 *
 * These inline functions check ml_at_socket_is_ready() and route socket calls
 * to either the normal BSD socket API (WiFi/lwIP) or the AT socket bridge
 * (cellular SIM7600 internal TCP/IP stack).
 * ========================================================================== */

#include "ml_at_socket.h"

#ifdef CONFIG_ML_ENABLE_CELLULAR
#include <sys/socket.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>

static inline int ml_socket(int domain, int type, int protocol) {
    if (ml_at_socket_is_ready() && (domain == AF_INET || domain == AF_INET6))
        return ml_at_socket(domain, type, protocol);
    return socket(domain, type, protocol);
}

static inline int ml_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    if (ml_at_socket_is_at_fd(fd))
        return ml_at_connect(fd, addr, len);
    return connect(fd, addr, len);
}

static inline ssize_t ml_send(int fd, const void *buf, size_t len, int flags) {
    if (ml_at_socket_is_at_fd(fd))
        return ml_at_send(fd, buf, len, flags);
    return send(fd, buf, len, flags);
}

static inline ssize_t ml_recv(int fd, void *buf, size_t len, int flags) {
    if (ml_at_socket_is_at_fd(fd))
        return ml_at_recv(fd, buf, len, flags);
    return recv(fd, buf, len, flags);
}

static inline ssize_t ml_sendto(int fd, const void *buf, size_t len, int flags,
                                 const struct sockaddr *addr, socklen_t addrlen) {
    if (ml_at_socket_is_at_fd(fd))
        return ml_at_sendto(fd, buf, len, flags, addr, addrlen);
    return sendto(fd, buf, len, flags, addr, addrlen);
}

static inline ssize_t ml_recvfrom(int fd, void *buf, size_t len, int flags,
                                    struct sockaddr *addr, socklen_t *addrlen) {
    if (ml_at_socket_is_at_fd(fd))
        return ml_at_recvfrom(fd, buf, len, flags, addr, addrlen);
    return recvfrom(fd, buf, len, flags, addr, addrlen);
}

static inline int ml_close_sock(int fd) {
    if (ml_at_socket_is_at_fd(fd))
        return ml_at_close(fd);
    return close(fd);
}

static inline int ml_bind(int fd, const struct sockaddr *addr, socklen_t len) {
    if (ml_at_socket_is_at_fd(fd))
        return ml_at_bind(fd, addr, len);
    return bind(fd, addr, len);
}

static inline int ml_setsockopt(int fd, int level, int optname,
                                  const void *optval, socklen_t optlen) {
    if (ml_at_socket_is_at_fd(fd))
        return ml_at_setsockopt(fd, level, optname, optval, optlen);
    return setsockopt(fd, level, optname, optval, optlen);
}

static inline int ml_fcntl(int fd, int cmd, int arg) {
    if (ml_at_socket_is_at_fd(fd))
        return ml_at_fcntl(fd, cmd, arg);
    return fcntl(fd, cmd, arg);
}

static inline int ml_select_fds(int nfds, fd_set *rd, fd_set *wr,
                                  fd_set *ex, struct timeval *tv) {
    /* If any FD in the sets is an AT socket, use AT select */
    if (ml_at_socket_is_ready() && nfds > ML_AT_SOCK_FD_BASE)
        return ml_at_select(nfds, rd, wr, ex, tv);
    return select(nfds, rd, wr, ex, tv);
}

static inline int ml_getaddrinfo(const char *host, const char *svc,
                                   const struct addrinfo *hints,
                                   struct addrinfo **res) {
    if (ml_at_socket_is_ready())
        return ml_at_getaddrinfo(host, svc, hints, res);
    return getaddrinfo(host, svc, hints, res);
}

static inline void ml_freeaddrinfo(struct addrinfo *res) {
    /* AT socket addrinfo is also malloc'd, free works for both */
    if (ml_at_socket_is_ready()) {
        ml_at_freeaddrinfo(res);
        return;
    }
    freeaddrinfo(res);
}

/* write/read for mbedTLS BIO compatibility */
static inline ssize_t ml_write_sock(int fd, const void *buf, size_t len) {
    if (ml_at_socket_is_at_fd(fd))
        return ml_at_write(fd, buf, len);
    return write(fd, buf, len);
}

static inline ssize_t ml_read_sock(int fd, void *buf, size_t len) {
    if (ml_at_socket_is_at_fd(fd))
        return ml_at_read(fd, buf, len);
    return read(fd, buf, len);
}

#else
/* Non-cellular builds: direct pass-through (zero overhead) */
#define ml_socket       socket
#define ml_connect      connect
#define ml_send         send
#define ml_recv         recv
#define ml_sendto       sendto
#define ml_recvfrom     recvfrom
#define ml_close_sock   close
#define ml_bind         bind
#define ml_setsockopt   setsockopt
#define ml_fcntl        fcntl
#define ml_select_fds   select
#define ml_getaddrinfo  getaddrinfo
#define ml_freeaddrinfo freeaddrinfo
#define ml_write_sock   write
#define ml_read_sock    read
#endif /* CONFIG_ML_ENABLE_CELLULAR */

/* PSRAM allocation helper */
static inline void *ml_psram_malloc(size_t size) {
    void *ptr = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!ptr) ptr = malloc(size);
    return ptr;
}

static inline void *ml_psram_calloc(size_t n, size_t size) {
    void *ptr = heap_caps_calloc(n, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!ptr) ptr = calloc(n, size);
    return ptr;
}

#ifdef __cplusplus
}
#endif
