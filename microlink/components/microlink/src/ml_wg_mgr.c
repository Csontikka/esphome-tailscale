/**
 * @file ml_wg_mgr.c
 * @brief WireGuard Manager Task - Peer Management + DISCO
 *
 * Owns ALL peer state exclusively. Handles:
 * - Peer add/remove/update from coord task (via peer_update_queue)
 * - DISCO ping/pong with rate limiting (matching tailscaled timing)
 * - WireGuard peer provisioning via wireguard-lwip
 * - Direct path discovery and endpoint switching
 *
 * Reference: tailscale/wgengine/magicsock/magicsock.go
 *            tailscale/disco/disco.go
 */

#include "microlink_internal.h"
#include "ml_config_httpd.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "lwip/sockets.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/ip4_addr.h"
#include "lwip/ip_addr.h"
#include "lwip/ip.h"
#include "lwip/tcpip.h"
#include "arch/sys_arch.h"   /* sys_thread_tcpip(): are we already on tcpip_thread? */
#include "nacl_box.h"
#include "wireguardif.h"
#include "wireguard.h"
#include "mbedtls/base64.h"
#include <string.h>
#include <errno.h>

/* Forward declaration for zero-copy path */
extern void wireguardif_network_rx(void *arg, struct udp_pcb *pcb,
                                    struct pbuf *p, const ip_addr_t *addr, u16_t port);

static const char *TAG = "ml_wg_mgr";

/* Forward declarations */
static void disco_send_call_me_maybe(microlink_t *ml, int peer_idx);
static void disco_send_ping_to_peer(microlink_t *ml, int peer_idx, bool force);

/* lwIP requires netif state changes to happen in tcpip_thread context.
 * ESP-IDF v5.5+ asserts this strictly (LWIP_ASSERT_CORE_LOCKED). With
 * CONFIG_LWIP_TCPIP_CORE_LOCKING=n we cannot LOCK_TCPIP_CORE() the
 * wg_mgr task, so route the lifecycle calls through wg_tcpip_sync (below). */
/* Run fn(arg) on the TCPIP thread and wait for it to finish. NOT
 * tcpip_callback_with_block(): that only blocks on posting the message, so a
 * caller that goes on to free the netif races the TCPIP thread that has not
 * yet unlinked it from netif_list -- a use-after-free seen as heap corruption
 * in ip4_route / dhcp_coarse_tmr / nd6_tmr on uplink roams in the
 * Csontikka/microlink fork (ee47277 + a85e8c4, 2026-10-20). */
struct wg_tcpip_call { void (*fn)(void *); void *arg; };
static esp_err_t wg_tcpip_exec_wrap(void *ctx)
{
    struct wg_tcpip_call *c = (struct wg_tcpip_call *)ctx;
    c->fn(c->arg);
    return ESP_OK;
}
static void wg_tcpip_sync(void (*fn)(void *), void *arg)
{
    struct wg_tcpip_call c = { .fn = fn, .arg = arg };
    esp_err_t e = esp_netif_tcpip_exec(wg_tcpip_exec_wrap, &c);
    if (e != ESP_OK) ESP_LOGE(TAG, "esp_netif_tcpip_exec failed: %s", esp_err_to_name(e));
}

static void wg_netif_bring_up_cb(void *ctx)
{
    struct netif *netif = (struct netif *)ctx;
    /* Splice into lwIP's netif_list here too (bypassing netif_add, which
     * wants an init callback): the list is core state like the flags below,
     * and this used to run inline on the wg_mgr task (upstream PR #28). */
    netif->next = netif_list;
    netif_list = netif;
    netif_set_up(netif);
    netif_set_link_up(netif);
}

/* wireguardif_init creates and binds the device's UDP PCB and arms the
 * periodic timer: PCB and timeout list are TCPIP-thread state too. */
struct wg_init_ctx { struct netif *netif; err_t err; };
static void wg_netif_init_cb(void *ctx)
{
    struct wg_init_ctx *c = (struct wg_init_ctx *)ctx;
    c->err = wireguardif_init(c->netif);
}

/* Teardown mirror of the above: link down, down, out of the list, and the
 * WireGuard device (its UDP PCB included, its timer disarmed) released, all
 * on the TCPIP thread. */
static void wg_netif_take_down_cb(void *ctx)
{
    struct netif *netif = (struct netif *)ctx;
    netif_set_link_down(netif);
    netif_set_down(netif);
    netif_remove(netif);
    wireguardif_free(netif);
}

/* Same TCPIP-context rule applies to udp_new() and any UDP-PCB field writes.
 * Allocate the WG output PCB (and stamp its local_port + tos) on the lwIP
 * thread so the asserts in udp.c don't fire on ESP-IDF v5.5+. */
static uint16_t s_wg_local_port = 51820;   /* source port of WG output = port of the DISCO socket */
static void wg_udp_pcb_create_cb(void *ctx)
{
    struct udp_pcb **out = (struct udp_pcb **)ctx;
    /* Kept across VPN restarts: only the source port is set again then (it
     * changes when the bind had to fall back to an ephemeral port). */
    struct udp_pcb *pcb = *out ? *out : udp_new();
    if (pcb) {
        /* Source port matches the DISCO socket; tos=0xB8 = DSCP 46 (EF) */
        pcb->local_port = s_wg_local_port;
        pcb->tos = 0xB8;
    }
    *out = pcb;
}

/* DISCO message types */
#define DISCO_MSG_PING          0x01
#define DISCO_MSG_PONG          0x02
#define DISCO_MSG_CALL_ME_MAYBE 0x03

/* DISCO magic bytes: "TS" + sparkles emoji UTF-8 */
static const uint8_t DISCO_MAGIC[6] = { 'T', 'S', 0xf0, 0x9f, 0x92, 0xac };

#define DISCO_TXID_LEN 12
#define DISCO_NONCE_LEN 24

/* Check if an IP (host byte order) is a LAN address */
static inline bool is_lan_ip(uint32_t ip) {
    return ((ip >> 24) == 10) ||                       /* 10.x.x.x */
           ((ip >> 16) == 0xC0A8) ||                   /* 192.168.x.x */
           (((ip >> 16) & 0xFFF0) == 0xAC10);          /* 172.16-31.x.x */
}

/* Pending DISCO probe tracking */
typedef struct {
    uint8_t txid[DISCO_TXID_LEN];
    uint32_t dest_ip;
    uint16_t dest_port;
    uint64_t sent_ms;
    int peer_index;
    bool active;
} disco_probe_t;

#define MAX_PENDING_PROBES 32
static disco_probe_t pending_probes[MAX_PENDING_PROBES];

/* A slot that changes hands: a PONG for a probe sent to the old peer must
 * not be credited to the new one (it would set that peer's direct path to
 * the old peer's address). */
static void drop_probes_for_slot(int peer_idx) {
    for (int i = 0; i < MAX_PENDING_PROBES; i++) {
        if (pending_probes[i].active && pending_probes[i].peer_index == peer_idx) {
            pending_probes[i].active = false;
        }
    }
}

/* ============================================================================
 * Base64 Key Encoding (wireguard-lwip API requires base64 keys)
 * ========================================================================== */

static void key_to_base64(const uint8_t *key, char *b64, size_t b64_size) {
    size_t olen = 0;
    mbedtls_base64_encode((unsigned char *)b64, b64_size, &olen, key, 32);
    b64[olen] = '\0';
}

/* ============================================================================
 * UDP Send Helper — routes via BSD socket or zero-copy PCB
 *
 * All direct DISCO/WG UDP sends go through this function.
 * dest_ip is HOST byte order, dest_port is HOST byte order.
 * ========================================================================== */

static inline bool disco_has_udp_path(const microlink_t *ml) {
#ifdef CONFIG_ML_ZERO_COPY_WG
    if (ml->zc.pcb) return true;
#endif
    return (ml->disco_sock4 >= 0);
}

static int disco_udp_sendto(microlink_t *ml, const uint8_t *data, size_t len,
                             uint32_t dest_ip_hbo, uint16_t dest_port) {
#ifdef CONFIG_ML_ZERO_COPY_WG
    if (ml->zc.pcb) {
        return (ml_zerocopy_send(ml, data, len, dest_ip_hbo, dest_port) == ESP_OK) ? len : -1;
    }
#endif
    if (ml->disco_sock4 < 0) return -1;

    struct sockaddr_in dest;
    memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    dest.sin_port = htons(dest_port);
    dest.sin_addr.s_addr = htonl(dest_ip_hbo);

    return ml_sendto(ml->disco_sock4, data, len, MSG_DONTWAIT,
                  (struct sockaddr *)&dest, sizeof(dest));
}

/* ============================================================================
 * WireGuard Output Callbacks (for magicsock mode)
 * ========================================================================== */

/* Called by wireguard-lwip when a peer has no direct endpoint (DERP relay) */
static err_t wg_derp_output_cb(const uint8_t *peer_public_key,
                                const uint8_t *data, size_t len, void *ctx) {
    microlink_t *ml = (microlink_t *)ctx;
    if (!ml || !ml->derp.connected) {
        ESP_LOGW(TAG, "DERP output cb: not connected, dropping %d bytes", (int)len);
        return ERR_CONN;
    }

    /* Log WG handshake initiations with key and one-time hex dump */
    if (len >= 4 && data[0] == 0x01) {
        static int init_dump_count = 0;
        const char *hostname = "?";
        for (int i = 0; i < ml->peer_count; i++) {
            if (memcmp(ml->peers[i].public_key, peer_public_key, 32) == 0) {
                hostname = ml->peers[i].hostname;
                break;
            }
        }
        /* Back to ESP_LOGI (compiled out by CONFIG_LOG_MAXIMUM_LEVEL=2) now that
         * the DERP send path is proven working — this fires per handshake init
         * (incl. offline DERP peers retrying ~every 5s) and was steady SD noise.
         * To re-trace the egress, set WG_HS_TRACE=1 in wireguardif.c: its
         * [WG_OUT_OK path=DERP derp_fn=1] line is the equivalent signal. */
        ESP_LOGI(TAG, "WG INIT -> %s len=%d key=%02x%02x%02x%02x%02x%02x%02x%02x",
                 hostname, (int)len,
                 peer_public_key[0], peer_public_key[1],
                 peer_public_key[2], peer_public_key[3],
                 peer_public_key[4], peer_public_key[5],
                 peer_public_key[6], peer_public_key[7]);

        /* Dump first handshake fully for byte-level verification */
        if (init_dump_count < 1 && len == 148) {
            init_dump_count++;
            /* WG handshake init: type(1) reserved(3) sender(4) ephemeral(32)
             * enc_static(48) enc_timestamp(28) mac1(16) mac2(16) = 148 */
            ESP_LOGI(TAG, "  type=%02x res=%02x%02x%02x sender=%02x%02x%02x%02x",
                     data[0], data[1], data[2], data[3],
                     data[4], data[5], data[6], data[7]);
            ESP_LOGI(TAG, "  ephemeral=%02x%02x%02x%02x...%02x%02x%02x%02x",
                     data[8], data[9], data[10], data[11],
                     data[36], data[37], data[38], data[39]);
            ESP_LOGI(TAG, "  mac1=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
                     data[116], data[117], data[118], data[119],
                     data[120], data[121], data[122], data[123],
                     data[124], data[125], data[126], data[127],
                     data[128], data[129], data[130], data[131]);
            ESP_LOGI(TAG, "  mac2=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
                     data[132], data[133], data[134], data[135],
                     data[136], data[137], data[138], data[139],
                     data[140], data[141], data[142], data[143],
                     data[144], data[145], data[146], data[147]);
        }
    }

    esp_err_t err = ml_derp_queue_send(ml, peer_public_key, data, len);
    return (err == ESP_OK) ? ERR_OK : ERR_MEM;
}

/* Called by wireguard-lwip when sending via external UDP socket (magicsock).
 * Uses raw lwIP udp_sendto() instead of BSD sendto() to avoid deadlock
 * when called from the TCPIP thread context (via tcpip_input → ip_input →
 * icmp/tcp reply → wireguardif_output → this callback). BSD sendto() posts
 * a message to the TCPIP thread and waits, which deadlocks if we're already
 * on that thread. */
static struct udp_pcb *s_wg_output_pcb = NULL;

/* Context for running udp_sendto() on tcpip_thread when wg_udp_output_cb
 * is not already there (upstream microlink PR #28). */
typedef struct {
    struct udp_pcb *pcb;
    struct pbuf *p;
    ip_addr_t dst;
    u16_t port;
    err_t result;
    SemaphoreHandle_t done;
} wg_udp_send_ctx_t;

static void wg_udp_sendto_in_tcpip(void *arg) {
    wg_udp_send_ctx_t *sctx = (wg_udp_send_ctx_t *)arg;
    sctx->result = udp_sendto(sctx->pcb, sctx->p, &sctx->dst, sctx->port);
    xSemaphoreGive(sctx->done);
}

/* Pin the magicsock WG output PCB to a specific upstream netif via
 * udp_bind_netif. Called from main code to support Phase 1.5e exit-node
 * mode where netif_default is flipped to the WG netif. */
static void pin_wg_output_cb(void *ctx)
{
    udp_bind_netif(s_wg_output_pcb, (const struct netif *)ctx);
}

esp_err_t microlink_pin_wg_output_netif(microlink_t *ml, struct netif *upstream)
{
    /* Remember the upstream (STA) netif so the coord + DERP tasks can pin
     * their own self-origin sockets to it on (re)connect — see
     * ml_bind_sock_to_upstream(). upstream == NULL (exit-node off) clears it. */
    if (ml) ml->upstream_netif = (void *)upstream;
    if (!s_wg_output_pcb) return ESP_ERR_INVALID_STATE;
    tcpip_callback_with_block(pin_wg_output_cb, (void *)upstream, 1);
    return ESP_OK;
}

/* SPIRAM-backed custom pbuf used by wg_udp_output_cb. The wrapper struct
 * itself stays on INTERNAL heap (tiny — ~32 B) because lwIP and the WiFi
 * driver may touch pbuf metadata from contexts where SPIRAM access is
 * unsafe (cache-disable windows during SPI flash writes). Only the bulk
 * data payload lives in SPIRAM — that buffer is only read by the WiFi
 * driver's TX path, which already handles SPIRAM→internal-DMA copy
 * transparently. */
typedef struct {
    struct pbuf_custom pc;
    void *data_spiram;
} ml_spiram_pbuf_t;

static void ml_spiram_pbuf_free_fn(struct pbuf *p) {
    /* pbuf_custom.pbuf == p; ml_spiram_pbuf_t starts at pc which is the
     * same address. Free the SPIRAM payload first, then the wrapper. */
    ml_spiram_pbuf_t *wrap = (ml_spiram_pbuf_t *)p;
    heap_caps_free(wrap->data_spiram);
    heap_caps_free(wrap);
}

/* A contiguous pbuf of `len` payload bytes with PBUF_TRANSPORT headroom, so
 * lwIP prepends the UDP/IP/Ethernet headers in place instead of allocating an
 * internal-DRAM pbuf for them per packet. The payload goes to SPIRAM (the
 * default heap only on a board that has no SPIRAM heap at all, #48); the ~32 B
 * wrapper stays on the internal heap (see ml_spiram_pbuf_t).
 *
 * Why SPIRAM (2026-05-24): lwIP's PBUF_RAM pool is internal DRAM; under a
 * sustained ~140 pps to one peer it fragments and 1312-byte allocations start
 * failing (ERR_MEM, visible as throughput stutter). lwIP places the payload at
 * `payload_mem + LWIP_MEM_ALIGN_SIZE(layer_offset)`, which pbuf_alloced_custom
 * computes itself: write through p->payload, never through a hand-made offset. */
static struct pbuf *ml_spiram_pbuf_new(u16_t len) {
    const u16_t hdr_offset = (u16_t)LWIP_MEM_ALIGN_SIZE((u16_t)PBUF_TRANSPORT);
    const u16_t total_len = (u16_t)(hdr_offset + len);
    ml_spiram_pbuf_t *wrap = heap_caps_malloc(sizeof(*wrap), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!wrap) return NULL;
    static int8_t no_spiram = -1;
    if (no_spiram < 0) no_spiram = (heap_caps_get_total_size(MALLOC_CAP_SPIRAM) == 0) ? 1 : 0;
    wrap->data_spiram = heap_caps_malloc(total_len, no_spiram ? MALLOC_CAP_DEFAULT
                                                              : (MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (!wrap->data_spiram) {
        heap_caps_free(wrap);
        return NULL;
    }
    wrap->pc.custom_free_function = ml_spiram_pbuf_free_fn;
    struct pbuf *p = pbuf_alloced_custom(PBUF_TRANSPORT, len, PBUF_REF, &wrap->pc, wrap->data_spiram, total_len);
    if (!p) {
        heap_caps_free(wrap->data_spiram);
        heap_caps_free(wrap);
        return NULL;
    }
    return p;
}

/* Send p from the magicsock output PCB. udp_sendto() is raw lwIP core API and
 * is only thread-safe on tcpip_thread. The WireGuard output runs there for
 * application traffic (an app socket's send routed through the WG netif) but
 * on the wg_mgr task for handshakes, keepalives and the periodic housekeeping.
 * Dispatch in the latter case; calling tcpip_callback() and blocking for it
 * while already on tcpip_thread would deadlock, hence the explicit check
 * (upstream microlink PR #28). Does not free p. */
static err_t wg_udp_send_pbuf(struct pbuf *p, uint32_t dest_ip, uint16_t dest_port) {
    ip_addr_t dst;
    IP_SET_TYPE_VAL(dst, IPADDR_TYPE_V4);
    ip4_addr_set_u32(ip_2_ip4(&dst), dest_ip);  /* already network byte order */

    if (sys_thread_tcpip(LWIP_CORE_LOCK_QUERY_HOLDER)) {
        return udp_sendto(s_wg_output_pcb, p, &dst, dest_port);
    }
    wg_udp_send_ctx_t sctx = {
        .pcb = s_wg_output_pcb, .p = p, .dst = dst, .port = dest_port,
        .done = xSemaphoreCreateBinary(),
    };
    if (!sctx.done) return ERR_MEM;
    err_t cb_err = tcpip_callback(wg_udp_sendto_in_tcpip, &sctx);
    if (cb_err != ERR_OK) {
        vSemaphoreDelete(sctx.done);
        return cb_err;
    }
    xSemaphoreTake(sctx.done, portMAX_DELAY);
    vSemaphoreDelete(sctx.done);
    return sctx.result;
}

static void wg_log_udp_tx(uint32_t dest_ip, uint16_t dest_port, size_t len, int type) {
    uint32_t ip_host = ntohl(dest_ip);
    ESP_LOGI(TAG, "WG UDP TX: %d bytes -> %d.%d.%d.%d:%d type=%d",
             (int)len,
             (int)((ip_host >> 24) & 0xFF), (int)((ip_host >> 16) & 0xFF),
             (int)((ip_host >> 8) & 0xFF), (int)(ip_host & 0xFF),
             (int)dest_port, type);
}

/* Copying output (wireguardif_set_udp_output): `data` is the linearised
 * packet; it is copied into a SPIRAM pbuf and sent. Used when the copy-free
 * hooks below are off, and for a chained pbuf. */
static err_t wg_udp_output_cb(uint32_t dest_ip, uint16_t dest_port,
                                const uint8_t *data, size_t len, void *ctx) {
    microlink_t *ml = (microlink_t *)ctx;
    if (!ml) return ERR_CONN;
    wg_log_udp_tx(dest_ip, dest_port, len, len >= 1 ? data[0] : -1);
    if (!s_wg_output_pcb) return ERR_CONN;

    struct pbuf *p = ml_spiram_pbuf_new((u16_t)len);
    if (!p) return ERR_MEM;
    memcpy(p->payload, data, len);
    err_t err = wg_udp_send_pbuf(p, dest_ip, dest_port);
    pbuf_free(p);
    return err;
}

/* Copy-free output (wireguardif_set_tx_pbuf_output): the transport packet is
 * built and encrypted in place in a pbuf from wg_tx_pbuf_alloc_cb and sent as
 * it is. Per data packet this replaces an internal PBUF_RAM (~1.3 KB), a
 * linearise buffer, a second payload buffer and two copies with one payload
 * buffer and no copy; with PSRAM the internal heap sees only the 32 B wrapper.
 * (Csontikka/microlink a85e8c4.) */
static struct pbuf *wg_tx_pbuf_alloc_cb(u16_t len, void *ctx) {
    (void)ctx;
    return ml_spiram_pbuf_new(len);
}

static err_t wg_udp_pbuf_output_cb(uint32_t dest_ip, uint16_t dest_port, struct pbuf *p, void *ctx) {
    microlink_t *ml = (microlink_t *)ctx;
    if (!ml || !p) return ERR_CONN;
    wg_log_udp_tx(dest_ip, dest_port, p->tot_len, p->tot_len >= 1 ? ((const uint8_t *)p->payload)[0] : -1);
    if (!s_wg_output_pcb) return ERR_CONN;
    /* udp_sendto prepends its headers into the headroom and leaves payload/len
     * on them; the caller only frees p after we return. */
    return wg_udp_send_pbuf(p, dest_ip, dest_port);
}

/* Runtime switch for the copy-free path (A/B on a live device). Either value of
 * the two hook pointers is safe mid-packet: a hook pbuf sent by the copying path
 * is linearised like any other, a PBUF_RAM sent by the pbuf path is contiguous. */
esp_err_t ml_wg_set_tx_copyfree(microlink_t *ml, bool on) {
    if (!ml || !ml->wg_netif) return ESP_ERR_INVALID_STATE;
    wireguardif_set_tx_pbuf_output((struct netif *)ml->wg_netif,
                                   on ? wg_tx_pbuf_alloc_cb : NULL, on ? wg_udp_pbuf_output_cb : NULL, ml);
    ml->wg_tx_copyfree = on;
    ESP_LOGI(TAG, "WG TX copy-free path %s", on ? "ON" : "OFF (copying path)");
    return ESP_OK;
}

void microlink_get_wg_tx_profile(uint32_t *pkts, uint64_t *us, bool reset) { wireguardif_tx_profile(pkts, us, reset); }

/* ============================================================================
 * WireGuard Interface Initialization
 * ========================================================================== */

static esp_err_t wg_init_interface(microlink_t *ml) {
    /* Convert our WG private key to base64 */
    char privkey_b64[64];
    key_to_base64(ml->wg_private_key, privkey_b64, sizeof(privkey_b64));

    /* Allocate lwIP netif */
    struct netif *netif = (struct netif *)calloc(1, sizeof(struct netif));
    if (!netif) {
        ESP_LOGE(TAG, "Failed to allocate WG netif");
        return ESP_FAIL;
    }

    /* Prepare init data */
    struct wireguardif_init_data wg_init = {0};
    wg_init.private_key = privkey_b64;
    wg_init.listen_port = ml->disco_local_port ? ml->disco_local_port : 51820;
    wg_init.bind_netif = NULL;

    /* Disable internal socket binding (we use magicsock mode) */
    wireguardif_disable_socket_bind();

    /* Initialize WireGuard netif */
    netif->state = &wg_init;
    struct wg_init_ctx init_ctx = { .netif = netif, .err = ERR_VAL };
    wg_tcpip_sync(wg_netif_init_cb, &init_ctx);
    err_t err = init_ctx.err;
    if (err != ERR_OK) {
        ESP_LOGE(TAG, "wireguardif_init failed: %d", err);
        free(netif);
        return ESP_FAIL;
    }

    /* Tailscale tunnel MTU (see ML_WG_MTU): wireguardif_init set WireGuard's
     * generic 1420. Safe to write here: the netif is not in lwip's list yet. */
    netif->mtu = ML_WG_MTU;

    /* Set IP addresses: our VPN IP (or temporary until we get one) */
    if (ml->vpn_ip != 0) {
        uint8_t a = (ml->vpn_ip >> 24) & 0xFF;
        uint8_t b = (ml->vpn_ip >> 16) & 0xFF;
        uint8_t c = (ml->vpn_ip >> 8) & 0xFF;
        uint8_t d = ml->vpn_ip & 0xFF;
        IP4_ADDR(&netif->ip_addr.u_addr.ip4, a, b, c, d);
    } else {
        IP4_ADDR(&netif->ip_addr.u_addr.ip4, 100, 64, 0, 1);  /* temp */
    }
    IP4_ADDR(&netif->netmask.u_addr.ip4, 255, 192, 0, 0);     /* /10 */
    IP4_ADDR(&netif->gw.u_addr.ip4, 0, 0, 0, 0);

    /* Use tcpip_input so decrypted packets are posted to the TCPIP thread.
     * Required for TCP (esp_http_server sockets) — ip_input from the wg_mgr
     * thread accesses TCP PCB state without synchronization.  The WG output
     * callback uses raw udp_sendto (not BSD sendto) to avoid deadlock. */
    netif->input = tcpip_input;

    /* Add to lwIP's netif list and bring the interface up on tcpip_thread
     * (see wg_netif_bring_up_cb above) */
    wg_tcpip_sync(wg_netif_bring_up_cb, netif);

    /* Create raw UDP PCB for WG output (avoids BSD sendto deadlock on TCPIP
     * thread).  Its source port is that of the DISCO socket.
     * The existing BSD disco_sock4 is only used from the wg_mgr task for
     * DISCO/STUN; this raw PCB is used from the TCPIP thread for WG output. */
    s_wg_local_port = ml->disco_local_port ? ml->disco_local_port : 51820;
    /* Allocate (first start) + configure on tcpip_thread (see
     * wg_udp_pcb_create_cb above). Avoiding udp_bind keeps WG responses on the
     * DISCO BSD socket; udp_sendto only needs local_port set on the PCB. */
    wg_tcpip_sync(wg_udp_pcb_create_cb, &s_wg_output_pcb);

    /* Register output callbacks for magicsock mode */
    wireguardif_set_derp_output(netif, wg_derp_output_cb, ml);
    wireguardif_set_udp_output(netif, wg_udp_output_cb, ml);
    ml->wg_tx_copyfree = true;
    wireguardif_set_tx_pbuf_output(netif, wg_tx_pbuf_alloc_cb, wg_udp_pbuf_output_cb, ml);

    /* On cellular AT socket bridge, force all WG output through DERP relay.
     * AT sockets are TCP-only, so direct UDP is impossible.
     * PPP mode has real lwIP sockets with UDP, so allow direct connections. */
#if CONFIG_ML_ENABLE_CELLULAR
    {
        bool at_ready = ml_at_socket_is_ready();
        ESP_LOGI(TAG, "Cellular mode: at_socket_ready=%d, force_derp=%d", at_ready, at_ready);
        if (at_ready) {
            wireguardif_force_derp_output(netif, true);
            ESP_LOGI(TAG, "Cellular AT socket: forcing DERP output (direct UDP disabled)");
        } else {
            ESP_LOGI(TAG, "Cellular PPP mode: direct UDP ENABLED");
        }
    }
#endif

    ml->wg_netif = netif;

    /* Verify WG device public key matches our expected key */
    {
        struct wireguard_device *dev = wireguardif_device(netif);
        if (dev) {
            bool match = (memcmp(dev->public_key, ml->wg_public_key, 32) == 0);
            ESP_LOGI(TAG, "WG device pubkey: %02x%02x%02x%02x... %s ml->wg_public_key",
                     dev->public_key[0], dev->public_key[1],
                     dev->public_key[2], dev->public_key[3],
                     match ? "MATCHES" : "MISMATCH!");
            if (!match) {
                ESP_LOGE(TAG, "  Expected: %02x%02x%02x%02x...",
                         ml->wg_public_key[0], ml->wg_public_key[1],
                         ml->wg_public_key[2], ml->wg_public_key[3]);
            }
        }
    }

    ESP_LOGI(TAG, "WireGuard interface initialized (magicsock mode)");
    return ESP_OK;
}

static void wg_update_vpn_ip(microlink_t *ml) {
    if (ml->wg_netif && ml->vpn_ip != 0) {
        struct netif *netif = (struct netif *)ml->wg_netif;
        uint8_t a = (ml->vpn_ip >> 24) & 0xFF;
        uint8_t b = (ml->vpn_ip >> 16) & 0xFF;
        uint8_t c = (ml->vpn_ip >> 8) & 0xFF;
        uint8_t d = ml->vpn_ip & 0xFF;
        IP4_ADDR(&netif->ip_addr.u_addr.ip4, a, b, c, d);
    }
}

/* ============================================================================
 * Peer Management (owned exclusively by this task)
 * ========================================================================== */

static int find_peer_by_key(microlink_t *ml, const uint8_t *pubkey) {
    for (int i = 0; i < ml->peer_count; i++) {
        if (ml->peers[i].active && memcmp(ml->peers[i].public_key, pubkey, 32) == 0) {
            return i;
        }
    }
    return -1;
}

static int find_peer_by_ip(microlink_t *ml, uint32_t vpn_ip) {
    for (int i = 0; i < ml->peer_count; i++) {
        if (ml->peers[i].active && ml->peers[i].vpn_ip == vpn_ip) {
            return i;
        }
    }
    return -1;
}

static int find_peer_by_disco_key(microlink_t *ml, const uint8_t *disco_key) {
    for (int i = 0; i < ml->peer_count; i++) {
        if (ml->peers[i].active && memcmp(ml->peers[i].disco_key, disco_key, 32) == 0) {
            return i;
        }
    }
    return -1;
}

/* Shared DISCO secret with peer p, derived on first use and again after the
 * peer's disco key changed (see ml_peer_t.disco_shared). NULL on failure. */
static const uint8_t *disco_shared_key(microlink_t *ml, ml_peer_t *p) {
    if (!p->disco_shared_valid || memcmp(p->disco_shared_for, p->disco_key, 32) != 0) {
        if (nacl_box_beforenm(p->disco_shared, p->disco_key, ml->disco_private_key) != 0) {
            p->disco_shared_valid = false;
            return NULL;
        }
        memcpy(p->disco_shared_for, p->disco_key, 32);
        p->disco_shared_valid = true;
    }
    return p->disco_shared;
}

static int find_peer_by_node_id(microlink_t *ml, uint64_t node_id) {
    if (node_id == 0) return -1;
    for (int i = 0; i < ml->peer_count; i++) {
        if (ml->peers[i].active && ml->peers[i].node_id == node_id) {
            return i;
        }
    }
    return -1;
}


static bool peer_is_exit_node(const microlink_t *ml, const ml_peer_t *p) {
    return ml->config.exit_node_ip != 0 && p->vpn_ip == ml->config.exit_node_ip &&
           p->is_exit_node;
}

struct allowed_ips_call {
    struct netif *netif;
    u8_t idx;
    int count, stored;
    bool changed;
    struct wireguardif_range list[2 + MICROLINK_MAX_PEER_ROUTES];
};

static void set_allowed_ips_cb(void *arg) {
    struct allowed_ips_call *c = (struct allowed_ips_call *)arg;
    c->stored = wireguardif_set_allowed_ips(c->netif, c->idx, c->list, c->count, &c->changed);
}

static void range_set(struct wireguardif_range *r, uint32_t net_hbo, uint8_t plen) {
    uint32_t mask_hbo = plen ? 0xFFFFFFFFUL << (32 - plen) : 0;
    ip_addr_set_zero_ip4(&r->ip);
    ip_addr_set_zero_ip4(&r->mask);
    ip4_addr_set_u32(ip_2_ip4(&r->ip), lwip_htonl(net_hbo & mask_hbo));
    ip4_addr_set_u32(ip_2_ip4(&r->mask), lwip_htonl(mask_hbo));
}

/* Give WireGuard the peer's allowed ranges as the netmap has them now. The
 * route hook only picks the WG netif; wireguard-lwip then finds the peer by
 * these ranges, and accepts a decrypted packet only from one of them. The
 * whole list is replaced: ranges used to be added only, so a route the peer
 * no longer advertised stayed until the next start. */
static void sync_allowed_ips(microlink_t *ml, const ml_peer_t *p) {
    struct allowed_ips_call *c = ml_psram_calloc(1, sizeof(*c));
    if (!c) {
        ESP_LOGW(TAG, "No memory for the allowed ranges of %s", p->hostname);
        return;
    }
    c->netif = (struct netif *)ml->wg_netif;
    c->idx = (u8_t)p->wg_peer_index;
    range_set(&c->list[c->count++], p->vpn_ip, 32);
    if (peer_is_exit_node(ml, p)) range_set(&c->list[c->count++], 0, 0);
    for (int r = 0; r < p->subnet_route_count; r++) {
        uint8_t plen = p->subnet_routes[r].prefix_len;
        if (plen == 0 || plen > 32) continue;
        range_set(&c->list[c->count++], p->subnet_routes[r].network, plen);
    }
    c->stored = -1;     /* stays so if the call below could not run */
    wg_tcpip_sync(set_allowed_ips_cb, c);
    /* Runs for every peer of every full netmap: log a list once. */
    if (c->count > 1 && c->changed) {
        ESP_LOGI(TAG, "%s: %d allowed ranges%s", p->hostname, c->stored,
                 peer_is_exit_node(ml, p) ? " (exit node)" : "");
    }
    if (c->count == 1 && c->changed) {
        ESP_LOGI(TAG, "%s: allowed ranges back to its own address", p->hostname);
    }
    for (int i = c->stored < 0 ? c->count : c->stored; i < c->count; i++) {
        uint32_t net = lwip_ntohl(ip4_addr_get_u32(ip_2_ip4(&c->list[i].ip)));
        char ip_str[16];
        microlink_ip_to_str(net, ip_str);
        /* esphome-tailscale: debug level. This build has no route hook, so a
         * peer's subnet routes are not used for sending either way; the
         * Csontikka/microlink fork warns here when the list changed. */
        ESP_LOGD(TAG, "%s: route %s does not fit (ML_PEER_ALLOWED_IPS=%d), not reachable",
                 p->hostname, ip_str, WIREGUARD_MAX_SRC_IPS);
    }
    free(c);
}

/* Register one microlink peer into the wireguard-lwip peer table and set
 * p->wg_peer_index (or -1 on failure). Shared by add_peer() (MapResponse-
 * driven) and the post-init reconciliation pass in the wg_mgr task: peers
 * that entered ml->peers[] before the WG interface existed (NVS-preloaded
 * cache) would otherwise stay DISCO-visible but WireGuard-dead — ping
 * pongs, every TCP connection times out. */
static void wg_register_peer(microlink_t *ml, ml_peer_t *p) {
    /* Add to wireguard-lwip */
    if (ml->wg_netif) {
        struct netif *netif = (struct netif *)ml->wg_netif;

        /* Convert peer public key to base64 */
        char peer_b64[64];
        key_to_base64(p->public_key, peer_b64, sizeof(peer_b64));

        struct wireguardif_peer wg_peer;
        wireguardif_peer_init(&wg_peer);

        wg_peer.public_key = peer_b64;
        wg_peer.preshared_key = NULL;

        /* Allowed IP: PEER's VPN IP
         * wireguard-lwip uses allowed_ip for TWO purposes:
         * 1. Outbound routing: peer_lookup_by_allowed_ip() matches DESTINATION
         *    IP to find which peer to route to (wireguardif.c:338)
         * 2. Inbound validation: checks decrypted packet SOURCE IP matches
         *    peer's allowed_source_ips (wireguardif.c:507)
         * Must be set to the PEER's VPN IP for both to work correctly. */
        uint8_t ip_a = (p->vpn_ip >> 24) & 0xFF;
        uint8_t ip_b = (p->vpn_ip >> 16) & 0xFF;
        uint8_t ip_c = (p->vpn_ip >> 8) & 0xFF;
        uint8_t ip_d = p->vpn_ip & 0xFF;
        IP4_ADDR(&wg_peer.allowed_ip.u_addr.ip4, ip_a, ip_b, ip_c, ip_d);
        IP4_ADDR(&wg_peer.allowed_mask.u_addr.ip4, 255, 255, 255, 255);

        /* No WireGuard endpoint until DISCO has confirmed one. The netmap's
         * first endpoint used to be copied here, so WireGuard packets went
         * to an address nobody had verified: a peer's LAN or container
         * address, or a port the peer's NAT no longer maps. The official
         * client sends WireGuard only to the DISCO-confirmed best address,
         * and over the relay until there is one; a blank endpoint here means
         * exactly that (wireguardif routes to DERP while peer->ip is unset).
         * A direct PONG sets the endpoint through wireguardif_update_endpoint(),
         * which also becomes the address a stale-session reset falls back
         * to. The netmap endpoints are still used, as DISCO probe targets.
         * Ported from the Csontikka/microlink fork (6fe1cc8). */
        ip_addr_set_any(false, &wg_peer.endpoint_ip);
        wg_peer.endport_port = 0;

        wg_peer.keep_alive = 25;

        u8_t wg_peer_idx = WIREGUARDIF_INVALID_INDEX;
        /* Each add costs ~37 ms of X25519 on an ESP32-C3 and a netmap brings
         * them in a burst (16 peers ~1.5 s): on single-core chips run it at
         * loopTask's priority so the two share the core. No lock is held. */
        UBaseType_t add_prio = ml_cpu_heavy_begin();
        err_t wg_err = wireguardif_add_peer(netif, &wg_peer, &wg_peer_idx);
        ml_cpu_heavy_end(add_prio);

        if (wg_err == ERR_OK && wg_peer_idx != WIREGUARDIF_INVALID_INDEX) {
            p->wg_peer_index = wg_peer_idx;

            /* Verify the WG internal peer key matches what we passed */
            struct wireguard_device *dev = wireguardif_device(netif);
            if (dev && wg_peer_idx < WIREGUARD_MAX_PEERS) {
                struct wireguard_peer *wp = &dev->peers[wg_peer_idx];
                bool key_match = (memcmp(wp->public_key, p->public_key, 32) == 0);
                ESP_LOGI(TAG, "WG peer added: wg_idx=%d internal_key=%02x%02x%02x%02x %s",
                         wg_peer_idx,
                         wp->public_key[0], wp->public_key[1],
                         wp->public_key[2], wp->public_key[3],
                         key_match ? "KEY_OK" : "KEY_MISMATCH!");
            }

            /* DON'T initiate handshakes to all peers on add.
             * Tailscale uses lazy peer config: remote peers only add us to their
             * wireguard-go when they need to send traffic. Our handshake initiations
             * to idle peers get silently dropped (peer has no WG entry for us).
             * Instead, we wait for the peer to initiate when they need to reach us.
             * The WG session is established on-demand, matching Tailscale's model. */
            ESP_LOGI(TAG, "WG peer ready (passive), waiting for peer-initiated handshake");

            /* The peer's address, 0.0.0.0/0 for the exit node, its routes. */
            sync_allowed_ips(ml, p);

            if (peer_is_exit_node(ml, p)) {
                /* Don't wait for the 30s DERP-only fallback timer or for the
                 * peer to send us an INITIATION first. The exit node is the
                 * one peer we positively need a session with on boot, and
                 * the 105-style hairpin-NAT peers never produce a direct-UDP
                 * PONG so the existing has_direct_path-gated handshake never
                 * fires. Fire one DERP handshake init right now. */
                wireguardif_connect_derp(netif, (u8_t)wg_peer_idx);
                p->derp_fallback_active = true;
                ESP_LOGW(TAG, "Exit-node DERP handshake init -> %s", p->hostname);
            }

        } else {
            ESP_LOGW(TAG, "wireguardif_add_peer failed: %d", wg_err);
            p->wg_peer_index = -1;
        }
    }
}

/* One size for both tables: a microlink peer holds at most one WireGuard
 * slot, and wg_peer_index is checked against WIREGUARD_MAX_PEERS. */
_Static_assert(WIREGUARD_MAX_PEERS == ML_MAX_PEERS,
               "WIREGUARD_MAX_PEERS must equal CONFIG_ML_MAX_PEERS");

/* Parked peers (2026-12-21). The reference client keeps every netmap peer and
 * narrows only the WireGuard configuration; the table here holds at most
 * max_peers. A netmap peer without a slot -- evicted, or refused while the
 * table was full -- used to be forgotten: when it came back online, the
 * control plane said so in a PeersChangedPatch, which carries only the NodeID,
 * and the patch was dropped as "unknown peer". The peer stayed out until the
 * next full netmap, possibly for hours.
 *
 * Such a peer is now kept here. A patch for it updates the record, and
 * Online=true runs it through add_peer() again (with eviction, if the table is
 * full). A full "Peers" list drops the records of peers it no longer lists;
 * PeersRemoved drops one. Owned by the wg_mgr task; allocated (PSRAM when
 * there is one) on first use, reset when the task starts.
 *
 * The record holds only what a new add_peer() needs: IPv4 endpoints (up to
 * ML_PARKED_ENDPOINTS), a hostname cut to 31 characters, the routes packed.
 * 184 bytes instead of the 312 of a full update; the size is
 * CONFIG_ML_PARKED_PEERS (16 with PSRAM, 4 without, 0 turns parking off). */
#define ML_PARKED_MAX        CONFIG_ML_PARKED_PEERS
#define ML_PARKED_ENDPOINTS  4

typedef struct {
    uint64_t node_id;           /* 0 = not known */
    uint32_t vpn_ip;
    uint32_t parked_ms;         /* ordering only; wraps after 49 days */
    uint8_t  public_key[32];
    uint8_t  disco_key[32];
    char     hostname[32];
    uint32_t ep_ip[ML_PARKED_ENDPOINTS];
    uint32_t route_net[MICROLINK_MAX_PEER_ROUTES];
    uint16_t ep_port[ML_PARKED_ENDPOINTS];
    uint16_t derp_region;
    uint8_t  route_len[MICROLINK_MAX_PEER_ROUTES];
    uint8_t  endpoint_count;
    uint8_t  route_count;
    bool     used;
    bool     seen;              /* listed in the current authoritative list */
    bool     online;
    bool     is_exit_node;
} ml_parked_peer_t;

static ml_parked_peer_t *s_parked;

/* A warning that a large tailnet would repeat for many peers of every
 * netmap: at most one per minute per kind, the rest at debug level. */
#define ML_PEER_WARN_INTERVAL_MS 60000
static bool peer_warn_due(uint32_t *last_ms) {
    uint32_t now = (uint32_t)ml_get_time_ms();
    if (*last_ms != 0 && now - *last_ms < ML_PEER_WARN_INTERVAL_MS) return false;
    *last_ms = now ? now : 1;
    return true;
}
static uint32_t s_warn_parked_full_ms;
static uint32_t s_warn_table_full_ms;

static bool parked_alloc(void) {
    if (s_parked) return true;
    if (ML_PARKED_MAX <= 0) return false;
    s_parked = ml_psram_calloc(ML_PARKED_MAX, sizeof(ml_parked_peer_t));
    return s_parked != NULL;
}

/* By public key, or by NodeID when the update has no key (a patch). */
static int parked_find(const ml_peer_update_t *u) {
    if (!s_parked) return -1;
    static const uint8_t zero_key[32] = {0};
    bool has_key = memcmp(u->public_key, zero_key, 32) != 0;
    for (int i = 0; i < ML_PARKED_MAX; i++) {
        const ml_parked_peer_t *e = &s_parked[i];
        if (!e->used) continue;
        if (has_key && memcmp(e->public_key, u->public_key, 32) == 0) return i;
        if (u->has_node_id && u->node_id != 0 && e->node_id == u->node_id) return i;
    }
    return -1;
}

static void parked_set_endpoints(ml_parked_peer_t *r, const ml_peer_update_t *u) {
    r->endpoint_count = 0;
    for (int i = 0; i < u->endpoint_count && i < ML_MAX_ENDPOINTS &&
                    r->endpoint_count < ML_PARKED_ENDPOINTS; i++) {
        if (u->endpoints[i].is_ipv6) continue;
        r->ep_ip[r->endpoint_count] = u->endpoints[i].ip;
        r->ep_port[r->endpoint_count] = u->endpoints[i].port;
        r->endpoint_count++;
    }
}

static void parked_from_update(ml_parked_peer_t *r, const ml_peer_update_t *u) {
    memset(r, 0, sizeof(*r));
    r->node_id = u->has_node_id ? u->node_id : 0;
    r->vpn_ip = u->vpn_ip;
    memcpy(r->public_key, u->public_key, 32);
    memcpy(r->disco_key, u->disco_key, 32);
    strncpy(r->hostname, u->hostname, sizeof(r->hostname) - 1);
    parked_set_endpoints(r, u);
    r->route_count = u->subnet_route_count;
    if (r->route_count > MICROLINK_MAX_PEER_ROUTES) r->route_count = MICROLINK_MAX_PEER_ROUTES;
    for (int k = 0; k < r->route_count; k++) {
        r->route_net[k] = u->subnet_routes[k].network;
        r->route_len[k] = u->subnet_routes[k].prefix_len;
    }
    r->derp_region = u->derp_region;
    r->online = u->has_online ? u->online : true;
    r->is_exit_node = u->is_exit_node;
}

static void parked_from_peer(ml_parked_peer_t *r, const ml_peer_t *p) {
    memset(r, 0, sizeof(*r));
    r->node_id = p->node_id;
    r->vpn_ip = p->vpn_ip;
    memcpy(r->public_key, p->public_key, 32);
    memcpy(r->disco_key, p->disco_key, 32);
    strncpy(r->hostname, p->hostname, sizeof(r->hostname) - 1);
    for (int i = 0; i < p->endpoint_count && i < ML_MAX_ENDPOINTS &&
                    r->endpoint_count < ML_PARKED_ENDPOINTS; i++) {
        if (p->endpoints[i].is_ipv6) continue;
        r->ep_ip[r->endpoint_count] = p->endpoints[i].ip;
        r->ep_port[r->endpoint_count] = p->endpoints[i].port;
        r->endpoint_count++;
    }
    r->route_count = p->subnet_route_count;
    if (r->route_count > MICROLINK_MAX_PEER_ROUTES) r->route_count = MICROLINK_MAX_PEER_ROUTES;
    for (int k = 0; k < r->route_count; k++) {
        r->route_net[k] = p->subnet_routes[k].network;
        r->route_len[k] = p->subnet_routes[k].prefix_len;
    }
    r->derp_region = p->derp_region;
    /* A cached peer no netmap has confirmed is parked as offline: its state
     * is unknown, and parking it as online would let admit_parked_online()
     * bring it straight back, evicting the next one. The next list gives
     * its real state. */
    r->online = p->online && p->netmap_confirmed;
    r->is_exit_node = p->is_exit_node;
}

/* The update add_peer() takes, rebuilt from a record. */
static void parked_to_update(const ml_parked_peer_t *r, ml_peer_update_t *u) {
    memset(u, 0, sizeof(*u));
    u->action = ML_PEER_ADD;
    u->vpn_ip = r->vpn_ip;
    memcpy(u->public_key, r->public_key, 32);
    memcpy(u->disco_key, r->disco_key, 32);
    memcpy(u->hostname, r->hostname, sizeof(r->hostname));
    u->derp_region = r->derp_region;
    u->endpoint_count = r->endpoint_count;
    for (int i = 0; i < r->endpoint_count; i++) {
        u->endpoints[i].ip = r->ep_ip[i];
        u->endpoints[i].port = r->ep_port[i];
    }
    u->is_exit_node = r->is_exit_node;
    u->subnet_route_count = r->route_count;
    for (int k = 0; k < r->route_count; k++) {
        u->subnet_routes[k].network = r->route_net[k];
        u->subnet_routes[k].prefix_len = r->route_len[k];
    }
    u->has_online = true;
    u->online = r->online;
    u->has_node_id = r->node_id != 0;
    u->node_id = r->node_id;
}

/* Store a record: over the same peer's record, in a free entry, or over the
 * oldest one when the list is full. */
/* listed: the current list contains this peer (an ADD of it); it then
 * survives the drop at ML_PEER_LIST_END. Otherwise an existing record keeps
 * its mark and a new one starts unmarked. */
static void park_record(const ml_parked_peer_t *rec, bool listed) {
    if (!parked_alloc()) {
        ESP_LOGW(TAG, "Parked peer list unavailable, %s is dropped", rec->hostname);
        return;
    }
    int slot = -1;
    for (int i = 0; i < ML_PARKED_MAX; i++) {
        const ml_parked_peer_t *e = &s_parked[i];
        if (!e->used) continue;
        if (memcmp(e->public_key, rec->public_key, 32) == 0 ||
            (rec->node_id != 0 && e->node_id == rec->node_id)) { slot = i; break; }
    }
    bool fresh = slot < 0;
    if (slot < 0) {
        for (int i = 0; i < ML_PARKED_MAX; i++) {
            if (!s_parked[i].used) { slot = i; break; }
        }
    }
    if (slot < 0) {
        /* Full: an offline peer goes first, the oldest one; an online peer
         * only when every parked peer is online. */
        slot = 0;
        for (int i = 1; i < ML_PARKED_MAX; i++) {
            const ml_parked_peer_t *a = &s_parked[i], *b = &s_parked[slot];
            if (a->online != b->online) {
                if (!a->online) slot = i;
            } else if ((int32_t)(a->parked_ms - b->parked_ms) < 0) {
                slot = i;
            }
        }
        if (s_parked[slot].online) {
            if (peer_warn_due(&s_warn_parked_full_ms)) {
                ESP_LOGW(TAG, "Parked peer list full (%d), online peer %s is dropped for %s"
                         " (repeats within a minute at debug level)",
                         ML_PARKED_MAX, s_parked[slot].hostname, rec->hostname);
            } else {
                ESP_LOGD(TAG, "Parked peer list full (%d), online peer %s is dropped for %s",
                         ML_PARKED_MAX, s_parked[slot].hostname, rec->hostname);
            }
        } else {
            ESP_LOGD(TAG, "Parked peer list full (%d), offline peer %s is dropped for %s",
                     ML_PARKED_MAX, s_parked[slot].hostname, rec->hostname);
        }
    }
    ml_parked_peer_t *e = &s_parked[slot];
    uint64_t node_id = (!fresh && e->node_id != 0) ? e->node_id : 0;
    uint32_t parked_ms = e->parked_ms;
    bool seen = !fresh && e->used && e->seen;
    *e = *rec;
    if (e->node_id == 0) e->node_id = node_id;     /* keep a NodeID learnt earlier */
    e->parked_ms = fresh ? (uint32_t)ml_get_time_ms() : parked_ms;
    e->used = true;
    e->seen = listed || seen;
    if (fresh) {
        ESP_LOGI(TAG, "Peer parked (no slot): %s NodeID=%llu online=%d",
                 e->hostname, (unsigned long long)e->node_id, e->online);
    }
}

static void park_update(const ml_peer_update_t *u, bool listed) {
    ml_parked_peer_t rec;
    parked_from_update(&rec, u);
    park_record(&rec, listed);
}

static void park_peer_slot(const ml_peer_t *p) {
    ml_parked_peer_t rec;
    parked_from_peer(&rec, p);
    park_record(&rec, false);
}

int ml_wg_mgr_parked_slots(void) {
    return ML_PARKED_MAX > 0 ? ML_PARKED_MAX : 0;
}

bool ml_wg_mgr_parked_get(int index, microlink_parked_peer_info_t *out) {
    if (!s_parked || index < 0 || index >= ML_PARKED_MAX) return false;
    const ml_parked_peer_t *e = &s_parked[index];
    if (!e->used) return false;
    memset(out, 0, sizeof(*out));
    out->vpn_ip = e->vpn_ip;
    memcpy(out->hostname, e->hostname, sizeof(out->hostname));
    out->hostname[sizeof(out->hostname) - 1] = '\0';
    out->online = e->online;
    out->is_exit_node = e->is_exit_node;
    out->subnet_route_count = e->route_count;
    if (out->subnet_route_count > MICROLINK_MAX_PEER_ROUTES)
        out->subnet_route_count = MICROLINK_MAX_PEER_ROUTES;
    for (int k = 0; k < out->subnet_route_count; k++) {
        out->subnet_routes[k].network = e->route_net[k];
        out->subnet_routes[k].prefix_len = e->route_len[k];
    }
    return e->used;     /* unparked while copying: not reported */
}

static void unpark_peer(const ml_peer_update_t *u) {
    int i = parked_find(u);
    if (i >= 0) s_parked[i].used = false;
}

/* Table-full fallback for an online peer (2026-12-21). The slots used to stay
 * with whoever got them first: peers restored from the NVS cache at boot and
 * peers that went offline long ago kept the table full, and a peer that came
 * online later was never added ("Peer table full"). The official client has no
 * such limit, so the closest match is to give the slot to the peer that can
 * actually be reached.
 *
 * Candidates, best first:
 *   1. offline according to the netmap (Online=false),
 *   2. restored from the NVS cache and not yet listed in a netmap this run --
 *      the cache assumes them online, but nothing has confirmed it.
 * Within a class the one with the oldest activity goes. The priority peer and
 * the configured exit node are never evicted.
 *
 * The NVS cache entry is kept: the peer is still a tailnet member, only not
 * reachable now. The evicted peer is parked (park_peer_slot): a patch that brings
 * it back online adds it again. Returns the freed slot or -1. */
static int evict_offline_peer(microlink_t *ml, const ml_peer_update_t *update) {
    int evict_idx = -1, evict_class = 3;
    uint64_t evict_activity = UINT64_MAX;
    for (int i = 0; i < ML_MAX_PEERS; i++) {
        const ml_peer_t *q = &ml->peers[i];
        if (!q->active) continue;
        if (ml->config.priority_peer_ip != 0 && q->vpn_ip == ml->config.priority_peer_ip) continue;
        if (ml->config.exit_node_ip != 0 && q->vpn_ip == ml->config.exit_node_ip) continue;
        int cls;
        if (!q->online) cls = 1;
        else if (!q->netmap_confirmed) cls = 2;
        else continue;
        uint64_t activity = q->last_send_ms;
        if (q->last_pong_recv_ms > activity) activity = q->last_pong_recv_ms;
        if (cls < evict_class || (cls == evict_class && activity < evict_activity)) {
            evict_class = cls;
            evict_activity = activity;
            evict_idx = i;
        }
    }
    if (evict_idx < 0) return -1;

    ml_peer_t *e = &ml->peers[evict_idx];
    char evict_ip[16];
    microlink_ip_to_str(e->vpn_ip, evict_ip);
    ESP_LOGI(TAG, "Peer table full: %s peer %s (%s) makes room for online peer %s",
             evict_class == 1 ? "offline" : "unconfirmed cached",
             e->hostname, evict_ip, update->hostname);
    if (e->wg_peer_index >= 0 && ml->wg_netif) {
        wireguardif_remove_peer((struct netif *)ml->wg_netif, e->wg_peer_index);
    }
    park_peer_slot(e);
    e->active = false;
    return evict_idx;
}

/* Set by add_peer() when a listed peer already in the table goes from
 * online to offline (a full PeersChanged entry instead of a patch, as the
 * Tailscale SaaS sends it). process_peer_add() then offers the slot to a
 * parked online peer. */
static bool s_peer_went_offline;
static int  s_list_parked_n;    /* list entries newly parked for want of a slot */
static bool s_list_open;        /* defined with the held-back adds below */

static int add_peer(microlink_t *ml, const ml_peer_update_t *update) {
    /* Peer allowlist filter: don't waste WG slots on non-allowed peers.
     * Still process updates for existing peers (they may become allowed later). */
    if (!ml_config_peer_is_allowed(ml->config_httpd, update->vpn_ip)) {
        return -1;  /* Silently skip — peer not in allowlist */
    }

    /* Check if peer already exists */
    int idx = find_peer_by_key(ml, update->public_key);
    bool new_slot = false;
    if (idx >= 0) {
        ESP_LOGI(TAG, "Updating existing peer %s (idx=%d)", update->hostname, idx);
    } else {
        new_slot = true;
        /* Find a free slot. The table holds at most config.max_peers active
         * peers (clamped to ML_MAX_PEERS at init); the array itself is sized
         * for the build maximum. */
        int active_n = 0, free_idx = -1;
        for (int i = 0; i < ML_MAX_PEERS; i++) {
            if (ml->peers[i].active) active_n++;
            else if (free_idx < 0) free_idx = i;
        }
        idx = (active_n < ml->config.max_peers) ? free_idx : -1;

        /* No eviction while a peer list is open: a peer that looks
         * evictable now (offline in the last list, or cached and not yet
         * confirmed) may be listed online further down the same list.
         * The peer is parked instead, and ML_PEER_LIST_END decides, with
         * the whole list known. */
        bool may_evict = !s_list_open;

        /* Peer table full — evict LRU non-priority peer if incoming peer is priority */
        if (idx < 0 && may_evict && ml->config.priority_peer_ip != 0 &&
            update->vpn_ip == ml->config.priority_peer_ip) {
            uint64_t oldest_ms = UINT64_MAX;
            int evict_idx = -1;
            for (int i = 0; i < ML_MAX_PEERS; i++) {
                if (!ml->peers[i].active) continue;
                if (ml->peers[i].vpn_ip == ml->config.priority_peer_ip) continue;
                uint64_t last_activity = ml->peers[i].last_send_ms;
                if (ml->peers[i].last_pong_recv_ms > last_activity)
                    last_activity = ml->peers[i].last_pong_recv_ms;
                if (last_activity < oldest_ms) {
                    oldest_ms = last_activity;
                    evict_idx = i;
                }
            }
            if (evict_idx >= 0) {
                char evict_ip[16];
                microlink_ip_to_str(ml->peers[evict_idx].vpn_ip, evict_ip);
                ESP_LOGW(TAG, "Evicting LRU peer %s (%s) for priority peer %s",
                         ml->peers[evict_idx].hostname, evict_ip, update->hostname);
                if (ml->peers[evict_idx].wg_peer_index >= 0 && ml->wg_netif) {
                    wireguardif_remove_peer((struct netif *)ml->wg_netif,
                                            ml->peers[evict_idx].wg_peer_index);
                }
                park_peer_slot(&ml->peers[evict_idx]);
                ml->peers[evict_idx].active = false;
                idx = evict_idx;
            }
        }

        /* Peer table full — an online peer takes the slot of an offline one */
        if (idx < 0) {
            bool incoming_online = update->has_online ? update->online : true;
            if (incoming_online && may_evict) idx = evict_offline_peer(ml, update);
        }

        if (idx < 0) {
            /* Not lost: the caller parks it (with parking turned off,
             * it waits for the next full netmap). */
            if (ML_PARKED_MAX > 0) {
                /* Once per peer of every netmap on a large tailnet: debug
                 * level; the list's close logs one summary line. */
                ESP_LOGD(TAG, "Peer table full (%d slots), cannot add %s",
                         ml->config.max_peers, update->hostname);
            } else {
                if (peer_warn_due(&s_warn_table_full_ms)) {
                    ESP_LOGW(TAG, "Peer table full (%d slots), cannot add %s"
                             " (repeats within a minute at debug level)",
                             ml->config.max_peers, update->hostname);
                } else {
                    ESP_LOGD(TAG, "Peer table full (%d slots), cannot add %s",
                             ml->config.max_peers, update->hostname);
                }
            }
            return -2;   /* the caller parks it */
        }
        if (idx >= ml->peer_count) {
            ml->peer_count = idx + 1;
        }
    }

    ml_peer_t *p = &ml->peers[idx];
    /* A slot taken by a new peer starts clean. Not every field is set
     * below: a reused slot (freed, or evicted a moment ago) kept the old
     * peer's last_init_handshake_ms and last_derp_attempt_ms, which held
     * back the new peer's first handshake by up to 30 s. */
    if (new_slot) {
        memset(p, 0, sizeof(*p));
        drop_probes_for_slot(idx);
    }
    p->vpn_ip = update->vpn_ip;
    memcpy(p->public_key, update->public_key, 32);
    memcpy(p->disco_key, update->disco_key, 32);
    strncpy(p->hostname, update->hostname, sizeof(p->hostname) - 1);
    p->hostname[sizeof(p->hostname) - 1] = '\0';
    p->derp_region = update->derp_region;
    p->active = true;
    p->netmap_confirmed = true;

    /* Copy endpoints */
    p->endpoint_count = update->endpoint_count;
    for (int i = 0; i < update->endpoint_count && i < ML_MAX_ENDPOINTS; i++) {
        p->endpoints[i].ip = update->endpoints[i].ip;
        p->endpoints[i].port = update->endpoints[i].port;
        p->endpoints[i].is_ipv6 = update->endpoints[i].is_ipv6;
    }

    /* Initialize DISCO rate limiting state */
    p->last_ping_sent_ms = 0;
    p->last_pong_recv_ms = 0;
    p->trust_until_ms = 0;
    p->last_send_ms = 0;
    p->last_cmm_rx_ms = 0;
    p->best_last_pong_ms = 0;
    p->disco_shared_valid = false;
    p->last_upgrade_ms = 0;
    p->has_direct_path = false;
    p->best_ip = 0;
    p->best_port = 0;
    p->wg_peer_index = -1;
    p->peer_added_ms = ml_get_time_ms();
    p->derp_fallback_active = false;
    p->is_exit_node = update->is_exit_node;
    p->subnet_route_count = update->subnet_route_count;
    if (p->subnet_route_count > MICROLINK_MAX_PEER_ROUTES) {
        p->subnet_route_count = MICROLINK_MAX_PEER_ROUTES;
    }
    for (int r = 0; r < p->subnet_route_count; r++) {
        p->subnet_routes[r] = update->subnet_routes[r];
    }
    /* Liveness flag from control plane. has_online=false means the field was
     * absent in this MapResponse; default to true rather than offline so a
     * silent control plane doesn't grey out the whole peer list. */
    bool was_online = !new_slot && p->online;
    p->online = update->has_online ? update->online : true;
    if (was_online && !p->online) s_peer_went_offline = true;
    if (update->has_node_id) {
        p->node_id = update->node_id;
    }

    char ip_str[16];
    microlink_ip_to_str(update->vpn_ip, ip_str);
    ESP_LOGI(TAG, "Peer added: %s (%s) idx=%d endpoints=%d derp=%d key=%02x%02x%02x%02x%02x%02x%02x%02x",
             p->hostname, ip_str, idx, p->endpoint_count, p->derp_region,
             p->public_key[0], p->public_key[1], p->public_key[2], p->public_key[3],
             p->public_key[4], p->public_key[5], p->public_key[6], p->public_key[7]);

    wg_register_peer(ml, p);

    /* Persist to NVS for fast boot next time */
    ml_peer_nvs_save(p);

    /* Send CallMeMaybe to trigger peer-initiated handshake (NAT traversal).
     * Skip on cellular: our endpoints are behind carrier-grade NAT and
     * unreachable — all traffic goes through DERP relay. */
    if (!ml_at_socket_is_ready()) {
        disco_send_call_me_maybe(ml, idx);
    }

    /* Immediately probe known endpoints (throttled to avoid flooding with 100s of peers).
     * Only force-ping if fewer than 5 peers added in the last second;
     * the periodic probe (every 15s) will handle the rest.
     * Skip on cellular: direct probes fill DERP TX queue (~0.6s each on AT socket),
     * blocking time-critical WG handshake responses. */
    if (!ml_at_socket_is_ready()) {
        static uint64_t last_burst_ms = 0;
        static int burst_count = 0;
        uint64_t add_now = ml_get_time_ms();
        if (add_now - last_burst_ms > 1000) {
            burst_count = 0;
            last_burst_ms = add_now;
        }
        if (burst_count < 5) {
            disco_send_ping_to_peer(ml, idx, true);
            burst_count++;
        }
    }

    /* Notify app via callback */
    if (ml->peer_cb) {
        microlink_peer_info_t info = {
            .vpn_ip = p->vpn_ip,
            .online = true,
            .direct_path = false,
        };
        strncpy(info.hostname, p->hostname, sizeof(info.hostname) - 1);
        memcpy(info.public_key, p->public_key, 32);
        ml->peer_cb(ml, &info, ml->peer_cb_data);
    }

    return idx;
}

/* ML_PEER_ADD: a peer without a slot is parked, one that got a slot leaves
 * the parked list. */
static bool s_list_authoritative;

static bool admit_parked_online(microlink_t *ml);

/* Returns add_peer()'s result: the slot, -1 refused (allowlist), -2 no slot. */

/* listed: the update is an entry of the current peer list (see park_record). */
static int process_peer_add(microlink_t *ml, const ml_peer_update_t *update, bool listed) {
    s_peer_went_offline = false;
    int r = add_peer(ml, update);
    if (r == -2) {
        /* Every full netmap names the parked peers again: only a peer that
         * was not parked before counts for the summary line. */
        if (listed && parked_find(update) < 0) s_list_parked_n++;
        park_update(update, listed);
    }
    /* Got a slot, or the allowlist refuses it: either way not parked. A
     * refused peer is no route of this router; a new entry that the
     * allowlist accepts parks it again. */
    else unpark_peer(update);
    /* A table peer went offline through a full entry: it is evictable now.
     * The peer admitted here is new to the table, so it cannot set the
     * flag again; an evicted peer is parked, which admits nothing. While a
     * list is open admit_parked_online() does nothing; END covers it. */
    if (s_peer_went_offline) {
        s_peer_went_offline = false;
        admit_parked_online(ml);
    }
    return r;
}

/* New peers held back to the end of their list (2026-12-21). Within one
 * MapResponse a new online peer could come before a listed peer that goes
 * offline in the same list, or before a PeersRemoved entry: the table was
 * still full when the new peer was tried, and it was left out although a
 * slot was about to become free. While a list is open, a new peer that finds
 * the table full now waits here; the list's state changes and removals are
 * applied first, and the held peers are added at ML_PEER_LIST_END, in list
 * order. */
#define ML_DEFERRED_ADD_MAX CONFIG_ML_DEFERRED_ADD_MAX
static ml_peer_update_t *s_deferred[ML_DEFERRED_ADD_MAX > 0 ? ML_DEFERRED_ADD_MAX : 1];
static int s_deferred_count;
static bool s_list_open;
static uint64_t s_list_open_ms;     /* last own entry of the open list */
static uint64_t s_list_begin_ms;    /* its BEGIN */
static uint32_t s_list_seq;         /* its sequence number */
static uint32_t s_closed_list_seq;  /* list closed by the timeout, END not seen */
static bool     s_closed_list_auth; /* ... and its BEGIN was authoritative */
#define ML_LIST_END_TIMEOUT_MS 5000
#define ML_LIST_MAX_OPEN_MS    30000

static bool peer_table_full(const microlink_t *ml) {
    int active_n = 0;
    for (int i = 0; i < ML_MAX_PEERS; i++) {
        if (ml->peers[i].active) active_n++;
    }
    return active_n >= ml->config.max_peers;
}

static void flush_deferred_adds(microlink_t *ml) {
    for (int i = 0; i < s_deferred_count; i++) {
        process_peer_add(ml, s_deferred[i], true);
        free(s_deferred[i]);
        s_deferred[i] = NULL;
    }
    s_deferred_count = 0;
}

/* true: the update is kept in s_deferred and freed by flush_deferred_adds(). */
static bool defer_peer_add(microlink_t *ml, ml_peer_update_t *update) {
    if (!s_list_open || s_deferred_count >= ML_DEFERRED_ADD_MAX) return false;
    /* An offline peer would not get a slot at the end either: it is parked
     * right away (add_peer() refuses it, no eviction while the list is
     * open). So is an online one when the held-back list is full; the
     * admission at ML_PEER_LIST_END takes it from the parked list. */
    if (update->has_online && !update->online) return false;
    if (find_peer_by_key(ml, update->public_key) >= 0) return false;
    if (!peer_table_full(ml)) return false;
    s_deferred[s_deferred_count++] = update;
    return true;
}

/* A slot became free, or a table peer went offline (and is now evictable):
 * the most recently parked online peer is added through the normal path,
 * with eviction if the table is full. Without this it waited for an
 * Online=true patch or the next full netmap. Not while a list is open: its
 * END takes care of it. Returns true if the peer got a slot. */
/* Would add_peer() find room for an online peer with this address in a full
 * table? The same candidates as evict_offline_peer() (offline, or cached
 * and unconfirmed; never the priority peer or the exit node), plus any
 * other peer when the incoming one is the priority peer. */
static bool slot_obtainable(const microlink_t *ml, uint32_t vpn_ip) {
    bool incoming_priority = ml->config.priority_peer_ip != 0 &&
                             vpn_ip == ml->config.priority_peer_ip;
    for (int i = 0; i < ML_MAX_PEERS; i++) {
        const ml_peer_t *q = &ml->peers[i];
        if (!q->active) continue;
        if (ml->config.priority_peer_ip != 0 && q->vpn_ip == ml->config.priority_peer_ip) continue;
        if (incoming_priority) return true;
        if (ml->config.exit_node_ip != 0 && q->vpn_ip == ml->config.exit_node_ip) continue;
        if (!q->online || !q->netmap_confirmed) return true;
    }
    return false;
}

static bool admit_parked_online(microlink_t *ml) {
    if (!s_parked || s_list_open) return false;
    /* Newest first; a candidate the allowlist refuses leaves the parked
     * list (process_peer_add) and the next one is tried. */
    for (int tries = 0; tries < ML_PARKED_MAX; tries++) {
        int best = -1;
        for (int i = 0; i < ML_PARKED_MAX; i++) {
            const ml_parked_peer_t *e = &s_parked[i];
            if (!e->used || !e->online) continue;
            if (best < 0 || (int32_t)(e->parked_ms - s_parked[best].parked_ms) > 0) best = i;
        }
        if (best < 0) return false;

        /* Only when add_peer() can place it: a free slot, or a peer the
         * eviction rules would give up. Otherwise the attempt only failed,
         * parked the same peer again and logged "Peer table full" again. */
        bool table_full = peer_table_full(ml);
        if (table_full && !slot_obtainable(ml, s_parked[best].vpn_ip)) return false;

        ml_peer_update_t *u = ml_psram_calloc(1, sizeof(*u));
        if (!u) return false;
        parked_to_update(&s_parked[best], u);
        int r = process_peer_add(ml, u, false);
        if (r >= 0) {
            ESP_LOGI(TAG, "Parked online peer %s takes %s", u->hostname,
                     table_full ? "a slot (eviction)" : "the free slot");
            free(u);
            return true;
        }
        if (r == -1) {
            ESP_LOGD(TAG, "Parked peer %s refused by the allowlist — unparked", u->hostname);
            free(u);
            continue;
        }
        free(u);
        return false;
    }
    return false;
}

/* After a list closes (END, timeout, or a lost END): parked online peers
 * take the slots the list freed, and those of table peers it showed offline
 * (through the eviction rule) -- every parked online peer is considered,
 * newest first, the ones the list parked included. Stops when no slot can
 * be had; an evicted peer is parked offline, so it is not picked again. */
static void admit_all_parked(microlink_t *ml) {
    if (s_list_parked_n > 0) {
        ESP_LOGI(TAG, "Peer list: %d peer(s) newly parked, table full (%d slots)",
                 s_list_parked_n, ml->config.max_peers);
        s_list_parked_n = 0;
    }
    for (int n = 0; n < ML_PARKED_MAX; n++) {
        if (!admit_parked_online(ml)) break;
    }
}

static void remove_peer(microlink_t *ml, const ml_peer_update_t *update) {
    /* PeersRemoved identifies the peer by NodeID (#42); the authoritative
     * sweep and the legacy nodekey form identify it by public key. */
    int idx = update->has_node_id ? find_peer_by_node_id(ml, update->node_id)
                                  : find_peer_by_key(ml, update->public_key);
    if (idx < 0) {
        int pi = parked_find(update);
        if (pi >= 0) {
            ESP_LOGI(TAG, "Parked peer removed: %s", s_parked[pi].hostname);
            ml_peer_nvs_remove(s_parked[pi].public_key);
            s_parked[pi].used = false;
            return;
        }
        if (update->has_node_id)
            ESP_LOGW(TAG, "PeersRemoved for unknown NodeID=%llu — ignored",
                     (unsigned long long)update->node_id);
        return;
    }

    /* Remove from wireguard-lwip */
    if (ml->wg_netif && ml->peers[idx].wg_peer_index >= 0) {
        struct netif *netif = (struct netif *)ml->wg_netif;
        wireguardif_remove_peer(netif, (u8_t)ml->peers[idx].wg_peer_index);
    }

    char ip_str[16];
    microlink_ip_to_str(ml->peers[idx].vpn_ip, ip_str);
    ESP_LOGI(TAG, "Peer removed: %s (%s)", ml->peers[idx].hostname, ip_str);

    /* Drop the NVS cache entry too, or the peer resurrects at next boot
     * (#32 — removed/ACL-revoked peers must stay gone across reboots). */
    ml_peer_nvs_remove(ml->peers[idx].public_key);

    ml->peers[idx].active = false;
    drop_probes_for_slot(idx);

    /* Compact peer_count */
    while (ml->peer_count > 0 && !ml->peers[ml->peer_count - 1].active) {
        ml->peer_count--;
    }

    admit_parked_online(ml);
}

static void process_peer_updates(microlink_t *ml) {
    ml_peer_update_t *update;
    while (xQueueReceive(ml->peer_update_queue, &update, 0) == pdTRUE) {
        if (!update) continue;
        /* The end-of-list timeout counts from the open list's last own
         * entry (its ADDs and sweep removals, tagged by coord with the
         * list's sequence number), not from BEGIN: a long list arriving
         * slowly is not cut short. Entries of later responses (patches,
         * PeersRemoved) carry 0 and do not extend it. */
        if (s_list_open && update->list_seq != 0 && update->list_seq == s_list_seq) {
            s_list_open_ms = ml_get_time_ms();
        }
        switch (update->action) {
        case ML_PEER_ADD:
            /* A parked peer this list names is marked at once: if it is
             * held back, its record is only rewritten after the drop. */
            if (s_list_open) {
                int pi = parked_find(update);
                if (pi >= 0) s_parked[pi].seen = true;
            }
            if (defer_peer_add(ml, update)) continue;   /* not freed here */
            process_peer_add(ml, update, true);
            break;
        case ML_PEER_REMOVE:
            remove_peer(ml, update);
            break;
        case ML_PEER_LIST_BEGIN:
            if (s_list_open) {          /* the previous list's END was lost */
                s_list_open = false;
                flush_deferred_adds(ml);
                admit_all_parked(ml);
            }
            s_list_open = true;
            s_closed_list_seq = 0;
            s_list_open_ms = s_list_begin_ms = ml_get_time_ms();
            s_list_seq = update->list_seq;
            s_list_authoritative = update->authoritative;
            if (s_list_authoritative && s_parked) {
                for (int i = 0; i < ML_PARKED_MAX; i++) s_parked[i].seen = false;
            }
            break;
        case ML_PEER_LIST_END: {
            bool was_open = s_list_open;    /* not closed by the timeout */
            s_list_open = false;            /* evictions are allowed again */
            /* A full list that no longer names a parked peer: it has left.
             * Only when coord says every listed peer arrived: a lost ADD
             * would otherwise drop a live member. Its NVS entry goes too,
             * like the #32 sweep's: kept, a revoked peer would come back
             * from the cache at the next boot. Before the held-back peers are
             * added: a table peer they evict is parked unmarked, and every
             * table peer is listed (the sweep removed the others). */
            bool applied = was_open && s_list_authoritative && update->authoritative;
            if (applied && s_parked) {
                for (int i = 0; i < ML_PARKED_MAX; i++) {
                    if (!s_parked[i].used || s_parked[i].seen) continue;
                    ESP_LOGI(TAG, "Parked peer %s not in netmap — dropped",
                             s_parked[i].hostname);
                    ml_peer_nvs_remove(s_parked[i].public_key);
                    s_parked[i].used = false;
                }
            }
            s_list_authoritative = false;
            flush_deferred_adds(ml);
            admit_all_parked(ml);
            /* Stack margin after the heaviest path (a full table, with
             * evictions and admissions): logged once per boot. */
            {
                static bool stack_logged;
                if (!stack_logged && peer_table_full(ml)) {
                    stack_logged = true;
                    ESP_LOGI(TAG, "wg_mgr stack free min %u B (after a full-table netmap)",
                             (unsigned)uxTaskGetStackHighWaterMark(NULL));
                }
            }
            /* A full netmap, every entry of it delivered: the table now holds
             * this session's peers and routes. Counted after the table is
             * ordered (microlink_netmaps_applied() is read by other tasks). */
            /* The END of a list the timeout closed: by now every entry of
             * that list is applied (the queue is in order), so an applied
             * END still counts. The parked drop is skipped: the timeout
             * already admitted peers on the list's state. */
            bool late = !was_open && update->authoritative && update->list_seq != 0 &&
                        update->list_seq == s_closed_list_seq && s_closed_list_auth;
            s_closed_list_seq = 0;
            if (applied || late) {
                __sync_synchronize();
                ml->netmaps_applied++;
            }
            break;
        }
        case ML_PEER_NETMAP_EMPTY:
            /* Sent without a list of its own; an open list here is one whose
             * END was not queued (coord retries the count with this marker):
             * its peers are all queued ahead of it, so close it first. It
             * does not count as authoritative for the parked list. */
            if (s_list_open) {
                s_list_open = false;
                flush_deferred_adds(ml);
                s_list_authoritative = false;
                admit_all_parked(ml);
            }
            __sync_synchronize();
            ml->netmaps_applied++;
            break;
        case ML_PEER_UPDATE_ENDPOINT:
            /* Delta from PeersChangedPatch. Look up by NodeID first (the
             * canonical key in PeerChange), fall back to nodekey when the
             * patch carried a key rotation. is_exit_node is NOT touched
             * here — the patch doesn't carry AllowedIPs, so we'd otherwise
             * clobber the exit-node flag on any endpoint-only update. */
            {
                int idx = -1;
                if (update->has_node_id) {
                    idx = find_peer_by_node_id(ml, update->node_id);
                }
                if (idx < 0) {
                    /* All-zero public_key means "patch carried no Key"; skip lookup. */
                    static const uint8_t zero_key[32] = {0};
                    if (memcmp(update->public_key, zero_key, 32) != 0) {
                        idx = find_peer_by_key(ml, update->public_key);
                    }
                }
                if (idx >= 0) {
                    ml_peer_t *p = &ml->peers[idx];
                    if (update->endpoint_count > 0) {
                        p->endpoint_count = update->endpoint_count;
                        for (int i = 0; i < update->endpoint_count && i < ML_MAX_ENDPOINTS; i++) {
                            p->endpoints[i].ip = update->endpoints[i].ip;
                            p->endpoints[i].port = update->endpoints[i].port;
                            p->endpoints[i].is_ipv6 = update->endpoints[i].is_ipv6;
                        }
                    }
                    if (update->derp_region > 0) {
                        p->derp_region = update->derp_region;
                    }
                    if (update->has_online) {
                        p->online = update->online;
                    }
                    ESP_LOGI(TAG, "Peer patched: %s (NodeID=%llu eps=%d derp=%d online=%d)",
                             p->hostname, (unsigned long long)p->node_id,
                             p->endpoint_count, p->derp_region, p->online);
                    /* Went offline: a parked online peer may take its slot. */
                    if (update->has_online && !update->online) {
                        admit_parked_online(ml);
                    }
                } else if ((idx = parked_find(update)) >= 0) {
                    ml_parked_peer_t *r = &s_parked[idx];
                    if (update->endpoint_count > 0) parked_set_endpoints(r, update);
                    if (update->derp_region > 0) r->derp_region = update->derp_region;
                    if (update->has_online) r->online = update->online;
                    ESP_LOGI(TAG, "Parked peer patched: %s (NodeID=%llu online=%d)",
                             r->hostname, (unsigned long long)update->node_id, r->online);
                    if (update->has_online && update->online) {
                        /* Back online: add it like a netmap entry, from a
                         * temporary update (an eviction may park another
                         * peer into this record). */
                        ml_peer_update_t *u = ml_psram_calloc(1, sizeof(*u));
                        if (u) {
                            parked_to_update(r, u);
                            int res = process_peer_add(ml, u, false);
                            if (res >= 0) {
                                ESP_LOGI(TAG, "Parked peer %s is online again — added",
                                         u->hostname);
                            } else {
                                ESP_LOGD(TAG, "Parked peer %s is online again — %s", u->hostname,
                                         res == -1 ? "refused by the allowlist, unparked"
                                                   : "no slot, stays parked");
                            }
                            free(u);
                        }
                    }
                } else {
                    ESP_LOGW(TAG, "Patch for unknown peer (NodeID=%llu) — ignored",
                             (unsigned long long)update->node_id);
                }
            }
            break;
        }
        free(update);
    }

    /* A list whose END never came (its allocation or queue send failed):
     * the held peers are added after ML_LIST_END_TIMEOUT_MS instead of at
     * the next list. The list does not count as complete. */
    /* A hard cap from BEGIN as well, should the list's own entries keep
     * trickling in. */
    uint64_t now_ms = ml_get_time_ms();
    bool list_quiet = s_list_open && now_ms - s_list_open_ms > ML_LIST_END_TIMEOUT_MS;
    bool list_capped = s_list_open && now_ms - s_list_begin_ms > ML_LIST_MAX_OPEN_MS;
    if (list_quiet || list_capped) {
        if (list_quiet) {
            ESP_LOGW(TAG, "Peer list end not received (no entry for %d ms) — closing the list",
                     ML_LIST_END_TIMEOUT_MS);
        } else {
            ESP_LOGW(TAG, "Peer list still open after %d ms, entries keep coming — closing the list",
                     ML_LIST_MAX_OPEN_MS);
        }
        s_closed_list_seq = s_list_seq;
        s_closed_list_auth = s_list_authoritative;
        s_list_open = false;
        flush_deferred_adds(ml);
        s_list_authoritative = false;
        admit_all_parked(ml);
    }
}

/* ============================================================================
 * DISCO Protocol
 * ========================================================================== */

static void disco_build_ping(microlink_t *ml, int peer_idx,
                               uint8_t *out, size_t *out_len) {
    ml_peer_t *p = &ml->peers[peer_idx];

    /* Plaintext: [type(1)][version(1)][txid(12)][nodekey(32)] = 46 bytes */
    uint8_t plaintext[46];
    plaintext[0] = DISCO_MSG_PING;
    plaintext[1] = 0;  /* version */

    /* Generate random transaction ID */
    uint8_t txid[DISCO_TXID_LEN];
    esp_fill_random(txid, DISCO_TXID_LEN);
    memcpy(plaintext + 2, txid, DISCO_TXID_LEN);
    memcpy(plaintext + 14, ml->wg_public_key, 32);

    /* Generate random nonce */
    uint8_t nonce[DISCO_NONCE_LEN];
    esp_fill_random(nonce, DISCO_NONCE_LEN);

    /* Encrypt with NaCl box: our disco private key -> peer's disco public key */
    uint8_t ciphertext[46 + NACL_BOX_MACBYTES];
    const uint8_t *shared = disco_shared_key(ml, p);
    if (!shared) { *out_len = 0; return; }
    nacl_box_afternm(ciphertext, plaintext, sizeof(plaintext), nonce, shared);

    /* Build packet: magic(6) + our_disco_pubkey(32) + nonce(24) + ciphertext(62) = 124 bytes */
    size_t pos = 0;
    memcpy(out + pos, DISCO_MAGIC, 6); pos += 6;
    memcpy(out + pos, ml->disco_public_key, 32); pos += 32;
    memcpy(out + pos, nonce, DISCO_NONCE_LEN); pos += DISCO_NONCE_LEN;
    memcpy(out + pos, ciphertext, sizeof(ciphertext)); pos += sizeof(ciphertext);
    *out_len = pos;

    /* Track pending probe */
    bool registered = false;
    for (int i = 0; i < MAX_PENDING_PROBES; i++) {
        if (!pending_probes[i].active) {
            memcpy(pending_probes[i].txid, txid, DISCO_TXID_LEN);
            pending_probes[i].peer_index = peer_idx;
            pending_probes[i].sent_ms = ml_get_time_ms();
            pending_probes[i].active = true;
            registered = true;
            ESP_LOGD(TAG, "Probe registered slot=%d peer=%s txid=%02x%02x%02x%02x",
                     i, p->hostname, txid[0], txid[1], txid[2], txid[3]);
            break;
        }
    }
    if (!registered) {
        /* Rate-limited: when the table saturates this fires many times a second,
         * and the logging itself starves the task watchdog (observed: reboot
         * loop under a DISCO storm from a single busy peer). One line every
         * 10 s says the same thing without becoming the fault it is reporting.
         * (Throttle pattern lifted from timmills' #36 series.) */
        static uint64_t last_full_log_ms = 0;
        static uint32_t full_suppressed = 0;
        uint64_t now_ms = ml_get_time_ms();
        if (now_ms - last_full_log_ms > 10000) {
            ESP_LOGW(TAG, "DISCO probe table full (%d slots), pong will be unmatched"
                          " (%lu more suppressed in the last 10s)",
                     MAX_PENDING_PROBES, (unsigned long)full_suppressed);
            last_full_log_ms = now_ms;
            full_suppressed = 0;
        } else {
            full_suppressed++;
        }
    }
}

static void disco_build_pong(microlink_t *ml, int peer_idx,
                               const uint8_t *txid,
                               uint32_t src_ip, uint16_t src_port,
                               uint8_t *out, size_t *out_len) {
    ml_peer_t *p = &ml->peers[peer_idx];

    /* Plaintext: [type(1)][version(1)][txid(12)][src_addr(18)] = 32 bytes */
    /* src_addr: IPv6-mapped IPv4 (16 bytes) + port (2 bytes big-endian) */
    uint8_t plaintext[32];
    plaintext[0] = DISCO_MSG_PONG;
    plaintext[1] = 0;
    memcpy(plaintext + 2, txid, DISCO_TXID_LEN);

    /* IPv6-mapped IPv4: ::ffff:A.B.C.D */
    memset(plaintext + 14, 0, 10);
    plaintext[24] = 0xff;
    plaintext[25] = 0xff;
    plaintext[26] = (src_ip >> 24) & 0xFF;
    plaintext[27] = (src_ip >> 16) & 0xFF;
    plaintext[28] = (src_ip >> 8) & 0xFF;
    plaintext[29] = src_ip & 0xFF;
    plaintext[30] = (src_port >> 8) & 0xFF;
    plaintext[31] = src_port & 0xFF;

    /* Generate random nonce */
    uint8_t nonce[DISCO_NONCE_LEN];
    esp_fill_random(nonce, DISCO_NONCE_LEN);

    /* Encrypt */
    uint8_t ciphertext[32 + NACL_BOX_MACBYTES];
    const uint8_t *shared = disco_shared_key(ml, p);
    if (!shared) { *out_len = 0; return; }
    nacl_box_afternm(ciphertext, plaintext, sizeof(plaintext), nonce, shared);

    /* Build packet */
    size_t pos = 0;
    memcpy(out + pos, DISCO_MAGIC, 6); pos += 6;
    memcpy(out + pos, ml->disco_public_key, 32); pos += 32;
    memcpy(out + pos, nonce, DISCO_NONCE_LEN); pos += DISCO_NONCE_LEN;
    memcpy(out + pos, ciphertext, sizeof(ciphertext)); pos += sizeof(ciphertext);
    *out_len = pos;
}

static void disco_send_ping_to_peer(microlink_t *ml, int peer_idx, bool force) {
    ml_peer_t *p = &ml->peers[peer_idx];
    uint64_t now = ml_get_time_ms();

    /* Rate limit: don't ping more often than DISCO_PING_INTERVAL_MS (skip if forced) */
    if (!force && now - p->last_ping_sent_ms < ML_DISCO_PING_INTERVAL_MS) {
        return;
    }

    uint8_t pkt[256];
    size_t pkt_len = 0;
    disco_build_ping(ml, peer_idx, pkt, &pkt_len);

    if (pkt_len == 0) return;

    bool direct_sent = false;

    /* If we have a known working direct path, send there FIRST.
     * This is critical for heartbeat pings to renew trust_until_ms.
     * A DERP pong would arrive with via_derp=true and NOT renew trust. */
    if (p->has_direct_path && p->best_ip != 0 && p->best_port != 0) {
        disco_udp_sendto(ml, pkt, pkt_len, p->best_ip, p->best_port);
        direct_sent = true;
    }

    /* Also try direct UDP to all known endpoints from MapResponse */
    {
        bool has_udp = disco_has_udp_path(ml);
        if (has_udp) {
            for (int i = 0; i < p->endpoint_count; i++) {
                if (!p->endpoints[i].is_ipv6 && p->endpoints[i].ip != 0) {
                    /* Skip if same as best_ip (already sent) */
                    if (p->endpoints[i].ip == p->best_ip &&
                        p->endpoints[i].port == p->best_port) continue;
                    int ret = disco_udp_sendto(ml, pkt, pkt_len, p->endpoints[i].ip, p->endpoints[i].port);
                    if (!direct_sent) {  /* Log only first direct send per peer */
                        ESP_LOGI(TAG, "  direct probe -> %d.%d.%d.%d:%d (%d eps, ret=%d)",
                                 (int)((p->endpoints[i].ip >> 24) & 0xFF),
                                 (int)((p->endpoints[i].ip >> 16) & 0xFF),
                                 (int)((p->endpoints[i].ip >> 8) & 0xFF),
                                 (int)(p->endpoints[i].ip & 0xFF),
                                 (int)p->endpoints[i].port,
                                 p->endpoint_count, ret);
                    }
                    direct_sent = true;
                }
            }
        }
        if (!has_udp) {
            ESP_LOGW(TAG, "  no UDP path for %s (sock4=%d)", p->hostname, ml->disco_sock4);
        } else if (!direct_sent && p->endpoint_count > 0) {
            ESP_LOGW(TAG, "  %s: %d eps but none usable (all IPv6?)", p->hostname, p->endpoint_count);
        }
    }

    /* Send via DERP as fallback (or always for initial probes).
     * Skip DERP for heartbeat pings when direct path is active to avoid
     * DERP pong stealing the probe match from the direct pong. */
    if (!p->has_direct_path || !direct_sent) {
        ml_derp_queue_send(ml, p->public_key, pkt, pkt_len);
        ESP_LOGD(TAG, "DISCO PING -> %s via DERP", p->hostname);
    } else {
        ESP_LOGD(TAG, "DISCO PING -> %s via direct %d.%d.%d.%d:%d",
                 p->hostname,
                 (int)((p->best_ip >> 24) & 0xFF), (int)((p->best_ip >> 16) & 0xFF),
                 (int)((p->best_ip >> 8) & 0xFF), (int)(p->best_ip & 0xFF),
                 (int)p->best_port);
    }

    p->last_ping_sent_ms = now;
}

static void process_disco_ping(microlink_t *ml, const ml_rx_packet_t *pkt,
                                 const uint8_t *sender_disco_key,
                                 const uint8_t *decrypted, size_t decrypted_len) {
    if (decrypted_len < 14) return;

    /* Extract txid from decrypted payload */
    const uint8_t *txid = decrypted + 2;

    /* Find peer by disco key */
    int peer_idx = find_peer_by_disco_key(ml, sender_disco_key);
    if (peer_idx < 0) {
        ESP_LOGW(TAG, "DISCO ping from unknown peer");
        return;
    }

    ml_peer_t *p = &ml->peers[peer_idx];

    ESP_LOGD(TAG, "DISCO PING from %s (via %s)",
             p->hostname, pkt->via_derp ? "DERP" : "direct");

    /* Nothing is sent from here beyond the PONG below -- a PING must not
     * trigger a PING, or two nodes chase each other. (The reference client
     * also files the source as a candidate endpoint; that is deliberately
     * not done here: without latency-based path selection a second
     * answering address makes best_ip/best_port flap between the two and,
     * with no data flowing, every flap forces a WireGuard handshake --
     * observed with a NAT'd container peer whose pings leave from a port
     * other than its listening one.) */

    /* Build PONG */
    uint8_t pong[256];
    size_t pong_len = 0;
    disco_build_pong(ml, peer_idx, txid, pkt->src_ip, pkt->src_port,
                     pong, &pong_len);

    if (pong_len == 0) return;

    /* One PONG, back to where the PING came from (reference client
     * handlePingLocked: a single sendDiscoMessage to the source -- the
     * source address for a direct PING, DERP for a DERP PING). The old
     * fan-out (source + every LAN endpoint of the peer + always a DERP copy)
     * cost the pinger an "unmatched PONG" per extra copy and a DERP round
     * trip per PING for nothing: a direct PING proves the direct return
     * path already, and a peer probing our LAN address gets its PONG from
     * that PING on its own. DERP only if the direct send itself fails. */
    if (!pkt->via_derp && pkt->src_ip != 0 && pkt->src_port != 0) {
        if (disco_udp_sendto(ml, pong, pong_len, pkt->src_ip, pkt->src_port) < 0) {
            ml_derp_queue_send(ml, p->public_key, pong, pong_len);
            ESP_LOGD(TAG, "PONG -> %s via DERP (direct send failed)", p->hostname);
        } else {
            ESP_LOGD(TAG, "PONG -> %s direct", p->hostname);
        }
    } else {
        ml_derp_queue_send(ml, p->public_key, pong, pong_len);
        ESP_LOGD(TAG, "PONG -> %s via DERP", p->hostname);
    }
}

static void process_disco_pong(microlink_t *ml, const ml_rx_packet_t *pkt,
                                 const uint8_t *sender_disco_key,
                                 const uint8_t *decrypted, size_t decrypted_len) {
    if (decrypted_len < 14) return;

    const uint8_t *txid = decrypted + 2;
    uint64_t now = ml_get_time_ms();

    /* Match transaction ID */
    bool matched = false;
    for (int i = 0; i < MAX_PENDING_PROBES; i++) {
        if (!pending_probes[i].active) continue;
        if (memcmp(pending_probes[i].txid, txid, DISCO_TXID_LEN) != 0) continue;

        int peer_idx = pending_probes[i].peer_index;
        if (peer_idx < 0 || peer_idx >= ml->peer_count) {
            pending_probes[i].active = false;
            continue;
        }

        ml_peer_t *p = &ml->peers[peer_idx];
        uint64_t rtt_ms = now - pending_probes[i].sent_ms;

        ESP_LOGD(TAG, "DISCO PONG from %s: RTT=%llu ms (via %s)",
                 p->hostname, (unsigned long long)rtt_ms,
                 pkt->via_derp ? "DERP" : "direct");

        p->last_pong_recv_ms = now;

        /* If direct reply, update best path -- but stick to the current one
         * while it still answers. A peer can answer from two addresses (its
         * LAN address and its public NAT mapping are both in the netmap and
         * both get our ping; a NAT may also flip ports), and following every
         * PONG made best_ip/best_port flap between them; with no data
         * flowing, every flap forced a WireGuard handshake below (measured:
         * one per 3 s toward such a peer). The reference client keeps
         * bestAddr while it is trusted (trustUDPAddrDuration, 6.5 s) and
         * only moves on clearly better latency; without per-endpoint
         * latency here the rule is: keep the best while it answered within
         * that window, let another address take over once it went quiet. */
        if (!pkt->via_derp && pkt->src_ip != 0 && p->has_direct_path &&
            (p->best_ip != pkt->src_ip || p->best_port != pkt->src_port) &&
            (now - p->best_last_pong_ms) < ML_DISCO_BEST_STICKY_MS) {
            ESP_LOGD(TAG, "PONG from %s via %d.%d.%d.%d:%d, keeping best %d.%d.%d.%d:%d (answered %llu ms ago)",
                     p->hostname,
                     (int)((pkt->src_ip >> 24) & 0xFF), (int)((pkt->src_ip >> 16) & 0xFF),
                     (int)((pkt->src_ip >> 8) & 0xFF), (int)(pkt->src_ip & 0xFF), (int)pkt->src_port,
                     (int)((p->best_ip >> 24) & 0xFF), (int)((p->best_ip >> 16) & 0xFF),
                     (int)((p->best_ip >> 8) & 0xFF), (int)(p->best_ip & 0xFF), (int)p->best_port,
                     (unsigned long long)(now - p->best_last_pong_ms));
            pending_probes[i].active = false;
            matched = true;
            break;
        }
        if (!pkt->via_derp && pkt->src_ip != 0) {
            p->best_ip = pkt->src_ip;
            p->best_port = pkt->src_port;
            p->best_last_pong_ms = now;
            p->has_direct_path = true;
            p->trust_until_ms = now + ML_DISCO_TRUST_DURATION_MS;
            /* Phase 1.5g — a direct PONG arrived; clear the DERP-only flag so
             * we'll switch back to direct (handled by wireguardif_update_endpoint
             * a few lines below with the new pkt->src_ip:src_port). */
            p->derp_fallback_active = false;

            /* Update WireGuard endpoint to direct path.
             * Always update the stored endpoint. Only force a handshake if we
             * already have an active WG session (peer has us in their config).
             * For idle peers, the next incoming initiation will use this endpoint. */
            if (ml->wg_netif && p->wg_peer_index >= 0) {
                struct netif *netif = (struct netif *)ml->wg_netif;
                ip_addr_t ep_ip;
                IP_SET_TYPE_VAL(ep_ip, IPADDR_TYPE_V4);
                ip4_addr_set_u32(ip_2_ip4(&ep_ip), htonl(pkt->src_ip));
                wireguardif_update_endpoint(netif, (u8_t)p->wg_peer_index,
                                             &ep_ip, pkt->src_port);

                /* Only call connect (forces handshake) if:
                 * 1. Peer has an active WG session, AND
                 * 2. The endpoint actually changed (avoid re-handshake on every heartbeat PONG) */
                ip_addr_t cur_ip;
                u16_t cur_port;
                err_t is_up = wireguardif_peer_is_up(netif, (u8_t)p->wg_peer_index,
                                                       &cur_ip, &cur_port);
                if (is_up == ERR_OK) {
                    /* Check if endpoint actually changed */
                    uint32_t cur_ip_u32 = ip4_addr_get_u32(ip_2_ip4(&cur_ip));
                    uint32_t new_ip_u32 = htonl(pkt->src_ip);
                    if (cur_ip_u32 != new_ip_u32 || cur_port != pkt->src_port) {
                        /* Throughput-collapse fix (2026-05-24): peers behind
                         * carrier-grade NAT (here: dk-tailscale-lxc, observed
                         * port flipping every 30-60 s between :41641 and
                         * :41642) generate continuous endpoint-changed PONGs.
                         * The old code unconditionally re-handshaked on every
                         * flip — each handshake stalls TX ~5-15 s, which is
                         * what the user sees as "speedtest collapses to
                         * 0.07 Mbps".
                         *
                         * wireguardif_update_endpoint() above already updated
                         * peer->ip:port — the next TX packet goes to the new
                         * endpoint with the EXISTING valid keypair. WireGuard
                         * authenticates by key, not by endpoint, so the peer
                         * still decrypts our packets correctly.
                         *
                         * Only force a fresh handshake when the encrypted
                         * data path is ALSO stale (no RX in 5+ s) — at that
                         * point the keypair may genuinely be out of sync. */
                        struct wireguard_device *dev = wireguardif_device(netif);
                        uint32_t last_rx_age_ms = 0xFFFFFFFF;
                        if (dev && p->wg_peer_index < WIREGUARD_MAX_PEERS) {
                            struct wireguard_peer *wp = &dev->peers[p->wg_peer_index];
                            if (wp->last_rx) {
                                uint32_t now_wg = wireguard_sys_now();
                                uint32_t age = now_wg - wp->last_rx;
                                last_rx_age_ms = (age > 0x7FFFFFFFu) ? 0 : age;
                            }
                        }
                        bool data_alive = (last_rx_age_ms < 5000);
                        if (data_alive) {
                            ESP_LOGI(TAG, "WG endpoint port flip (NAT-rebind) for %s "
                                          "%d.%d.%d.%d:%d -> :%d; data alive "
                                          "(last_rx=%ums), reusing keypair (no handshake)",
                                     p->hostname,
                                     (int)((cur_ip_u32 >> 0) & 0xFF), (int)((cur_ip_u32 >> 8) & 0xFF),
                                     (int)((cur_ip_u32 >> 16) & 0xFF), (int)((cur_ip_u32 >> 24) & 0xFF),
                                     (int)cur_port, (int)pkt->src_port,
                                     (unsigned)last_rx_age_ms);
                        } else {
                            /* No data lately either -- still no reason for a
                             * handshake. WireGuard authenticates by key and
                             * roams by design: the existing keypair keeps
                             * working at the new address, and a peer that
                             * really lost the session is caught by the WG
                             * timers and by the DERP retry above (up != OK).
                             * The forced handshake that used to sit here
                             * fought wireguardif's own roaming on a
                             * dual-homed peer -- DISCO's best said one of its
                             * addresses, its WireGuard packets arrived from
                             * the other, so the endpoint changed on every
                             * heartbeat and re-handshaked every 3 s for ever.
                             * The reference client never handshakes on an
                             * endpoint change. */
                            ESP_LOGD(TAG, "WG endpoint re-pointed to direct: %d.%d.%d.%d:%d for %s "
                                          "(last_rx=%ums, session kept)",
                                     (int)((pkt->src_ip >> 24) & 0xFF), (int)((pkt->src_ip >> 16) & 0xFF),
                                     (int)((pkt->src_ip >> 8) & 0xFF), (int)(pkt->src_ip & 0xFF),
                                     (int)pkt->src_port, p->hostname,
                                     (unsigned)last_rx_age_ms);
                        }
                    }
                } else {
                    ESP_LOGD(TAG, "WG endpoint stored (no session): %d.%d.%d.%d:%d for %s",
                             (int)((pkt->src_ip >> 24) & 0xFF), (int)((pkt->src_ip >> 16) & 0xFF),
                             (int)((pkt->src_ip >> 8) & 0xFF), (int)(pkt->src_ip & 0xFF),
                             (int)pkt->src_port, p->hostname);
                    /* Direct-path discovered but no WG session yet. Fire a one-shot
                     * handshake init via direct UDP, but rate-limit so a dropped or
                     * unanswered init gets another try every INITIAL_HANDSHAKE_RETRY_MS.
                     * The original implementation set a single boolean and gave up —
                     * any peer whose first init was lost stayed forever without a
                     * session even though subsequent direct PONGs kept arriving.
                     * We still clear peer->active right after wireguardif_connect()
                     * so the WG layer doesn't busy-loop retries at 5 s; the retry
                     * cadence comes from this DISCO PONG handler instead. */
                    #define INITIAL_HANDSHAKE_RETRY_MS 30000ULL
                    bool first_try = (p->last_init_handshake_ms == 0);
                    bool retry_due = !first_try &&
                                     (now - p->last_init_handshake_ms > INITIAL_HANDSHAKE_RETRY_MS);
                    if (first_try || retry_due) {
                        p->last_init_handshake_ms = now;
                        wireguardif_update_endpoint(netif, (u8_t)p->wg_peer_index,
                                                     &ep_ip, pkt->src_port);
                        wireguardif_connect(netif, (u8_t)p->wg_peer_index);
                        {
                            struct wireguard_device *dev = wireguardif_device(netif);
                            if (dev && p->wg_peer_index < WIREGUARD_MAX_PEERS) {
                                dev->peers[p->wg_peer_index].active = false;
                            }
                        }
                        ESP_LOGI(TAG, "WG direct handshake %s to %s",
                                 first_try ? "init" : "retry", p->hostname);
                    }
                    #undef INITIAL_HANDSHAKE_RETRY_MS
                }
            }
        }

        pending_probes[i].active = false;
        matched = true;
        break;
    }

    if (!matched) {
        /* Rate-limited for the same reason as the probe-table-full warning
         * above: a peer retrying eagerly against us produces a continuous
         * unmatched-pong stream, and logging every one of them starved the
         * task watchdog into a reboot loop (field-observed on the bench under
         * fire from one aggressive peer). The lookup work is also skipped
         * while suppressed — it only feeds the log line. */
        static uint64_t last_unmatched_log_ms = 0;
        static uint32_t unmatched_suppressed = 0;
        uint64_t now_ms = ml_get_time_ms();
        if (now_ms - last_unmatched_log_ms > 10000) {
            /* Find peer by disco key for logging */
            int peer_idx = find_peer_by_disco_key(ml, sender_disco_key);
            const char *name = peer_idx >= 0 ? ml->peers[peer_idx].hostname : "?";
            int active_count = 0;
            for (int i = 0; i < MAX_PENDING_PROBES; i++) {
                if (pending_probes[i].active) active_count++;
            }
            ESP_LOGI(TAG, "DISCO PONG unmatched from %s (via %s) txid=%02x%02x%02x%02x, active_probes=%d"
                          " (%lu more suppressed in the last 10s)",
                     name, pkt->via_derp ? "DERP" : "direct",
                     txid[0], txid[1], txid[2], txid[3], active_count,
                     (unsigned long)unmatched_suppressed);
            last_unmatched_log_ms = now_ms;
            unmatched_suppressed = 0;
        } else {
            unmatched_suppressed++;
        }
    }
}

static void process_disco_packet(microlink_t *ml, const ml_rx_packet_t *pkt) {
    if (pkt->len < 62) return;  /* magic(6) + key(32) + nonce(24) = 62 minimum */

    /* Verify DISCO magic */
    if (memcmp(pkt->data, DISCO_MAGIC, 6) != 0) return;

    ESP_LOGD(TAG, "DISCO RX: %d bytes via %s, disco_key=%02x%02x%02x%02x",
             (int)pkt->len, pkt->via_derp ? "DERP" : "direct",
             pkt->data[6], pkt->data[7], pkt->data[8], pkt->data[9]);

    /* Extract sender's disco public key */
    const uint8_t *sender_disco_key = pkt->data + 6;

    /* Extract nonce */
    const uint8_t *nonce = pkt->data + 38;

    /* Decrypt ciphertext */
    const uint8_t *ciphertext = pkt->data + 62;
    size_t ciphertext_len = pkt->len - 62;

    if (ciphertext_len < NACL_BOX_MACBYTES) return;

    /* Identify the sender by its disco key BEFORE touching the crypto
     * (reference client: discoInfoForKnownPeerLocked only for keys that
     * belong to a peer). A key that matches no peer -- a rotation the netmap
     * has not delivered yet, or a stranger -- is dropped without an X25519;
     * the handlers below could do nothing with it anyway. */
    int sender_idx = find_peer_by_disco_key(ml, sender_disco_key);
    if (sender_idx < 0) {
        static uint64_t last_unknown_log_ms = 0;
        static uint32_t unknown_suppressed = 0;
        uint64_t now_ms = ml_get_time_ms();
        if (now_ms - last_unknown_log_ms > 10000) {
            ESP_LOGD(TAG, "DISCO from unknown disco key %02x%02x%02x%02x... via %s dropped"
                          " (%lu more in the last 10 s)",
                     sender_disco_key[0], sender_disco_key[1],
                     sender_disco_key[2], sender_disco_key[3],
                     pkt->via_derp ? "DERP" : "direct", (unsigned long)unknown_suppressed);
            last_unknown_log_ms = now_ms;
            unknown_suppressed = 0;
        } else {
            unknown_suppressed++;
        }
        return;
    }
    const uint8_t *shared = disco_shared_key(ml, &ml->peers[sender_idx]);
    if (!shared) return;

    size_t plaintext_len = ciphertext_len - NACL_BOX_MACBYTES;
    uint8_t *plaintext = malloc(plaintext_len);
    if (!plaintext) return;

    if (nacl_box_open_afternm(plaintext, ciphertext, ciphertext_len, nonce, shared) != 0) {
        /* The sender is a known peer and its key is current, so the box was
         * sealed for someone else. The usual case: two nodes behind one NAT
         * both advertised the same public endpoint at different times, and the
         * sender still probes the stale one - a message meant for the other
         * node lands here. The reference client drops these silently
         * ("wrong rcpt?"); one line a minute keeps a real key-material
         * problem (#31) visible without a WARN per probe. */
        static uint64_t last_wrong_rcpt_log_ms = 0;
        static uint32_t wrong_rcpt_suppressed = 0;
        uint64_t now_ms = ml_get_time_ms();
        if (now_ms - last_wrong_rcpt_log_ms > 60000) {
            ESP_LOGW(TAG, "DISCO from %s (via %s, disco_key=%02x%02x%02x%02x...) not sealed for us - "
                          "usually a stale endpoint shared with another node behind the same NAT; "
                          "dropped (%lu more in the last 60 s)",
                     ml->peers[sender_idx].hostname,
                     pkt->via_derp ? "DERP" : "direct",
                     sender_disco_key[0], sender_disco_key[1],
                     sender_disco_key[2], sender_disco_key[3],
                     (unsigned long)wrong_rcpt_suppressed);
            last_wrong_rcpt_log_ms = now_ms;
            wrong_rcpt_suppressed = 0;
        } else {
            wrong_rcpt_suppressed++;
        }
        free(plaintext);
        return;
    }

    if (plaintext_len < 2) {
        free(plaintext);
        return;
    }

    uint8_t msg_type = plaintext[0];
    switch (msg_type) {
    case DISCO_MSG_PING:
        process_disco_ping(ml, pkt, sender_disco_key, plaintext, plaintext_len);
        break;
    case DISCO_MSG_PONG:
        process_disco_pong(ml, pkt, sender_disco_key, plaintext, plaintext_len);
        break;
    case DISCO_MSG_CALL_ME_MAYBE:
        {
            /* CallMeMaybe: after type(1)+version(1), payload is N x 18-byte entries
             * Each entry: 16-byte IP (IPv6 or IPv4-mapped) + 2-byte port (big-endian) */
            int peer_idx = find_peer_by_disco_key(ml, sender_disco_key);
            if (peer_idx < 0) {
                ESP_LOGW(TAG, "CallMeMaybe from unknown peer");
                break;
            }

            const uint8_t *ep_data = plaintext + 2;
            size_t ep_data_len = plaintext_len - 2;
            int ep_count = ep_data_len / 18;

            ESP_LOGD(TAG, "CallMeMaybe from %s: %d endpoints (udp_path=%d, at_sock=%d)",
                     ml->peers[peer_idx].hostname, ep_count,
                     disco_has_udp_path(ml), ml_at_socket_is_ready());

            /* No CallMeMaybe in reply. The reference client (magicsock
             * handleCallMeMaybe) only pings the endpoints it was given; it
             * sends its own CallMeMaybe when IT has traffic for us and no
             * trusted direct path. microlink used to echo one back, so two
             * microlink nodes without a WireGuard session bounced
             * CallMeMaybe -> ping burst -> CallMeMaybe between each other for
             * ever (esphome-tailscale#46: ~9 DISCO packets/s from one peer).
             * The peer learns our address from the source of the pings below
             * and from the PONGs we send to its own pings; we learn its from
             * the PONGs to our probes of its netmap endpoints.
             *
             * Per-peer floor on the burst: a well-behaved peer sends at most
             * one CallMeMaybe per heartbeat (3 s); faster than that is an
             * older microlink echoing ours, and every probe below costs an
             * X25519. A suppressed burst is simply dropped: the peer's next
             * CallMeMaybe or our next probe round covers it. */
            ml_peer_t *cp = &ml->peers[peer_idx];
            uint64_t cmm_now = ml_get_time_ms();
            bool burst_ok = (cp->last_cmm_rx_ms == 0) ||
                            (cmm_now - cp->last_cmm_rx_ms >= ML_DISCO_CMM_BURST_FLOOR_MS);
            if (burst_ok) {
                cp->last_cmm_rx_ms = cmm_now;
            } else {
                ESP_LOGD(TAG, "CallMeMaybe burst from %s suppressed (%llu ms after the previous one)",
                         cp->hostname, (unsigned long long)(cmm_now - cp->last_cmm_rx_ms));
            }

            /* Probe each endpoint with a DISCO ping.
             * Skip on cellular: direct UDP impossible, saves TX queue capacity. */
            for (int i = 0; !ml_at_socket_is_ready() && i < ep_count && i < ML_MAX_ENDPOINTS; i++) {
                const uint8_t *entry = ep_data + (i * 18);
                uint16_t port = (entry[16] << 8) | entry[17];

                /* Check for IPv4-mapped IPv6: ::ffff:A.B.C.D */
                bool is_v4_mapped = true;
                for (int j = 0; j < 10; j++) {
                    if (entry[j] != 0) { is_v4_mapped = false; break; }
                }
                if (entry[10] != 0xff || entry[11] != 0xff) is_v4_mapped = false;

                ESP_LOGD(TAG, "  CMM ep[%d]: v4mapped=%d port=%d bytes=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
                         i, is_v4_mapped, port,
                         entry[0], entry[1], entry[2], entry[3],
                         entry[4], entry[5], entry[6], entry[7],
                         entry[8], entry[9], entry[10], entry[11],
                         entry[12], entry[13], entry[14], entry[15]);

                if (!is_v4_mapped || port == 0) continue;

                uint32_t ip = ((uint32_t)entry[12] << 24) |
                              ((uint32_t)entry[13] << 16) |
                              ((uint32_t)entry[14] << 8) |
                              (uint32_t)entry[15];

                if (!burst_ok) continue;

                /* Send DISCO ping to this endpoint */
                if (disco_has_udp_path(ml)) {
                    uint8_t ping_pkt[256];
                    size_t ping_len = 0;
                    disco_build_ping(ml, peer_idx, ping_pkt, &ping_len);

                    if (ping_len > 0) {
                        int ret = disco_udp_sendto(ml, ping_pkt, ping_len, ip, port);
                        ESP_LOGD(TAG, "CMM probe -> %d.%d.%d.%d:%d (%d bytes, ret=%d)",
                                 (int)((ip >> 24) & 0xFF), (int)((ip >> 16) & 0xFF),
                                 (int)((ip >> 8) & 0xFF), (int)(ip & 0xFF),
                                 (int)port, (int)ping_len, ret);
                    }
                } else {
                    ESP_LOGW(TAG, "CMM probe skipped: no UDP path (sock4=%d)", ml->disco_sock4);
                }
            }

            /* Also force-ping peer's known endpoints from MapResponse */
            if (burst_ok) {
                disco_send_ping_to_peer(ml, peer_idx, true);
            }
        }
        break;
    default:
        ESP_LOGW(TAG, "Unknown DISCO message type: 0x%02x", msg_type);
        break;
    }

    free(plaintext);
    /* pkt->data is freed by the caller */
}

/* ============================================================================
 * WireGuard Packet Processing
 * ========================================================================== */

static void process_wg_packet(microlink_t *ml, const ml_rx_packet_t *pkt) {
    ESP_LOGI(TAG, "WG RX: %d bytes, via_derp=%d, type=%d, from=%02x%02x%02x%02x",
             (int)pkt->len, pkt->via_derp,
             pkt->len >= 4 ? pkt->data[0] : -1,
             pkt->src_pubkey[0], pkt->src_pubkey[1], pkt->src_pubkey[2], pkt->src_pubkey[3]);
    if (!ml->wg_netif) {
        free(pkt->data);
        return;
    }

    struct netif *netif = (struct netif *)ml->wg_netif;
    void *device = wireguardif_device(netif);
    if (!device) {
        free(pkt->data);
        return;
    }

    /* Allocate PBUF_RAM and copy data so the pbuf OWNS its data.
     * This is required because wireguardif decrypts in-place and then
     * calls ip_input → tcpip_input which posts to the TCPIP thread.
     * With PBUF_REF the backing data would be freed before the TCPIP
     * thread processes the packet. */
    struct pbuf *p = pbuf_alloc(PBUF_RAW, pkt->len, PBUF_RAM);
    if (!p) {
        free(pkt->data);
        return;
    }
    pbuf_take(p, pkt->data, pkt->len);
    free(pkt->data);  /* Original data no longer needed — pbuf has its own copy */

    /* Build source address */
    ip_addr_t addr;
    if (pkt->via_derp) {
        ip_addr_set_any(false, &addr);
    } else {
        IP_SET_TYPE_VAL(addr, IPADDR_TYPE_V4);
        ip4_addr_set_u32(ip_2_ip4(&addr), htonl(pkt->src_ip));
    }

    /* Call WG RX handler — pbuf is PBUF_RAM so data survives async delivery */
    wireguardif_network_rx(device, NULL, p, &addr, pkt->src_port);
}

/* ============================================================================
 * SendCallMeMaybe (client-initiated NAT traversal)
 *
 * Sends our local endpoints (LAN + STUN) to a peer via DERP, telling them
 * "connect to me at these addresses". Peer will then initiate WireGuard
 * handshakes to each endpoint, bypassing NAT asymmetry.
 *
 * Reference: tailscale/wgengine/magicsock/magicsock.go (sendCallMeMaybe)
 * ========================================================================== */

static void disco_send_call_me_maybe(microlink_t *ml, int peer_idx) {
    ml_peer_t *p = &ml->peers[peer_idx];

    /* Build plaintext: [type(1)][version(1)][endpoints(N * 18)] */
    uint8_t plaintext[2 + 3 * 18];  /* Up to 3 endpoints */
    int pt_len = 0;
    int ep_count = 0;

    plaintext[pt_len++] = DISCO_MSG_CALL_ME_MAYBE;
    plaintext[pt_len++] = 0;  /* version */

    /* 1. Local LAN IP endpoint (critical for same-network peers) */
    esp_netif_t *netif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    if (netif) {
        esp_netif_ip_info_t ip_info;
        if (esp_netif_get_ip_info(netif, &ip_info) == ESP_OK && ip_info.ip.addr != 0) {
            uint32_t local_ip = ntohl(ip_info.ip.addr);
            uint16_t local_port = ml->disco_local_port;

            if (local_port > 0) {
                /* IPv6-mapped IPv4: ::ffff:A.B.C.D */
                memset(plaintext + pt_len, 0, 10); pt_len += 10;
                plaintext[pt_len++] = 0xff;
                plaintext[pt_len++] = 0xff;
                plaintext[pt_len++] = (local_ip >> 24) & 0xFF;
                plaintext[pt_len++] = (local_ip >> 16) & 0xFF;
                plaintext[pt_len++] = (local_ip >> 8) & 0xFF;
                plaintext[pt_len++] = local_ip & 0xFF;
                plaintext[pt_len++] = (local_port >> 8) & 0xFF;
                plaintext[pt_len++] = local_port & 0xFF;
                ep_count++;

                ESP_LOGD(TAG, "CMM endpoint: LAN %lu.%lu.%lu.%lu:%u",
                         (unsigned long)((local_ip >> 24) & 0xFF),
                         (unsigned long)((local_ip >> 16) & 0xFF),
                         (unsigned long)((local_ip >> 8) & 0xFF),
                         (unsigned long)(local_ip & 0xFF), local_port);
            }
        }
    }

    /* 2. STUN public endpoint (for cross-NAT peers) */
    if (ml->stun_public_ip != 0) {
        uint32_t pub_ip = ml->stun_public_ip;
        uint16_t pub_port = (ml->stun_public_port != 0) ? ml->stun_public_port : ml->disco_local_port;

        memset(plaintext + pt_len, 0, 10); pt_len += 10;
        plaintext[pt_len++] = 0xff;
        plaintext[pt_len++] = 0xff;
        plaintext[pt_len++] = (pub_ip >> 24) & 0xFF;
        plaintext[pt_len++] = (pub_ip >> 16) & 0xFF;
        plaintext[pt_len++] = (pub_ip >> 8) & 0xFF;
        plaintext[pt_len++] = pub_ip & 0xFF;
        plaintext[pt_len++] = (pub_port >> 8) & 0xFF;
        plaintext[pt_len++] = pub_port & 0xFF;
        ep_count++;

        ESP_LOGD(TAG, "CMM endpoint: STUN %lu.%lu.%lu.%lu:%u",
                 (unsigned long)((pub_ip >> 24) & 0xFF),
                 (unsigned long)((pub_ip >> 16) & 0xFF),
                 (unsigned long)((pub_ip >> 8) & 0xFF),
                 (unsigned long)(pub_ip & 0xFF), pub_port);
    }

    if (ep_count == 0) {
        ESP_LOGW(TAG, "CMM: no endpoints available for %s", p->hostname);
        return;
    }

    /* Encrypt with NaCl box */
    uint8_t nonce[DISCO_NONCE_LEN];
    esp_fill_random(nonce, DISCO_NONCE_LEN);

    uint8_t ciphertext[sizeof(plaintext) + NACL_BOX_MACBYTES];
    const uint8_t *shared = disco_shared_key(ml, p);
    if (!shared) return;
    nacl_box_afternm(ciphertext, plaintext, pt_len, nonce, shared);

    /* Build packet: magic(6) + disco_pubkey(32) + nonce(24) + ciphertext */
    uint8_t pkt[256];
    size_t pos = 0;
    memcpy(pkt + pos, DISCO_MAGIC, 6); pos += 6;
    memcpy(pkt + pos, ml->disco_public_key, 32); pos += 32;
    memcpy(pkt + pos, nonce, DISCO_NONCE_LEN); pos += DISCO_NONCE_LEN;
    size_t ct_len = pt_len + NACL_BOX_MACBYTES;
    memcpy(pkt + pos, ciphertext, ct_len); pos += ct_len;

    /* Send via DERP */
    esp_err_t err = ml_derp_queue_send(ml, p->public_key, pkt, pos);
    if (err == ESP_OK) {
        ESP_LOGD(TAG, "CallMeMaybe sent to %s (%d endpoints)", p->hostname, ep_count);
    } else {
        ESP_LOGW(TAG, "CallMeMaybe send failed for %s: %d", p->hostname, err);
    }
}

/* Public wrapper for UDP API to trigger CallMeMaybe.
 * Skip on cellular: our endpoints are behind CGNAT and unreachable. */
void ml_wg_mgr_send_cmm(microlink_t *ml, uint32_t peer_vpn_ip) {
    if (ml_at_socket_is_ready()) return;  /* cellular: CMM useless */
    int idx = find_peer_by_ip(ml, peer_vpn_ip);
    if (idx >= 0) {
        disco_send_call_me_maybe(ml, idx);
    }
}

/* On-demand WG handshake trigger (called from TCP/UDP API when session needed).
 *
 * Dual-path strategy:
 * 1. DERP: Always send via DERP relay (reliable, works through all NATs)
 * 2. Direct: If DISCO has discovered a direct endpoint, ALSO send the
 *    handshake init directly to the peer's UDP port. This is critical
 *    because the direct path hits magicsock's receiveIPv4() handler which
 *    calls noteRecvActivity() → maybeReconfigWireguardLocked() to re-add
 *    trimmed peers to wireguard-go. The DERP path alone does NOT trigger
 *    this re-add for WG handshake packets, so idle peers silently drop
 *    DERP-only handshake inits.
 *
 * The direct handshake arrives at the peer's magicsock UDP socket, wakes
 * the lazy peer, and wireguard-go processes the init and responds. */
esp_err_t ml_wg_mgr_trigger_handshake(microlink_t *ml, uint32_t dest_vpn_ip) {
    if (!ml || !ml->wg_netif) return ESP_ERR_INVALID_STATE;

    int idx = find_peer_by_ip(ml, dest_vpn_ip);
    if (idx < 0) return ESP_ERR_NOT_FOUND;

    ml_peer_t *p = &ml->peers[idx];
    if (p->wg_peer_index < 0) return ESP_ERR_INVALID_STATE;

    struct netif *netif = (struct netif *)ml->wg_netif;

    /* Don't destroy an existing valid session */
    err_t is_up = wireguardif_peer_is_up(netif, (u8_t)p->wg_peer_index, NULL, NULL);
    if (is_up == ERR_OK) return ESP_OK;

    /* Path 1: DERP (reliable fallback) */
    wireguardif_connect_derp(netif, (u8_t)p->wg_peer_index);
    ESP_LOGW(TAG, "WG handshake triggered (DERP) to %s", p->hostname);

    /* Path 2: Direct UDP (if DISCO has a known endpoint).
     * This wakes the peer's magicsock via receiveIPv4 → noteRecvActivity.
     * Set connect_ip first, then call wireguardif_connect which copies
     * connect_ip → ip and starts a second handshake to the direct endpoint. */
    if (p->best_ip != 0 && p->best_port != 0) {
        ip_addr_t ep_ip;
        IP_SET_TYPE_VAL(ep_ip, IPADDR_TYPE_V4);
        ip4_addr_set_u32(ip_2_ip4(&ep_ip), htonl(p->best_ip));
        wireguardif_update_endpoint(netif, (u8_t)p->wg_peer_index,
                                     &ep_ip, p->best_port);
        wireguardif_connect(netif, (u8_t)p->wg_peer_index);
        ESP_LOGW(TAG, "WG handshake triggered (direct) to %s at %d.%d.%d.%d:%d",
                 p->hostname,
                 (int)((p->best_ip >> 24) & 0xFF), (int)((p->best_ip >> 16) & 0xFF),
                 (int)((p->best_ip >> 8) & 0xFF), (int)(p->best_ip & 0xFF),
                 (int)p->best_port);
    }

    return ESP_OK;
}

bool ml_wg_mgr_peer_is_up(microlink_t *ml, uint32_t vpn_ip) {
    if (!ml || !ml->wg_netif) return false;
    int idx = find_peer_by_ip(ml, vpn_ip);
    if (idx < 0) return false;
    ml_peer_t *p = &ml->peers[idx];
    if (p->wg_peer_index < 0) return false;
    struct netif *netif = (struct netif *)ml->wg_netif;
    ip_addr_t cur_ip;
    u16_t cur_port;
    bool up = wireguardif_peer_is_up(netif, (u8_t)p->wg_peer_index, &cur_ip, &cur_port) == ERR_OK;
    if (up) {
        /* Verify WG internal peer key matches our DISCO peer */
        struct wireguard_device *dev = wireguardif_device(netif);
        if (dev && p->wg_peer_index < WIREGUARD_MAX_PEERS) {
            struct wireguard_peer *wp = &dev->peers[p->wg_peer_index];
            bool key_match = (memcmp(wp->public_key, p->public_key, 32) == 0);
            ESP_LOGI(TAG, "WG peer UP: %s wg_idx=%d ep=%s:%u key=%02x%02x%02x%02x %s",
                     p->hostname, p->wg_peer_index,
                     ip_addr_isany(&cur_ip) ? "DERP" : ipaddr_ntoa(&cur_ip),
                     cur_port,
                     wp->public_key[0], wp->public_key[1],
                     wp->public_key[2], wp->public_key[3],
                     key_match ? "KEY_OK" : "KEY_MISMATCH!");
        }
    }
    return up;
}

/* ============================================================================
 * Periodic DISCO probing (rate-limited per tailscaled timing)
 * ========================================================================== */

/* Max upgrade probes per call to spread DISCO load across ticks.
 * With 16 allowed peers: full probe cycle = 8 ticks × 1s = 8s,
 * well within the 15s upgrade interval. */
#define DISCO_PROBES_PER_TICK 2

static int disco_probe_start_idx = 0;

/* The wireguard-lwip peer behind a microlink peer, or NULL when it has none. */
static struct wireguard_peer *ml_wg_peer(microlink_t *ml, const ml_peer_t *p) {
    if (!ml->wg_netif || p->wg_peer_index < 0 || p->wg_peer_index >= WIREGUARD_MAX_PEERS) {
        return NULL;
    }
    struct wireguard_device *dev =
        wireguardif_device((struct netif *)ml->wg_netif);
    return dev ? &dev->peers[p->wg_peer_index] : NULL;
}

/* Age in ms of a wireguard_sys_now() stamp, 0xFFFFFFFF if it was never set.
 * Saturates the unsigned wrap seen when the WG layer updates the stamp
 * between our two reads. */
static uint32_t wg_stamp_age_ms(uint32_t stamp) {
    if (!stamp) return 0xFFFFFFFF;
    uint32_t age = wireguard_sys_now() - stamp;
    return (age > 0x7FFFFFFFu) ? 0 : age;
}

static void disco_periodic_probes(microlink_t *ml) {
    uint64_t now = ml_get_time_ms();
    int upgrade_probes_sent = 0;

    /* Rotate start index so we don't always process peers in the same order */
    int start = disco_probe_start_idx;
    if (start >= ml->peer_count) start = 0;

    for (int n = 0; n < ml->peer_count; n++) {
        int i = (start + n) % ml->peer_count;
        ml_peer_t *p = &ml->peers[i];
        if (!p->active) continue;

        /* Peer allowlist filter: check early so we can skip expensive work.
         * Inbound DISCO pings from any peer are still answered (don't break remote). */
        bool peer_allowed = ml_config_peer_is_allowed(
            ml->config_httpd, p->vpn_ip);

        /* Check if direct path trust has expired (always runs, not throttled).
         *
         * Throughput-collapse fix (2026-05-24): the old code unconditionally
         * called wireguardif_connect_derp() on trust-expiry, which ZEROES
         * peer->ip:port. Under heavy AP+STA radio contention (phone
         * speedtest), DISCO PINGs starve much sooner than the encrypted
         * WG data path. All 3-4 active peers' direct paths "expired" at
         * the same time even though encrypted data was still flowing on
         * the direct UDP endpoint. They were all forced onto the single
         * shared DERP TCP socket, whose send queue immediately overflowed
         * (ERR_WOULDBLOCK), and the speedtest TCP collapsed and stayed
         * collapsed because the back-off never recovered.
         *
         * New policy:
         *   1. Read the WG layer's last_rx_direct: the last authenticated
         *      packet from this peer that arrived on a direct UDP path.
         *      peer->last_rx is NOT enough: it is also stamped by packets
         *      relayed through DERP, which say nothing about the direct
         *      endpoint (see the roam case below).
         *   2. If direct data IS flowing (< 30 s old), KEEP the direct
         *      endpoint intact — only clear has_direct_path so the upgrade
         *      probe re-fires, and send one DISCO PING to recover trust.
         *   3. If direct data is ALSO stale, then the path really is dead and
         *      the old behaviour (zero endpoint + DERP handshake) is correct.
         *
         * Roam case: the ESP moves to another uplink (home Wi-Fi -> phone
         * hotspot) while a peer still has the direct endpoint confirmed on
         * the old network. The peer notices first and talks to us over DERP;
         * those packets kept last_rx fresh, so step 2 kept the dead endpoint,
         * and because has_direct_path was then false this check never ran
         * again: every reply to that peer went to an address the new uplink
         * cannot reach until the next reboot. An endpoint kept in step 2 is
         * therefore re-checked on every tick (kept_endpoint) and reverted to
         * DERP once no direct packet has arrived for 30 s.
         */
        struct wireguard_peer *wp = ml_wg_peer(ml, p);
        bool trust_expired = p->has_direct_path && now > p->trust_until_ms;
        bool kept_endpoint = !p->has_direct_path && wp != NULL &&
                             !ip_addr_isany(&wp->ip) && wp->port != 0;
        if (trust_expired || kept_endpoint) {
            uint32_t direct_rx_age_ms = wp ? wg_stamp_age_ms(wp->last_rx_direct) : 0xFFFFFFFF;
            bool data_flowing = (direct_rx_age_ms < 30000);

            p->has_direct_path = false;

            if (peer_allowed) {
                if (data_flowing) {
                    /* PINGs stale but data alive — KEEP the direct endpoint.
                     * Don't call wireguardif_connect_derp(): zeroing peer->ip
                     * here is the exact pessimisation that caused the
                     * throughput collapse. Send ONE re-probe (the 3-burst
                     * earlier version cost ~5 ms ChaCha20-Poly1305 per PING
                     * and with 11 peers triggering at the same tick blocked
                     * disco_periodic_probes for 280+ ms — that was the
                     * remaining stutter source the operator was seeing).
                     * A kept endpoint that still carries direct data needs
                     * nothing further. */
                    if (trust_expired) {
                        ESP_LOGI(TAG, "Direct path PING-stale for %s but data flowing "
                                      "(direct_rx=%ums) - keeping endpoint, single PING",
                                 p->hostname, (unsigned)direct_rx_age_ms);
                        if (!ml_at_socket_is_ready()) {
                            disco_send_ping_to_peer(ml, i, true);
                        }
                    }
                } else {
                    /* Direct data ALSO stopped — the direct path is really
                     * dead. Fall back to DERP. */
                    bool session_up = false;
                    if (ml->wg_netif && p->wg_peer_index >= 0) {
                        struct netif *netif = (struct netif *)ml->wg_netif;
                        session_up = (wireguardif_peer_is_up(netif, (u8_t)p->wg_peer_index,
                                                             NULL, NULL) == ERR_OK);
                        if (session_up) {
                            if (kept_endpoint) {
                                ESP_LOGW(TAG, "Kept direct endpoint for %s carries no direct "
                                              "traffic (direct_rx=%ums, last_rx=%ums) - "
                                              "reverting to DERP", p->hostname,
                                         (unsigned)direct_rx_age_ms,
                                         (unsigned)wg_stamp_age_ms(wp->last_rx));
                            } else {
                                ESP_LOGI(TAG, "Direct path to %s expired (direct_rx=%ums), "
                                              "reverting to DERP", p->hostname,
                                         (unsigned)direct_rx_age_ms);
                            }
                            wireguardif_connect_derp(netif, (u8_t)p->wg_peer_index);
                            ESP_LOGI(TAG, "  WG session active, falling back to DERP for %s", p->hostname);
                        }
                    }
                    /* A kept endpoint without a session is left to the
                     * DERP-only fallback below (it zeroes the endpoint on its
                     * 30 s retry), and the regular upgrade probe re-probes a
                     * reverted peer; only a fresh expiry gets the ping here. */
                    if (trust_expired) {
                        if (!session_up) {
                            /* No WireGuard session behind this path, nothing to
                             * fall back: this is the once-a-minute re-probe of a
                             * session-less peer (see the heartbeat gate below). */
                            ESP_LOGD(TAG, "Direct path to %s (no WG session): re-probe after %u s",
                                     p->hostname, (unsigned)(ML_DISCO_TRUST_DURATION_MS / 1000));
                        }
                        /* One force-ping to try re-establishing direct path. */
                        if (!ml_at_socket_is_ready()) {
                            disco_send_ping_to_peer(ml, i, true);
                        }
                    }
                }
            }
        }

        if (!peer_allowed) continue;

        /* Phase 1.5g / 1.9h — DERP-only fallback with periodic retry.
         * For peers with no direct UDP path (hairpin NAT, VLAN isolation),
         * we have to actively fire the WG handshake over DERP — they will
         * never INITIATE against us first. The original 1.5g logic was
         * single-shot, so a peer whose first INIT was dropped stayed
         * forever in `WG peer ready (passive)`. Now we retry every 30 s
         * until wireguardif_peer_is_up() reports the session is up.
         * Skips peers with a direct PONG (those use the regular endpoint
         * upgrade path), and clears the retry flag in process_disco_pong()
         * when a direct PONG eventually wins. */
        /* (2026-05-30) Gate on the WireGuard DATA plane (up != ERR_OK), NOT
         * the DISCO control-plane has_direct_path latch. A peer whose DISCO
         * PONGs keep arriving (has_direct_path stays true, trust_until_ms
         * re-armed every <60 s) but whose encrypted WG handshake never
         * completes (lastrx=never, hs_attempts climbing) was previously
         * skipped here forever — that is the exit-node-after-roam/reboot
         * wedge that black-holed all AP-client internet (direct=1, derp_fb=0,
         * lastrx=never). A healthy direct peer has a valid keypair
         * (up == ERR_OK) so it never enters this block; the 2026-05-24
         * throughput case (keypair valid, DISCO pings starved) is likewise
         * untouched. The 30 s attempt cadence is uniform so PONGs that clear
         * derp_fallback_active can't make us re-fire faster than every 30 s. */
        if (p->wg_peer_index >= 0 && ml->wg_netif && p->online &&
            now - p->peer_added_ms > 30000) {
            struct netif *netif = (struct netif *)ml->wg_netif;
            err_t up = wireguardif_peer_is_up(netif, (u8_t)p->wg_peer_index,
                                                NULL, NULL);
            bool first_attempt = !p->derp_fallback_active;
            bool attempt_due = (p->last_derp_attempt_ms == 0) ||
                               (now - p->last_derp_attempt_ms > 30000);
            if (up != ERR_OK && attempt_due) {
                wireguardif_connect_derp(netif, (u8_t)p->wg_peer_index);
                p->derp_fallback_active = true;
                p->last_derp_attempt_ms = now;
                ESP_LOGI(TAG, "DERP handshake %s -> %s (no WG session in %llus)",
                         first_attempt ? "init" : "retry",
                         p->hostname,
                         (unsigned long long)((now - p->peer_added_ms) / 1000));
            }
        }

        /* Probe for direct path upgrade (every UPGRADE_INTERVAL when on DERP).
         * Skip on cellular: direct paths impossible through carrier-grade NAT.
         * Throttled to DISCO_PROBES_PER_TICK to spread load and reduce jitter. */
        /* ... and not toward a peer the netmap marks offline: nobody answers,
         * each probe still costs an X25519 plus a DERP send, and on a
         * 13-peer router with 8 of them offline that alone kept every
         * 1 s tick above the 30 ms SLOW mark. p->online is the netmap
         * Node.Online tri-state (unknown => true), so this only skips peers
         * the control plane has explicitly reported offline; the next
         * PeersChanged delta that flips them back re-enables probing. */
        if (!ml_at_socket_is_ready() && !p->has_direct_path && p->online &&
            now - p->last_upgrade_ms > ML_DISCO_UPGRADE_INTERVAL_MS) {
            if (upgrade_probes_sent < DISCO_PROBES_PER_TICK) {
                disco_send_ping_to_peer(ml, i, false);
                p->last_upgrade_ms = now;
                upgrade_probes_sent++;
            }
        }

        /* Heartbeat on active direct paths (every HEARTBEAT interval).
         * MUST use force=true because HEARTBEAT_MS (3s) < PING_INTERVAL_MS (5s),
         * so the rate limiter would always block heartbeat pings.
         * Heartbeats are NEVER throttled — they're time-critical for trust_until_ms.
         *
         * Only behind a WireGuard session, though. The reference client
         * heartbeats a peer only while it has traffic for it
         * (sessionActiveTimeout) and sends an idle one nothing; here the
         * heartbeat protects the single data-plane endpoint of a live session,
         * so it runs for as long as the session does, but a peer that never
         * completed a handshake gets no heartbeat at all -- its address is
         * refreshed once a minute by the trust-expiry re-probe above. Before
         * this gate every session-less peer was pinged every 3 s for ever
         * (esphome-tailscale#46, direction 3). */
        if (p->has_direct_path &&
            now - p->last_ping_sent_ms > ml->t_disco_heartbeat_ms) {
            bool session_up = false;
            if (ml->wg_netif && p->wg_peer_index >= 0) {
                session_up = (wireguardif_peer_is_up((struct netif *)ml->wg_netif,
                                                     (u8_t)p->wg_peer_index, NULL, NULL) == ERR_OK);
            }
            if (session_up) {
                disco_send_ping_to_peer(ml, i, true);
            }
        }
    }

    /* Advance rotating start index for next call */
    disco_probe_start_idx = (start + DISCO_PROBES_PER_TICK) % (ml->peer_count > 0 ? ml->peer_count : 1);

    /* Expire old pending probes.
     * MUST refresh 'now' because disco_send_ping_to_peer() above may have
     * registered probes with sent_ms NEWER than our stale 'now' from the top
     * of this function. Without refresh, now - sent_ms underflows to ~UINT64_MAX
     * which is always > PING_TIMEOUT_MS, causing immediate false expiry. */
    now = ml_get_time_ms();
    for (int i = 0; i < MAX_PENDING_PROBES; i++) {
        if (pending_probes[i].active &&
            now - pending_probes[i].sent_ms > ML_DISCO_PING_TIMEOUT_MS) {
            pending_probes[i].active = false;
        }
    }
}

/* ============================================================================
 * Throughput-collapse diagnostics — periodic state snapshot
 *
 * Logged every 10 s while the wg_mgr loop runs. Captures the full per-peer
 * WG session state plus the DISCO probe-pool depth so we can correlate the
 * 2-minute throughput collapse against rekey events, keypair destruction,
 * endpoint drift, and probe leakage.
 *
 * Output format is a single ESP_LOGI line per peer (greppable with [WG_SNAP])
 * and one summary line ([WG_SNAP_SUM]). Keep field order stable across
 * commits — the operator analyses logs by column position.
 * ========================================================================== */
static void dump_wg_state_snapshot(microlink_t *ml) {
    if (!ml || !ml->wg_netif) return;
    struct netif *netif = (struct netif *)ml->wg_netif;
    struct wireguard_device *dev = wireguardif_device(netif);
    if (!dev) return;

    uint64_t now_ms = ml_get_time_ms();
    uint32_t now_wg = wireguard_sys_now();

    int active_probes = 0;
    uint64_t oldest_probe_age_ms = 0;
    for (int i = 0; i < MAX_PENDING_PROBES; i++) {
        if (!pending_probes[i].active) continue;
        active_probes++;
        uint64_t age = now_ms - pending_probes[i].sent_ms;
        if (age > oldest_probe_age_ms) oldest_probe_age_ms = age;
    }

    int linkup_peers = 0;
    for (int i = 0; i < ml->peer_count; i++) {
        ml_peer_t *p = &ml->peers[i];
        if (!p->active) continue;
        int wgi = p->wg_peer_index;
        if (wgi < 0 || wgi >= WIREGUARD_MAX_PEERS) continue;
        struct wireguard_peer *wp = &dev->peers[wgi];

        /* Saturate wrap-around: WG-side timestamps can be updated in the
         * gap between our now_wg sample and the per-peer read, producing
         * a subtraction that wraps to 4294967xxx ms. Anything > INT32_MAX
         * is really "just happened". */
        #define SAT_AGE(ts) ((ts) ? \
            (((uint32_t)(now_wg - (ts)) > 0x7FFFFFFFu) ? 0 : (uint32_t)(now_wg - (ts))) \
            : 0xFFFFFFFF)
        uint32_t last_rx_age = SAT_AGE(wp->last_rx);
        uint32_t last_tx_age = SAT_AGE(wp->last_tx);
        uint32_t last_init_age = SAT_AGE(wp->last_initiation_tx);
        uint32_t curr_age = wp->curr_keypair.valid ? SAT_AGE(wp->curr_keypair.keypair_millis) : 0xFFFFFFFF;
        uint32_t prev_age = wp->prev_keypair.valid ? SAT_AGE(wp->prev_keypair.keypair_millis) : 0xFFFFFFFF;
        #undef SAT_AGE

        if (wp->curr_keypair.valid || wp->prev_keypair.valid) linkup_peers++;

        uint32_t ep_ip_u32 = ip_addr_isany(&wp->ip) ? 0 : ip4_addr_get_u32(ip_2_ip4(&wp->ip));
        uint64_t last_pong_age = p->last_pong_recv_ms ? (now_ms - p->last_pong_recv_ms) : 0;

        ESP_LOGI(TAG,
            "[WG_SNAP] %s wgi=%d ep=%u.%u.%u.%u:%u "
            "curr=%c(age=%lums cnt=%lu) prev=%c(age=%lums) "
            "lastrx=%lums lasttx=%lums lastinit=%lums "
            "send_hs=%d hs_attempts=%u "
            "direct=%d derp_fb=%d pong_age=%llums lastrx_direct=%lums",
            p->hostname, wgi,
            (unsigned)((ep_ip_u32 >> 0) & 0xFF), (unsigned)((ep_ip_u32 >> 8) & 0xFF),
            (unsigned)((ep_ip_u32 >> 16) & 0xFF), (unsigned)((ep_ip_u32 >> 24) & 0xFF),
            (unsigned)wp->port,
            wp->curr_keypair.valid ? 'Y' : 'N', (unsigned long)curr_age,
            (unsigned long)wp->curr_keypair.sending_counter,
            wp->prev_keypair.valid ? 'Y' : 'N', (unsigned long)prev_age,
            (unsigned long)last_rx_age, (unsigned long)last_tx_age,
            (unsigned long)last_init_age,
            (int)wp->send_handshake, (unsigned)wp->handshake_attempts,
            (int)p->has_direct_path, (int)p->derp_fallback_active,
            (unsigned long long)last_pong_age,
            (unsigned long)wg_stamp_age_ms(wp->last_rx_direct));
    }

    ESP_LOGI(TAG,
        "[WG_SNAP_SUM] peers=%d linkup=%d active_probes=%d oldest_probe_age=%llums "
        "heap_internal_free=%u",
        ml->peer_count, linkup_peers, active_probes,
        (unsigned long long)oldest_probe_age_ms,
        (unsigned)esp_get_free_internal_heap_size());
}

/* ============================================================================
 * WG Manager Task
 * ========================================================================== */

void ml_wg_mgr_task(void *arg) {
    microlink_t *ml = (microlink_t *)arg;
    ESP_LOGI(TAG, "WG Manager task started (Core %d)", xPortGetCoreID());

    /* Initialize probe tracking */
    memset(pending_probes, 0, sizeof(pending_probes));
    if (s_parked) memset(s_parked, 0, ML_PARKED_MAX * sizeof(ml_parked_peer_t));
    s_list_authoritative = false;
    for (int i = 0; i < s_deferred_count; i++) free(s_deferred[i]);
    s_deferred_count = 0;
    s_list_open = false;
    s_list_parked_n = 0;
    s_closed_list_seq = 0;
    s_closed_list_auth = false;

    /* Load cached peers from NVS for fast boot */
    int cached = ml_peer_nvs_load_all(ml->peers, ml->config.max_peers);
    if (cached > 0) {
        ml->peer_count = cached;
        ESP_LOGI(TAG, "Pre-loaded %d cached peers from NVS", cached);
    }

    /* Wait for registration OR shutdown before proceeding */
    EventBits_t wait_bits = xEventGroupWaitBits(ml->events,
                         ML_EVT_COORD_REGISTERED | ML_EVT_SHUTDOWN_REQUEST,
                         pdFALSE, pdFALSE, portMAX_DELAY);

    if (wait_bits & ML_EVT_SHUTDOWN_REQUEST) {
        ESP_LOGI(TAG, "Shutdown requested before registration, exiting");
        ml_task_exiting(ml);
        vTaskDelete(NULL);
        return;  /* Not reached */
    }

    ESP_LOGI(TAG, "Coord registered, initializing WireGuard...");

    /* Initialize WireGuard interface (magicsock mode) */
    if (wg_init_interface(ml) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to init WireGuard, continuing without tunneling");
    } else {
        /* Update VPN IP if coord already set it */
        wg_update_vpn_ip(ml);

        /* Reconcile peers that entered ml->peers[] before the WG interface
         * existed — the NVS pre-load above lands cache entries with
         * active=true but wg_peer_index == -1. Without this pass they stay
         * DISCO-visible yet WireGuard-dead (ping pongs, every TCP times
         * out) until a full netmap happens to re-deliver them. */
        int reconciled = 0;
        for (int i = 0; i < ml->peer_count; i++) {
            ml_peer_t *rp = &ml->peers[i];
            if (rp->active && rp->wg_peer_index < 0 && rp->vpn_ip != 0) {
                wg_register_peer(ml, rp);
                if (rp->wg_peer_index >= 0) reconciled++;
            }
        }
        if (reconciled > 0) {
            ESP_LOGI(TAG, "Reconciled %d cached peer(s) into WireGuard", reconciled);
        }

        xEventGroupSetBits(ml->events, ML_EVT_WG_READY);
    }

    ESP_LOGI(TAG, "Accepting peer updates");

    uint64_t last_disco_probe_ms = 0;
    uint64_t last_wg_periodic_ms = 0;
    uint64_t last_snapshot_ms = 0;
    bool derp_was_connected = false;
    bool stun_cmm_sent = false;  /* One-shot: send CMMs after first STUN result */

    /* Per-iteration work budget (#46). This task runs at priority 7 on the
     * same core as the host application's main loop (ESPHome loopTask is
     * priority 1 on core 1). The queue drains below used to run until the
     * queues were empty and only then sleep 10 ms; under a sustained DISCO
     * exchange (a peer that keeps probing because its WireGuard session never
     * completes) packets arrived faster than one X25519 decrypt + reply, the
     * drains never ended, and the priority-1 loop got no CPU for >5 s --
     * the task watchdog then aborted the whole device. Now each drain is
     * bounded by a burst count and a time window and the iteration ALWAYS
     * reaches the 10 ms sleep, so lower-priority tasks are guaranteed a
     * share of the core no matter how hard a peer pushes. The WireGuard
     * drains get their OWN windows, never charged for the DISCO work: the
     * data plane must not lose frames because discovery was busy. Excess
     * packets wait in the queue for the next iteration (DISCO is lossy by
     * design; the queues are bounded and net_io drops on overflow). */
    #define WG_MGR_DISCO_BUDGET_MS  40   /* DISCO drain: burst + time, whichever first */
    #define WG_MGR_DISCO_BURST      8
    #define WG_MGR_WG_BUDGET_MS     30   /* each WG drain: its OWN budget, never charged for DISCO */
    #define WG_MGR_WG_BURST         64
    uint32_t disco_rx_10s = 0;          /* DISCO packets processed, per 10 s summary */
    uint32_t budget_hits_10s = 0;       /* iterations that hit the DISCO burst/time budget with work left */
    uint64_t budget_start_ms = 0;
    uint64_t last_rest_ms = ml_get_time_ms();   /* last time the task slept on purpose */
    #define WG_MGR_REST_EVERY_MS    30   /* without a rest for this long ... */
    #define WG_MGR_REST_MS          3    /* ... sleep this long, whatever is queued */
    #define WG_MGR_BUDGET_LEFT(ms) ((ml_get_time_ms() - budget_start_ms) < (ms))

    while (!(xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST)) {
        budget_start_ms = ml_get_time_ms();   /* DISCO budget window */

        /* Process peer updates from coord task */
        process_peer_updates(ml);

        /* Track DERP connection state for DISCO.
         * Note: We DON'T re-initiate WG handshakes on DERP connect because
         * Tailscale peers use lazy config and would drop our initiations.
         * WG sessions are established on-demand when peers initiate to us. */
        {
            EventBits_t bits = xEventGroupGetBits(ml->events);
            bool derp_connected_now = (bits & ML_EVT_DERP_CONNECTED) != 0;
            if (derp_connected_now && !derp_was_connected) {
                ESP_LOGI(TAG, "DERP connected, %d peers ready for incoming handshakes",
                         ml->peer_count);
            }
            derp_was_connected = derp_connected_now;
        }

        /* After STUN completes, broadcast CallMeMaybe to all peers.
         * Peers need to know our public endpoint (from STUN) to send direct
         * probes. Without this, our initial CMMs during peer-add have 0
         * endpoints because STUN hasn't finished yet. */
        if (!stun_cmm_sent && !ml_at_socket_is_ready() &&
            ml->stun_public_ip != 0 && ml->peer_count > 0) {
            stun_cmm_sent = true;
            int cmm_count = 0;
            for (int i = 0; i < ml->peer_count; i++) {
                if (!ml->peers[i].active) continue;
                if (ml->peers[i].has_direct_path) continue;
                disco_send_call_me_maybe(ml, i);
                cmm_count++;
            }
            ESP_LOGI(TAG, "STUN complete — sent CallMeMaybe to %d peers", cmm_count);
        }

        /* Process DISCO packets */
#ifdef CONFIG_ML_ZERO_COPY_WG
        /* Zero-copy mode: drain SPSC ring buffer (PCB callback → wg_mgr) */
        {
            uint8_t tail = __atomic_load_n(&ml->zc.rx_tail, __ATOMIC_RELAXED);
            uint8_t head = __atomic_load_n(&ml->zc.rx_head, __ATOMIC_ACQUIRE);
            int zc_n = 0;
            while (tail != head && zc_n++ < WG_MGR_DISCO_BURST && WG_MGR_BUDGET_LEFT(WG_MGR_DISCO_BUDGET_MS)) {
                ml_zc_disco_entry_t *entry = &ml->zc.rx_ring[tail];
                ml_rx_packet_t disco_pkt = {
                    .data = entry->data,
                    .len = entry->len,
                    .src_ip = ntohl(entry->src_ip_nbo),
                    .src_port = entry->src_port,
                    .via_derp = false,
                };
                process_disco_packet(ml, &disco_pkt);
                disco_rx_10s++;
                /* Don't free — data is in the ring buffer, not heap-allocated */
                tail = (tail + 1) % ML_ZC_DISCO_RING_SIZE;
                head = __atomic_load_n(&ml->zc.rx_head, __ATOMIC_ACQUIRE);
            }
            __atomic_store_n(&ml->zc.rx_tail, tail, __ATOMIC_RELEASE);
        }
#endif
        /* Queue-based path: DISCO from DERP relay + fallback when zero-copy disabled */
        ml_rx_packet_t disco_pkt;
        for (int n = 0; n < WG_MGR_DISCO_BURST && WG_MGR_BUDGET_LEFT(WG_MGR_DISCO_BUDGET_MS) &&
                        xQueueReceive(ml->disco_rx_queue, &disco_pkt, 0) == pdTRUE; n++) {
            process_disco_packet(ml, &disco_pkt);
            free(disco_pkt.data);
            disco_rx_10s++;
        }
        if (uxQueueMessagesWaiting(ml->disco_rx_queue) > 0) budget_hits_10s++;

        /* Process WireGuard packets */
        ml_rx_packet_t wg_pkt;
        budget_start_ms = ml_get_time_ms();   /* WG data plane: fresh window, not charged for DISCO */
        for (int n = 0; n < WG_MGR_WG_BURST && WG_MGR_BUDGET_LEFT(WG_MGR_WG_BUDGET_MS) &&
                        xQueueReceive(ml->wg_rx_queue, &wg_pkt, 0) == pdTRUE; n++) {
            process_wg_packet(ml, &wg_pkt);
        }

        /* Run WireGuard periodic processing (handshakes, keepalives, rekeys).
         * This runs on OUR task stack (8KB) instead of the lwIP TCPIP thread (3-8KB),
         * preventing heavy crypto (X25519, ChaCha20-Poly1305) from monopolizing
         * the TCPIP thread and blocking all socket operations system-wide. */
        uint64_t now = ml_get_time_ms();
        if (ml->wg_netif && now - last_wg_periodic_ms >= 400) {
            uint64_t t0 = now;
            wireguardif_periodic((struct netif *)ml->wg_netif);
            uint64_t dt = ml_get_time_ms() - t0;
            last_wg_periodic_ms = now;
            /* Throughput-collapse diag: only log when actually slow (>30ms),
             * routine fast ticks are noise. */
            if (dt > 30) {
                ESP_LOGI(TAG, "wireguardif_periodic SLOW: %llu ms",
                         (unsigned long long)dt);
            }
        }

        /* Periodic DISCO probes (every 1s check) */
        now = ml_get_time_ms();
        if (now - last_disco_probe_ms > 1000) {
            uint64_t t0 = now;
            disco_periodic_probes(ml);
            uint64_t dt = ml_get_time_ms() - t0;
            last_disco_probe_ms = now;
            if (dt > 30) {
                ESP_LOGI(TAG, "disco_periodic_probes SLOW: %llu ms",
                         (unsigned long long)dt);
            }
        }

        /* Re-drain WG RX after the (sometimes 30-66ms) periodic + disco work
         * above. This single task owns both the wg_rx_queue consumer AND the
         * slow crypto/probe paths; without this second drain, download frames
         * pile up in wg_rx_queue and overflow (→ DERP-RX drops → TCP backoff →
         * the sustained rate falls well below the burst peak) while the task
         * was busy. 2026-05-27. Bounded like the first drain, with its own
         * window so the slow periodic work above cannot starve it (#46). */
        budget_start_ms = ml_get_time_ms();
        int wg_n = 0;
        for (; wg_n < WG_MGR_WG_BURST && WG_MGR_BUDGET_LEFT(WG_MGR_WG_BUDGET_MS) &&
                        xQueueReceive(ml->wg_rx_queue, &wg_pkt, 0) == pdTRUE; wg_n++) {
            process_wg_packet(ml, &wg_pkt);
        }
        bool wg_capped = wg_n >= WG_MGR_WG_BURST || !WG_MGR_BUDGET_LEFT(WG_MGR_WG_BUDGET_MS);

        /* Throughput-collapse diag: full state snapshot every 10 s. */
        if (now - last_snapshot_ms >= 10000) {
            /* Self-heal: keep the netif address in sync with the control
             * plane's VPN-IP assignment. wg_init_interface can run before
             * the (streamed) netmap delivers the real address — a netif
             * stuck on the temp 100.64.0.1 silently drops every inbound
             * packet addressed to the real tailnet IP. */
            if (ml->wg_netif && ml->vpn_ip != 0) {
                struct netif *sn = (struct netif *)ml->wg_netif;
                uint32_t cur_ip = lwip_ntohl(ip4_addr_get_u32(ip_2_ip4(&sn->ip_addr)));
                if (cur_ip != ml->vpn_ip) {
                    wg_update_vpn_ip(ml);
                    ESP_LOGW(TAG, "WG netif address re-synced to control-plane VPN IP");
                }
            }
            ml_tai64n_keep_ahead();
            dump_wg_state_snapshot(ml);
            /* One line per 10 s instead of 2-10 lines per packet: keeps a
             * DISCO storm visible (and attributable to the budget) at INFO
             * without the per-packet logging that helped starve the host
             * loop in the first place (#46). */
            if (disco_rx_10s > 0) {
                ESP_LOGI(TAG, "DISCO: %lu packets in 10 s (%lu.%lu/s), %lu iterations budget-capped",
                         (unsigned long)disco_rx_10s, (unsigned long)(disco_rx_10s / 10),
                         (unsigned long)(disco_rx_10s % 10), (unsigned long)budget_hits_10s);
            }
            disco_rx_10s = 0;
            budget_hits_10s = 0;
            last_snapshot_ms = now;
        }

        /* Wait for the next WireGuard packet, at most 10 ms (the old fixed
         * loop rate, which still paces the periodic work above). A fixed 10 ms
         * sleep held every received packet for ~12 ms on average, and acks for
         * uploads ~50 ms, which throttled TCP through the tunnel. If the drains
         * above stopped on their burst/time budget with packets still queued,
         * sleep one tick instead: that sleep is what hands the core to
         * lower-priority tasks, and the budgets guarantee it is reached (#46).
         *
         * Neither of the two is a guaranteed sleep: a packet that arrives just
         * before the peek makes it return at once, and a DISCO drain that used
         * up its budget does not set wg_capped. So when the task has not rested
         * for WG_MGR_REST_EVERY_MS it sleeps WG_MGR_REST_MS regardless, which
         * leaves lower-priority tasks (ESPHome's loopTask on the same core)
         * about a tenth of the core under any mix of traffic. */
        uint64_t now_ms = ml_get_time_ms();
        if (now_ms - last_rest_ms >= WG_MGR_REST_EVERY_MS) {
            vTaskDelay(pdMS_TO_TICKS(WG_MGR_REST_MS));
            last_rest_ms = ml_get_time_ms();
        } else if (wg_capped) {
            vTaskDelay(1);
        } else if (xQueuePeek(ml->wg_rx_queue, &wg_pkt, pdMS_TO_TICKS(10)) != pdTRUE) {
            last_rest_ms = ml_get_time_ms();   /* waited the full 10 ms */
        }
    }
    #undef WG_MGR_BUDGET_LEFT
    #undef WG_MGR_REST_EVERY_MS
    #undef WG_MGR_REST_MS

    /* Shutdown WireGuard interface. ml->wg_netif goes NULL first so the
     * zero-copy input path and the accessors stop looking at the netif
     * before it is torn down, not after it was freed. */
    if (ml->wg_netif) {
        struct netif *netif = (struct netif *)ml->wg_netif;
        ml->wg_netif = NULL;
        /* Down, out of the netif list and the WireGuard device freed (every
         * peer's keypairs; ~14.7 KB on the S3 build, once leaked here) -- on
         * the TCPIP thread, the only one that may touch the list and the
         * UDP PCB with core locking off (the timer is disarmed in there too:
         * wireguardif_free untimeouts, so no separate wireguardif_shutdown
         * from this task), and waited for: nothing refers to the netif once
         * the callback has run. */
        wg_tcpip_sync(wg_netif_take_down_cb, netif);
        free(netif);
    }

    ESP_LOGI(TAG, "WG Manager task exiting");
    ml_task_exiting(ml);
    vTaskDelete(NULL);
}
