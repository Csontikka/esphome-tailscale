/**
 * @file ml_derp.c
 * @brief Unified DERP I/O Task + Connection Management
 *
 * Single task handles BOTH reading and writing to DERP TLS connection.
 * This eliminates the need for a TLS mutex since only one task touches
 * the SSL context. Matches v1's single-threaded DERP model.
 *
 * Architecture:
 * - Poll for incoming DERP frames (TLS read) every iteration
 * - Drain TX queue between reads (TLS write)
 * - No mutex needed — single task owns the SSL context exclusively
 *
 * Backpressure strategy (from tailscaled):
 * When queue is full, dequeue oldest packet and retry up to 3 times.
 * If still full, drop the new packet.
 *
 * Reference: tailscale/wgengine/magicsock/derp.go (runDerpWriter)
 *            tailscale/derp/derphttp/derphttp_client.go
 */

#include "microlink_internal.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/error.h"
#include "mbedtls/build_info.h"
#include "mbedtls/x509_crt.h"
#include "esp_crt_bundle.h"
#include "nacl_box.h"
#include <string.h>
#include <errno.h>
#include <fcntl.h>

static const char *TAG = "ml_derp";

/* Timeout for DERP connection handshake operations */
#define DERP_CONNECT_TIMEOUT_MS  10000
#define DERP_EXTRA_CONNECT_TIMEOUT_MS  4000   /* per step, for an extra relay connection */

/* The reader and the writer task use one TLS context at the same time. In
 * mbedTLS 4 every record goes through a PSA key slot, and the slot table is
 * only locked when threading support is on (the IDF 6 default). */
#if MBEDTLS_VERSION_NUMBER >= 0x04000000 && !defined(MBEDTLS_THREADING_C)
#error "microlink on mbedTLS 4 needs CONFIG_MBEDTLS_THREADING_C=y"
#endif

#if MBEDTLS_VERSION_NUMBER < 0x04000000
/* mbedTLS 3 (IDF 5) needs a random callback for TLS. mbedTLS 4 (IDF 6) removed
 * mbedtls_ssl_conf_rng() and takes the random bytes from PSA by itself. */
static int ml_derp_tls_rng(void *ctx, unsigned char *buf, size_t len) {
    (void)ctx;
    esp_fill_random(buf, len);
    return 0;
}
#endif

/* ============================================================================
 * Custom BIO callbacks for non-blocking TLS I/O
 *
 * These wrap lwIP recv/send with guaranteed timeout behavior.
 * We don't trust mbedtls_net_recv_timeout on lwIP because lwIP's select()
 * can sometimes block indefinitely on ESP32.
 * ========================================================================== */

/**
 * Custom recv with timeout for mbedtls BIO.
 * Uses SO_RCVTIMEO on the socket as the timeout mechanism (simpler than select).
 * Returns bytes read, or MBEDTLS_ERR_SSL_TIMEOUT, MBEDTLS_ERR_SSL_WANT_READ.
 */
static int ml_derp_bio_recv_timeout(void *ctx, unsigned char *buf, size_t len,
                                      uint32_t timeout) {
    int fd = *(int *)ctx;
    if (fd < 0) return MBEDTLS_ERR_NET_INVALID_CONTEXT;

    /* Set SO_RCVTIMEO to the requested timeout.
     * If timeout is 0 (mbedTLS default = "no timeout"), use 10s as a sane
     * default to avoid indefinite blocking on AT sockets. */
    uint32_t effective_timeout = (timeout > 0) ? timeout : DERP_CONNECT_TIMEOUT_MS;
    struct timeval tv;
    tv.tv_sec = effective_timeout / 1000;
    tv.tv_usec = (effective_timeout % 1000) * 1000;
    ml_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    int ret = (int)ml_read_sock(fd, buf, len);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return MBEDTLS_ERR_SSL_TIMEOUT;
        }
        if (errno == EPIPE || errno == ECONNRESET) {
            return MBEDTLS_ERR_NET_CONN_RESET;
        }
        if (errno == EINTR) {
            return MBEDTLS_ERR_SSL_WANT_READ;
        }
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    return ret;
}

/**
 * Custom send for mbedtls BIO.
 */
static int ml_derp_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    if (fd < 0) return MBEDTLS_ERR_NET_INVALID_CONTEXT;

    int ret = (int)ml_write_sock(fd, buf, len);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        if (errno == EPIPE || errno == ECONNRESET) {
            return MBEDTLS_ERR_NET_CONN_RESET;
        }
        if (errno == EINTR) {
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        }
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return ret;
}

/* DERP frame types */
#define DERP_FRAME_SERVER_KEY   0x01
#define DERP_FRAME_CLIENT_INFO  0x02
#define DERP_FRAME_SERVER_INFO  0x03
#define DERP_FRAME_SEND_PACKET  0x04
#define DERP_FRAME_RECV_PACKET  0x05
#define DERP_FRAME_KEEP_ALIVE   0x06
#define DERP_FRAME_NOTE_PREFERRED 0x07
#define DERP_FRAME_PEER_GONE    0x08
#define DERP_FRAME_PING         0x12
#define DERP_FRAME_PONG         0x13

/* DISCO magic bytes: "TS" + sparkles emoji UTF-8 */
static const uint8_t DISCO_MAGIC[6] = { 'T', 'S', 0xf0, 0x9f, 0x92, 0xac };

/* ============================================================================
 * TLS Read/Write Helpers
 * ========================================================================== */

/**
 * Read exactly `len` bytes via TLS with timeout and WANT_READ retry.
 * Returns number of bytes read on success, -1 on error, -2 on timeout.
 */
static int derp_tls_read_all(ml_derp_conn_t *c, uint8_t *data, size_t len, int timeout_ms) {
    size_t received = 0;
    uint64_t start_ms = ml_get_time_ms();

    while (received < len) {
        if (timeout_ms > 0 && (ml_get_time_ms() - start_ms) > (uint64_t)timeout_ms) {
            ESP_LOGW(TAG, "derp_tls_read_all timeout (%d/%d bytes in %dms)",
                     (int)received, (int)len, timeout_ms);
            return -2;
        }

        int ret = mbedtls_ssl_read(&c->ssl, data + received, len - received);
        if (ret < 0) {
            if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
                ret == MBEDTLS_ERR_SSL_TIMEOUT) {
                vTaskDelay(pdMS_TO_TICKS(10));
                continue;
            }
            if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                ESP_LOGW(TAG, "DERP server closed connection");
                return -1;
            }
            ESP_LOGE(TAG, "TLS read failed: -0x%04x", -ret);
            return -1;
        }
        if (ret == 0) {
            ESP_LOGW(TAG, "TLS connection closed by peer (%d/%d bytes)",
                     (int)received, (int)len);
            return -1;
        }
        received += ret;
    }
    return (int)received;
}

/**
 * Read a DERP frame header (5 bytes: type + 4-byte BE length) with timeout.
 */
static esp_err_t derp_recv_frame_header(ml_derp_conn_t *c, uint8_t *type,
                                          uint32_t *len, int timeout_ms) {
    uint8_t header[5];
    int ret = derp_tls_read_all(c, header, 5, timeout_ms);
    if (ret < 0) {
        return (ret == -2) ? ESP_ERR_TIMEOUT : ESP_FAIL;
    }

    *type = header[0];
    *len = ((uint32_t)header[1] << 24) |
           ((uint32_t)header[2] << 16) |
           ((uint32_t)header[3] << 8) |
           (uint32_t)header[4];

    return ESP_OK;
}

/**
 * Write exactly `len` bytes via TLS with WANT_WRITE retry.
 * Returns bytes written on success, -1 on error.
 * No mutex needed — called only from the DERP I/O task.
 */
static int derp_tls_write_all(ml_derp_conn_t *c, const uint8_t *data, size_t len) {
    size_t written = 0;
    int retries = 0;
    /* 300 * 10ms = 3s max (was 1s). A full TLS send buffer under a burst is
     * BACKPRESSURE, not a dead link — the canonical Tailscale DERP client never
     * tears down on a slow write (Go blocks). Here the timeout forces a full
     * reconnect (a half-written frame desyncs the TLS stream and can't be
     * continued), which drops ALL relayed traffic for ~1.5s + reconnect — far
     * worse than just waiting for the buffer to drain. A genuinely dead link
     * still returns a REAL mbedtls error (not WANT_WRITE) and tears down at
     * once via the ESP_LOGE path below; only buffer-full congestion rides the
     * 3s budget. Each retry vTaskDelay(10ms)s, so the IDLE/TWDT never starve.
     * Cost: up to 3s of delayed RX servicing under sustained congestion, which
     * only delays (never drops) incoming frames — TCP buffers them. */
    const int max_retries = 300;

    while (written < len) {
        int ret = mbedtls_ssl_write(&c->ssl, data + written, len - written);
        if (ret < 0) {
            if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
                ret == MBEDTLS_ERR_SSL_TIMEOUT) {
                vTaskDelay(pdMS_TO_TICKS(10));
                if (++retries > max_retries) {
                    ESP_LOGW(TAG, "TLS write timeout after %d retries", retries);
                    return -1;
                }
                continue;
            }
            ESP_LOGE(TAG, "TLS write failed: -0x%04x", -ret);
            return -1;
        }
        written += ret;
        retries = 0;
    }
    return (int)written;
}

/* Write a complete DERP frame via TLS.
 * Header + payload go out as ONE buffer / one write so the 5-byte header never
 * becomes its own tiny TCP segment (which, with the prior two-write split,
 * fragmented every frame and fed the Nagle stall). 2026-05-27. */
static int derp_write_frame(ml_derp_conn_t *c, uint8_t type,
                             const uint8_t *payload, uint32_t len) {
    uint32_t total = 5 + len;
    uint8_t *buf = ml_psram_malloc(total);
    if (!buf) return -1;
    buf[0] = type;
    buf[1] = (len >> 24) & 0xFF;
    buf[2] = (len >> 16) & 0xFF;
    buf[3] = (len >> 8) & 0xFF;
    buf[4] = len & 0xFF;
    if (len > 0 && payload) memcpy(buf + 5, payload, len);
    int ret = derp_tls_write_all(c, buf, total);
    free(buf);
    return ret < 0 ? -1 : 0;
}

/* Send a packet to a peer via DERP.
 * Builds the whole SendPacket frame [5-byte header][32-byte dest key][payload]
 * in ONE buffer and writes it once — single TLS record, single TCP segment, no
 * tiny-header fragment. (Bypasses derp_write_frame to avoid a second alloc+copy
 * on this hot path.) 2026-05-27. */
static int derp_send_packet(ml_derp_conn_t *c, const uint8_t *dest_key,
                              const uint8_t *data, size_t len) {
    uint32_t body = 32 + (uint32_t)len;          /* dest key + payload */
    uint32_t total = 5 + body;                    /* + DERP frame header */
    uint8_t *frame = ml_psram_malloc(total);
    if (!frame) return -1;

    frame[0] = DERP_FRAME_SEND_PACKET;
    frame[1] = (body >> 24) & 0xFF;
    frame[2] = (body >> 16) & 0xFF;
    frame[3] = (body >> 8) & 0xFF;
    frame[4] = body & 0xFF;
    memcpy(frame + 5, dest_key, 32);
    memcpy(frame + 5 + 32, data, len);

    int ret = derp_tls_write_all(c, frame, total);
    if (ret >= 0) ret = 0;
    if (ret < 0) {
        ESP_LOGW(TAG, "derp_send_packet FAILED: dest=%02x%02x%02x%02x len=%d",
                 dest_key[0], dest_key[1], dest_key[2], dest_key[3], (int)len);
    }
    free(frame);
    return ret;
}

/* ============================================================================
 * DERP Frame Reading and Dispatch (runs on DERP I/O task)
 * ========================================================================== */

/* Packet classification */
typedef enum {
    PKT_DISCO,
    PKT_STUN,
    PKT_WIREGUARD,
    PKT_UNKNOWN,
} pkt_type_t;

static pkt_type_t classify_packet(const uint8_t *data, size_t len) {
    if (len >= 20 && (data[0] == 0x00 || data[0] == 0x01) && data[1] == 0x01) {
        return PKT_STUN;
    }
    if (len >= 62 && memcmp(data, DISCO_MAGIC, 6) == 0) {
        return PKT_DISCO;
    }
    if (len >= 4) {
        return PKT_WIREGUARD;
    }
    return PKT_UNKNOWN;
}

static void route_derp_packet(microlink_t *ml, uint8_t *data, size_t len,
                               const uint8_t *src_pubkey) {
    pkt_type_t type = classify_packet(data, len);

    ml_rx_packet_t pkt = {
        .data = data,
        .len = len,
        .via_derp = true,
    };
    memcpy(pkt.src_pubkey, src_pubkey, 32);

    QueueHandle_t target = (type == PKT_DISCO) ? ml->disco_rx_queue : ml->wg_rx_queue;
    if (xQueueSend(target, &pkt, 0) != pdTRUE) {
        /* Download-direction RX drop: frames arrive faster than the consumer
         * (wg_rx_queue depth) can decrypt/forward. Rate-limited so a flood
         * doesn't itself spam the SD recorder. */
        static uint32_t derp_rx_drops = 0;
        if ((++derp_rx_drops & 0x1F) == 1)
            ESP_LOGW(TAG, "DERP-RX queue full: dropped %lu (type=%d)",
                     (unsigned long)derp_rx_drops, (int)type);
        free(data);
    }
}

/* ============================================================================
 * Extra relay connections (tailscale magicsock: one derp client per region,
 * derpRoute remembers where each peer was last heard from)
 *
 * Connection index: 0 = ml->derp (home), n = ml->derp_extra[n - 1].
 * ========================================================================== */

static ml_derp_conn_t *derp_conn_at(microlink_t *ml, int idx) {
    return idx == 0 ? &ml->derp : &ml->derp_extra[idx - 1];
}

/* The RX path writes routes and the I/O task reads and clears them; the lock
 * keeps a lookup from matching a half-written key. */
static portMUX_TYPE s_route_lock = portMUX_INITIALIZER_UNLOCKED;

static void route_set(microlink_t *ml, const uint8_t *key, int idx) {
    if (!ml->derp_route) return;
    taskENTER_CRITICAL(&s_route_lock);
    int slot = -1;
    for (int i = 0; i < ML_DERP_ROUTES; i++) {
        if (ml->derp_route[i].conn && memcmp(ml->derp_route[i].key, key, 32) == 0) {
            slot = i;
            break;
        }
        if (slot < 0 && !ml->derp_route[i].conn) slot = i;
    }
    if (slot < 0) {
        /* Table full: overwrite in turn. A lost route only costs the peer's
         * home-region guess on the next send. */
        slot = ml->derp_route_next;
        ml->derp_route_next = (uint8_t)((slot + 1) % ML_DERP_ROUTES);
    }
    memcpy(ml->derp_route[slot].key, key, 32);
    ml->derp_route[slot].conn = (uint8_t)(idx + 1);
    taskEXIT_CRITICAL(&s_route_lock);
}

/* Connection index the peer was last heard on, or -1. */
static int route_get(microlink_t *ml, const uint8_t *key) {
    int idx = -1;
    if (!ml->derp_route) return idx;
    taskENTER_CRITICAL(&s_route_lock);
    for (int i = 0; i < ML_DERP_ROUTES; i++) {
        if (ml->derp_route[i].conn && memcmp(ml->derp_route[i].key, key, 32) == 0) {
            idx = ml->derp_route[i].conn - 1;
            break;
        }
    }
    taskEXIT_CRITICAL(&s_route_lock);
    return idx;
}

/* Forget routes through connection idx; key NULL = every peer, idx < 0 = every connection. */
static void route_clear(microlink_t *ml, const uint8_t *key, int idx) {
    if (!ml->derp_route) return;
    taskENTER_CRITICAL(&s_route_lock);
    for (int i = 0; i < ML_DERP_ROUTES; i++) {
        ml_derp_route_t *r = &ml->derp_route[i];
        if (!r->conn) continue;
        if (idx >= 0 && r->conn != idx + 1) continue;
        if (key && memcmp(r->key, key, 32) != 0) continue;
        r->conn = 0;
    }
    taskEXIT_CRITICAL(&s_route_lock);
}

/* Home region of a peer from the netmap (Node.HomeDERP), 0 if unknown. The
 * peer table belongs to wg_mgr; like coord and the httpd this reads it without
 * a lock and keeps only a copy of the region. A torn read can only pick the
 * wrong relay for one packet. */
static uint16_t peer_home_region(microlink_t *ml, const uint8_t *key) {
    for (int i = 0; i < ML_MAX_PEERS; i++) {
        const ml_peer_t *p = &ml->peers[i];
        if (p->active && memcmp(p->public_key, key, 32) == 0) {
            /* No connection is opened for a peer the netmap calls offline:
             * the probes every peer gets would dial its region for nothing. */
            return p->online ? p->derp_region : 0;
        }
    }
    return 0;
}

/* Dispatch a received DERP frame that arrived on connection idx */
static void dispatch_derp_frame(microlink_t *ml, int idx, uint8_t frame_type,
                                 uint8_t *src_key, uint8_t *payload, size_t payload_len) {
    switch (frame_type) {
    case DERP_FRAME_RECV_PACKET:
        if (payload) {
            route_set(ml, src_key, idx);
            if (idx > 0) { derp_conn_at(ml, idx)->last_used_ms = ml_get_time_ms(); derp_conn_at(ml, idx)->pkts_rx++; }
            ESP_LOGD(TAG, "DERP RecvPacket: %d bytes from %02x%02x%02x%02x, hdr=%02x",
                     (int)payload_len,
                     src_key[0], src_key[1], src_key[2], src_key[3],
                     payload_len > 0 ? payload[0] : 0xFF);
            route_derp_packet(ml, payload, payload_len, src_key);
            return;  /* payload ownership transferred */
        }
        break;

    case DERP_FRAME_KEEP_ALIVE:
        ESP_LOGD(TAG, "DERP KeepAlive received");
        break;

    case DERP_FRAME_PING:
        /* Echo ping data back as PONG directly (single-threaded, safe to write) */
        if (payload && payload_len > 0) {
            ESP_LOGD(TAG, "DERP PING received, sending PONG");
            if (idx == 0) {
                derp_write_frame(&ml->derp, DERP_FRAME_PONG, payload, payload_len);
            } else {
                /* The PONG must leave on the connection the PING came in on;
                 * the I/O task owns the writes on extra connections. */
                ml_derp_tx_item_t pong = {
                    .data = payload,
                    .len = payload_len,
                    .frame_type = DERP_FRAME_PONG,
                    .conn_idx = (uint8_t)idx,
                };
                if (xQueueSend(ml->derp_tx_queue, &pong, 0) == pdTRUE) {
                    return;  /* payload ownership transferred */
                }
            }
        }
        break;

    case DERP_FRAME_PONG:
        ESP_LOGD(TAG, "DERP PONG received");
        break;

    case DERP_FRAME_PEER_GONE:
        if (payload && payload_len >= 32) {
            ESP_LOGI(TAG, "DERP PeerGone: %02x%02x%02x%02x (len=%d)",
                     payload[0], payload[1], payload[2], payload[3],
                     (int)payload_len);
            /* The peer left this relay: the next send picks again. */
            route_clear(ml, payload, idx);
        }
        break;

    default:
        ESP_LOGD(TAG, "DERP frame type 0x%02x ignored (%d bytes)",
                 frame_type, (int)payload_len);
        break;
    }

    if (payload) free(payload);
}

/**
 * Try to read one DERP frame.
 * Uses mbedtls recv_timeout (100ms) so ssl_read never blocks indefinitely.
 * Returns: 1 = frame read and dispatched, 0 = timeout (no data), <0 = error
 * (DERP_READ_ABORTED = the writer marked the connection down, not an error)
 */
#define DERP_READ_ABORTED  (-2)

static int poll_derp_read(microlink_t *ml, ml_derp_conn_t *c, int idx) {
    if (!c->connected || c->sockfd < 0) return -1;

    /* Read 5-byte frame header.
     * SO_RCVTIMEO=100ms ensures read() returns within 100ms if no data. */
    uint8_t header[5];
    int n = mbedtls_ssl_read(&c->ssl, header, 5);
    if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
        n == MBEDTLS_ERR_SSL_TIMEOUT) {
        return 0;  /* No data available / timeout */
    }
    if (n <= 0) {
        ESP_LOGW(TAG, "DERP header read returned %d (0x%04x)", n, n < 0 ? -n : 0);
        return n;
    }
    if (n < 5) {
        ESP_LOGW(TAG, "DERP partial header: got %d of 5 bytes", n);
        return -1;
    }

    uint8_t frame_type = header[0];
    uint32_t len = (header[1] << 24) | (header[2] << 16) | (header[3] << 8) | header[4];

    uint8_t src_key[32] = {0};
    uint8_t *payload = NULL;
    size_t payload_len = 0;

    if (len == 0) {
        dispatch_derp_frame(ml, idx, frame_type, src_key, NULL, 0);
        return 1;
    }

    if (len > 65536) {
        ESP_LOGW(TAG, "DERP frame too large: %lu", (unsigned long)len);
        return -1;
    }

    /* Read frame payload - we already got the header so payload should follow.
     * Use longer timeout (2s) since we KNOW data is coming. */
    uint8_t *buf = ml_psram_malloc(len);
    if (!buf) return -1;

    size_t total_read = 0;
    uint64_t payload_start = ml_get_time_ms();
    while (total_read < len) {
        /* The connection was marked down under us: leave its ssl context. */
        if (!c->connected) {
            free(buf);
            return DERP_READ_ABORTED;
        }
        /* Safety timeout: 5 seconds for payload */
        if (ml_get_time_ms() - payload_start > 5000) {
            ESP_LOGW(TAG, "DERP payload timeout at %d/%lu bytes",
                     (int)total_read, (unsigned long)len);
            free(buf);
            return -1;
        }
        n = mbedtls_ssl_read(&c->ssl, buf + total_read, len - total_read);
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
            n == MBEDTLS_ERR_SSL_TIMEOUT) {
            vTaskDelay(pdMS_TO_TICKS(5));
            continue;
        }
        if (n <= 0) {
            ESP_LOGW(TAG, "DERP payload read error: %d (0x%04x) at %d/%lu bytes",
                     n, n < 0 ? -n : 0, (int)total_read, (unsigned long)len);
            free(buf);
            return n;
        }
        total_read += n;
    }

    /* For RecvPacket (0x05): first 32 bytes are sender's public key */
    if (frame_type == DERP_FRAME_RECV_PACKET && len > 32) {
        memcpy(src_key, buf, 32);
        payload = malloc(len - 32);
        if (payload) {
            memcpy(payload, buf + 32, len - 32);
            payload_len = len - 32;
        }
        free(buf);
    } else {
        payload = buf;
        payload_len = len;
    }

    dispatch_derp_frame(ml, idx, frame_type, src_key, payload, payload_len);
    return 1;
}

/* ============================================================================
 * DERP TX Queue Processing
 * ========================================================================== */

/* Queue a packet for DERP TX with backpressure */
esp_err_t ml_derp_queue_send(microlink_t *ml, const uint8_t *dest_key,
                              const uint8_t *data, size_t len) {
    if (!ml || !dest_key || !data || len == 0) return ESP_ERR_INVALID_ARG;

    /* Relay buffer goes to SPIRAM (not DMA, not latency-critical): with a
     * deeper TX queue this can hold ~64 × ~1.3KB in-flight — keep it off the
     * chronically-tight internal DRAM. Freed with plain free() (heap_caps). */
    uint8_t *pkt_data = ml_psram_malloc(len);
    if (!pkt_data) return ESP_ERR_NO_MEM;
    memcpy(pkt_data, data, len);

    ml_derp_tx_item_t item = {
        .data = pkt_data,
        .len = len,
        .frame_type = DERP_FRAME_SEND_PACKET,
    };
    memcpy(item.dest_pubkey, dest_key, 32);

    /* WG handshake packets (type 1=init, 2=response) get priority — front of queue.
     * This ensures handshake responses aren't delayed behind DISCO pings. */
    bool is_wg_handshake = (len >= 4 && (data[0] == 0x01 || data[0] == 0x02));

    /* Try to send to queue */
    if ((is_wg_handshake ? xQueueSendToFront(ml->derp_tx_queue, &item, 0)
                         : xQueueSend(ml->derp_tx_queue, &item, 0)) == pdTRUE) {
        return ESP_OK;
    }

    /* Queue full - backpressure: drop oldest, retry up to 3 times */
    for (int i = 0; i < 3; i++) {
        ml_derp_tx_item_t dropped;
        if (xQueueReceive(ml->derp_tx_queue, &dropped, 0) == pdTRUE) {
            free(dropped.data);  /* Drop oldest */
        }
        if (xQueueSend(ml->derp_tx_queue, &item, 0) == pdTRUE) {
            return ESP_OK;
        }
    }

    /* Still full after 3 attempts, drop new packet (upload-direction loss:
     * forwarded packets enqueued faster than the DERP task can TLS-write). */
    static uint32_t derp_tx_drops = 0;
    if ((++derp_tx_drops & 0x1F) == 1)
        ESP_LOGW(TAG, "DERP-TX queue full: dropped %lu", (unsigned long)derp_tx_drops);
    free(pkt_data);
    return ESP_ERR_TIMEOUT;
}

/* ============================================================================
 * Unified DERP I/O Task
 * ========================================================================== */

static esp_err_t derp_conn_open(microlink_t *ml, ml_derp_conn_t *c, uint16_t region_id, bool is_home);

#define DERP_EXTRA_IDLE_MS   60000   /* close an extra connection unused this long */
#define DERP_EXTRA_BUSY_MS   15000   /* a slot used this recently is not taken for another region */
#define DERP_EXTRA_RETRY_MS  60000   /* after a failed open, use home for this long */

/* Close extra connection idx (I/O task, or destroy once the tasks are gone).
 * Same teardown order as home: mark it down, wait for the reader to leave the
 * ssl context, then free. */
static void derp_extra_close(microlink_t *ml, int idx, const char *why) {
    ml_derp_conn_t *c = derp_conn_at(ml, idx);
    c->connected = false;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* visible to the reader before rx_parked is read */
    if (c->sockfd < 0) return;
    /* The reader may be inside this ssl context for as long as a payload
     * takes. Shutting the socket down makes its read return at once; if it
     * still has not left after the wait, nothing is freed now and the I/O
     * task closes the slot on a later pass (sockfd >= 0, not connected). */
    shutdown(c->sockfd, SHUT_RDWR);
    for (int i = 0; i < 50 && !c->rx_parked && ml->derp_rx_task; i++)
        vTaskDelay(pdMS_TO_TICKS(10));
    if (!c->rx_parked && ml->derp_rx_task) {
        ESP_LOGW(TAG, "DERP extra: region %u close deferred, reader still busy", c->region_id);
        return;
    }
    mbedtls_ssl_close_notify(&c->ssl);
    mbedtls_ssl_free(&c->ssl);
    mbedtls_ssl_config_free(&c->ssl_conf);
    ml_close_sock(c->sockfd);
    c->sockfd = -1;
    route_clear(ml, NULL, idx);
    ESP_LOGI(TAG, "DERP extra: region %u closed (%s), %lu packets sent, %lu received",
             c->region_id, why, (unsigned long)c->pkts_tx, (unsigned long)c->pkts_rx);
}

/* Connection a SendPacket to dest goes out on (I/O task only, home connected).
 * Mirrors magicsock derpWriteChanOfAddr: where the peer was last heard from,
 * else the peer's home region, else home. */
static int derp_pick_conn(microlink_t *ml, const uint8_t *dest) {
    int r = route_get(ml, dest);
    if (r >= 0 && derp_conn_at(ml, r)->connected) return r;

    /* Without PSRAM there is no room for another TLS connection: measured on
     * an ESP32-C3, one costs about 23 KB of a 49 KB free heap and a second
     * fails to allocate. Those boards keep the single home connection. */
    if (ml->derp_extra_n == 0) return 0;

    uint16_t region = peer_home_region(ml, dest);
    if (region == 0 || region == ml->derp_home_region) return 0;

    uint64_t now = ml_get_time_ms();
    for (int i = 0; i < ml->derp_extra_n; i++) {
        if (ml->derp_extra[i].connected && ml->derp_extra[i].region_id == region) return i + 1;
    }
    for (int i = 0; i < ML_DERP_EXTRA_RETRIES; i++) {
        if (ml->derp_extra_retry[i].region == region && ml->derp_extra_retry[i].until_ms > now) return 0;
    }

    /* A free slot, else the least recently used one. */
    int slot = 0;
    for (int i = 0; i < ml->derp_extra_n; i++) {
        if (ml->derp_extra[i].sockfd < 0) { slot = i; break; }
        if (ml->derp_extra[i].last_used_ms < ml->derp_extra[slot].last_used_ms) slot = i;
    }
    /* Both slots busy with other regions: a third region does not take one
     * that is in use, each switch would cost a TLS handshake. Home it is. */
    /* last_used_ms is also written by the reader and may be newer than now. */
    if (ml->derp_extra[slot].sockfd >= 0 && ml->derp_extra[slot].connected &&
        (ml->derp_extra[slot].last_used_ms >= now ||
         now - ml->derp_extra[slot].last_used_ms < DERP_EXTRA_BUSY_MS)) return 0;
    if (ml->derp_extra[slot].sockfd >= 0) derp_extra_close(ml, slot + 1, "replaced");
    if (ml->derp_extra[slot].sockfd >= 0) return 0;   /* close deferred: not ours yet */

    ml_derp_conn_t *c = &ml->derp_extra[slot];
    c->region_id = region;
    if (derp_conn_open(ml, c, region, false) == ESP_OK) {
        c->last_used_ms = ml_get_time_ms();
        c->pkts_tx = c->pkts_rx = 0;
        ESP_LOGI(TAG, "DERP extra: region %u for peer %02x%02x..", region, dest[0], dest[1]);
        return slot + 1;
    }

    /* Remember the failure in the entry for this region, else the oldest. */
    int e = 0;
    for (int i = 0; i < ML_DERP_EXTRA_RETRIES; i++) {
        if (ml->derp_extra_retry[i].region == region) { e = i; break; }
        if (ml->derp_extra_retry[i].until_ms < ml->derp_extra_retry[e].until_ms) e = i;
    }
    ml->derp_extra_retry[e].region = region;
    ml->derp_extra_retry[e].until_ms = ml_get_time_ms() + DERP_EXTRA_RETRY_MS;
    ESP_LOGW(TAG, "DERP extra: region %u open failed for peer %02x%02x.., using home for %d s",
             region, dest[0], dest[1], DERP_EXTRA_RETRY_MS / 1000);
    return 0;
}

/* RX frame counter: incremented by the reader task (ml_derp_rx_task), read by
 * the writer task's heartbeat/status logs. File-scope so both tasks see it. */
static volatile uint32_t s_derp_frames_rx = 0;

void ml_derp_tx_task(void *arg) {
    microlink_t *ml = (microlink_t *)arg;
    ESP_LOGI(TAG, "DERP I/O task started (Core %d)", xPortGetCoreID());

    uint32_t frames_tx = 0;
    uint64_t last_status_ms = 0;
    uint32_t loop_count = 0;
    uint64_t last_heartbeat_ms = 0;
    uint64_t connected_since_ms = 0;
    bool verbose_phase = false;  /* verbose logging for first 15s after connect */

    /* #33: persistent reconnect state. derp_wanted latches once a connect
     * has ever been requested — from then on a disconnected relay is a fault
     * to recover from, not an idle state to park in. */
    bool derp_wanted = false;
    uint64_t derp_next_retry_ms = 0;
    uint32_t derp_backoff_ms = ML_DERP_RETRY_MIN_MS;

    while (!(xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST)) {
        loop_count++;
        uint64_t loop_start = ml_get_time_ms();

        /* Liveness stamp for external diagnostics: refreshed every loop so
         * the age stays small while the task runs and climbs without bound
         * the instant it blocks in a socket call. */
        ml->derp_last_heartbeat_ms = loop_start;

        /* Heartbeat - proves the task is alive. INFO and once a minute: the
         * debug-log switch (OFF = WARN) must silence it (#73); it was a
         * temporary WARN every 2 s for a throughput hunt. */
        if (loop_start - last_heartbeat_ms > 60000) {
            ESP_LOGI(TAG, "HEARTBEAT: loop=%lu conn=%d rx=%lu tx=%lu stack_free=%lu",
                     (unsigned long)loop_count, ml->derp.connected,
                     (unsigned long)s_derp_frames_rx, (unsigned long)frames_tx,
                     (unsigned long)uxTaskGetStackHighWaterMark(NULL));
            last_heartbeat_ms = loop_start;
        }

        /* ---- Periodic status logging (always, even when disconnected) ---- */
        {
            uint64_t now_ms = loop_start;
            if (now_ms - last_status_ms > 60000) {
                ESP_LOGI(TAG, "DERP status: connected=%d fd=%d rx=%lu tx=%lu loops=%lu",
                         ml->derp.connected, ml->derp.sockfd,
                         (unsigned long)s_derp_frames_rx, (unsigned long)frames_tx,
                         (unsigned long)loop_count);
                last_status_ms = now_ms;
            }
        }

        /* ---- Handle DERP connect request from coord task ---- */
        {
            EventBits_t bits = xEventGroupGetBits(ml->events);
            if ((bits & ML_EVT_DERP_CONNECT_REQ) && !ml->derp.connected) {
                xEventGroupClearBits(ml->events, ML_EVT_DERP_CONNECT_REQ);
                derp_wanted = true;
                /* Retry up to 3 times with 2s backoff */
                for (int attempt = 0; attempt < 3 && !ml->derp.connected; attempt++) {
                    if (attempt > 0) {
                        ESP_LOGW(TAG, "DERP connect retry %d/3 in 2s...", attempt + 1);
                        vTaskDelay(pdMS_TO_TICKS(2000));
                    } else {
                        ESP_LOGI(TAG, "DERP connect requested, connecting from I/O task");
                    }
                    if (ml_derp_connect(ml) == ESP_OK) {
                        connected_since_ms = ml_get_time_ms();
                        verbose_phase = true;
                        break;
                    }
                    ESP_LOGW(TAG, "DERP connect attempt %d failed", attempt + 1);
                }
            }
            if (bits & ML_EVT_DERP_RECONNECT) {
                xEventGroupClearBits(ml->events, ML_EVT_DERP_RECONNECT);
                derp_wanted = true;
                ESP_LOGW(TAG, "DERP reconnect requested (was %s)",
                         ml->derp.connected ? "connected" : "disconnected");
                /* Teardown race safety: ml_derp_disconnect destroys the ssl
                 * context the reader task may be inside. Mark disconnected
                 * first, then busy-wait (<=200ms) for the reader to park
                 * (rx_parked=true => not touching ssl) before destroying it. */
                ml->derp.connected = false;
                __atomic_thread_fence(__ATOMIC_SEQ_CST);
                for (int i = 0; i < 20 && !ml->derp.rx_parked; i++)
                    vTaskDelay(pdMS_TO_TICKS(10));
                ml_derp_disconnect(ml);
                verbose_phase = false;
                /* Auto-reconnect after disconnect. Backoff softened 2026-05-27
                 * (1s+3×2s ≈ 7s outage → 200ms+3×500ms) so a transient flap
                 * costs sub-second, not multi-second, of dropped relay traffic. */
                vTaskDelay(pdMS_TO_TICKS(200));
                for (int attempt = 0; attempt < 3 && !ml->derp.connected; attempt++) {
                    if (attempt > 0) {
                        ESP_LOGW(TAG, "DERP reconnect retry %d/3 in 500ms...", attempt + 1);
                        vTaskDelay(pdMS_TO_TICKS(500));
                    }
                    if (ml_derp_connect(ml) == ESP_OK) {
                        connected_since_ms = ml_get_time_ms();
                        verbose_phase = true;
                        break;
                    }
                    ESP_LOGW(TAG, "DERP reconnect attempt %d failed", attempt + 1);
                }
            }
        }

        /* Disable verbose logging after 15s */
        if (verbose_phase && ml_get_time_ms() - connected_since_ms > 15000) {
            verbose_phase = false;
        }

        if (!ml->derp.connected) {
            /* #33: nothing external re-arms a failed connect while coord sits
             * in COORD_LONG_POLL — recovery must happen here. Retry forever
             * on exponential backoff (cap matches the coord reconnect
             * policy's never-give-up shape). */
            if (derp_wanted) {
                uint64_t now = ml_get_time_ms();
                if (derp_next_retry_ms == 0) {
                    derp_next_retry_ms = now + derp_backoff_ms;
                } else if (now >= derp_next_retry_ms) {
                    ESP_LOGW(TAG, "DERP down — retrying connect (backoff %lus)",
                             (unsigned long)(derp_backoff_ms / 1000));
                    if (ml_derp_connect(ml) == ESP_OK) {
                        connected_since_ms = ml_get_time_ms();
                        verbose_phase = true;
                    } else {
                        derp_backoff_ms *= 2;
                        if (derp_backoff_ms > ML_DERP_RETRY_MAX_MS) {
                            derp_backoff_ms = ML_DERP_RETRY_MAX_MS;
                        }
                        derp_next_retry_ms = ml_get_time_ms() + derp_backoff_ms;
                    }
                }
            }
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }

        /* Connected: reset the retry ladder so the next outage starts fresh. */
        derp_backoff_ms = ML_DERP_RETRY_MIN_MS;
        derp_next_retry_ms = 0;

        /* #33: RX-liveness watchdog. last_recv_ms advances on every received
         * frame (server keepalives arrive every ~15-60s), so prolonged
         * silence on a "connected" socket means the relay is gone even
         * though TCP looks alive — same self-fed-liveness class as #32. */
        if (ml->derp.last_recv_ms &&
            loop_start > ml->derp.last_recv_ms &&
            loop_start - ml->derp.last_recv_ms > ML_DERP_STALE_MS) {
            ESP_LOGW(TAG, "DERP RX silent for %lu s — relay presumed dead, reconnecting",
                     (unsigned long)((loop_start - ml->derp.last_recv_ms) / 1000));
            xEventGroupSetBits(ml->events, ML_EVT_DERP_RECONNECT);
            continue;
        }

        /* Extra connections: free one the reader marked down after a read
         * error, close one nobody used for a while. */
        for (int i = 0; i < ml->derp_extra_n; i++) {
            ml_derp_conn_t *x = &ml->derp_extra[i];
            if (x->sockfd < 0) continue;
            if (!x->connected) {
                /* Marked down by the reader, or a close that was deferred:
                 * free it once the reader is out, without waiting here. */
                if (x->rx_parked) derp_extra_close(ml, i + 1, "down");
            } else if (loop_start > x->last_used_ms &&
                       loop_start - x->last_used_ms > DERP_EXTRA_IDLE_MS) {
                derp_extra_close(ml, i + 1, "idle");
            } else if (loop_start > x->last_recv_ms &&
                       loop_start - x->last_recv_ms > ML_DERP_STALE_MS) {
                /* In use but silent past the relay's keepalive interval:
                 * a dead link, the peer goes back to the home relay. */
                derp_extra_close(ml, i + 1, "no data from the relay");
            }
        }

        /* ---- Phase 1: Drain TX queue (writer's only I/O work now) ----
         * Batch raised 8->32 (2026-05-27) so a single loop can clear a burst
         * instead of dribbling 8 packets per RX-timeout window. The writer no
         * longer does RX (moved to ml_derp_rx_task), so the first receive now
         * BLOCKS up to 50ms instead of spinning: this paces the loop and still
         * wakes within 50ms to re-check events/connected. Remaining items in
         * the batch use timeout 0 to clear the burst in one pass. */
        {
            for (int tx_count = 0; tx_count < 32; tx_count++) {
                ml_derp_tx_item_t item;
                /* First item: block up to 50ms so the writer paces itself
                 * (no RX work to fill idle loops anymore) and wakes within
                 * 50ms to re-check events/connected. Rest of the batch:
                 * timeout 0 to clear a burst in one pass. */
                TickType_t wait = (tx_count == 0) ? pdMS_TO_TICKS(50) : 0;
                if (xQueueReceive(ml->derp_tx_queue, &item, wait) != pdTRUE) {
                    break;
                }
                if (!ml->derp.connected) {
                    free(item.data);
                    continue;
                }
                int ci = (item.frame_type == DERP_FRAME_SEND_PACKET)
                             ? derp_pick_conn(ml, item.dest_pubkey)
                             : (item.conn_idx <= ml->derp_extra_n ? item.conn_idx : 0);
                ml_derp_conn_t *c = derp_conn_at(ml, ci);
                if (!c->connected) {
                    free(item.data);
                    continue;
                }
                int ret;
                if (item.frame_type == DERP_FRAME_SEND_PACKET) {
                    ESP_LOGD(TAG, "DERP TX: SendPacket %d bytes, dest=%02x%02x%02x%02x, hdr=%02x",
                             (int)item.len, item.dest_pubkey[0], item.dest_pubkey[1],
                             item.dest_pubkey[2], item.dest_pubkey[3],
                             item.data[0]);
                    ret = derp_send_packet(c, item.dest_pubkey, item.data, item.len);
                } else {
                    ret = derp_write_frame(c, item.frame_type, item.data, item.len);
                }
                if (ci > 0) {
                    /* An extra connection failing costs only that relay. */
                    if (ret < 0) {
                        derp_extra_close(ml, ci, "write error");
                    } else {
                        c->last_used_ms = ml_get_time_ms();
                        if (item.frame_type == DERP_FRAME_SEND_PACKET) c->pkts_tx++;
                        frames_tx++;
                    }
                    free(item.data);
                    continue;
                }
                if (ret < 0) {
                    ESP_LOGW(TAG, "DERP write failed");
                    ml->derp.connected = false;
                    xEventGroupSetBits(ml->events, ML_EVT_DERP_RECONNECT);
                } else {
                    frames_tx++;
                }
                free(item.data);
            }
        }
        /* Writer paces naturally by blocking up to 50ms on the queue above;
         * RX (and its hot-spin pacing) now lives in ml_derp_rx_task. */
    }

    ESP_LOGI(TAG, "DERP I/O task exiting");
    ml_task_exiting(ml);
    vTaskDelete(NULL);
}

/* ============================================================================
 * DERP RX Task (reader) — owns mbedtls_ssl_read exclusively.
 * One reader + one writer on the same ssl context is the documented mbedtls
 * threading model (safe with renegotiation off, which DERP has). The reader
 * never calls connect/disconnect; it parks (rx_parked=true) whenever it is
 * not touching the ssl context so the writer can tear it down safely.
 * ========================================================================== */

void ml_derp_rx_task(void *arg) {
    microlink_t *ml = (microlink_t *)arg;
    ESP_LOGI(TAG, "DERP RX task started (Core %d)", xPortGetCoreID());
    while (!(xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST)) {
        if (!ml->derp.connected || ml->derp.sockfd < 0) {
            ml->derp.rx_parked = true;      /* tell the writer it is safe to teardown */
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }
        ml->derp.rx_parked = false;
        __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* parked=false is visible before connected is read */
        bool got = false;
        for (int burst = 0; burst < 32; burst++) {
            if (!ml->derp.connected) break;   /* re-check before each read, closes the race */
            int ret = poll_derp_read(ml, &ml->derp, 0);
            if (ret > 0) {
                s_derp_frames_rx++;
                ml->derp.last_recv_ms = ml_get_time_ms();
                got = true;
            } else if (ret == 0 || ret == DERP_READ_ABORTED) {
                break;                         /* no data right now, or the writer is tearing it down */
            } else {
                ESP_LOGW(TAG, "DERP read error: %d", ret);
                ml->derp.connected = false;
                xEventGroupSetBits(ml->events, ML_EVT_DERP_RECONNECT);
                break;
            }
        }
        /* Extra connections: read only when data is waiting, so an idle one
         * costs no read. rx_parked goes false before the connected check (the
         * home protocol), true again when we are out of its ssl context. A
         * read error only marks it down; the I/O task frees it. */
        for (int i = 0; i < ml->derp_extra_n; i++) {
            ml_derp_conn_t *x = &ml->derp_extra[i];
            x->rx_parked = false;
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            for (int burst = 0; burst < 32 && x->connected && x->sockfd >= 0; burst++) {
                if (mbedtls_ssl_get_bytes_avail(&x->ssl) == 0) {
                    fd_set rd;
                    FD_ZERO(&rd);
                    FD_SET(x->sockfd, &rd);
                    struct timeval tv0 = { 0, 0 };
                    if (ml_select_fds(x->sockfd + 1, &rd, NULL, NULL, &tv0) <= 0) break;
                }
                int ret = poll_derp_read(ml, x, i + 1);
                if (ret > 0) {
                    s_derp_frames_rx++;
                    x->last_recv_ms = ml_get_time_ms();
                    got = true;
                } else if (ret == 0 || ret == DERP_READ_ABORTED) {
                    break;
                } else {
                    ESP_LOGW(TAG, "DERP extra: region %u read error %d", x->region_id, ret);
                    x->connected = false;
                    break;
                }
            }
            x->rx_parked = true;
        }
        if (!got) vTaskDelay(pdMS_TO_TICKS(10));   /* idle: don't hot-spin (O_NONBLOCK) */
    }
    ESP_LOGI(TAG, "DERP RX task exiting");
    ml_task_exiting(ml);
    vTaskDelete(NULL);
}

/* ============================================================================
 * DERP Connection Management (ml_derp_connect runs on the DERP I/O task;
 * derp_home_region and netinfo_dirty are written there and on the coord task)
 * ========================================================================== */

/* Drop the saved TLS session (see ml_derp_conn_t). Safe to call when none. */
void ml_derp_free_saved_session(microlink_t *ml) {
    if (ml->derp.have_saved_session) {
        mbedtls_ssl_session_free(&ml->derp.saved_session);
        ml->derp.have_saved_session = false;
    }
    ml->derp.saved_session_name[0] = '\0';
}

esp_err_t ml_derp_connect(microlink_t *ml) {
    return derp_conn_open(ml, &ml->derp, ml->derp_home_region, true);
}

/* Open connection c to region_id. Home (is_home) may fall back to another
 * region and makes it home, resumes the saved TLS session and reports itself
 * as preferred. An extra connection only dials region_id and leaves the home
 * region, netinfo and ML_EVT_DERP_CONNECTED alone. */
static esp_err_t derp_conn_open(microlink_t *ml, ml_derp_conn_t *c, uint16_t region_id, bool is_home) {
    /* The I/O task opens an extra connection itself and sends nothing while
     * it does, home included, so a relay that does not answer is given up
     * on sooner than home is. */
    const int tmo_ms = is_home ? DERP_CONNECT_TIMEOUT_MS : DERP_EXTRA_CONNECT_TIMEOUT_MS;
    /* Determine DERP host/port from DERPMap with node failover.
     * Always start from node 0 (the first/preferred node in the DERPMap).
     * Only rotate to a different node after a SUCCESSFUL connection drops,
     * NOT on connection failure (to avoid bouncing between nodes). */
    const char *derp_host = ML_DERP_HOST;
    int derp_port = ML_DERP_PORT;
    bool region_in_map = false;

    if (ml->derp_region_count > 0 && region_id > 0) {
        for (int i = 0; i < ml->derp_region_count; i++) {
            if (ml->derp_regions[i].region_id == region_id) {
                /* Always use the first non-stun-only node (preferred node).
                 * This ensures we connect to the same node as most peers. */
                for (int attempt = 0; attempt < ml->derp_regions[i].node_count; attempt++) {
                    if (!ml->derp_regions[i].nodes[attempt].stun_only &&
                        ml->derp_regions[i].nodes[attempt].hostname[0]) {
                        derp_host = ml->derp_regions[i].nodes[attempt].hostname;
                        if (ml->derp_regions[i].nodes[attempt].derp_port > 0) {
                            derp_port = ml->derp_regions[i].nodes[attempt].derp_port;
                        }
                        region_in_map = true;
                        break;
                    }
                }
                break;
            }
        }
    }

    /* Home region absent from this tailnet's DERPMap — typical on
     * self-hosted Headscale where only the embedded region (999) exists
     * while our default is a public Tailscale region. Dialing the hardcoded
     * public fallback would connect us to infrastructure none of our peers
     * use, so pick the map's first usable region instead and make it home
     * (peers on such tailnets live in that region too). A region the control
     * plane marks Avoid ("not as a home region") is taken only when the map
     * has no other usable one: pass 0 skips them, pass 1 does not. */
    if (!is_home && !region_in_map) {
        /* The peer's region is not in our map: nothing to dial. */
        ESP_LOGW(TAG, "DERP extra: region %u not in DERPMap", region_id);
        return ESP_FAIL;
    }
    for (int pass = 0; pass < 2 && !region_in_map && ml->derp_region_count > 0; pass++) {
        for (int i = 0; i < ml->derp_region_count && !region_in_map; i++) {
            if (pass == 0 && ml->derp_regions[i].avoid) continue;
            for (int j = 0; j < ml->derp_regions[i].node_count; j++) {
                if (!ml->derp_regions[i].nodes[j].stun_only &&
                    ml->derp_regions[i].nodes[j].hostname[0]) {
                    derp_host = ml->derp_regions[i].nodes[j].hostname;
                    if (ml->derp_regions[i].nodes[j].derp_port > 0) {
                        derp_port = ml->derp_regions[i].nodes[j].derp_port;
                    }
                    /* A warning when the user asked for this region; with the
                     * built-in default (every self-hosted tailnet without
                     * that region) it is the expected outcome. */
                    if (ml->config.preferred_derp_region) {
                        ESP_LOGW(TAG, "Home DERP region %u not in DERPMap — using region %u (%s)",
                                 ml->derp_home_region, ml->derp_regions[i].region_id, derp_host);
                    } else {
                        ESP_LOGI(TAG, "Home DERP region %u%s not in DERPMap — using region %u (%s)",
                                 ml->derp_home_region,
                                 ml->derp_home_region == ML_DERP_REGION ? " (built-in default)" : "",
                                 ml->derp_regions[i].region_id, derp_host);
                    }
                    ml->derp_home_region = ml->derp_regions[i].region_id;
                    /* Peers look the node up in the region it announces: send
                     * the new one with the next Hostinfo instead of waiting
                     * for an endpoint change to carry it. */
                    ml->netinfo_dirty = true;
                    region_in_map = true;
                    break;
                }
            }
        }
    }

    int64_t t_derp_start = esp_timer_get_time();

    ESP_LOGI(TAG, "Connecting to DERP %s:%d (region %d)",
             derp_host, derp_port, !is_home ? region_id : ml->derp_home_region ? ml->derp_home_region : ML_DERP_REGION);

    /* DNS resolve — accept IPv4 or IPv6 (carrier may be IPv6-only) */
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res = NULL;
    char port_str[6];
    snprintf(port_str, sizeof(port_str), "%d", derp_port);

    if (ml_getaddrinfo(derp_host, port_str, &hints, &res) != 0 || !res) {
        ESP_LOGE(TAG, "DNS resolve failed for %s", derp_host);
        return ESP_FAIL;
    }

    int64_t t_derp_dns = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] DERP DNS: %lld ms", (t_derp_dns - t_derp_start) / 1000);

    /* TCP connect — use address family from DNS result */
    int sock = ml_socket(res->ai_family, SOCK_STREAM, 0);
    if (sock < 0) {
        ml_freeaddrinfo(res);
        return ESP_FAIL;
    }

    /* Set connect timeout */
    struct timeval tv = { .tv_sec = tmo_ms / 1000, .tv_usec = 0 };
    ml_setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    ml_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    /* Keep the DERP socket off the exit-node tunnel (self-origin must use the
     * physical uplink, not the WG default route — see ml_bind_sock_to_upstream). */
    ml_bind_sock_to_upstream(ml, sock);

    int conn_rc;
    if (is_home) {
        conn_rc = ml_connect(sock, res->ai_addr, res->ai_addrlen);
    } else {
        /* An extra connection is opened by the task that also writes to the
         * home relay, so its TCP connect is bounded too: non-blocking connect,
         * then wait for the socket to become writable. */
        int fl = ml_fcntl(sock, F_GETFL, 0);
        ml_fcntl(sock, F_SETFL, (fl < 0 ? 0 : fl) | O_NONBLOCK);
        conn_rc = ml_connect(sock, res->ai_addr, res->ai_addrlen);
        if (conn_rc < 0 && errno == EINPROGRESS) {
            fd_set wr;
            FD_ZERO(&wr);
            FD_SET(sock, &wr);
            struct timeval ctv = { .tv_sec = tmo_ms / 1000, .tv_usec = (tmo_ms % 1000) * 1000 };
            int so_err = 0;
            socklen_t so_len = sizeof(so_err);
            if (ml_select_fds(sock + 1, NULL, &wr, NULL, &ctv) <= 0) {
                errno = ETIMEDOUT;
            } else if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &so_len) < 0 || so_err != 0) {
                errno = so_err ? so_err : errno;
            } else {
                conn_rc = 0;
            }
        }
        if (conn_rc == 0) ml_fcntl(sock, F_SETFL, fl < 0 ? 0 : fl);
    }
    if (conn_rc < 0) {
        ESP_LOGE(TAG, "TCP connect failed: %d", errno);
        ml_close_sock(sock);
        ml_freeaddrinfo(res);
        return ESP_FAIL;
    }
    ml_freeaddrinfo(res);

    int64_t t_derp_tcp = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] DERP TCP connect: %lld ms", (t_derp_tcp - t_derp_dns) / 1000);

    /* TLS setup. Free any prior state first: mbedtls_*_init() only zeroes
     * the structs, so buffers left behind by a connect that got past
     * mbedtls_ssl_setup() before failing, or by a session torn down without
     * ml_derp_disconnect(), would be orphaned and the dynamic-buffer code
     * has been seen dereferencing the half-initialised context on the next
     * handshake (LoadProhibited after repeated DNS failures behind a captive
     * portal - cplewes/microlink fork). The free functions are safe on
     * zeroed or already-freed structs. */
    mbedtls_ssl_free(&c->ssl);
    mbedtls_ssl_config_free(&c->ssl_conf);

    mbedtls_ssl_init(&c->ssl);
    mbedtls_ssl_config_init(&c->ssl_conf);

    mbedtls_ssl_config_defaults(&c->ssl_conf,
                                 MBEDTLS_SSL_IS_CLIENT,
                                 MBEDTLS_SSL_TRANSPORT_STREAM,
                                 MBEDTLS_SSL_PRESET_DEFAULT);
    /* The relay's certificate is checked against the ESP-IDF bundle unless
     * the application turned it off (self-hosted relay with a private CA).
     * The hostname for the check is set below (SNI). */
    if (ml->config.derp_tls_verify) {
        mbedtls_ssl_conf_authmode(&c->ssl_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        esp_crt_bundle_attach(&c->ssl_conf);
    } else {
        mbedtls_ssl_conf_authmode(&c->ssl_conf, MBEDTLS_SSL_VERIFY_NONE);
    }
#if MBEDTLS_VERSION_NUMBER < 0x04000000
    mbedtls_ssl_conf_rng(&c->ssl_conf, ml_derp_tls_rng, NULL);
#endif
    mbedtls_ssl_conf_read_timeout(&c->ssl_conf, tmo_ms);

    if (mbedtls_ssl_setup(&c->ssl, &c->ssl_conf) != 0) {
        /* Typically alloc failure — without this check the handshake below
         * dies with SSL_BAD_INPUT_DATA and the real cause stays hidden. */
        ESP_LOGE(TAG, "mbedtls_ssl_setup failed (out of memory?)");
        goto fail_tls;
    }
    mbedtls_ssl_set_hostname(&c->ssl, derp_host);
    /* Store socket fd BEFORE setting bio.
     * Use custom BIO callbacks that route through ml_read_sock/ml_write_sock,
     * which transparently support both lwIP and AT socket backends.
     * Timeout is handled via SO_RCVTIMEO. */
    c->sockfd = sock;
    mbedtls_ssl_set_bio(&c->ssl, &c->sockfd,
                         ml_derp_bio_send, NULL, ml_derp_bio_recv_timeout);

    /* Resume the TLS session saved by the previous successful connect, if
     * it was made to the same relay hostname: a resumed handshake skips the key exchange and the certificate
     * chain, which is most of the time a DERP reconnect spends (cplewes/
     * microlink fork). Best effort: on any failure it is a full handshake. */
    bool resume_tried = false;
    if (is_home && c->have_saved_session && strcmp(c->saved_session_name, derp_host) == 0) {
        int sret = mbedtls_ssl_set_session(&c->ssl, &c->saved_session);
        if (sret == 0) {
            resume_tried = true;
            ESP_LOGI(TAG, "DERP TLS: resuming the saved session");
        } else {
            ESP_LOGW(TAG, "DERP TLS: set_session -0x%04x, full handshake", -sret);
        }
    }

    /* TLS handshake - socket has 10s SO_RCVTIMEO from connect phase. */
    int ret;
    /* Seconds of ECDHE + certificate-chain verification on a single-core
     * chip: run it at loopTask's priority so loopTask is not starved. */
    UBaseType_t tls_prio = ml_cpu_heavy_begin();
    while ((ret = mbedtls_ssl_handshake(&c->ssl)) != 0) {
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            continue;
        }
        ml_cpu_heavy_end(tls_prio);
        char err_buf[128];
        mbedtls_strerror(ret, err_buf, sizeof(err_buf));
        ESP_LOGE(TAG, "TLS handshake failed: %s", err_buf);
        if (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) {
            uint32_t flags = mbedtls_ssl_get_verify_result(&c->ssl);
            char vbuf[256];
            if (mbedtls_x509_crt_verify_info(vbuf, sizeof(vbuf), "", flags) > 0) {
                ESP_LOGE(TAG, "DERP %s certificate not trusted: %s", derp_host, vbuf);
            }
            ESP_LOGE(TAG, "A self-hosted relay with a private CA needs derp_tls_verify: false");
        }
        goto fail_tls;
    }
    ml_cpu_heavy_end(tls_prio);

    int64_t t_derp_tls = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] DERP TLS handshake: %lld ms%s", (t_derp_tls - t_derp_tcp) / 1000,
             resume_tried ? " (session resumption offered)" : "");
    ESP_LOGI(TAG, "TLS connected to DERP");

    /* Save the negotiated session for the next connect. get_session deep-
     * copies the ticket, so drop the previous copy first. Done right after
     * the handshake: with TLS 1.2 the ticket is part of the handshake. */
    if (is_home) {
        ml_derp_free_saved_session(ml);
        mbedtls_ssl_session_init(&c->saved_session);
        if (mbedtls_ssl_get_session(&c->ssl, &c->saved_session) == 0) {
            c->have_saved_session = true;
            strlcpy(c->saved_session_name, derp_host, sizeof(c->saved_session_name));
        } else {
            mbedtls_ssl_session_free(&c->saved_session);
        }
    }

    /* HTTP Upgrade: GET /derp with Upgrade: DERP header */
    char upgrade_req[256];
    snprintf(upgrade_req, sizeof(upgrade_req),
             "GET /derp HTTP/1.1\r\n"
             "Host: %s\r\n"
             "Connection: Upgrade\r\n"
             "Upgrade: DERP\r\n"
             "\r\n",
             derp_host);

    ret = mbedtls_ssl_write(&c->ssl, (const uint8_t *)upgrade_req, strlen(upgrade_req));
    if (ret < 0) {
        ESP_LOGE(TAG, "Failed to send HTTP upgrade");
        goto fail_tls;
    }

    /* Read HTTP response byte-by-byte until \r\n\r\n to avoid over-reading
     * into the DERP binary frame stream (matching v1 approach) */
    {
        uint8_t resp_buf[512];
        int resp_len = 0;
        bool found_end = false;
        uint64_t http_start = ml_get_time_ms();

        while (resp_len < (int)sizeof(resp_buf) - 1) {
            if (ml_get_time_ms() - http_start > tmo_ms) {
                ESP_LOGE(TAG, "HTTP upgrade response timeout");
                goto fail_tls;
            }

            ret = mbedtls_ssl_read(&c->ssl, resp_buf + resp_len, 1);
            if (ret < 0) {
                if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
                    ret == MBEDTLS_ERR_SSL_TIMEOUT) {
                    vTaskDelay(pdMS_TO_TICKS(10));
                    continue;
                }
                ESP_LOGE(TAG, "HTTP upgrade read failed: -0x%04x", -ret);
                goto fail_tls;
            }
            if (ret == 0) {
                ESP_LOGE(TAG, "Connection closed during HTTP upgrade");
                goto fail_tls;
            }
            resp_len++;

            /* Check for \r\n\r\n */
            if (resp_len >= 4 &&
                resp_buf[resp_len - 4] == '\r' && resp_buf[resp_len - 3] == '\n' &&
                resp_buf[resp_len - 2] == '\r' && resp_buf[resp_len - 1] == '\n') {
                found_end = true;
                break;
            }
        }

        resp_buf[resp_len] = '\0';

        if (!found_end || strstr((char *)resp_buf, "101") == NULL) {
            ESP_LOGE(TAG, "DERP upgrade rejected: %.100s", resp_buf);
            goto fail_tls;
        }
        ESP_LOGI(TAG, "HTTP 101 Switching Protocols received");
    }

    /* Match v1 exactly: O_NONBLOCK + short SO_RCVTIMEO + SO_SNDTIMEO.
     * O_NONBLOCK ensures read()/write() never block indefinitely.
     * SO_RCVTIMEO provides 100ms polling rhythm for reads.
     * SO_SNDTIMEO prevents writes from blocking too long. */
    {
        int flags = ml_fcntl(sock, F_GETFL, 0);
        if (flags >= 0) {
            ml_fcntl(sock, F_SETFL, flags | O_NONBLOCK);
        }
        struct timeval io_tv = { .tv_sec = 0, .tv_usec = 100000 };  /* 100ms */
        ml_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &io_tv, sizeof(io_tv));
        ml_setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &io_tv, sizeof(io_tv));
        /* TCP_NODELAY — CRITICAL for a relay carrying many ~1.3KB packets.
         * Without it Nagle's algorithm holds partial segments until the prior
         * segment is ACKed, and Nagle×delayed-ACK stalls each packet ~40-200ms
         * → the classic small-packet throughput collapse (~0.1 Mbit). A phone
         * on the SAME DERP+exit-node gets 25 Mbit, and the canonical Tailscale
         * DERP client sets NODELAY — so the bottleneck was purely here. 2026-05-27 */
        int nodelay = 1;
        ml_setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    }

    /* ========================================================
     * DERP Handshake: ServerKey -> ClientInfo -> ServerInfo
     * ======================================================== */

    /* Step 1: Read ServerKey frame header using reliable read helper */
    uint8_t frame_type;
    uint32_t frame_len;
    esp_err_t err = derp_recv_frame_header(c, &frame_type, &frame_len, tmo_ms);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to read ServerKey frame header (err=%d)", err);
        goto fail_tls;
    }

    if (frame_type != DERP_FRAME_SERVER_KEY || frame_len < 40) {
        ESP_LOGE(TAG, "Expected ServerKey frame (0x01), got 0x%02x len=%lu",
                 frame_type, (unsigned long)frame_len);
        goto fail_tls;
    }

    /* Read and verify 8-byte magic */
    uint8_t magic[8];
    static const uint8_t DERP_MAGIC[8] = {0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91};
    if (derp_tls_read_all(c, magic, 8, tmo_ms) < 0) {
        ESP_LOGE(TAG, "Failed to read ServerKey magic");
        goto fail_tls;
    }

    if (memcmp(magic, DERP_MAGIC, 8) != 0) {
        ESP_LOGE(TAG, "Invalid DERP magic: %02x%02x%02x%02x%02x%02x%02x%02x",
                 magic[0], magic[1], magic[2], magic[3],
                 magic[4], magic[5], magic[6], magic[7]);
        goto fail_tls;
    }
    ESP_LOGI(TAG, "DERP magic verified");

    /* Read 32-byte server public key */
    uint8_t derp_server_key[32];
    if (derp_tls_read_all(c, derp_server_key, 32, tmo_ms) < 0) {
        ESP_LOGE(TAG, "Failed to read server key");
        goto fail_tls;
    }

    ESP_LOGI(TAG, "DERP server key received (first 8): %02x%02x%02x%02x%02x%02x%02x%02x",
             derp_server_key[0], derp_server_key[1], derp_server_key[2], derp_server_key[3],
             derp_server_key[4], derp_server_key[5], derp_server_key[6], derp_server_key[7]);

    /* Skip remaining bytes if frame_len > 40 */
    if (frame_len > 40) {
        uint8_t skip_buf[64];
        size_t remaining = frame_len - 40;
        while (remaining > 0) {
            size_t chunk = remaining > sizeof(skip_buf) ? sizeof(skip_buf) : remaining;
            if (derp_tls_read_all(c, skip_buf, chunk, tmo_ms) < 0) break;
            remaining -= chunk;
        }
    }

    /* Step 2: Send ClientInfo frame (type 0x02)
     * Payload: [our_nodekey(32)][nonce(24)][nacl_box(JSON)] */
    {
        const char *client_info_json = "{\"Version\":2,\"CanAckPings\":true,\"IsProber\":false}";
        size_t json_len = strlen(client_info_json);

        /* Generate random nonce */
        uint8_t nonce[NACL_BOX_NONCEBYTES];
        esp_fill_random(nonce, NACL_BOX_NONCEBYTES);

        /* Encrypt JSON with NaCl box: our WG private key -> DERP server public key */
        size_t ciphertext_len = json_len + NACL_BOX_MACBYTES;
        uint8_t *ciphertext = malloc(ciphertext_len);
        if (!ciphertext) {
            goto fail_tls;
        }

        if (nacl_box(ciphertext,
                     (const uint8_t *)client_info_json, json_len,
                     nonce,
                     derp_server_key,       /* recipient: DERP server */
                     ml->wg_private_key     /* sender: our WG node key */
                     ) != 0) {
            ESP_LOGE(TAG, "NaCl box encrypt failed");
            free(ciphertext);
            goto fail_tls;
        }

        /* Build ClientInfo frame payload: nodekey(32) + nonce(24) + ciphertext */
        size_t ci_payload_len = 32 + NACL_BOX_NONCEBYTES + ciphertext_len;
        uint8_t *ci_payload = malloc(ci_payload_len);
        if (!ci_payload) {
            free(ciphertext);
            goto fail_tls;
        }

        memcpy(ci_payload, ml->wg_public_key, 32);
        memcpy(ci_payload + 32, nonce, NACL_BOX_NONCEBYTES);
        memcpy(ci_payload + 32 + NACL_BOX_NONCEBYTES, ciphertext, ciphertext_len);
        free(ciphertext);

        ESP_LOGI(TAG, "DERP ClientInfo node_key=%02x%02x%02x%02x%02x%02x%02x%02x",
                 ml->wg_public_key[0], ml->wg_public_key[1],
                 ml->wg_public_key[2], ml->wg_public_key[3],
                 ml->wg_public_key[4], ml->wg_public_key[5],
                 ml->wg_public_key[6], ml->wg_public_key[7]);

        /* Send ClientInfo frame */
        if (derp_write_frame(c, DERP_FRAME_CLIENT_INFO, ci_payload, ci_payload_len) < 0) {
            ESP_LOGE(TAG, "Failed to send ClientInfo");
            free(ci_payload);
            goto fail_tls;
        }
        free(ci_payload);

        ESP_LOGI(TAG, "ClientInfo sent");
    }

    /* Step 3: Read ServerInfo frame (type 0x03) */
    {
        uint8_t si_type;
        uint32_t si_len;
        err = derp_recv_frame_header(c, &si_type, &si_len, tmo_ms);
        if (err == ESP_OK && si_type == DERP_FRAME_SERVER_INFO && si_len > 0) {
            /* Read and discard ServerInfo payload */
            uint8_t *si_buf = malloc(si_len);
            if (si_buf) {
                derp_tls_read_all(c, si_buf, si_len, tmo_ms);
                free(si_buf);
            }
            ESP_LOGI(TAG, "ServerInfo received (discarded)");
        } else if (err != ESP_OK) {
            ESP_LOGW(TAG, "No ServerInfo frame (continuing anyway)");
        }
    }

    /* Send NotePreferred (type 0x07): only home is our preferred DERP
     * (magicsock: NotePreferred(regionID == myDerp)). */
    {
        uint8_t preferred = is_home ? 0x01 : 0x00;
        derp_write_frame(c, DERP_FRAME_NOTE_PREFERRED, &preferred, 1);
    }

    /* Switch socket to short timeout for data phase.
     * Long timeout was needed for TLS handshake, but polling must be fast.
     * 2026-05-27: 200ms was starving the TX side — this single I/O task drains
     * the TX queue only at the TOP of each loop, then blocks here in ssl_read
     * for up to the timeout. At 200ms that capped TX servicing to ~5 Hz × 8
     * packets = ~40 pps, collapsing exit-node-over-DERP throughput under load.
     * 20ms lets the loop service TX ~10× more often (canonical Tailscale uses
     * concurrent read/write goroutines; this is the single-task approximation). */
    {
        struct timeval tv = { .tv_sec = 0, .tv_usec = 20000 };  /* 20ms */
        ml_setsockopt(c->sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        mbedtls_ssl_conf_read_timeout(&c->ssl_conf, 20);
    }

    c->connected = true;
    c->last_recv_ms = ml_get_time_ms();
    if (is_home) xEventGroupSetBits(ml->events, ML_EVT_DERP_CONNECTED);

    int64_t t_derp_done = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] DERP total: %lld ms (DNS=%lld, TCP=%lld, TLS=%lld, proto=%lld)",
             (t_derp_done - t_derp_start) / 1000,
             (t_derp_dns - t_derp_start) / 1000,
             (t_derp_tcp - t_derp_dns) / 1000,
             (t_derp_tls - t_derp_tcp) / 1000,
             (t_derp_done - t_derp_tls) / 1000);
    ESP_LOGI(TAG, "DERP handshake complete, connected");
    return ESP_OK;

fail_tls:
    /* Every failure after mbedtls init lands here (#33). Closing only the
     * socket used to leak the full TLS state (~17 KB per attempt via
     * mbedtls_ssl_setup) — enough failed retries exhausted the heap and
     * every later handshake died instantly with SSL_BAD_INPUT_DATA, which
     * would have defeated the endless-retry recovery entirely. */
    mbedtls_ssl_free(&c->ssl);
    mbedtls_ssl_config_free(&c->ssl_conf);
    ml_close_sock(sock);
    c->sockfd = -1;
    return ESP_FAIL;
}

void ml_derp_disconnect(microlink_t *ml) {
    ml->derp.connected = false;
    xEventGroupClearBits(ml->events, ML_EVT_DERP_CONNECTED);

    if (ml->derp.sockfd >= 0) {
        mbedtls_ssl_close_notify(&ml->derp.ssl);
        mbedtls_ssl_free(&ml->derp.ssl);
        mbedtls_ssl_config_free(&ml->derp.ssl_conf);
        ml_close_sock(ml->derp.sockfd);
        ml->derp.sockfd = -1;
    }

    /* Extra connections go with home: routes and peer regions are rebuilt
     * from what arrives on the new connection. */
    for (int i = 0; i < ml->derp_extra_n; i++) {
        if (ml->derp_extra[i].sockfd >= 0) derp_extra_close(ml, i + 1, "home disconnect");
    }
    route_clear(ml, NULL, -1);

    /* Drain TX queue */
    ml_derp_tx_item_t item;
    /* The queue may not exist: microlink_init() calls microlink_destroy() when
     * creating the queues fails (out of memory), and reading a NULL queue
     * asserts in xQueueReceive - the device rebooted instead of reporting a
     * failed start. */
    while (ml->derp_tx_queue && xQueueReceive(ml->derp_tx_queue, &item, 0) == pdTRUE) {
        free(item.data);
    }

    ESP_LOGI(TAG, "DERP disconnected");
}
