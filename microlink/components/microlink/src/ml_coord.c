/**
 * @file ml_coord.c
 * @brief Coordination Task - Control Plane Client
 *
 * Owns ALL Noise protocol state (keys, nonces) exclusively.
 * Handles registration, MapResponse parsing, endpoint updates.
 * Runs as a state machine on Core 1.
 *
 * Protocol flow:
 *   1. DNS resolve controlplane.tailscale.com
 *   2. TCP connect to port 80 (NOT TLS - Noise provides encryption)
 *   3. HTTP/1.1 Upgrade with Noise msg1 in X-Tailscale-Handshake header
 *   4. Read Noise msg2 from upgrade response body
 *   5. Derive transport keys, send H2 preface (encrypted via Noise)
 *   6. Send RegisterRequest (Noise-encrypted H2 HEADERS+DATA)
 *   7. Parse RegisterResponse
 *   8. Send MapRequest, parse MapResponse (peers)
 *   9. Long-poll for updates
 *
 * Reference: tailscale/control/controlclient/auto.go
 *            tailscale/control/controlclient/direct.go
 */

#include <ctype.h>
#include "microlink_internal.h"
#include "ml_json_slices.h"
#include "ml_x25519.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "esp_netif.h"
#include "cJSON.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include "lwip/netif.h"
#include "mbedtls/base64.h"
#include "esp_tls.h"
#include "esp_crt_bundle.h"
#include <string.h>
#include <errno.h>

static const char *TAG = "ml_coord";

/* A failed control-plane buffer allocation used to be silent: ml_psram_malloc()
 * returns NULL, the caller returns -1 and the state machine only logs
 * "MapRequest failed, will retry" - indistinguishable from a network failure,
 * except that it fires within a millisecond of the send. Real case (#45): a
 * 2 MB-PSRAM board sharing PSRAM with an audio pipeline could never fit the
 * two 512 KB MapResponse buffers and looped on that message forever. Say what
 * was asked for and what is actually free, and name the knob.
 * Kept under ~200 characters: ESPHome truncates log lines from non-main
 * tasks at 255 characters (task_log_buffer MAX_TEXT_SIZE), and this one is
 * logged from the coord task. */
/* A receive buffer could not be allocated and the control session has to be
 * dropped because of it. Set and read on the coord task only; COORD_RECONNECTING
 * turns it into ml->ctrl_nomem_streak (#90). */
static bool s_alloc_failed;

static void log_alloc_failure(const char *what, size_t size)
{
    s_alloc_failed = true;   /* every caller gives the session up */
    if (heap_caps_get_total_size(MALLOC_CAP_SPIRAM) == 0) {
        /* No PSRAM: there is no buffer size to lower and no PSRAM to free. */
        ESP_LOGE(TAG, "%s: cannot allocate %u KB - internal free %u KB (largest block %u KB). "
                      "No PSRAM: the tailnet map does not fit the free internal RAM right now",
                 what, (unsigned)((size + 1023) / 1024),
                 (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024),
                 (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL) / 1024));
        return;
    }
    ESP_LOGE(TAG, "%s: cannot allocate %u KB - PSRAM free %u KB (largest %u KB), "
                  "internal free %u KB (largest %u KB). Lower netmap_buffer_kb "
                  "(Kconfig: ML_H2/JSON_BUFFER_SIZE_KB) or free PSRAM",
             what, (unsigned)((size + 1023) / 1024),
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024),
             (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM) / 1024),
             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024),
             (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL) / 1024));
}

/* #48: no-PSRAM ("small RAM") mode. On a board with PSRAM every control-plane
 * buffer keeps its fixed, Kconfig-sized allocation exactly as before. On a
 * chip without PSRAM those sizes do not exist in internal RAM (an ESP32-C3
 * has ~50 KB free at the first netmap fetch), so the receive buffers are sized
 * from what actually arrives instead. The ideas - decrypt straight into the
 * accumulator, compact the HTTP/2 DATA in place, size buffers from the wire -
 * follow the reference patch gbertsch shared in #48. */
static bool ml_small_ram(void)
{
    static int8_t cached = -1;
    if (cached < 0) cached = (heap_caps_get_total_size(MALLOC_CAP_SPIRAM) == 0) ? 1 : 0;
    return cached == 1;
}

/* No PSRAM: the first tailnet map of an instance needs one block as large as
 * the map (33 KB for 16 peers). On the first boot the heap is fresh and has
 * it. After a VPN restart the same heap is free in total, but the tasks and
 * peers of the new instance land in the holes the old one left, and by the
 * time the map arrives the largest block can be half that: the fetch fails
 * until the reconnect ladder gives up and reboots the device (seen on an
 * ESP32-C3, about one restart in ten). So the size of the last map is
 * remembered across instances, and a new instance takes the buffer first,
 * before anything else is allocated. */
/* Written by the coord task, read by whoever creates the next instance - by
 * then the coord task of this one has exited. */
static size_t s_map_need = 0;
#define ML_MAP_RESERVE_MARGIN 1024         /* a map that grew a little still fits */
#define ML_MAP_RESERVE_MAX    (48 * 1024)  /* larger maps do not fit without PSRAM anyway */

void ml_coord_reserve_map_buffer(microlink_t *ml)
{
    if (!ml_small_ram() || s_map_need == 0 || ml->map_reserve) return;
    size_t cap = s_map_need + ML_MAP_RESERVE_MARGIN;
    ml->map_reserve = malloc(cap);
    if (!ml->map_reserve) {
        /* The allocator serves a request only from the size class above it, so
         * a free block a little larger than the map can be refused. Take the
         * largest block it does hand out, then grow it in place into the rest
         * of that block - what the receive path does when it grows frame by
         * frame. */
        size_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT);
        uint8_t *p = largest >= s_map_need / 2 ? malloc(largest) : NULL;
        if (p) {
            uint8_t *q = realloc(p, cap);
            if (!q) { cap = s_map_need; q = realloc(p, cap); }
            if (q) {
                p = q;
            } else {
                /* Too small to hold the map: it would only take memory from
                 * what this instance is about to allocate. */
                free(p);
                p = NULL;
            }
        }
        ml->map_reserve = p;
    }
    ml->map_reserve_cap = ml->map_reserve ? cap : 0;
    if (ml->map_reserve) {
        ESP_LOGI(TAG, "Reserved %u bytes for the tailnet map (last one: %u)", (unsigned)cap, (unsigned)s_map_need);
    } else {
        ESP_LOGW(TAG, "Could not reserve %u bytes for the tailnet map (largest block %u)",
                 (unsigned)cap, (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT));
    }
}

/* noise_recv_into(): the 3-byte Noise header was consumed but the frame was
 * not (no room / no memory). The byte stream is no longer aligned, so the
 * session must be closed - this must never be mistaken for "no data yet". */
#define ML_NOISE_RECV_DESYNC  (-2)

/* realloc that keeps a buffer in PSRAM when there is any, default heap otherwise. */
static void *ml_realloc_prefer_psram(void *ptr, size_t size)
{
    return heap_caps_realloc_prefer(ptr, size, 2, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT, MALLOC_CAP_DEFAULT);
}

/* Pin a freshly-created BSD socket to the upstream (STA) netif via
 * SO_BINDTODEVICE (lwIP -> tcp_bind_netif), so the ESP's OWN control-plane /
 * DERP TCP always egresses the physical uplink and is immune to the
 * exit-node netif_default flip (which would otherwise blackhole these
 * self-origin sessions: coord_recv errno 113 EHOSTUNREACH, DERP TLS write
 * -0x004e MBEDTLS_ERR_NET_SEND_FAILED). Mirrors tailscale Go's bindToDevice
 * for the control + DERP dialers, and the existing WG-UDP udp_bind_netif pin.
 * No-op when no upstream is pinned (exit-node off -> netif_default == STA
 * already). A bind error is non-fatal: it just leaves the prior routing. */
void ml_bind_sock_to_upstream(microlink_t *ml, int fd)
{
    if (!ml || fd < 0 || !ml->upstream_netif) return;
    struct netif *up = (struct netif *)ml->upstream_netif;
    if (!netif_is_up(up) || !netif_is_link_up(up)) return;
    struct ifreq ifr = {0};
    netif_index_to_name(netif_get_index(up), ifr.ifr_name);
    if (ml_setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, &ifr, sizeof(ifr)) == 0) {
        ESP_LOGI(TAG, "self-origin sock %d pinned to upstream %s", fd, ifr.ifr_name);
    } else {
        ESP_LOGW(TAG, "SO_BINDTODEVICE(%s) on sock %d failed: errno %d",
                 ifr.ifr_name, fd, errno);
    }
}

/* Effective control plane host: NVS override or compiled default */
#define CTRL_HOST(ml) ((ml)->ctrl_host[0] ? (ml)->ctrl_host : ML_CTRL_HOST)

/* Value for HTTP "Host:" / HTTP/2 ":authority" headers: the parsed bare host
 * (plus ":port" iff non-default), filled by do_tcp_connect. Falls back to the
 * compiled default before the first connect. Never the raw ctrl_host URL —
 * that may still carry a scheme prefix ("https://...") which is invalid in a
 * Host header. */
#define CTRL_HOST_HDR(ml) ((ml)->ctrl_host_hdr[0] ? (ml)->ctrl_host_hdr : ML_CTRL_HOST)

/* Build a JSON string array from ml->advertise_routes (newline-separated
 * CIDR list, e.g. "192.168.4.0/24\n192.168.1.0/24"). Empty / NULL input
 * yields an empty array, which the caller may choose to omit from the
 * Hostinfo object so the wire format matches stock tailscaled.
 * Whitespace and blank lines are trimmed. Caller takes ownership. */
static cJSON *build_routable_ips_array(const char *routes)
{
    cJSON *arr = cJSON_CreateArray();
    if (!arr || !routes) return arr;
    /* strtok_r needs a writable copy. */
    char buf[256];
    strncpy(buf, routes, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\r\n", &saveptr); line;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        while (*line == ' ' || *line == '\t') line++;
        char *end = line + strlen(line);
        while (end > line && (end[-1] == ' ' || end[-1] == '\t')) end--;
        *end = '\0';
        if (*line) cJSON_AddItemToArray(arr, cJSON_CreateString(line));
    }
    return arr;
}

/* NodeKeyChallenge from EarlyNoise (stored between handshake and register) */
static uint8_t s_node_key_challenge[32] = {0};
static bool s_has_node_key_challenge = false;

/* Coordination state machine */
typedef enum {
    COORD_IDLE,
    COORD_STUN_PROBE,
    COORD_DNS_RESOLVE,
    COORD_TCP_CONNECT,
    COORD_NOISE_HANDSHAKE,
    COORD_H2_PREFACE,
    COORD_REGISTER,
    COORD_FETCH_PEERS,
    COORD_LONG_POLL,
    COORD_RECONNECTING,
} coord_state_t;

/* ============================================================================
 * Helper: hex encoding for keys
 * ========================================================================== */

static void bytes_to_hex(const uint8_t *bytes, size_t len, char *hex) {
    static const char hextab[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        hex[i * 2] = hextab[bytes[i] >> 4];
        hex[i * 2 + 1] = hextab[bytes[i] & 0x0F];
    }
    hex[len * 2] = '\0';
}

static void self_node_expiry(microlink_t *ml, cJSON *resp, cJSON *node);
static void check_key_expired(microlink_t *ml, bool expired_flag);

static int hex_nybble(char c);   /* defined with the key-rotation helpers below */

/* Decode exactly one 32-byte key from 64 hex chars. Returns 32, or -1 with the
 * destination untouched: a short or malformed key used to leave a half-decoded
 * buffer behind (sscanf stopped early), which then went into peer comparisons.
 * Ported from the Csontikka/microlink fork (9e07d8f). */
static int hex_to_bytes(const char *hex, uint8_t *bytes, size_t length) {
    if (!hex || !bytes || length != 32 || strlen(hex) != 64) return -1;
    uint8_t decoded[32];
    for (size_t i = 0; i < 32; ++i) {
        int hi = hex_nybble(hex[i * 2]);
        int lo = hex_nybble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        decoded[i] = (uint8_t)((hi << 4) | lo);
    }
    memcpy(bytes, decoded, sizeof(decoded));
    return 32;
}

/* ============================================================================
 * Control-plane URL parsing + Noise server key fetch (Headscale / custom)
 *
 * Custom control planes (Headscale / Ionscale / dev coordinators) are set via
 * login_server as "host", "host:port", "http://host[:port]" or
 * "https://host[:port]".  The Tailscale SaaS default needs neither parsing
 * (bare compiled-in host, port 80) nor a key fetch (hardcoded server key).
 * ========================================================================== */

/* Parse "[http[s]://]host[:port]" into bare host and decimal port string.
 * Default port is "80" for http:// / bare hosts and "443" for https://.
 * If use_tls_out is non-NULL it is set to true iff the scheme is https://.
 * Returns 0 on success, -1 on error. */
static int parse_host_port(const char *in,
                           char *host_out, size_t host_sz,
                           char *port_out, size_t port_sz,
                           bool *use_tls_out) {
    if (!in || !host_out || !port_out || host_sz == 0 || port_sz == 0) return -1;

    /* Reset the TLS flag up front so the outcome never depends on the
     * caller's prior state (a stale true from an earlier https:// parse). */
    if (use_tls_out) *use_tls_out = false;

    const char *p = in;
    const char *default_port = "80";

    /* Strip scheme */
    if (strncasecmp(p, "http://", 7) == 0) {
        p += 7;
    } else if (strncasecmp(p, "https://", 8) == 0) {
        if (use_tls_out) *use_tls_out = true;
        p += 8;
        /* Default port for https is 443; explicit ":port" in the URL overrides. */
        default_port = "443";
    }

    /* Find ':' for port separator, stop at '/' (path) or end */
    const char *colon = NULL;
    const char *slash = NULL;
    for (const char *q = p; *q; q++) {
        if (*q == ':' && !colon) colon = q;
        if (*q == '/') { slash = q; break; }
    }

    const char *host_end = slash ? slash : (p + strlen(p));
    if (colon && colon < host_end) host_end = colon;

    size_t host_len = (size_t)(host_end - p);
    if (host_len == 0 || host_len >= host_sz) {
        ESP_LOGE(TAG, "parse_host_port: host too long or empty in '%s'", in);
        return -1;
    }
    memcpy(host_out, p, host_len);
    host_out[host_len] = '\0';

    /* Port */
    if (colon && colon < (slash ? slash : (p + strlen(p)))) {
        const char *port_start = colon + 1;
        const char *port_end = slash ? slash : (port_start + strlen(port_start));
        size_t port_len = (size_t)(port_end - port_start);
        if (port_len == 0 || port_len >= port_sz) {
            ESP_LOGE(TAG, "parse_host_port: port too long or empty in '%s'", in);
            return -1;
        }
        memcpy(port_out, port_start, port_len);
        port_out[port_len] = '\0';
        /* Validate digits */
        for (size_t i = 0; i < port_len; i++) {
            if (port_out[i] < '0' || port_out[i] > '9') {
                ESP_LOGE(TAG, "parse_host_port: non-numeric port in '%s'", in);
                return -1;
            }
        }
    } else {
        strncpy(port_out, default_port, port_sz - 1);
        port_out[port_sz - 1] = '\0';
    }
    return 0;
}

/* Decode one hex char; returns 0-15 or -1. */
static int hex_nybble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

/* Hex-decode exactly 64 chars into 32 bytes. Returns 0 on success. */
static int hex_to_bytes32(const char *hex, uint8_t out[32]) {
    for (int i = 0; i < 32; i++) {
        int hi = hex_nybble(hex[i * 2]);
        int lo = hex_nybble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/* Parse the /key?v=<ML_CTRL_PROTOCOL_VER> HTTP response (already NUL-terminated).
 * Skips HTTP headers, handles chunked transfer encoding, decodes the JSON
 * "publicKey":"mkey:<64 hex>" field, and hex-decodes the 32-byte Noise pubkey
 * into pubkey_out.  Returns 0 on success, -1 on parse/decode error. */
static int parse_pubkey_response(const char *resp, uint8_t pubkey_out[32]) {
    /* Find header/body boundary */
    const char *body = strstr(resp, "\r\n\r\n");
    if (!body) {
        ESP_LOGE(TAG, "fetch_server_pubkey: no header terminator in response");
        return -1;
    }
    body += 4;

    /* Handle chunked transfer encoding: skip the first hex length line. */
    if (strstr(resp, "Transfer-Encoding: chunked") ||
        strstr(resp, "transfer-encoding: chunked") ||
        strstr(resp, "TRANSFER-ENCODING: CHUNKED")) {
        const char *chunk_end = strstr(body, "\r\n");
        if (!chunk_end) {
            ESP_LOGE(TAG, "fetch_server_pubkey: chunked body malformed");
            return -1;
        }
        body = chunk_end + 2;
    }

    /* Parse JSON: {"legacyPublicKey":"mkey:...","publicKey":"mkey:<64 hex>"} */
    cJSON *root = cJSON_Parse(body);
    if (!root) {
        ESP_LOGE(TAG, "fetch_server_pubkey: JSON parse failed; body='%s'", body);
        return -1;
    }
    cJSON *pk = cJSON_GetObjectItem(root, "publicKey");
    if (!cJSON_IsString(pk) || !pk->valuestring) {
        ESP_LOGE(TAG, "fetch_server_pubkey: no publicKey field in JSON");
        cJSON_Delete(root);
        return -1;
    }
    const char *s = pk->valuestring;
    /* Strip "mkey:" prefix if present */
    if (strncmp(s, "mkey:", 5) == 0) s += 5;
    if (strlen(s) != 64) {
        ESP_LOGE(TAG, "fetch_server_pubkey: publicKey wrong length (%d, want 64)", (int)strlen(s));
        cJSON_Delete(root);
        return -1;
    }
    if (hex_to_bytes32(s, pubkey_out) != 0) {
        ESP_LOGE(TAG, "fetch_server_pubkey: hex decode failed");
        cJSON_Delete(root);
        return -1;
    }
    cJSON_Delete(root);
    return 0;
}

/* Open a short-lived connection to host:port (plain TCP or TLS per
 * ml->use_tls), GET /key?v=<ML_CTRL_PROTOCOL_VER>, parse the JSON body, extract publicKey,
 * hex-decode into ml->ctrl_noise_pubkey.  Returns 0 on success, -1 on any
 * failure.  Closes its own socket / destroys its own transient TLS handle. */
static int fetch_server_pubkey(microlink_t *ml, const char *host, const char *port) {
    /* ------------------------------------------------------------------ */
    /* TLS branch: use esp_tls for a short-lived, transient connection.    */
    /* The handle is local — never stored in ml.                           */
    /* ------------------------------------------------------------------ */
    if (ml->use_tls) {
        ESP_LOGI(TAG, "Fetching Noise server pubkey from https://%s:%s/key?v=%d", host, port,
                 ML_CTRL_PROTOCOL_VER);

        const esp_tls_cfg_t cfg = {
            .crt_bundle_attach = esp_crt_bundle_attach,
            .timeout_ms        = 10000,
            .non_block         = false,
        };
        esp_tls_t *tls = esp_tls_init();
        if (!tls) {
            ESP_LOGE(TAG, "fetch_server_pubkey: esp_tls_init failed");
            return -1;
        }
        int port_i = atoi(port);
        int rc_tls = esp_tls_conn_new_sync(host, (int)strlen(host), port_i, &cfg, tls);
        if (rc_tls != 1) {
            ESP_LOGE(TAG, "fetch_server_pubkey: TLS handshake failed (rc=%d)", rc_tls);
            esp_tls_conn_destroy(tls);
            return -1;
        }

        /* Build the HTTP GET request; use ctrl_host_hdr for the Host header
         * (matches what the coord connection uses), falling back to host. */
        const char *host_hdr = (ml->ctrl_host_hdr[0]) ? ml->ctrl_host_hdr : host;
        char req[256];
        /* The capability version on /key must be the same one every other
         * request carries (ML_CTRL_PROTOCOL_VER) -- tailscaled sends its
         * CurrentCapabilityVersion here too. It was a hardcoded 88 (Tailscale
         * 1.62) while the MapRequest already said 131; Headscale >= 0.29
         * drops the minimum supported version above 88 and answers
         * "unsupported client version" (HTTP 400), so registration died at
         * the very first step. SaaS accepted both. */
        int req_len = snprintf(req, sizeof(req),
            "GET /key?v=%d HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: microlink\r\n"
            "Connection: close\r\n"
            "\r\n",
            ML_CTRL_PROTOCOL_VER, host_hdr);
        if (req_len <= 0 || req_len >= (int)sizeof(req)) {
            ESP_LOGE(TAG, "fetch_server_pubkey: request snprintf overflow");
            esp_tls_conn_destroy(tls);
            return -1;
        }

        if ((ssize_t)esp_tls_conn_write(tls, req, req_len) != (ssize_t)req_len) {
            ESP_LOGE(TAG, "fetch_server_pubkey: TLS write failed");
            esp_tls_conn_destroy(tls);
            return -1;
        }

        /* Drain the full response (server closes after body). */
        char resp[2048];
        int total = 0;
        while (total < (int)sizeof(resp) - 1) {
            ssize_t n = esp_tls_conn_read(tls, (unsigned char *)resp + total,
                                          sizeof(resp) - 1 - total);
            if (n <= 0) break;
            total += (int)n;
        }
        esp_tls_conn_destroy(tls);

        if (total <= 0) {
            ESP_LOGE(TAG, "fetch_server_pubkey: empty TLS response");
            return -1;
        }
        resp[total] = '\0';

        if (parse_pubkey_response(resp, ml->ctrl_noise_pubkey) != 0) {
            return -1;
        }
        ml->ctrl_noise_pubkey_valid = true;
        ESP_LOGI(TAG, "Fetched Noise server pubkey (TLS): %02x%02x%02x%02x...%02x%02x",
                 ml->ctrl_noise_pubkey[0], ml->ctrl_noise_pubkey[1],
                 ml->ctrl_noise_pubkey[2], ml->ctrl_noise_pubkey[3],
                 ml->ctrl_noise_pubkey[30], ml->ctrl_noise_pubkey[31]);
        return 0;
    }

    /* ------------------------------------------------------------------ */
    /* Plain-HTTP branch.                                                  */
    /* ------------------------------------------------------------------ */
    int sock = -1;
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res = NULL;
    int rc = -1;

    ESP_LOGI(TAG, "Fetching Noise server pubkey from http://%s:%s/key?v=%d", host, port,
             ML_CTRL_PROTOCOL_VER);

    if (ml_getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        ESP_LOGE(TAG, "fetch_server_pubkey: DNS resolve failed for %s", host);
        goto out;
    }

    sock = ml_socket(res->ai_family, SOCK_STREAM, IPPROTO_TCP);
    if (sock < 0) {
        ESP_LOGE(TAG, "fetch_server_pubkey: socket() failed");
        goto out;
    }

    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    ml_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ml_setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    /* Keep the key fetch off the exit-node tunnel, like the coord socket. */
    ml_bind_sock_to_upstream(ml, sock);

    if (ml_connect(sock, res->ai_addr, res->ai_addrlen) < 0) {
        ESP_LOGE(TAG, "fetch_server_pubkey: connect() failed: errno=%d", errno);
        goto out;
    }

    char req[256];
    int req_len = snprintf(req, sizeof(req),
        "GET /key?v=%d HTTP/1.1\r\n"
        "Host: %s\r\n"
        "User-Agent: microlink\r\n"
        "Connection: close\r\n"
        "\r\n",
        ML_CTRL_PROTOCOL_VER, (ml->ctrl_host_hdr[0]) ? ml->ctrl_host_hdr : host);
    if (req_len <= 0 || req_len >= (int)sizeof(req)) goto out;

    if (ml_send(sock, (uint8_t *)req, req_len, 0) != req_len) {
        ESP_LOGE(TAG, "fetch_server_pubkey: send failed");
        goto out;
    }

    /* Read full response (headers + body).  Response is small (~200 bytes). */
    char resp[2048];
    int total = 0;
    while (total < (int)sizeof(resp) - 1) {
        int n = ml_recv(sock, (uint8_t *)resp + total, sizeof(resp) - 1 - total, 0);
        if (n <= 0) break;
        total += n;
    }
    if (total <= 0) {
        ESP_LOGE(TAG, "fetch_server_pubkey: empty HTTP response");
        goto out;
    }
    resp[total] = '\0';

    if (parse_pubkey_response(resp, ml->ctrl_noise_pubkey) != 0) {
        goto out;
    }
    ml->ctrl_noise_pubkey_valid = true;
    ESP_LOGI(TAG, "Fetched Noise server pubkey: %02x%02x%02x%02x...%02x%02x",
             ml->ctrl_noise_pubkey[0], ml->ctrl_noise_pubkey[1],
             ml->ctrl_noise_pubkey[2], ml->ctrl_noise_pubkey[3],
             ml->ctrl_noise_pubkey[30], ml->ctrl_noise_pubkey[31]);
    rc = 0;

out:
    if (sock >= 0) ml_close_sock(sock);
    if (res) ml_freeaddrinfo(res);
    return rc;
}

/* ============================================================================
 * TLS-aware connection helpers for the coord connection
 *
 * When login_server is https:// the coord connection lives inside an esp_tls
 * handle (ml->coord_tls) and ml->coord_sock is -1; otherwise it is the plain
 * BSD socket ml->coord_sock. These four helpers are the single dispatch
 * point so the rest of this file never needs to branch on ml->use_tls.
 * ========================================================================== */

/* TLS-aware send: dispatches to esp_tls when ml->use_tls is set, else to
 * the raw socket via ml_send. Returns bytes written on success, -1 on
 * error. Mirrors ml_send's contract (including errno) so callers don't
 * need to know which transport is underneath. */
static int ml_conn_write(microlink_t *ml, const uint8_t *buf, size_t len) {
    if (ml->use_tls) {
        ssize_t n = esp_tls_conn_write(ml->coord_tls, buf, len);
        if (n == ESP_TLS_ERR_SSL_WANT_READ || n == ESP_TLS_ERR_SSL_WANT_WRITE) {
            /* Transient: retryable exactly like a plain-socket send timeout. */
            errno = EWOULDBLOCK;
            return -1;
        }
        if (n < 0) {
            ESP_LOGE(TAG, "ml_conn_write: esp_tls_conn_write failed: %d", (int)n);
            errno = EIO;
            return -1;
        }
        return (int)n;
    }
    return ml_send(ml->coord_sock, buf, len, 0);
}

/* TLS-aware recv: mirror of ml_conn_write. Returns bytes read, 0 on orderly
 * close, -1 on error with errno set. esp_tls reports both "no data yet"
 * (WANT_READ/WANT_WRITE — e.g. an SO_RCVTIMEO timeout on the underlying fd
 * surfaces as WANT_READ) and hard errors as negative returns WITHOUT setting
 * errno, but our callers (coord_recv, noise_recv) key their EAGAIN retry
 * loops off errno — so map the transient cases to EWOULDBLOCK and hard
 * failures to EIO to keep those retry loops deterministic under TLS. */
static int ml_conn_read(microlink_t *ml, uint8_t *buf, size_t len) {
    if (ml->use_tls) {
        ssize_t n = esp_tls_conn_read(ml->coord_tls, buf, len);
        if (n == ESP_TLS_ERR_SSL_WANT_READ || n == ESP_TLS_ERR_SSL_WANT_WRITE) {
            errno = EWOULDBLOCK;
            return -1;
        }
        if (n < 0) {
            errno = EIO;
            return -1;
        }
        return (int)n;
    }
    return ml_recv(ml->coord_sock, buf, len, 0);
}

/* Return the underlying socket fd suitable for setsockopt / FD_SET / select.
 * When use_tls is set, this is the fd esp_tls is sitting on top of; otherwise
 * it's ml->coord_sock directly. Returns -1 if no fd is currently available
 * (e.g. TLS context torn down). Callers must check for -1 before FD_SET. */
static int ml_conn_sockfd(microlink_t *ml) {
    if (ml->use_tls) {
        int fd = -1;
        if (ml->coord_tls && esp_tls_get_conn_sockfd(ml->coord_tls, &fd) == ESP_OK) {
            return fd;
        }
        return -1;
    }
    return ml->coord_sock;
}

/* Tear down the coordinator connection.  Destroys the TLS handle if one is
 * active, closes the raw socket otherwise.  Idempotent: safe to call when
 * neither is currently held.  After this function returns, ml->coord_tls
 * is NULL and ml->coord_sock is -1. */
static void ml_conn_close(microlink_t *ml) {
    if (ml->coord_tls) {
        esp_tls_conn_destroy(ml->coord_tls);
        ml->coord_tls = NULL;
    }
    if (ml->coord_sock >= 0) {
        ml_close_sock(ml->coord_sock);
        ml->coord_sock = -1;
    }

    /* Drop any partially-received HTTP/2 frame and any partially-assembled
     * map message. These belong to the session that just ended; carrying them
     * into the next one prepends stale bytes to its FIRST framed message -
     * which is the initial full netmap, the most valuable message on the
     * stream. It would be lost to the length-prefix guard. */
    ml->h2_acc_len = 0;
    ml->lp_acc_len = 0;
    ml->lp_skip = 0;
    if (ml_small_ram()) {
        /* #48: without PSRAM these blocks are exactly what the next netmap
         * fetch needs room for - do not hold them across the reconnect. */
        free(ml->h2_acc); ml->h2_acc = NULL; ml->h2_acc_cap = 0;
        free(ml->lp_acc); ml->lp_acc = NULL; ml->lp_acc_cap = 0;
    }
}

/* ============================================================================
 * TCP I/O helpers for coord socket (owned exclusively by this task)
 * ========================================================================== */

static int coord_send(microlink_t *ml, const uint8_t *data, size_t len) {
    /* Set send timeout to prevent indefinite blocking (v1 uses MSG_DONTWAIT) */
    struct timeval snd_tv = { .tv_sec = 5, .tv_usec = 0 };
    ml_setsockopt(ml_conn_sockfd(ml), SOL_SOCKET, SO_SNDTIMEO, &snd_tv, sizeof(snd_tv));

    size_t sent = 0;
    while (sent < len) {
        int n = ml_conn_write(ml, data + sent, len - sent);
        if (n <= 0) {
            ESP_LOGE(TAG, "coord_send failed: sent=%d/%d n=%d errno=%d",
                     (int)sent, (int)len, n, errno);
            return -1;
        }
        sent += n;
    }
    return 0;
}

/* A read that stalls after part of a frame has been consumed is given this
 * long by the clock. The receive timeout on the socket is 60 s on the long
 * poll (2 s during the handshake), so a retry counter measured wall time in
 * multiples of that: the old 300 retries were hours, with the coord task
 * (and the 120 s stream watchdog it drives) stuck in here the whole time.
 * Ported from the Csontikka/microlink fork (ee47277). */
#define ML_COORD_PARTIAL_READ_MS 5000

static int coord_recv(microlink_t *ml, uint8_t *buf, size_t len) {
    size_t recvd = 0;
    int64_t partial_since_us = 0;
    while (recvd < len) {
        int n = ml_conn_read(ml, buf + recvd, len - recvd);
        if (n == 0) {
            /* Orderly close by the server. recv() leaves errno alone here, so
             * a stale EAGAIN from an earlier timeout read as "no data yet" and
             * the long-poll kept polling a dead socket until the stream
             * watchdog gave up (Csontikka/microlink eb63b97). */
            ESP_LOGW(TAG, "coord_recv: connection closed by the server (recvd %d/%d)", (int)recvd, (int)len);
            errno = ENOTCONN;
            return -1;
        }
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (recvd == 0) {
                    /* No data consumed yet — timeout is fine, caller can retry */
                    return -1;
                }
                /* Partial data consumed — we MUST finish this read or the
                 * Noise frame stream will be misaligned. Retry briefly; then
                 * give up with an errno the callers treat as a transport
                 * error. EAGAIN here used to read as "no data yet", and the
                 * long poll kept polling a stream it could no longer parse. */
                int64_t now_us = esp_timer_get_time();
                if (partial_since_us == 0) partial_since_us = now_us;
                if (now_us - partial_since_us >= (int64_t)ML_COORD_PARTIAL_READ_MS * 1000) {
                    ESP_LOGE(TAG, "coord_recv partial timeout: %d/%d bytes after %d ms",
                             (int)recvd, (int)len, (int)((now_us - partial_since_us) / 1000));
                    errno = ETIMEDOUT;
                    return -1;
                }
                vTaskDelay(pdMS_TO_TICKS(10));
                continue;
            }
            ESP_LOGE(TAG, "coord_recv failed: %d (errno %d, recvd %d/%d)",
                     n, errno, (int)recvd, (int)len);
            return -1;
        }
        recvd += n;
        partial_since_us = 0;  /* progress: the stall clock restarts */
    }
    return 0;
}

/* ============================================================================
 * Noise-encrypted transport I/O
 * ========================================================================== */

/* Send a Noise transport frame: [0x04][len_hi][len_lo][encrypted_data+MAC] */
static int noise_send(microlink_t *ml, ml_noise_state_t *noise,
                        const uint8_t *plaintext, size_t pt_len) {
    size_t ct_len = pt_len + 16;  /* ciphertext + 16-byte MAC */
    uint8_t *frame = ml_psram_malloc(3 + ct_len);
    if (!frame) return -1;

    frame[0] = 0x04;  /* Transport data frame type */
    frame[1] = (ct_len >> 8) & 0xFF;
    frame[2] = ct_len & 0xFF;

    if (ml_noise_encrypt(noise->tx_key, noise->tx_nonce,
                          NULL, 0,
                          plaintext, pt_len,
                          frame + 3) != ESP_OK) {
        free(frame);
        return -1;
    }
    noise->tx_nonce++;

    int ret = coord_send(ml, frame, 3 + ct_len);
    free(frame);
    return ret;
}

/* Receive one Noise transport frame and decrypt it to (*buf + used).
 * Returns the plaintext length, <= 0 on error / nothing.
 *
 *   max_total  hard cap on used + plaintext (the protocol/buffer limit)
 *   *cap       current size of *buf
 *   grow       true: *buf is heap-owned and is (re)allocated to fit this
 *              frame (small-RAM mode, #48); false: *buf is fixed and already
 *              at least max_total bytes.
 *
 * Returns ML_NOISE_RECV_DESYNC when the frame header was read but the frame
 * could not be taken: the caller must drop the connection.
 *
 * On error *buf stays valid and still owned by the caller. */
static int noise_recv_into(microlink_t *ml, ml_noise_state_t *noise,
                           uint8_t **buf, size_t used, size_t *cap,
                           size_t max_total, bool grow) {
    /* Read 3-byte frame header */
    uint8_t hdr[3];
    if (coord_recv(ml, hdr, 3) < 0) return -1;

    if (hdr[0] != 0x04) {
        ESP_LOGE(TAG, "Unexpected Noise frame type: 0x%02x", hdr[0]);
        return -1;
    }

    uint16_t ct_len = (hdr[1] << 8) | hdr[2];
    if (ct_len < 16) return -1;
    size_t pt_len = ct_len - 16;
    if (used > max_total || pt_len > max_total - used) {
        ESP_LOGE(TAG, "Noise frame too large: %d bytes with %d of %d already used "
                      "(netmap larger than the receive buffer - raise netmap_buffer_kb)",
                 (int)pt_len, (int)used, (int)max_total);
        return ML_NOISE_RECV_DESYNC;
    }

    /* Make room before the ciphertext is allocated, so the two do not have to
     * coexist with a realloc that may briefly hold old + new. +1 keeps a byte
     * for the NUL the JSON parser wants after the last message. */
    if (used + pt_len + 1 > *cap) {
        if (!grow) {
            ESP_LOGE(TAG, "Noise frame does not fit a fixed %d-byte buffer", (int)*cap);
            return ML_NOISE_RECV_DESYNC;
        }
        size_t want = used + pt_len + 1;
        uint8_t *next = ml_realloc_prefer_psram(*buf, want);
        if (!next) {
            log_alloc_failure("control-plane receive buffer", want);
            return ML_NOISE_RECV_DESYNC;
        }
        *buf = next;
        *cap = want;
    }

    uint8_t *ciphertext = ml_psram_malloc(ct_len);
    if (!ciphertext) {
        log_alloc_failure("Noise ciphertext buffer", ct_len);
        return ML_NOISE_RECV_DESYNC;
    }

    /* Header already consumed — payload read MUST complete or stream
     * alignment is permanently lost. coord_recv returns -1 with EAGAIN only
     * when it consumed nothing (the socket timeout passed before the first
     * payload byte); a stall after a partial read comes back as ETIMEDOUT.
     * Both are bounded by the clock: the same 5 s as inside coord_recv, so a
     * server that dies between header and payload costs seconds, not the
     * hours the old 300-retry counter spent on a 60 s socket timeout. */
    int64_t payload_since_us = esp_timer_get_time();
    while (coord_recv(ml, ciphertext, ct_len) < 0) {
        if ((errno == EAGAIN || errno == EWOULDBLOCK) &&
            esp_timer_get_time() - payload_since_us < (int64_t)ML_COORD_PARTIAL_READ_MS * 1000) {
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) errno = ETIMEDOUT;   /* a header with no payload is not "no data yet" */
        ESP_LOGE(TAG, "noise_recv payload failed: ct_len=%d errno=%d", ct_len, errno);
        free(ciphertext);
        return -1;
    }

    if (ml_noise_decrypt(noise->rx_key, noise->rx_nonce,
                          NULL, 0,
                          ciphertext, ct_len,
                          *buf + used) != ESP_OK) {
        ESP_LOGE(TAG, "Noise decrypt failed (nonce=%llu)", (unsigned long long)noise->rx_nonce);
        free(ciphertext);
        return -1;
    }
    noise->rx_nonce++;

    free(ciphertext);
    return (int)pt_len;
}

/* Fixed-buffer form: decrypt one frame into a caller-owned buffer of max_len bytes. */
static int noise_recv(microlink_t *ml, ml_noise_state_t *noise,
                        uint8_t *plaintext, size_t max_len) {
    size_t cap = max_len + 1;   /* nothing is written past pt_len <= max_len */
    return noise_recv_into(ml, noise, &plaintext, 0, &cap, max_len, false);
}

/* ============================================================================
 * State: DNS_RESOLVE + TCP_CONNECT
 * ========================================================================== */

static int do_tcp_connect(microlink_t *ml) {
    int64_t t_start = esp_timer_get_time();

    /* Parse host+port out of ctrl_host once per attempt.  Accepts "host",
     * "host:port", "http://host[:port]" and "https://host[:port]" — users
     * paste their Headscale login_server URL verbatim.  When ctrl_host is
     * empty we are talking to Tailscale SaaS on port 80, so fill the parsed
     * fields with ML_CTRL_HOST and "80". */
    if (ml->ctrl_host[0]) {
        if (parse_host_port(ml->ctrl_host,
                            ml->ctrl_host_parsed, sizeof(ml->ctrl_host_parsed),
                            ml->ctrl_port_str, sizeof(ml->ctrl_port_str),
                            &ml->use_tls) != 0) {
            ESP_LOGE(TAG, "Invalid login_server '%s'", ml->ctrl_host);
            return -1;
        }
    } else {
        strncpy(ml->ctrl_host_parsed, ML_CTRL_HOST, sizeof(ml->ctrl_host_parsed) - 1);
        ml->ctrl_host_parsed[sizeof(ml->ctrl_host_parsed) - 1] = '\0';
        strncpy(ml->ctrl_port_str, "80", sizeof(ml->ctrl_port_str) - 1);
        ml->ctrl_port_str[sizeof(ml->ctrl_port_str) - 1] = '\0';
        ml->use_tls = false;
    }

    /* Build "Host:" / HTTP/2 :authority value.  Standard HTTP practice:
     * omit the port suffix when it is the scheme default (80 plain / 443
     * TLS), include it otherwise. */
    if (strcmp(ml->ctrl_port_str, ml->use_tls ? "443" : "80") == 0) {
        snprintf(ml->ctrl_host_hdr, sizeof(ml->ctrl_host_hdr), "%s", ml->ctrl_host_parsed);
    } else {
        snprintf(ml->ctrl_host_hdr, sizeof(ml->ctrl_host_hdr), "%s:%s",
                 ml->ctrl_host_parsed, ml->ctrl_port_str);
    }

    /* ====== TLS branch ====================================================
     * When the login server URL used https://, skip raw TCP and do a full
     * TLS handshake using the ESP-IDF bundled CA roots (public CAs only —
     * a self-signed Headscale cert will fail here).  On success the handle
     * lives in ml->coord_tls and ml->coord_sock stays -1, so all subsequent
     * I/O and teardown dispatches through the ml_conn_* helpers.
     * Note: esp_tls owns socket creation, so the exit-node upstream pin
     * (ml_bind_sock_to_upstream) is not applied on this path.
     * =================================================================== */
    if (ml->use_tls) {
        const esp_tls_cfg_t cfg = {
            .crt_bundle_attach = esp_crt_bundle_attach,
            .timeout_ms        = 10000,
            .non_block         = false,
        };
        esp_tls_t *tls = esp_tls_init();
        if (tls == NULL) {
            ESP_LOGE(TAG, "do_tcp_connect: esp_tls_init failed");
            return -1;
        }
        int port_i = atoi(ml->ctrl_port_str);
        int rc = esp_tls_conn_new_sync(ml->ctrl_host_parsed,
                                       (int)strlen(ml->ctrl_host_parsed),
                                       port_i, &cfg, tls);
        if (rc != 1) {
            ESP_LOGE(TAG, "do_tcp_connect: TLS handshake to %s:%d failed (rc=%d)",
                     ml->ctrl_host_parsed, port_i, rc);
            esp_tls_conn_destroy(tls);
            return -1;
        }
        ml->coord_tls  = tls;
        ml->coord_sock = -1;
        int64_t t_tls = esp_timer_get_time();
        ESP_LOGI(TAG, "TLS connected to %s:%d ([TIMING] %lld ms)",
                 ml->ctrl_host_parsed, port_i, (t_tls - t_start) / 1000);
        return 0;
    }
    /* else: plain-TCP path below — unchanged apart from the parsed host/port */

    ESP_LOGI(TAG, "Resolving %s (port %s)...", ml->ctrl_host_parsed, ml->ctrl_port_str);

    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res = NULL;

    if (ml_getaddrinfo(ml->ctrl_host_parsed, ml->ctrl_port_str, &hints, &res) != 0 || !res) {
        ESP_LOGE(TAG, "DNS resolve failed for %s", ml->ctrl_host_parsed);
        return -1;
    }

    int64_t t_dns = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] DNS resolve: %lld ms", (t_dns - t_start) / 1000);

    int sock = ml_socket(res->ai_family, SOCK_STREAM, IPPROTO_TCP);
    if (sock < 0) {
        ml_freeaddrinfo(res);
        ESP_LOGE(TAG, "Socket creation failed");
        return -1;
    }

    /* Socket timeouts */
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    ml_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ml_setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    /* TCP keepalive (critical for NAT traversal) */
    int keepalive = 1;
    int keepidle = 25;
    int keepintvl = 10;
    int keepcnt = 3;
    ml_setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, &keepalive, sizeof(keepalive));
    ml_setsockopt(sock, IPPROTO_TCP, TCP_KEEPIDLE, &keepidle, sizeof(keepidle));
    ml_setsockopt(sock, IPPROTO_TCP, TCP_KEEPINTVL, &keepintvl, sizeof(keepintvl));
    ml_setsockopt(sock, IPPROTO_TCP, TCP_KEEPCNT, &keepcnt, sizeof(keepcnt));

    /* Keep the control-plane socket off the exit-node tunnel (see helper). */
    ml_bind_sock_to_upstream(ml, sock);

    ESP_LOGI(TAG, "Connecting to %s:%s...", ml->ctrl_host_parsed, ml->ctrl_port_str);

    if (ml_connect(sock, res->ai_addr, res->ai_addrlen) < 0) {
        ESP_LOGE(TAG, "TCP connect failed: %d", errno);
        ml_close_sock(sock);
        ml_freeaddrinfo(res);
        return -1;
    }
    ml_freeaddrinfo(res);

    int64_t t_tcp = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] TCP connect: %lld ms (total: %lld ms)",
             (t_tcp - t_dns) / 1000, (t_tcp - t_start) / 1000);

    ml->coord_sock = sock;
    return 0;
}

/* ============================================================================
 * State: NOISE_HANDSHAKE (HTTP/1.1 Upgrade with Noise msg1)
 * ========================================================================== */

/* Server proactive data (stored between handshake and H2 preface) */
static uint8_t *s_server_extra_data = NULL;
static int s_server_extra_data_len = 0;

static int do_noise_handshake(microlink_t *ml, ml_noise_state_t *noise) {
    int64_t t_noise_start = esp_timer_get_time();

    /* For custom control planes (Headscale / Ionscale / dev coordinators),
     * each instance generates its own Noise keypair, so the hardcoded
     * Tailscale SaaS server pubkey in ml_noise_init would always fail the
     * ChaCha20-Poly1305 machine-key decrypt.  Fetch the real server pubkey
     * from /key?v=<ML_CTRL_PROTOCOL_VER> here, once, and cache it on ml.  (ctrl_host_parsed /
     * ctrl_port_str were filled by do_tcp_connect just before this state.) */
    const uint8_t *server_pubkey = NULL;
    if (ml->ctrl_host[0]) {
        if (!ml->ctrl_noise_pubkey_valid) {
            if (fetch_server_pubkey(ml, ml->ctrl_host_parsed, ml->ctrl_port_str) != 0) {
                ESP_LOGE(TAG, "Failed to fetch server Noise pubkey from %s",
                         ml->ctrl_host_parsed);
                return -1;
            }
        }
        server_pubkey = ml->ctrl_noise_pubkey;
    }

    /* Initialize Noise state with our machine key and the server's Noise
     * static public key (NULL = hardcoded Tailscale SaaS server key). */
    ml_noise_init(noise,
                   ml->machine_private_key, ml->machine_public_key,
                   server_pubkey);

    /* Build Noise message 1 (101 bytes) */
    uint8_t msg1[128];
    size_t msg1_len = 0;
    if (ml_noise_write_msg1(noise, msg1, &msg1_len) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to build Noise msg1");
        return -1;
    }

    /* Base64 encode msg1 for HTTP header */
    char msg1_b64[256];
    size_t b64_len = 0;
    mbedtls_base64_encode((unsigned char *)msg1_b64, sizeof(msg1_b64), &b64_len,
                           msg1, msg1_len);
    msg1_b64[b64_len] = '\0';

    /* Send HTTP/1.1 Upgrade request with Noise msg1 in header */
    char *http_req = ml_psram_malloc(512 + b64_len);
    if (!http_req) return -1;

    int req_len = snprintf(http_req, 512 + b64_len,
        "POST /ts2021 HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Upgrade: tailscale-control-protocol\r\n"
        "Connection: Upgrade\r\n"
        "User-Agent: Tailscale\r\n"
        "X-Tailscale-Handshake: %s\r\n"
        "Content-Length: 0\r\n"
        "\r\n",
        CTRL_HOST_HDR(ml), msg1_b64);

    ESP_LOGI(TAG, "Sending Noise handshake (msg1=%d bytes, b64=%d chars)", (int)msg1_len, (int)b64_len);

    if (coord_send(ml, (uint8_t *)http_req, req_len) < 0) {
        free(http_req);
        return -1;
    }
    free(http_req);

    /* Read HTTP response - use large recv() because server often sends
     * HTTP 101 headers + Noise msg2 + proactive frames in the same TCP segment */
    uint8_t *resp = ml_psram_malloc(2048);
    if (!resp) return -1;

    int total = ml_conn_read(ml, resp, 2047);
    if (total <= 0) {
        ESP_LOGE(TAG, "Handshake recv failed: %d (errno=%d)", total, errno);
        free(resp);
        return -1;
    }
    resp[total] = '\0';

    ESP_LOGI(TAG, "HTTP response received: %d bytes", total);

    /* Verify 101 Switching Protocols */
    if (strstr((char *)resp, "101") == NULL) {
        ESP_LOGE(TAG, "Noise upgrade rejected: %.200s", resp);
        free(resp);
        return -1;
    }
    ESP_LOGI(TAG, "HTTP 101 received, looking for Noise msg2...");

    /* Find end of HTTP headers */
    uint8_t *body_start = (uint8_t *)strstr((char *)resp, "\r\n\r\n");
    if (!body_start) {
        ESP_LOGE(TAG, "No header terminator found");
        free(resp);
        return -1;
    }
    body_start += 4; /* Skip past \r\n\r\n */

    int body_len = total - (body_start - resp);
    ESP_LOGI(TAG, "Body after HTTP headers: %d bytes", body_len);

    /* Copy entire body to working buffer (may contain msg2 + extra frames) */
    uint8_t *body_buf = NULL;
    int body_buf_len = 0;

    if (body_len > 0) {
        body_buf = ml_psram_malloc(body_len);
        if (body_buf) {
            memcpy(body_buf, body_start, body_len);
            body_buf_len = body_len;
        }
    }
    free(resp);

    /* Ensure we have at least the 3-byte Noise frame header */
    if (body_buf_len < 3) {
        ESP_LOGI(TAG, "Reading Noise msg2 header from socket (have %d bytes)...", body_buf_len);
        /* Need to read from socket - allocate buffer if not yet */
        if (!body_buf) {
            body_buf = ml_psram_malloc(512);
            if (!body_buf) return -1;
        }
        if (coord_recv(ml, body_buf + body_buf_len, 3 - body_buf_len) < 0) {
            ESP_LOGE(TAG, "Failed to read Noise msg2 header");
            free(body_buf);
            return -1;
        }
        body_buf_len = 3;
    }

    /* Parse 3-byte Noise frame header */
    uint8_t msg_type = body_buf[0];
    uint16_t payload_len = (body_buf[1] << 8) | body_buf[2];

    ESP_LOGI(TAG, "Noise frame: type=0x%02x, payload_len=%d", msg_type, payload_len);

    if (msg_type != 0x02) {
        ESP_LOGE(TAG, "Unexpected Noise msg type: 0x%02x (expected 0x02)", msg_type);
        free(body_buf);
        return -1;
    }

    /* Noise IK msg2 is always a 32-byte ephemeral key + 16-byte tag. Any
     * other length is not ours to decrypt: a longer one made
     * ml_noise_read_msg2 decrypt into a NULL buffer (TimelyToga/microlink fork). */
    if (payload_len != 48) {
        ESP_LOGE(TAG, "Unexpected Noise msg2 length: %d (expected 48)", payload_len);
        free(body_buf);
        return -1;
    }

    int msg2_total = 3 + payload_len;  /* Total msg2 frame size */

    /* Read remaining msg2 payload bytes from socket if needed */
    if (body_buf_len < msg2_total) {
        ESP_LOGI(TAG, "Reading remaining msg2 payload: have %d, need %d", body_buf_len, msg2_total);
        /* Grow buffer if needed */
        uint8_t *tmp = ml_psram_malloc(msg2_total + 512);
        if (!tmp) { free(body_buf); return -1; }
        memcpy(tmp, body_buf, body_buf_len);
        free(body_buf);
        body_buf = tmp;

        if (coord_recv(ml, body_buf + body_buf_len, msg2_total - body_buf_len) < 0) {
            ESP_LOGE(TAG, "Failed to read Noise msg2 payload");
            free(body_buf);
            return -1;
        }
        body_buf_len = msg2_total;
    }

    ESP_LOGI(TAG, "Noise msg2 complete: %d bytes (payload=%d)", msg2_total, payload_len);

    /* Strip 3-byte header, pass raw payload to noise processing */
    if (ml_noise_read_msg2(noise, body_buf + 3, payload_len) != ESP_OK) {
        ESP_LOGE(TAG, "Noise msg2 processing failed");
        free(body_buf);
        return -1;
    }

    int64_t t_noise_done = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] Noise handshake: %lld ms", (t_noise_done - t_noise_start) / 1000);
    ESP_LOGI(TAG, "Noise handshake complete, transport keys derived");

    /* Save extra data after msg2 (proactive server transport frames)
     * Server sends these immediately after handshake - each one increments
     * server's tx_nonce. We must process them to keep nonces in sync.
     * (Matches v1 g_server_extra_data logic)
     *
     * On fast connections (WiFi), the proactive frames often arrive in
     * the same TCP segment as the HTTP 101 + msg2. On slow connections
     * (cellular PPP), they arrive in separate TCP segments. We must
     * read from the socket if they weren't in the initial buffer. */
    int extra_len = body_buf_len - msg2_total;
    uint8_t *extra_data = NULL;

    if (extra_len > 0) {
        /* Fast path: proactive frames were in the initial recv buffer */
        ESP_LOGI(TAG, "Found %d bytes of extra data after msg2 (proactive frames)", extra_len);
        extra_data = ml_psram_malloc(extra_len);
        if (extra_data) {
            memcpy(extra_data, body_buf + msg2_total, extra_len);
        }
    } else {
        /* Slow path: proactive frames arrive in subsequent TCP segments.
         * Set a short recv timeout and read them from the socket.
         * Server sends EarlyNoise immediately after msg2, so they should
         * arrive within a few hundred ms even on slow cellular links. */
        ESP_LOGI(TAG, "No extra data in initial buffer, reading proactive frames from socket...");
        struct timeval short_tv = { .tv_sec = 2, .tv_usec = 0 };
        ml_setsockopt(ml_conn_sockfd(ml), SOL_SOCKET, SO_RCVTIMEO, &short_tv, sizeof(short_tv));

        extra_data = ml_psram_malloc(1024);
        if (extra_data) {
            int n = ml_conn_read(ml, extra_data, 1024);
            if (n > 0) {
                extra_len = n;
                ESP_LOGI(TAG, "Read %d bytes of proactive frames from socket", extra_len);
            } else {
                ESP_LOGI(TAG, "No proactive frames from server (n=%d errno=%d)", n, errno);
                free(extra_data);
                extra_data = NULL;
                extra_len = 0;
            }
        }

        /* Restore normal recv timeout */
        struct timeval normal_tv = { .tv_sec = 60, .tv_usec = 0 };
        ml_setsockopt(ml_conn_sockfd(ml), SOL_SOCKET, SO_RCVTIMEO, &normal_tv, sizeof(normal_tv));
    }

    if (extra_data && extra_len > 0) {
        /* Count proactive transport frames */
        int offset = 0;
        int frame_count = 0;
        while (offset + 3 <= extra_len) {
            uint8_t ft = extra_data[offset];
            uint16_t fl = (extra_data[offset + 1] << 8) | extra_data[offset + 2];
            if (offset + 3 + fl > extra_len) {
                ESP_LOGW(TAG, "Incomplete proactive frame at offset %d", offset);
                break;
            }
            ESP_LOGI(TAG, "Proactive frame %d: type=0x%02x, len=%u", frame_count, ft, fl);
            frame_count++;
            offset += 3 + fl;
        }
        ESP_LOGI(TAG, "Server sent %d proactive transport frames", frame_count);

        /* Store for processing after handshake */
        if (s_server_extra_data) free(s_server_extra_data);
        s_server_extra_data = extra_data;
        s_server_extra_data_len = extra_len;
    } else {
        if (extra_data) free(extra_data);
    }

    free(body_buf);
    return 0;
}

/* ============================================================================
 * Process proactive server frames sent after Noise handshake
 * Copied from v1: decrypt EarlyNoise (frame 0) to get nodeKeyChallenge,
 * then count all frames and set rx_nonce = total count.
 * Frames 1-3 may not decrypt with any nonce/key combo (v1 observation).
 * ========================================================================== */

static void process_proactive_frames(microlink_t *ml, ml_noise_state_t *noise) {
    if (!s_server_extra_data || s_server_extra_data_len <= 0) {
        return;
    }

    ESP_LOGI(TAG, "Processing %d bytes of server proactive data", s_server_extra_data_len);
    s_has_node_key_challenge = false;

    /* Decrypt ALL proactive frames and accumulate plaintext.
     * EarlyNoise content (magic + length + JSON) is split across
     * multiple Noise transport frames:
     *   Frame 0: \xff\xff\xffTS (5 bytes magic)
     *   Frame 1: 4 bytes (big-endian JSON length)
     *   Frame 2: ~95 bytes (JSON with nodeKeyChallenge)
     *   Frame 3: H2 SETTINGS (optional) */
    uint8_t *combined = ml_psram_malloc(1024);
    size_t combined_len = 0;
    int offset = 0;
    int frame_count = 0;
    uint64_t nonce = 0;

    while (offset + 3 <= s_server_extra_data_len) {
        uint8_t ft = s_server_extra_data[offset];
        uint16_t fl = (s_server_extra_data[offset + 1] << 8) | s_server_extra_data[offset + 2];

        if (offset + 3 + fl > s_server_extra_data_len) break;

        ESP_LOGI(TAG, "Proactive frame %d: type=0x%02x, len=%u", frame_count, ft, fl);

        if (ft == 0x04 && fl >= ML_NOISE_MAC_LEN && combined) {
            size_t pt_len = fl - ML_NOISE_MAC_LEN;
            uint8_t *plaintext = ml_psram_malloc(pt_len + 1);

            if (plaintext) {
                esp_err_t ret = ml_noise_decrypt(noise->rx_key, nonce,
                                                  NULL, 0,
                                                  s_server_extra_data + offset + 3, fl,
                                                  plaintext);
                if (ret == ESP_OK) {
                    ESP_LOGI(TAG, "  Decrypted frame %d: %d bytes (nonce=%d)",
                             frame_count, (int)pt_len, (int)nonce);
                    if (combined_len + pt_len < 1024) {
                        memcpy(combined + combined_len, plaintext, pt_len);
                        combined_len += pt_len;
                    }
                } else {
                    ESP_LOGW(TAG, "  Frame %d decrypt failed (nonce=%d)", frame_count, (int)nonce);
                }
                free(plaintext);
            }
        }

        nonce++;
        frame_count++;
        offset += 3 + fl;
    }

    ESP_LOGI(TAG, "Decrypted %d bytes from %d proactive frames", (int)combined_len, frame_count);

    /* Search combined plaintext for nodeKeyChallenge JSON */
    if (combined && combined_len > 0) {
        combined[combined_len < 1024 ? combined_len : 1023] = '\0';

        /* Find JSON start (skip magic + length prefix) */
        char *json_start = NULL;
        for (int i = 0; i < (int)combined_len; i++) {
            if (combined[i] == '{') {
                json_start = (char *)combined + i;
                break;
            }
        }

        if (json_start) {
            ESP_LOGI(TAG, "EarlyNoise JSON: %.80s", json_start);
            cJSON *early_json = cJSON_Parse(json_start);
            if (early_json) {
                cJSON *challenge = cJSON_GetObjectItem(early_json, "nodeKeyChallenge");
                if (challenge && cJSON_IsString(challenge)) {
                    const char *chal_str = challenge->valuestring;
                    ESP_LOGI(TAG, "Found nodeKeyChallenge: %.40s...", chal_str);

                    /* Parse "chalpub:hex..." format (v1 lines 1402-1424) */
                    if (strncmp(chal_str, "chalpub:", 8) == 0) {
                        const char *hex = chal_str + 8;
                        if (hex_to_bytes(hex, s_node_key_challenge, 32) == 32) {
                            s_has_node_key_challenge = true;
                            ESP_LOGI(TAG, "NodeKeyChallenge decoded (32 bytes)");
                        }
                    }
                }
                cJSON_Delete(early_json);
            }
        }
    }
    if (combined) free(combined);

    /* Set rx_nonce to skip all proactive frames */
    ESP_LOGI(TAG, "Setting rx_nonce=%d (skipping %d proactive frames)", frame_count, frame_count);
    noise->rx_nonce = frame_count;

    free(s_server_extra_data);
    s_server_extra_data = NULL;
    s_server_extra_data_len = 0;
}

/* ============================================================================
 * State: H2_PREFACE - Send HTTP/2 connection preface (Noise-encrypted)
 * ========================================================================== */

static int do_h2_preface(microlink_t *ml, ml_noise_state_t *noise) {
    int64_t t_h2_start = esp_timer_get_time();

    /* Build H2 preface (24+6=30) + SETTINGS with INITIAL_WINDOW_SIZE (9+6=15)
     * + SETTINGS_ACK (9) + connection-level WINDOW_UPDATE (13) = 67 bytes */
    uint8_t h2_init[128];
    int pos = 0;

    int preface_len = ml_h2_build_preface(h2_init, sizeof(h2_init));
    if (preface_len < 0) return -1;
    pos = preface_len;

    int ack_len = ml_h2_build_settings_ack(h2_init + pos, sizeof(h2_init) - pos);
    if (ack_len < 0) return -1;
    pos += ack_len;

    /* Connection-level WINDOW_UPDATE (stream 0) to expand the connection window
     * beyond the 65535 default. SETTINGS INITIAL_WINDOW_SIZE only sets per-stream
     * window; the connection-level window starts at 65535 and must be explicitly
     * expanded with WINDOW_UPDATE on stream 0. */
    /* Unsigned: a buffer below 64 KB (sdkconfig_options can set one) used to
     * underflow this to ~4 GB, which breaks the RFC 7540 window limit and
     * the control plane answers with GOAWAY right after registration
     * (upstream PR #35). */
    uint32_t conn_window_delta = (ML_H2_BUFFER_SIZE > 65535) ? (ML_H2_BUFFER_SIZE - 65535) : 0;
    if (conn_window_delta > 0) {
        int wu_len = ml_h2_build_window_update(h2_init + pos, sizeof(h2_init) - pos,
                                                0, conn_window_delta);
        if (wu_len > 0) pos += wu_len;
    }

    /* Encrypt and send as one Noise frame */
    if (noise_send(ml, noise, h2_init, pos) < 0) {
        ESP_LOGE(TAG, "Failed to send H2 preface");
        return -1;
    }

    ESP_LOGI(TAG, "H2 preface sent (%d bytes, conn window=%luKB)",
             pos, (unsigned long)(ML_H2_BUFFER_SIZE / 1024));

    /* Read and process server's response (SETTINGS, SETTINGS_ACK, WINDOW_UPDATE, etc.) */
    uint8_t recv_buf[4096];
    int recv_len = noise_recv(ml, noise, recv_buf, sizeof(recv_buf));
    if (recv_len < 0) {
        ESP_LOGW(TAG, "No immediate H2 response from server (may come later)");
        /* Not fatal - server may send its frames later */
    } else {
        ESP_LOGI(TAG, "Server H2 response: %d bytes", recv_len);
    }

    int64_t t_h2_done = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] H2 preface: %lld ms", (t_h2_done - t_h2_start) / 1000);

    return 0;
}

/* ============================================================================
 * State: REGISTER - Send RegisterRequest, parse RegisterResponse
 * ========================================================================== */

/* The one Hostinfo builder. The control plane keeps the LAST Hostinfo it
 * receives, so every message that carries one (RegisterRequest, the initial
 * MapRequest, the long-poll MapRequest, the endpoint update) must carry the
 * same fields -- four hand-copied blocks used to drift (IPNVersion was in two
 * of them, which wiped the client version from the admin console after every
 * reconnect). NetInfo lives INSIDE Hostinfo: the control plane reads
 * Hostinfo.NetInfo.PreferredDERP to populate Node.HomeDERP for the peers.
 * RoutableIPs are the advertised subnet routes (--advertise-routes); each
 * still needs admin approval before traffic flows. Returns NULL on OOM. */
static cJSON *build_hostinfo(microlink_t *ml) {
    cJSON *hostinfo = cJSON_CreateObject();
    if (!hostinfo) return NULL;
    const char *dev_name = (ml->config.device_name && ml->config.device_name[0]) ? ml->config.device_name : microlink_default_device_name();
    cJSON_AddStringToObject(hostinfo, "Hostname", dev_name);
    if (ml->config.ipn_version && ml->config.ipn_version[0]) {
        cJSON_AddStringToObject(hostinfo, "IPNVersion", ml->config.ipn_version);
    }
    cJSON_AddStringToObject(hostinfo, "OS", "linux");
    cJSON_AddStringToObject(hostinfo, "OSVersion", "ESP-IDF");
    cJSON_AddStringToObject(hostinfo, "GoArch", "arm");
    if (ml->advertise_routes[0]) {
        cJSON_AddItemToObject(hostinfo, "RoutableIPs",
                              build_routable_ips_array(ml->advertise_routes));
    }
    cJSON *netinfo = cJSON_CreateObject();
    if (netinfo) {
        /* The region we actually sit on. Peers reach us through the region the
         * control plane advertises for us, and that is this value echoed back
         * as Node.HomeDERP: reporting the configured default while the relay
         * connection followed the netcheck pick sent peers to a relay we were
         * not connected to. Ported from the Csontikka/microlink fork (21929f5). */
        cJSON_AddNumberToObject(netinfo, "PreferredDERP",
                                ml->derp_home_region ? ml->derp_home_region : ml->derp_region_default);
        if (ml->stun_nat_checked) {
            cJSON_AddBoolToObject(netinfo, "MappingVariesByDestIP", ml->nat_mapping_varies);
        }
        cJSON_AddItemToObject(hostinfo, "NetInfo", netinfo);
    }
    return hostinfo;
}

#define REG_FREE_H2_RESP() do { if (!h2_resp_lent) free(h2_resp); } while (0)
static int do_register(microlink_t *ml, ml_noise_state_t *noise) {
    int64_t t_reg_start = esp_timer_get_time();

    /* Build RegisterRequest JSON */
    cJSON *root = cJSON_CreateObject();
    if (!root) return -1;

    cJSON_AddNumberToObject(root, "Version", ML_CTRL_PROTOCOL_VER);

    /* NodeKey: "nodekey:" + hex(wg_public_key) */
    char key_hex[65];
    char key_str[80];
    bytes_to_hex(ml->wg_public_key, 32, key_hex);
    snprintf(key_str, sizeof(key_str), "nodekey:%s", key_hex);
    cJSON_AddStringToObject(root, "NodeKey", key_str);

    /* Auth - only include if auth_key is valid (matching v1 behavior) */
    if (ml->config.auth_key && strlen(ml->config.auth_key) > 0) {
        cJSON *auth = cJSON_CreateObject();
        cJSON_AddStringToObject(auth, "AuthKey", ml->config.auth_key);
        cJSON_AddItemToObject(root, "Auth", auth);
    }

    /* Hostinfo */
    {
        cJSON *hostinfo = build_hostinfo(ml);
        if (!hostinfo) { cJSON_Delete(root); return -1; }
        cJSON_AddItemToObject(root, "Hostinfo", hostinfo);
    }

    /* NodeKeyChallengeResponse - prove we own the WireGuard private key
     * Server sends challenge public key in EarlyNoise; we respond with
     * X25519(wg_private_key, challenge_public_key). (v1 lines 1754-1785) */
    if (s_has_node_key_challenge) {
        ESP_LOGI(TAG, "Computing NodeKeyChallengeResponse...");

        /* X25519(wg_private_key, challenge_public_key) */
        uint8_t challenge_pub_copy[32];
        memcpy(challenge_pub_copy, s_node_key_challenge, 32);
        challenge_pub_copy[31] &= 0x7F;  /* Clear high bit per RFC 7748 */

        uint8_t challenge_response[32];
        ml_x25519(challenge_response, ml->wg_private_key, challenge_pub_copy, 1);

        /* Encode as "chalresp:hex..." */
        char chalresp_hex[65];
        bytes_to_hex(challenge_response, 32, chalresp_hex);
        char chalresp_str[80];
        snprintf(chalresp_str, sizeof(chalresp_str), "chalresp:%s", chalresp_hex);
        cJSON_AddStringToObject(root, "NodeKeyChallengeResponse", chalresp_str);
        ESP_LOGI(TAG, "Added NodeKeyChallengeResponse");
    } else {
        ESP_LOGW(TAG, "No nodeKeyChallenge received - registration may fail!");
    }

    char *json_str = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!json_str) return -1;

    size_t json_len = strlen(json_str);
    ESP_LOGI(TAG, "RegisterRequest: %d bytes", (int)json_len);

    /* Build HTTP/2 HEADERS + DATA frames */
    uint8_t *h2_buf = ml_psram_malloc(json_len + 512);
    if (!h2_buf) { free(json_str); return -1; }

    int h2_pos = 0;

    /* HEADERS frame (POST /machine/register) */
    int hdr_len = ml_h2_build_headers_frame(h2_buf + h2_pos, json_len + 512 - h2_pos,
                                              "POST", "/machine/register",
                                              CTRL_HOST_HDR(ml), "application/json",
                                              1, false);
    if (hdr_len < 0) { free(json_str); free(h2_buf); return -1; }
    h2_pos += hdr_len;

    /* DATA frame (JSON body, END_STREAM) */
    int data_len = ml_h2_build_data_frame(h2_buf + h2_pos, json_len + 512 - h2_pos,
                                            (uint8_t *)json_str, json_len,
                                            1, true);
    free(json_str);
    if (data_len < 0) { free(h2_buf); return -1; }
    h2_pos += data_len;

    /* Encrypt and send as one Noise frame */
    if (noise_send(ml, noise, h2_buf, h2_pos) < 0) {
        free(h2_buf);
        return -1;
    }
    free(h2_buf);

    int64_t t_reg_sent = esp_timer_get_time();
    ESP_LOGI(TAG, "RegisterRequest sent (%d H2 bytes) [TIMING] send: %lld ms",
             h2_pos, (t_reg_sent - t_reg_start) / 1000);

    /* Read RegisterResponse - accumulate all Noise frames into H2 buffer first,
     * then parse H2 frames (same pattern as MapResponse). */
    /* No PSRAM: the buffer reserved for the tailnet map (it is not needed before
     * the registration is over) doubles as this one. Holding it and asking for
     * another 16 KB failed on a fragmented heap, with no word in the log. */
    /* A RegisterResponse is about 0.5 KB (measured: 350 B from Headscale,
     * 510 B from Tailscale). Without PSRAM a 16 KB + 8 KB pair is often more
     * than the largest free block right after a connect, so ask for 4 KB each
     * there. A response that does not fit is reported, not cut in silence. */
    const bool h2_resp_lent = ml->map_reserve && ml->map_reserve_cap >= 16384;
    const size_t h2_resp_cap = (h2_resp_lent || !ml_small_ram()) ? 16384 : 4096;
    const size_t resp_cap = ml_small_ram() ? 4096 : 8192;
    uint8_t *h2_resp = h2_resp_lent ? ml->map_reserve : ml_psram_malloc(h2_resp_cap);
    if (!h2_resp) { log_alloc_failure("RegisterResponse buffer", h2_resp_cap); return -1; }
    size_t h2_resp_len = 0;

    uint8_t *resp_buf = ml_psram_malloc(resp_cap);
    if (!resp_buf) {
        log_alloc_failure("RegisterResponse body buffer", resp_cap);
        REG_FREE_H2_RESP();
        return -1;
    }
    size_t resp_total = 0;
    bool reg_resp_cut = false;

    /* Accumulate Noise frames into H2 buffer.
     * Scan each frame for H2 END_STREAM on stream 1 to break early
     * instead of blocking 60s waiting for more data that won't come. */
    bool got_register_end = false;
    for (int frame_count = 0; frame_count < 10 && !got_register_end; frame_count++) {
        uint8_t *frame_buf = ml_psram_malloc(4096);
        if (!frame_buf) break;

        int frame_len = noise_recv(ml, noise, frame_buf, 4096);
        if (frame_len <= 0) {
            free(frame_buf);
            break;
        }

        ESP_LOGI(TAG, "RegisterResponse Noise frame %d: %d bytes", frame_count, frame_len);

        if (h2_resp_len + frame_len < h2_resp_cap) {
            memcpy(h2_resp + h2_resp_len, frame_buf, frame_len);
            h2_resp_len += frame_len;
        } else {
            reg_resp_cut = true;   /* the HTTP/2 stream has a hole from here on */
            free(frame_buf);
            break;
        }
        free(frame_buf);

        /* Scan accumulated buffer for H2 END_STREAM on stream 1 */
        int scan = 0;
        while (scan + 9 <= (int)h2_resp_len) {
            uint32_t fl = (h2_resp[scan] << 16) | (h2_resp[scan+1] << 8) | h2_resp[scan+2];
            uint8_t ft = h2_resp[scan+3];
            uint8_t ff = h2_resp[scan+4];
            uint32_t fs = ((h2_resp[scan+5] & 0x7F) << 24) | (h2_resp[scan+6] << 16) |
                          (h2_resp[scan+7] << 8) | h2_resp[scan+8];
            if (fl > 1000000 || scan + 9 + (int)fl > (int)h2_resp_len) break;
            /* END_STREAM (0x01) on stream 1 in DATA(0x00) or HEADERS(0x01) frame */
            if (fs == 1 && (ft == 0x00 || ft == 0x01) && (ff & 0x01)) {
                got_register_end = true;
                break;
            }
            scan += 9 + fl;
        }
    }

    /* Parse H2 frames from accumulated buffer */
    bool got_end_stream = false;
    int fpos = 0;
    while (fpos + 9 <= (int)h2_resp_len) {
        uint32_t f_len = (h2_resp[fpos] << 16) | (h2_resp[fpos + 1] << 8) | h2_resp[fpos + 2];
        uint8_t f_type = h2_resp[fpos + 3];
        uint8_t f_flags = h2_resp[fpos + 4];
        uint32_t f_stream = ((h2_resp[fpos + 5] & 0x7F) << 24) | (h2_resp[fpos + 6] << 16) |
                             (h2_resp[fpos + 7] << 8) | h2_resp[fpos + 8];
        fpos += 9;

        ESP_LOGD(TAG, "  Register H2 frame: type=%d flags=0x%02x len=%lu stream=%lu",
                 f_type, f_flags, (unsigned long)f_len, (unsigned long)f_stream);

        if (f_len > 1000000 || fpos + (int)f_len > (int)h2_resp_len) {
            ESP_LOGW(TAG, "  Invalid H2 frame length %lu at pos %d, stopping", (unsigned long)f_len, fpos - 9);
            break;
        }

        /* Only process frames on stream 1 (our RegisterResponse).
         * Stream 0 = connection-level (SETTINGS, WINDOW_UPDATE, PING) */
        if (f_stream == 1) {
            if (f_type == 0x00 && f_len > 0) {  /* DATA frame */
                if (resp_total + f_len < resp_cap) {
                    memcpy(resp_buf + resp_total, h2_resp + fpos, f_len);
                    resp_total += f_len;
                } else {
                    reg_resp_cut = true;
                }
                if (f_flags & 0x01) got_end_stream = true;
            }
            if (f_type == 0x01 && (f_flags & 0x01)) got_end_stream = true;
        }

        fpos += f_len;
    }
    REG_FREE_H2_RESP();

    /* Send connection-level WINDOW_UPDATE for RegisterResponse.
     * Stream 1 is closed (END_STREAM received), only update connection level. */
    if (resp_total > 0) {
        uint8_t wu_buf[13];
        int wu_len = ml_h2_build_window_update(wu_buf, 13, 0, (uint32_t)resp_total);
        noise_send(ml, noise, wu_buf, wu_len);
    }

    ESP_LOGI(TAG, "RegisterResponse: %d bytes total data", (int)resp_total);
    if (reg_resp_cut) {
        /* Half a response must not count as a registration: an Error or
         * NodeKeyExpired in it would go unseen. */
        ESP_LOGE(TAG, "RegisterResponse does not fit the receive buffers (%u / %u bytes)",
                 (unsigned)h2_resp_cap, (unsigned)resp_cap);
        free(resp_buf);
        return -1;
    }

    if (resp_total == 0) {
        ESP_LOGW(TAG, "No DATA frame in RegisterResponse");
        free(resp_buf);
        /* Not fatal - server may just return headers-only 200 */
        return 0;
    }

    uint8_t *json_data = resp_buf;
    size_t json_data_len = resp_total;

    /* Hex dump first 32 bytes for debugging prefix issues */
    {
        int dump = json_data_len < 32 ? (int)json_data_len : 32;
        char hexbuf[97];
        for (int i = 0; i < dump; i++) {
            sprintf(hexbuf + i * 3, "%02x ", json_data[i]);
        }
        hexbuf[dump * 3] = '\0';
        ESP_LOGI(TAG, "RegisterResponse first %d bytes (hex): %s", dump, hexbuf);
    }

    /* Find start of JSON - skip any binary prefix */
    char *parse_start = (char *)json_data;
    size_t parse_len = json_data_len;
    int json_offset = -1;
    for (int i = 0; i < 8 && i < (int)json_data_len; i++) {
        if (json_data[i] == '{') {
            json_offset = i;
            break;
        }
    }
    if (json_offset > 0) {
        ESP_LOGI(TAG, "RegisterResponse JSON starts at offset %d", json_offset);
        parse_start += json_offset;
        parse_len -= json_offset;
    } else if (json_offset < 0) {
        ESP_LOGW(TAG, "No '{' found in RegisterResponse data");
        free(resp_buf);
        return 0;
    }

    /* Null-terminate for cJSON */
    char saved = parse_start[parse_len];
    parse_start[parse_len] = '\0';

    cJSON *resp_json = cJSON_Parse(parse_start);
    if (!resp_json) {
        ESP_LOGW(TAG, "Failed to parse RegisterResponse JSON (len=%d)", (int)parse_len);
        ESP_LOGW(TAG, "First 100 chars: %.100s", parse_start);
        parse_start[parse_len] = saved;
        free(resp_buf);
        return 0;  /* Not fatal - we'll get peers in MapResponse */
    }
    parse_start[parse_len] = saved;
    free(resp_buf);

    /* Check the RegisterResponse status fields the reference client acts on.
     *
     * The status fields the reference ACTS ON (direct.go:883-931) are:
     *
     *   resp.Error          -> fatal; "if non-empty, other status fields
     *                          should be ignored" (tailcfg.go:1359)
     *   resp.NodeKeyExpired -> node key must be replaced
     *   resp.AuthURL        -> authorization pending, not yet usable
     *   resp.User.ID        -> DISPLAY ONLY, copied into persist.UserProfile
     *
     * (It also handles resp.NodeKeySignature for tailnet lock, which microlink
     * does not implement, and logs resp.MachineAuthorized.)
     *
     * This previously errored on `User.ID == 0 && User.DisplayName == ""`,
     * which is not a health signal in either half:
     *
     *   - User.DisplayName is documented as an OVERRIDE - "if non-empty
     *     overrides Login field" (tailcfg.go:271). Empty is the normal case;
     *     the reference reads the real name from resp.Login.DisplayName.
     *   - A node with no bound user is legitimate. Auth-key registrations,
     *     and tag-owned nodes in particular, are owned by a tag rather than
     *     a user, so User.ID == 0 is expected rather than exceptional.
     *
     * Observed on a healthy ESP32-S3: a tag-owned node registered by auth key
     * logged this as ESP_LOGE on every boot while holding a valid address,
     * exchanging map updates and passing traffic. */
    {
        cJSON *err_j = cJSON_GetObjectItem(resp_json, "Error");
        if (err_j && cJSON_IsString(err_j) && err_j->valuestring && *err_j->valuestring) {
            ESP_LOGE(TAG, "RegisterResponse.Error: %s", err_j->valuestring);
            ESP_LOGE(TAG, "  Registration was refused by the control plane. "
                          "Check the auth_key is valid and not expired.");
            cJSON_Delete(resp_json);
            return -1;
        }

        cJSON *exp_j = cJSON_GetObjectItem(resp_json, "NodeKeyExpired");
        if (exp_j && cJSON_IsTrue(exp_j)) {
            /* The reference regenerates the node key and re-registers
             * (direct.go:890-897, regen=true). Same here: the auth key from
             * the config is still at hand, so the new key is registered with
             * it on the next attempt. A reusable key, or a single-use key
             * that is still unused, gets the device back; an exhausted one
             * fails that attempt with RegisterResponse.Error, which is the
             * right message then. Used to be fatal ("run factory reset"). */
            cJSON_Delete(resp_json);
            ml_rotate_node_key(ml);
            if (ml->wg_netif != NULL) {
                /* Expired while running: the WireGuard interface and the DERP
                 * session hold the old key and cannot be re-keyed in place.
                 * The application restarts the instance. */
                ESP_LOGW(TAG, "RegisterResponse.NodeKeyExpired - the node key expired while running; "
                              "a new one is saved, the instance has to be restarted");
                ml->restart_requested = true;
                return -1;
            }
            ESP_LOGW(TAG, "RegisterResponse.NodeKeyExpired - the node key expired; "
                          "re-registering with a new one using the auth key");
            return -1;   /* -> COORD_RECONNECTING -> register again */
        }

        cJSON *url_j = cJSON_GetObjectItem(resp_json, "AuthURL");
        if (url_j && cJSON_IsString(url_j) && url_j->valuestring && *url_j->valuestring) {
            ESP_LOGW(TAG, "RegisterResponse.AuthURL set - authorization is pending. "
                          "Approve this node at: %s", url_j->valuestring);
        }

        /* Identity, for logging only. ID from User, name from Login (with the
         * User.DisplayName override applied if present) - as the reference does. */
        cJSON *user  = cJSON_GetObjectItem(resp_json, "User");
        cJSON *login = cJSON_GetObjectItem(resp_json, "Login");
        int id_val = 0;
        const char *name_val = "";
        if (user) {
            cJSON *id_j = cJSON_GetObjectItem(user, "ID");
            if (id_j && cJSON_IsNumber(id_j)) id_val = id_j->valueint;
        }
        if (login) {
            cJSON *n = cJSON_GetObjectItem(login, "DisplayName");
            if (!n || !cJSON_IsString(n) || !n->valuestring || !*n->valuestring)
                n = cJSON_GetObjectItem(login, "LoginName");
            if (n && cJSON_IsString(n) && n->valuestring) name_val = n->valuestring;
        }
        if (user) {   /* User.DisplayName overrides Login when non-empty */
            cJSON *dn = cJSON_GetObjectItem(user, "DisplayName");
            if (dn && cJSON_IsString(dn) && dn->valuestring && *dn->valuestring)
                name_val = dn->valuestring;
        }
        ml->register_user_id = id_val;
        strlcpy(ml->register_user_name, name_val, sizeof ml->register_user_name);

        if (id_val > 0 || *name_val) {
            ESP_LOGI(TAG, "Registered as User.ID=%d \"%s\"", id_val, name_val);
        } else {
            /* Normal for auth-key and tag-owned registrations. */
            ESP_LOGI(TAG, "Registered (no bound user - auth-key or tag-owned node)");
        }
    }

    /* Extract our VPN IP from Node.Addresses */
    cJSON *node = cJSON_GetObjectItem(resp_json, "Node");
    if (node) {
        cJSON *addresses = cJSON_GetObjectItem(node, "Addresses");
        if (addresses && cJSON_GetArraySize(addresses) > 0) {
            const char *addr = cJSON_GetArrayItem(addresses, 0)->valuestring;
            if (addr) {
                unsigned a, b, c, d;
                if (sscanf(addr, "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
                    ml->vpn_ip = (a << 24) | (b << 16) | (c << 8) | d;
                    char ip_str[16];
                    microlink_ip_to_str(ml->vpn_ip, ip_str);
                    ESP_LOGI(TAG, "Our VPN IP: %s", ip_str);
                }
            }
        }
        /* Parse self-node DERP region — try modern HomeDERP (int) first,
         * then fall back to legacy DERP string (format: "127.3.3.40:REGION") */
        /* Parse self-Node.HomeDERP just for logging — this field is only the
         * control plane's echo of whatever PreferredDERP we sent in our last
         * MapRequest (see tailscale Go semantics). We do NOT overwrite the
         * locally configured default region (ml->derp_region_default) from it,
         * because the configured value is what the user picked in /tailscale. */
        cJSON *home_derp = cJSON_GetObjectItem(node, "HomeDERP");
        if (home_derp && cJSON_IsNumber(home_derp) && home_derp->valueint > 0) {
            uint16_t echo = (uint16_t)home_derp->valueint;
            ESP_LOGI(TAG, "Server-echoed HomeDERP: %d (our PreferredDERP, not a separate suggestion)", echo);
            if (ml->derp_home_region == 0) ml->derp_home_region = echo;
        } else {
            cJSON *self_derp = cJSON_GetObjectItem(node, "DERP");
            if (self_derp && self_derp->valuestring) {
                ESP_LOGI(TAG, "Self-Node legacy DERP echo: %s", self_derp->valuestring);
                const char *colon = strrchr(self_derp->valuestring, ':');
                if (colon) {
                    int region = atoi(colon + 1);
                    if (region > 0 && ml->derp_home_region == 0) {
                        ml->derp_home_region = (uint16_t)region;
                    }
                }
            }
        }
        /* Netcheck (RTT measurement) and the "no region known" fallback both
         * need the DERPMap parsed first, so they run later — see the block
         * right after `ESP_LOGI(TAG, "DERPMap: parsed %d regions", ...)`. */
        cJSON *self_key = cJSON_GetObjectItem(node, "Key");
        if (self_key && self_key->valuestring) {
            ESP_LOGI(TAG, "Self-Node Key (from server): %s", self_key->valuestring);
            char our_key_hex[65];
            bytes_to_hex(ml->wg_public_key, 32, our_key_hex);
            ESP_LOGI(TAG, "Our WG pubkey (local):       nodekey:%s", our_key_hex);
        }
    }

    cJSON_Delete(resp_json);

    int64_t t_reg_done = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] Register total: %lld ms", (t_reg_done - t_reg_start) / 1000);

    return 0;
}
#undef REG_FREE_H2_RESP

/* ============================================================================
 * State: FETCH_PEERS - Send MapRequest, parse MapResponse
 * ========================================================================== */

/* Defined below with the long-poll reader; both map paths share one framed stream. */
static bool lp_acc_append(microlink_t *ml, const uint8_t *data, size_t len);

/* #48: set while a peer list is fed to parse_peers_from_map_response() one
 * element at a time (small-RAM mode), to keep its per-list log lines from
 * repeating for every peer. Coord task only. */
static bool s_peers_sliced;

/* A peer of the open list did not reach wg_mgr (allocation failed, malformed
 * key, queue full). The END marker then does not confirm a complete list, so
 * wg_mgr does not drop parked peers that may simply have been lost here. */
static bool s_list_add_lost;
/* The one-at-a-time path (map_sliced_peers) leaves its END marker to the
 * parse_peers_from_map_response() call on the rest of the message, so that
 * the message's PeersRemoved and patches are applied before the held adds. */
static bool s_sliced_end_pending;
static bool s_sliced_end_authoritative;
/* Sequence numbers of peer lists (ml_peer_update_t.list_seq): one per
 * MapResponse that carries a list, never 0. s_sliced_list_seq is the number
 * of the list map_sliced_peers() is sending. */
static uint32_t s_peer_list_seq;
static uint32_t s_sliced_list_seq;

static uint32_t next_peer_list_seq(void) {
    if (++s_peer_list_seq == 0) s_peer_list_seq = 1;
    return s_peer_list_seq;
}

/* Queue an ML_PEER_LIST_BEGIN / ML_PEER_LIST_END marker for wg_mgr. At END,
 * authoritative=true confirms the full list was read completely. */
static bool queue_peer_list_marker(microlink_t *ml, int action, bool authoritative,
                                   uint32_t list_seq) {
    ml_peer_update_t *m = ml_psram_calloc(1, sizeof(ml_peer_update_t));
    if (!m) return false;
    m->action = action;
    m->authoritative = authoritative;
    m->list_seq = list_seq;
    if (xQueueSend(ml->peer_update_queue, &m, pdMS_TO_TICKS(1000)) != pdTRUE) {
        free(m);
        return false;
    }
    return true;
}

/* peers_requested: the response answers the session's first map request, so a
 * missing "Peers" means an empty tailnet. Later long-poll responses may leave
 * "Peers" out although the tailnet has peers (it asks with OmitPeers=true). */
static void parse_peers_from_map_response(microlink_t *ml, cJSON *root, bool peers_requested) {
    /* Set when this call opened a peer list (not in the one-at-a-time path,
     * which frames the whole list itself). */
    bool list_open = false;
    /* This response's list number; the one-at-a-time path's single-peer
     * calls carry the number of the list map_sliced_peers() opened. */
    uint32_t list_seq = s_peers_sliced ? s_sliced_list_seq : 0;
    /* Cleared when any other entry of this response (a sweep removal, a
     * PeersRemoved entry, a patch) is lost on its way to wg_mgr: the table
     * then lacks part of it, and the response does not count as applied. */
    bool intact = true;
    /* While the node key is expired the control plane may answer with the
     * node and no peers (or an empty list), which is not the tailnet: such a
     * list sweeps nothing and does not count as applied. Node.Expired of this
     * response counts as well as the kept flag. */
    bool self_expired = ml->key_expired;
    {
        cJSON *self = cJSON_GetObjectItem(root, "Node");
        cJSON *ex = self ? cJSON_GetObjectItem(self, "Expired") : NULL;
        if (ex && cJSON_IsTrue(ex)) self_expired = true;
    }

    /* Retry a lost count marker. Not while the one-at-a-time path has a list
     * open: the marker would close that list early (map_sliced_peers retries
     * it before its BEGIN). */
    if (ml->netmap_count_pending && !s_peers_sliced && !s_sliced_end_pending &&
        queue_peer_list_marker(ml, ML_PEER_NETMAP_EMPTY, false, 0)) {
        ml->netmap_count_pending = false;
    }
    /* Try all field names used by Tailscale (copied from v1 lines 3176-3184):
     *   "Peers"        - Full peer list (initial Stream=false response)
     *   "PeersChanged" - Incremental updates (Stream=true long-poll)
     *   "peers"        - Lowercase fallback */
    /* A full "Peers" list is authoritative: the control plane expresses ACL
     * revocation by OMITTING a peer, never by sending PeersRemoved (#32).
     * "PeersChanged" is incremental — present entries only, no omission
     * semantics — so it must not trigger the sweep below. */
    bool authoritative = false;
    cJSON *peers = cJSON_GetObjectItem(root, "Peers");
    if (peers) authoritative = true;
    if (!peers) {
        peers = cJSON_GetObjectItem(root, "PeersChanged");
        if (peers && !s_peers_sliced) ESP_LOGI(TAG, "Using 'PeersChanged' field for peer list");
    }
    if (!peers) {
        peers = cJSON_GetObjectItem(root, "peers");
        if (peers) {
            authoritative = true;
            ESP_LOGI(TAG, "Using 'peers' (lowercase) field for peer list");
        }
    }
    if (!peers || !cJSON_IsArray(peers)) {
        /* Normal for delta updates (PeersRemoved, PeersChangedPatch only) */
        if (peers && !s_peers_sliced) s_list_add_lost = true;  /* not a usable list */
        goto check_removed;
    }

    int count = cJSON_GetArraySize(peers);
    if (!s_peers_sliced) ESP_LOGI(TAG, "MapResponse: %d peers", count);
    if (!s_peers_sliced) {
        s_list_add_lost = false;
        list_seq = next_peer_list_seq();
        list_open = queue_peer_list_marker(ml, ML_PEER_LIST_BEGIN, authoritative, list_seq);
    }

    /* #32 sweep: any table entry whose nodekey is absent from an
     * authoritative list gets queued for removal. This is what makes ACL
     * revocation (and any other silent omission — e.g. NVS-cached peers
     * from a previous control plane) actually reach the device. Queued
     * BEFORE the adds below: with a full peer table the slot of a departed
     * peer must be free before the peer that replaces it is added. A listed
     * peer is never swept, so the order does not matter for those. The
     * no-PSRAM path (parsed one at a time) only knows the full key list at
     * the end and sweeps there; a full table is covered by the offline-peer
     * eviction in add_peer(). */
    if (authoritative && !self_expired) {
        int swept = 0;
        for (int i = 0; i < ML_MAX_PEERS; i++) {
            if (!ml->peers[i].active) continue;

            bool present = false;
            cJSON *pj;
            cJSON_ArrayForEach(pj, peers) {
                cJSON *k = cJSON_GetObjectItem(pj, "Key");
                if (!k || !k->valuestring) continue;
                const char *hex = k->valuestring;
                if (strncmp(hex, "nodekey:", 8) == 0) hex += 8;
                uint8_t key[32];
                if (hex_to_bytes(hex, key, 32) != 32) continue;
                if (memcmp(key, ml->peers[i].public_key, 32) == 0) {
                    present = true;
                    break;
                }
            }
            if (present) continue;

            ml_peer_update_t *rm = ml_psram_calloc(1, sizeof(ml_peer_update_t));
            if (!rm) { intact = false; continue; }
            rm->action = ML_PEER_REMOVE;
            rm->list_seq = list_seq;
            memcpy(rm->public_key, ml->peers[i].public_key, 32);
            ESP_LOGI(TAG, "Peer sweep: %s not in authoritative netmap — removing",
                     ml->peers[i].hostname);
            if (xQueueSend(ml->peer_update_queue, &rm, pdMS_TO_TICKS(100)) != pdTRUE) {
                free(rm);
                intact = false;
            } else {
                swept++;
            }
        }
        if (swept > 0) {
            ESP_LOGI(TAG, "Peer sweep: %d stale peer(s) removed", swept);
        }
    }

    cJSON *peer;
    cJSON_ArrayForEach(peer, peers) {
        /* Allocate peer update (freed by wg_mgr after processing) */
        ml_peer_update_t *update = ml_psram_calloc(1, sizeof(ml_peer_update_t));
        if (!update) {
            s_list_add_lost = true;
            continue;
        }

        update->action = ML_PEER_ADD;
        update->list_seq = list_seq;

        /* NodeID — Tailscale int64 wire ID. Needed so PeersChangedPatch
         * deltas (which key off ID, not nodekey) can find the peer slot. */
        cJSON *id_item = cJSON_GetObjectItem(peer, "ID");
        if (id_item && cJSON_IsNumber(id_item)) {
            update->has_node_id = true;
            update->node_id = (uint64_t)(int64_t)id_item->valuedouble;
        }

        /* Hostname */
        cJSON *name = cJSON_GetObjectItem(peer, "Name");
        if (name && name->valuestring) {
            strncpy(update->hostname, name->valuestring, sizeof(update->hostname) - 1);
            /* Strip trailing dot from FQDN */
            size_t hlen = strlen(update->hostname);
            if (hlen > 0 && update->hostname[hlen - 1] == '.') {
                update->hostname[hlen - 1] = '\0';
            }
        }

        /* NodeKey: "nodekey:HEX..." */
        cJSON *key = cJSON_GetObjectItem(peer, "Key");
        const char *node_hex = (key && key->valuestring) ? key->valuestring : NULL;
        if (node_hex && strncmp(node_hex, "nodekey:", 8) == 0) node_hex += 8;
        if (hex_to_bytes(node_hex, update->public_key, 32) != 32) {
            ESP_LOGW(TAG, "peer with malformed node key skipped");
            s_list_add_lost = true;
            free(update);
            continue;
        }

        /* DiscoKey: "discokey:HEX..." */
        cJSON *disco = cJSON_GetObjectItem(peer, "DiscoKey");
        if (disco && disco->valuestring) {
            const char *hex = disco->valuestring;
            if (strncmp(hex, "discokey:", 9) == 0) hex += 9;
            if (hex_to_bytes(hex, update->disco_key, 32) != 32) {
                ESP_LOGW(TAG, "peer with malformed disco key skipped");
                s_list_add_lost = true;
                free(update);
                continue;
            }
        }

        /* VPN IP from Addresses */
        cJSON *addresses = cJSON_GetObjectItem(peer, "Addresses");
        if (addresses && cJSON_GetArraySize(addresses) > 0) {
            const char *addr = cJSON_GetArrayItem(addresses, 0)->valuestring;
            if (addr) {
                unsigned a, b, c, d;
                /* Handle CIDR notation (e.g., "100.64.1.2/32") */
                if (sscanf(addr, "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
                    update->vpn_ip = (a << 24) | (b << 16) | (c << 8) | d;
                }
            }
        }

        /* DERP region — try modern HomeDERP (int) first, then legacy DERP string */
        cJSON *peer_home_derp = cJSON_GetObjectItem(peer, "HomeDERP");
        if (peer_home_derp && cJSON_IsNumber(peer_home_derp) && peer_home_derp->valueint > 0) {
            update->derp_region = (uint16_t)peer_home_derp->valueint;
        } else {
            cJSON *derp = cJSON_GetObjectItem(peer, "DERP");
            if (derp && derp->valuestring) {
                /* Format: "127.3.3.40:N" where N is the region number */
                unsigned dr;
                if (sscanf(derp->valuestring, "127.3.3.40:%u", &dr) == 1) {
                    update->derp_region = (uint16_t)dr;
                }
            }
        }

        /* Endpoints */
        cJSON *endpoints = cJSON_GetObjectItem(peer, "Endpoints");
        if (endpoints) {
            int ep_count = 0;
            cJSON *ep;
            cJSON_ArrayForEach(ep, endpoints) {
                if (ep_count >= ML_MAX_ENDPOINTS) break;
                if (ep->valuestring) {
                    unsigned ea, eb, ec, ed, eport;
                    if (sscanf(ep->valuestring, "%u.%u.%u.%u:%u",
                               &ea, &eb, &ec, &ed, &eport) == 5) {
                        update->endpoints[ep_count].ip =
                            (ea << 24) | (eb << 16) | (ec << 8) | ed;
                        update->endpoints[ep_count].port = (uint16_t)eport;
                        update->endpoints[ep_count].is_ipv6 = false;
                        ep_count++;
                    }
                }
            }
            update->endpoint_count = ep_count;
        }

        /* Online — Tailscale netmap Node.Online tri-state pointer. Present
         * as a JSON bool only when the control plane reports a definitive
         * state; absent for unknown/historical nodes. */
        cJSON *online_item = cJSON_GetObjectItem(peer, "Online");
        if (online_item && (cJSON_IsTrue(online_item) || cJSON_IsFalse(online_item))) {
            update->has_online = true;
            update->online = cJSON_IsTrue(online_item);
        }

        /* AllowedIPs — Tailscale's control plane lists every prefix the peer
         * is authorised to claim. We pick three categories out of it:
         *   - "0.0.0.0/0"          → peer offers exit-node (admin-approved)
         *   - the peer's own /32   → ignored (it's already the vpn_ip)
         *   - everything else      → subnet-router advertisements (e.g.
         *                            192.168.50.0/24 from a home gateway peer);
         *                            stored for the accept-routes feature. */
        cJSON *aips = cJSON_GetObjectItem(peer, "AllowedIPs");
        if (aips && cJSON_IsArray(aips)) {
            cJSON *aip;
            cJSON_ArrayForEach(aip, aips) {
                const char *s = aip ? aip->valuestring : NULL;
                if (!s) continue;
                if (strcmp(s, "0.0.0.0/0") == 0) {
                    update->is_exit_node = true;
                    continue;
                }
                unsigned a, b, c, d, n;
                if (sscanf(s, "%u.%u.%u.%u/%u", &a, &b, &c, &d, &n) != 5) continue;
                if (a > 255 || b > 255 || c > 255 || d > 255 || n > 32) continue;
                uint32_t net = (a << 24) | (b << 16) | (c << 8) | d;
                /* Skip CGNAT-range /32s and /N — those are peer-self IPs. */
                if ((net & 0xFFC00000UL) == 0x64400000UL) continue;
                if (update->subnet_route_count < MICROLINK_MAX_PEER_ROUTES) {
                    update->subnet_routes[update->subnet_route_count].network = net;
                    update->subnet_routes[update->subnet_route_count].prefix_len = (uint8_t)n;
                    update->subnet_route_count++;
                }
            }
        }

        char ip_str[16];
        microlink_ip_to_str(update->vpn_ip, ip_str);
        ESP_LOGI(TAG, "  Peer: %s (%s) derp=%d eps=%d exit=%d",
                 update->hostname, ip_str, update->derp_region,
                 update->endpoint_count, update->is_exit_node);

        /* Send to wg_mgr task via queue */
        if (xQueueSend(ml->peer_update_queue, &update, pdMS_TO_TICKS(100)) != pdTRUE) {
            ESP_LOGW(TAG, "Peer update queue full, dropping %s", update->hostname);
            s_list_add_lost = true;
            free(update);
        }
    }

check_removed:
    /* Handle PeersRemoved (long-poll delta updates). Per tailcfg this is
     * []NodeID — integers — and that is what both Tailscale and Headscale
     * send ("PeersRemoved":[59]); the peer slot is resolved by node_id in
     * wg_mgr (#42). A nodekey-string element is still accepted as a
     * fallback, but no control plane is known to send that form. */
    cJSON *removed = cJSON_GetObjectItem(root, "PeersRemoved");
    if (removed && cJSON_IsArray(removed)) {
        int rm_count = cJSON_GetArraySize(removed);
        ESP_LOGI(TAG, "PeersRemoved: %d peers", rm_count);

        cJSON *key_item;
        cJSON_ArrayForEach(key_item, removed) {
            if (!cJSON_IsNumber(key_item) && !key_item->valuestring) continue;

            ml_peer_update_t *update = ml_psram_calloc(1, sizeof(ml_peer_update_t));
            if (!update) { intact = false; continue; }

            update->action = ML_PEER_REMOVE;

            if (cJSON_IsNumber(key_item)) {
                update->has_node_id = true;
                update->node_id = (uint64_t)(int64_t)key_item->valuedouble;
                ESP_LOGI(TAG, "  Remove peer: NodeID=%llu",
                         (unsigned long long)update->node_id);
            } else {
                const char *hex = key_item->valuestring;
                if (strncmp(hex, "nodekey:", 8) == 0) hex += 8;
                if (hex_to_bytes(hex, update->public_key, 32) != 32) {
                    free(update);
                    continue;
                }
                ESP_LOGI(TAG, "  Remove peer: %02x%02x%02x%02x...",
                         update->public_key[0], update->public_key[1],
                         update->public_key[2], update->public_key[3]);
            }

            if (xQueueSend(ml->peer_update_queue, &update, pdMS_TO_TICKS(100)) != pdTRUE) {
                free(update);
                intact = false;
            }
        }
    }

    /* Handle PeersChangedPatch — lightweight endpoint-only updates */
    /* PeersChangedPatch is a JSON ARRAY of PeerChange objects per Tailscale
     * spec (tailcfg.PeerChange). Each element identifies the peer by NodeID
     * (always present) and optionally Key (only on key rotation). The Online
     * field holds the netmap liveness flag. */
    cJSON *patches = cJSON_GetObjectItem(root, "PeersChangedPatch");
    if (patches && cJSON_IsArray(patches)) {
        ESP_LOGI(TAG, "PeersChangedPatch: %d delta(s)", cJSON_GetArraySize(patches));
        cJSON *patch;
        cJSON_ArrayForEach(patch, patches) {
            if (!cJSON_IsObject(patch)) continue;

            ml_peer_update_t *update = ml_psram_calloc(1, sizeof(ml_peer_update_t));
            if (!update) { intact = false; continue; }
            update->action = ML_PEER_UPDATE_ENDPOINT;

            /* NodeID is the primary peer key in PeersChangedPatch. */
            cJSON *id_item = cJSON_GetObjectItem(patch, "NodeID");
            if (id_item && cJSON_IsNumber(id_item)) {
                update->has_node_id = true;
                update->node_id = (uint64_t)(int64_t)id_item->valuedouble;
            }

            /* Key (nodekey) — only sent when the peer rotates keys. */
            cJSON *key_item = cJSON_GetObjectItem(patch, "Key");
            if (key_item && key_item->valuestring) {
                const char *hex = key_item->valuestring;
                if (strncmp(hex, "nodekey:", 8) == 0) hex += 8;
                if (hex_to_bytes(hex, update->public_key, 32) != 32) {
                    free(update);
                    continue;
                }
            }

            /* DERP region. */
            cJSON *patch_derp_region = cJSON_GetObjectItem(patch, "DERPRegion");
            if (patch_derp_region && cJSON_IsNumber(patch_derp_region) && patch_derp_region->valueint > 0) {
                update->derp_region = (uint16_t)patch_derp_region->valueint;
            }

            /* Endpoints — netip.AddrPort array, rendered as "ip:port" strings. */
            cJSON *endpoints = cJSON_GetObjectItem(patch, "Endpoints");
            if (endpoints && cJSON_IsArray(endpoints)) {
                int ep_count = 0;
                cJSON *ep;
                cJSON_ArrayForEach(ep, endpoints) {
                    if (ep_count >= ML_MAX_ENDPOINTS) break;
                    if (ep->valuestring) {
                        unsigned ea, eb, ec, ed, eport;
                        if (sscanf(ep->valuestring, "%u.%u.%u.%u:%u",
                                   &ea, &eb, &ec, &ed, &eport) == 5) {
                            update->endpoints[ep_count].ip =
                                (ea << 24) | (eb << 16) | (ec << 8) | ed;
                            update->endpoints[ep_count].port = (uint16_t)eport;
                            update->endpoints[ep_count].is_ipv6 = false;
                            ep_count++;
                        }
                    }
                }
                update->endpoint_count = ep_count;
            }

            /* Online (*bool) — netmap liveness delta. */
            cJSON *online_item = cJSON_GetObjectItem(patch, "Online");
            if (online_item && (cJSON_IsTrue(online_item) || cJSON_IsFalse(online_item))) {
                update->has_online = true;
                update->online = cJSON_IsTrue(online_item);
            }

            ESP_LOGI(TAG, "  Patch: NodeID=%llu eps=%d derp=%d online=%s",
                     (unsigned long long)update->node_id, update->endpoint_count,
                     update->derp_region,
                     update->has_online ? (update->online ? "true" : "false") : "-");

            if (xQueueSend(ml->peer_update_queue, &update, pdMS_TO_TICKS(100)) != pdTRUE) {
                free(update);
                intact = false;
            }
        }
    }

    /* Applied in full: a full list, every entry of the response queued.
     * ML_PEER_LIST_END carries it, so wg_mgr counts the netmap once the
     * entries ahead of the marker are in the table. A peer lost on the way
     * (allocation, malformed key, full queue) is missing from what wg_mgr
     * sees, so the list must not count as full. An empty tailnet sends "Node"
     * without "Peers" and counts through ML_PEER_NETMAP_EMPTY. The calls
     * map_sliced_peers() makes for single peers send no marker. */
    if (s_peers_sliced) return;
    if (self_expired && (authoritative || (s_sliced_end_pending && s_sliced_end_authoritative))) {
        ESP_LOGW(TAG, "Peer list with an expired node key — peers missing from it are kept");
    }
    if (list_open) {
        bool applied = authoritative && !s_list_add_lost && intact && !self_expired;
        if (authoritative && s_list_add_lost) {
            ESP_LOGW(TAG, "Peer list: not every listed peer was queued — not treated as complete");
        }
        if (!queue_peer_list_marker(ml, ML_PEER_LIST_END, applied, list_seq) && applied) {
            ml->netmap_count_pending = true;
        }
    } else if (s_sliced_end_pending) {
        /* The one-at-a-time path's list: closed here, after this message's
         * PeersRemoved and patches. */
        s_sliced_end_pending = false;
        bool applied = s_sliced_end_authoritative && !s_list_add_lost && intact && !self_expired;
        if (s_sliced_end_authoritative && s_list_add_lost) {
            ESP_LOGW(TAG, "Peer list: not every listed peer was queued — not treated as complete");
        }
        if (!queue_peer_list_marker(ml, ML_PEER_LIST_END, applied, s_sliced_list_seq) &&
            applied) {
            ml->netmap_count_pending = true;
        }
    } else {
        bool applied = peers && authoritative && !s_list_add_lost && intact && !self_expired;
        bool empty_netmap = peers_requested && !peers && intact && !self_expired &&
                            cJSON_GetObjectItem(root, "Node") && !removed && !patches;
        if ((applied || empty_netmap) &&
            !queue_peer_list_marker(ml, ML_PEER_NETMAP_EMPTY, false, 0)) {
            ml->netmap_count_pending = true;
        }
    }
}

/* Add Endpoints + EndpointTypes arrays to a MapRequest JSON object.
 * Includes: WiFi LAN endpoint (type=Local), STUN IPv4 (type=STUN),
 * STUN IPv6 (type=STUN). Returns number of endpoints added. */
static int add_endpoints_to_json(microlink_t *ml, cJSON *root) {
    int count = 0;
    cJSON *ep_array = cJSON_AddArrayToObject(root, "Endpoints");
    cJSON *et_array = cJSON_AddArrayToObject(root, "EndpointTypes");
    if (!ep_array || !et_array) return 0;

    /* LAN endpoint (WiFi STA) */
    esp_netif_t *sta_netif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    if (sta_netif) {
        esp_netif_ip_info_t ip_info;
        if (esp_netif_get_ip_info(sta_netif, &ip_info) == ESP_OK && ip_info.ip.addr != 0) {
            uint32_t local_ip = ntohl(ip_info.ip.addr);
            char ep_str[32];
            snprintf(ep_str, sizeof(ep_str), "%lu.%lu.%lu.%lu:%u",
                     (unsigned long)((local_ip >> 24) & 0xFF),
                     (unsigned long)((local_ip >> 16) & 0xFF),
                     (unsigned long)((local_ip >> 8) & 0xFF),
                     (unsigned long)(local_ip & 0xFF),
                     ml->disco_local_port);
            cJSON_AddItemToArray(ep_array, cJSON_CreateString(ep_str));
            cJSON_AddItemToArray(et_array, cJSON_CreateNumber(1));  /* EndpointLocal */
            count++;
        }
    }

    /* PPP endpoint (cellular) — use STUN-discovered public IP as our endpoint */
    /* (PPP netif doesn't have a useful local IP for peers — it's behind CGNAT) */

    /* STUN public endpoint (IPv4) */
    if (ml->stun_public_ip != 0) {
        uint32_t pub_ip = ml->stun_public_ip;
        uint16_t pub_port = ml->stun_public_port ? ml->stun_public_port : ml->disco_local_port;
        char ep_str[32];
        snprintf(ep_str, sizeof(ep_str), "%lu.%lu.%lu.%lu:%u",
                 (unsigned long)((pub_ip >> 24) & 0xFF),
                 (unsigned long)((pub_ip >> 16) & 0xFF),
                 (unsigned long)((pub_ip >> 8) & 0xFF),
                 (unsigned long)(pub_ip & 0xFF),
                 pub_port);
        cJSON_AddItemToArray(ep_array, cJSON_CreateString(ep_str));
        cJSON_AddItemToArray(et_array, cJSON_CreateNumber(2));  /* EndpointSTUN */
        count++;
    }

    /* STUN public endpoint (IPv6) — only include if it's a real IPv6 address,
     * not an IPv4-mapped IPv6 (::ffff:x.x.x.x) which is redundant with IPv4. */
    if (ml->stun_has_ipv6) {
        const uint8_t *a = ml->stun_public_ip6;
        /* Check for IPv4-mapped prefix: first 10 bytes zero, bytes 10-11 = 0xff */
        static const uint8_t v4mapped_prefix[12] = {0,0,0,0, 0,0,0,0, 0,0,0xff,0xff};
        bool is_v4mapped = (memcmp(a, v4mapped_prefix, 12) == 0);
        if (!is_v4mapped) {
            uint16_t port6 = ml->stun_public_port6 ? ml->stun_public_port6 : ml->disco_local_port;
            char ep6_str[64];
            snprintf(ep6_str, sizeof(ep6_str),
                     "[%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x]:%u",
                     a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7],
                     a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15],
                     port6);
            cJSON_AddItemToArray(ep_array, cJSON_CreateString(ep6_str));
            cJSON_AddItemToArray(et_array, cJSON_CreateNumber(2));  /* EndpointSTUN */
            count++;
        }
    }

    if (count > 0) {
        ESP_LOGI(TAG, "MapRequest includes %d endpoint(s)", count);
    }
    return count;
}

/* Parse the DERPMap (regions + nodes) out of a MapResponse and refresh the
 * netcheck / home-region selection. Shared by the non-streaming initial
 * fetch and the streaming long-poll path — Headscale >= 0.26 no longer
 * serves a netmap on non-streaming MapRequests, so the first (full)
 * MapResponse, DERPMap included, arrives on the long-poll stream instead.
 * No-op when the JSON carries no DERPMap. Returns true when at least one
 * region was parsed. */
/* One region of a DERPMap into the next free ml->derp_regions[] slot. */
static void derp_map_add_region(microlink_t *ml, cJSON *region_obj) {
    if (ml->derp_region_count >= ML_MAX_DERP_REGIONS) return;
    ml_derp_region_t *r = &ml->derp_regions[ml->derp_region_count];
    memset(r, 0, sizeof(*r));

    cJSON *rid = cJSON_GetObjectItem(region_obj, "RegionID");
    if (rid) r->region_id = (uint16_t)rid->valuedouble;

    cJSON *rcode = cJSON_GetObjectItem(region_obj, "RegionCode");
    if (rcode && rcode->valuestring) {
        strncpy(r->code, rcode->valuestring, sizeof(r->code) - 1);
    }

    cJSON *rname = cJSON_GetObjectItem(region_obj, "RegionName");
    if (rname && rname->valuestring) {
        strncpy(r->name, rname->valuestring, sizeof(r->name) - 1);
    }

    cJSON *avoid = cJSON_GetObjectItem(region_obj, "Avoid");
    if (avoid && cJSON_IsTrue(avoid)) r->avoid = true;

    /* Parse nodes */
    cJSON *nodes = cJSON_GetObjectItem(region_obj, "Nodes");
    if (nodes) {
        cJSON *node_obj;
        cJSON_ArrayForEach(node_obj, nodes) {
            if (r->node_count >= ML_MAX_DERP_NODES) break;
            ml_derp_node_t *n = &r->nodes[r->node_count];
            memset(n, 0, sizeof(*n));

            cJSON *hn = cJSON_GetObjectItem(node_obj, "HostName");
            if (hn && hn->valuestring) {
                strncpy(n->hostname, hn->valuestring, sizeof(n->hostname) - 1);
            }

            cJSON *ip4 = cJSON_GetObjectItem(node_obj, "IPv4");
            if (ip4 && ip4->valuestring) {
                strncpy(n->ipv4, ip4->valuestring, sizeof(n->ipv4) - 1);
            }

            cJSON *ip6 = cJSON_GetObjectItem(node_obj, "IPv6");
            if (ip6 && ip6->valuestring) {
                strncpy(n->ipv6, ip6->valuestring, sizeof(n->ipv6) - 1);
            }

            cJSON *sp = cJSON_GetObjectItem(node_obj, "STUNPort");
            if (sp) n->stun_port = (uint16_t)sp->valuedouble;

            cJSON *dp = cJSON_GetObjectItem(node_obj, "DERPPort");
            if (dp) n->derp_port = (uint16_t)dp->valuedouble;

            cJSON *so = cJSON_GetObjectItem(node_obj, "STUNOnly");
            if (so && cJSON_IsTrue(so)) n->stun_only = true;

            r->node_count++;
        }
    }

    ESP_LOGI(TAG, "  DERP region %d (%s): %d nodes%s",
             r->region_id, r->code, r->node_count,
             r->avoid ? " [avoid]" : "");
    for (int ni = 0; ni < r->node_count; ni++) {
        ESP_LOGI(TAG, "    node: %s (v4=%s v6=%s stun=%d derp=%d%s)",
                 r->nodes[ni].hostname,
                 r->nodes[ni].ipv4[0] ? r->nodes[ni].ipv4 : "-",
                 r->nodes[ni].ipv6[0] ? r->nodes[ni].ipv6 : "-",
                 r->nodes[ni].stun_port ? r->nodes[ni].stun_port : 3478,
                 r->nodes[ni].derp_port ? r->nodes[ni].derp_port : 443,
                 r->nodes[ni].stun_only ? " stun-only" : "");
    }

    ml->derp_region_count++;
}

/* After the last region: log, refresh the netcheck measurements and apply the
 * home-region policy. */
static bool derp_map_finish(microlink_t *ml) {
    ESP_LOGI(TAG, "DERPMap: parsed %d regions", ml->derp_region_count);

    /* Netcheck: measure RTT to every known DERP region via STUN (only with
     * netcheck_override_enabled - without it nothing reads the result).
     * Whether we then override the control-plane HomeDERP is gated
     * by two policy knobs (microlink_config_t):
     *   netcheck_override_enabled  — kill switch
     *   netcheck_override_threshold_ms — stickiness of the region in
     *       use once this run has picked one: leave it only for a
     *       region at least N ms and a third faster. */
    if (ml->derp_region_count > 0) {
        /* The control plane re-sends the DERPMap on the stream (the first
         * update after the initial map on Tailscale SaaS, every map on
         * Headscale). The netcheck runs on this task and holds the stream
         * for its whole sweep, so an unchanged map within half an hour
         * reuses the last measurement - a changed one (regions added or
         * removed, a region newly marked Avoid, node hostnames, ports or the
         * STUN-only flag) still gets a fresh sweep: all of these decide
         * which region the sweep may pick. */
        uint32_t fp = 2166136261u;
        for (int r = 0; r < ml->derp_region_count; r++) {
            const ml_derp_region_t *reg = &ml->derp_regions[r];
            fp = (fp ^ reg->region_id) * 16777619u;
            fp = (fp ^ (reg->avoid ? 1u : 0u)) * 16777619u;
            for (int j = 0; j < reg->node_count; j++) {
                for (const char *c = reg->nodes[j].hostname; *c; c++) fp = (fp ^ (uint8_t)*c) * 16777619u;
                fp = (fp ^ 0xFFu) * 16777619u;   /* end of hostname */
                fp = (fp ^ reg->nodes[j].stun_port) * 16777619u;
                fp = (fp ^ reg->nodes[j].derp_port) * 16777619u;
                fp = (fp ^ (reg->nodes[j].stun_only ? 1u : 0u)) * 16777619u;
            }
        }
        uint64_t now_ms = ml_get_time_ms();
        uint16_t measured;
        if (!ml->config.netcheck_override_enabled) {
            /* Without the override nothing reads the measurement: the home
             * region is derp_region or the built-in default, and the per-region
             * latencies are only exposed by microlink_get_derp_rtts(), which
             * the component does not call (the public endpoint comes
             * from the STUN probe of the coordination task, not from this
             * sweep). Skip it - one STUN probe per region on every connect,
             * a few seconds at boot. */
            measured = 0;
        } else if (ml->derp_region_count == 1) {
            /* One region (a self-hosted control plane with its embedded
             * relay): there is nothing to choose between, and its STUN port
             * is often not reachable at all - the sweep then ran its whole
             * budget on every connect for a result that was never used. */
            measured = ml->derp_regions[0].region_id;
            ESP_LOGI(TAG, "DERPMap has a single region (%u) - no latency check needed", measured);
        } else if (ml->netcheck_done_ms != 0 && fp == ml->netcheck_map_fp &&
                   now_ms - ml->netcheck_done_ms < 30 * 60 * 1000ULL) {
            measured = ml->netcheck_best;
            ESP_LOGI(TAG, "DERPMap unchanged (%d regions) - keeping the netcheck from %lu s ago (best region %u)",
                     ml->derp_region_count, (unsigned long)((now_ms - ml->netcheck_done_ms) / 1000), measured);
        } else {
            measured = ml_netcheck_pick_best_derp(ml);
            if (measured != 0) {   /* 0 = nothing answered or stop requested: measure again next time */
                ml->netcheck_map_fp = fp;
                ml->netcheck_done_ms = ml_get_time_ms();
                ml->netcheck_best = measured;
            }
        }
        uint16_t cp = ml->derp_region_default;
        /* Compare with the region in use NOW (the configured default before
         * the first pick), not with the default every time: two regions that
         * both beat the default by more than the threshold used to be picked
         * alternately from netmap to netmap, each pick a relay reconnect
         * (Csontikka/microlink 7a099c1). */
        uint16_t cur = ml->derp_home_region ? ml->derp_home_region : cp;

        if (!ml->config.netcheck_override_enabled) {
            ESP_LOGI(TAG, "Netcheck override disabled by config — no latency check, home DERP stays %u (%s)", cur,
                     ml->config.preferred_derp_region ? "set in config" : "built-in default");
        } else if (measured > 0 && measured != cur) {
            /* Look up RTTs from ml->derp_rtt_ms (aligned with derp_regions[]). */
            uint16_t measured_rtt = 0, cur_rtt = 0;
            bool cur_in_map = false, cur_usable = true;
            for (int r = 0; r < ml->derp_region_count; r++) {
                if (ml->derp_regions[r].region_id == measured) measured_rtt = ml->derp_rtt_ms[r];
                if (ml->derp_regions[r].region_id == cur) {
                    cur_rtt = ml->derp_rtt_ms[r];
                    cur_in_map = true;
                    cur_usable = ml_netcheck_region_can_be_home(&ml->derp_regions[r]);
                }
            }
            /* The rule of the reference client (net/netcheck,
             * addReportHistoryAndSetPreferredDERP). The first pick takes the
             * fastest region as it is: `cur` is then only the built-in
             * default or what an earlier boot had announced, nothing this
             * run chose. After that the region in use is sticky, see
             * ml_netcheck_keep_current(). */
            bool first_pick = !ml->netcheck_home_picked;
            /* A region the control plane has dropped from the map is gone even
             * while the old relay connection is still open: peers can no longer
             * look it up, so it must not hold the home region.
             * The same goes for one that may no longer be a home region -
             * the control plane now marks it Avoid, or its nodes have become
             * STUN-only: the sweep no longer offers it, and being the region
             * in use must not keep it either (#92). */
            bool cur_reachable = cur_in_map && cur_usable && (cur_rtt > 0 || ml->derp.connected);
            uint32_t min_gain = ml->config.netcheck_override_threshold_ms;
            if (first_pick || !ml_netcheck_keep_current(cur_rtt, measured_rtt, cur_reachable, min_gain)) {
                if (first_pick) {
                    ESP_LOGI(TAG, "Netcheck override: first pick, home DERP %u (%ums) -> %u (%ums), the fastest region",
                             cur, cur_rtt, measured, measured_rtt);
                } else if (!cur_usable) {
                    ESP_LOGI(TAG, "Netcheck override: home DERP %u may no longer be a home region (marked Avoid, or no relay node) -> %u (%ums)",
                             cur, measured, measured_rtt);
                } else if (!cur_reachable) {
                    ESP_LOGI(TAG, "Netcheck override: home DERP %u did not answer -> %u (%ums)",
                             cur, measured, measured_rtt);
                } else {
                    ESP_LOGI(TAG, "Netcheck override: home DERP %u (%ums) -> %u (%ums), at least %lums and a third faster",
                             cur, cur_rtt, measured, measured_rtt, (unsigned long)min_gain);
                }
                ml->derp_home_region = measured;
                ml->netcheck_home_picked = true;
                /* The control plane learns the new home with the next Hostinfo
                 * (endpoint update), and the relay connection follows: the
                 * home relay is where peers send to us, so sitting on the old
                 * one would lose relayed traffic until the next reconnect. */
                ml->netinfo_dirty = true;
                if (ml->derp.connected) {
                    ESP_LOGW(TAG, "Home relay region %u -> %u: reconnecting the relay", cur, measured);
                    xEventGroupSetBits(ml->events, ML_EVT_DERP_RECONNECT);
                }
            } else {
                ESP_LOGI(TAG, "Netcheck found %u (%ums) faster than home DERP %u (%ums), but not by %lums and a third — staying",
                         measured, measured_rtt, cur, cur_rtt, (unsigned long)min_gain);
            }
        } else if (measured > 0 && measured == cur) {
            ml->derp_home_region = measured;
            ml->netcheck_home_picked = true;
        }
    }

    /* Set the *default* region (= user pick from /tailscale form, or
     * ML_DERP_REGION compile-time fallback if the user hasn't picked
     * one). The control plane itself never sends an independent
     * suggestion (it just echoes our PreferredDERP), so we drive this
     * locally. The GUI uses derp_region_default to render the "default"
     * marker; the active home region (derp_home_region) is what
     * netcheck may have overridden. */
    uint16_t cfg_pref = ml->config.preferred_derp_region;
    ml->derp_region_default = cfg_pref ? cfg_pref : ML_DERP_REGION;

    if (ml->derp_home_region == 0) {
        ml->derp_home_region = ml->derp_region_default;
        ESP_LOGI(TAG, "Home DERP region: %d (boot default)", ml->derp_home_region);
    }

    return ml->derp_region_count > 0;
}

static bool parse_derp_map_from_response(microlink_t *ml, cJSON *map_json) {
    cJSON *derp_map = cJSON_GetObjectItem(map_json, "DERPMap");
    if (!derp_map) return false;
    cJSON *regions = cJSON_GetObjectItem(derp_map, "Regions");
    if (!regions) return false;

    ml->derp_region_count = 0;
    cJSON *region_obj;
    cJSON_ArrayForEach(region_obj, regions) {
        if (ml->derp_region_count >= ML_MAX_DERP_REGIONS) break;
        derp_map_add_region(ml, region_obj);
    }
    return derp_map_finish(ml);
}

/* ============================================================================
 * #48: small-RAM netmap parsing
 *
 * cJSON turns a netmap into a tree several times the size of its text - a
 * 29 KB map from a 14-node tailnet does not fit the ~75 KB an ESP32-C3 has
 * left. With no PSRAM the text is therefore walked with the allocation-free
 * slicer (ml_json_slices.h) and handed to the SAME consumers in pieces:
 *   - a small root holding only the members they read directly,
 *   - the peer list one peer at a time,
 *   - the DERPMap one region at a time.
 * Members nobody reads (DNSConfig, PacketFilters, UserProfiles, ...) are never
 * parsed. The approach is from gbertsch's reference patch in #48.
 * ========================================================================== */

/* The message currently being applied; NULL outside small-RAM mode. Coord task only. */
static char *s_map_text;
static size_t s_map_text_len;

/* cJSON_Parse one slice of the (writable, NUL-terminable) message text. */
static cJSON *map_parse_slice(ml_json_slice v) {
    char *end = (char *)v.end;
    char saved = *end;
    *end = '\0';
    cJSON *item = cJSON_Parse(v.begin);
    *end = saved;
    return item;
}

/* Find one top-level member; value.begin stays NULL when it is absent. */
static bool map_find_member(const char *json, size_t len, const char *name, ml_json_slice *value) {
    ml_json_object it;
    ml_json_slice k, v;
    value->begin = value->end = NULL;
    if (!ml_json_object_init(&it, (ml_json_slice){json, json + len})) return false;
    while (ml_json_object_next(&it, &k, &v)) {
        if (ml_json_key_is(k, name)) { *value = v; return true; }
    }
    return true;
}

/* A root object with only the small members the consumers look up by name. */
static cJSON *map_parse_small_root(char *json, size_t len) {
    static const char *const keep[] = { "Node", "PeersRemoved", "PeersChangedPatch",
                                       "ControlTime" /* self_node_expiry() */ };
    ml_json_object it;
    ml_json_slice k, v;
    if (!ml_json_object_init(&it, (ml_json_slice){json, json + len})) return NULL;
    cJSON *root = cJSON_CreateObject();
    if (!root) return NULL;
    while (ml_json_object_next(&it, &k, &v)) {
        for (size_t i = 0; i < sizeof(keep) / sizeof(keep[0]); i++) {
            if (!ml_json_key_is(k, keep[i])) continue;
            cJSON *item = map_parse_slice(v);
            if (!item || !cJSON_AddItemToObject(root, keep[i], item)) {
                cJSON_Delete(item);
                cJSON_Delete(root);
                return NULL;
            }
            break;
        }
    }
    return root;
}

/* The peer list of the current message, one peer at a time. Each peer goes
 * through parse_peers_from_map_response() as a one-element "PeersChanged"
 * list (identical add path, no omission semantics); the #32 sweep of an
 * authoritative list is then done here from the collected node keys. */
static void map_sliced_peers(microlink_t *ml) {
    if (!s_map_text) return;
    ml_json_slice list;
    bool authoritative = true;
    if (!map_find_member(s_map_text, s_map_text_len, "Peers", &list)) return;
    if (!list.begin) {
        map_find_member(s_map_text, s_map_text_len, "PeersChanged", &list);
        authoritative = false;
    }
    if (!list.begin) {
        map_find_member(s_map_text, s_map_text_len, "peers", &list);
        authoritative = true;
    }
    ml_json_array it;
    if (!list.begin || !ml_json_array_init(&it, list)) return;

    uint8_t *keys = NULL;       /* 32 bytes per listed peer, for the sweep */
    int key_count = 0;
    bool keys_complete = true;  /* never sweep from an incomplete list */
    int count = 0;
    ml_json_slice el;
    if (ml->netmap_count_pending &&
        queue_peer_list_marker(ml, ML_PEER_NETMAP_EMPTY, false, 0)) {
        ml->netmap_count_pending = false;
    }
    s_list_add_lost = false;
    s_sliced_end_pending = false;
    s_sliced_list_seq = next_peer_list_seq();
    bool list_open = queue_peer_list_marker(ml, ML_PEER_LIST_BEGIN, authoritative,
                                            s_sliced_list_seq);
    s_peers_sliced = true;
    while (ml_json_array_next(&it, &el)) {
        cJSON *peer = map_parse_slice(el);
        if (!peer) {
            ESP_LOGW(TAG, "peer %d of the netmap failed to parse (out of memory?) - skipped", count);
            keys_complete = false;
            count++;
            continue;
        }
        if (authoritative) {
            cJSON *k = cJSON_GetObjectItem(peer, "Key");
            uint8_t *grown = (k && k->valuestring) ? realloc(keys, (size_t)(key_count + 1) * 32) : NULL;
            if (grown) {
                const char *hex = k->valuestring;
                if (strncmp(hex, "nodekey:", 8) == 0) hex += 8;
                keys = grown;
                if (hex_to_bytes(hex, keys + (size_t)key_count * 32, 32) == 32) {
                    key_count++;
                } else {
                    keys_complete = false;
                }
            } else if (k && k->valuestring) {
                keys_complete = false;
            }
        }
        cJSON *chunk = cJSON_CreateObject();
        cJSON *arr = chunk ? cJSON_AddArrayToObject(chunk, "PeersChanged") : NULL;
        if (arr && cJSON_AddItemToArray(arr, peer)) {
            parse_peers_from_map_response(ml, chunk, false);
        } else {
            cJSON_Delete(peer);
            keys_complete = false;
        }
        cJSON_Delete(chunk);
        count++;
    }
    s_peers_sliced = false;
    ESP_LOGI(TAG, "MapResponse: %d peers (%s, parsed one at a time)", count,
             authoritative ? "full list" : "PeersChanged");

    /* Not with an expired node key: see self_expired in
     * parse_peers_from_map_response() (the caller has read this message's
     * Node already). */
    if (authoritative && keys_complete && !ml->key_expired) {
        int swept = 0;
        for (int i = 0; i < ML_MAX_PEERS; i++) {
            if (!ml->peers[i].active) continue;
            bool present = false;
            for (int j = 0; j < key_count && !present; j++) {
                present = memcmp(keys + (size_t)j * 32, ml->peers[i].public_key, 32) == 0;
            }
            if (present) continue;
            ml_peer_update_t *rm = ml_psram_calloc(1, sizeof(ml_peer_update_t));
            if (!rm) { s_list_add_lost = true; continue; }   /* not applied */
            rm->action = ML_PEER_REMOVE;
            rm->list_seq = s_sliced_list_seq;
            memcpy(rm->public_key, ml->peers[i].public_key, 32);
            ESP_LOGI(TAG, "Peer sweep: %s not in authoritative netmap — removing",
                     ml->peers[i].hostname);
            if (xQueueSend(ml->peer_update_queue, &rm, pdMS_TO_TICKS(100)) != pdTRUE) {
                free(rm);
                s_list_add_lost = true;
            } else {
                swept++;
            }
        }
        if (swept > 0) ESP_LOGI(TAG, "Peer sweep: %d stale peer(s) removed", swept);
    } else if (authoritative && !keys_complete) {
        ESP_LOGW(TAG, "Peer sweep skipped: the peer list could not be read completely");
    }
    /* END goes out after the rest of the message (PeersRemoved, patches) has
     * been parsed: see s_sliced_end_pending. */
    /* Also when BEGIN could not be queued: the END then reaches a closed
     * list and only admits parked peers, and the message is not counted as
     * an empty netmap. */
    s_sliced_end_pending = true;
    s_sliced_end_authoritative = list_open && authoritative && keys_complete;
    free(keys);
}

/* The DERPMap of the current message, one region at a time. Returns true if
 * the message carried one (same meaning as parse_derp_map_from_response). */
static bool map_sliced_derp(microlink_t *ml) {
    if (!s_map_text) return false;
    ml_json_slice derp, regions;
    if (!map_find_member(s_map_text, s_map_text_len, "DERPMap", &derp) || !derp.begin) return false;
    if (*derp.begin != '{') return false;
    if (!map_find_member(derp.begin, (size_t)(derp.end - derp.begin), "Regions", &regions) ||
        !regions.begin || *regions.begin != '{') return false;

    ml_json_object it;
    ml_json_slice k, v;
    if (!ml_json_object_init(&it, regions)) return false;
    const int previous_count = ml->derp_region_count;
    int failed = 0;
    ml->derp_region_count = 0;
    while (ml_json_object_next(&it, &k, &v)) {
        if (ml->derp_region_count >= ML_MAX_DERP_REGIONS) break;
        cJSON *region = map_parse_slice(v);
        if (!region) {
            failed++;
            continue;
        }
        derp_map_add_region(ml, region);
        cJSON_Delete(region);
    }
    if (failed > 0) {
        ESP_LOGW(TAG, "%d DERP region(s) failed to parse (out of memory?)", failed);
        if (ml->derp_region_count == 0) {
            /* Nothing was written, so the table is intact: keep the old one
             * rather than committing an empty map. */
            ml->derp_region_count = previous_count;
            return false;
        }
    }
    return derp_map_finish(ml);
}

/* Fetch + parse one full MapResponse (Node, peers, DERPMap).
 *
 * send_request=true: send a non-streaming (Stream=false) MapRequest on H2
 * stream 3 first — the classic initial fetch (Tailscale SaaS answers it
 * with a full netmap).
 * send_request=false: send nothing; read the MapResponse already in flight
 * on the just-opened long-poll stream — Headscale >= 0.26 answers the
 * non-streaming fetch with an empty body and only delivers the netmap on
 * the stream (see the empty-response branch below).
 *
 * Returns 0 = netmap parsed, 1 = empty response (send_request mode only),
 * -1 = error. */
static int do_map_exchange(microlink_t *ml, ml_noise_state_t *noise, bool send_request) {
    int64_t t_map_start = esp_timer_get_time();

    if (send_request) {
    /* Build MapRequest JSON */
    cJSON *root = cJSON_CreateObject();
    if (!root) return -1;

    cJSON_AddNumberToObject(root, "Version", ML_CTRL_PROTOCOL_VER);

    char key_hex[65];
    char key_str[80];
    bytes_to_hex(ml->wg_public_key, 32, key_hex);
    snprintf(key_str, sizeof(key_str), "nodekey:%s", key_hex);
    cJSON_AddStringToObject(root, "NodeKey", key_str);

    /* DiscoKey */
    bytes_to_hex(ml->disco_public_key, 32, key_hex);
    snprintf(key_str, sizeof(key_str), "discokey:%s", key_hex);
    cJSON_AddStringToObject(root, "DiscoKey", key_str);

    /* Stream=false for initial fetch */
    cJSON_AddBoolToObject(root, "Stream", false);
    cJSON_AddBoolToObject(root, "KeepAlive", true);
    cJSON_AddStringToObject(root, "Compress", "");  /* Disable compression */

    /* Hostinfo (NetInfo inside it) */
    {
        cJSON *hostinfo = build_hostinfo(ml);
        if (!hostinfo) { cJSON_Delete(root); return -1; }
        cJSON_AddItemToObject(root, "Hostinfo", hostinfo);
    }

    /* Include endpoints if STUN has already completed (Stream=false →
     * control plane processes these, unlike Stream=true with Version >= 68) */
    add_endpoints_to_json(ml, root);

    char *json_str = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!json_str) return -1;

    size_t json_len = strlen(json_str);
    ESP_LOGI(TAG, "MapRequest: %d bytes (Stream=false)", (int)json_len);

    /* Build H2 HEADERS + DATA, stream ID 3 (stream 1 was register) */
    uint8_t *h2_buf = ml_psram_malloc(json_len + 512);
    if (!h2_buf) { free(json_str); return -1; }

    int h2_pos = 0;

    int hdr_len = ml_h2_build_headers_frame(h2_buf + h2_pos, json_len + 512,
                                              "POST", "/machine/map",
                                              CTRL_HOST_HDR(ml), "application/json",
                                              3, false);
    if (hdr_len < 0) { free(json_str); free(h2_buf); return -1; }
    h2_pos += hdr_len;

    int data_len = ml_h2_build_data_frame(h2_buf + h2_pos, json_len + 512 - h2_pos,
                                            (uint8_t *)json_str, json_len,
                                            3, true);
    free(json_str);
    if (data_len < 0) { free(h2_buf); return -1; }
    h2_pos += data_len;

    if (noise_send(ml, noise, h2_buf, h2_pos) < 0) {
        free(h2_buf);
        return -1;
    }
    free(h2_buf);
    }  /* if (send_request) */

    int64_t t_map_sent = esp_timer_get_time();
    if (send_request) {
        ESP_LOGI(TAG, "[TIMING] MapRequest send: %lld ms", (t_map_sent - t_map_start) / 1000);
    }

    /* Read MapResponse - accumulate ALL decrypted Noise frames first, then parse H2.
     * This is critical because a single H2 frame can span multiple Noise frames
     * (v1 does the same with h2_buffer).
     * Smart timeout: extend to 60s for large tailnets (300+ peers = 240KB+). */
    /* One buffer for the whole exchange: Noise frames are decrypted straight
     * into it, and the HTTP/2 DATA payloads are later compacted in place to
     * become the JSON (#48 - this used to be an H2 buffer, a second JSON
     * buffer of the same size and a 64 KB per-frame scratch buffer, all alive
     * at once). With PSRAM it is the fixed Kconfig-sized allocation (default
     * 512 KB for 300+ peer tailnets); without, it grows with what arrives. */
    const bool small_ram = ml_small_ram();
    uint8_t *h2_recv = NULL;
    size_t h2_cap = 0;
    if (!small_ram) {
        h2_recv = ml_psram_malloc(ML_H2_BUFFER_SIZE);
        if (!h2_recv) {
            log_alloc_failure("MapResponse HTTP/2 receive buffer", ML_H2_BUFFER_SIZE);
            return -1;
        }
        h2_cap = ML_H2_BUFFER_SIZE;
    } else if (ml->map_reserve) {
        /* The buffer taken at init; from here on it is this exchange's own. */
        h2_recv = ml->map_reserve;
        h2_cap = ml->map_reserve_cap;
        ml->map_reserve = NULL;
        ml->map_reserve_cap = 0;
    }
    size_t h2_total = 0;
    size_t json_total = 0;

    /* Set extended recv timeout for large MapResponse (60 seconds) */
    struct timeval rcv_tv = { .tv_sec = 60, .tv_usec = 0 };
    ml_setsockopt(ml_conn_sockfd(ml), SOL_SOCKET, SO_RCVTIMEO, &rcv_tv, sizeof(rcv_tv));

    uint64_t recv_start_ms = ml_get_time_ms();
    uint64_t last_progress_ms = recv_start_ms;
    size_t window_consumed = 0;

    /* Read all Noise frames and accumulate decrypted H2 data.
     * Scan for H2 END_STREAM flag (0x01) on DATA frames to know when the
     * response is complete — without this, we wait for the full recv timeout
     * (60s) before proceeding, which dominates connection time on cellular. */
    bool got_end_stream = false;
    bool recv_desync = false;
    for (int read_count = 0; read_count < 200; read_count++) {
        /* Decrypt the next Noise frame directly behind what is already there. */
        int frame_len = noise_recv_into(ml, noise, &h2_recv, h2_total, &h2_cap,
                                        ML_H2_BUFFER_SIZE - 1, small_ram);
        if (frame_len == ML_NOISE_RECV_DESYNC) {
            recv_desync = true;
            break;
        }
        if (frame_len <= 0) {
            break;
        }
        h2_total += frame_len;
        window_consumed += frame_len;

        /* Scan newly accumulated data for H2 END_STREAM flag.
         * H2 frame header: 3 bytes length + 1 byte type + 1 byte flags + 4 bytes stream ID.
         * DATA frame type=0x00, END_STREAM flag=0x01.
         * We scan from the start each time since frames may span Noise boundaries. */
        size_t scan_pos = 0;
        size_t scan_data_total = 0;
        const uint8_t *first_data_payload = NULL;
        size_t first_data_len = 0;
        while (scan_pos + 9 <= h2_total) {
            uint32_t f_len = (h2_recv[scan_pos] << 16) | (h2_recv[scan_pos + 1] << 8) | h2_recv[scan_pos + 2];
            uint8_t f_type = h2_recv[scan_pos + 3];
            uint8_t f_flags = h2_recv[scan_pos + 4];

            if (scan_pos + 9 + f_len > h2_total) break;  /* Incomplete frame */

            if (f_type == 0x00 && (f_flags & 0x01)) {
                /* DATA frame with END_STREAM — response is complete */
                got_end_stream = true;
            }
            if (f_type == 0x01 && (f_flags & 0x01)) {
                /* HEADERS with END_STREAM — bodyless response (e.g. the empty
                 * answer Headscale >= 0.26 gives a non-streaming MapRequest).
                 * Don't sit out the 60s recv timeout waiting for DATA that
                 * will never come. */
                got_end_stream = true;
            }
            if (f_type == 0x00 && f_len > 0) {
                if (!first_data_payload) {
                    first_data_payload = h2_recv + scan_pos + 9;
                    first_data_len = f_len;
                }
                scan_data_total += f_len;
            }
            scan_pos += 9 + f_len;
        }

        /* Streaming responses (send_request=false) never carry END_STREAM —
         * the message boundary is the 4-byte length prefix in front of the
         * JSON body. Stop reading once the prefixed message is complete.
         *
         * The prefix is little-endian; this used to try both endiannesses and
         * take whichever looked larger, which could overestimate how long to
         * wait. See control/controlclient/direct.go:1303-1311, which this
         * series now follows everywhere else - reading it two ways here while
         * asserting one reading elsewhere was inconsistent. */
        if (!send_request && !got_end_stream &&
            first_data_payload && first_data_len >= 4) {
            uint32_t le = (uint32_t)first_data_payload[0] |
                          ((uint32_t)first_data_payload[1] << 8) |
                          ((uint32_t)first_data_payload[2] << 16) |
                          ((uint32_t)first_data_payload[3] << 24);
            uint32_t need = 0;
            if (le >= 2 && le < ML_JSON_BUFFER_SIZE) need = le;
            if (need > 0 && scan_data_total >= (size_t)need + 4) {
                ESP_LOGI(TAG, "Streamed MapResponse complete (%lu+4 bytes) after %d Noise frames",
                         (unsigned long)need, read_count + 1);
                got_end_stream = true;
            }
        }

        if (got_end_stream) {
            ESP_LOGI(TAG, "H2 END_STREAM detected after %d Noise frames (%dKB, %lums)",
                     read_count + 1, (int)(h2_total / 1024),
                     (unsigned long)(ml_get_time_ms() - recv_start_ms));
            break;
        }

        /* Progress logging every 5 seconds for large responses */
        uint64_t now = ml_get_time_ms();
        if (now - last_progress_ms > 5000) {
            ESP_LOGI(TAG, "MapResponse: received %dKB so far (%d frames, %lums elapsed)",
                     (int)(h2_total / 1024), read_count + 1,
                     (unsigned long)(now - recv_start_ms));
            last_progress_ms = now;
        }

        /* Proactive WINDOW_UPDATE at half our declared stream window to keep
         * the server sending. Must update BOTH connection-level (stream 0) AND
         * stream-level (stream 3) windows, otherwise the server stalls when
         * either window exhausts. Scaled to ML_H2_BUFFER_SIZE (our declared
         * INITIAL_WINDOW_SIZE) rather than a fixed 32 KB: with a buffer below
         * 64 KB the server exhausts our window before a fixed threshold ever
         * fires and the response stalls (upstream PR #35). */
        if (window_consumed >= ML_H2_BUFFER_SIZE / 2) {
            uint8_t wu_buf[26];  /* 2 WINDOW_UPDATE frames: 13 bytes each */
            int wu_len = ml_h2_build_window_update(wu_buf, 13, 0, (uint32_t)window_consumed);
            wu_len += ml_h2_build_window_update(wu_buf + wu_len, 13, 3, (uint32_t)window_consumed);
            if (wu_len > 0) {
                noise_send(ml, noise, wu_buf, wu_len);
            }
            window_consumed = 0;
        }
    }

    /* Restore normal recv timeout (5 seconds for long-poll) */
    rcv_tv.tv_sec = 5;
    ml_setsockopt(ml_conn_sockfd(ml), SOL_SOCKET, SO_RCVTIMEO, &rcv_tv, sizeof(rcv_tv));

    if (recv_desync) {
        /* A frame could not be taken after its header was read: nothing on this
         * connection can be trusted any more. Not "empty", not "partial". */
        ESP_LOGE(TAG, "MapResponse receive aborted mid-frame - dropping the connection");
        free(h2_recv);
        return ML_NOISE_RECV_DESYNC;
    }

    ESP_LOGI(TAG, "Accumulated %dKB of H2 data from Noise frames (%lums)",
             (int)(h2_total / 1024),
             (unsigned long)(ml_get_time_ms() - recv_start_ms));

    /* Walk the complete H2 frames and move every DATA payload to the front of
     * the same buffer. The write position never passes the read position
     * (each frame gives up its 9-byte header), so memmove is safe. */
    int fpos = 0;
    while (fpos + 9 <= (int)h2_total) {
        uint32_t f_len = (h2_recv[fpos] << 16) | (h2_recv[fpos + 1] << 8) | h2_recv[fpos + 2];
        uint8_t f_type = h2_recv[fpos + 3];
        uint8_t f_flags = h2_recv[fpos + 4];
        uint32_t f_stream = ((h2_recv[fpos + 5] & 0x7F) << 24) |
                            (h2_recv[fpos + 6] << 16) |
                            (h2_recv[fpos + 7] << 8) | h2_recv[fpos + 8];
        fpos += 9;

        ESP_LOGI(TAG, "  H2 frame: type=%d flags=0x%02x len=%lu stream=%lu",
                 f_type, f_flags, (unsigned long)f_len, (unsigned long)f_stream);

        if (fpos + (int)f_len > (int)h2_total) {
            ESP_LOGW(TAG, "  Incomplete H2 frame at end (need %lu, have %d)",
                     (unsigned long)f_len, (int)h2_total - fpos);
            break;
        }

        if (f_type == 0x00 && f_len > 0) {  /* DATA frame */
            if (json_total + f_len < ML_JSON_BUFFER_SIZE) {
                memmove(h2_recv + json_total, h2_recv + fpos, f_len);
                json_total += f_len;
            } else {
                /* Skipping this frame and carrying on would stitch the next
                 * frame that happens to fit onto the gap: plausible-looking
                 * but corrupted JSON instead of a clean, visible cutoff
                 * (upstream PR #35). */
                ESP_LOGW(TAG, "  JSON buffer full at %d KB, truncating the MapResponse",
                         (int)(json_total / 1024));
                break;
            }
        }

        fpos += f_len;
    }
    uint8_t *resp_buf = h2_recv;   /* same allocation, now holding the JSON */
    if (small_ram && json_total > 0) {
        /* What the next instance reserves at init. The latest size, not the
         * largest ever: a tailnet that shrank must not keep a large reserve. */
        s_map_need = (h2_total + 1 <= ML_MAP_RESERVE_MAX) ? h2_total + 1 : 0;
    }
    if (small_ram && resp_buf && json_total > 0) {
        /* Hand the HTTP/2 framing overhead back before cJSON builds its tree.
         * +1: the parser NUL-terminates at resp_buf[json_total]. */
        uint8_t *smaller = ml_realloc_prefer_psram(resp_buf, json_total + 1);
        if (smaller) resp_buf = smaller;
    }

    /* Send connection-level WINDOW_UPDATE to replenish HTTP/2 flow control.
     * Stream 3 is already closed (END_STREAM received), so only update stream 0.
     * Without this, the server's connection-level window exhausts on large responses. */
    if (json_total > 0) {
        uint8_t wu_buf[13];
        int wu_len = ml_h2_build_window_update(wu_buf, 13, 0, (uint32_t)json_total);
        noise_send(ml, noise, wu_buf, wu_len);
        ESP_LOGI(TAG, "Sent H2 WINDOW_UPDATE: %d bytes (connection level)", (int)json_total);
    }

    if (json_total == 0) {
        /* Headscale >= 0.26 processes a non-streaming (Stream=false)
         * MapRequest as a bare endpoint update and returns NO body — the
         * full netmap is only ever delivered on the streaming long-poll.
         * (Tailscale SaaS still answers with a full map here.)  Not an
         * error: report "empty" so the caller can skip straight to the
         * long-poll and take the initial netmap from there. */
        ESP_LOGW(TAG, "Empty MapResponse — control plane defers the netmap "
                      "to the streaming long-poll (Headscale >= 0.26)");
        if (small_ram && send_request && resp_buf && h2_cap && !ml->map_reserve) {
            /* The map is still to come, on the long-poll: keep the buffer for it. */
            ml->map_reserve = resp_buf;
            ml->map_reserve_cap = h2_cap;
        } else {
            free(resp_buf);
        }
        return send_request ? 1 : -1;
    }

    ESP_LOGI(TAG, "MapResponse JSON: %d bytes", (int)json_total);

    /* Hex dump first 32 bytes for debugging prefix issues */
    {
        int dump = json_total < 32 ? (int)json_total : 32;
        char hexbuf[97];
        for (int i = 0; i < dump; i++) {
            sprintf(hexbuf + i * 3, "%02x ", resp_buf[i]);
        }
        hexbuf[dump * 3] = '\0';
        ESP_LOGI(TAG, "MapResponse first %d bytes (hex): %s", dump, hexbuf);
    }

    /* Framed read, per tailscale/control/controlclient/direct.go:1294-1311. The reference
     * uses ONE reader for both cases and says so explicitly:
     *
     *     // If allowStream, then the server will use an HTTP long poll to
     *     // return incremental results. There is always one response right
     *     // away, followed by a delay, and eventually others.
     *     // If !allowStream, it'll still send the first result in exactly
     *     // the same format before just closing the connection.
     *     // We can use this same read loop either way.
     *     var siz [4]byte; io.ReadFull(res.Body, siz[:])
     *     size := binary.LittleEndian.Uint32(siz[:])
     *     msg = append(msg[:0], make([]byte, size)...); io.ReadFull(res.Body, msg)
     *
     * So EVERY message on this path is 4-byte little-endian length + that many bytes,
     * streamed or not. This previously sniffed for '{' in the first 8 bytes, probed BOTH
     * endiannesses, clamped to the first message and then DISCARDED the remainder - which
     * left the long-poll reader starting mid-message on its very first read.
     *
     * Now: read the length, parse exactly that message, and hand any trailing bytes to the
     * long-poll accumulator so the two paths form one continuous framed stream. */
    char *parse_start = (char *)resp_buf;
    size_t parse_len = json_total;

    if (json_total >= 4) {
        uint32_t size = (uint32_t)resp_buf[0] | ((uint32_t)resp_buf[1] << 8) |
                        ((uint32_t)resp_buf[2] << 16) | ((uint32_t)resp_buf[3] << 24);
        if (size >= 2 && (size_t)size <= json_total - 4) {
            parse_start = (char *)resp_buf + 4;
            parse_len = size;
            size_t rest_off = 4 + (size_t)size;
            if (rest_off < json_total) {
                /* Tail belongs to the NEXT message - carry it, do not drop it. */
                ESP_LOGI(TAG, "MapResponse: %lu-byte message, %u trailing byte(s) carried to long-poll",
                         (unsigned long)size, (unsigned)(json_total - rest_off));
                if (!lp_acc_append(ml, resp_buf + rest_off, json_total - rest_off)) {
                    free(resp_buf);
                    return ML_NOISE_RECV_DESYNC;   /* the stream lost bytes */
                }
            }
        } else {
            /* No usable prefix. Fall back to the old '{' sniff so a control plane that
             * frames differently still works, but say so - it should not happen. */
            int json_offset = -1;
            for (int k = 0; k < 8 && k < (int)json_total; k++) {
                if (resp_buf[k] == '{') { json_offset = k; break; }
            }
            ESP_LOGW(TAG, "MapResponse: no valid length prefix (size=%lu, have %u) - "
                          "falling back to '{' sniff at offset %d",
                     (unsigned long)size, (unsigned)json_total, json_offset);
            if (json_offset > 0) {
                parse_start += json_offset;
                parse_len   -= json_offset;
            }
        }
    }

    /* Null-terminate */
    char saved = parse_start[parse_len];
    parse_start[parse_len] = '\0';

    s_map_text = NULL;
    cJSON *map_json;
    if (small_ram) {
        /* #48: only the small members now; peers and DERPMap follow in pieces. */
        map_json = map_parse_small_root(parse_start, parse_len);
        if (map_json) { s_map_text = parse_start; s_map_text_len = parse_len; }
    } else {
        map_json = cJSON_Parse(parse_start);
    }
    parse_start[parse_len] = saved;

    if (!map_json) {
        if (small_ram) {
            /* The slicer (not cJSON) rejected it or memory ran out: there is
             * no meaningful cJSON error pointer to print. */
            ESP_LOGE(TAG, "MapResponse JSON could not be parsed (%u bytes; malformed or out of memory)",
                     (unsigned)parse_len);
        } else {
            const char *err = cJSON_GetErrorPtr();
            ESP_LOGE(TAG, "MapResponse JSON parse failed near: %.50s", err ? err : "unknown");
        }
        free(resp_buf);
        return -1;
    }

    /* Debug: log all top-level fields in MapResponse (from v1 lines 3053-3072) */
    {
        ESP_LOGI(TAG, "MapResponse top-level fields:");
        cJSON *field = NULL;
        cJSON_ArrayForEach(field, map_json) {
            if (field->string) {
                if (cJSON_IsArray(field))
                    ESP_LOGI(TAG, "  - %s (array, size=%d)", field->string, cJSON_GetArraySize(field));
                else if (cJSON_IsObject(field))
                    ESP_LOGI(TAG, "  - %s (object)", field->string);
                else if (cJSON_IsString(field))
                    ESP_LOGI(TAG, "  - %s (string): %.40s", field->string, field->valuestring);
                else if (cJSON_IsNumber(field))
                    ESP_LOGI(TAG, "  - %s (number): %g", field->string, field->valuedouble);
                else if (cJSON_IsBool(field))
                    ESP_LOGI(TAG, "  - %s (bool): %s", field->string, cJSON_IsTrue(field) ? "true" : "false");
                else
                    ESP_LOGI(TAG, "  - %s (other)", field->string);
            }
        }
    }

    /* Extract self-node info */
    {
        cJSON *node = cJSON_GetObjectItem(map_json, "Node");
        if (node) {
            /* Extract VPN IP if not already set */
            if (ml->vpn_ip == 0) {
                cJSON *addresses = cJSON_GetObjectItem(node, "Addresses");
                if (addresses && cJSON_GetArraySize(addresses) > 0) {
                    const char *addr = cJSON_GetArrayItem(addresses, 0)->valuestring;
                    if (addr) {
                        unsigned a, b, c, d;
                        if (sscanf(addr, "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
                            ml->vpn_ip = (a << 24) | (b << 16) | (c << 8) | d;
                            char ip_str[16];
                            microlink_ip_to_str(ml->vpn_ip, ip_str);
                            ESP_LOGI(TAG, "Our VPN IP: %s", ip_str);
                        }
                    }
                }
            }
            /* Parse self-node DERP region — try modern HomeDERP (int) first,
             * then fall back to legacy DERP string (format: "127.3.3.40:REGION") */
            /* Node.HomeDERP is the control plane's echo of the PreferredDERP we
             * sent (tailscale Go semantics), so it only seeds a region we do not
             * have yet; a measured pick (parse_derp_map_from_response) stays. */
            cJSON *home_derp = cJSON_GetObjectItem(node, "HomeDERP");
            if (home_derp && cJSON_IsNumber(home_derp) && home_derp->valueint > 0) {
                if (ml->derp_home_region == 0) ml->derp_home_region = (uint16_t)home_derp->valueint;
                ESP_LOGI(TAG, "Home DERP region: %d (server echo %d)", ml->derp_home_region, home_derp->valueint);
            } else {
                cJSON *self_derp = cJSON_GetObjectItem(node, "DERP");
                if (self_derp && self_derp->valuestring) {
                    ESP_LOGI(TAG, "Self-Node DERP: %s", self_derp->valuestring);
                    const char *colon = strrchr(self_derp->valuestring, ':');
                    if (colon) {
                        int region = atoi(colon + 1);
                        if (region > 0) {
                            if (ml->derp_home_region == 0) ml->derp_home_region = (uint16_t)region;
                            ESP_LOGI(TAG, "Home DERP region: %d (server legacy echo %d)", ml->derp_home_region, region);
                        }
                    }
                }
            }
            /* Fallback: if server didn't assign a DERP region, use our configured default */
            if (ml->derp_home_region == 0) {
                ml->derp_home_region = ML_DERP_REGION;
                ESP_LOGI(TAG, "Home DERP region: %d (default)", ML_DERP_REGION);
            }
            cJSON *self_key = cJSON_GetObjectItem(node, "Key");
            if (self_key && self_key->valuestring) {
                ESP_LOGI(TAG, "Self-Node Key (server): %.40s...", self_key->valuestring);
                char our_hex[65];
                bytes_to_hex(ml->wg_public_key, 32, our_hex);
                ESP_LOGI(TAG, "Our WG pubkey (local):  nodekey:%.32s...", our_hex);
            }

            self_node_expiry(ml, map_json, node);
        }
    }

    /* Parse peers */
    map_sliced_peers(ml);            /* small-RAM mode only (#48); no-op otherwise */
    parse_peers_from_map_response(ml, map_json, true);

    /* Parse the DERPMap (regions + nodes) and refresh the netcheck /
     * home-region policy — logic shared with the streaming long-poll path
     * (Headscale >= 0.26 delivers the initial netmap there instead). */
    parse_derp_map_from_response(ml, map_json);
    map_sliced_derp(ml);             /* small-RAM mode only (#48) */
    s_map_text = NULL;

    cJSON_Delete(map_json);
    free(resp_buf);

    int64_t t_map_done = esp_timer_get_time();
    ESP_LOGI(TAG, "[TIMING] MapResponse recv+parse: %lld ms (total map: %lld ms, %dKB)",
             (t_map_done - t_map_sent) / 1000,
             (t_map_done - t_map_start) / 1000,
             (int)(h2_total / 1024));

    return 0;
}

/* ============================================================================
 * State: LONG_POLL - Start streaming MapRequest + process incremental updates
 * ========================================================================== */

/* Send MapRequest with Stream=true to start long-poll on H2 stream 5 */
static int do_start_long_poll(microlink_t *ml, ml_noise_state_t *noise) {
    cJSON *root = cJSON_CreateObject();
    if (!root) return -1;

    cJSON_AddNumberToObject(root, "Version", ML_CTRL_PROTOCOL_VER);

    char key_hex[65], key_str[80];
    bytes_to_hex(ml->wg_public_key, 32, key_hex);
    snprintf(key_str, sizeof(key_str), "nodekey:%s", key_hex);
    cJSON_AddStringToObject(root, "NodeKey", key_str);

    bytes_to_hex(ml->disco_public_key, 32, key_hex);
    snprintf(key_str, sizeof(key_str), "discokey:%s", key_hex);
    cJSON_AddStringToObject(root, "DiscoKey", key_str);

    /* Hostinfo - REQUIRED by control plane even for Stream=true.
     * V1 includes this; without it, server may not keep us "online". */
    {
        cJSON *hostinfo = build_hostinfo(ml);
        if (!hostinfo) { cJSON_Delete(root); return -1; }
        cJSON_AddItemToObject(root, "Hostinfo", hostinfo);
    }

    /* Stream=true for long-poll, KeepAlive=true so server sends keepalives
     * (which marks us as "online" on the control plane) */
    cJSON_AddBoolToObject(root, "Stream", true);
    cJSON_AddBoolToObject(root, "KeepAlive", true);
    cJSON_AddStringToObject(root, "Compress", "");    /* Disable compression */
    cJSON_AddBoolToObject(root, "OmitPeers", true);   /* Already have peers */

    /* NOTE: With Version >= 68, the control plane IGNORES Endpoints and
     * Hostinfo in Stream=true MapRequests. Endpoints are sent via separate
     * do_send_endpoint_update() calls (Stream=false, OmitPeers=true). */

    char *json_str = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!json_str) return -1;

    size_t json_len = strlen(json_str);
    ESP_LOGI(TAG, "MapRequest: %d bytes (Stream=true)", (int)json_len);

    /* Build H2 frames on stream ID 5 */
    uint8_t *h2_buf = ml_psram_malloc(json_len + 512);
    if (!h2_buf) { free(json_str); return -1; }

    int h2_pos = 0;
    int hdr_len = ml_h2_build_headers_frame(h2_buf, json_len + 512,
                                              "POST", "/machine/map",
                                              CTRL_HOST_HDR(ml), "application/json",
                                              5, false);
    if (hdr_len < 0) { free(json_str); free(h2_buf); return -1; }
    h2_pos += hdr_len;

    int data_len = ml_h2_build_data_frame(h2_buf + h2_pos, json_len + 512 - h2_pos,
                                            (uint8_t *)json_str, json_len,
                                            5, true);
    free(json_str);
    if (data_len < 0) { free(h2_buf); return -1; }
    h2_pos += data_len;

    if (noise_send(ml, noise, h2_buf, h2_pos) < 0) {
        free(h2_buf);
        return -1;
    }
    free(h2_buf);

    ESP_LOGI(TAG, "Streaming MapRequest sent on stream 5");
    return 0;
}

/* Send a "lite" endpoint update to the control plane.
 * This is a non-streaming MapRequest (Stream=false, OmitPeers=true) that
 * only updates our endpoints and hostinfo. Required because Version >= 68
 * means the control plane IGNORES Endpoints in streaming (Stream=true)
 * MapRequests. The reference client uses a dedicated "updateRoutine" for this.
 *
 * Uses H2 stream 7. Response body is discarded (only HTTP status matters).
 * Returns 0 on success, -1 on send failure. */
static int do_send_endpoint_update(microlink_t *ml, ml_noise_state_t *noise) {
    if (ml->stun_public_ip == 0 && !ml->stun_has_ipv6) {
        ESP_LOGD(TAG, "No STUN endpoints yet, skipping endpoint update");
        return 0;  /* Nothing to send */
    }

    cJSON *root = cJSON_CreateObject();
    if (!root) return -1;

    cJSON_AddNumberToObject(root, "Version", ML_CTRL_PROTOCOL_VER);

    char key_hex[65], key_str[80];
    bytes_to_hex(ml->wg_public_key, 32, key_hex);
    snprintf(key_str, sizeof(key_str), "nodekey:%s", key_hex);
    cJSON_AddStringToObject(root, "NodeKey", key_str);

    bytes_to_hex(ml->disco_public_key, 32, key_hex);
    snprintf(key_str, sizeof(key_str), "discokey:%s", key_hex);
    cJSON_AddStringToObject(root, "DiscoKey", key_str);

    /* Stream=false so control plane PROCESSES our endpoints (Version >= 68) */
    cJSON_AddBoolToObject(root, "Stream", false);
    cJSON_AddBoolToObject(root, "KeepAlive", true);
    /* OmitPeers=true — we don't need peers back, just updating our endpoints */
    cJSON_AddBoolToObject(root, "OmitPeers", true);
    cJSON_AddStringToObject(root, "Compress", "");

    /* Hostinfo (required — control plane reads NetInfo from here) */
    {
        cJSON *hostinfo = build_hostinfo(ml);
        if (!hostinfo) { cJSON_Delete(root); return -1; }
        cJSON_AddItemToObject(root, "Hostinfo", hostinfo);
    }

    /* Endpoints + EndpointTypes */
    int ep_count = add_endpoints_to_json(ml, root);

    char *json_str = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!json_str) return -1;

    size_t json_len = strlen(json_str);
    /* Only when something changed (reference client: magicsock setEndpoints
     * gates the control update with endpointSetsEqual). The periodic re-STUN
     * every 23 s used to re-send an identical update each time -- a fresh
     * H2 stream for us and a PeersChangedPatch pushed to every peer on the
     * tailnet -- with nothing new in it. The hash is over the whole request
     * (endpoints, NetInfo, Hostinfo), and is reset on every (re)connect so
     * a new map session always gets the set once. */
    uint32_t ep_hash = 2166136261u;
    for (size_t i = 0; i < json_len; i++) { ep_hash ^= (uint8_t)json_str[i]; ep_hash *= 16777619u; }
    if (ep_hash == ml->last_ep_update_hash) {
        ESP_LOGD(TAG, "Endpoint update unchanged (%d endpoints, %d bytes), not re-sent", ep_count, (int)json_len);
        free(json_str);
        return 0;
    }
    ml->netinfo_dirty = false;
    ESP_LOGI(TAG, "Endpoint update: %d bytes, %d endpoints (Stream=false, OmitPeers=true)",
             (int)json_len, ep_count);

    /* Use incrementing odd stream IDs (H2 client-initiated = odd).
     * Streams 1, 3, 5 are used by register, fetch peers, and long-poll.
     * Start at 7, increment by 2 for each endpoint update.
     * Reset to 7 on reconnect (h2_next_stream_id initialized in connect). */
    if (ml->h2_next_stream_id < 7) ml->h2_next_stream_id = 7;
    uint32_t sid = ml->h2_next_stream_id;
    ml->h2_next_stream_id += 2;

    uint8_t *h2_buf = ml_psram_malloc(json_len + 512);
    if (!h2_buf) { free(json_str); return -1; }

    int h2_pos = 0;
    int hdr_len = ml_h2_build_headers_frame(h2_buf, json_len + 512,
                                              "POST", "/machine/map",
                                              CTRL_HOST_HDR(ml), "application/json",
                                              sid, false);
    if (hdr_len < 0) { free(json_str); free(h2_buf); return -1; }
    h2_pos += hdr_len;

    int data_len = ml_h2_build_data_frame(h2_buf + h2_pos, json_len + 512 - h2_pos,
                                            (uint8_t *)json_str, json_len,
                                            sid, true);  /* END_STREAM */
    free(json_str);
    if (data_len < 0) { free(h2_buf); return -1; }
    h2_pos += data_len;

    if (noise_send(ml, noise, h2_buf, h2_pos) < 0) {
        free(h2_buf);
        ESP_LOGE(TAG, "Failed to send endpoint update");
        return -1;
    }
    free(h2_buf);

    ESP_LOGI(TAG, "Endpoint update sent on H2 stream %lu", (unsigned long)sid);
    ml->last_ep_update_hash = ep_hash;
    /* Response body is discarded — server may send empty response or
     * we'll consume it in the next poll_map_update() iteration.
     * Only the HTTP status code matters (200 = success). */
    return 0;
}

/* Try to read one incremental MapResponse update (non-blocking) */
/* Apply one fully-decoded MapResponse from the long-poll stream.
 * Extracted from poll_map_update so the caller can drive it once per COMPLETE message rather than
 * once per socket read. See the reassembly note on microlink_t::lp_acc. */
/* ISO 8601 "YYYY-MM-DDTHH:MM:SS[.frac]Z" -> Unix epoch seconds (no leap seconds). */
static bool iso8601_to_epoch(const char *str, int64_t *out) {
    int yr, mo, dy, hr, mn, sc, n = 0;
    if (!str || sscanf(str, "%d-%d-%dT%d:%d:%d%n", &yr, &mo, &dy, &hr, &mn, &sc, &n) < 6)
        return false;
    int64_t days = 0;
    for (int y = 1970; y < yr; y++)
        days += (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) ? 366 : 365;
    static const int mdays[] = {0,31,28,31,30,31,30,31,31,30,31,30,31};
    for (int m = 1; m < mo && m <= 12; m++) {
        days += mdays[m];
        if (m == 2 && (yr % 4 == 0 && (yr % 100 != 0 || yr % 400 == 0))) days++;
    }
    days += dy - 1;
    /* RFC 3339 zone: "Z" or +hh:mm / -hh:mm, after optional fractional
     * seconds. Headscale sends ControlTime in the server's own zone. */
    const char *z = str + n;
    if (*z == '.') { z++; while (*z >= '0' && *z <= '9') z++; }
    int zh, zm, offset = 0;
    if ((*z == '+' || *z == '-') && sscanf(z + 1, "%2d:%2d", &zh, &zm) == 2) {
        offset = (zh * 3600 + zm * 60) * (*z == '-' ? -1 : 1);
    }
    *out = days * 86400 + hr * 3600 + mn * 60 + sc - offset;
    return true;
}

/* The control plane's clock, advanced from the last ControlTime we received; 0 if none yet. */
static int64_t control_now(const microlink_t *ml) {
    if (ml->control_time_epoch == 0) return 0;
    return ml->control_time_epoch + (int64_t)((ml_get_time_ms() - ml->control_time_rx_ms) / 1000);
}

/* Our own node key has expired: the control plane says so (Node.Expired), or
 * KeyExpiry has passed by the control plane's clock - the reference client
 * computes it the same way, the flag itself is not sent. Do what we do for
 * RegisterResponse.NodeKeyExpired: a new key, saved, and the application
 * restarts the instance so it registers with it right away - instead of
 * sitting "connected" with the peers already gone until the control plane
 * drops the map session (about two minutes on Tailscale SaaS) and only the
 * re-registration after that finds out. */
static void check_key_expired(microlink_t *ml, bool expired_flag) {
    int64_t cnow = control_now(ml);
    if (!expired_flag && ml->node_info_stale && !ml->restart_requested &&
        ml->key_expiry_epoch > 0 && cnow > 0 && cnow >= ml->key_expiry_epoch) {
        /* The date passed, but a later map was skipped for lack of memory and
         * may have extended the key or switched its expiry off. Do not
         * replace a key that may be valid: a restart fetches the current
         * state, and registration replaces the key if it did expire. */
        ESP_LOGW(TAG, "Key expiry passed, but a newer map was skipped - fetching the map again");
        ml->key_expiry_epoch = 0;
        ml->map_stale = true;
        return;
    }
    bool expired = expired_flag ||
                   (ml->key_expiry_epoch > 0 && cnow > 0 && cnow >= ml->key_expiry_epoch);
    if (expired && !ml->key_expired && !ml->restart_requested) {
        ESP_LOGW(TAG, "Node key expired (%s) - a new one is saved, the instance has to be restarted",
                 expired_flag ? "Node.Expired" : "KeyExpiry reached by the control clock");
        ml_rotate_node_key(ml);
        ml->restart_requested = true;   /* once per instance: the new one registers with the new key */
    }
    /* Once a key was replaced the flag stays: this instance only waits for its restart. */
    ml->key_expired = expired || ml->key_expired;
}

/* MapResponse.ControlTime + our Node's KeyExpiry/Expired - from the initial map and from
 * stream updates alike (a key expiry set through the admin console arrives on the stream). */
static void self_node_expiry(microlink_t *ml, cJSON *resp, cJSON *node) {
    cJSON *ct = cJSON_GetObjectItem(resp, "ControlTime");
    int64_t epoch;
    if (ct && cJSON_IsString(ct) && iso8601_to_epoch(ct->valuestring, &epoch)) {
        ml->control_time_epoch = epoch;
        ml->control_time_rx_ms = ml_get_time_ms();
    }
    bool expired_flag = false;
    if (cJSON_IsObject(node)) {
        ml->node_info_stale = false;
        cJSON *key_expiry = cJSON_GetObjectItem(node, "KeyExpiry");
        if (key_expiry && cJSON_IsString(key_expiry) && iso8601_to_epoch(key_expiry->valuestring, &epoch)) {
            if (epoch != ml->key_expiry_epoch) {
                ml->key_expiry_epoch = epoch;
                ESP_LOGI(TAG, "Key expiry: %s (epoch %lld, control clock %lld)", key_expiry->valuestring,
                         (long long)epoch, (long long)control_now(ml));
            }
        } else if (!key_expiry && ml->key_expiry_epoch != 0) {
            /* Node is always sent complete: no KeyExpiry = the key no longer
             * expires. Kept, the old date would replace a valid key. */
            ESP_LOGI(TAG, "Key expiry: none");
            ml->key_expiry_epoch = 0;
        }
        cJSON *expired = cJSON_GetObjectItem(node, "Expired");
        expired_flag = expired && cJSON_IsTrue(expired);
    }
    check_key_expired(ml, expired_flag);
}

static void apply_long_poll_map(microlink_t *ml, cJSON *update_json) {
    ESP_LOGI(TAG, "Long-poll MapResponse update received");

    /* Update VPN IP if present */
    cJSON *node = cJSON_GetObjectItem(update_json, "Node");
    self_node_expiry(ml, update_json, node);
    if (node) {
        cJSON *addresses = cJSON_GetObjectItem(node, "Addresses");
        if (addresses && cJSON_GetArraySize(addresses) > 0) {
            const char *addr = cJSON_GetArrayItem(addresses, 0)->valuestring;
            if (addr) {
                unsigned a, b, c, d;
                if (sscanf(addr, "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
                    uint32_t new_ip = (a << 24) | (b << 16) | (c << 8) | d;
                    if (new_ip != ml->vpn_ip) {
                        ml->vpn_ip = new_ip;
                        ESP_LOGI(TAG, "VPN IP updated via long-poll");
                    }
                }
            }
        }
    }

    /* Parse peer updates */
    map_sliced_peers(ml);            /* small-RAM mode only (#48); no-op otherwise */
    parse_peers_from_map_response(ml, update_json, false);

    /* The DERPMap can arrive on the stream too - Headscale >= 0.26 delivers the ENTIRE initial
     * netmap here (the non-streaming fetch returns an empty body, see do_map_exchange). Parse it
     * and kick the DERP I/O task if it has not connected yet. */
    bool derp_seen = parse_derp_map_from_response(ml, update_json);
    if (map_sliced_derp(ml)) derp_seen = true;   /* small-RAM mode only (#48) */
    if (derp_seen && !ml->derp.connected) {
        ESP_LOGI(TAG, "DERPMap arrived via long-poll - signaling DERP connect");
        xEventGroupSetBits(ml->events, ML_EVT_DERP_CONNECT_REQ);
    }
}

/* Append one stream-5 DATA payload to the long-poll reassembly buffer.
 * MUST be called for EVERY stream-5 DATA frame in a read, not just the last one:
 * a single read can carry several, and keeping only the last leaves the
 * accumulator starting mid-message, which then mis-reads JSON bytes as a length
 * prefix. (Observed on hardware: "implausible message size 808333626" - that is
 * the ASCII ":1.0" read as a little-endian uint32.) */
/* Returns false when the bytes could not be stored. They are then missing
 * from a length-prefixed stream, so the caller must end the session. */
static bool lp_acc_append(microlink_t *ml, const uint8_t *data, size_t len) {
    if (!data || len == 0) return true;
    if (!ml->lp_acc) { ml->lp_acc_len = 0; ml->lp_acc_cap = 0; }
    if (ml->lp_skip > 0) {
        /* #48: still inside a message that did not fit (see below) - drop it. */
        size_t n = len < ml->lp_skip ? len : ml->lp_skip;
        ml->lp_skip -= n;
        data += n;
        len -= n;
        if (len == 0) return true;
    }
    if (ml->lp_acc_len + len > ML_JSON_BUFFER_SIZE) {
        ESP_LOGW(TAG, "long-poll accumulator would overflow (%u + %u) - resetting",
                 (unsigned)ml->lp_acc_len, (unsigned)len);
        ml->lp_acc_len = 0;
        if (len > ML_JSON_BUFFER_SIZE) return true;   /* dropped, as before */
    }
    /* +1: the drain loop NUL-terminates in place at ps[size], which is one
     * past the last message byte. A message ending exactly at the buffer
     * end would otherwise write one byte past the allocation, and `size`
     * comes off the wire. */
    size_t need = ml_small_ram() ? ml->lp_acc_len + len + 1     /* #48: what is pending */
                                 : (size_t)ML_JSON_BUFFER_SIZE + 1;   /* fixed, once */
    if (need > ml->lp_acc_cap) {
        uint8_t *next = ml_realloc_prefer_psram(ml->lp_acc, need);
        if (!next && ml_small_ram()) {
            /* #48: no room for this message. The stream is length-prefixed and
             * the accumulator always starts at a message boundary, so the
             * message can be skipped WITHOUT losing alignment: read its size,
             * then discard exactly that many bytes. The session stays up and
             * this one netmap update is not applied (small deltas still are).
             * Only possible while the 4-byte prefix is in hand and no earlier
             * complete message is waiting in the accumulator. */
            uint8_t pfx[4];
            size_t have = ml->lp_acc_len + len;
            if (have >= 4) {
                for (size_t i = 0; i < 4; i++) {
                    pfx[i] = i < ml->lp_acc_len ? ml->lp_acc[i] : data[i - ml->lp_acc_len];
                }
                uint32_t size = (uint32_t)pfx[0] | ((uint32_t)pfx[1] << 8) |
                                ((uint32_t)pfx[2] << 16) | ((uint32_t)pfx[3] << 24);
                size_t msg_total = 4 + (size_t)size;
                if (size >= 2 && size <= ML_JSON_BUFFER_SIZE - 4 && msg_total > ml->lp_acc_len) {
                    ESP_LOGW(TAG, "netmap update of %u bytes does not fit in free memory "
                                  "(internal free %u KB, largest block %u KB) - skipped",
                             (unsigned)size,
                             (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024),
                             (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL) / 1024));
                    ml->node_info_stale = true;   /* see check_key_expired() */
                    if (ml->lp_full_map_owed) {
                        /* #90: this was the map that stood in for the fetch
                         * skipped at the reconnect. Without it nothing brings
                         * in what changed while the control connection was
                         * down (new peers, new keys); only a fetch with a free
                         * heap can, and that takes a full stop + start. */
                        ml->lp_full_map_owed = false;
                        ml->map_stale = true;
                    }
                    size_t in_data = msg_total - ml->lp_acc_len;   /* bytes of it in `data` and beyond */
                    free(ml->lp_acc);
                    ml->lp_acc = NULL;
                    ml->lp_acc_len = 0;
                    ml->lp_acc_cap = 0;
                    if (in_data >= len) {
                        ml->lp_skip = in_data - len;
                        return true;
                    }
                    /* The message ends inside this chunk; what follows starts the next one. */
                    return lp_acc_append(ml, data + in_data, len - in_data);
                }
            }
        }
        if (!next) {
            log_alloc_failure("long-poll accumulator", need);
            free(ml->lp_acc);
            ml->lp_acc = NULL;
            ml->lp_acc_len = 0;
            ml->lp_acc_cap = 0;
            return false;
        }
        ml->lp_acc = next;
        ml->lp_acc_cap = need;
    }
    memcpy(ml->lp_acc + ml->lp_acc_len, data, len);
    ml->lp_acc_len += len;
    return true;
}

/* Keep `left` bytes of a not-yet-complete HTTP/2 frame for the next read.
 * With PSRAM the carry buffer is a fixed 64 KB allocated once; without (#48)
 * it is exactly as large as what is carried. Returns false if it cannot be
 * stored (h2_acc_len is then 0). */
static bool h2_acc_store(microlink_t *ml, const uint8_t *src, size_t left) {
    if (left <= 65536) {
        size_t need = ml_small_ram() ? (left ? left : 1) : 65536;
        if (need > ml->h2_acc_cap || !ml->h2_acc) {
            uint8_t *next = ml_realloc_prefer_psram(ml->h2_acc, need);
            if (next) {
                ml->h2_acc = next;
                ml->h2_acc_cap = need;
            } else {
                free(ml->h2_acc);
                ml->h2_acc = NULL;
                ml->h2_acc_cap = 0;
            }
        }
        if (ml->h2_acc) {
            memcpy(ml->h2_acc, src, left);
            ml->h2_acc_len = left;
            return true;
        }
    }
    ml->h2_acc_len = 0;
    return false;
}

static int poll_map_update(microlink_t *ml, ml_noise_state_t *noise) {
    /* Use select() to check if data is available before blocking in recv */
    fd_set readfds;
    FD_ZERO(&readfds);
    struct timeval tv = { .tv_sec = 0, .tv_usec = 50000 };  /* 50ms */
    int sel;
    /* Peek TLS-buffered bytes first: mbedtls may already hold decrypted bytes
     * even when the underlying socket has none, in which case select() would
     * sit on the wire while data is ready to read.  esp_tls_get_bytes_avail
     * returns ssize_t and is negative on error — treat that as "nothing
     * buffered" and fall through to select() instead of letting a -1 wrap
     * around to SIZE_MAX and spin the loop on a dead handle. */
    if (ml->use_tls && ml->coord_tls) {
        ssize_t avail = esp_tls_get_bytes_avail(ml->coord_tls);
        int peek_fd = ml_conn_sockfd(ml);
        if (avail > 0) {
            sel = 1;
            if (peek_fd >= 0) FD_SET(peek_fd, &readfds);  /* for downstream consumers */
        } else if (peek_fd < 0) {
            sel = 0;
        } else {
            FD_SET(peek_fd, &readfds);
            sel = ml_select_fds(peek_fd + 1, &readfds, NULL, NULL, &tv);
        }
    } else {
        FD_SET(ml->coord_sock, &readfds);
        sel = ml_select_fds(ml->coord_sock + 1, &readfds, NULL, NULL, &tv);
    }
    if (sel <= 0) return 0;  /* No data available or error */

    /* Data available — set short recv timeout for partial frame safety */
    struct timeval tv_recv = { .tv_sec = 2, .tv_usec = 0 };
    ml_setsockopt(ml_conn_sockfd(ml), SOL_SOCKET, SO_RCVTIMEO, &tv_recv, sizeof(tv_recv));

    /* 65536 for the read itself, plus room for a carried partial frame in front
     * of it. noise_recv() abandons a frame mid-stream if its plaintext exceeds
     * the window it was given (it has already consumed the Noise header by
     * then), so the window must never shrink below the largest plaintext the
     * peer can send. Sizing the buffer this way keeps the recv window at a full
     * 65536 no matter how much is carried. */
    const size_t frame_cap = 65536 + ML_H2_MAX_FRAME_LEN + 9;
    /* #48: with PSRAM this is one fixed frame_cap allocation, as before.
     * Without, a 96 KB block does not exist in internal RAM (an ESP32-C3 has a
     * ~20 KB largest block once connected), and a typical long-poll frame is a
     * few hundred bytes - so start with just the carry and let the receive grow
     * the buffer to the frame the Noise header announces. The recv window is
     * still the full frame_cap either way. */
    const bool small_ram = ml_small_ram();
    const size_t carry_in = (ml->h2_acc && ml->h2_acc_len > 0 && ml->h2_acc_len <= frame_cap)
                            ? ml->h2_acc_len : 0;
    uint8_t *frame_buf = NULL;
    size_t frame_buf_cap = 0;
    if (!small_ram) {
        frame_buf = ml_psram_malloc(frame_cap);
        if (!frame_buf) return 0;
        frame_buf_cap = frame_cap + 1;   /* nothing is written past frame_cap */
    } else if (carry_in > 0) {
        /* The carry buffer becomes the frame buffer: no copy, no second block. */
        frame_buf = ml->h2_acc;
        frame_buf_cap = ml->h2_acc_cap;
        ml->h2_acc = NULL;
        ml->h2_acc_cap = 0;
    }

    /* Prepend bytes left over from the previous read. An H2 DATA frame whose
     * payload straddles a read boundary used to be dropped outright by the
     * `pos + f_len > frame_len` break below, so its head was lost and every
     * byte after it was mis-parsed as the start of a new message. */
    const size_t carry = carry_in;             /* 0 if it would not fit; cannot happen */
    if (carry && !small_ram) memcpy(frame_buf, ml->h2_acc, carry);
    ml->h2_acc_len = 0;

    int rcvd = noise_recv_into(ml, noise, &frame_buf, carry, &frame_buf_cap, frame_cap, small_ram);
    int frame_len = (rcvd > 0) ? rcvd + (int)carry : rcvd;

    if (rcvd <= 0 && carry > 0) {
        /* Nothing new this time - keep what we had for the next read. */
        if (small_ram) {
            /* frame_buf IS the carry buffer (possibly regrown): hand it back. */
            free(ml->h2_acc);
            ml->h2_acc = frame_buf;
            ml->h2_acc_cap = frame_buf_cap;
            ml->h2_acc_len = carry;
            frame_buf = NULL;
        } else if (ml->h2_acc) {
            memcpy(ml->h2_acc, frame_buf, carry);   /* same 64 KB buffer it came from */
            ml->h2_acc_len = carry;
        }
    }

    if (rcvd == ML_NOISE_RECV_DESYNC) {
        /* Not "no data": the stream is misaligned (allocators do not set
         * errno, so a stale EAGAIN must not be consulted here). */
        free(frame_buf);
        return -1;
    }
    if (frame_len <= 0) {
        free(frame_buf);
        int saved_errno = errno;
        /* EAGAIN/EWOULDBLOCK = no data yet = not an error */
        if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK) return 0;
        return frame_len;  /* Real error or connection closed */
    }

    /* Extract DATA frame payload from H2 frames, track flow control */
    bool proto_err = false;
    uint32_t total_data_bytes = 0;
    uint32_t data_stream_id = 0;
    int pos = 0;

    while (pos + 9 <= frame_len) {
        uint32_t f_len = (frame_buf[pos] << 16) | (frame_buf[pos + 1] << 8) | frame_buf[pos + 2];
        uint8_t f_type = frame_buf[pos + 3];
        uint8_t f_flags = frame_buf[pos + 4];
        uint32_t f_stream = ((frame_buf[pos + 5] & 0x7F) << 24) | (frame_buf[pos + 6] << 16) |
                             (frame_buf[pos + 7] << 8) | frame_buf[pos + 8];
        pos += 9;

        /* A 24-bit length field can claim up to 16 MB, which can never be
         * satisfied from a 64 KB read buffer: we would carry forever, shrink
         * the read window to zero and stall until the watchdog fires. Treat an
         * unsatisfiable frame as a protocol error. */
        if (f_len > ML_H2_MAX_FRAME_LEN) {
            ESP_LOGE(TAG, "H2 frame length %lu exceeds %d - framing is unrecoverable, "
                          "dropping the session", (unsigned long)f_len, ML_H2_MAX_FRAME_LEN);
            ml->h2_acc_len = 0;
            ml->lp_acc_len = 0;
            /* Do NOT fall through to the trailing-bytes carry below: `pos` is
             * already past this frame's header and its payload is still in the
             * buffer, so carrying it would re-inject the very bytes we just
             * rejected and desync every subsequent read. Once H2 framing is
             * lost there is no way back within the session - close it and let
             * the coord state machine reconnect. */
            proto_err = true;
            break;
        }

        if (pos + (int)f_len > frame_len) {
            /* Partial frame: stash the header AND the bytes we do have, so the
             * next read completes it. Dropping it here is what desynchronised
             * the message reader - see the h2_acc comment above. */
            size_t start = (size_t)pos - 9;          /* include the 9-byte header */
            size_t left  = (size_t)frame_len - start;
            if (!h2_acc_store(ml, frame_buf + start, left)) {
                ESP_LOGW(TAG, "H2: cannot carry %u-byte partial frame - dropping",
                         (unsigned)left);
            }
            break;
        }

        if (f_type == 0x00) {  /* DATA frame */
            total_data_bytes += f_len;
            if (f_stream == 5) {
                /* Long-poll MapResponse data (stream 5) — parse as JSON.
                 * Any DATA here (incl. the ~60 s mapSession keepalives) is
                 * proof the server-side mapSession is alive: feed the
                 * stream-liveness clock the COORD_LONG_POLL watchdog reads. */
                ml->ctrl_stream_rx_ms = ml_get_time_ms();
                data_stream_id = f_stream;
                /* Append EVERY stream-5 DATA frame - see lp_acc_append(). */
                if (!lp_acc_append(ml, frame_buf + pos, f_len)) {
                    /* Bytes of a length-prefixed message are gone: the
                     * session cannot be continued (see the drain loop). */
                    ml->h2_acc_len = 0;
                    proto_err = true;
                    break;
                }
                if (f_flags & 0x01) {
                    /* END_STREAM: the server finished the map session; nothing
                     * more will ever arrive on this stream. Drain what came
                     * with it below, then open a new session
                     * (Csontikka/microlink eb63b97). */
                    ESP_LOGW(TAG, "H2 END_STREAM on the long-poll - the server closed the map session, reconnecting");
                    proto_err = true;
                }
            } else if (f_len > 0) {
                /* Endpoint update response (stream 7+) — discard body */
                ESP_LOGD(TAG, "H2 stream %lu DATA: %lu bytes (discarded)",
                         (unsigned long)f_stream, (unsigned long)f_len);
            }
        } else if (f_type == 0x06 && f_len == 8 && !(f_flags & 0x01)) {
            /* HTTP/2 PING from server — respond with PONG (same payload, ACK flag) */
            uint8_t pong[17];
            pong[0] = 0x00; pong[1] = 0x00; pong[2] = 0x08;
            pong[3] = 0x06; pong[4] = 0x01;
            pong[5] = 0x00; pong[6] = 0x00; pong[7] = 0x00; pong[8] = 0x00;
            memcpy(pong + 9, frame_buf + pos, 8);
            noise_send(ml, noise, pong, sizeof(pong));
            ESP_LOGI(TAG, "Sent HTTP/2 PONG in response to server PING");
        } else if (f_type == 0x04 && !(f_flags & 0x01)) {
            /* HTTP/2 SETTINGS from server — respond with SETTINGS ACK */
            uint8_t settings_ack[9] = {0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00};
            noise_send(ml, noise, settings_ack, sizeof(settings_ack));
        } else if (f_type == 0x03 || f_type == 0x07) {
            /* RST_STREAM (0x03) on the long-poll stream, or a connection-level
             * GOAWAY (0x07): the server has closed the map session. Node.Online
             * on the admin console tracks exactly this stream, so from here on
             * the node is shown offline while PINGs and endpoint updates on the
             * other streams keep the transport looking alive. Both frames used
             * to fall through unrecognised; reconnect now instead of waiting for
             * the stream-liveness watchdog (upstream microlink PR #40). */
            uint32_t err_code = f_len >= 4
                ? ((uint32_t)frame_buf[pos] << 24 | (uint32_t)frame_buf[pos + 1] << 16 |
                   (uint32_t)frame_buf[pos + 2] << 8 | frame_buf[pos + 3])
                : 0;
            if (f_type == 0x07) {
                ESP_LOGW(TAG, "H2 GOAWAY from the control plane (error %lu) - reconnecting",
                         (unsigned long)err_code);
                ml->h2_acc_len = 0;
                ml->lp_acc_len = 0;
                proto_err = true;
                break;
            }
            ESP_LOGW(TAG, "H2 RST_STREAM on stream %lu (error %lu)%s",
                     (unsigned long)f_stream, (unsigned long)err_code,
                     f_stream == 5 ? " - the map session is gone, reconnecting" : "");
            if (f_stream == 5) {
                ml->h2_acc_len = 0;
                ml->lp_acc_len = 0;
                proto_err = true;
                break;
            }
        }
        pos += f_len;
    }

    /* A read can also end mid-HEADER (1-8 bytes of the 9-byte prefix). The loop
     * above stops on `pos + 9 <= frame_len`, so those bytes would be dropped and
     * desynchronise the stream exactly as a split payload does. Carry them too. */
    if (!proto_err && pos < frame_len && ml->h2_acc_len == 0) {
        size_t left = (size_t)frame_len - (size_t)pos;
        h2_acc_store(ml, frame_buf + pos, left);
    }

    /* Send HTTP/2 WINDOW_UPDATE to replenish flow control after receiving DATA.
     * Without this, the server's send window exhausts and the connection stalls.
     * Must send for BOTH connection-level (stream 0) AND stream-level. (v1 reference) */
    if (total_data_bytes > 0) {
        uint8_t wu_buf[26];  /* 2 WINDOW_UPDATE frames: 13 bytes each */
        /* Connection-level (stream 0) */
        int wu_len = ml_h2_build_window_update(wu_buf, 13, 0, total_data_bytes);
        /* Stream-level */
        if (data_stream_id > 0) {
            wu_len += ml_h2_build_window_update(wu_buf + wu_len, 13,
                                                  data_stream_id, total_data_bytes);
        }
        noise_send(ml, noise, wu_buf, wu_len);
    }

    /* ---- Reassemble and drain complete messages ---------------------------------------------
     * Framing per tailscale/control/controlclient/direct.go:1304-1311:
     *     var siz [4]byte; io.ReadFull(body, siz[:])
     *     size := binary.LittleEndian.Uint32(siz[:])
     *     msg := make([]byte, size); io.ReadFull(body, msg)
     * i.e. a 4-byte LITTLE-ENDIAN length followed by exactly that many bytes. The reference is a
     * framed reader by construction and cannot half-read a message; this makes ours one too.
     *
     * Previously this function pointed at whichever stream-5 DATA frame happened to be last in one
     * read, so any MapResponse spanning more than one frame failed cJSON_Parse and was dropped
     * SILENTLY - with ctrl_stream_rx_ms already stamped above, so every liveness signal stayed green
     * while netmap updates were lost. Compression is disabled (Compress: ""), so responses arrive at
     * full size and spanning is the normal case for anything but a keepalive. */
    if (ml->lp_acc && ml->lp_acc_len >= 4) {
        size_t consumed = 0;
        for (;;) {
            size_t avail = ml->lp_acc_len - consumed;
            if (avail < 4) break;
            uint8_t *m = ml->lp_acc + consumed;
            uint32_t size = (uint32_t)m[0] | ((uint32_t)m[1] << 8) |
                            ((uint32_t)m[2] << 16) | ((uint32_t)m[3] << 24);
            /* Must be `- 4`: the accumulator holds ML_JSON_BUFFER_SIZE bytes and
             * a message occupies 4 + size, so anything larger can never complete
             * and would churn the buffer forever. */
            if (size == 0 || size > ML_JSON_BUFFER_SIZE - 4) {
                /* An unsatisfiable size means the length-prefixed stream is out
                 * of frame. Discarding the buffer does NOT realign it - the next
                 * read still lands mid-message while ctrl_stream_rx_ms keeps
                 * getting stamped, so the node would sit wedged with every
                 * liveness signal green. Same reasoning as the oversized-H2
                 * guard above: once framing is lost there is no recovery within
                 * the session - close it and let the coord state machine
                 * reconnect. */
                ESP_LOGE(TAG, "long-poll: implausible message size %lu ('%c%c%c%c') - "
                              "stream out of frame, dropping the session (%u buffered bytes)",
                         (unsigned long)size,
                         isprint(m[0]) ? m[0] : '.', isprint(m[1]) ? m[1] : '.',
                         isprint(m[2]) ? m[2] : '.', isprint(m[3]) ? m[3] : '.',
                         (unsigned)ml->lp_acc_len);
                ml->lp_acc_len = 0;
                ml->h2_acc_len = 0;
                consumed = 0;
                proto_err = true;
                break;
            }
            if (avail < 4 + (size_t)size) break;   /* incomplete - keep for the next read */

            char *ps = (char *)m + 4;
            char saved = ps[size];
            ps[size] = '\0';
            s_map_text = NULL;
            cJSON *update_json;
            if (small_ram) {
                update_json = map_parse_small_root(ps, size);   /* #48 */
                if (update_json) { s_map_text = ps; s_map_text_len = size; }
            } else {
                update_json = cJSON_Parse(ps);
            }
            ps[size] = saved;
            if (update_json) {
                if (ml->lp_full_map_owed) {
                    /* Did the full map arrive (and fit)? Without PSRAM the
                     * Peers array is not in the cJSON root - it is walked
                     * from the text - so look for the member there. */
                    bool full_map;
                    if (small_ram) {
                        ml_json_slice pv;
                        full_map = s_map_text && map_find_member(s_map_text, s_map_text_len, "Peers", &pv) && pv.begin != NULL;
                    } else {
                        full_map = cJSON_GetObjectItem(update_json, "Peers") != NULL;
                    }
                    if (full_map) ml->lp_full_map_owed = false;
                }
                apply_long_poll_map(ml, update_json);
                cJSON_Delete(update_json);
                s_map_text = NULL;
                /* A home-region change made from a streamed DERPMap: the
                 * control plane gets the new NetInfo now, not at the next
                 * reconnect. (The full-netmap path is followed by the
                 * initial endpoint update anyway.) */
                if (ml->netinfo_dirty) do_send_endpoint_update(ml, noise);
            } else {
                ESP_LOGW(TAG, "long-poll: %lu-byte message failed to parse", (unsigned long)size);
                if (small_ram) ml->node_info_stale = true;   /* out of memory: like a skipped map */
            }
            consumed += 4 + size;
        }
        if (consumed > 0 && consumed <= ml->lp_acc_len) {
            memmove(ml->lp_acc, ml->lp_acc + consumed, ml->lp_acc_len - consumed);
            ml->lp_acc_len -= consumed;
        }
    }
    if (small_ram && ml->lp_acc && ml->lp_acc_len == 0) {
        /* #48: nothing pending - give the accumulator back until the next message. */
        free(ml->lp_acc);
        ml->lp_acc = NULL;
        ml->lp_acc_cap = 0;
    }

    free(frame_buf);
    if (proto_err) return -1;   /* caller closes the connection and reconnects */
    return 1;
}

/* Symmetric NAT check: probe a STUN server other than the one the first
 * mapping came from. Limited, so a network that blocks the second server is
 * not probed forever; the check then stays open and no NAT type is reported. */
#define ML_STUN_NAT_CHECK_TRIES 5
static void send_nat_check_probe(microlink_t *ml) {
    if (ml->stun_nat_checked || ml->stun_nat_ref_ip == 0) return;
    if (ml->stun_nat_tries >= ML_STUN_NAT_CHECK_TRIES) return;
    uint32_t ip = ml->stun_fallback_ip;
    uint16_t port = ML_STUN_FALLBACK_PORT;
    if (ip == 0 || ip == ml->stun_nat_ref_ip) {
        ip = ml->stun_primary_ip;
        port = ML_STUN_PRIMARY_PORT;
    }
    if (ip == 0 || ip == ml->stun_nat_ref_ip) return;   /* no second server known */
    ml->stun_nat_tries++;
    ml_stun_send_probe_to(ml, ip, port);
    ESP_LOGI(TAG, "Sent STUN to a second server for NAT type detection (%u/%u)",
             (unsigned)ml->stun_nat_tries, (unsigned)ML_STUN_NAT_CHECK_TRIES);
}

/* ============================================================================
 * Coordination Task Main Loop
 * ========================================================================== */

void ml_coord_task(void *arg) {
    microlink_t *ml = (microlink_t *)arg;
    ESP_LOGI(TAG, "Coord task started (Core %d)", xPortGetCoreID());

    coord_state_t state = COORD_IDLE;
    ml_coord_cmd_t cmd;
    uint64_t last_activity_ms = ml_get_time_ms();
    int reconnect_attempts = 0;

    /* Noise protocol state - owned exclusively by this task */
    ml_noise_state_t noise = {0};

    /* Wait for WiFi/cellular OR shutdown */
    ESP_LOGI(TAG, "Waiting for WiFi...");
    {
        EventBits_t wb = xEventGroupWaitBits(ml->events,
                             ML_EVT_WIFI_CONNECTED | ML_EVT_SHUTDOWN_REQUEST,
                             pdFALSE, pdFALSE, portMAX_DELAY);
        if (wb & ML_EVT_SHUTDOWN_REQUEST) {
            ESP_LOGI(TAG, "Shutdown requested before WiFi, exiting");
            ml_task_exiting(ml);
            vTaskDelete(NULL);
            return;
        }
    }

    while (!(xEventGroupGetBits(ml->events) & ML_EVT_SHUTDOWN_REQUEST)) {
        /* Check for commands (non-blocking) */
        if (xQueueReceive(ml->coord_cmd_queue, &cmd, 0) == pdTRUE) {
            switch (cmd) {
            case ML_CMD_CONNECT:
                if (state == COORD_IDLE) {
                    state = COORD_STUN_PROBE;
                    ml->state = ML_STATE_CONNECTING;
                }
                break;
            case ML_CMD_DISCONNECT:
                ml_conn_close(ml);
                state = COORD_IDLE;
                ml->state = ML_STATE_IDLE;
                break;
            case ML_CMD_FORCE_RECONNECT:
                state = COORD_RECONNECTING;
                break;
            case ML_CMD_UPDATE_ENDPOINTS:
                /* TODO: Send endpoint update on existing H2 connection */
                break;
            }
        }

        /* DERP reconnect is now handled by the DERP I/O task itself.
         * The I/O task checks ML_EVT_DERP_RECONNECT directly. */

        switch (state) {
        case COORD_IDLE:
            vTaskDelay(pdMS_TO_TICKS(100));
            break;

        case COORD_STUN_PROBE:
            s_alloc_failed = false;   /* a new session: nothing left over from the last one */
            ESP_LOGI(TAG, "Running STUN probe...");
            /* Pre-resolve STUN servers (cached, only resolves once) */
            ml_stun_resolve_servers(ml);
            /* Reset retry state for fresh probe sequence */
            ml->stun_retry_count = 1;  /* First probe counts as attempt 1 */
            /* The NAT check starts over with the session: a new set of tries,
             * and a reference mapping from this network. A finished one too:
             * the reconnect may be on another uplink (Wi-Fi to cellular), and
             * the old network's NAT type would be reported for it. */
            /* Replies still queued belong to the last session, maybe to the
             * uplink the device has left: one of them must not become the
             * reference of the new check. */
            {
                ml_rx_packet_t old_pkt;
                while (xQueueReceive(ml->stun_rx_queue, &old_pkt, 0) == pdTRUE) free(old_pkt.data);
            }
            ml->stun_nat_checked = false;
            ml->stun_nat_ref_ip = 0;
            ml->stun_nat_tries = 0;
            ml->stun_using_fallback = false;
            ml->stun_last_probe_ms = ml_get_time_ms();
            /* Send first probe to Tailscale STUN primary (IPv4) */
            if (ml->stun_primary_ip) {
                ml_stun_send_probe_to(ml, ml->stun_primary_ip, ML_STUN_PRIMARY_PORT);
            } else if (ml->stun_fallback_ip) {
                ml->stun_using_fallback = true;
                ml_stun_send_probe_to(ml, ml->stun_fallback_ip, ML_STUN_FALLBACK_PORT);
            } else {
                /* Both DNS failed, try hostname-based as last resort */
                ml_stun_send_probe(ml, ML_STUN_PRIMARY_HOST, ML_STUN_PRIMARY_PORT);
            }
            /* Also send IPv6 STUN probe if resolved */
            {
                static const uint8_t zero16[16] = {0};
                if (memcmp(ml->stun_primary_ip6, zero16, 16) != 0) {
                    ml_stun_send_probe_ipv6(ml, ml->stun_primary_ip6, ML_STUN_PRIMARY_PORT);
                }
            }
            state = COORD_DNS_RESOLVE;
            break;

        case COORD_DNS_RESOLVE:
        case COORD_TCP_CONNECT:
            if (do_tcp_connect(ml) < 0) {
                ESP_LOGE(TAG, "TCP connect failed, retrying...");
                state = COORD_RECONNECTING;
                break;
            }
            ml->h2_next_stream_id = 7;  /* Reset H2 stream counter for new connection */
            ml->last_ep_update_hash = 0;   /* new map session: send the endpoints once regardless */
            state = COORD_NOISE_HANDSHAKE;
            break;

        case COORD_NOISE_HANDSHAKE:
            ml->state = ML_STATE_REGISTERING;
            if (do_noise_handshake(ml, &noise) < 0) {
                ESP_LOGE(TAG, "Noise handshake failed");
                ml_conn_close(ml);
                state = COORD_RECONNECTING;
                break;
            }
            /* Process proactive server frames (EarlyNoise, H2 SETTINGS)
             * before sending our H2 preface. Extracts nodeKeyChallenge
             * and adjusts rx_nonce. */
            process_proactive_frames(ml, &noise);
            state = COORD_H2_PREFACE;
            break;

        case COORD_H2_PREFACE:
            if (do_h2_preface(ml, &noise) < 0) {
                ESP_LOGE(TAG, "H2 preface failed");
                ml_conn_close(ml);
                state = COORD_RECONNECTING;
                break;
            }
            state = COORD_REGISTER;
            break;

        case COORD_REGISTER:
            ESP_LOGI(TAG, "Registering...");
            if (do_register(ml, &noise) < 0) {
                ESP_LOGE(TAG, "Registration failed");
                ml_conn_close(ml);
                state = COORD_RECONNECTING;
                break;
            }
            state = COORD_FETCH_PEERS;
            break;

        case COORD_FETCH_PEERS:
            ESP_LOGI(TAG, "Fetching peers...");
            {
                bool lp_started = false;
                int fp_rc;
                ml->lp_full_map_owed = false;   /* per session: only the skip below sets it */
                if (ml_small_ram() && ml->connected_at_ms != 0 && ml->vpn_ip != 0 && ml->peer_count > 0) {
                    /* #90: a control-plane reconnect on a chip without PSRAM.
                     * The first fetch of this run was taken with the heap
                     * still free; now the WireGuard peers, the relay TLS
                     * session and everything else are up, and the one
                     * contiguous block the whole map needs is gone (measured
                     * on an ESP32-C3, 9 peers: 31 KB map, 29 KB largest
                     * block, and growing the buffer needs old + new at once).
                     * Retrying never helps. The map of this run is still
                     * held, so do not fetch it again: open the stream and
                     * follow the updates, exactly as after the first fetch. */
                    ESP_LOGI(TAG, "No PSRAM: keeping the tailnet map of this run, not fetching it again");
                    ml->lp_full_map_owed = true;   /* the stream's first full map has to make up for it */
                    ml->node_info_stale = true;    /* the key expiry may have changed during the outage */
                    fp_rc = 0;
                } else {
                    fp_rc = do_map_exchange(ml, &noise, true);
                }
                if (fp_rc < 0) {
                    ESP_LOGW(TAG, "MapRequest failed, will retry");
                    ml_conn_close(ml);
                    state = COORD_RECONNECTING;
                    break;
                }

                if (fp_rc == 1) {
                    /* Empty fetch response (Headscale >= 0.26): the initial
                     * netmap — Node, peers AND DERPMap — is only delivered
                     * on the streaming long-poll.  Open the stream now and
                     * consume the initial full map from it with the same
                     * robust reader/parser the classic fetch uses. */
                    ESP_LOGI(TAG, "Reading initial netmap from the long-poll stream");
                    if (do_start_long_poll(ml, &noise) < 0) {
                        ESP_LOGW(TAG, "Failed to start long-poll");
                        ml_conn_close(ml);
                        state = COORD_RECONNECTING;
                        break;
                    }
                    lp_started = true;
                    int sm_rc = do_map_exchange(ml, &noise, false);
                    if (sm_rc == ML_NOISE_RECV_DESYNC) {
                        ESP_LOGW(TAG, "Initial netmap could not be received, reconnecting");
                        ml_conn_close(ml);
                        state = COORD_RECONNECTING;
                        break;
                    }
                    if (sm_rc < 0) {
                        /* Not fatal: poll_map_update may still pick up
                         * (small) updates from the stream. */
                        ESP_LOGW(TAG, "No initial netmap on the long-poll stream yet");
                        s_alloc_failed = false;   /* the session goes on: not an out-of-memory end */
                    }
                }

                /* Signal registration only now — the wg_mgr task wakes on
                 * this bit and immediately snapshots ml->vpn_ip into the WG
                 * netif address. On the streamed-netmap path (Headscale >=
                 * 0.26) the VPN IP is only known after the stream read
                 * above; signalling before it left the netif on the temp
                 * 100.64.0.1 forever, and a netif whose address never
                 * matches the real tailnet IP silently drops every inbound
                 * packet (all TCP dead while DISCO keeps answering). */
                xEventGroupSetBits(ml->events, ML_EVT_COORD_REGISTERED);

                if (!ml->derp.connected) {
                    /* Signal DERP I/O task to connect (connection now owned by I/O task) */
                    xEventGroupSetBits(ml->events, ML_EVT_DERP_CONNECT_REQ);
                    /* Wait for DERP to connect (up to 15s) before continuing.
                     * Also wake on a stop request: once the DERP I/O task has
                     * exited, ML_EVT_DERP_CONNECTED never comes, and this wait
                     * is exactly as long as microlink_stop() is willing to
                     * wait for us - a stop arriving here used to be reported
                     * as "1 task(s) still running 15000 ms after the stop
                     * request" (measured: the coord task signed off 100 ms
                     * after the deadline). */
                    /* Give the relay a moment, not 15 s: the long-poll and
                     * "connected" do not depend on it (the I/O task keeps
                     * connecting in the background, and the home region
                     * reported to the control plane is decided before the
                     * connect). Peers that need the relay reach us a second
                     * later; a relay that is down no longer holds the whole
                     * connect for 15 s (TimelyToga/microlink fork). */
                    ESP_LOGI(TAG, "Waiting briefly for the DERP I/O task to connect...");
                    EventBits_t derp_wb = xEventGroupWaitBits(ml->events,
                                        ML_EVT_DERP_CONNECTED | ML_EVT_SHUTDOWN_REQUEST,
                                        pdFALSE, pdFALSE, pdMS_TO_TICKS(500));
                    if (derp_wb & ML_EVT_SHUTDOWN_REQUEST) {
                        ESP_LOGI(TAG, "Stop requested while waiting for DERP - not continuing the connect");
                        break;   /* leaves the state switch; the task loop sees the bit and exits */
                    }
                }

                /* Start streaming long-poll for incremental updates */
                if (!lp_started && do_start_long_poll(ml, &noise) < 0) {
                    ESP_LOGW(TAG, "Failed to start long-poll (non-fatal)");
                }
            }

            /* Send initial endpoint update if STUN already completed.
             * (STUN runs concurrently and may have results by now.) */
            if (ml->stun_public_ip != 0 || ml->stun_has_ipv6) {
                do_send_endpoint_update(ml, &noise);
            }

            /* Send initial HTTP/2 PING immediately to keep connection active
             * before the periodic 5s timer kicks in (server has ~20s idle timeout) */
            {
                uint8_t ping_frame[17];
                ping_frame[0] = 0x00; ping_frame[1] = 0x00; ping_frame[2] = 0x08;
                ping_frame[3] = 0x06; ping_frame[4] = 0x00;
                ping_frame[5] = 0x00; ping_frame[6] = 0x00;
                ping_frame[7] = 0x00; ping_frame[8] = 0x00;
                memset(ping_frame + 9, 0x42, 8);
                noise_send(ml, &noise, ping_frame, sizeof(ping_frame));
                ESP_LOGI(TAG, "Sent initial HTTP/2 PING after long-poll");
            }

            state = COORD_LONG_POLL;
            ml->state = ML_STATE_CONNECTED;
            ml->connected_at_ms = ml_get_time_ms();
            reconnect_attempts = 0;
            last_activity_ms = ml->connected_at_ms;
            /* Seed the server-RX freshness clocks at (re)connect; from here
             * they only advance on genuine inbound frames (see
             * poll_map_update). */
            ml->ctrl_last_rx_ms = ml->connected_at_ms;
            ml->ctrl_stream_rx_ms = ml->connected_at_ms;

            /* Notify app */
            if (ml->state_cb) {
                ml->state_cb(ml, ML_STATE_CONNECTED, ml->state_cb_data);
            }
            break;

        case COORD_LONG_POLL:
            {
                uint64_t now = ml_get_time_ms();

                /* Check control plane watchdog (120s) */
                if (now - last_activity_ms > ml->t_ctrl_watchdog_ms) {
                    ESP_LOGW(TAG, "Control plane watchdog timeout");
                    state = COORD_RECONNECTING;
                    break;
                }

                /* Stream-liveness watchdog (#32). The transport can look
                 * perfectly healthy — the server's HTTP/2 front end keeps
                 * ACKing our 5 s PINGs, resetting last_activity_ms — while
                 * the server-side mapSession is silently gone: the admin
                 * console shows the node offline, netmap updates stop, new
                 * peers can't reach us, and existing tunnels keep working
                 * so nothing else notices. The mapSession itself sends a
                 * KeepAlive MapResponse roughly every minute, so prolonged
                 * stream-5 silence means the session is dead regardless of
                 * transport health — reconnect (full re-register, ~40 s). */
                if (now - ml->ctrl_stream_rx_ms > ML_CTRL_STREAM_STALE_MS) {
                    ESP_LOGW(TAG, "Control-plane map stream silent for %lu s — "
                                  "mapSession presumed dead, reconnecting",
                             (unsigned long)((now - ml->ctrl_stream_rx_ms) / 1000));
                    state = COORD_RECONNECTING;
                    break;
                }

                /* Check for STUN response in queue (IPv4 or IPv6) */
                ml_rx_packet_t stun_pkt;
                if (xQueueReceive(ml->stun_rx_queue, &stun_pkt, 0) == pdTRUE) {
                    uint32_t pub_ip;
                    uint16_t pub_port;
                    bool parsed = false;

                    /* Try IPv4 parse first */
                    if (ml_stun_parse_response(stun_pkt.data, stun_pkt.len,
                                                &pub_ip, &pub_port)) {
                        /* Symmetric NAT check: the mapped port as two DIFFERENT
                         * STUN servers see it. The reply is matched to its
                         * server by source address: the second reply used to
                         * be taken for the other server's whatever it came
                         * from, so a lost reply (the next one was the periodic
                         * re-probe of the same server) or an unreachable
                         * primary (both replies from the fallback) reported a
                         * symmetric NAT as a cone NAT. */
                        bool nat_compare = false;
                        if (!ml->stun_nat_checked && stun_pkt.src_ip != 0) {
                            if (ml->stun_nat_ref_ip == 0) {
                                ml->stun_nat_ref_ip = stun_pkt.src_ip;
                                ml->stun_nat_ref_port = pub_port;
                                send_nat_check_probe(ml);
                            } else if (stun_pkt.src_ip == ml->stun_nat_ref_ip) {
                                ml->stun_nat_ref_port = pub_port;
                            } else {
                                nat_compare = true;
                                ml->stun_secondary_port = pub_port;
                                ml->stun_nat_checked = true;
                                if (ml->stun_nat_ref_port != pub_port) {
                                    ml->nat_mapping_varies = true;
                                    ESP_LOGW(TAG, "Symmetric NAT detected: port %u vs %u "
                                             "(direct connections unlikely)",
                                             ml->stun_nat_ref_port, pub_port);
                                } else {
                                    ml->nat_mapping_varies = false;
                                    ESP_LOGI(TAG, "Cone NAT: port %u consistent "
                                             "(direct connections possible)", pub_port);
                                }
                            }
                        }
                        /* The reply that only served the comparison does not
                         * replace the address in use (as before). */
                        if (!nat_compare || ml->stun_public_ip == 0) {
                            ml->stun_public_ip = pub_ip;
                            ml->stun_public_port = pub_port;
                            ml->stun_retry_count = 0;
                        }
                        parsed = true;
                    }

                    /* Try IPv6 parse (response may contain IPv6 XOR-MAPPED-ADDRESS) */
                    if (!parsed) {
                        uint8_t ip6[16];
                        uint16_t port6;
                        if (ml_stun_parse_response_ipv6(stun_pkt.data, stun_pkt.len,
                                                         ip6, &port6)) {
                            memcpy(ml->stun_public_ip6, ip6, 16);
                            ml->stun_public_port6 = port6;
                            ml->stun_has_ipv6 = true;
                            /* Use IPv6 port for NAT detection if no IPv4 result yet */
                            if (ml->stun_public_port == 0) {
                                ml->stun_public_port = port6;
                            }
                            ml->stun_retry_count = 0;  /* Got a result, stop retrying */
                            ESP_LOGI(TAG, "STUN IPv6 result obtained, port %u", port6);
                            /* The NAT check needs an IPv4 mapping: ask for one
                             * if none has come in yet. */
                            if (!ml->stun_nat_checked && ml->stun_nat_ref_ip == 0 && ml->stun_fallback_ip) {
                                ml_stun_send_probe_to(ml, ml->stun_fallback_ip,
                                                       ML_STUN_FALLBACK_PORT);
                            }
                            parsed = true;
                        }
                    }

                    if (parsed) {
                        xEventGroupSetBits(ml->events, ML_EVT_STUN_COMPLETE);
                        /* Send endpoint update to control plane immediately.
                         * With Version >= 68, Stream=true MapRequests have endpoints
                         * IGNORED, so we need this separate Stream=false request. */
                        do_send_endpoint_update(ml, &noise);
                    }
                    free(stun_pkt.data);
                }

                /* STUN retry logic: 3 attempts per server, 2s apart, then fallback */
                if (ml->stun_retry_count > 0 && ml->stun_retry_count <= ML_STUN_MAX_RETRIES) {
                    if (now - ml->stun_last_probe_ms > ML_STUN_RETRY_INTERVAL_MS) {
                        if (!ml->stun_using_fallback && ml->stun_primary_ip) {
                            ml_stun_send_probe_to(ml, ml->stun_primary_ip, ML_STUN_PRIMARY_PORT);
                        } else if (ml->stun_fallback_ip) {
                            ml_stun_send_probe_to(ml, ml->stun_fallback_ip, ML_STUN_FALLBACK_PORT);
                        }
                        ml->stun_last_probe_ms = now;
                        ml->stun_retry_count++;
                        if (ml->stun_retry_count > ML_STUN_MAX_RETRIES && !ml->stun_using_fallback) {
                            /* Primary exhausted, switch to fallback */
                            ESP_LOGW(TAG, "STUN primary failed after %d retries, trying fallback",
                                     ML_STUN_MAX_RETRIES);
                            ml->stun_using_fallback = true;
                            ml->stun_retry_count = 1;
                            if (ml->stun_fallback_ip) {
                                ml_stun_send_probe_to(ml, ml->stun_fallback_ip, ML_STUN_FALLBACK_PORT);
                                ml->stun_last_probe_ms = now;
                            }
                        }
                    }
                }

                /* Periodic STUN re-probe (every 23s) — fresh probe sequence */
                static uint64_t last_stun_ms = 0;
                if (now - last_stun_ms > ml->t_stun_interval_ms) {
                    ml->stun_retry_count = 1;
                    ml->stun_using_fallback = false;
                    ml->stun_last_probe_ms = now;
                    /* IPv4 probe */
                    if (ml->stun_primary_ip) {
                        ml_stun_send_probe_to(ml, ml->stun_primary_ip, ML_STUN_PRIMARY_PORT);
                    } else if (ml->stun_fallback_ip) {
                        ml->stun_using_fallback = true;
                        ml_stun_send_probe_to(ml, ml->stun_fallback_ip, ML_STUN_FALLBACK_PORT);
                    } else {
                        ml_stun_send_probe(ml, ML_STUN_PRIMARY_HOST, ML_STUN_PRIMARY_PORT);
                    }
                    /* IPv6 probe (alongside IPv4) */
                    {
                        static const uint8_t zero16[16] = {0};
                        if (memcmp(ml->stun_primary_ip6, zero16, 16) != 0) {
                            ml_stun_send_probe_ipv6(ml, ml->stun_primary_ip6, ML_STUN_PRIMARY_PORT);
                        }
                    }
                    /* NAT check still open: its probe or the reply was lost.
                     * Ask the second server again, a few times. */
                    if (!ml->stun_nat_checked && ml->stun_nat_ref_ip) send_nat_check_probe(ml);
                    last_stun_ms = now;
                }

                /* Periodic DERP NotePreferred keepalive (every 60s) */
                static uint64_t last_derp_keepalive_ms = 0;
                if (ml->derp.connected && now - last_derp_keepalive_ms > 60000) {
                    uint8_t preferred = 0x01;
                    uint8_t *ka_data = malloc(1);
                    if (ka_data) {
                        *ka_data = preferred;
                        ml_derp_tx_item_t ka_item = {
                            .data = ka_data,
                            .len = 1,
                            .frame_type = 0x07,  /* NotePreferred */
                        };
                        memset(ka_item.dest_pubkey, 0, 32);
                        if (xQueueSend(ml->derp_tx_queue, &ka_item, 0) != pdTRUE) {
                            free(ka_data);
                        }
                    }
                    last_derp_keepalive_ms = now;
                }

                /* Key expiry check (every 10 s) against the control plane's clock:
                 * the expiry may pass while the stream is quiet. */
                if (ml->key_expiry_epoch > 0 && !ml->key_expired) {
                    static uint64_t last_expiry_check_ms = 0;
                    if (now - last_expiry_check_ms > 10000) {
                        last_expiry_check_ms = now;
                        check_key_expired(ml, false);
                    }
                }

                /* Send HTTP/2 PING every 5 seconds to keep control plane alive.
                 * The server has a ~20s idle timeout; PINGs maintain bidirectional
                 * activity and are what actually keep us "online". (v1 reference) */
                static uint64_t last_h2_ping_ms = 0;
                if (now - last_h2_ping_ms >= 5000) {
                    uint8_t ping_frame[17];
                    ping_frame[0] = 0x00; ping_frame[1] = 0x00; ping_frame[2] = 0x08;
                    ping_frame[3] = 0x06;  /* Type: PING */
                    ping_frame[4] = 0x00;  /* Flags: none */
                    ping_frame[5] = 0x00; ping_frame[6] = 0x00;
                    ping_frame[7] = 0x00; ping_frame[8] = 0x00;  /* Stream 0 */
                    /* Opaque 8-byte payload (timestamp for identification) */
                    uint64_t ping_id = now;
                    for (int b = 0; b < 8; b++)
                        ping_frame[9 + b] = (ping_id >> (56 - b * 8)) & 0xFF;
                    int ping_ret = noise_send(ml, &noise, ping_frame, sizeof(ping_frame));
                    if (ping_ret >= 0) {
                        last_h2_ping_ms = now;
                        last_activity_ms = now;
                    } else {
                        ESP_LOGW(TAG, "H2 PING send failed, reconnecting");
                        state = COORD_RECONNECTING;
                        break;
                    }
                }

                /* Poll for streaming MapResponse updates */
                int poll_ret = poll_map_update(ml, &noise);
                if (poll_ret > 0) {
                    last_activity_ms = now;  /* Reset watchdog */
                    /* Genuine server-originated frame — unlike last_activity_ms
                     * this is NOT touched by our own PING send, so coord_age
                     * (now - ctrl_last_rx_ms) climbs the moment the control
                     * plane goes silent even while the socket still accepts
                     * writes. That climb is the wedge fingerprint. */
                    ml->ctrl_last_rx_ms = now;
                } else if (poll_ret < 0) {
                    ESP_LOGW(TAG, "Long-poll connection lost");
                    state = COORD_RECONNECTING;
                    break;
                }

                vTaskDelay(pdMS_TO_TICKS(50));
            }
            break;

        case COORD_RECONNECTING:
            {
                uint32_t backoff_ms = 1000 << (reconnect_attempts > 4 ? 4 : reconnect_attempts);
                if (backoff_ms > ML_CTRL_BACKOFF_MAX_MS) backoff_ms = ML_CTRL_BACKOFF_MAX_MS;

                ESP_LOGI(TAG, "Reconnecting in %lu ms (attempt %d)",
                         (unsigned long)backoff_ms, reconnect_attempts + 1);

                /* #90: a session that ended because a receive buffer could not
                 * be allocated ends the same way on the next try - the heap
                 * does not get less fragmented by waiting. Count such sessions
                 * in a row (the fetch and the stream alike; reaching CONNECTED
                 * in between does not clear it, a session that ends for any
                 * other reason does) so the owner can restart the whole stack,
                 * which fetches the map with a free heap as boot does. Only on
                 * an instance that has been connected: a board that can never
                 * fit the map must not be restarted in a loop. */
                if (s_alloc_failed && ml->connected_at_ms != 0) {
                    if (ml->ctrl_nomem_streak < 255) ml->ctrl_nomem_streak++;
                } else {
                    ml->ctrl_nomem_streak = 0;
                }
                s_alloc_failed = false;

                ml->state = ML_STATE_RECONNECTING;

                /* Wait on command queue with backoff timeout (interruptible!) */
                ml_coord_cmd_t wake_cmd;
                if (xQueueReceive(ml->coord_cmd_queue, &wake_cmd, pdMS_TO_TICKS(backoff_ms)) == pdTRUE) {
                    if (wake_cmd == ML_CMD_DISCONNECT) {
                        state = COORD_IDLE;
                        ml->state = ML_STATE_IDLE;
                        break;
                    }
                }

                reconnect_attempts++;

                /* Close old connection */
                ml_conn_close(ml);

                /* Reset Noise state for fresh handshake */
                memset(&noise, 0, sizeof(noise));

                state = COORD_STUN_PROBE;
            }
            break;
        }
    }

    /* Cleanup */
    ml_conn_close(ml);
    memset(&noise, 0, sizeof(noise));

    ESP_LOGI(TAG, "Coord task exiting");
    ml_task_exiting(ml);
    vTaskDelete(NULL);
}
