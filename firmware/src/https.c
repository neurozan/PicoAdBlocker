#include "https.h"

#include "ca_roots.h"
#include "config.h"
#include "http_response.h"
#include "lwip/altcp.h"
#include "lwip/altcp_tls.h"
#include "lwip/dns.h"
#include "lwip/netif.h"
#include "mbedtls/platform_time.h"
#include "mbedtls/ssl.h"
#include "pico/time.h"
#include "uptime.h"

#define IDLE_TIMEOUT_MS 20000u // without any progress

// A whole record and a window update must fit in the TCP window (lwipopts.h):
// 5 bytes of header, 8 of explicit nonce and 16 of tag around the content,
// with AES-GCM.
_Static_assert(TCP_WND >= MBEDTLS_SSL_IN_CONTENT_LEN + 29 +
                              TCP_WND_UPDATE_THRESHOLD,
               "TCP_WND must hold a whole TLS record and a window update");

static const char k_request[] = "GET " LIST_PATH " HTTP/1.1\r\n"
                                "Host: " LIST_HOST "\r\n"
                                "User-Agent: PicoAdBlocker/" PICOADBLOCKER_VERSION
                                "\r\n"
                                "Connection: close\r\n\r\n";

static bool s_active;
static https_handler_t s_h;
static ip_addr_t s_addr;
// Made at the first request and kept: the roots are parsed and the random
// generator seeded once, and no connection can outlive its configuration
// (lwIP's TLS layer reports a failed handshake before it closes the
// connection).
static struct altcp_tls_config *s_config;
static struct altcp_pcb *s_pcb;
static http_response_t s_resp;
static uint32_t s_deadline;
// As in dns_tcp.c: a callback returns ERR_ABRT only if its own pcb was
// aborted during it.
static struct altcp_pcb *s_cb_pcb;
static bool s_cb_aborted;

// mbedTLS's clock (MBEDTLS_PLATFORM_MS_TIME_ALT): time since boot is all it
// needs, for handshake timing.
mbedtls_ms_time_t mbedtls_ms_time(void)
{
    return (mbedtls_ms_time_t)(time_us_64() / 1000u);
}

static void progress(void)
{
    s_deadline = uptime_ms() + IDLE_TIMEOUT_MS;
}

// Ends the request: the connection goes first, so done() may start the
// next request.
static void finish(https_result_t result)
{
    if (!s_active) {
        return;
    }
    if (s_pcb) {
        struct altcp_pcb *pcb = s_pcb;
        s_pcb = NULL;
        altcp_arg(pcb, NULL);
        altcp_recv(pcb, NULL);
        altcp_err(pcb, NULL);
        // Everything needed has arrived, so there is nothing to close
        // politely; aborting frees the TLS state at once.
        altcp_abort(pcb);
        if (pcb == s_cb_pcb) {
            s_cb_aborted = true;
        }
    }
    s_active = false;
    s_h.done(s_h.ctx, result);
}

static err_t on_recv(void *arg, struct altcp_pcb *pcb, struct pbuf *p,
                     err_t err)
{
    (void)arg;
    (void)err;
    s_cb_pcb = pcb;
    s_cb_aborted = false;
    if (!p) {
        finish(HTTPS_BAD_RESPONSE); // closed before the whole body
    } else {
        altcp_recved(pcb, p->tot_len);
        progress();
        // Once done or failed, the parser takes no more bytes.
        for (struct pbuf *q = p; q; q = q->next) {
            http_response_feed(&s_resp, q->payload, q->len, s_h.body,
                               s_h.ctx);
        }
        pbuf_free(p);
        if (s_resp.state == HTTP_RESP_DONE) {
            finish(HTTPS_OK);
        } else if (s_resp.state == HTTP_RESP_ERROR) {
            finish(s_resp.status && s_resp.status != 200 ? HTTPS_REFUSED
                                                         : HTTPS_BAD_RESPONSE);
        }
    }
    const bool aborted = s_cb_aborted;
    s_cb_pcb = NULL;
    return aborted ? ERR_ABRT : ERR_OK;
}

static void on_err(void *arg, err_t err)
{
    (void)arg;
    (void)err;
    s_pcb = NULL; // lwIP frees it: already, or (a failed handshake) on return
    finish(HTTPS_CONNECT_FAILED);
}

static err_t on_connected(void *arg, struct altcp_pcb *pcb, err_t err)
{
    (void)arg;
    (void)err;
    progress();
    // If lwIP has no room for these 200 bytes, nothing comes back and the
    // request times out.
    (void)altcp_write(pcb, k_request, sizeof k_request - 1,
                      TCP_WRITE_FLAG_COPY);
    altcp_output(pcb);
    return ERR_OK;
}

static void connect_now(void)
{
    if (!s_config) {
        s_config = altcp_tls_create_config_client(
            (const u8_t *)ca_roots_pem, ca_roots_pem_size);
    }
    s_pcb = s_config ? altcp_tls_new(s_config, IPADDR_TYPE_V4) : NULL;
    if (!s_pcb) {
        finish(HTTPS_NO_MEMORY);
        return;
    }
    // The name for SNI, and the one the certificate must carry.
    if (mbedtls_ssl_set_hostname(altcp_tls_context(s_pcb), LIST_HOST) != 0) {
        finish(HTTPS_NO_MEMORY);
        return;
    }
    altcp_recv(s_pcb, on_recv);
    altcp_err(s_pcb, on_err);
    if (altcp_connect(s_pcb, &s_addr, 443, on_connected) != ERR_OK) {
        finish(HTTPS_CONNECT_FAILED);
    }
}

static void on_dns(const char *name, const ip_addr_t *addr, void *arg)
{
    (void)name;
    (void)arg;
    // lwIP's resolver gives up long before the next request, so a late
    // answer can only find this one over (timed out).
    if (!s_active) {
        return;
    }
    if (!addr) {
        finish(HTTPS_DNS_FAILED);
        return;
    }
    s_addr = *addr;
    progress();
    connect_now();
}

void https_get(const https_handler_t *h)
{
    s_active = true;
    s_h = *h;
    http_response_init(&s_resp);
    progress();

    // Ask the router, as for every name the board forwards. DHCP may have
    // handed out this board itself as the DNS server.
    ip_addr_t router;
    ip_addr_copy_from_ip4(router, *netif_ip4_gw(netif_default));
    dns_setserver(0, &router);

    switch (dns_gethostbyname(LIST_HOST, &s_addr, on_dns, NULL)) {
    case ERR_OK:
        connect_now();
        break;
    case ERR_INPROGRESS:
        break;
    default:
        finish(HTTPS_DNS_FAILED);
        break;
    }
}

void https_poll(uint32_t now)
{
    if (s_active && (int32_t)(now - s_deadline) >= 0) {
        finish(HTTPS_TIMEOUT);
    }
}

const char *https_result_text(https_result_t result)
{
    switch (result) {
    case HTTPS_OK: return "ok";
    case HTTPS_REFUSED: return "file refused";
    case HTTPS_DNS_FAILED: return "name not resolved";
    case HTTPS_CONNECT_FAILED: return "connection or certificate failed";
    case HTTPS_BAD_RESPONSE: return "bad response";
    case HTTPS_TIMEOUT: return "timed out";
    case HTTPS_NO_MEMORY: return "out of memory";
    }
    return "?";
}
