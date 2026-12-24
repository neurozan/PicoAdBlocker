#include "dot_tls.h"

#include "ca_roots.h"
#include "config.h"
#include "hardware/sync.h"
#include "mbedtls/build_info.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

// 3.6.7 and 3.6.8 fix how certificates and keys from the server are parsed.
#if MBEDTLS_VERSION_NUMBER < 0x03060800
#error "mbedTLS 3.6.8 or later needed: set PICO_MBEDTLS_PATH (see README.md)"
#endif

dot_tls_t dot_tls;

// Core 1's own: mbedTLS is built without locks, so nothing here is shared
// with the list download on core 0, the parsed roots included.
static mbedtls_entropy_context s_entropy;
static mbedtls_ctr_drbg_context s_random;
static mbedtls_x509_crt s_roots;
static mbedtls_ssl_config s_config;
static mbedtls_ssl_context s_ssl;
// The last session, offered to the resolver at the next connection: if it
// accepts, both skip the certificates and the key exchange.
static mbedtls_ssl_session s_session;
static bool s_have_session;
static void (*s_wake_core0)(void);

static int bio_send(void *ctx, const unsigned char *data, size_t len)
{
    (void)ctx;
    const size_t n = ring_write(&dot_tls.out, data, len);
    if (n == 0) {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    s_wake_core0();
    return (int)n;
}

static int bio_recv(void *ctx, unsigned char *data, size_t len)
{
    (void)ctx;
    // Read before the ring: once it is set, no more bytes follow.
    const bool eof = atomic_load(&dot_tls.eof);
    const size_t n = ring_read(&dot_tls.in, data, len);
    if (n == 0) {
        return eof ? 0 : MBEDTLS_ERR_SSL_WANT_READ;
    }
    s_wake_core0(); // room for more
    return (int)n;
}

bool dot_tls_init(void)
{
    mbedtls_entropy_init(&s_entropy);
    mbedtls_ctr_drbg_init(&s_random);
    mbedtls_x509_crt_init(&s_roots);
    mbedtls_ssl_config_init(&s_config);
    mbedtls_ssl_init(&s_ssl);
    mbedtls_ssl_session_init(&s_session);
    if (mbedtls_ctr_drbg_seed(&s_random, mbedtls_entropy_func, &s_entropy,
                              NULL, 0) != 0 ||
        mbedtls_x509_crt_parse(&s_roots,
                               (const unsigned char *)ca_roots_dot_pem,
                               ca_roots_dot_pem_size) != 0 ||
        mbedtls_ssl_config_defaults(&s_config, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        return false;
    }
    mbedtls_ssl_conf_rng(&s_config, mbedtls_ctr_drbg_random, &s_random);
    mbedtls_ssl_conf_ca_chain(&s_config, &s_roots, NULL);
    mbedtls_ssl_conf_authmode(&s_config, MBEDTLS_SSL_VERIFY_REQUIRED);
    // The name for SNI, and the one the certificate must carry.
    if (mbedtls_ssl_setup(&s_ssl, &s_config) != 0 ||
        mbedtls_ssl_set_hostname(&s_ssl, DOT_SERVER_NAME) != 0) {
        return false;
    }
    mbedtls_ssl_set_bio(&s_ssl, NULL, bio_send, bio_recv, NULL);
    return true;
}

static void set_state(dot_tls_state_t state)
{
    atomic_store(&dot_tls.state, state);
    s_wake_core0();
}

static bool want(int r)
{
    return r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE;
}

static void drop_session(void)
{
    mbedtls_ssl_session_free(&s_session); // and leaves it initialised
    s_have_session = false;
}

// Returns 0 once connected, or the error. The certificate chain and the
// name are checked inside (VERIFY_REQUIRED). __wfe() returns at once if
// core 0 signalled since the last one, so no wake-up is lost.
static int handshake(void)
{
    int r = mbedtls_ssl_session_reset(&s_ssl);
    if (r == 0 && s_have_session) {
        r = mbedtls_ssl_set_session(&s_ssl, &s_session);
    }
    while (r == 0 && (r = mbedtls_ssl_handshake(&s_ssl)) != 0 && want(r)) {
        if (!atomic_load(&dot_tls.run)) {
            break; // out of time
        }
        __wfe();
        r = 0;
    }
    drop_session(); // used, or not good enough to connect
    if (r == 0) {
        s_have_session = mbedtls_ssl_get_session(&s_ssl, &s_session) == 0;
    }
    return r;
}

// Moves plain bytes both ways until the connection ends. Returns why.
static int transfer(void)
{
    size_t writing = 0; // mbedTLS wants the same bytes again after WANT_WRITE
    while (atomic_load(&dot_tls.run)) {
        bool moved = false;

        const uint8_t *query;
        const size_t waiting = ring_readable(&dot_tls.queries, &query);
        if (writing == 0) {
            writing = waiting;
        }
        if (writing > 0) {
            const int r = mbedtls_ssl_write(&s_ssl, query, writing);
            if (r > 0) {
                ring_read_done(&dot_tls.queries, (size_t)r);
                writing = 0;
                moved = true;
                s_wake_core0(); // room for more
            } else if (!want(r)) {
                return r;
            }
        }

        uint8_t *reply;
        const size_t room = ring_writable(&dot_tls.replies, &reply);
        if (room > 0) {
            const int r = mbedtls_ssl_read(&s_ssl, reply, room);
            if (r > 0) {
                ring_write_done(&dot_tls.replies, (size_t)r);
                moved = true;
                s_wake_core0();
            } else if (!want(r)) {
                return r; // 0, or PEER_CLOSE_NOTIFY: closed
            }
        }

        if (!moved) {
            __wfe();
        }
    }
    return 0;
}

void dot_tls_run(void (*wake_core0)(void))
{
    s_wake_core0 = wake_core0;
    for (;;) {
        while (!atomic_load(&dot_tls.run)) {
            __wfe();
        }
        set_state(DOT_TLS_HANDSHAKE);
        int r = handshake();
        if (r == 0) {
            set_state(DOT_TLS_UP);
            r = transfer();
        }
        atomic_store(&dot_tls.error, r);
        set_state(DOT_TLS_ENDED);
        while (atomic_load(&dot_tls.run)) {
            __wfe();
        }
        set_state(DOT_TLS_IDLE);
    }
}
