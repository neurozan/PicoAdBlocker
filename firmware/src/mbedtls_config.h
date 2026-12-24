// mbedTLS for two TLS 1.2 clients: the list download from
// raw.githubusercontent.com (https.c, on core 0) and DNS over TLS
// (dot_tls.c, on core 1). Each checks the server's certificate chain
// against its roots in ca_roots.c. There are no locks (no THREADING_C):
// the two share no mbedTLS object.
//
// No clock on the board, so certificate dates are not checked
// (MBEDTLS_HAVE_TIME_DATE is off); the chain, the host name and the use
// the server's certificate allows (serverAuth) are.
// Entropy comes from the RP2350's TRNG (pico_mbedtls's
// mbedtls_hardware_poll). Memory comes from the C heap, which the SDK
// locks: the parsed roots and the DNS over TLS record buffers for good, the
// download's record buffers only while it runs. lwIP's TLS layer keeps its
// own small structures in lwIP's heap.
#pragma once

// Platform
#define MBEDTLS_HAVE_ASM
// lwIP's altcp TLS layer reads fields mbedTLS 3 marks private, and the
// session start time; HAVE_TIME is uptime only (no HAVE_TIME_DATE, so
// certificate dates are still not checked).
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_HAVE_TIME
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MS_TIME_ALT // https.c: milliseconds since boot
#define MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_ENTROPY_HARDWARE_ALT
#define MBEDTLS_DEPRECATED_REMOVED

// Randomness
#define MBEDTLS_ENTROPY_C
#define MBEDTLS_CTR_DRBG_C

// Hashes and ciphers
#define MBEDTLS_MD_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA384_C // ECDSA P-384 chains (ISRG X2, DigiCert G3, Sectigo E46)
#define MBEDTLS_AES_C
#define MBEDTLS_AES_FEWER_TABLES
#define MBEDTLS_AES_ROM_TABLES // none to build at first use, by either core
#define MBEDTLS_GCM_C // AES-GCM: what GitHub offers every TLS 1.2 client
#define MBEDTLS_CIPHER_C

// Public keys
#define MBEDTLS_BIGNUM_C
// The largest key in ca_roots.c is RSA 4096 (512 bytes). The default, 1024,
// puts a 1 KiB buffer on the stack while a certificate is checked.
#define MBEDTLS_MPI_MAX_SIZE 512
#define MBEDTLS_RSA_C
#define MBEDTLS_PKCS1_V15 // the roots and their chains sign with it
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_DP_SECP384R1_ENABLED
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_OID_C

// Certificates
#define MBEDTLS_BASE64_C
#define MBEDTLS_PEM_PARSE_C
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C

// TLS 1.2 client
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_SERVER_NAME_INDICATION
#define MBEDTLS_SSL_EXTENDED_MASTER_SECRET
#define MBEDTLS_SSL_SESSION_TICKETS // quick reconnections to the resolver
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED
// Servers may send full 16 KiB records; what the client sends is small.
#define MBEDTLS_SSL_IN_CONTENT_LEN 16384
#define MBEDTLS_SSL_OUT_CONTENT_LEN 4096
