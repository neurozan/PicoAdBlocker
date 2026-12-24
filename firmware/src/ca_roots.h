#pragma once

#include <stddef.h>

extern const char ca_roots_pem[];
extern const size_t ca_roots_pem_size;

// The same for DNS over TLS (dot_tls.c).
extern const char ca_roots_dot_pem[];
extern const size_t ca_roots_dot_pem_size;
