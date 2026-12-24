#!/bin/sh
# Certificates for tests/test_dot.py, made anew in the given folder: a test
# CA in place of the firmware's roots (ca_roots.c), a resolver with the right
# name, one with another name, and one from a CA the board does not know.
set -e
mkdir -p "$1"
cd "$1"
ca() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
        -keyout "$1.key" -out "$1.pem" -subj "/CN=$1" -days 3650 2>/dev/null
}
cert() { # file, CA, name
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$1.key" -out "$1.csr" -subj "/CN=$3" 2>/dev/null
    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$3" >"$1.ext"
    openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" \
        -CAcreateserial -days 3650 -extfile "$1.ext" -out "$1.pem" 2>/dev/null
}
ca test-ca
ca other-ca
cert good test-ca dns.quad9.net
cert wrong-name test-ca dns.example.net
cert wrong-ca other-ca dns.quad9.net
{
    echo '#include "ca_roots.h"'
    echo 'const char ca_roots_dot_pem[] ='
    sed 's/.*/    "&\\n"/' test-ca.pem
    echo '    ;'
    echo 'const size_t ca_roots_dot_pem_size = sizeof ca_roots_dot_pem;'
} >ca_roots.c
