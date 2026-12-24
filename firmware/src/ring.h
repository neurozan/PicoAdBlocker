// A byte queue between the two cores: one writes, the other reads, and
// neither ever waits for the other. Only the writer moves `head` and only
// the reader moves `tail`; the release/acquire pairs make the bytes
// visible before the index that announces them. The size is a power of
// two, so the indices may wrap.
#pragma once

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define RING_SIZE 4096u

typedef struct {
    atomic_uint head; // bytes ever written
    atomic_uint tail; // bytes ever read
    uint8_t buf[RING_SIZE];
} ring_t;

// ---- the reader ------------------------------------------------------------

static inline size_t ring_used(ring_t *r)
{
    return atomic_load_explicit(&r->head, memory_order_acquire) -
           atomic_load_explicit(&r->tail, memory_order_relaxed);
}

// The bytes that can be read in one piece, from *data on.
static inline size_t ring_readable(ring_t *r, const uint8_t **data)
{
    const unsigned at =
        atomic_load_explicit(&r->tail, memory_order_relaxed) % RING_SIZE;
    const size_t used = ring_used(r), straight = RING_SIZE - at;
    *data = r->buf + at;
    return used < straight ? used : straight;
}

static inline void ring_read_done(ring_t *r, size_t n)
{
    atomic_store_explicit(
        &r->tail, atomic_load_explicit(&r->tail, memory_order_relaxed) + n,
        memory_order_release);
}

// Reads up to n bytes; returns how many there were.
static inline size_t ring_read(ring_t *r, uint8_t *out, size_t n)
{
    size_t done = 0;
    const uint8_t *data;
    size_t k;
    while (done < n && (k = ring_readable(r, &data)) > 0) {
        k = k < n - done ? k : n - done;
        memcpy(out + done, data, k);
        ring_read_done(r, k);
        done += k;
    }
    return done;
}

// ---- the writer ------------------------------------------------------------

static inline size_t ring_room(ring_t *r)
{
    return RING_SIZE - (atomic_load_explicit(&r->head, memory_order_relaxed) -
                        atomic_load_explicit(&r->tail, memory_order_acquire));
}

// The room that can be written in one piece, from *data on.
static inline size_t ring_writable(ring_t *r, uint8_t **data)
{
    const unsigned at =
        atomic_load_explicit(&r->head, memory_order_relaxed) % RING_SIZE;
    const size_t room = ring_room(r), straight = RING_SIZE - at;
    *data = r->buf + at;
    return room < straight ? room : straight;
}

static inline void ring_write_done(ring_t *r, size_t n)
{
    atomic_store_explicit(
        &r->head, atomic_load_explicit(&r->head, memory_order_relaxed) + n,
        memory_order_release);
}

// Writes up to n bytes; returns how many there was room for.
static inline size_t ring_write(ring_t *r, const uint8_t *in, size_t n)
{
    size_t done = 0;
    uint8_t *data;
    size_t k;
    while (done < n && (k = ring_writable(r, &data)) > 0) {
        k = k < n - done ? k : n - done;
        memcpy(data, in + done, k);
        ring_write_done(r, k);
        done += k;
    }
    return done;
}

// Only while the other core uses neither end.
static inline void ring_clear(ring_t *r)
{
    atomic_store(&r->head, 0u);
    atomic_store(&r->tail, 0u);
}
