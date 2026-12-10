// Minimal HTTP server on port 80 for the status page (lwIP raw TCP API).
// One request per connection; the reply ends with the connection closed.
#pragma once

#include <stddef.h>

// Renders the page for "/" into out; returns its length, or 0 on failure.
typedef size_t (*http_render_fn)(char *out, size_t cap);

void http_start(http_render_fn render_status);
