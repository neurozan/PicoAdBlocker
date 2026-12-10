// Minimal HTTP server on port 80 (lwIP raw TCP API). One request per
// connection; web.c writes the response and the connection closes after it.
#pragma once

#include "pages.h"

// status fills the status page when "/" is asked for.
void http_start(void (*status)(status_info_t *info));
