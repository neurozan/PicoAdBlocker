// The status page, http://<board>/ in a browser: plain text, read only.
// Each request gets the page (or 403, below) and the connection then
// closes. One connection at a time; others are refused until it ends.
//
// Plain text needs no escaping: whatever a blocked name holds, the browser
// shows it as text. The page answers only to the board's own address as
// the Host, so a site that points a name of its own at the board (DNS
// rebinding) cannot read it.
#pragma once

void web_start(void);
