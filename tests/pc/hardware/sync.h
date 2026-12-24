// The event register of each core: set by __sev(), waited for and cleared
// by __wfe(), so an event before the wait is not lost.
#pragma once
void __wfe(void);
void __sev(void);
