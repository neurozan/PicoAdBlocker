// The BOOTSEL button: no other button on the board.
#pragma once

#include <stdbool.h>

// Reads it. The button pulls the flash's chip select low, so this briefly
// stops the flash (and interrupts) to look: call it a few times a second,
// not in a tight loop.
bool button_pressed(void);
