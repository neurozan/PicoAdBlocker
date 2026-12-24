#include "button.h"

#include "hardware/gpio.h"
#include "hardware/structs/ioqspi.h"
#include "hardware/structs/sio.h"
#include "pico/flash.h"

// As in pico-examples (picoboard/button): with the chip select's output
// turned off, the line floats high unless the button holds it low. Runs
// from RAM with interrupts off and core 1 stopped, since the flash cannot
// be read meanwhile.
static void __no_inline_not_in_flash_func(read_button)(void *pressed)
{
    const unsigned ss = 1; // ioqspi_hw->io[1] is QSPI_SS
    hw_write_masked(&ioqspi_hw->io[ss].ctrl,
                    GPIO_OVERRIDE_LOW << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB,
                    IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS);
    for (volatile int i = 0; i < 1000; ++i) {
        // let the line settle
    }
    *(bool *)pressed = !(sio_hw->gpio_hi_in & SIO_GPIO_HI_IN_QSPI_CSN_BITS);
    hw_write_masked(&ioqspi_hw->io[ss].ctrl,
                    GPIO_OVERRIDE_NORMAL << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB,
                    IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS);
    // Read it back: the write has then reached the pin before the return
    // to code in the flash.
    (void)ioqspi_hw->io[ss].ctrl;
}

bool button_pressed(void)
{
    bool pressed = false;
    // Cannot fail: core 1 is ready to be stopped since dot_start().
    (void)flash_safe_execute(read_button, &pressed, UINT32_MAX);
    return pressed;
}
