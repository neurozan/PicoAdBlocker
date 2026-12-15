#include "button.h"

#include "hardware/gpio.h"
#include "hardware/structs/ioqspi.h"
#include "hardware/structs/sio.h"
#include "hardware/sync.h"

// As in pico-examples (picoboard/button): with the chip select's output
// turned off, the line floats high unless the button holds it low. Runs
// from RAM, since the flash cannot be read meanwhile.
bool __no_inline_not_in_flash_func(button_pressed)(void)
{
    const unsigned ss = 1; // ioqspi_hw->io[1] is QSPI_SS
    const uint32_t irq = save_and_disable_interrupts();
    hw_write_masked(&ioqspi_hw->io[ss].ctrl,
                    GPIO_OVERRIDE_LOW << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB,
                    IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS);
    for (volatile int i = 0; i < 1000; ++i) {
        // let the line settle
    }
    const bool pressed = !(sio_hw->gpio_hi_in & SIO_GPIO_HI_IN_QSPI_CSN_BITS);
    hw_write_masked(&ioqspi_hw->io[ss].ctrl,
                    GPIO_OVERRIDE_NORMAL << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB,
                    IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS);
    // Read it back: the write has then reached the pin before the return
    // to code in the flash.
    (void)ioqspi_hw->io[ss].ctrl;
    restore_interrupts(irq);
    return pressed;
}
