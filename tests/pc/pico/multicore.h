#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
void multicore_launch_core1_with_stack(void (*entry)(void), uint32_t *stack,
                                       size_t size);
void multicore_lockout_victim_init(void);
bool multicore_lockout_victim_is_initialized(unsigned core);
#define tight_loop_contents() ((void)0)
