#pragma once

#include <stdint.h>

#include "bus.h"

void usb_start(void);
int  usb_bus_init(void);
int  usb_bus_wait_for_device(void);
bool usb_bus_device_connected(void);
uint32_t usb_bus_port_status(void);
int  usb_bus_reset_open_ep0(void);

typedef int (*usb_executee_t)(bus_t *b, void *ctx);

int usb_bus_execute(usb_executee_t func, void *ctx, uint64_t timeout);
int usb_bus_execute_line_monitored(usb_executee_t func, void *ctx,
                                   uint64_t timeout);
void usb_bus_line_monitor_set_armed(bool armed);
void usb_bus_line_monitor_mark_poststream(void);
uint64_t usb_bus_line_monitor_elapsed_us(void);
void usb_bus_line_monitor_proof_latch_reset(void);
void usb_bus_line_monitor_proof_latch_snapshot(uint32_t *count,
                                               uint32_t *first_at_us,
                                               uint32_t *first_duration_us);
