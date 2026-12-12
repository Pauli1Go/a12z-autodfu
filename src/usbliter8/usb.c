#include <stdint.h>

#include "hardware/gpio.h"
#include "pico/multicore.h"
#include "pico/time.h"

#include "usb.h"
#include "bus.h"
#include "log.h"

enum {
    USB_CMD_BUS_INIT = 0,
    USB_CMD_WAIT_FOR_DEVICE,
    USB_CMD_DEVICE_CONNECTED,
    USB_CMD_PORT_STATUS,
    USB_CMD_RESET_OPEN_EP0,
    USB_CMD_EXECUTE_FUNC
};

static struct {
    usb_executee_t func;
    void *ctx;
} usb_exec_ctx;

static bus_t gBus = { 0 };
static bool usb_started = false;
static volatile bool usb_line_monitor_armed = false;
static volatile bool usb_line_monitor_poststream = false;
static volatile uint64_t usb_line_monitor_start_us = 0;
/*
 * Core 0 samples the physical line while the exploit runs on core 1.  This
 * small live latch lets a firmware command fail closed before issuing the
 * next target request.  The count is published after the first-pulse fields;
 * the consumer reads it only after its bounded proof wait, when the line must
 * already be back at FS/J.
 */
static volatile uint32_t usb_line_monitor_proof_long_count = 0;
static volatile uint32_t usb_line_monitor_proof_first_at_us = 0;
static volatile uint32_t usb_line_monitor_proof_first_duration_us = 0;

void usb_task(void) {
    while (1) {
        uint32_t cmd = multicore_fifo_pop_blocking();
        uint32_t ret = -1;

        switch (cmd) {
            case USB_CMD_BUS_INIT: {
                bus_init(&gBus, false);
                ret = 0;
                break;
            }

            case USB_CMD_WAIT_FOR_DEVICE: {
                bus_wait_for_connect(&gBus);
                ret = 0;
                break;
            }

            case USB_CMD_DEVICE_CONNECTED: {
                ret = gBus.root != NULL && gBus.root->connected;
                break;
            }

            case USB_CMD_PORT_STATUS: {
                ret = 0;
                if (gBus.root != NULL) {
                    ret |= gBus.root->initialized ? (1u << 0) : 0;
                    ret |= gBus.root->connected ? (1u << 1) : 0;
                    ret |= gBus.root->is_fullspeed ? (1u << 2) : 0;
                    ret |= gBus.root->suspended ? (1u << 3) : 0;
                }
                break;
            }

            case USB_CMD_RESET_OPEN_EP0: {
                bus_reset_ep0_reopen(&gBus);
                ret = 0;
                break;
            }

            case USB_CMD_EXECUTE_FUNC: {
                ret = usb_exec_ctx.func(&gBus, usb_exec_ctx.ctx);
                break;
            }
        }

        multicore_fifo_push_blocking(ret);
    }
}

void usb_start(void) {
    if (usb_started) {
        return;
    }
    multicore_reset_core1();
    multicore_launch_core1(usb_task);
    usb_started = true;
}

int _usb_task_execute_cmd(int cmd, uint64_t timeout) {
    multicore_fifo_push_blocking(cmd);

    uint32_t out = -1;

    if (timeout) {
        if (!multicore_fifo_pop_timeout_us(timeout, &out)) {
            INFO("TIMEOUT");
        }
    } else {
        out = multicore_fifo_pop_blocking();
    }

    return out;
}

#define DEFAULT_TIMEOUT_US  (100 * 1000)

int usb_bus_init(void) {
    return _usb_task_execute_cmd(USB_CMD_BUS_INIT, DEFAULT_TIMEOUT_US);
}

int usb_bus_wait_for_device(void) {
    INFO("waiting for device...");

    int ret = _usb_task_execute_cmd(USB_CMD_WAIT_FOR_DEVICE, 0);
    if (ret == 0) {
        INFO("connected, speed = %s", gBus.root->is_fullspeed ? "FS" : "LS");
    }

    return ret;
}

bool usb_bus_device_connected(void) {
    return _usb_task_execute_cmd(USB_CMD_DEVICE_CONNECTED, DEFAULT_TIMEOUT_US) == 1;
}

uint32_t usb_bus_port_status(void) {
    return (uint32_t)_usb_task_execute_cmd(USB_CMD_PORT_STATUS, DEFAULT_TIMEOUT_US);
}

int usb_bus_reset_open_ep0(void) {
    int ret = _usb_task_execute_cmd(USB_CMD_RESET_OPEN_EP0, DEFAULT_TIMEOUT_US);
    if (ret == 0) {
        INFO("opened EP0");
    }

    return ret;
}

int usb_bus_execute(usb_executee_t func, void *ctx, uint64_t timeout) {
    usb_exec_ctx.func = func;
    usb_exec_ctx.ctx = ctx;

    return _usb_task_execute_cmd(USB_CMD_EXECUTE_FUNC, timeout);
}

void usb_bus_line_monitor_set_armed(bool armed) {
    usb_line_monitor_armed = armed;
}

void usb_bus_line_monitor_mark_poststream(void) {
    usb_line_monitor_poststream = true;
}

uint64_t usb_bus_line_monitor_elapsed_us(void) {
    const uint64_t start_us = usb_line_monitor_start_us;
    return start_us ? time_us_64() - start_us : 0;
}

void usb_bus_line_monitor_proof_latch_reset(void) {
    usb_line_monitor_proof_long_count = 0;
    usb_line_monitor_proof_first_at_us = 0;
    usb_line_monitor_proof_first_duration_us = 0;
}

void usb_bus_line_monitor_proof_latch_snapshot(
        uint32_t *count, uint32_t *first_at_us,
        uint32_t *first_duration_us) {
    const uint32_t observed_count = usb_line_monitor_proof_long_count;
    if (count) *count = observed_count;
    if (first_at_us) {
        *first_at_us = usb_line_monitor_proof_first_at_us;
    }
    if (first_duration_us) {
        *first_duration_us = usb_line_monitor_proof_first_duration_us;
    }
}

int usb_bus_execute_line_monitored(usb_executee_t func, void *ctx,
                                   uint64_t timeout) {
    /* Each oracle arms the monitor at its own causal boundary. */
    usb_line_monitor_armed = false;
    usb_line_monitor_poststream = false;
    usb_exec_ctx.func = func;
    usb_exec_ctx.ctx = ctx;
    multicore_fifo_push_blocking(USB_CMD_EXECUTE_FUNC);

    const uint64_t start_us = time_us_64();
    usb_line_monitor_start_us = start_us;
    bool armed_seen = false;
    bool non_fs_active = false;
    uint64_t non_fs_start_us = 0;
    uint64_t max_non_fs_us = 0;
    uint64_t max_non_fs_at_us = 0;
    uint64_t first_non_fs_us = 0;
    uint64_t last_long_non_fs_at_us = 0;
    uint64_t long_non_fs_at_us[8] = { 0 };
    uint64_t long_non_fs_duration_us[8] = { 0 };
    uint32_t first_non_fs_state = 0xff;
    uint32_t transitions = 0;
    uint32_t long_non_fs_count = 0;
    uint32_t last_state = 1;

    bool poststream_seen = false;
    bool post_non_fs_active = false;
    uint64_t poststream_start_us = 0;
    uint64_t post_non_fs_start_us = 0;
    uint64_t post_max_non_fs_us = 0;
    uint64_t post_max_non_fs_at_us = 0;
    uint64_t post_first_non_fs_us = 0;
    uint64_t post_last_long_non_fs_at_us = 0;
    uint32_t post_first_non_fs_state = 0xff;
    uint32_t post_transitions = 0;
    uint32_t post_long_non_fs_count = 0;
    uint32_t post_last_state = 1;

    while (!multicore_fifo_rvalid()) {
        const uint64_t now_us = time_us_64();
        if (usb_line_monitor_armed) {
            const uint32_t dp = gpio_get(12) ? 0u : 1u;
            const uint32_t dm = gpio_get(13) ? 0u : 1u;
            const uint32_t state = (dm << 1) | dp;
            if (!armed_seen) {
                armed_seen = true;
                last_state = state;
            } else if (state != last_state) {
                transitions++;
                last_state = state;
            }
            if (state != 1) {
                if (!non_fs_active) {
                    non_fs_active = true;
                    non_fs_start_us = now_us;
                    if (first_non_fs_state == 0xff) {
                        first_non_fs_state = state;
                        first_non_fs_us = now_us - start_us;
                    }
                }
            } else if (non_fs_active) {
                const uint64_t duration = now_us - non_fs_start_us;
                if (duration > max_non_fs_us) {
                    max_non_fs_us = duration;
                    max_non_fs_at_us = non_fs_start_us - start_us;
                }
                if (duration >= 1000) {
                    if (long_non_fs_count < 8) {
                        long_non_fs_at_us[long_non_fs_count] =
                            non_fs_start_us - start_us;
                        long_non_fs_duration_us[long_non_fs_count] = duration;
                    }
                    long_non_fs_count++;
                    last_long_non_fs_at_us = non_fs_start_us - start_us;
                    const uint32_t proof_count =
                        usb_line_monitor_proof_long_count;
                    if (proof_count == 0) {
                        usb_line_monitor_proof_first_at_us =
                            (uint32_t)(non_fs_start_us - start_us);
                        usb_line_monitor_proof_first_duration_us =
                            (uint32_t)duration;
                    }
                    usb_line_monitor_proof_long_count = proof_count + 1;
                }
                non_fs_active = false;
            }

            if (usb_line_monitor_poststream) {
                if (!poststream_seen) {
                    poststream_seen = true;
                    poststream_start_us = now_us;
                    post_last_state = state;
                    if (state != 1) {
                        post_non_fs_active = true;
                        post_non_fs_start_us = now_us;
                        post_first_non_fs_state = state;
                        post_first_non_fs_us = 0;
                    }
                } else {
                    if (state != post_last_state) {
                        post_transitions++;
                        post_last_state = state;
                    }
                    if (state != 1) {
                        if (!post_non_fs_active) {
                            post_non_fs_active = true;
                            post_non_fs_start_us = now_us;
                            if (post_first_non_fs_state == 0xff) {
                                post_first_non_fs_state = state;
                                post_first_non_fs_us =
                                    now_us - poststream_start_us;
                            }
                        }
                    } else if (post_non_fs_active) {
                        const uint64_t post_duration =
                            now_us - post_non_fs_start_us;
                        if (post_duration > post_max_non_fs_us) {
                            post_max_non_fs_us = post_duration;
                            post_max_non_fs_at_us =
                                post_non_fs_start_us - poststream_start_us;
                        }
                        if (post_duration >= 1000) {
                            post_long_non_fs_count++;
                            post_last_long_non_fs_at_us =
                                post_non_fs_start_us - poststream_start_us;
                        }
                        post_non_fs_active = false;
                    }
                }
            }
        } else if (non_fs_active) {
            const uint64_t duration = now_us - non_fs_start_us;
            if (duration > max_non_fs_us) {
                max_non_fs_us = duration;
                max_non_fs_at_us = non_fs_start_us - start_us;
            }
            if (duration >= 1000) {
                if (long_non_fs_count < 8) {
                    long_non_fs_at_us[long_non_fs_count] =
                        non_fs_start_us - start_us;
                    long_non_fs_duration_us[long_non_fs_count] = duration;
                }
                long_non_fs_count++;
                last_long_non_fs_at_us = non_fs_start_us - start_us;
            }
            non_fs_active = false;
        }

        if (timeout && now_us - start_us >= timeout) {
            usb_line_monitor_armed = false;
            usb_line_monitor_start_us = 0;
            INFO("TIMEOUT");
            return -1;
        }
        tight_loop_contents();
    }

    if (non_fs_active) {
        const uint64_t duration = time_us_64() - non_fs_start_us;
        if (duration > max_non_fs_us) {
            max_non_fs_us = duration;
            max_non_fs_at_us = non_fs_start_us - start_us;
        }
        if (duration >= 1000) {
            if (long_non_fs_count < 8) {
                long_non_fs_at_us[long_non_fs_count] =
                    non_fs_start_us - start_us;
                long_non_fs_duration_us[long_non_fs_count] = duration;
            }
            long_non_fs_count++;
            last_long_non_fs_at_us = non_fs_start_us - start_us;
        }
    }
    if (post_non_fs_active) {
        const uint64_t post_duration = time_us_64() - post_non_fs_start_us;
        if (post_duration > post_max_non_fs_us) {
            post_max_non_fs_us = post_duration;
            post_max_non_fs_at_us =
                post_non_fs_start_us - poststream_start_us;
        }
        if (post_duration >= 1000) {
            post_long_non_fs_count++;
            post_last_long_non_fs_at_us =
                post_non_fs_start_us - poststream_start_us;
        }
    }
    const uint32_t out = multicore_fifo_pop_blocking();
    usb_line_monitor_armed = false;
    INFO("post-lockref line monitor: armed=%s transitions=%lu "
         "max_non_fs=%lluus first_state=%lu first_at=%lluus max_at=%lluus",
         armed_seen ? "yes" : "no", (unsigned long)transitions,
         (unsigned long long)max_non_fs_us,
         (unsigned long)first_non_fs_state,
         (unsigned long long)first_non_fs_us,
         (unsigned long long)max_non_fs_at_us);
    INFO("post-lockref long pulses: count=%lu last_at=%lluus",
         (unsigned long)long_non_fs_count,
         (unsigned long long)last_long_non_fs_at_us);
    INFO("post-lockref poststream monitor: armed=%s transitions=%lu "
         "max_non_fs=%lluus first_state=%lu first_at=%lluus "
         "max_at=%lluus final_state=%lu",
         poststream_seen ? "yes" : "no",
         (unsigned long)post_transitions,
         (unsigned long long)post_max_non_fs_us,
         (unsigned long)post_first_non_fs_state,
         (unsigned long long)post_first_non_fs_us,
         (unsigned long long)post_max_non_fs_at_us,
         (unsigned long)post_last_state);
    INFO("post-lockref poststream epoch: start_offset=%lluus",
         (unsigned long long)(poststream_seen
             ? poststream_start_us - start_us : 0));
    INFO("post-lockref poststream long pulses: count=%lu last_at=%lluus",
         (unsigned long)post_long_non_fs_count,
         (unsigned long long)post_last_long_non_fs_at_us);
    const uint32_t logged_long_count = long_non_fs_count < 8
        ? long_non_fs_count : 8;
    for (uint32_t i = 0; i < logged_long_count; i++) {
        INFO("post-lockref long pulse[%lu]: at=%lluus duration=%lluus",
             (unsigned long)i,
             (unsigned long long)long_non_fs_at_us[i],
             (unsigned long long)long_non_fs_duration_us[i]);
    }
    usb_line_monitor_start_us = 0;
    usb_line_monitor_poststream = false;
    return (int)out;
}
