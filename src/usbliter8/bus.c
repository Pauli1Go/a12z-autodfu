#include "bus.h"

#include <pico/time.h>
#include <stdio.h>
#include <string.h>

#include "hardware/sync.h"
#include "hardware/dma.h"
#include "pico/stdlib.h"

#include "pio_usb.h"
#include "pio_usb_ll.h"
#include "usb_definitions.h"

void bus_init(bus_t *b, bool skip_alarm_pool) {
    pio_usb_configuration_t cfg = PIO_USB_DEFAULT_CONFIG;
    cfg.skip_alarm_pool = skip_alarm_pool;
    b->dev  = pio_usb_host_init(&cfg);
    b->root = PIO_USB_ROOT_PORT(0);
    b->pp   = PIO_USB_PIO_PORT(0);
    b->maxpacket0 = 8;
}

bool bus_wait_for_connect(bus_t *b) {
    while (!b->root->connected) {
        sleep_ms(10);
        tight_loop_contents();
    }

    return true;
}

void bus_close_all(bus_t *b) {
    pio_usb_host_close_device(0, b->dev->address);
}

void bus_reset(bus_t *b, uint32_t hold_ms) {
    pio_usb_host_port_reset_start(0);
    sleep_ms(hold_ms);

    pio_usb_host_port_reset_end(0);
    sleep_ms(50);  // recovery + slack

    b->dev->connected    = true;
    b->dev->is_fullspeed = b->root->is_fullspeed;
    b->dev->is_root      = true;
    b->dev->root         = b->root;
    b->dev->address      = 0;
}

bool bus_open_ep0(bus_t *b, uint8_t maxpacket) {
    endpoint_descriptor_t ep0 = {
        .length   = 7,
        .type     = DESC_TYPE_ENDPOINT,
        .epaddr   = 0x00,
        .attr     = EP_ATTR_CONTROL,
        .max_size = {maxpacket, 0},
        .interval = 0,
    };

    if (!pio_usb_host_endpoint_open(0, b->dev->address, (const uint8_t *)&ep0, false)) {
        return false;
    }

    b->maxpacket0 = maxpacket;

    return true;
}

static endpoint_t *bus_find_ep0(bus_t *b) {
    for (int i = 0; i < PIO_USB_EP_POOL_CNT; ++i) {
        endpoint_t *candidate = PIO_USB_ENDPOINT(i);
        if (candidate->size && candidate->root_idx == 0 &&
            candidate->dev_addr == b->dev->address &&
            (candidate->ep_num & 0x7f) == 0) {
            return candidate;
        }
    }
    return NULL;
}

static void bus_clear_ep0_pending(bus_t *b, endpoint_t *ep0) {
    if (ep0 == NULL) return;
    const uint32_t ep_mask = 1u << (ep0 - PIO_USB_ENDPOINT(0));
    b->root->ep_complete &= ~ep_mask;
    b->root->ep_error &= ~ep_mask;
    b->root->ep_stalled &= ~ep_mask;
    b->root->ep_continue &= ~ep_mask;
    if (b->root->ep_complete == 0) {
        b->root->ints &= ~PIO_USB_INTS_ENDPOINT_COMPLETE_BITS;
    }
    if (b->root->ep_error == 0) {
        b->root->ints &= ~PIO_USB_INTS_ENDPOINT_ERROR_BITS;
    }
    if (b->root->ep_stalled == 0) {
        b->root->ints &= ~PIO_USB_INTS_ENDPOINT_STALLED_BITS;
    }
}

static void bus_set_control_error(bus_t *b) {
    control_pipe_t *pipe = &b->dev->control_pipe;
    pipe->rx_buffer = NULL;
    pipe->request_length = 0;
    pipe->actual_length = 0;
    pipe->setup_packet.tx_address = NULL;
    pipe->setup_packet.tx_length = 0;
    pipe->out_data_packet.tx_address = NULL;
    pipe->out_data_packet.tx_length = 0;
    pipe->stage = STAGE_SETUP;
    pipe->operation = CONTROL_ERROR;
}

static void bus_retire_ep0_timeout(bus_t *b, endpoint_t *ep0) {
    if (ep0 != NULL) {
        /* Stop the next frame from starting this endpoint, then allow any
         * frame which already passed the scheduler gate to finish before
         * invalidating the caller-owned sink. */
        ep0->transfer_aborted = true;
        busy_wait_ms(2);
        while (ep0->transfer_started) {
            tight_loop_contents();
        }
        if (ep0->has_transfer) {
            (void)pio_usb_host_endpoint_abort_transfer(
                0, b->dev->address, ep0->ep_num);
        }
        while (ep0->transfer_started) {
            tight_loop_contents();
        }
        ep0->has_transfer = false;
        ep0->app_buf = NULL;
        ep0->total_len = 0;
        ep0->actual_len = 0;
        ep0->transfer_aborted = false;
        bus_clear_ep0_pending(b, ep0);
    }
    bus_set_control_error(b);
}

bool bus_reopen_ep0_local(bus_t *b) {
    endpoint_t *ep0 = bus_find_ep0(b);
    if (ep0 != NULL) {
        if (ep0->has_transfer || ep0->transfer_started) return false;
        const uint32_t ep_mask = 1u << (ep0 - PIO_USB_ENDPOINT(0));
        if (!pio_usb_host_endpoint_close(0, b->dev->address, 0)) {
            return false;
        }
        memset(ep0, 0, sizeof(*ep0));
        (void)ep_mask;
        bus_clear_ep0_pending(b, ep0);
    }
    memset(&b->dev->control_pipe, 0, sizeof(b->dev->control_pipe));
    return bus_open_ep0(b, 64);
}

bool bus_recover_ep0_local(bus_t *b) {
    endpoint_t *ep0 = bus_find_ep0(b);
    if (ep0 != NULL && ep0->has_transfer) {
        (void)pio_usb_host_endpoint_abort_transfer(
            0, b->dev->address, ep0->ep_num);
    }
    return bus_reopen_ep0_local(b);
}

void bus_reset_ep0_reopen(bus_t *b) {
    bus_reset_ep0_reopen_recovery(b, 50);
}

void bus_reset_ep0_reopen_recovery(bus_t *b, uint32_t recovery_ms) {
    bus_close_all(b);
    pio_usb_host_port_reset_start(0);
    sleep_ms(20);
    pio_usb_host_port_reset_end(0);
    if (recovery_ms != 0) {
        sleep_ms(recovery_ms);
    }

    b->dev->connected    = true;
    b->dev->is_fullspeed = b->root->is_fullspeed;
    b->dev->is_root      = true;
    b->dev->root         = b->root;
    b->dev->address      = 0;
    bus_open_ep0(b, 64);
}

void bus_reset_ep0_reopen_recovery_us(bus_t *b, uint32_t recovery_us) {
    bus_close_all(b);
    pio_usb_host_port_reset_start(0);
    sleep_ms(20);
    pio_usb_host_port_reset_end(0);

    /* Preserve the established sleep_ms path at exact millisecond points;
     * only the sub-millisecond remainder is a busy wait. */
    const uint32_t whole_ms = recovery_us / 1000;
    const uint32_t remainder_us = recovery_us % 1000;
    if (whole_ms != 0) sleep_ms(whole_ms);
    if (remainder_us != 0) busy_wait_us_32(remainder_us);

    b->dev->connected    = true;
    b->dev->is_fullspeed = b->root->is_fullspeed;
    b->dev->is_root      = true;
    b->dev->root         = b->root;
    b->dev->address      = 0;
    bus_open_ep0(b, 64);
}

int bus_control_xfer_ex(bus_t *b, const uint8_t setup[8], uint8_t *data,
                        uint16_t data_len, bool data_in, uint32_t timeout_ms,
                        uint16_t *actual_len) {
    bool has_data = (data != NULL) && (data_len > 0);
    if (actual_len != NULL) *actual_len = 0;

    b->dev->control_pipe.stage          = STAGE_SETUP;
    b->dev->control_pipe.operation      = data_in ? CONTROL_IN : CONTROL_OUT;
    b->dev->control_pipe.rx_buffer      = data_in ? data : NULL;
    b->dev->control_pipe.request_length = data_in ? data_len : 0;
    b->dev->control_pipe.actual_length  = 0;
    b->dev->control_pipe.out_data_packet.tx_address = (!data_in && has_data) ? data : NULL;
    b->dev->control_pipe.out_data_packet.tx_length  = (!data_in && has_data) ? data_len : 0;

    if (!pio_usb_host_send_setup(0, b->dev->address, setup)) {
        endpoint_t *ep0 = bus_find_ep0(b);
        printf("PIOUSB_CONTROL_SETUP_START_FAILED ep=%s has=%u started=%u "
               "aborted=%u stage=%u operation=%u pending=0x%lx/0x%lx/0x%lx\n",
               ep0 != NULL ? "present" : "missing",
               ep0 != NULL ? ep0->has_transfer : 0,
               ep0 != NULL ? ep0->transfer_started : 0,
               ep0 != NULL ? ep0->transfer_aborted : 0,
               b->dev->control_pipe.stage, b->dev->control_pipe.operation,
               (unsigned long)b->root->ep_complete,
               (unsigned long)b->root->ep_error,
               (unsigned long)b->root->ep_stalled);
        bus_set_control_error(b);
        return -1;
    }

    absolute_time_t deadline = make_timeout_time_ms(timeout_ms);
    while (b->dev->control_pipe.operation != CONTROL_COMPLETE && b->dev->control_pipe.operation != CONTROL_ERROR) {
        if (time_reached(deadline)) {
            endpoint_t *ep0 = bus_find_ep0(b);
            printf("PIOUSB_CONTROL_TIMEOUT timeout_ms=%lu stage=%u operation=%u "
                   "ep=%s has=%u started=%u aborted=%u actual=%u total=%u "
                   "pending=0x%lx/0x%lx/0x%lx\n",
                   (unsigned long)timeout_ms,
                   b->dev->control_pipe.stage,
                   b->dev->control_pipe.operation,
                   ep0 != NULL ? "present" : "missing",
                   ep0 != NULL ? ep0->has_transfer : 0,
                   ep0 != NULL ? ep0->transfer_started : 0,
                   ep0 != NULL ? ep0->transfer_aborted : 0,
                   ep0 != NULL ? ep0->actual_len : 0,
                   ep0 != NULL ? ep0->total_len : 0,
                   (unsigned long)b->root->ep_complete,
                   (unsigned long)b->root->ep_error,
                   (unsigned long)b->root->ep_stalled);
            printf("EP0 timeout: stage=%u op=%u root(conn=%u susp=%u ints=0x%lx err=0x%lx)\n",
                   b->dev->control_pipe.stage, b->dev->control_pipe.operation,
                   b->root->connected, b->root->suspended,
                   (unsigned long)b->root->ints, (unsigned long)b->root->ep_error);
            if (ep0) {
                printf("EP0 state: has=%u started=%u aborted=%u failed=%u len=%u/%u dataid=0x%02x\n",
                       ep0->has_transfer, ep0->transfer_started,
                       ep0->transfer_aborted, ep0->failed_count,
                       ep0->actual_len, ep0->total_len, ep0->data_id);
                printf("EP0 IN telemetry: attempts=%lu nak=%lu data=%lu pid_mismatch=%lu "
                       "rx_error=%lu last_pid=0x%02x last_len=%d\n",
                       (unsigned long)ep0->in_attempt_count,
                       (unsigned long)ep0->in_nak_count,
                       (unsigned long)ep0->in_data_count,
                       (unsigned long)ep0->in_pid_mismatch_count,
                       (unsigned long)ep0->in_rx_error_count,
                       ep0->in_last_receive_pid,
                       (int)ep0->in_last_receive_len);
            }
            printf("PIO/DMA: frames=%lu dma%u_busy=%u remaining=%lu txctrl=0x%lx rxctrl=0x%lx\n",
                   (unsigned long)pio_usb_host_get_frame_number(), b->pp->tx_ch,
                   dma_channel_is_busy(b->pp->tx_ch),
                   (unsigned long)dma_hw->ch[b->pp->tx_ch].transfer_count,
                   (unsigned long)b->pp->pio_usb_tx->ctrl,
                   (unsigned long)b->pp->pio_usb_rx->ctrl);
            bus_retire_ep0_timeout(b, ep0);
            return -2;
        }
        tight_loop_contents();
    }

    const bool complete =
        b->dev->control_pipe.operation == CONTROL_COMPLETE;
    const uint16_t transferred = b->dev->control_pipe.actual_length;
    b->dev->control_pipe.rx_buffer = NULL;
    b->dev->control_pipe.request_length = 0;
    b->dev->control_pipe.out_data_packet.tx_address = NULL;
    b->dev->control_pipe.out_data_packet.tx_length = 0;
    if (actual_len != NULL) *actual_len = transferred;
    return complete ? 0 : -1;
}

int bus_control_xfer(bus_t *b, const uint8_t setup[8], uint8_t *data,
                     uint16_t data_len, bool data_in, uint32_t timeout_ms) {
    return bus_control_xfer_ex(
        b, setup, data, data_len, data_in, timeout_ms, NULL);
}
