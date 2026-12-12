#include "arduino_compat.h"

#include <cstdarg>

#include "pico/stdio.h"
#include "pico/stdio_usb.h"

SerialCompat Serial;

// ---------- Digital / analog GPIO ----------

void pinMode(uint gpio, int mode) {
    gpio_init(gpio);
    switch (mode) {
        case OUTPUT:
            gpio_set_dir(gpio, GPIO_OUT);
            gpio_disable_pulls(gpio);
            break;
        case INPUT_PULLUP:
            gpio_set_dir(gpio, GPIO_IN);
            gpio_pull_up(gpio);
            break;
        case INPUT_PULLDOWN:
            gpio_set_dir(gpio, GPIO_IN);
            gpio_pull_down(gpio);
            break;
        case INPUT:
        default:
            gpio_set_dir(gpio, GPIO_IN);
            gpio_disable_pulls(gpio);
            break;
    }
}

void digitalWrite(uint gpio, int value) {
    gpio_put(gpio, value != LOW);
}

int digitalRead(uint gpio) {
    return gpio_get(gpio) ? HIGH : LOW;
}

static bool adc_ready = false;

uint16_t analogRead(uint gpio) {
    if (gpio < 26 || gpio > 29) return 0;

    if (!adc_ready) {
        adc_init();
        adc_ready = true;
    }
    // adc_gpio_init() disables the digital side and both pulls. Doing it
    // on every call is harmless and keeps the Arduino "just read it"
    // behaviour after some other code has reused the pin.
    adc_gpio_init(gpio);
    adc_select_input(gpio - 26);
    return adc_read();               // always 12 bit on RP2350
}

void analogReadResolution(int bits) {
    (void)bits;                      // fixed 12 bit in hardware
}

// ---------- Serial ----------

void SerialCompat::begin(unsigned long baud) {
    (void)baud;                      // USB CDC: the baud rate is cosmetic
    stdio_init_all();

#ifdef PD_WAIT_FOR_USB
    // Bench debugging aid: block until a terminal is attached so no boot
    // output is lost. Off by default - the firmware must come up on its
    // own when it is powered from a charger with no host attached.
    while (!stdio_usb_connected()) {
        sleep_ms(50);
    }
#endif
}

int SerialCompat::available() {
    if (peeked_ < 0) {
        const int c = getchar_timeout_us(0);
        if (c != PICO_ERROR_TIMEOUT) peeked_ = c & 0xFF;
    }
    return peeked_ >= 0 ? 1 : 0;
}

int SerialCompat::read() {
    if (!available()) return -1;
    const int c = peeked_;
    peeked_ = -1;
    return c;
}

void SerialCompat::flush() {
    stdio_flush();
}

// Everything goes through the pico_stdio entry points, never through the
// newlib FILE layer. With PICO_STDIO_SHORT_CIRCUIT_CLIB_FUNCS=1 (the SDK
// default) putchar/printf bypass stdout while fputs stays buffered inside
// newlib - mixing the two scrambles the character order on the wire.
void SerialCompat::print(const char *s) {
    if (!s) return;
    stdio_put_string(s, (int)strlen(s), false, false);
}

void SerialCompat::print(char c) {
    stdio_putchar_raw((unsigned char)c);
}

// Arduino's Print::printNumber - uppercase digits, no padding, no prefix.
static void printDigits(unsigned long long v, int base) {
    char buf[65];
    int i = (int)sizeof(buf) - 1;
    buf[i] = '\0';

    if (base < 2) base = 10;
    do {
        const unsigned d = (unsigned)(v % (unsigned)base);
        buf[--i] = (char)(d < 10 ? '0' + d : 'A' + d - 10);
        v /= (unsigned)base;
    } while (v);

    stdio_put_string(&buf[i], (int)((int)sizeof(buf) - 1 - i), false, false);
}

void SerialCompat::printUnsigned(unsigned long v, int base) {
    printDigits(v, base);
}

void SerialCompat::printSigned(long v, int base) {
    if (base == DEC && v < 0) {
        stdio_putchar_raw('-');
        printDigits((unsigned long long)(-(long long)v), base);
    } else {
        printDigits((unsigned long)v, base);
    }
}

void SerialCompat::printUnsigned64(unsigned long long v, int base) {
    printDigits(v, base);
}

void SerialCompat::printSigned64(long long v, int base) {
    if (base == DEC && v < 0) {
        stdio_putchar_raw('-');
        printDigits((unsigned long long)(-v), base);
    } else {
        printDigits((unsigned long long)v, base);
    }
}

void SerialCompat::print(double v, int digits) {
    if (digits < 0) digits = 0;
    if (digits > 9) digits = 9;
    stdio_printf("%.*f", digits, v);
}

int SerialCompat::printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int n = stdio_vprintf(fmt, ap);
    va_end(ap);
    return n;
}
