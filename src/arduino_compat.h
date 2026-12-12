// ============================================================
// arduino_compat.h - minimal Arduino-API layer on top of the
// raspberry pi pico-sdk.
//
// The PD firmware was written against the Arduino core (earlephilhower)
// but only ever used a handful of its API: Serial, String, the digital
// GPIO helpers, analogRead and the delay/millis timebase. Everything
// timing critical was already written directly against the pico-sdk
// (hardware/pio.h, hardware/dma.h, pico/time.h).
//
// This header supplies exactly that handful of calls, implemented on
// pico-sdk primitives, so the firmware itself stays byte-for-byte the
// code that was brought up on the bench.
//
// Deliberate differences from the Arduino core:
//   * Serial is USB CDC only (stdio_usb). begin() only waits for the
//     host if PD_WAIT_FOR_USB is defined.
//   * String is a fixed-capacity buffer, not the Arduino heap-backed
//     class. Same call surface as used here; see below.
//   * analogRead() accepts GPIO26..29 (ADC0..3) only.
// ============================================================

#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "hardware/adc.h"
#include "hardware/gpio.h"
#include "pico/stdlib.h"
#include "pico/time.h"

// ---------- Arduino constants ----------

#ifndef HIGH
#define HIGH 1
#define LOW  0
#endif

#ifndef INPUT
#define INPUT        0
#define OUTPUT       1
#define INPUT_PULLUP 2
#define INPUT_PULLDOWN 3
#endif

enum ArduinoNumberBase {
    DEC = 10,
    HEX = 16,
    OCT = 8,
    BIN = 2,
};

// ---------- Timebase ----------

static inline uint32_t millis() {
    return to_ms_since_boot(get_absolute_time());
}

static inline uint32_t micros() {
    return time_us_32();
}

static inline void delay(uint32_t ms) {
    sleep_ms(ms);
}

// busy_wait_us, not sleep_us: several call sites sit inside PD timing
// windows where an alarm-pool round trip would be visible.
static inline void delayMicroseconds(uint32_t us) {
    busy_wait_us(us);
}

// ---------- Digital / analog GPIO ----------

void pinMode(uint gpio, int mode);
void digitalWrite(uint gpio, int value);
int  digitalRead(uint gpio);

// ADC0..ADC3 live on GPIO26..29. Resolution is fixed at 12 bit in
// hardware; analogReadResolution() exists only so the call site can stay.
uint16_t analogRead(uint gpio);
void analogReadResolution(int bits);

// ---------- String ----------
//
// Fixed capacity, no heap: the only Strings in this firmware are terminal
// command lines (capped at 80 characters by the input loop) and the tokens
// cut out of them. A fixed buffer keeps malloc out of a firmware that
// spends its time inside microsecond-wide PD timing windows.

class String {
public:
    static constexpr unsigned CAPACITY = 96;

    String() { buf_[0] = '\0'; }
    String(const char *s) { assign(s, s ? strlen(s) : 0); }
    String(const char *s, unsigned n) { assign(s, n); }

    unsigned length() const { return len_; }
    const char *c_str() const { return buf_; }

    int indexOf(char c, unsigned from = 0) const {
        for (unsigned i = from; i < len_; ++i) {
            if (buf_[i] == c) return (int)i;
        }
        return -1;
    }
    int indexOf(const char *needle, unsigned from = 0) const {
        if (from > len_) return -1;
        const char *p = strstr(buf_ + from, needle);
        return p ? (int)(p - buf_) : -1;
    }

    String substring(unsigned from) const {
        if (from >= len_) return String();
        return String(buf_ + from, len_ - from);
    }
    String substring(unsigned from, unsigned to) const {
        if (from >= len_ || to <= from) return String();
        if (to > len_) to = len_;
        return String(buf_ + from, to - from);
    }

    bool startsWith(const char *prefix) const {
        const unsigned n = (unsigned)strlen(prefix);
        return len_ >= n && strncmp(buf_, prefix, n) == 0;
    }

    // Arduino semantics: both mutate in place.
    void trim() {
        unsigned b = 0, e = len_;
        while (b < e && (unsigned char)buf_[b] <= ' ') ++b;
        while (e > b && (unsigned char)buf_[e - 1] <= ' ') --e;
        len_ = e - b;
        memmove(buf_, buf_ + b, len_);
        buf_[len_] = '\0';
    }
    void toLowerCase() {
        for (unsigned i = 0; i < len_; ++i) {
            if (buf_[i] >= 'A' && buf_[i] <= 'Z') buf_[i] = (char)(buf_[i] - 'A' + 'a');
        }
    }

    long toInt() const { return strtol(buf_, nullptr, 10); }

    char charAt(unsigned i) const { return i < len_ ? buf_[i] : '\0'; }

    String &operator+=(char c) {
        if (len_ + 1 < CAPACITY) { buf_[len_++] = c; buf_[len_] = '\0'; }
        return *this;
    }
    String &operator+=(const char *s) { append(s, (unsigned)strlen(s)); return *this; }
    String &operator+=(const String &o) { append(o.buf_, o.len_); return *this; }

    bool operator==(const char *o) const   { return strcmp(buf_, o) == 0; }
    bool operator!=(const char *o) const   { return strcmp(buf_, o) != 0; }
    bool operator==(const String &o) const { return strcmp(buf_, o.buf_) == 0; }
    bool operator!=(const String &o) const { return strcmp(buf_, o.buf_) != 0; }

private:
    void assign(const char *s, unsigned n) {
        if (n > CAPACITY - 1) n = CAPACITY - 1;
        if (s && n) memcpy(buf_, s, n);
        len_ = s ? n : 0;
        buf_[len_] = '\0';
    }
    void append(const char *s, unsigned n) {
        if (n > CAPACITY - 1 - len_) n = CAPACITY - 1 - len_;
        memcpy(buf_ + len_, s, n);
        len_ += n;
        buf_[len_] = '\0';
    }

    char buf_[CAPACITY] = {};
    unsigned len_ = 0;
};

inline String operator+(const String &a, const String &b) { String r(a); r += b; return r; }
inline String operator+(const String &a, const char *b)   { String r(a); r += b; return r; }
inline String operator+(const String &a, char b)          { String r(a); r += b; return r; }

// ---------- Serial ----------

class SerialCompat {
public:
    void begin(unsigned long baud = 115200);

    // Non-blocking, one character of lookahead - the command loop polls
    // available() and then read(), exactly like the Arduino core.
    int available();
    int read();
    void flush();

    void print(const char *s);
    void print(const String &s) { print(s.c_str()); }
    void print(char c);
    void print(bool v)                   { print((unsigned long)(v ? 1 : 0), DEC); }
    void print(signed char v, int b = DEC)   { printSigned((long)v, b); }
    void print(unsigned char v, int b = DEC) { printUnsigned((unsigned long)v, b); }
    void print(short v, int b = DEC)         { printSigned((long)v, b); }
    void print(unsigned short v, int b = DEC){ printUnsigned((unsigned long)v, b); }
    void print(int v, int b = DEC)           { printSigned((long)v, b); }
    void print(unsigned int v, int b = DEC)  { printUnsigned((unsigned long)v, b); }
    void print(long v, int b = DEC)          { printSigned(v, b); }
    void print(unsigned long v, int b = DEC) { printUnsigned(v, b); }
    void print(long long v, int b = DEC)     { printSigned64(v, b); }
    void print(unsigned long long v, int b = DEC) { printUnsigned64(v, b); }
    void print(double v, int digits = 2);

    void println() { print("\r\n"); }
    template <typename T> void println(T v)        { print(v); println(); }
    template <typename T> void println(T v, int b) { print(v, b); println(); }

    int printf(const char *fmt, ...) __attribute__((format(printf, 2, 3)));

private:
    void printSigned(long v, int base);
    void printUnsigned(unsigned long v, int base);
    void printSigned64(long long v, int base);
    void printUnsigned64(unsigned long long v, int base);

    int peeked_ = -1;
};

extern SerialCompat Serial;
