cmake_minimum_required(VERSION 3.13)

# ------------------------------------------------------------
# RP2350 AutoDFU / USB-PD bring-up firmware - pico-sdk build
#
# Was a PlatformIO/Arduino project; the timing critical parts were always
# plain pico-sdk (PIO, DMA, hardware/clocks). src/arduino_compat.* now
# supplies the small Arduino API surface the firmware still uses.
#
#   cmake -B build -G Ninja
#   cmake --build build
#   picotool load -f build/rp2350_pd.uf2      (or drop the .uf2 on RPI-RP2)
# ------------------------------------------------------------

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_BUILD_TYPE MinSizeRel CACHE STRING "Build type" FORCE)

# Waveshare RP2350-USB-A: RP2350A, 2 MB flash, WS2812 on GPIO16.
set(PICO_BOARD waveshare_rp2350_usb_a CACHE STRING "Target board")
set(PICO_PLATFORM rp2350 CACHE STRING "Target platform")

include(pico_sdk_import.cmake)

project(rp2350_pd C CXX ASM)

pico_sdk_init()

add_subdirectory(src/usbliter8/pio_usb)

add_executable(rp2350_pd
    src/main.cpp
    src/arduino_compat.cpp
    src/usbliter8_module.cpp
    src/usbliter8/bus.c
    src/usbliter8/usb.c
    src/usbliter8/exploit.c
)

target_include_directories(rp2350_pd PRIVATE
    src
    src/usbliter8
)

target_link_libraries(rp2350_pd
    pico_stdlib
    hardware_pio
    hardware_dma
    hardware_adc
    hardware_clocks
    hardware_sync
    pico_multicore
    pio_usb
)

# Console on USB CDC, like Serial was under Arduino. The firmware writes
# its own \r\n, so the stdio CRLF translation stays off.
pico_enable_stdio_usb(rp2350_pd 1)
pico_enable_stdio_uart(rp2350_pd 0)
target_compile_definitions(rp2350_pd PRIVATE
    BOARD_NAME="Waveshare RP2350 USB-A AutoDFU + usbliter8"
    PIO_USB_DP_PIN_DEFAULT=12
    PICO_STACK_SIZE=0x1000
    PICO_STDIO_DEFAULT_CRLF=0
    PICO_STDIO_USB_SUPPORT_CHARS_AVAILABLE_CALLBACK=0
)

pico_add_extra_outputs(rp2350_pd)
