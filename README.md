# a12z-autodfu

Research firmware for an RP2350 board (Waveshare RP2350-USB-A) with a small discrete USB-PD circuit on
the CC line. It puts an iPad Pro 2020 (A12Z, T8027) into DFU without touching the buttons, by sending
Apple's vendor-defined USB-PD message, and switches VBUS. It is the first stage of the automated boot
rig described in the `a12z-linux` repository (`docs/appendix-autodfu-rig.md`); the normal way to boot
does not need it: put the iPad into DFU by hand and use the exploit firmware from `usbliter8-t8027`.

State: this is the complete working firmware of the research project, not a cleaned-up product. It
contains many experiment commands on its serial console besides the ones the boot flow uses (`safe`,
`status`, `dfutry mon=0`, `usbdetect`), and the comments and the detailed notes (`README.de.md`,
`PROTOCOL_NOTES.md`) are in German.

Hardware and pin assignment: see `docs/appendix-autodfu-rig.md` in `a12z-linux` and the table at the
top of `README.de.md`.

## Building

Pico SDK 2.2.0 and the ARM GNU toolchain:

    cmake -S . -B build -DPICO_SDK_PATH=/path/to/pico-sdk
    cmake --build build

The result is `build/rp2350_pd.uf2`; flash it with `picotool load -v -x build/rp2350_pd.uf2` while the
board is in BOOTSEL mode.

## Host runner

`tools/run448_linux_boot.py` (with the three modules it imports) is the host side of the automated
boot: it flashes this firmware, runs AutoDFU, flashes the exploit firmware and sends the boot images.
It is called by `scripts/boot/autodfu/runboot.sh` of `a12z-linux`. It needs Python 3.11 with `pyusb`
and `pyserial`, and it expects `irecovery` and `picotool` under `/opt/homebrew/bin`.

## Licence and origin

`src/usbliter8/` is code from the usbliter8 project, which has no licence file, and
`src/usbliter8/pio_usb/` is Pico-PIO-USB by sekigon-gonnoc (MIT). The rest was written for this project
with AI assistance (Claude) under the author's direction. Because of the usbliter8 parts this
repository as a whole carries no licence of its own.
