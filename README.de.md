# RP2350 AutoDFU + usbliter8

Dieses Projekt ist **v3 des Hardwaretests** für den aktuellen diskreten USB-PD-Aufbau.

## Hardwarebelegung

| Funktion | RP2350A |
|---|---:|
| LM393 PD_RX | GPIO6 |
| BC546 PD_TX | GPIO8 |
| VBUS Enable | GPIO10 |
| CC ADC | GPIO26 / ADC0 |
| PIO-USB D+ | GPIO12 |
| PIO-USB D- | GPIO13 |

Aktueller CC-Aufbau:

```text
3.3V -- 12k -- CC1 (aktive AutoDFU-Orientierung)
                |
                +--> LM393 Pin 2 (-)
                |
                +--> BC546 Collector
                |
                +--100k-- GPIO26 --100k-- GND

5V (ungeschaltet) -- 56k -- CC2

5V -- MOSFET -- USB-C VBUS
```

Die beiden ursprünglichen 4.7k/5.1k-Rd-Widerstände am USB-C-Breakout wurden entfernt.
CC1 und CC2 bleiben voneinander getrennt. AutoDFU/PD funktioniert in der
festgelegten CC1-Orientierung; CC2 stellt in der Gegenrichtung nur das
Default-Current-Attach bereit. D+ und D- muessen am C-Zweig gleich benannt
mit dem Waveshare-USB-A-Port verbunden sein; eine Vertauschung erzeugt wegen
des Waveshare-D+-Pull-ups den ungueltigen USB-Zustand SE1.

Unter Last muessen am iPad mindestens 4.75 V anliegen. Die waehrend des
Bring-ups beobachteten 4.5 V bei etwa 2 W waren ein separater zu
hochohmiger VBUS-Pfad und liegen ausserhalb des USB-5-V-Bereichs.

Gemessener Zustand ohne iPad:

- CC ca. 3.1 V
- GPIO26 ca. 1.52 V
- LM393 RX LOW

Der v2-Selftest war vollständig PASS.

## Was v3 macht

`pd500`:

1. prüft über GPIO26, ob ein Sink an CC erkannt wird,
2. prüft, ob LM393 im Idle LOW ist,
3. schaltet VBUS über GPIO10 ein,
4. wartet kurz,
5. sendet `Source_Capabilities`,
6. bietet **genau ein Fixed PDO: 5.00 V / 500 mA**,
7. wartet auf GoodCRC und Request,
8. sendet GoodCRC für den Request,
9. akzeptiert nur PDO 1 mit Operating Current <= 500 mA,
10. sendet Accept,
11. sendet PS_RDY,
12. lässt VBUS nur bei erfolgreichem Vertrag eingeschaltet.

Bei Fehlschlag wird VBUS ausgeschaltet.

## Sehr wichtig: 500 mA sind nicht hardwareseitig begrenzt

Die Firmware bewirbt bzw. akzeptiert einen PD-Betriebsstrom bis 500 mA.

Die Schaltung hat aber **keinen 500-mA-Strombegrenzer**.

Zusätzlich ist aktuell weiterhin **12 kOhm Rp** verbaut. Dieser signalisiert in der Type-C-Phase vor dem PD-Vertrag die 1.5-A-Stufe. v3 lässt das absichtlich unverändert, weil genau dieser CC/LM393-Aufbau bereits elektrisch getestet wurde.

Daher ist v3 eine **Bring-up-/PHY-Testfirmware**, keine fertige USB-IF-konforme Stromquelle.

## Build (pico-sdk)

Das Projekt war urspruenglich PlatformIO/Arduino und laeuft jetzt direkt auf
dem Raspberry Pi pico-sdk. Alles Zeitkritische (PIO, DMA, clocks) war schon
immer pico-sdk-Code; die verbliebenen Arduino-Aufrufe (`Serial`, `String`,
`pinMode`, `analogRead`, `delay`/`millis`) liefert `src/arduino_compat.*`.

Voraussetzungen: CMake, Ninja, picotool, das pico-sdk (getestet mit 2.2.0)
und eine **vollstaendige** ARM-Toolchain.

Achtung, macOS-Falle: das Homebrew-Formula `arm-none-eabi-gcc` ist nur der
Compiler, ohne newlib und ohne libstdc++ (`nosys.specs` und `<cstdint>`
fehlen, der Link bricht ab). Gebraucht wird das Cask:

```bash
brew install --cask gcc-arm-embedded      # -> /Applications/ArmGNUToolchain
git clone -b 2.2.0 https://github.com/raspberrypi/pico-sdk ~/pico-sdk
cd ~/pico-sdk && git submodule update --init lib/tinyusb
```

Dann im Projektordner:

```bash
export PICO_SDK_PATH=$HOME/pico-sdk
export PICO_TOOLCHAIN_PATH=/Applications/ArmGNUToolchain/15.3.rel1/arm-none-eabi
cmake -B build -G Ninja
cmake --build build
```

Falls `pioasm` auf einem frischen macOS wegen fehlender libc++-Header
abbricht, wird nur dieses Host-Werkzeug einmal mit dem SDK-Include-Pfad
gebaut. Der eigentliche ARM-Build muss danach wieder ohne diese Variable
laufen:

```bash
CPLUS_INCLUDE_PATH=/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/c++/v1 \
  cmake --build build --target pioasmBuild
cmake --build build
```

`PICO_TOOLCHAIN_PATH` kann entfallen, wenn im PATH ohnehin eine komplette
`arm-none-eabi`-Toolchain vor der Homebrew-Formula liegt.

Ergebnis: `build/rp2350_pd.uf2`.

## AutoDFU und usbliter8

Die Firmware verbindet den bestehenden 5-V-/500-mA-PD-Pfad mit dem
PIO-USB-Host aus usbliter8:

- PD und AutoDFU laufen auf Core 0 mit PIO1.
- usbliter8 laeuft auf Core 1 mit PIO0, D+ auf GPIO12, D- auf GPIO13 und DMA0.
- `dfu` handelt zuerst den 500-mA-Vertrag aus, sendet AutoDFU und wertet
  anschliessend usbliter8s originale Apple-DFU-Erkennung aus.
- Erfolg bedeutet, dass USB `VID:PID 05ac:1227` liefert und eine CPID aus
  dem DFU-Serienstring gelesen werden konnte.
- `usbliter8` identifiziert das Geraet nochmals und startet dann den zur CPID
  passenden Exploit. T8027/A12Z nutzt den experimentellen Stand aus dem
  lokalen A12Z-Research-Port.
- Nach Erfolg oder Fehler kehrt die Firmware in dieselbe Shell zurueck.
  `dfu` kann danach erneut ausgefuehrt werden; es schaltet VBUS zuerst aus
  und beginnt mit einem neuen PD-Vertrag.

Normaler Ablauf:

```text
dfu
usbliter8
```

`dfutry` bleibt als konfigurierbarer Diagnosebefehl erhalten. Im Gegensatz
dazu verwendet `dfu` immer `mon=0` und entscheidet anhand der USB-Erkennung,
ob der DFU-Wechsel wirklich funktioniert hat.

Die usbliter8-Integration liegt getrennt in `src/usbliter8_module.*`; die
uebernommenen Low-Level-Quellen und Payloads liegen unter `src/usbliter8/`.

Flashen (BOOTSEL gedrueckt anstecken, oder aus der laufenden Firmware heraus):

```bash
picotool load -f build/rp2350_pd.uf2 && picotool reboot
```

Alternativ die `.uf2` auf das gemountete `RP2350`-Volume kopieren.

Board ist `waveshare_rp2350_usb_a` (RP2350A, 2 MB Flash, WS2812 auf GPIO16) —
das Board-Header liegt im SDK, es ist kein eigener noetig.

Monitor: das Board meldet sich als USB-CDC (`/dev/cu.usbmodem*`), 115200
(die Baudrate ist bei CDC kosmetisch):

```bash
screen /dev/cu.usbmodem* 115200
```

`tools/capture_phy.py` faehrt die Diagnosesequenzen automatisch ab
(braucht `pyserial`).

### Was der Port geaendert hat

* `setup()`/`loop()` sind jetzt `static` und werden von einem `main()` am
  Ende von `main.cpp` aufgerufen.
* Die Terminaleingabe akzeptiert CR, LF und CRLF als Zeilenende — das USB-CDC
  des SDK reicht durch, was der Host schickt, ohne Arduino-Uebersetzung.
* `String` ist eine Fixed-Buffer-Klasse (96 Byte, kein Heap) statt der
  Arduino-Klasse. Gleiche Aufrufe, aber malloc bleibt aus einer Firmware
  heraus, die in mikrosekundenschmalen PD-Fenstern arbeitet.
* Zu beobachten: das USB-CDC des SDK wird per IRQ bedient. Die TX-FIFO wird
  waehrend des Sendens ohne IRQ-Sperre nachgefuellt und puffert nur ~10 us
  voraus. Unter dem Arduino-Core lief TinyUSB genauso im Interrupt, der
  Aufbau war damit nachweislich stabil — falls aber nach dem Port sporadisch
  Frames zerfallen, ist ein `save_and_disable_interrupts()` um die
  Feed-Schleife in `sendPdFrame()` der erste Griff.
* Sonst ist die PD-Logik unveraendert — Timing, PIO-Programme, 4b5b, CRC,
  Ordered Sets: identisch zum Stand, der auf dem Tisch funktioniert hat.

`platformio.ini` liegt nur noch als Referenz auf den alten Build herum; mit
dem Compat-Layer ist der pico-sdk-Build der Massgebliche.

## Testreihenfolge

### 1. Boot ohne iPad

Beim Start muss stehen:

```text
Startup safety state: VBUS OFF, PD_TX released.
PIO PD PHY: READY
```

Dann:

```text
status
```

Erwartet ungefähr:

```text
GPIO26 voltage: ~1.5 V
GPIO6 PD_RX: LOW
VBUS: OFF
PD contract: none
```

### 2. Optional nochmals Selftest

Nur ohne iPad:

```text
selftest
```

Es sollte wie v2 vollständig PASS sein.

### 3. iPad anstecken, aber noch kein pd500

VBUS bleibt nach Firmwarestart AUS.

Dann:

```text
cc
```

Mit dem derzeitigen 12k-Rp wird grob eine ADC-Spannung im Bereich um ~0.5 V erwartet.

Wenn weiterhin ungefähr ~1.5 V erscheint, ist vermutlich der andere CC-Kontakt aktiv:

- USB-C-Stecker um 180 Grad drehen
- nochmals `cc`

### 4. Erster echter PD-Test

Wenn `cc` einen Attach zeigt:

```text
pd500
```

Während der zeitkritischen Aushandlung schreibt die Firmware absichtlich nichts ins Terminal.

Bei Erfolg sieht das Ende ungefähr so aus:

```text
Request received       : YES
Requested PDO          : 1
Operating current      : <= 500 mA
Request CRC            : OK
Accept GoodCRC         : YES
PS_RDY GoodCRC         : YES

PD CONTRACT ESTABLISHED
```

Dann bleibt VBUS EIN.

### 5. Bei Fehler

Die komplette Ausgabe von `PD500 RESULT` sichern.

Besonders hilfreich sind:

- `Source_Cap GoodCRC`
- `Request received`
- `RX intervals`
- `RX interval min/max`
- `Request CRC`

Bei einem Fehler schaltet die Firmware VBUS aus.

### 6. Sofort abbrechen

Jederzeit:

```text
pd stop
```

oder:

```text
safe
```

Dann:

- PD-TX wird freigegeben
- VBUS wird ausgeschaltet

## Weiterhin nicht enthalten

- vollständige USB-PD Policy Engine
- Hard Reset / vollständige Error Recovery
- Hardware-Strommessung
- Hardware-Strombegrenzung


## Neu in v3.1: `phyloop`

Vor einem weiteren iPad-PD-Test zuerst **ohne iPad** ausführen:

```text
phyloop
```

Dabei sendet GPIO8 über den BC546 ein vollständiges Source-Capabilities-Paket.
Gleichzeitig wird die tatsächlich auf CC entstandene BMC-Wellenform über LM393/GPIO6
wieder eingelesen und dekodiert.

Ideal:

```text
Packet decoded       : YES
CRC                  : OK
Header               : 0x1161
PDO[0]               : 0x04019032
PHYLOOP: PASS
```

Die PIO-RX-Intervallwerte sollten grob zwei Gruppen um etwa 20 und 40 zeigen.

Wenn `PHYLOOP: FAIL` kommt, `pd500` noch nicht erneut mit dem iPad probieren.

v3.1 wartet beim echten `pd500` außerdem länger nach VBUS-Einschalten und sendet
Source_Capabilities über einen längeren Zeitraum erneut.


## v3.2 correction

The v3.1 local `phyloop` diagnostic was flawed: PIO RX used blocking FIFO pushes while the CPU was busy feeding the TX state machine. The RX FIFO therefore filled after only a few transitions and the RX state machine stalled.

v3.2 uses an RP2350 DMA channel to drain `PIO1 RX SM1` continuously during local self-capture.

So the next meaningful test is again, **without the iPad connected**:

```text
phyloop
```

A useful output now contains dozens/hundreds of captured intervals and prints the first 40 timing values.


## v3.3 critical PIO RX fix

v3.2 exposed a second firmware bug.

PIO `JMP` addresses are absolute addresses in the PIO instruction memory. TX occupies
instructions 0..9 and RX is loaded after it at instructions 10..24. Previous RX code
used targets such as `JMP 2` and `JMP 4`, which accidentally jumped into the TX
program instead of RX-local labels.

v3.3 fixes RX to use absolute targets 12, 14, 15, 18, 20, 21, etc., and fixes
program origins to:

```text
TX origin = 0
RX origin = 10
```

Boot should show:

```text
PIO TX/RX offsets: 0 / 10
```

First test again with NO iPad:

```text
phyloop
```

Do not run `pd500` until `phyloop` is clean.


## v3.4 raw sampler

`phyloop` is no longer the preferred diagnostic.

Use, with NO iPad connected:

```text
piocode
phyraw
```

`phyraw` samples the actual LM393 output (GPIO6) at 8 MHz using PIO1 SM2 + DMA
while the normal PIO1 SM0 transmitter sends a Source_Capabilities packet.

At 8 MHz, a healthy USB-PD/BMC waveform should show two dominant run lengths
near approximately:

- short: 13 samples
- long: 27 samples

The first and last runs are idle and may be much longer.

This deliberately bypasses the old edge-timer PIO RX logic.

### 4b5b bit order clarification

Do NOT reverse the existing 5b symbol output. ChromiumOS' PD PHY and sigrok's
decoder both treat the numeric 5b code in the same LSB-first stream order used
by the current transmitter.
