#!/usr/bin/env python3
"""Run reproducible single-variable T8027 abort-SOF timing sweeps."""

import argparse
import glob
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import serial
from serial.tools import list_ports


RESULT_RE = re.compile(r"T8027RACE_RESULT phase_us=(\d+) rc=(-?\d+)")
COUNTS_RE = re.compile(
    r"ACK=(\d+) timeout=(\d+) other=(\d+) attempts=(\d+)"
)


def find_port():
    # Resolve the RP2350 by live USB identity, not a historical tty suffix.
    # Other Apple/CDC devices can legitimately enumerate as usbmodem too.
    ports = sorted(
        port.device
        for port in list_ports.comports()
        if port.vid == 0x2E8A and port.pid == 0x0009
        and port.device.startswith("/dev/cu.")
    )
    if len(ports) != 1:
        raise RuntimeError(f"expected exactly one live serial port, found: {ports}")
    return ports[0]


def open_live_port(deadline):
    last_error = None
    while time.monotonic() < deadline:
        try:
            return serial.Serial(find_port(), 115200, timeout=0.1)
        except (OSError, RuntimeError, serial.SerialException) as exc:
            last_error = exc
            time.sleep(0.5)
    raise RuntimeError(f"serial port did not become ready: {last_error}")


def command(ser, text, timeout, terminal_markers):
    ser.reset_input_buffer()
    ser.write((text + "\n").encode())
    ser.flush()
    deadline = time.monotonic() + timeout
    output = []
    while time.monotonic() < deadline:
        line = ser.readline().decode("utf-8", "replace")
        if not line:
            continue
        sys.stdout.write(line)
        sys.stdout.flush()
        output.append(line)
        joined = "".join(output)
        if any(marker in joined for marker in terminal_markers):
            return joined
    return "".join(output) + f"\n[timeout after {timeout}s]\n"


def run_dfu_cycle(ser):
    ser.reset_input_buffer()
    ser.write(b"dfu\n")
    ser.flush()
    ser.close()
    # When PIO-USB was already active, `dfu` first watchdog-reboots the
    # RP2350. Do not accidentally reopen the old CDC instance in that gap.
    vanish_deadline = time.monotonic() + 3
    while time.monotonic() < vanish_deadline:
        if not glob.glob("/dev/cu.usbmodem*"):
            break
        time.sleep(0.05)
    ser = open_live_port(time.monotonic() + 20)
    output = []
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        try:
            line = ser.readline().decode("utf-8", "replace")
        except serial.SerialException:
            ser.close()
            ser = open_live_port(time.monotonic() + 20)
            continue
        if line:
            sys.stdout.write(line)
            sys.stdout.flush()
            output.append(line)
            joined = "".join(output)
            if "DFU bestaetigt" in joined:
                return ser, joined
            if "DFU NICHT bestaetigt" in joined:
                break

    # A12Z can enumerate after the wrapper's initial 15 s verification
    # window. Poll only with the passive detector; do not trigger another
    # AutoDFU or reboot during the documented 90 s recovery allowance.
    retry_deadline = time.monotonic() + 55
    while time.monotonic() < retry_deadline:
        probe = command(
            ser,
            "usbdetect",
            10,
            ("Apple DFU erkannt", "Kein Apple-DFU-Geraet erkannt"),
        )
        output.append(probe)
        if "Apple DFU erkannt" in probe:
            return ser, "".join(output)
        time.sleep(5)
    raise RuntimeError("AutoDFU did not produce a verified Apple DFU device within 90 s")


def parse_phases(spec):
    if ":" not in spec and "," not in spec:
        values = [int(spec)]
    elif "," in spec:
        values = [int(value) for value in spec.split(",")]
    else:
        parts = [int(value) for value in spec.split(":")]
        if len(parts) != 3 or parts[2] == 0:
            raise ValueError("phases must be comma-separated or START:STOP:STEP")
        stop = parts[1] + (1 if parts[2] > 0 else -1)
        values = list(range(parts[0], stop, parts[2]))
    if not values or any(value < 0 or value > 900 for value in values):
        raise ValueError("all phases must be in 0..900 us")
    return values


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--phases", default="0:900:25")
    parser.add_argument("--recovery-seconds", type=int, default=90)
    parser.add_argument("--initial-recovery-seconds", type=int, default=0)
    parser.add_argument("--use-current-dfu", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    phases = parse_phases(args.phases)
    output = args.output or Path("captures") / (
        "t8027-sof-sweep-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".jsonl"
    )
    output.parent.mkdir(parents=True, exist_ok=True)

    ser = open_live_port(time.monotonic() + 5)
    try:
        if args.initial_recovery_seconds:
            print(
                f"waiting {args.initial_recovery_seconds}s for initial automatic iPad recovery"
            )
            time.sleep(args.initial_recovery_seconds)
        for index, phase in enumerate(phases):
            if index:
                print(f"waiting {args.recovery_seconds}s for automatic iPad recovery")
                time.sleep(args.recovery_seconds)
            if index == 0 and args.use_current_dfu:
                dfu_log = command(
                    ser,
                    "usbdetect",
                    10,
                    ("Apple DFU erkannt", "Kein Apple-DFU-Geraet erkannt"),
                )
                if "Apple DFU erkannt" not in dfu_log:
                    raise RuntimeError("current device is not verified Apple DFU")
            else:
                ser, dfu_log = run_dfu_cycle(ser)
            race_log = command(
                ser,
                f"t8027race {phase}",
                20,
                ("T8027RACE_RESULT", "ABORT: kein Apple-DFU", "ABORT: t8027race"),
            )
            counts = COUNTS_RE.search(race_log)
            result = RESULT_RE.search(race_log)
            effective_phase = int(result.group(1)) if result else None
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "phase_us": effective_phase,
                "requested_phase_us": phase,
                "rc": int(result.group(2)) if result else None,
                "ack": int(counts.group(1)) if counts else None,
                "timeout": int(counts.group(2)) if counts else None,
                "other": int(counts.group(3)) if counts else None,
                "attempts": int(counts.group(4)) if counts else None,
                "dfu_verified": "DFU bestaetigt" in dfu_log,
                "race_log": race_log,
            }
            with output.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True) + "\n")
            if effective_phase != phase:
                raise RuntimeError(
                    f"firmware phase mismatch: requested {phase}, got {effective_phase}"
                )
            print(f"recorded phase {phase} us in {output}")
    finally:
        ser.close()


if __name__ == "__main__":
    main()
