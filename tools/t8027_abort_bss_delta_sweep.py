#!/usr/bin/env python3.11
"""Sweep final BSS ACK geometry using the real T8027 panic and watchdog."""

import argparse
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from t8027_timing_sweep import command, open_live_port


CC_RE = re.compile(r"CC estimate\(\*\)\s*:\s*([0-9.]+) V")
RESULT_RE = re.compile(r"T8027DWCWDT_RESULT rc=(-?\d+)")
LINE_RE = re.compile(r"D\+=(\d) D-=(\d)")


class RebootFreeDfuError(RuntimeError):
    """AutoDFU preflight failure carrying the complete serial transcript."""

    def __init__(self, message: str, log: str):
        super().__init__(message)
        self.log = log


def parse_deltas(spec: str) -> list[int]:
    if "," in spec:
        values = [int(value) for value in spec.split(",")]
    elif ":" in spec:
        start, stop, step = (int(value) for value in spec.split(":"))
        if step == 0:
            raise ValueError("delta step must not be zero")
        values = list(range(start, stop + (1 if step > 0 else -1), step))
    else:
        values = [int(spec)]
    if not values or any(value < -64 or value > 64 for value in values):
        raise ValueError("all deltas must be in -64..64")
    return values


def wait_for_sink_phase(ser, timeout: float) -> None:
    command(ser, "safe", 3, ("SAFE:", "VBUS OFF"))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = command(ser, "status", 2, ("CC estimate(*)",))
        match = CC_RE.search(status)
        if match and float(match.group(1)) < 2.0:
            return
    raise RuntimeError("no live CC sink phase while VBUS was off")


def run_reboot_free_dfu(ser, timeout: float) -> str:
    """Catch a sink phase and enter DFU without rebooting the RP2350."""
    deadline = time.monotonic() + timeout
    logs = []
    while time.monotonic() < deadline:
        wait_for_sink_phase(ser, max(1, deadline - time.monotonic()))
        pd_log = command(
            ser,
            "dfutry mon=0",
            12,
            ("VBUS is STILL ON", "ABORT:"),
        )
        logs.append(pd_log)
        if "ABORT:" in pd_log:
            command(ser, "safe", 3, ("SAFE:", "VBUS OFF"))
            time.sleep(5)
            continue
        detect_log = command(
            ser,
            "usbdetect",
            15,
            ("Apple DFU erkannt", "Kein Apple-DFU-Geraet erkannt"),
        )
        logs.append(detect_log)
        if "Apple DFU erkannt" in detect_log:
            return "".join(logs)
        command(ser, "safe", 3, ("SAFE:", "VBUS OFF"))
    raise RebootFreeDfuError(
        "reboot-free AutoDFU did not verify within timeout", "".join(logs)
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--deltas", required=True)
    parser.add_argument("--sink-timeout", type=float, default=90)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    deltas = parse_deltas(args.deltas)
    args.output.parent.mkdir(parents=True, exist_ok=True)

    ser = open_live_port(time.monotonic() + 10)
    try:
        for delta in deltas:
            dfu_log = run_reboot_free_dfu(ser, args.sink_timeout)
            probe_log = command(
                ser,
                f"t8027dwcwdt {delta}",
                30,
                ("T8027DWCWDT_RESULT", "ABORT: kein Apple-DFU"),
            )
            # Probe immediately: a successful watchdog callback physically
            # removes FS pull-up, while the known negative state stays J/FS.
            detect_log = command(
                ser,
                "usbdetect",
                8,
                ("Apple DFU erkannt", "Kein Apple-DFU-Geraet erkannt"),
            )
            line = LINE_RE.search(detect_log)
            result = RESULT_RE.search(probe_log)
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "delta": delta,
                "bss_acks": 0x15FB + delta,
                "rc": int(result.group(1)) if result else None,
                "dfu_verified_before": "Apple DFU erkannt" in dfu_log,
                "dfu_after": "PWND=no" in detect_log,
                "pwnd_after": "PWND=yes" in detect_log,
                "dplus_after": int(line.group(1)) if line else None,
                "dminus_after": int(line.group(2)) if line else None,
                "probe_log": probe_log,
                "detect_log": detect_log,
            }
            with args.output.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True) + "\n")
            print(f"recorded abort/panic BSS delta {delta} in {args.output}")
    finally:
        try:
            if not ser.is_open:
                ser = open_live_port(time.monotonic() + 10)
            command(ser, "safe", 3, ("SAFE:", "VBUS OFF"))
        finally:
            ser.close()


if __name__ == "__main__":
    main()
