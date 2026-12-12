#!/usr/bin/env python3.11
"""RUN444: one arm of the burnegg T8027 clock pair on the AutoDFU wrapper.

Flow per arm:
  1. wrapper UF2 -> SAFE -> reboot-free AutoDFU (VDM) -> usbdetect = DFU
  2. picotool: BOOTSEL + load the burnegg arm UF2 (VBUS gap while flashing)
  3. capture the burnegg CDC log until SUCCESS / FAILED / timeout
  4. picotool: back to the wrapper UF2 -> SAFE, then passive usbdetect
     (PWND marker or recovery to iPadOS), final SAFE.
Only the burnegg start clock differs between arms (UF2s built from the same
source with USBLITER8_RP2350_SYS_KHZ=264000 vs 216000).
"""

import argparse
import hashlib
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import serial
from serial.tools import list_ports

from t8027_abort_bss_delta_sweep import run_reboot_free_dfu
from t8027_timing_sweep import command, open_live_port

PICOTOOL = "/opt/homebrew/bin/picotool"


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def picotool(*args: str, timeout: float = 60) -> dict:
    t0 = time.monotonic()
    try:
        proc = subprocess.run([PICOTOOL, *args], capture_output=True,
                              text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        return {"args": list(args), "rc": -9,
                "out": f"timeout after {timeout}s: {exc}",
                "seconds": round(time.monotonic() - t0, 3)}
    return {"args": list(args), "rc": proc.returncode,
            "out": proc.stdout + proc.stderr,
            "seconds": round(time.monotonic() - t0, 3)}


def to_bootsel(events: list) -> None:
    for attempt in range(5):
        r = picotool("reboot", "-f", "-u", timeout=15)
        events.append({"t": now(), "step": "reboot_bootsel", **r})
        time.sleep(1.5)
        info = picotool("info")
        if info["rc"] == 0 and "No accessible" not in info["out"]:
            events.append({"t": now(), "step": "bootsel_ok", "attempt": attempt})
            return
    raise RuntimeError("RP2350 did not enter BOOTSEL")


def load(uf2: Path, events: list) -> None:
    r = picotool("load", "-v", "-x", str(uf2))
    events.append({"t": now(), "step": "load", "uf2": str(uf2), **r})
    if r["rc"] != 0:
        raise RuntimeError(f"picotool load failed: {r['out']}")


def wait_port(deadline: float):
    while time.monotonic() < deadline:
        ports = [p.device for p in list_ports.comports()
                 if p.vid == 0x2E8A and p.pid == 0x0009
                 and p.device.startswith("/dev/cu.")]
        if len(ports) == 1:
            try:
                return serial.Serial(ports[0], 115200, timeout=0.05)
            except (OSError, serial.SerialException):
                pass
        time.sleep(0.03)
    raise RuntimeError("burnegg CDC port did not appear")


def capture_burnegg(timeout: float) -> str:
    ser = wait_port(time.monotonic() + 20)
    out = []
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            chunk = ser.read(4096)
            if chunk:
                text = chunk.decode("utf-8", "replace")
                sys.stdout.write(text)
                sys.stdout.flush()
                out.append(text)
                joined = "".join(out)
                if ("success, spinning forever" in joined
                        or "fatal failure" in joined):
                    time.sleep(0.5)
                    out.append(ser.read(65536).decode("utf-8", "replace"))
                    break
    finally:
        ser.close()
    return "".join(out) + ("" if time.monotonic() < deadline
                           else f"\n[capture timeout after {timeout}s]\n")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arm", required=True, choices=["264000", "216000"])
    ap.add_argument("--arm-uf2", type=Path, required=True)
    ap.add_argument("--expected-arm-sha256", required=True)
    ap.add_argument("--wrapper-uf2", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--sink-timeout", type=float, default=240)
    ap.add_argument("--exploit-timeout", type=float, default=90)
    ap.add_argument("--post-detect-seconds", type=float, default=120)
    args = ap.parse_args()

    arm_sha = sha(args.arm_uf2)
    if arm_sha != args.expected_arm_sha256.lower():
        raise SystemExit(f"arm UF2 hash mismatch: {arm_sha}")
    rec = {"run": "RUN444", "arm_khz": int(args.arm), "start": now(),
           "arm_uf2": str(args.arm_uf2), "arm_uf2_sha256": arm_sha,
           "wrapper_uf2": str(args.wrapper_uf2),
           "wrapper_uf2_sha256": sha(args.wrapper_uf2), "events": []}
    ev = rec["events"]
    status = "INCOMPLETE"
    try:
        info = picotool("info")
        if info["rc"] == 0 and "No accessible" not in info["out"]:
            load(args.wrapper_uf2, ev)
        else:
            to_bootsel(ev)
            load(args.wrapper_uf2, ev)
        time.sleep(3)
        ser = open_live_port(time.monotonic() + 20)
        rec["pre_safe"] = command(ser, "safe", 3, ("SAFE:", "VBUS OFF"))
        rec["dfu_log"] = run_reboot_free_dfu(ser, args.sink_timeout)
        rec["dfu_verified_t"] = now()
        ser.close()

        to_bootsel(ev)
        rec["vbus_gap_start_t"] = ev[-2]["t"]
        load(args.arm_uf2, ev)
        rec["burnegg_log"] = capture_burnegg(args.exploit_timeout)
        log = rec["burnegg_log"]
        rec["clk_line"] = next((l for l in log.splitlines()
                                if "RUN444 clk_sys=" in l), None)
        if "exploit SUCCESS!" in log and "PWND:[" in log:
            status = "BURNEGG-PWND"
        elif "fatal failure" in log or "exploit FAILED!" in log:
            status = "BURNEGG-FAILED"
        else:
            status = "BURNEGG-NO-VERDICT"
    except Exception as exc:  # fail closed, still try to restore SAFE
        rec["error"] = repr(exc)
    finally:
        try:
            to_bootsel(ev)
            load(args.wrapper_uf2, ev)
            time.sleep(3)
            ser = open_live_port(time.monotonic() + 20)
            rec["post_safe"] = command(ser, "safe", 3, ("SAFE:", "VBUS OFF"))
            detects = []
            deadline = time.monotonic() + args.post_detect_seconds
            while time.monotonic() < deadline:
                d = command(ser, "usbdetect", 15,
                            ("Apple DFU erkannt",
                             "Kein Apple-DFU-Geraet erkannt"))
                detects.append({"t": now(), "log": d})
                if "PWND=yes" in d or "12ab" in d.lower():
                    break
                command(ser, "safe", 3, ("SAFE:", "VBUS OFF"))
                time.sleep(10)
            rec["post_detect"] = detects
            rec["final_safe"] = command(ser, "safe", 3, ("SAFE:", "VBUS OFF"))
            rec["final_status"] = command(ser, "status", 3,
                                          ("VBUS_EN GPIO10", "PD contract"))
            ser.close()
        except Exception as exc:
            rec["restore_error"] = repr(exc)
        rec["status"] = status
        rec["end"] = now()
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("a") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
        print(f"\nRUN444 arm={args.arm} status={status}")


if __name__ == "__main__":
    main()
