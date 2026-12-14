#!/usr/bin/env python3.11
"""RUN448+: boot Linux (m1n1 + initramfs) on the A12Z through the RP2350 passthrough.

Runs on the Mac mini, where wrapper board and iPad are attached.

  1. optional (--autodfu): wrapper UF2 -> SAFE -> reboot-free VDM AutoDFU
  2. picotool: BOOTSEL + load the burnegg passthrough UF2 (exploit, or straight
     to passthrough when the iPad is already in pwned DFU)
  3. host sees 05ac:1227 PWND through the passthrough (or the 2e8a:4747
     status device on exploit failure -> read its ring log, stop)
  4. DFU_DNLOAD the patched iBSS (2048-byte chunks; RUN448_CHUNK_FS=192 for the old size), request 8,
     then 6 to wake the DFU main task -> iBSS in recovery (05ac:1281)
  5. irecovery: devicetree (rdtr), firmware (empty trustcache), bootx (m1n1 +
     Linux + initramfs as rkrn)
  6. proof of life: the initramfs reboots the iPad through the watchdog after
     a12z_reboot seconds and the kernel runs with panic=0. Back on the wrapper,
     usbdetect is polled until iPadOS (05ac:12ab) shows up; its time after
     bootx is the oracle.
"""

import argparse
import os
import hashlib
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import usb.core
import usb.util

from run444_burnegg_clock_arm import picotool, to_bootsel, load
from t8027_timing_sweep import command, open_live_port

IRECOVERY = "/opt/homebrew/bin/irecovery"
APPLE = 0x05AC
# 2048 bytes (the DFU descriptor's size) works through the passthrough on T8027
# and takes the iBSS in about 14 s; RUN448_CHUNK_FS=192 restores the old size.
CHUNK_FS = int(os.environ.get("RUN448_CHUNK_FS", "2048"))
CHUNK_HS = 0x800


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Rec:
    def __init__(self, path: Path, meta: dict):
        self.path = path
        self.t0 = time.monotonic()
        self.data = dict(meta, start=now(), events=[])

    def ev(self, step: str, **kw) -> None:
        e = {"t": now(), "dt": round(time.monotonic() - self.t0, 3),
             "step": step, **kw}
        self.data["events"].append(e)
        lim = int(os.environ.get("RUN448_LOGLEN", "300"))
        short = {k: (v if not isinstance(v, str) or len(v) < lim else v[:lim] + "...")
                 for k, v in kw.items()}
        print(f"[{e['dt']:8.1f}] {step} {short}", flush=True)

    def write(self) -> None:
        self.data["end"] = now()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a") as fh:
            fh.write(json.dumps(self.data, sort_keys=True) + "\n")


def find_dev(pid=None, vid=APPLE):
    devs = list(usb.core.find(find_all=True, idVendor=vid))
    for d in devs:
        if pid is None or d.idProduct == pid:
            return d
    return None


def wait_pwned(rec: Rec, timeout: float):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        st = find_dev(0x4747, 0x2E8A)
        if st is not None:
            log = read_status_log(st)
            rec.ev("status_device", log=log)
            return None, log
        d = find_dev(0x1227)
        if d is not None:
            try:
                s = d.serial_number
            except Exception as exc:  # noqa: BLE001
                s = f"<{exc!r}>"
            if s and "PWND:[" in s:
                rec.ev("pwned_dfu", serial=s.split(" ECID")[0] + " ... PWND",
                       speed=d.speed)
                # the passthrough may re-enumerate right after; settle and re-find
                usb.util.dispose_resources(d)
                time.sleep(4)
                d2 = find_dev(0x1227)
                if d2 is not None:
                    try:
                        if "PWND:[" in (d2.serial_number or ""):
                            return d2, None
                    except Exception as exc:  # noqa: BLE001
                        rec.ev("pwned_refind_err", error=repr(exc))
                continue
            rec.ev("dfu_not_pwned_yet", serial=(s or "")[:40])
        time.sleep(1)
    return None, None


def pt_bootsel(ev: list) -> None:
    """Passthrough/status firmware: no picotool interface, use vendor 0x48."""
    for d in usb.core.find(find_all=True):
        if (d.idVendor == 0x2E8A and d.idProduct == 0x4747) or \
                (d.idVendor == APPLE and 0x1200 <= d.idProduct <= 0x12ff):
            try:
                d.ctrl_transfer(0x40, 0x48, 0x3838, 0x3838, None, 1000)
                ev.append({"t": now(), "step": "pt_bootsel_req",
                           "dev": f"{d.idVendor:04x}:{d.idProduct:04x}"})
            except Exception as exc:  # noqa: BLE001
                ev.append({"t": now(), "step": "pt_bootsel_req", "rc": repr(exc)})
            time.sleep(3)
            return


def to_bootsel_any(ev: list) -> None:
    info = picotool("info", timeout=10)
    if info["rc"] == 0 and "No accessible" not in info["out"]:
        return
    pt_bootsel(ev)
    info = picotool("info", timeout=10)
    if info["rc"] == 0 and "No accessible" not in info["out"]:
        return
    to_bootsel(ev)


def read_status_log(dev) -> str:
    try:
        data = dev.ctrl_transfer(0xC0, 0x47, 0x3838, 0x3838, 4096, 2000)
        return bytes(data).decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return f"<log read failed: {exc!r}>"


def dfu_boot(rec: Rec, dev, image: bytes) -> None:
    chunk = CHUNK_FS if dev.speed == usb.util.SPEED_FULL else CHUNK_HS
    t = time.monotonic()
    for off in range(0, len(image), chunk):
        dev.ctrl_transfer(0x21, 1, 0, 0, image[off:off + chunk], 5000)
    dev.ctrl_transfer(0x21, 1, 0, 0, None, 1000)
    rec.ev("ibss_uploaded", bytes=len(image), chunk=chunk,
           seconds=round(time.monotonic() - t, 2))
    for req in (8, 6):
        try:
            dev.ctrl_transfer(0x21, req, 0, 0, None, 1000)
            rec.ev("boot_req", req=req, rc="ack")
        except usb.core.USBError as exc:
            rec.ev("boot_req", req=req, rc=repr(exc))
            break
    usb.util.dispose_resources(dev)


def irec(*args: str, timeout: float = 60) -> dict:
    t = time.monotonic()
    try:
        p = subprocess.run([IRECOVERY, *args], capture_output=True, text=True,
                           timeout=timeout)
        return {"args": list(args), "rc": p.returncode,
                "out": (p.stdout + p.stderr)[-1500:],
                "seconds": round(time.monotonic() - t, 2)}
    except subprocess.TimeoutExpired:
        return {"args": list(args), "rc": -9, "out": "timeout",
                "seconds": round(time.monotonic() - t, 2)}


def recovery_getenv(name: str) -> str:
    """iBoot getenv like libirecovery: command out, then a 255-byte IN read."""
    dev = find_dev(0x1281)
    if dev is None:
        return "<no recovery device>"
    try:
        dev.ctrl_transfer(0x40, 0, 0, 0, f"getenv {name}".encode() + b"\0", 5000)
        r = dev.ctrl_transfer(0xC0, 0, 0, 0, 255, 5000)
        return bytes(r).split(b"\0")[0].decode(errors="replace")
    except usb.core.USBError as exc:
        return f"<{exc!r}>"
    finally:
        usb.util.dispose_resources(dev)


def irec_mode() -> str:
    r = irec("-q", timeout=10)
    for line in r["out"].splitlines():
        if line.startswith("MODE:"):
            return line.split(":", 1)[1].strip()
    return ""


def wait_mode(want: str, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if irec_mode() == want:
            return True
        time.sleep(1)
    return False


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True)
    ap.add_argument("--pt-uf2", type=Path, required=True)
    ap.add_argument("--wrapper-uf2", type=Path, required=True)
    ap.add_argument("--boot-dir", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--autodfu", action="store_true")
    ap.add_argument("--pwned-timeout", type=float, default=90)
    ap.add_argument("--watch-seconds", type=float, default=480)
    ap.add_argument("--pre-cmd", action="append", default=[],
                    help="irecovery -c command sent in recovery before devicetree")
    ap.add_argument("--getenv", action="append", default=[],
                    help="NVRAM variable read in recovery (e.g. a12z-rd)")
    ap.add_argument("--bootx-at", default=None,
                    help="local HH:MM:SS: hold bootx until this wall-clock time")
    ap.add_argument("--hold-before-krnl", action="store_true",
                    help="with --bootx-at: hold before the kernelcache upload, not after it "
                         "(the caller sends firmware, then the kernelcache, then bootx; a "
                         "firmware upload would overwrite an already sent kernelcache)")
    ap.add_argument("--stop-after", choices=["pwned", "recovery", "bootx"],
                    default="bootx")
    args = ap.parse_args()

    bd = args.boot_dir
    files = {k: bd / v for k, v in {
        "ibss": "iBSS.patched.raw", "rdtr": "devicetree.img4",
        "rtsc": "trustcache.img4", "rdsk": "ramdisk.img4",
        "krnl": "kernelcache.img4"}.items()}
    # optional (RUN482+): an iOS restore ramdisk, sent with `ramdisk` before bootx
    meta = {"run": args.run, "pt_uf2": str(args.pt_uf2),
            "pt_uf2_sha256": sha(args.pt_uf2),
            "wrapper_uf2_sha256": sha(args.wrapper_uf2),
            "images": {k: {"path": str(p), "sha256": sha(p)} for k, p in files.items()
                       if p.exists()},
            "bootargs": (bd / "BOOTARGS.txt").read_text().strip()
            if (bd / "BOOTARGS.txt").exists() else None}
    rec = Rec(args.output, meta)
    status = "INCOMPLETE"
    t_bootx = None
    ev = rec.data["events"]
    try:
        if args.autodfu:
            from t8027_abort_bss_delta_sweep import run_reboot_free_dfu
            to_bootsel_any(ev)
            load(args.wrapper_uf2, ev)
            time.sleep(3)
            ser = open_live_port(time.monotonic() + 20)
            command(ser, "safe", 3, ("SAFE:", "VBUS OFF"))
            rec.ev("autodfu", log=run_reboot_free_dfu(ser, 240)[-1500:])
            ser.close()

        to_bootsel_any(ev)
        load(args.pt_uf2, ev)
        rec.ev("pt_loaded")
        dev, slog = wait_pwned(rec, args.pwned_timeout)
        if dev is None:
            status = "EXPLOIT-FAILED" if slog else "NO-PWNED-DFU"
            return
        status = "PWNED"
        if args.stop_after == "pwned":
            return

        dfu_boot(rec, dev, files["ibss"].read_bytes())
        if not wait_mode("Recovery", 45):
            rec.ev("no_recovery", mode=irec_mode())
            status = "IBSS-NO-RECOVERY"
            return
        r = irec("-q", timeout=10)
        rec.ev("recovery", q="\n".join(l for l in r["out"].splitlines()
                                       if not l.startswith(("ECID", "SRNM", "IMEI", "NONC", "SNON"))))
        status = "IBSS-RECOVERY"
        if args.stop_after == "recovery":
            return

        # RUN482: second stage like ICH (iBSS -> iBEC -> Recovery), an Apple
        # kernel needs the iBEC stage of the (here byte-identical) mBoot
        ibec = bd / "iBEC.img4"
        if ibec.exists():
            r = irec("-f", str(ibec), timeout=120)
            rec.ev("send", file=ibec.name, **r)
            r = irec("-c", "go", timeout=30)
            rec.ev("cmd", cmd="go", **r)
            time.sleep(5)
            if not wait_mode("Recovery", 60):
                rec.ev("no_recovery_ibec", mode=irec_mode())
                status = "IBEC-NO-RECOVERY"
                return
            r = irec("-q", timeout=10)
            rec.ev("recovery_ibec", q="\n".join(l for l in r["out"].splitlines()
                                                if not l.startswith(("ECID", "SRNM", "IMEI", "NONC", "SNON"))))
            status = "IBEC-RECOVERY"
        for name in args.getenv:
            rec.ev("getenv", name=name, value=recovery_getenv(name))
        for pc in args.pre_cmd:
            r = irec("-c", pc, timeout=30)
            rec.ev("pre_cmd", cmd=pc, **r)
            time.sleep(2)
            rec.ev("mode_after_pre_cmd", cmd=pc, mode=irec_mode())
        steps = [(files["rdtr"], "devicetree"), (files["rtsc"], "firmware")]
        if files["rdsk"].exists():
            steps.append((files["rdsk"], "ramdisk"))
        steps.append((files["krnl"], "bootx"))
        for f, cmd in steps:
            if cmd == "bootx" and args.bootx_at and args.hold_before_krnl:
                hh, mm, ss = (int(x) for x in args.bootx_at.split(":"))
                tgt = datetime.now().replace(hour=hh, minute=mm, second=ss, microsecond=0)
                wait = (tgt - datetime.now()).total_seconds()
                rec.ev("bootx_hold", until=args.bootx_at, seconds=round(wait, 1),
                       krnl_sent=False)
                if wait > 0:
                    time.sleep(wait)
            r = irec("-f", str(f), timeout=1800 if cmd == "ramdisk" else 600)
            rec.ev("send", file=f.name, **r)
            if r["rc"] != 0:
                status = f"UPLOAD-FAILED-{f.name}"
                return
            if cmd == "bootx" and args.bootx_at and not args.hold_before_krnl:
                hh, mm, ss = (int(x) for x in args.bootx_at.split(":"))
                tgt = datetime.now().replace(hour=hh, minute=mm, second=ss, microsecond=0)
                wait = (tgt - datetime.now()).total_seconds()
                rec.ev("bootx_hold", until=args.bootx_at, seconds=round(wait, 1))
                if wait > 0:
                    time.sleep(wait)
            r = irec("-c", cmd, timeout=30)
            if cmd == "bootx":
                rec.ev("bootx_wallclock", local=datetime.now().strftime("%H:%M:%S.%f")[:-3])
                t_bootx = time.monotonic()
            rec.ev("cmd", cmd=cmd, **r)
            time.sleep(1)
            if cmd != "bootx":
                m = irec_mode()
                rec.ev("mode_after", cmd=cmd, mode=m)
                if not m:
                    status = f"FELL-OFF-AFTER-{cmd}"
                    return
        status = "BOOTX-SENT"
        time.sleep(3)
        rec.ev("mode_after_bootx", mode=irec_mode())
    except Exception as exc:  # noqa: BLE001
        rec.ev("error", error=repr(exc))
    finally:
        # back to the wrapper; when bootx went out, watch for iPadOS
        try:
            if t_bootx is not None:
                # passthrough stays up (giveup 600 s) and mirrors whatever
                # comes back: iPadOS (12ab) after the watchdog reboot
                first = None
                deadline = t_bootx + args.watch_seconds
                last = None
                while time.monotonic() < deadline:
                    seen = [(d.idVendor, d.idProduct) for d in
                            usb.core.find(find_all=True)
                            if d.idVendor in (APPLE, 0x2E8A)]
                    if seen != last:
                        rec.ev("watch_usb", since_bootx=round(time.monotonic() - t_bootx, 1),
                               devices=[f"{v:04x}:{p:04x}" for v, p in seen])
                        last = seen
                    if any(v == APPLE and 0x1200 <= p <= 0x12ff and p not in (0x1227, 0x1281)
                           for v, p in seen):
                        first = round(time.monotonic() - t_bootx, 1)
                        break
                    time.sleep(1)
                rec.data["ipados_seen_since_bootx"] = first
                status = "BOOTX-THEN-IPADOS" if first is not None else "BOOTX-NO-IPADOS"
                d = find_dev(None)
                if d is not None:
                    try:
                        rec.ev("pt_log", log=read_status_log(d))
                        d.ctrl_transfer(0x40, 0x48, 0x3838, 0x3838, None, 1000)
                    except Exception as exc:  # noqa: BLE001
                        rec.ev("bootsel_req", rc=repr(exc))
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    info = picotool("info", timeout=10)
                    if info["rc"] == 0 and "No accessible" not in info["out"]:
                        break
                    time.sleep(2)
            else:
                st = find_dev(0x4747, 0x2E8A)
                if st is not None:
                    try:
                        st.ctrl_transfer(0x40, 0x48, 0x3838, 0x3838, None, 1000)
                    except Exception as exc:  # noqa: BLE001
                        rec.ev("status_bootsel_req", rc=repr(exc))
                    time.sleep(3)
                else:
                    to_bootsel_any(ev)
            info = picotool("info", timeout=10)
            if not (info["rc"] == 0 and "No accessible" not in info["out"]):
                to_bootsel_any(ev)
            load(args.wrapper_uf2, ev)
            time.sleep(3)
            ser = open_live_port(time.monotonic() + 20)
            command(ser, "safe", 3, ("SAFE:", "VBUS OFF"))
            rec.data["final_safe"] = command(ser, "safe", 3, ("SAFE:", "VBUS OFF"))
            ser.close()
        except Exception as exc:  # noqa: BLE001
            rec.ev("restore_error", error=repr(exc))
        rec.data["status"] = status
        rec.write()
        print(f"\n{args.run} status={status}")


if __name__ == "__main__":
    main()
