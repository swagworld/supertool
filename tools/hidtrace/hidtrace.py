#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hidtrace.py - measure what Liberty actually sends to the controller.

    python tools\\hidtrace\\hidtrace.py --exe "C:\\...\\Liberty Launcher.exe" --seconds 120
    python tools\\hidtrace\\hidtrace.py --attach 27324 --seconds 60
    python tools\\hidtrace\\hidtrace.py --exe ... --out pulses.jsonl

Static decompilation of the engine modules stops at Cython trampolines, so the
timing model is measured: every HID/WriteFile call is timestamped, and the
intervals between them *are* hold, tempo and activation.

The summary printed at the end is the useful part:

    total reports      how many writes the engine made
    distinct lengths   HID output reports are fixed size; anything else is a guess
    median gap ms      the pulse interval - compare against tempo_ms
    longest hold       the longest stretch on the same report id

`--out` writes one JSON object per event so the raw train survives for a
second look.
"""
import argparse
import json
import os
import statistics
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "hid_trace.js")


def summarise(events):
    if not events:
        return {"total": 0}

    by_len = {}
    for e in events:
        by_len[e.get("len")] = by_len.get(e.get("len"), 0) + 1

    times = [e["t"] for e in events]
    gaps = [b - a for a, b in zip(times, times[1:]) if b >= a]

    # a "hold" is a run of reports whose first byte (report id) stays the same
    holds = []
    run_start = times[0]
    prev_first = events[0].get("first")
    for e in events[1:]:
        if e.get("first") != prev_first:
            holds.append(e["t"] - run_start)
            run_start = e["t"]
            prev_first = e.get("first")
    holds.append(times[-1] - run_start)

    return {
        "total": len(events),
        "span_ms": times[-1] - times[0],
        "distinct_lengths": sorted(by_len.items(), key=lambda kv: -kv[1])[:6],
        "gap_ms_median": round(statistics.median(gaps), 3) if gaps else None,
        "gap_ms_min": min(gaps) if gaps else None,
        "gap_ms_max": max(gaps) if gaps else None,
        "hold_ms_median": round(statistics.median(holds), 3) if holds else None,
        "hold_ms_max": max(holds) if holds else None,
        "first_report": events[0],
    }


def main():
    ap = argparse.ArgumentParser(description="trace HID output from Liberty")
    ap.add_argument("--exe", default="", help="spawn this executable")
    ap.add_argument("--cwd", default="", help="working directory for --exe")
    ap.add_argument("--attach", type=int, default=0, help="attach to a pid instead")
    ap.add_argument("--seconds", type=int, default=120)
    ap.add_argument("--out", default="", help="write raw events here (jsonl)")
    ap.add_argument("--quiet", action="store_true", help="no heartbeat lines")
    args = ap.parse_args()

    try:
        import frida
    except ImportError:
        raise SystemExit("frida is required: python -m pip install frida frida-tools")

    events = []
    out_fh = open(args.out, "w", encoding="utf-8") if args.out else None

    def on_message(message, data):
        if message.get("type") == "send":
            payload = message.get("payload") or {}
            if payload.get("kind") == "heartbeat":
                seen = payload.get("seen") or {}
                if sum(v for v in seen.values() if isinstance(v, int)) and not args.quiet:
                    print("hb  uptime=%.0fs  ntWriteFile=%d  ntIoControl=%d  writeFile=%d  hid=%d  queued=%d"
                          % (payload.get("uptime_ms", 0) / 1000.0,
                             seen.get("ntWriteFile", 0), seen.get("ntDeviceIoControl", 0),
                             seen.get("writeFile", 0), seen.get("hid", 0),
                             payload.get("queued", 0)), flush=True)
            elif payload.get("kind") in ("batch", "flush"):
                events.extend(payload.get("events") or [])
                if out_fh:
                    for e in payload.get("events") or []:
                        out_fh.write(json.dumps(e) + "\n")
            elif payload.get("kind") == "ready":
                print("hooks installed:", ", ".join(payload.get("attached") or payload.get("hooks") or []), flush=True)
        elif message.get("type") == "error":
            print("script error:", message.get("description"), flush=True)

    device = frida.get_local_device()
    session = None
    try:
        if args.exe:
            cwd = args.cwd or os.path.dirname(args.exe)
            pid = device.spawn([args.exe], cwd=cwd)
            print("spawned pid=%d" % pid, flush=True)
            session = device.attach(pid)
            script = session.create_script(open(SCRIPT, encoding="utf-8").read())
            script.on("message", on_message)
            script.load()
            device.resume(pid)
        elif args.attach:
            session = device.attach(args.attach)
            print("attached pid=%d" % args.attach, flush=True)
            script = session.create_script(open(SCRIPT, encoding="utf-8").read())
            script.on("message", on_message)
            script.load()
        else:
            raise SystemExit("need --exe or --attach")

        print("tracing for %ds - use the app now" % args.seconds, flush=True)
        time.sleep(args.seconds)
        try:
            script.exports_sync.flush()
        except Exception:
            pass
    finally:
        if session:
            try:
                session.detach()
            except Exception:
                pass
        if out_fh:
            out_fh.close()

    summary = summarise(events)
    print()
    print(json.dumps(summary, indent=1))
    if args.out:
        print("\nraw events:", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
