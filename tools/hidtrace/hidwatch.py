#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hidwatch.py - long passive capture of the Titan frame stream.

No coordination needed: it attaches, records every distinct frame, and streams
each one to disk the moment it is first seen. Whatever you change in Liberty's
UI while it runs becomes a new row automatically, so the field map falls out of
ordinary use instead of a scripted test.

    python tools\\hidtrace\\hidwatch.py --pid 20952
    python tools\\hidtrace\\hidwatch.py --pid 20952 --out titan_frames.jsonl --minutes 30

Two things this build does differently from the first one:

  * It writes each new frame to the output file immediately and flushes. The
    first version buffered everything and wrote once at the end, so a crash or
    a moved folder after 45 minutes of capture lost the entire run.
  * The byte cap is a flag, not a constant buried in the JS. The first version
    kept 64 bytes per frame, which chopped the last byte off every 65-byte HID
    report and truncated the bulk protobuf messages so badly they could not be
    parsed at all.

Every row carries the full frame as hex, the length, the first-seen time and a
running count. The end-of-run report groups shapes that share a prefix and
prints the differences, which is where a live value shows itself.
"""
import argparse
import collections
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "hid_trace.js")


def main():
    ap = argparse.ArgumentParser(description="passive Titan frame capture")
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--out", default="titan_frames.jsonl")
    ap.add_argument("--minutes", type=float, default=60)
    ap.add_argument("--bytes", type=int, default=512,
                    help="bytes of each frame to keep (65-byte reports need 64+)")
    ap.add_argument("--append", action="store_true",
                    help="add to an existing capture instead of replacing it")
    args = ap.parse_args()

    try:
        import frida
    except ImportError:
        raise SystemExit("frida is required: python -m pip install frida frida-tools")

    if not os.path.isfile(SCRIPT):
        raise SystemExit("hid_trace.js is missing next to this script: %s" % SCRIPT)

    # a run should never die because the output directory moved under it
    out_path = os.path.abspath(args.out)
    out_dir = os.path.dirname(out_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    keep = args.bytes
    seen = collections.Counter()
    first_seen = {}
    order = []
    total = 0
    dropped = 0

    fh = open(out_path, "a" if args.append else "w", encoding="utf-8")

    def emit(row):
        fh.write(json.dumps(row) + "\n")
        fh.flush()

    def on_message(message, data):
        nonlocal total, dropped
        if message.get("type") != "send":
            return
        payload = message.get("payload") or {}
        if payload.get("kind") not in ("batch", "flush"):
            return
        for event in payload.get("events") or []:
            total += 1
            full = event.get("full") or event.get("head") or ""
            if not full:
                dropped += 1
                continue
            # the JS caps at a byte count; trim or pad here so the row is exact
            parts = full.split()
            if len(parts) > keep:
                parts = parts[:keep]
            body = " ".join(parts)
            key = (event.get("len"), body)
            if key in first_seen:
                seen[key] += 1
                continue
            first_seen[key] = event.get("t", 0)
            order.append(key)
            seen[key] = 1
            emit({
                "len": event.get("len"),
                "kind": event.get("kind"),
                "t_ms": event.get("t", 0),
                "hex": body,
                "status": event.get("status"),
                "ioctl": event.get("ioctl"),
            })
            print("frame @%7dms  len=%-6s  %s%s" % (
                event.get("t", 0), event.get("len"), body[: 71],
                " ..." if len(body) > 71 else ""), flush=True)

    device = frida.get_local_device()
    session = device.attach(args.pid)
    script = session.create_script(
        open(SCRIPT, encoding="utf-8").read().replace("hexBytes(buf, len, 64)",
                                                      "hexBytes(buf, len, %d)" % keep))
    script.on("message", on_message)
    script.load()
    print("watching pid %d for %.0f minutes - change settings whenever you like"
          % (args.pid, args.minutes), flush=True)

    deadline = time.time() + args.minutes * 60
    try:
        while time.time() < deadline:
            time.sleep(5)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            script.exports_sync.flush()
        except Exception:
            pass
        try:
            session.detach()
        except Exception:
            pass
        fh.flush()
        fh.close()

    print()
    print("total frames: %d   distinct shapes: %d   unreadable: %d"
          % (total, len(order), dropped))
    print("written to %s" % out_path)

    # group shapes that share a prefix: those are variants of one command
    groups = collections.defaultdict(list)
    for key in order:
        groups[key[1][: 27]].append(key)
    multi = {p: v for p, v in groups.items() if len(v) > 1}
    if multi:
        print()
        print("commands with more than one variant (the interesting ones):")
        for prefix, variants in list(multi.items())[:10]:
            print("  prefix %s  -> %d variants" % (prefix.strip(), len(variants)))
            for v in variants[:6]:
                print("      x%-5d %s" % (seen[v], v[1][: 90]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
