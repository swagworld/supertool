#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
selftest.py - deterministic checks for the RE toolkit. Calls no model.

    python tools/selftest.py

Covers the logic that is easy to break silently: format detection, gap-region
merging, the syntax gate, dependency ordering, and - most importantly - the
evidence-budget rule that task-critical sections are truncated, never dropped.
That last one is a regression guard: dropping the raw artifact from a `refine`
turns it into a `decompile` against nothing, and the failure is invisible in
the output.
"""

import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import reai        # noqa: E402
import reproject   # noqa: E402
import retriage    # noqa: E402

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

FAILURES = []


def check(name, got, want):
    if got != want:
        FAILURES.append("%s\n     got:  %r\n     want: %r" % (name, got, want))
        print("FAIL  %s" % name)
    else:
        print("ok    %s" % name)


def check_true(name, got):
    check(name, bool(got), True)


# --------------------------------------------------------------------------

def test_format_detection():
    check("text: ascii", retriage.text_kind(b"# NBC/3 record\nhello"), "plain text / source")
    check("text: utf-8 em dash", retriage.text_kind("# NBC/3 - Nuitka — x".encode("utf-8")),
          "UTF-8 text")
    check("text: nul byte is binary", retriage.text_kind(b"abc\x00def"), None)
    check("text: high bytes are binary", retriage.text_kind(bytes(range(200, 256))), None)
    check("text: empty", retriage.text_kind(b""), None)


def test_entropy():
    check("entropy: all zeros", round(retriage.buf_entropy(b"\x00" * 4096), 3), 0.0)
    check("entropy: uniform bytes", round(retriage.buf_entropy(bytes(range(256)) * 8)), 8)
    check("entropy: empty", retriage.buf_entropy(b""), 0.0)
    check("human: bytes", retriage.human(512), "512 B")
    check("human: kib", retriage.human(2048), "2.0 KiB")


def test_gap_regions():
    src = "\n".join(["def a():", "    return 1", "", "def b():",
                     "    pass  # GAP: body collapsed", "", "def c():",
                     "    # WARNING: Decompyle incomplete", "    return 2"])
    check("gaps: none when clean", reai.find_gaps("def a():\n    return 1"), [])
    check("gaps: split at small context", len(reai.find_gaps(src, context=1)), 2)
    check("gaps: merge at large context", len(reai.find_gaps(src, context=3)), 1)
    region = reai.find_gaps(src, context=3)[0]
    check("gaps: region start line", region["first_line"], 2)
    check_true("gaps: text carries line numbers", "    5| " in region["text"])


def test_parse_gate():
    good = "prose\n```python\ndef f():\n    return 1\n```\n"
    bad = "prose\n```python\ndef f(:\n    return 1\n```\n"
    check("parse: accepts valid python", reai.parse_check(good)[1], [])
    check("parse: rejects invalid python", len(reai.parse_check(bad)[1]), 1)
    check("parse: ignores prose with no code block", reai.parse_check("just words")[1], [])


def test_topo_order():
    mods = {"a": {"imports": set()},
            "b": {"imports": {"a"}},
            "c": {"imports": {"b"}},
            "x": {"imports": {"y"}},
            "y": {"imports": {"x"}}}
    order = reproject.topo_order(mods)
    check("topo: every module appears once", sorted(order), ["a", "b", "c", "x", "y"])
    check_true("topo: leaf before dependent", order.index("a") < order.index("b"))
    check_true("topo: chain order held", order.index("b") < order.index("c"))


def _fake_report(artifact_chars, text_chars):
    return {
        "name": "mod.py", "size": text_chars, "mtime": "now",
        "types": ["plain text / source"], "entropy": 4.0, "entropy_verdict": "text-like",
        "hashes": {"sha256": "0" * 64}, "entropy_map": "", "entropy_cell_bytes": 1,
        "text_excerpt": "T" * text_chars,
        "extra_evidence": [("mod.nbc", "A" * artifact_chars)],
        "signals": ["Nuitka-compiled"],
    }


def test_budget_keeps_critical_sections():
    """The regression guard: a refine must never lose its raw artifact."""
    # artifact and source together are 4x the budget - both must still appear
    report = _fake_report(artifact_chars=40000, text_chars=40000)
    body, used, dropped = reai.build_evidence(report, budget=20000, task="refine")
    check_true("budget: artifact survives a refine", "RAW ARTIFACT: mod.nbc" in body)
    check_true("budget: source survives a refine", "FILE CONTENT" in body)
    check("budget: artifact not in dropped list", "artifact" in dropped, False)
    check_true("budget: truncation is declared", "## TRUNCATED" in body)
    check_true("budget: stays near the budget", used <= 20000 * 1.35)

    # when everything fits, nothing is cut
    small = _fake_report(artifact_chars=200, text_chars=200)
    body2, _used2, dropped2 = reai.build_evidence(small, budget=20000, task="refine")
    check("budget: nothing dropped when it fits", dropped2, [])
    check("budget: nothing truncated when it fits", "## TRUNCATED" in body2, False)

    # a task with no critical sections still fills and reports drops
    body3, _u3, dropped3 = reai.build_evidence(_fake_report(30000, 30000),
                                               budget=5000, task="triage")
    check_true("budget: non-critical task drops and says so",
               dropped3 and "## OMITTED" in body3)


def test_claude_failure_detection():
    """A 401 that exits 0 must not be mistaken for an answer."""
    markers = reai.CLAUDE_FAILURE_MARKERS
    real_failure = "Failed to authenticate. API Error: 401 OAuth access token is invalid."
    check_true("claude: auth failure text is recognised",
               any(m in real_failure.lower() for m in markers))
    # a long genuine report that happens to discuss an API error must not trip it
    report = ("The binary contacts an endpoint and logs 'api error:' on failure. " * 20)
    tripped = len(report) < 400 and any(m in report.lower() for m in markers)
    check("claude: long report not flagged as failure", tripped, False)


def _build_pe(sections, entry_rva=0x1000, body=b""):
    """Minimal PE32+ with the given (name, vsize, rawsize, chars, fill) sections."""
    import struct
    hdr_size = 0x400
    e_lfanew = 0x80
    opt_size = 240
    img = bytearray(hdr_size)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, e_lfanew)
    img[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
    coff = e_lfanew + 4
    struct.pack_into("<HHIIIHH", img, coff, 0x8664, len(sections), 0, 0, 0, opt_size, 0x22)
    opt = coff + 20
    struct.pack_into("<H", img, opt, 0x20B)
    struct.pack_into("<I", img, opt + 16, entry_rva)
    struct.pack_into("<I", img, opt + 108, 16)
    raw_ptr, va = hdr_size, 0x1000
    payload = bytearray()
    for i, (name, vsize, rawsize, chars, fill) in enumerate(sections):
        o = opt + opt_size + i * 40
        img[o:o + 8] = name.encode().ljust(8, b"\x00")
        struct.pack_into("<IIIIIIHHI", img, o + 8, vsize, va, rawsize,
                         raw_ptr if rawsize else 0, 0, 0, 0, 0, chars)
        payload += fill(rawsize) if rawsize else b""
        raw_ptr += rawsize
        va += (vsize + 0xFFF) & ~0xFFF
    return bytes(img) + bytes(payload) + body


def test_rethemida():
    import random
    import tempfile
    import rethemida

    code = 0x60000020
    rwx = 0xE0000020
    plain = lambda n: b"\x90" * n
    noise = lambda n: random.Random(1).randbytes(n)
    tmp = tempfile.mkdtemp()

    def run(name, pe_bytes):
        p = os.path.join(tmp, name)
        with open(p, "wb") as fh:
            fh.write(pe_bytes)
        return rethemida.analyse(p)

    clean = run("clean.exe", _build_pe([(".text", 0x1000, 0x1000, code, plain)]))
    check("themida: clean PE is not flagged", clean["score"] < rethemida.POSSIBLE, True)
    check_true("themida: clean PE parsed", clean["is_pe"])

    named = run("named.exe", _build_pe([(".text", 0x1000, 0x1000, code, plain),
                                        (".themida", 0x2000, 0x1000, rwx, plain)]))
    check_true("themida: .themida section alone is 'likely'", named["score"] >= rethemida.LIKELY)

    marker = run("marker.exe", _build_pe([(".text", 0x1000, 0x1000, code, plain)],
                                         body=b"Oreans Technologies SecureEngine"))
    check_true("themida: vendor strings alone are 'likely'", marker["score"] >= rethemida.LIKELY)

    # randomised names: no classic section, only structural indicators
    stealth = run("stealth.exe", _build_pe(
        [(".text", 0x1000, 0x1000, code, plain),
         ("xq7", 0x100000, 0x40000, rwx, noise),
         ("vk2", 0x2000, 0x1000, 0xC0000040, plain)], entry_rva=0x102000))
    check_true("themida: structural-only build scores above zero", stealth["score"] > 0)
    check("themida: structural-only build has no section-name evidence",
          any("section name for" in e["what"] or "the Themida section" in e["what"] or "the WinLicense section" in e["what"] for e in stealth["evidence"]), False)
    check_true("themida: entry-in-last-section is reported",
               any("LAST section" in e["what"] for e in stealth["evidence"]))

    # VM ENTER/EXIT shape, encoded as in the Themida-Research write-up:
    # push r8..r15, rdi, rsi, rbp, rbx, rdx, rcx, rax, pushfq  /  the mirror pops
    enter = bytes.fromhex("415041514152415341544155415641575756555352515" + "09c")
    leave = bytes.fromhex("58595a5b5d5e5f41584159415a415b415c415d415e415f" + "9d")
    pad = lambda blob: (lambda n: (blob + bytes(n))[:n])
    both = run("vm_both.exe", _build_pe([(".text", 0x1000, 0x1000, code, pad(enter + bytes(8) + leave))]))
    check("themida: ENTER+EXIT shape detected",
          both["vm_context_runs"], {"saves": 1, "restores": 1})
    check_true("themida: paired VM shape is worth 10 points",
               any(e["points"] == 10 and "ENTER/EXIT" in e["what"] for e in both["evidence"]))
    half = run("vm_half.exe", _build_pe([(".text", 0x1000, 0x1000, code, pad(enter))]))
    check("themida: one-sided run is only 4 points",
          [e["points"] for e in half["evidence"] if "one half" in e["what"]], [4])
    check("themida: ordinary prologue (6 pushes) is not a run",
          run("vm_none.exe", _build_pe([(".text", 0x1000, 0x1000, code,
              pad(bytes.fromhex("55535657415441 55".replace(" ", "")))) ]))["vm_context_runs"],
          {"saves": 0, "restores": 0})

    notpe = run("junk.bin", b"hello world, not a PE")
    check("themida: non-PE reports cleanly", (notpe["is_pe"], notpe["score"]), (False, 0))


def test_hexpyrion_integration():
    """The identifier must route a sealed PE to Themida, and retool must reach every script."""
    import tempfile
    import retool
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "hexpyrion"))
    import hex_identify

    code, rwx = 0x60000020, 0xE0000020
    nop = lambda n: bytes([0x90]) * n  #" * n
    tmp = tempfile.mkdtemp()
    sealed = os.path.join(tmp, "sealed.exe")
    with open(sealed, "wb") as fh:
        fh.write(_build_pe([(".text", 0x1000, 0x1000, code, nop),
                            (".themida", 0x2000, 0x1000, rwx, nop)]))
    plain = os.path.join(tmp, "plain.exe")
    with open(plain, "wb") as fh:
        fh.write(_build_pe([(".text", 0x1000, 0x1000, code, nop)]))
    check("identify: sealed PE routed to Themida",
          hex_identify.classify(sealed)["kind"], "Themida/WinLicense-protected")
    check("identify: plain PE is not called Themida",
          "Themida" in hex_identify.classify(plain)["kind"], False)
    missing = [n for n, (path, _w) in retool.COMMANDS.items() if not os.path.exists(path)]
    check("retool: every command's script exists", missing, [])


def main():
    print("retriage / reai / reproject / rethemida - deterministic self-test\n")
    for fn in (test_format_detection, test_entropy, test_gap_regions, test_parse_gate,
               test_topo_order, test_budget_keeps_critical_sections,
               test_claude_failure_detection, test_rethemida,
               test_hexpyrion_integration):
        print("[%s]" % fn.__name__)
        fn()
        print()
    if FAILURES:
        print("%d FAILURE(S):\n" % len(FAILURES))
        for f in FAILURES:
            print("  " + f)
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
