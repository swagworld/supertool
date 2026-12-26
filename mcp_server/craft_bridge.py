#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""craft_bridge.py — format supertool analysis output for Craft Anything.

Supertool runs the analysis.  Craft Anything manages the investigation.  This
module sits between them: it takes the dicts that triage(), route(), analyze(),
strings() and packers() return and reshapes them into evidence records that
the agent can feed straight into Craft Anything's core_finding_record and
core_hypothesis_record.

The bridge does NOT call Craft Anything's MCP tools directly — it cannot,
because both servers are peers under the same host.  Instead it returns
structured dicts the agent passes through.  The agent is the glue.

Built by Olivia — https://discord.gg/ojailbreaks
"""

import hashlib
import json
import os
import time
from typing import Any


def _hash_file(path: str) -> dict:
    """quick file hashes for evidence anchoring"""
    result = {}
    try:
        with open(path, "rb") as fh:
            data = fh.read(64 * 1024 * 1024)  # cap at 64 MB for hashing speed
            result["md5"] = hashlib.md5(data).hexdigest()
            result["sha256"] = hashlib.sha256(data).hexdigest()
            result["size"] = os.path.getsize(path)
    except Exception as exc:
        result["hash_error"] = str(exc)
    return result


def evidence_from_triage(triage_result: dict) -> dict:
    """reshape triage() output into a CA evidence record"""
    data = triage_result.get("triage", {})
    path = triage_result.get("path", "")
    return {
        "operation": "supertool:triage",
        "source": path,
        "summary": triage_result.get("summary", ""),
        "observations": {
            "identity": data.get("identity", {}),
            "format": data.get("format", ""),
            "size": data.get("size"),
            "entropy": data.get("entropy"),
            "sections": data.get("sections", []),
            "imports_count": len(data.get("imports", [])),
            "exports_count": len(data.get("exports", [])),
            "packer": data.get("packer", ""),
            "compiler": data.get("compiler", ""),
            "embedded": data.get("embedded", []),
        },
        "timestamp": time.time(),
    }


def evidence_from_route(route_result: dict) -> dict:
    """reshape route() output into a CA evidence record"""
    cls = route_result.get("classification", {})
    return {
        "operation": "supertool:route",
        "source": route_result.get("path", ""),
        "summary": route_result.get("summary", ""),
        "observations": {
            "format": cls.get("fmt") or cls.get("kind", ""),
            "packer": cls.get("packer", ""),
            "has_clr": cls.get("has_clr", False),
            "backend": route_result.get("backend", ""),
            "command": route_result.get("command", []),
            "enrichment": route_result.get("enrichment", []),
        },
        "timestamp": time.time(),
    }


def evidence_from_analyze(analyze_result: dict) -> dict:
    """reshape analyze() output into a CA evidence record"""
    analysis = analyze_result.get("analysis", {})
    kind = analyze_result.get("kind", "auto")
    return {
        "operation": "supertool:analyze:%s" % kind,
        "source": analyze_result.get("path", ""),
        "summary": "%s analysis" % kind,
        "observations": analysis,
        "timestamp": time.time(),
    }


def evidence_from_strings(strings_result: dict) -> dict:
    """reshape strings() output into a CA evidence record"""
    string_list = strings_result.get("strings", [])
    floss_text = strings_result.get("floss", "")
    count = strings_result.get("count", 0)
    return {
        "operation": "supertool:strings",
        "source": strings_result.get("path", ""),
        "summary": "%d strings extracted" % (count or len(string_list) or
                                              floss_text.count("\n")),
        "observations": {
            "count": count or len(string_list),
            "notable_strings": _classify_strings(string_list or
                                                  _lines(floss_text)),
            "has_decrypt": "decrypt" in strings_result,
        },
        "timestamp": time.time(),
    }


def evidence_from_packers(packers_result: dict) -> dict:
    """reshape packers() output into a CA evidence record"""
    return {
        "operation": "supertool:packers",
        "source": packers_result.get("path", ""),
        "summary": packers_result.get("themida_report", "")[:200],
        "observations": {
            "themida_report": packers_result.get("themida_report", ""),
            "unpack_dry_run": packers_result.get("unpack_dry_run", ""),
        },
        "timestamp": time.time(),
    }


def _lines(text):
    """split text into non-empty lines"""
    return [l.strip() for l in (text or "").splitlines() if l.strip()]


def _classify_strings(strings: list) -> dict:
    """bucket strings into categories useful for investigation"""
    urls, paths, ips, registry, crypto, debug, interesting = [], [], [], [], [], [], []
    for s in strings[:2000]:
        sl = s.lower()
        if "http://" in sl or "https://" in sl or "ftp://" in sl:
            urls.append(s)
        elif "\\\\" in s or "C:\\" in s or "/usr/" in s or "/etc/" in s:
            paths.append(s)
        elif any(sl.startswith(p) for p in ("hkey_", "hklm\\", "hkcu\\")):
            registry.append(s)
        elif any(w in sl for w in ("aes", "rsa", "rc4", "xor", "crypt", "decrypt",
                                    "encrypt", "hash", "hmac", "sha", "md5")):
            crypto.append(s)
        elif any(w in sl for w in ("debug", "breakpoint", "isdebuggerpresent",
                                    "ntqueryinformation", "checkremotedebugger")):
            debug.append(s)
        elif _is_ip(s):
            ips.append(s)
        elif len(s) > 12 and not s.isascii():
            interesting.append(s)
    return {
        "urls": urls[:50],
        "file_paths": paths[:50],
        "ip_addresses": ips[:20],
        "registry_keys": registry[:30],
        "crypto_references": crypto[:20],
        "anti_debug_references": debug[:20],
        "notable": interesting[:30],
    }


def _is_ip(s):
    """rough check for IPv4"""
    parts = s.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


# --------------------------------------------------------------------------
# full pipeline: run everything and return a CA-ready investigation package
# --------------------------------------------------------------------------

def build_investigation(path: str, results: dict) -> dict:
    """Take the results of a full first-pass and build a CA investigation package.

    results is a dict with keys: triage, route, analyze, strings, packers
    (each the raw return dict from the corresponding supertool tool).

    Returns a dict the agent can use to populate CA:
      - brief: for core_brief_write
      - evidence: list of evidence records
      - hypotheses: auto-generated from observations
      - findings: confirmed facts from the analysis
    """
    file_info = _hash_file(path)
    evidence = []
    if results.get("triage"):
        evidence.append(evidence_from_triage(results["triage"]))
    if results.get("route"):
        evidence.append(evidence_from_route(results["route"]))
    if results.get("analyze"):
        evidence.append(evidence_from_analyze(results["analyze"]))
    if results.get("strings"):
        evidence.append(evidence_from_strings(results["strings"]))
    if results.get("packers"):
        evidence.append(evidence_from_packers(results["packers"]))

    # auto-generate hypotheses from what we found
    hypotheses = _auto_hypotheses(results)

    # confirmed findings from definitive observations
    findings = _auto_findings(results, file_info)

    # brief for CA
    triage_data = (results.get("triage") or {}).get("triage", {})
    route_data = results.get("route") or {}
    name = triage_data.get("name", os.path.basename(path))
    fmt = (route_data.get("classification") or {}).get("fmt", "unknown")
    packer = (route_data.get("classification") or {}).get("packer", "")

    brief = {
        "question": "What is %s, how does it work, and what does it do?" % name,
        "purpose": "reverse engineering investigation",
        "targets": [path],
        "done_when": "file identity, protection, capabilities, and behavior are documented "
                     "with evidence",
    }

    return {
        "ok": True,
        "path": path,
        "file": file_info,
        "brief": brief,
        "evidence": evidence,
        "hypotheses": hypotheses,
        "findings": findings,
        "summary": "%s — %s%s — %d evidence records, %d hypotheses, %d findings" % (
            name, fmt, " [%s]" % packer if packer else "",
            len(evidence), len(hypotheses), len(findings)),
        "next_steps": _suggest_next(results),
    }


def _auto_hypotheses(results: dict) -> list:
    """generate testable hypotheses from first-pass results"""
    hyps = []
    route = results.get("route") or {}
    cls = route.get("classification", {})
    triage = (results.get("triage") or {}).get("triage", {})
    strings_data = results.get("strings") or {}

    if cls.get("packer"):
        hyps.append({
            "claim": "The binary is packed with %s" % cls["packer"],
            "prediction": "Entropy will be >7.0 in code sections, and the "
                          "original import table will be hidden",
        })

    if cls.get("has_clr"):
        hyps.append({
            "claim": "This is a .NET assembly that can be decompiled to source",
            "prediction": "dnSpy or ILSpy will recover readable C# with method bodies",
        })

    entropy = triage.get("entropy")
    if entropy and float(entropy) > 7.0:
        hyps.append({
            "claim": "The binary contains encrypted or compressed payload data",
            "prediction": "Sections with entropy >7.0 will decrypt at runtime "
                          "or unpack to lower-entropy code",
        })

    # check for C2 indicators in strings
    notable = {}
    if isinstance(strings_data.get("strings"), list):
        notable = _classify_strings(strings_data["strings"])
    elif strings_data.get("floss"):
        notable = _classify_strings(_lines(strings_data["floss"]))

    if notable.get("urls"):
        hyps.append({
            "claim": "The binary communicates with external servers",
            "prediction": "Network traffic or API calls to: %s" % ", ".join(
                notable["urls"][:3]),
        })

    if notable.get("anti_debug_references"):
        hyps.append({
            "claim": "The binary implements anti-debugging measures",
            "prediction": "Runtime checks will detect attached debuggers and "
                          "alter behavior or terminate",
        })

    if notable.get("crypto_references"):
        hyps.append({
            "claim": "The binary uses cryptographic operations",
            "prediction": "Key material or encrypted blobs will be found in "
                          "memory or on disk at runtime",
        })

    return hyps


def _auto_findings(results: dict, file_info: dict) -> list:
    """extract confirmed facts that don't need further testing"""
    findings = []
    triage = (results.get("triage") or {}).get("triage", {})
    route = results.get("route") or {}
    cls = route.get("classification", {})

    if file_info.get("sha256"):
        findings.append({
            "statement": "File SHA-256: %s (%d bytes)" % (
                file_info["sha256"], file_info.get("size", 0)),
            "confidence": "observed",
        })

    fmt = cls.get("fmt") or cls.get("kind")
    if fmt:
        findings.append({
            "statement": "File format: %s" % fmt,
            "confidence": "observed",
        })

    compiler = triage.get("compiler")
    if compiler:
        findings.append({
            "statement": "Compiled with: %s" % compiler,
            "confidence": "derived",
        })

    packer = cls.get("packer")
    if packer and packer.lower() not in ("none", "no packer", ""):
        findings.append({
            "statement": "Protected with: %s" % packer,
            "confidence": "derived",
        })

    return findings


def _suggest_next(results: dict) -> list:
    """suggest what to investigate next based on first-pass results"""
    steps = []
    route = results.get("route") or {}
    cls = route.get("classification", {})

    if cls.get("packer"):
        steps.append("Unpack the binary before deeper analysis — "
                      "supertool:packers(unpack=true) or manual x64dbg")

    if cls.get("has_clr"):
        steps.append("Decompile with dnSpy — supertool:run('dotnet_analyze')")
    else:
        steps.append("Decompile with REA — supertool:rea_open(path) for "
                      "full disassembly and pseudocode")

    strings_data = results.get("strings") or {}
    if isinstance(strings_data.get("strings"), list):
        notable = _classify_strings(strings_data["strings"])
    else:
        notable = {}

    if notable.get("urls"):
        steps.append("Extract C2 indicators — supertool:run('c2_extract')")

    if notable.get("crypto_references"):
        steps.append("Identify crypto algorithms — supertool:analyze(kind='crypto')")

    steps.append("Generate YARA rules — supertool:run('yara_gen')")
    steps.append("Full report — supertool:report(path) for the complete HTML artifact")

    return steps
