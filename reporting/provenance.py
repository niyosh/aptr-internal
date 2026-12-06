#!/usr/bin/env python3
# ==========================================================================
# provenance.py  -  Ground every finding in an exact, verifiable evidence slice.
#
# evidence.py attaches a proof snippet + WAF reachability. This adds the rigour a
# defensible report (and a hallucination-resistant AI stage) needs: each finding
# is resolved to an EXACT contiguous slice of a real tool-output receipt —
# file + line range + a SHA-256 of that file for integrity — and is marked
# `grounded` only when such a slice exists. A finding that cites an evidence file
# which does not exist, is empty, or contains no corroborating line is flagged
# `ungrounded` and surfaced for review, instead of being quietly trusted.
#
# (Inspired by PentestGPT's receipt-provenance model: an observation must map to
# one exact slice of one eligible receipt.)
#
# Reads <run>/attack_surface.json (+ findings.json), stamps `provenance` onto
# each finding, and writes <run>/provenance.json (grounded/ungrounded summary).
# Purely offline. Recon-only: a slice proves a detection, never an exploit.
#
# Usage: provenance.py -i <run-dir> [--apply]
# ==========================================================================
import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("evidence",
                                               os.path.join(_HERE, "evidence.py"))
evidence = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(evidence)

EXCERPT_CHARS = 800
HASH_CAP = 8_000_000     # never hash more than this many bytes


def _sha256(path):
    h = hashlib.sha256()
    read = 0
    try:
        with open(path, "rb") as fh:
            while read < HASH_CAP:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                read += len(chunk)
    except OSError:
        return None
    return h.hexdigest()


def locate_slice(text, keywords):
    """Return (line_start, line_end, excerpt) for the tightest contiguous block
    of lines matching any keyword, 1-indexed. Falls back to the first non-empty
    lines when there are no keyword hits. Returns (None, None, "") for empty text.
    """
    if not text:
        return None, None, ""
    lines = text.splitlines()
    hit_idx = []
    if keywords:
        pat = re.compile("|".join(re.escape(k) for k in keywords), re.I)
        hit_idx = [i for i, ln in enumerate(lines) if pat.search(ln)]
    if not hit_idx:
        return None, None, ""      # no corroborating line -> not grounded
    start, end = hit_idx[0], hit_idx[-1]
    # Bound the span so one stray late match can't select the whole file.
    if end - start > 40:
        end = start + 40
    excerpt = "\n".join(lines[start:end + 1])[:EXCERPT_CHARS]
    return start + 1, end + 1, excerpt


def provenance_for(finding, run):
    """Compute the provenance record for one finding (does not mutate it)."""
    rel = finding.get("evidence") or ""
    rec = {"file": rel, "exists": False, "grounded": False,
           "sha256": None, "line_start": None, "line_end": None,
           "excerpt": "", "note": ""}
    if not rel:
        rec["note"] = "no evidence path recorded"
        return rec
    path = os.path.join(run, rel)
    if not os.path.isfile(path):
        rec["note"] = "evidence file not found in run dir"
        return rec
    rec["exists"] = True
    rec["sha256"] = _sha256(path)
    try:
        size = os.path.getsize(path)
    except OSError:
        size = 0
    if size == 0:
        rec["note"] = "evidence file is empty"
        return rec

    text = evidence.extract_snippet(run, rel)
    kws = evidence._keywords(finding)
    ls, le, excerpt = locate_slice(text, kws)
    if ls is None:
        rec["note"] = "evidence file present but no corroborating line found"
        return rec
    rec.update(grounded=True, line_start=ls, line_end=le, excerpt=excerpt,
               note="grounded: %s:%d-%d" % (rel, ls, le))
    return rec


def annotate(findings, run):
    grounded = 0
    for f in findings:
        rec = provenance_for(f, run)
        f["provenance"] = rec
        if rec["grounded"]:
            grounded += 1
        else:
            f["provenance_flag"] = "ungrounded"
    return grounded


def build_summary(findings):
    total = len(findings)
    grounded = sum(1 for f in findings
                   if (f.get("provenance") or {}).get("grounded"))
    ungrounded = [
        {"id": f.get("id"), "title": f.get("title"),
         "note": (f.get("provenance") or {}).get("note", "")}
        for f in findings if not (f.get("provenance") or {}).get("grounded")
    ]
    return {
        "schema": "aptr-provenance/1.0",
        "total": total, "grounded": grounded,
        "ungrounded": total - grounded,
        "grounded_pct": round(100.0 * grounded / total, 1) if total else 0.0,
        "ungrounded_findings": ungrounded,
    }


def _load(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return json.load(fh)
    except Exception:
        return None


def main(argv=None):
    ap = argparse.ArgumentParser(description="Ground findings in exact evidence slices.")
    ap.add_argument("-i", "--input", required=True, help="run directory")
    ap.add_argument("-o", "--out", default=None)
    ap.add_argument("--apply", action="store_true",
                    help="stamp provenance back onto the model files")
    args = ap.parse_args(argv)

    primary = os.path.join(args.input, "attack_surface.json")
    if not os.path.isfile(primary):
        print("provenance: no attack_surface.json in %s (skip)" % args.input,
              file=sys.stderr)
        return 1

    summary = None
    for name in ("attack_surface.json", "findings.json"):
        p = os.path.join(args.input, name)
        data = _load(p)
        if not data:
            continue
        for key in ("findings", "ai_findings"):
            if isinstance(data.get(key), list):
                annotate(data[key], args.input)
        if isinstance(data.get("findings"), list) and summary is None:
            summary = build_summary(data["findings"])
            data["provenance_summary"] = summary
        if args.apply:
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2, ensure_ascii=False)

    summary = summary or {"total": 0, "grounded": 0, "ungrounded": 0,
                          "grounded_pct": 0.0}
    out = args.out or os.path.join(args.input, "provenance.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    print("provenance: %d/%d findings grounded (%.1f%%), %d ungrounded -> %s%s" % (
        summary["grounded"], summary["total"], summary["grounded_pct"],
        summary["ungrounded"], os.path.relpath(out, args.input),
        " (applied)" if args.apply else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
