#!/usr/bin/env python3
# ==========================================================================
# refine_findings.py  -  Post-verification refinement of the findings register
# to cut false positives and duplicate / inflated findings, deterministically
# (no LLM, no network). Runs in phase 08 AFTER verify_apply.py, so it refines
# the AI verdict/confidence rather than replacing it.
#
# Three conservative, reversible passes (each flag-gated by config.sh):
#
#   1. De-duplication (FINDINGS_DEDUP) — collapse findings that are the SAME
#      issue reported by different tools (nuclei + ZAP + API scan) into one,
#      keyed by (normalised-title, host). The survivor keeps the HIGHEST
#      severity + confidence and records how many sources corroborated it
#      ("sources") and the ids it absorbed ("merged_ids").
#
#   2. WAF/CDN confidence discount (CDN_DISCOUNT) — a finding whose host was
#      flagged WAF/CDN-fronted (04-web/waf.txt) and that is NOT AI-CONFIRMED
#      gets its confidence reduced and `waf_fronted` set, because the scan
#      likely hit the edge, not the origin. Severity is left unchanged.
#
#   3. Corroboration flag (FINDINGS_DEDUP) — a HIGH/CRITICAL web finding with
#      only ONE source and no active confirmation is tagged
#      `needs_corroboration` so it is triaged before it is reported as fact.
#      Nothing is downgraded or dropped — this only adds a flag.
#
# Reads/writes <run>/findings.json in place (and best-effort re-stamps
# attack_surface.json confidence by id). A no-op (exit 0) when findings.json is
# absent. Honours env flags so the UI/CLI toggles reach it.
# ==========================================================================
import argparse
import json
import os
import re
import sys


def _env_true(name, default=True):
    v = os.environ.get(name)
    if v is None:
        return default
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def _dump(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)


SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _norm_title(t):
    """Collapse to a comparable key: lowercase, strip CVE suffixes/punctuation,
    squeeze whitespace. Keeps distinct issues distinct while uniting the same
    issue worded slightly differently by two scanners."""
    s = re.sub(r"[^a-z0-9 ]+", " ", str(t or "").lower())
    return re.sub(r"\s+", " ", s).strip()


# A URL's host, a bare IPv4, or a dotted domain. The domain pattern REQUIRES a
# dot so free-text words ("Open redirect") are never mistaken for a host.
_URLRE = re.compile(r"https?://([a-z0-9.\-]+(?::\d+)?)", re.I)
_IPRE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_DOMRE = re.compile(r"\b([a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9\-]+)+)\b", re.I)


def _host_of(f):
    """Best-effort host extraction from a finding's title/evidence (the register
    is title-centric; there is no structured host field). Prefers a real URL
    host / IP / dotted domain, never a plain word."""
    for key in ("host", "url", "target"):
        v = f.get(key)
        if v:
            m = _URLRE.search(str(v)) or _IPRE.search(str(v)) or _DOMRE.search(str(v))
            if m:
                return m.group(1).split(":")[0].lower()
    blob = "%s %s" % (f.get("title", ""), f.get("evidence", ""))
    m = _URLRE.search(blob)
    if m:
        return m.group(1).split(":")[0].lower()
    m = _IPRE.search(blob)
    if m:
        return m.group(1)
    m = _DOMRE.search(blob)
    return m.group(1).split(":")[0].lower() if m else ""


def _conf(f):
    try:
        return int(f.get("confidence")) if f.get("confidence") is not None else None
    except Exception:
        return None


def _load_waf_hosts(run_dir):
    """Hosts that wafw00f / cdncheck flagged as WAF/CDN-fronted (04-web/waf.txt
    plus an optional cdncheck list). Returns a set of lowercased host/IP tokens."""
    hosts = set()
    candidates = [
        os.path.join(run_dir, "04-web", "waf.txt"),
        os.path.join(run_dir, "04-web", "cdncheck.txt"),
    ]
    for path in candidates:
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    low = line.lower()
                    # wafw00f phrasing: "The site https://h is behind a X WAF".
                    if any(k in low for k in ("is behind", "seems to be behind",
                                              "detected", "cdn", "waf")):
                        for m in _URLRE.finditer(line):
                            hosts.add(m.group(1).split(":")[0].lower())
                        for m in _DOMRE.finditer(line):
                            hosts.add(m.group(1).split(":")[0].lower())
                    for m in _IPRE.finditer(line):
                        hosts.add(m.group(1))
        except Exception:
            continue
    return hosts


def _is_confirmed(f):
    return str(f.get("verdict", "")).upper() == "CONFIRMED"


def _dedup(findings):
    """Collapse same-issue findings. Key = (normalised title, host). Survivor
    keeps max severity + max confidence and records corroboration."""
    groups = {}
    order = []
    for f in findings:
        key = (_norm_title(f.get("title")), _host_of(f))
        if not key[0]:
            key = (id(f), "")  # unkeyable -> keep as its own group
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)

    out = []
    merged = 0
    for key in order:
        grp = groups[key]
        if len(grp) == 1:
            grp[0].setdefault("sources", 1)
            out.append(grp[0])
            continue
        # Survivor = most severe, then highest confidence.
        grp.sort(key=lambda f: (SEV_ORDER.get(str(f.get("severity", "INFO")).upper(), 4),
                                -( _conf(f) or 0)))
        keep = grp[0]
        confs = [c for c in (_conf(f) for f in grp) if c is not None]
        if confs:
            keep["confidence"] = max(confs)
        keep["sources"] = len(grp)
        keep["merged_ids"] = [f.get("id") for f in grp[1:] if f.get("id")]
        # If ANY duplicate was AI-confirmed, the survivor inherits CONFIRMED.
        if any(_is_confirmed(f) for f in grp) and not _is_confirmed(keep):
            keep["verdict"] = "CONFIRMED"
        merged += len(grp) - 1
        out.append(keep)
    return out, merged


def _web_finding(f):
    phase = str(f.get("phase", "")).lower()
    blob = ("%s %s %s" % (f.get("title", ""), f.get("evidence", ""), phase)).lower()
    return ("web" in phase or "04" in phase or "nuclei" in blob
            or "zap" in blob or "http" in blob or "xss" in blob or "sqli" in blob)


def main():
    ap = argparse.ArgumentParser(description="Deterministic findings refinement (dedup + WAF discount + corroboration).")
    ap.add_argument("-i", "--input", required=True, help="run directory")
    args = ap.parse_args()

    run_dir = args.input
    fpath = os.path.join(run_dir, "findings.json")
    data = _load(fpath)
    if not data or "findings" not in data:
        print("[refine] no findings.json — nothing to refine.")
        return 0

    findings = data.get("findings") or []
    n0 = len(findings)
    do_dedup = _env_true("FINDINGS_DEDUP", True)
    do_cdn = _env_true("CDN_DISCOUNT", True)

    merged = 0
    if do_dedup:
        findings, merged = _dedup(findings)

    waf_hosts = _load_waf_hosts(run_dir) if do_cdn else set()
    discounted = 0
    flagged = 0
    for f in findings:
        # WAF/CDN confidence discount (deterministic; never on AI-CONFIRMED).
        if waf_hosts and not _is_confirmed(f):
            host = _host_of(f)
            if host and any(host == h or host.endswith("." + h) or h.endswith("." + host)
                            for h in waf_hosts):
                c = _conf(f)
                f["waf_fronted"] = True
                if c is not None:
                    newc = max(5, int(round(c * 0.6)))
                    if newc < c:
                        f["confidence"] = newc
                        f.setdefault("refine_notes", []).append(
                            "confidence reduced: host appears WAF/CDN-fronted (edge, not origin)")
                        discounted += 1

        # Corroboration flag for single-source, unconfirmed HIGH/CRITICAL web
        # findings — triage before reporting as fact. Non-destructive.
        if do_dedup and _web_finding(f):
            sev = str(f.get("severity", "")).upper()
            if (sev in ("HIGH", "CRITICAL")
                    and int(f.get("sources", 1)) < 2
                    and not _is_confirmed(f)):
                f["needs_corroboration"] = True
                flagged += 1

    # Re-count severities after dedup.
    counts = {s: 0 for s in SEV_ORDER}
    for f in findings:
        counts[str(f.get("severity", "INFO")).upper()] = counts.get(
            str(f.get("severity", "INFO")).upper(), 0) + 1
    counts["total"] = len(findings)

    data["findings"] = findings
    data["counts"] = counts
    data.setdefault("refinement", {})
    data["refinement"] = {
        "deduplicated": merged,
        "waf_discounted": discounted,
        "needs_corroboration": flagged,
        "before": n0,
        "after": len(findings),
    }
    _dump(fpath, data)

    # Best-effort: mirror discounted confidence into attack_surface.json by id.
    aspath = os.path.join(run_dir, "attack_surface.json")
    asj = _load(aspath)
    if asj:
        by_id = {f.get("id"): f for f in findings if f.get("id")}
        changed = False
        for node in (asj.get("findings") or []):
            fid = node.get("id")
            if fid in by_id:
                src = by_id[fid]
                for k in ("confidence", "waf_fronted", "needs_corroboration", "sources"):
                    if k in src:
                        node[k] = src[k]
                        changed = True
        if changed:
            try:
                _dump(aspath, asj)
            except Exception:
                pass

    print("[refine] %d -> %d findings (merged %d dup, discounted %d WAF/CDN, "
          "flagged %d for corroboration)."
          % (n0, len(findings), merged, discounted, flagged))
    return 0


if __name__ == "__main__":
    sys.exit(main())
