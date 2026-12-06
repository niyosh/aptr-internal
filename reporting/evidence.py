#!/usr/bin/env python3
# ==========================================================================
# evidence.py  -  Attach real evidence + reachability to each finding.
#
# For every finding in findings.json, pull the actual proof out of the file it
# points at (the specific matching lines, not the whole file), save it to
# evidence/<id>.txt, and inline a bounded snippet on the finding. Also flag
# whether the finding sits behind a WAF/CDN (wafw00f) — a reachability signal
# that a "finding" may be an edge block-page rather than the origin.
#
# Runs BEFORE the AI verification stage so the model judges the real evidence
# (and the WAF context) instead of a bare title — which is what actually cuts
# false positives. Purely offline; enriches findings.json + attack_surface.json.
#
#   python3 evidence.py -i <run-dir>
# ==========================================================================
import argparse
import json
import os
import re
import sys

SNIPPET_CHARS = 1200          # inline snippet cap per finding
FILE_SCAN_CHARS = 200_000     # never read more than this from an evidence file
_HOST_RE = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})", re.I)


def _load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def _dump(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)


def _keywords(finding):
    """Salient tokens from a finding's title/evidence to grep its proof lines."""
    words = re.findall(r"[A-Za-z0-9._/-]{4,}", str(finding.get("title", "")))
    # hosts/CVEs are the most selective — prefer them
    cves = re.findall(r"CVE-\d{4}-\d+", str(finding.get("title", "")), re.I)
    hosts = _HOST_RE.findall(str(finding.get("title", "")))
    picks = cves + hosts + [w for w in words if len(w) >= 5]
    seen, out = set(), []
    for p in picks:
        pl = p.lower()
        if pl not in seen:
            seen.add(pl)
            out.append(p)
    return out[:6]


def extract_snippet(run, rel):
    """Read the evidence file (bounded) and return its text, or ''."""
    if not rel:
        return ""
    path = os.path.join(run, rel)
    if not os.path.isfile(path):
        return ""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(FILE_SCAN_CHARS)
    except Exception:
        return ""


def relevant_lines(text, keywords, limit=40):
    """Lines matching any keyword (case-insensitive); fall back to the head."""
    if not text:
        return ""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if keywords:
        pat = re.compile("|".join(re.escape(k) for k in keywords), re.I)
        hits = [ln for ln in lines if pat.search(ln)]
        if hits:
            lines = hits
    out = "\n".join(lines[:limit])
    return out[:SNIPPET_CHARS]


def waf_hosts(run):
    """Set of hosts wafw00f reported as WAF/CDN-fronted (lower-cased)."""
    path = os.path.join(run, "04-web", "waf.txt")
    hosts, any_waf = set(), False
    if not os.path.isfile(path):
        return hosts, False
    with open(path, encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            if re.search(r"is behind|seems to be behind|detected", ln, re.I):
                any_waf = True
                for h in _HOST_RE.findall(ln):
                    hosts.add(h.lower())
    return hosts, any_waf


def enrich(findings, run, wafset, any_waf):
    os.makedirs(os.path.join(run, "evidence"), exist_ok=True)
    n_ev = n_waf = 0
    for f in findings:
        kws = _keywords(f)
        text = extract_snippet(run, f.get("evidence"))
        snip = relevant_lines(text, kws)
        if snip:
            f["evidence_snippet"] = snip
            n_ev += 1
            fid = re.sub(r"[^A-Za-z0-9_-]", "_", str(f.get("id", "f")))[:40] or "f"
            try:
                with open(os.path.join(run, "evidence", "%s.txt" % fid),
                          "w", encoding="utf-8") as fh:
                    fh.write(snip + "\n")
            except Exception:
                pass
        # reachability: is this finding's host WAF/CDN-fronted?
        is_web = str(f.get("phase", "")).startswith("04") or "web" in str(f.get("phase", ""))
        title_hosts = {h.lower() for h in _HOST_RE.findall(str(f.get("title", "")))}
        fronted = bool(title_hosts & wafset) or (is_web and any_waf and not wafset)
        if fronted:
            f["waf_fronted"] = True
            f["reachability"] = "behind-waf"
            n_waf += 1
        else:
            f.setdefault("reachability", "direct")
    return n_ev, n_waf


def main():
    ap = argparse.ArgumentParser(description="Attach evidence snippets + reachability to findings.")
    ap.add_argument("-i", "--run-dir", required=True)
    args = ap.parse_args()
    run = args.run_dir

    wafset, any_waf = waf_hosts(run)

    total_ev = total_waf = 0
    for name in ("findings.json", "attack_surface.json"):
        p = os.path.join(run, name)
        data = _load(p)
        if not data:
            continue
        for key in ("findings", "ai_findings"):
            if isinstance(data.get(key), list):
                ev, waf = enrich(data[key], run, wafset, any_waf)
                total_ev = max(total_ev, ev)
                total_waf = max(total_waf, waf)
        data["reachability_summary"] = {
            "waf_detected": any_waf, "waf_fronted_findings": total_waf}
        _dump(p, data)

    print("evidence: attached %d snippet(s), flagged %d finding(s) behind WAF/CDN "
          "-> evidence/, findings.json, attack_surface.json" % (total_ev, total_waf))
    return 0


if __name__ == "__main__":
    sys.exit(main())
