#!/usr/bin/env python3
# ==========================================================================
# findings.py  -  Turn the consolidated Markdown report (REPORT.md) into
#                 machine-readable, enterprise-integratable artefacts:
#
#   findings.json    - stable JSON register (asset summary + prioritised risks)
#                      for SIEM / ticketing / custom tooling.
#   findings.sarif   - SARIF 2.1.0, ingestable by GitHub code-scanning,
#                      DefectDojo, Azure DevOps, and most DAST/SAST dashboards.
#   dashboard.html   - one self-contained, shareable page (no external assets):
#                      severity rollup, asset summary, and the findings table,
#                      with links to the other reports in the run directory.
#
# It reads ONLY files already produced by phase 08 (REPORT.md) plus the run
# directory listing — it performs no network activity and never re-scans.
# Recon-only: every row is an observation/detection, not an exploited result.
#
# Usage:
#   findings.py -i <run-dir> [--mode internal|external]
#               [--json out.json] [--sarif out.sarif] [--html out.html]
#
# Exit status: 0 on success, 1 if REPORT.md is missing/unparseable (the caller
# treats a non-zero exit as "skip, keep the Markdown report").
# ==========================================================================
import argparse
import datetime as _dt
import html
import json
import os
import re
import sys

SCHEMA_ID = "aptr-findings/1.0"
TOOL_NAME = "APTR"
TOOL_URI = "https://github.com/"  # informational; repo URL if published
TOOL_VERSION = "1.0"

# Severity -> SARIF level + GitHub numeric "security-severity" (CVSS-like).
SEV_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
             "LOW": "note", "INFO": "note"}
SEV_SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.0",
             "LOW": "3.0", "INFO": "1.0"}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEV_COLOR = {"CRITICAL": "#c00000", "HIGH": "#ed7d31", "MEDIUM": "#f0ad00",
             "LOW": "#70ad47", "INFO": "#5b9bd5"}
KNOWN_SEV = set(SEV_ORDER)

# AI-verification verdicts (set by verify_apply.py; absent before verification).
VERDICT_COLOR = {"CONFIRMED": "#2e7d32", "LIKELY": "#2e5d9e",
                 "NEEDS_REVIEW": "#b45309", "FALSE_POSITIVE": "#6b7280"}
VERDICT_LABEL = {"CONFIRMED": "confirmed", "LIKELY": "likely",
                 "NEEDS_REVIEW": "review", "FALSE_POSITIVE": "false-pos"}

# Match a phase directory token in an evidence path, e.g. 07-vuln, 03-smb-ad.
_PHASE_RE = re.compile(r"(\d{2}-[a-z][a-z0-9-]*)")


def _norm_sev(s):
    s = re.sub(r"[*`_\s]", "", str(s or "")).upper()
    return s if s in KNOWN_SEV else "INFO"


def _strip_md(text):
    """Reduce inline Markdown (bold/inline-code) to plain text."""
    text = str(text or "").strip()
    text = text.replace("**", "")
    text = text.replace("`", "")
    return text.strip()


def _slug(text):
    s = re.sub(r"[^a-z0-9]+", "-", _strip_md(text).lower()).strip("-")
    return s[:80] or "finding"


def _read_report(run_dir):
    for name in ("REPORT.md",):
        p = os.path.join(run_dir, name)
        if os.path.isfile(p):
            with open(p, encoding="utf-8", errors="replace") as fh:
                return fh.read(), p
    return None, None


def _read_json(run_dir, name):
    p = os.path.join(run_dir, name)
    if os.path.isfile(p):
        try:
            with open(p, encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            pass
    return {}


def _read_manifest(run_dir):
    """Load run_metadata.json (written by phase 01) if present; else {}."""
    return _read_json(run_dir, "run_metadata.json")


def _table_rows(lines, start_idx):
    """Yield split cell-lists for the contiguous Markdown table beginning at or
    after start_idx (the first line that starts with '|'). Separator rows
    (---|:--) are skipped."""
    i = start_idx
    n = len(lines)
    # advance to first table line
    while i < n and not lines[i].lstrip().startswith("|"):
        i += 1
    while i < n and lines[i].lstrip().startswith("|"):
        raw = lines[i].strip()
        i += 1
        inner = raw.strip("|")
        cells = [c.strip() for c in inner.split("|")]
        if all(re.fullmatch(r"[:\- ]*", c) for c in cells):
            continue  # separator row
        yield cells


def _find_section(lines, title_substr):
    for idx, ln in enumerate(lines):
        if ln.startswith("##") and title_substr.lower() in ln.lower():
            return idx
    return None


def parse_report(text):
    lines = text.splitlines()
    meta = {"title": "", "generated": "", "scope_entries": None}

    # Header: first '# ' line is the title.
    for ln in lines:
        if ln.startswith("# "):
            meta["title"] = ln[2:].strip()
            break
    for ln in lines[:15]:
        m = re.search(r"\*\*Generated:\*\*\s*(.+)", ln)
        if m:
            meta["generated"] = m.group(1).strip()
        m = re.search(r"\((\d+)\s+entries\)", ln)
        if m and meta["scope_entries"] is None:
            meta["scope_entries"] = int(m.group(1))

    # Asset summary: "## Asset Summary" -> | Metric | Count |
    asset = {}
    ai = _find_section(lines, "Asset Summary")
    if ai is not None:
        for cells in _table_rows(lines, ai + 1):
            if len(cells) >= 2 and cells[0].lower() != "metric":
                key = _strip_md(cells[0])
                val = re.sub(r"[^\d]", "", cells[1])
                if key and val != "":
                    asset[key] = int(val)

    # Top risks: "## Executive Summary — Top Risks" -> | ID | Severity | Finding | Evidence |
    findings = []
    ri = _find_section(lines, "Top Risks")
    if ri is None:
        ri = _find_section(lines, "Top-Risks")
    if ri is not None:
        for cells in _table_rows(lines, ri + 1):
            if len(cells) < 4:
                continue
            rid, sev, title, ev = cells[0], cells[1], cells[2], cells[3]
            if rid.lower() in ("id", "") or rid.strip("—- ") == "":
                continue  # header or the "no risks" placeholder row
            ev_path = _strip_md(ev)
            phase = ""
            m = _PHASE_RE.search(ev_path)
            if m:
                phase = m.group(1)
            findings.append({
                "id": _strip_md(rid),
                "severity": _norm_sev(sev),
                "title": _strip_md(title),
                "evidence": ev_path,
                "phase": phase,
            })
    return meta, asset, findings


def build_json(meta, asset, findings, mode, run_dir, manifest):
    counts = {s: 0 for s in SEV_ORDER}
    for f in findings:
        counts[f["severity"]] += 1
    counts["total"] = len(findings)
    return {
        "schema": SCHEMA_ID,
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
        "generated": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "mode": mode,
        "engagement": "recon-only",
        "report_title": meta.get("title", ""),
        "report_generated": meta.get("generated", ""),
        "run_dir": os.path.abspath(run_dir),
        "scope_entries": meta.get("scope_entries"),
        "run_metadata": manifest or None,
        "asset_summary": asset,
        "counts": counts,
        "findings": sorted(
            findings, key=lambda f: SEV_ORDER.get(f["severity"], 4)),
        "disclaimer": ("Severity is a triage heuristic, not a CVSS score. "
                       "All items are recon observations/detections; nothing "
                       "was exploited. Validate before reporting."),
    }


def _rel_uri(path, run_dir):
    """Best-effort run-dir-relative URI for SARIF artifact locations."""
    p = _strip_md(path).rstrip("/")
    if not p or p in ("—", "-"):
        return None
    try:
        ap = os.path.abspath(p)
        rd = os.path.abspath(run_dir)
        if ap.startswith(rd + os.sep):
            return os.path.relpath(ap, rd).replace(os.sep, "/")
    except Exception:
        pass
    return p.replace(os.sep, "/")


def build_sarif(meta, findings, mode, run_dir):
    rules = {}
    results = []
    for f in findings:
        sev = f["severity"]
        rid = "APTR-" + _slug(f["title"])
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": _slug(f["title"]).replace("-", ""),
                "shortDescription": {"text": f["title"][:120] or rid},
                "defaultConfiguration": {"level": SEV_LEVEL[sev]},
                "properties": {
                    "security-severity": SEV_SCORE[sev],
                    "tags": ["recon", "aptr", mode, sev.lower()],
                },
            }
        loc = {"message": {"text": f["title"]}}
        uri = _rel_uri(f["evidence"], run_dir)
        result = {
            "ruleId": rid,
            "level": SEV_LEVEL[sev],
            "message": {"text": "[%s] %s (evidence: %s)"
                        % (sev, f["title"], f["evidence"] or "n/a")},
            "properties": {"severity": sev, "phase": f["phase"],
                           "recon_only": True},
        }
        if uri:
            result["locations"] = [{
                "physicalLocation": {"artifactLocation": {"uri": uri}}}]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME,
                "informationUri": TOOL_URI,
                "version": TOOL_VERSION,
                "rules": list(rules.values()),
            }},
            "properties": {"mode": mode, "engagement": "recon-only",
                           "report_title": meta.get("title", "")},
            "results": results,
        }],
    }


# ---- Self-contained HTML dashboard ---------------------------------------
_HTML_CSS = """
:root{--bg:#f6f8fa;--card:#fff;--ink:#1c2833;--mut:#5a6b7b;--line:#e3e8ee;--accent:#2e5d9e}
@media(prefers-color-scheme:dark){:root{--bg:#0f151b;--card:#18212b;--ink:#e6edf3;--mut:#93a1af;--line:#26313d;--accent:#5b9bd5}}
*{box-sizing:border-box}
body{margin:0;font:15px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--ink)}
.wrap{max-width:1100px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:22px;margin:0 0 4px}
.sub{color:var(--mut);font-size:13px;margin-bottom:22px}
.sub code{background:var(--line);padding:1px 5px;border-radius:4px}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:0 0 26px}
.sev{flex:1 1 120px;min-width:120px;border-radius:10px;padding:12px 14px;color:#fff}
.sev .n{font-size:26px;font-weight:700;line-height:1}
.sev .l{font-size:12px;opacity:.95;letter-spacing:.04em}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:22px;align-items:start}
@media(max-width:720px){.grid{grid-template-columns:1fr}}
.panel{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.panel h2{font-size:15px;margin:0 0 12px;letter-spacing:.02em}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
.asset td:last-child{text-align:right;font-variant-numeric:tabular-nums;font-weight:600}
.pill{display:inline-block;padding:1px 8px;border-radius:20px;color:#fff;font-size:11px;font-weight:700}
.ev{color:var(--mut);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;word-break:break-all}
.links{margin:26px 0 0;font-size:13px}
.links a{color:var(--accent);text-decoration:none;margin-right:14px}
.foot{margin-top:30px;color:var(--mut);font-size:12px;border-top:1px solid var(--line);padding-top:14px}
.none{color:var(--mut);font-style:italic}
.vpill{display:inline-block;padding:1px 7px;border-radius:20px;color:#fff;font-size:10px;font-weight:700;letter-spacing:.02em}
.cf{font-size:12px;color:var(--mut);font-variant-numeric:tabular-nums}
tr.fp{opacity:.5}
.verif{margin:0 0 22px;padding:12px 16px;border-radius:10px;border:1px solid var(--line);background:var(--card);font-size:13px}
.verif b{font-size:14px}.verif .warn{color:#b45309}
@media(prefers-color-scheme:dark){.verif .warn{color:#f0ad4e}}
.cov{margin:0 0 22px;padding:12px 16px;border-radius:10px;border:1px solid var(--line);background:var(--card);font-size:13px}
.cov b{font-size:15px}
.cov .warn{color:#b45309}
.cov.bad{border-color:#c0392b}
@media(prefers-color-scheme:dark){.cov .warn{color:#f0ad4e}}
"""


def _esc(s):
    return html.escape(str(s or ""))


def _conf_cell(f):
    """Verdict pill + confidence % for a finding, or an em-dash if unverified."""
    v = f.get("verdict")
    if not v:
        return '<span class="none">—</span>'
    c = f.get("confidence")
    color = VERDICT_COLOR.get(v, "#6b7280")
    label = VERDICT_LABEL.get(v, str(v).lower())
    pct = ("%d%%" % c) if isinstance(c, int) else ""
    return ('<span class="vpill" style="background:%s" title="%s">%s</span> '
            '<span class="cf">%s</span>'
            % (color, _esc(f.get("verify_rationale", "")), label, pct))


def build_html(data, meta, run_dir):
    counts = data.get("counts") or {s: 0 for s in SEV_ORDER}
    counts.setdefault("total", len(data.get("findings", [])))
    findings = data.get("findings", [])
    asset = data.get("asset_summary", {})
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

    cards = "".join(
        '<div class="sev" style="background:%s"><div class="n">%d</div>'
        '<div class="l">%s</div></div>' % (SEV_COLOR[s], counts.get(s, 0), s)
        for s in order)

    if asset:
        arows = "".join("<tr><td>%s</td><td>%s</td></tr>"
                        % (_esc(k), _esc(v)) for k, v in asset.items())
        asset_html = '<table class="asset"><tbody>%s</tbody></table>' % arows
    else:
        asset_html = '<p class="none">No asset summary parsed.</p>'

    verified = any(f.get("verdict") for f in findings)
    if findings:
        frows = ""
        for f in findings:
            sev = f["severity"]
            pill = ('<span class="pill" style="background:%s">%s</span>'
                    % (SEV_COLOR[sev], sev))
            ev = ('<span class="ev">%s</span>' % _esc(f["evidence"])
                  if f["evidence"] else "")
            cls = ' class="fp"' if f.get("verdict") == "FALSE_POSITIVE" else ""
            conf = ("<td>%s</td>" % _conf_cell(f)) if verified else ""
            frows += ("<tr%s><td>%s</td><td>%s</td>%s<td>%s<br>%s</td></tr>"
                      % (cls, _esc(f["id"]), pill, conf, _esc(f["title"]), ev))
        conf_th = "<th>Confidence</th>" if verified else ""
        find_html = ("<table><thead><tr><th>ID</th><th>Severity</th>%s"
                     "<th>Finding</th></tr></thead><tbody>%s</tbody></table>"
                     % (conf_th, frows))
    else:
        find_html = ('<p class="none">No high-level risks auto-detected — '
                     "review the full evidence in REPORT.md.</p>")

    # REPORT.md is our input (always present) and findings.json/.sarif are our
    # own outputs (always written by this run) — link them unconditionally. The
    # scan HTML reports are optional, so probe for them.
    links = ['<a href="REPORT.md">REPORT.md</a>']
    for label, fn in (("Infrastructure (nmap)", "nmap_report.html"),
                      ("Web vulns (nuclei)", "web_report.html")):
        if os.path.isfile(os.path.join(run_dir, fn)):
            links.append('<a href="%s">%s</a>' % (fn, _esc(label)))
    links.append('<a href="findings.json">findings.json</a>')
    links.append('<a href="findings.sarif">findings.sarif</a>')
    if os.path.isfile(os.path.join(run_dir, "attack_surface.json")):
        links.append('<a href="attack_surface.json">attack_surface.json</a>')
    if os.path.isfile(os.path.join(run_dir, "coverage.json")):
        links.append('<a href="coverage.json">coverage.json</a>')
    if os.path.isfile(os.path.join(run_dir, "cve_enrichment.json")):
        links.append('<a href="cve_enrichment.json">cve_enrichment.json</a>')
    if os.path.isfile(os.path.join(run_dir, "exploit_intel.json")):
        links.append('<a href="exploit_intel.json">exploit_intel.json</a>')
    if os.path.isfile(os.path.join(run_dir, "diff.json")):
        links.append('<a href="diff.json">diff.json</a>')
    links_html = '<div class="links">%s</div>' % "".join(links)

    title = _esc(meta.get("title") or "Recon Findings")
    gen = _esc(data.get("generated", ""))
    rd = _esc(data.get("run_dir", ""))
    scope = data.get("scope_entries")
    scope_html = (" · scope: <code>%s</code> entries" % scope
                  if scope is not None else "")
    mani = data.get("run_metadata") or {}
    mani_bits = []
    if mani.get("kit_version"):
        mani_bits.append("kit <code>%s</code>" % _esc(mani["kit_version"]))
    if mani.get("operator"):
        mani_bits.append("operator <code>%s</code>" % _esc(mani["operator"]))
    if mani.get("started"):
        mani_bits.append("started %s" % _esc(mani["started"]))
    mani_html = ("<br>" + " · ".join(mani_bits)) if mani_bits else ""

    # KEV banner — CVEs being actively exploited in the wild = patch-now signal.
    enr = _read_json(run_dir, "cve_enrichment.json")
    kev_html = ""
    if enr:
        summ = enr.get("summary", {}) or {}
        n_kev = summ.get("kev_actively_exploited", 0)
        n_ransom = summ.get("kev_ransomware", 0)
        if n_kev:
            kevs = ", ".join((enr.get("kev_cves") or [])[:12])
            extra = (" · %d linked to ransomware" % n_ransom) if n_ransom else ""
            kev_html = ('<div class="cov bad"><b>⚠ %d CVE(s) actively exploited '
                        'in the wild (CISA KEV)%s</b><br><span class="ev">%s</span>'
                        '<br>Prioritise these for immediate patching.</div>'
                        % (n_kev, extra, _esc(kevs)))

    # Diff banner — what changed since the previous run (if a baseline existed).
    dif = _read_json(run_dir, "diff.json")
    diff_html = ""
    if dif:
        ds = dif.get("summary", {}) or {}
        if any(ds.get(k) for k in ("new_findings", "fixed_findings", "new_kev")):
            diff_html = ('<div class="cov"><b>Since last run:</b> '
                         '<span class="warn">%d new</span> · %d fixed · '
                         '%d new exposure(s) · %d new host(s)%s</div>'
                         % (ds.get("new_findings", 0), ds.get("fixed_findings", 0),
                            ds.get("new_exposures", 0), ds.get("new_hosts", 0),
                            (' · <span class="warn">%d NEW actively-exploited CVE</span>'
                             % ds["new_kev"]) if ds.get("new_kev") else ""))

    # Coverage banner — surface completeness score + capability gaps up top.
    cov = _read_json(run_dir, "coverage.json")
    cov_html = ""
    if cov:
        score = cov.get("coverage_score")
        miss = (cov.get("tools") or {}).get("missing_required", [])
        warns = cov.get("warnings", []) or []
        cls = "cov bad" if (miss or (isinstance(score, (int, float)) and score < 60)) else "cov"
        parts = ['<b>Coverage %s%%</b> · %s/9 phases complete'
                 % (("%.0f" % score) if score is not None else "?",
                    cov.get("phases_complete", "?"))]
        if miss:
            parts.append('<span class="warn">missing required tools: %s</span>'
                         % _esc(", ".join(miss)))
        if warns:
            parts.append("<br>" + "<br>".join(
                '<span class="warn">⚠ %s</span>' % _esc(w) for w in warns[:8]))
        cov_html = '<div class="%s">%s</div>' % (cls, " · ".join(parts[:2]) +
                                                 ("".join(parts[2:])))

    # Verification banner — AI QA over the findings (confirmed / likely / FP).
    ver = data.get("verification") or {}
    verif_html = ""
    if ver.get("reviewed"):
        verif_html = ('<div class="verif"><b>AI verification:</b> %d reviewed · '
                      '%d confirmed · %d likely · %d need review · '
                      '<span class="warn">%d flagged false-positive</span>%s</div>'
                      % (ver.get("reviewed", 0), ver.get("confirmed", 0),
                         ver.get("likely", 0), ver.get("needs_review", 0),
                         ver.get("false_positive", 0),
                         ("<br>" + _esc(ver["summary"])) if ver.get("summary") else ""))

    return """<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title><style>%s</style></head><body><div class="wrap">
<h1>%s</h1>
<div class="sub">%s findings · generated %s%s<br>run: <code>%s</code>%s</div>
%s
%s
%s
%s
<div class="cards">%s</div>
<div class="grid">
  <div class="panel"><h2>Top Risks (prioritised)</h2>%s</div>
  <div class="panel"><h2>Asset Summary</h2>%s</div>
</div>
%s
<div class="foot">Severity is a triage heuristic, not a CVSS score. Recon-only
engagement: every item is an observation or non-exploitative detection — validate
within your rules of engagement before any follow-up action.</div>
</div></body></html>""" % (
        title, _HTML_CSS, title,
        counts["total"], gen, scope_html, rd, mani_html,
        kev_html, diff_html, cov_html, verif_html, cards, find_html, asset_html, links_html)


def main():
    ap = argparse.ArgumentParser(description="Structured findings exporter")
    ap.add_argument("-i", "--run-dir", required=True, help="run directory")
    ap.add_argument("--mode", default=os.environ.get("KIT_MODE", "internal"))
    ap.add_argument("--json", help="findings.json output path")
    ap.add_argument("--sarif", help="findings.sarif output path")
    ap.add_argument("--html", help="dashboard.html output path")
    args = ap.parse_args()

    run_dir = args.run_dir
    text, src = _read_report(run_dir)
    if text is None:
        print("findings: REPORT.md not found under %s" % run_dir,
              file=sys.stderr)
        return 1

    meta, asset, findings = parse_report(text)
    manifest = _read_manifest(run_dir)

    data = build_json(meta, asset, findings, args.mode, run_dir, manifest)
    sarif = build_sarif(meta, findings, args.mode, run_dir)
    page = build_html(data, meta, run_dir)

    out_json = args.json or os.path.join(run_dir, "findings.json")
    out_sarif = args.sarif or os.path.join(run_dir, "findings.sarif")
    out_html = args.html or os.path.join(run_dir, "dashboard.html")

    with open(out_json, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    with open(out_sarif, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2, ensure_ascii=False)
    with open(out_html, "w", encoding="utf-8") as fh:
        fh.write(page)

    c = data["counts"]
    print("findings: %d findings (C:%d H:%d M:%d L:%d I:%d) -> %s, %s, %s"
          % (c["total"], c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"],
             c["INFO"], os.path.basename(out_json),
             os.path.basename(out_sarif), os.path.basename(out_html)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
