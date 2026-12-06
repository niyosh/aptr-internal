#!/usr/bin/env python3
# ==========================================================================
# coverage.py  -  Methodology-integrity report: what actually ran vs. what was
# skipped and WHY. Turns silent capability gaps into an explicit signal so an
# operator never ships a report with invisible blind spots.
#
# Reads (all optional): coverage/tools.tsv (present/missing per tool, written by
# prep), coverage/notes.jsonl (explicit skip/degrade notes), the phase .done-NN /
# .tasks markers, and host/target line counts. Writes coverage.json + prints a
# summary. No network activity.
#
# Usage: coverage.py -i <run-dir> [--mode ext|int] [-o out.json]
# ==========================================================================
import argparse
import glob
import json
import os
import re
import sys

# Missing-tool -> (impact sentence, capability lost). Only the high-signal ones.
TOOL_IMPACT = {
    "nmap": ("no port/service scanning at all", "critical"),
    "masscan": ("slower full-range discovery (nmap -sS fallback)", "minor"),
    "nuclei": ("no web CVE/exposure/misconfig detection", "major"),
    "subfinder": ("fewer subdomains (passive enum degraded)", "moderate"),
    "amass": ("fewer subdomains (no amass source)", "minor"),
    "dnsx": ("slower/incomplete DNS resolution", "moderate"),
    "httpx": ("no HTTP fingerprint/liveness (ProjectDiscovery httpx)", "major"),
    "whatweb": ("weaker web tech fingerprinting", "minor"),
    "katana": ("no JS-aware crawl (fewer endpoints for nuclei)", "moderate"),
    "feroxbuster": ("no content discovery/dir-busting", "moderate"),
    "gowitness": ("no web screenshots", "minor"),
    "wpscan": ("no WordPress deep-scan", "minor"),
    "testssl.sh": ("TLS audit falls back to nmap ssl NSE", "minor"),
    "onesixtyone": ("no SNMP community sweep", "moderate"),
    "showmount": ("no NFS export enumeration", "moderate"),
    "enum4linux-ng": ("weaker SMB/host enumeration", "moderate"),
    "ldapsearch": ("no LDAP/anon-bind/AXFR enumeration", "major"),
    "kerbrute": ("no Kerberos user validation", "moderate"),
    "bloodhound-python": ("no BloodHound AD collection", "major"),
    "certipy": ("no ADCS (ESCx) enumeration", "major"),
    "GetUserSPNs.py": ("no Kerberoast/AS-REP collection", "major"),
    "noseyparker": ("no secret scanning of collected loot", "moderate"),
    "jq": ("AI layer + coverage notes disabled", "moderate"),
    "curl": ("passive OSINT APIs + exposure checks disabled", "major"),
    "python3": ("no HTML/JSON/SARIF reporting", "major"),
    "sudo": ("privileged SYN/UDP scans may fail if not root", "major"),
    "rdpscan": ("no BlueKeep check", "minor"),
    "snmpwalk": ("no SNMP info-disclosure walk", "minor"),
}

PHASES = ["01", "02", "03", "04", "05", "06", "07", "08", "09"]


def _count(path):
    if not os.path.isfile(path):
        return 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        return sum(1 for x in fh if x.strip())


def load_tools(run):
    present, miss_req, miss_opt = [], [], []
    tsv = os.path.join(run, "coverage", "tools.tsv")
    if not os.path.isfile(tsv):
        return present, miss_req, miss_opt, False
    for ln in open(tsv, encoding="utf-8", errors="replace"):
        parts = ln.rstrip("\n").split("\t")
        if len(parts) < 2:
            continue
        name, status = parts[0], parts[1]
        flag = parts[2] if len(parts) > 2 else "opt"
        if status == "present":
            present.append(name)
        elif flag == "req":
            miss_req.append(name)
        else:
            miss_opt.append(name)
    return present, miss_req, miss_opt, True


def phase_status(run):
    st = {}
    for p in PHASES:
        if os.path.isfile(os.path.join(run, ".done-%s" % p)):
            st[p] = "complete"
        elif glob.glob(os.path.join(run, ".tasks", "%s-*.done" % p)):
            st[p] = "partial"
        else:
            st[p] = "not-run"
    return st


def main():
    ap = argparse.ArgumentParser(description="Coverage / completeness report")
    ap.add_argument("-i", "--run-dir", required=True)
    ap.add_argument("--mode", default=os.environ.get("KIT_MODE", "external"))
    ap.add_argument("-o", "--out")
    args = ap.parse_args()
    run = args.run_dir
    scan = "03-portscan" if args.mode == "external" else "02-portscan"

    present, miss_req, miss_opt, had_tsv = load_tools(run)
    phases = phase_status(run)

    warnings = []
    degraded = []
    for t in miss_req + miss_opt:
        impact, sev = TOOL_IMPACT.get(t, ("capability reduced", "minor"))
        degraded.append({"tool": t, "impact": impact, "severity": sev,
                         "required": t in miss_req})
        if sev in ("critical", "major") or t in miss_req:
            warnings.append("%s missing — %s" % (t, impact))

    # Scan ratios (best-effort from line counts).
    live = _count(os.path.join(run, "live_hosts.txt"))
    scanned = _count(os.path.join(run, scan, "host_ports.txt"))
    web_targets = _count(os.path.join(run, "web_urls.txt"))
    web_live = _count(os.path.join(run, "04-web", "live_urls.txt"))
    ratios = {
        "live_hosts": live,
        "hosts_with_open_ports": scanned,
        "web_targets": web_targets,
        "web_live": web_live,
    }
    if live and scanned == 0 and phases.get(scan[:2]) != "not-run":
        warnings.append("port scan produced 0 open-port hosts from %d live — "
                        "check privileges/rate-limits/reachability." % live)

    # Notes (explicit skip/degrade records).
    notes = []
    nf = os.path.join(run, "coverage", "notes.jsonl")
    if os.path.isfile(nf):
        for ln in open(nf, encoding="utf-8", errors="replace"):
            ln = ln.strip()
            if ln:
                try:
                    notes.append(json.loads(ln))
                except Exception:
                    pass

    # Coverage score: required tools (40) + optional (20) + phases complete (40).
    def _pct(ok, total):
        return 100.0 if total == 0 else 100.0 * ok / total
    req_total = len(present) + len(miss_req)  # rough; req flagged in tsv
    n_req_present = sum(1 for t in present)  # present includes opt; approximate
    # Better: score from explicit buckets.
    tool_total = len(present) + len(miss_req) + len(miss_opt)
    tool_ok = len(present)
    phases_done = sum(1 for v in phases.values() if v == "complete")
    phases_run = sum(1 for v in phases.values() if v != "not-run")
    score = round(
        0.35 * _pct(tool_ok, tool_total or 1)
        + 0.15 * (0 if miss_req else 100)
        + 0.50 * _pct(phases_done, len(PHASES)), 1)

    data = {
        "schema": "aptr-coverage/1.0",
        "mode": args.mode,
        "engagement": "recon-only",
        "coverage_score": score,
        "tools": {
            "present": sorted(present),
            "missing_required": sorted(miss_req),
            "missing_optional": sorted(miss_opt),
            "snapshot_taken": had_tsv,
        },
        "degraded_capabilities": degraded,
        "phases": phases,
        "phases_complete": phases_done,
        "phases_run": phases_run,
        "scan_ratios": ratios,
        "notes": notes,
        "warnings": warnings,
    }
    out = args.out or os.path.join(run, "coverage.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)

    print("coverage: score %.0f%% | %d/%d phases complete | tools %d present, "
          "%d req-missing, %d opt-missing | %d warning(s) -> %s"
          % (score, phases_done, len(PHASES), len(present), len(miss_req),
             len(miss_opt), len(warnings), os.path.basename(out)))
    if not had_tsv:
        print("coverage: NOTE - no tools.tsv (run phase 01 to snapshot tooling).",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
