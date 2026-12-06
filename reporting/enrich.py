#!/usr/bin/env python3
# ==========================================================================
# enrich.py  -  Turn discovered CVE IDs into RISK-prioritised intelligence.
# Heuristic severity is not risk; enterprise vuln management prioritises on:
#   * CISA KEV  - is this CVE being EXPLOITED in the wild right now? (patch-now)
#   * EPSS      - probability it will be exploited in the next 30 days (0..1)
#
# Collects CVE IDs from the run's evidence, looks them up against LOCAL datasets
# (refresh out of band; see README `make data`), and writes cve_enrichment.json.
# Degrades gracefully to a plain CVE inventory when datasets are absent. No
# network activity here (fetching is a separate, explicit step).
#
# Usage: enrich.py -i <run-dir> [--kev data/cisa_kev.json] [--epss data/epss.csv]
# ==========================================================================
import argparse
import csv
import glob
import json
import os
import re
import sys

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

# Evidence files/globs likely to name CVEs (keep it bounded + relevant).
SOURCES = [
    "04-web/nuclei.txt", "04-web/nuclei_ai.txt", "07-vuln/nuclei_cve.txt",
    "07-vuln/nuclei_critical.txt", "07-vuln/appliance_cve.txt",
    "02-osint/internetdb.txt", "07-vuln/targeted/*.txt",
    "ai/*.json", "attack_surface.json",
]


def collect_cves(run):
    found = {}  # CVE -> set(source files)
    for pat in SOURCES:
        for f in glob.glob(os.path.join(run, pat)):
            if not os.path.isfile(f) or os.path.getsize(f) > 8_000_000:
                continue
            try:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
            except Exception:
                continue
            for m in CVE_RE.findall(txt):
                cve = m.upper()
                found.setdefault(cve, set()).add(os.path.relpath(f, run).replace(os.sep, "/"))
    return found


def load_kev(path):
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return {}
    out = {}
    for v in data.get("vulnerabilities", data if isinstance(data, list) else []):
        cid = (v.get("cveID") or v.get("cve") or "").upper()
        if cid:
            out[cid] = {
                "date_added": v.get("dateAdded", ""),
                "ransomware": v.get("knownRansomwareCampaignUse", "") in ("Known", "known", True),
                "name": v.get("vulnerabilityName", ""),
            }
    return out


def load_epss(path):
    if not path or not os.path.isfile(path):
        return {}
    out = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for row in csv.reader(fh):
                if not row or row[0].startswith("#") or row[0].lower() == "cve":
                    continue
                if len(row) >= 2:
                    cid = row[0].upper()
                    try:
                        epss = float(row[1])
                        pct = float(row[2]) if len(row) >= 3 else None
                        out[cid] = (epss, pct)
                    except ValueError:
                        continue
    except Exception:
        return {}
    return out


def main():
    ap = argparse.ArgumentParser(description="CVE risk enrichment (KEV/EPSS)")
    ap.add_argument("-i", "--run-dir", required=True)
    ap.add_argument("--kev", default=os.environ.get("KEV_FILE", "data/cisa_kev.json"))
    ap.add_argument("--epss", default=os.environ.get("EPSS_FILE", "data/epss.csv"))
    ap.add_argument("-o", "--out")
    args = ap.parse_args()
    run = args.run_dir

    cves = collect_cves(run)
    kev = load_kev(args.kev)
    epss = load_epss(args.epss)

    rows = []
    for cve in sorted(cves):
        k = kev.get(cve)
        e = epss.get(cve)
        rows.append({
            "cve": cve,
            "kev": bool(k),
            "kev_date_added": (k or {}).get("date_added", "") if k else "",
            "kev_ransomware": (k or {}).get("ransomware", False) if k else False,
            "epss": (e[0] if e else None),
            "epss_percentile": (e[1] if e else None),
            "sources": sorted(cves[cve]),
        })
    # Rank: KEV first, then by EPSS desc, then CVE.
    rows.sort(key=lambda r: (0 if r["kev"] else 1,
                             -(r["epss"] or 0), r["cve"]))

    kev_hits = [r["cve"] for r in rows if r["kev"]]
    high_epss = [r["cve"] for r in rows if (r["epss"] or 0) >= 0.5]
    data = {
        "schema": "aptr-cve-enrichment/1.0",
        "datasets": {
            "kev_loaded": bool(kev), "kev_entries": len(kev),
            "epss_loaded": bool(epss), "epss_entries": len(epss),
        },
        "summary": {
            "cves_found": len(rows),
            "kev_actively_exploited": len(kev_hits),
            "kev_ransomware": sum(1 for r in rows if r["kev_ransomware"]),
            "high_epss": len(high_epss),
        },
        "kev_cves": kev_hits,
        "cves": rows,
    }
    out = args.out or os.path.join(run, "cve_enrichment.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)

    s = data["summary"]
    ds = "" if (kev or epss) else " (no KEV/EPSS datasets — plain inventory; run `make data`)"
    print("enrich: %d CVE(s), %d KEV actively-exploited, %d high-EPSS%s -> %s"
          % (s["cves_found"], s["kev_actively_exploited"], s["high_epss"],
             ds, os.path.basename(out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
