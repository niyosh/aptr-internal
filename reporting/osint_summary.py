#!/usr/bin/env python3
# ==========================================================================
# osint_summary.py  -  Distil the external OSINT phase (02) evidence into one
# machine-readable JSON: footprint sizes, scope-hygiene outcome (bogon/wildcard
# drops, CDN split), and per-domain email-authentication posture.
#
# Reads ONLY files already written by x02-osint.sh under <run>/02-osint (plus
# <run>/resolved_hosts.txt). No network activity. Writes osint_summary.json.
#
# Usage: osint_summary.py -i <run-dir> [-o out.json]
# ==========================================================================
import argparse
import json
import os
import re
import sys


def _lines(path):
    if not path or not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as fh:
        return [ln.rstrip("\n") for ln in fh if ln.strip()]


def _count(path):
    return len(_lines(path))


def parse_email(path):
    """email_security.txt -> per-domain posture dict."""
    out = {}
    cur = None
    for ln in _lines(path):
        m = re.match(r"^=====\s*(.+?)\s*=====$", ln)
        if m:
            cur = m.group(1).strip().lower()
            out[cur] = {"spf": False, "dmarc": False, "dmarc_weak": False,
                        "dkim_selectors": 0, "mta_sts": False,
                        "tls_rpt": False, "dnssec": False}
            continue
        if cur is None:
            continue
        rec = out[cur]
        if ln.startswith("SPF:"):
            rec["spf"] = "MISSING" not in ln
        elif ln.startswith("DMARC:"):
            if "v=DMARC1" in ln:
                rec["dmarc"] = True
            if "MISSING" in ln or "p=none" in ln or "weak" in ln:
                rec["dmarc_weak"] = True
        elif ln.startswith("DKIM ("):
            rec["dkim_selectors"] += 1
        elif ln.startswith("MTA-STS:"):
            rec["mta_sts"] = "absent" not in ln.lower()
        elif ln.startswith("TLS-RPT:"):
            rec["tls_rpt"] = "present" in ln.lower()
        elif ln.startswith("DNSSEC:"):
            # value is "signed …" or "unsigned" — match the word, not a substring
            # ("unsigned" contains "signed").
            rec["dnssec"] = ln.split(":", 1)[1].strip().lower().startswith("signed")
    return out


def parse_cdn(path):
    """cdn_hosts.txt (ip<TAB>provider) -> list + provider tally."""
    hosts, tally = [], {}
    for ln in _lines(path):
        parts = ln.split("\t")
        ip = parts[0].strip()
        prov = parts[1].strip() if len(parts) > 1 else "unknown"
        if ip:
            hosts.append({"ip": ip, "provider": prov})
            tally[prov] = tally.get(prov, 0) + 1
    return hosts, tally


def _bracket(field, ln):
    """Pull the CSV inside `field=[...]` from an internetdb.txt line."""
    m = re.search(re.escape(field) + r"=\[([^\]]*)\]", ln)
    if not m:
        return []
    return [x for x in (t.strip() for t in m.group(1).split(",")) if x]


def parse_internetdb(path):
    """internetdb.txt -> per-host intel; highlights hosts with known CVEs."""
    hosts, cve_hosts = [], []
    for ln in _lines(path):
        ip = ln.split(" ", 1)[0].strip()
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
            continue
        rec = {"ip": ip, "ports": _bracket("ports", ln),
               "vulns": _bracket("vulns", ln), "tags": _bracket("tags", ln)}
        hosts.append(rec)
        if rec["vulns"]:
            cve_hosts.append({"ip": ip, "cves": rec["vulns"]})
    return hosts, cve_hosts


def main():
    ap = argparse.ArgumentParser(description="External OSINT summary exporter")
    ap.add_argument("-i", "--run-dir", required=True, help="run directory")
    ap.add_argument("-o", "--out", help="output JSON path")
    args = ap.parse_args()

    run = args.run_dir
    o = os.path.join(run, "02-osint")
    if not os.path.isdir(o):
        print("osint_summary: %s not found" % o, file=sys.stderr)
        return 1

    email = parse_email(os.path.join(o, "email_security.txt"))
    cdn_hosts, cdn_tally = parse_cdn(os.path.join(o, "cdn_hosts.txt"))
    idb_hosts, idb_cve = parse_internetdb(os.path.join(o, "internetdb.txt"))
    # Domains with a spoofing-relevant weakness (no SPF, or missing/weak DMARC).
    weak = sorted(d for d, r in email.items()
                  if (not r["spf"]) or (not r["dmarc"]) or r["dmarc_weak"])

    data = {
        "schema": "aptr-osint-summary/1.0",
        "engagement": "recon-only",
        "footprint": {
            "domains": _count(os.path.join(run, "domain_targets.txt")),
            "subdomains": _count(os.path.join(o, "subdomains.txt")),
            "resolved_public_ips": _count(os.path.join(run, "resolved_hosts.txt")),
            "scannable_ips": _count(os.path.join(o, "resolved.txt")),
            "wayback_urls": _count(os.path.join(o, "wayback_urls.txt")),
            "internetdb_hosts": len(idb_hosts),
            "saas_signals": _count(os.path.join(o, "saas_fingerprint.txt")),
        },
        "scope_hygiene": {
            "cdn_waf_ips": len(cdn_hosts),
            "cdn_providers": cdn_tally,
            "dropped_bogon": _count(os.path.join(o, "dropped_bogon.txt")),
            "dropped_wildcard": _count(os.path.join(o, "dropped_wildcard.txt")),
            "wildcard_domains": _lines(os.path.join(o, "wildcard_domains.txt")),
        },
        "cdn_hosts": cdn_hosts,
        "internetdb_cve_hosts": idb_cve,
        "email_authentication": email,
        "email_weak_domains": weak,
    }

    out = args.out or os.path.join(o, "osint_summary.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)

    fp = data["footprint"]; sh = data["scope_hygiene"]
    print("osint_summary: %d domains, %d subdomains, %d public IPs "
          "(%d scannable, %d CDN, %d bogon+%d wildcard dropped), "
          "%d wayback URLs, %d InternetDB hosts (%d with known CVEs) -> %s"
          % (fp["domains"], fp["subdomains"], fp["resolved_public_ips"],
             fp["scannable_ips"], sh["cdn_waf_ips"], sh["dropped_bogon"],
             sh["dropped_wildcard"], fp["wayback_urls"], fp["internetdb_hosts"],
             len(data["internetdb_cve_hosts"]), os.path.basename(out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
