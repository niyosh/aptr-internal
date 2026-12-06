#!/usr/bin/env python3
# ==========================================================================
# compliance.py  -  Map findings to the control frameworks clients report against.
#
# A severity label answers "how bad?"; a compliance mapping answers "which control
# did this break?" — the framing an auditor, a client CISO, or a PCI assessor
# actually reads. Deterministic rules over each finding's ATT&CK technique
# (from attack_map.py) plus category/title keywords — never the LLM.
#
# Frameworks:
#   * OWASP Top 10 (2021)  - the lingua franca of web risk.
#   * PCI DSS 4.0          - the requirement a card-data environment must meet.
# The engagement methodology reference (NIST SP 800-115) is recorded once at the
# report level, not per finding (it describes the testing process, not a control).
#
# Reads <run>/attack_surface.json, stamps `compliance` onto each finding, and
# writes <run>/compliance.json (per-framework coverage matrix). With --apply it
# writes the stamped findings back. No network.
#
# Usage: compliance.py -i <run-dir> [--apply] [-o compliance.json]
# ==========================================================================
import argparse
import importlib.util
import json
import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("attack_map",
                                               os.path.join(_HERE, "attack_map.py"))
attack_map = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(attack_map)

# --- Framework catalogues -------------------------------------------------
OWASP_2021 = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery (SSRF)",
}
PCI_DSS_40 = {
    "1": "Install and maintain network security controls",
    "2": "Apply secure configurations to all system components",
    "4": "Protect cardholder data with strong cryptography during transmission",
    "6": "Develop and maintain secure systems and software",
    "8": "Identify users and authenticate access",
    "11": "Test security of systems and networks regularly",
}

METHODOLOGY = "NIST SP 800-115 (Technical Guide to Information Security Testing)"

# Keyword refinements (checked before the technique fallback) -> (owasp, pci).
_KEYWORD_MAP = [
    (r"\bssrf|server-side request\b", "A10", "6"),
    (r"\bsql|sqli|injection|xss|command inj|cmdi|ssti|lfi|rfi|deserial\b", "A03", "6"),
    (r"\bupload|webshell|integrity|unsigned|supply chain\b", "A08", "6"),
    (r"\btls|ssl|cipher|cert|crypto|heartbleed|plaintext\b", "A02", "4"),
    # Auth failures before generic "credential" so "default credentials" -> A07,
    # not the A05 exposed-secret rule (which also contains "credential").
    (r"\bdefault cred|weak password|no auth|anonymous|guest|null session|reused password\b", "A07", "8"),
    (r"\.env|\.git|\bsecret|api[_-]?key|credential|password in|exposed key\b", "A05", "2"),
    (r"\bs3 bucket|public bucket|open storage|blob|idor|access control|directory listing\b", "A01", "6"),
    (r"\boutdated|end[- ]of[- ]life|eol|unpatched|vulnerable version|CVE-\d\b", "A06", "6"),
    (r"\bmisconfig|debug|server-status|actuator|swagger|info(rmation)? disclosure\b", "A05", "2"),
    (r"\bopen port|service|banner|dns|subdomain|osint\b", "A05", "11"),
]

# ATT&CK technique -> (owasp, pci) fallback when no keyword matched.
_TECH_MAP = {
    "T1190": ("A03", "6"),
    "T1552.001": ("A05", "2"),
    "T1078": ("A07", "8"),
    "T1557": ("A02", "4"),
    "T1584.001": ("A05", "6"),
    "T1530": ("A01", "6"),
    "T1592": ("A05", "2"),
    "T1046": ("A05", "11"),
    "T1135": ("A01", "2"),
    "T1087.002": ("A07", "8"),
    "T1590.002": ("A05", "11"),
    "T1589": ("A05", "11"),
    "T1595": ("A05", "11"),
}
_DEFAULT = ("A05", "2")


def _haystack(f):
    bits = [str(f.get("category") or ""), str(f.get("title") or ""),
            str(f.get("name") or "")]
    for c in (f.get("cves") or []):
        bits.append(str(c))
    if f.get("cve"):
        bits.append(str(f["cve"]))
    return " ".join(bits)


def map_finding(finding):
    """Return {owasp:{id,name}, pci:{id,name}} for one finding."""
    hay = _haystack(finding)
    owasp = pci = None
    for pat, o, p in _KEYWORD_MAP:
        if re.search(pat, hay, re.I):
            owasp, pci = o, p
            break
    if owasp is None:
        # Fall back to the finding's primary ATT&CK technique.
        techs = finding.get("attack") or attack_map.map_finding(finding)
        tid = techs[0]["technique_id"] if techs else None
        owasp, pci = _TECH_MAP.get(tid, _DEFAULT)
    return {
        "owasp": {"id": owasp, "name": OWASP_2021.get(owasp, "")},
        "pci": {"id": pci, "name": PCI_DSS_40.get(pci, "")},
    }


def annotate(findings):
    for f in findings:
        f["compliance"] = map_finding(f)
    return findings


def build_matrix(findings):
    """Per-framework coverage: which controls have at least one finding."""
    owasp_hits, pci_hits = {}, {}
    for i, f in enumerate(findings):
        c = f.get("compliance") or map_finding(f)
        fid = f.get("id") or f.get("title") or ("finding-%d" % i)
        owasp_hits.setdefault(c["owasp"]["id"], []).append(fid)
        pci_hits.setdefault(c["pci"]["id"], []).append(fid)
    return {
        "schema": "aptr-compliance/1.0",
        "methodology": METHODOLOGY,
        "finding_count": len(findings),
        "owasp_2021": [
            {"id": k, "name": v, "findings": owasp_hits.get(k, []),
             "count": len(owasp_hits.get(k, []))}
            for k, v in OWASP_2021.items()
        ],
        "pci_dss_40": [
            {"id": k, "name": v, "findings": pci_hits.get(k, []),
             "count": len(pci_hits.get(k, []))}
            for k, v in PCI_DSS_40.items()
        ],
    }


def _load(run):
    p = os.path.join(run, "attack_surface.json")
    if not os.path.isfile(p):
        return None, p
    with open(p, encoding="utf-8", errors="replace") as fh:
        return json.load(fh), p


def main(argv=None):
    ap = argparse.ArgumentParser(description="Map findings to OWASP Top 10 + PCI DSS.")
    ap.add_argument("-i", "--input", required=True)
    ap.add_argument("-o", "--out", default=None)
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args(argv)

    model, model_path = _load(args.input)
    if model is None:
        print("compliance: no attack_surface.json in %s (skip)" % args.input,
              file=sys.stderr)
        return 1
    findings = model.get("findings") or []
    annotate(findings)
    matrix = build_matrix(findings)

    out = args.out or os.path.join(args.input, "compliance.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(matrix, fh, indent=2)

    if args.apply:
        model["findings"] = findings
        model["compliance"] = matrix
        with open(model_path, "w", encoding="utf-8") as fh:
            json.dump(model, fh, indent=2)

    owasp_cov = sum(1 for r in matrix["owasp_2021"] if r["count"])
    print("compliance: %d findings -> OWASP %d/10 categories, PCI mapped -> %s%s" % (
        len(findings), owasp_cov, os.path.relpath(out, args.input),
        " (applied)" if args.apply else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
