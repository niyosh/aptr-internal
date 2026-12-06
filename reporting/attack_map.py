#!/usr/bin/env python3
# ==========================================================================
# attack_map.py  -  Map APTR findings to MITRE ATT&CK and score composite risk.
#
# Enterprise vuln management and client reports expect two things a bare
# severity label does not give:
#   1. ATT&CK context  - which adversary technique a finding enables, grouped
#      into a kill-chain view (tactic -> techniques). Deterministic keyword
#      rules over each finding's category/title/tags — never the LLM.
#   2. Composite risk   - a 0..100 score blending exact CVSS (when a vector is
#      present) or the severity band, exploit availability (CISA KEV / ExploitDB,
#      as stamped by exploit_intel.py), and AI verification verdict/confidence.
#      "9.8 CRITICAL but false-positive behind a WAF" must not outrank "8.1 HIGH,
#      confirmed, KEV-listed" — risk does the reconciling that severity cannot.
#
# Reads <run>/attack_surface.json, annotates each finding with `attack` (a list
# of techniques) and `risk` ({score, band, basis}), and writes
# <run>/attack_map.json (kill-chain rollup + technique counts + top risks). With
# --apply it also stamps the annotations back onto the model's findings so the
# UI/reports pick them up. No network; recon-only (techniques are *enabled by*,
# not *executed from*, each detection).
#
# Usage: attack_map.py -i <run-dir> [--apply] [-o attack_map.json]
# ==========================================================================
import argparse
import importlib.util
import json
import os
import re
import sys

# Load the sibling cvss.py without needing a package install (mirrors how the
# other reporting modules stay standalone-runnable on Kali).
_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("cvss", os.path.join(_HERE, "cvss.py"))
cvss = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cvss)

# --- ATT&CK technique catalogue (Enterprise v14) --------------------------
# Each rule: (compiled pattern, tactic, technique_id, technique_name). The
# pattern is matched (case-insensitive) against a finding's
# category + " " + title + " " + tags haystack. Order matters: the first few
# specific rules win; broad web/recon fallbacks come last. Curated for an
# authorised recon engagement, so it leans on Reconnaissance / Discovery /
# Initial-Access / Credential-Access tactics.
def _r(pat):
    return re.compile(pat, re.I)


_RULES = [
    # ---- Credential exposure -------------------------------------------
    # Dotfile tokens (.env/.git) can't use \b — a dot is not a word char, so a
    # leading \b never matches " .env". Anchor on a non-name char or string start.
    (_r(r"(?:^|[^\w.])(?:\.env|\.git|\.aws/credentials|id_rsa)\b|\b(?:credential|secret|api[_-]?key|password|private key)\b"),
     "TA0006 Credential Access", "T1552.001", "Unsecured Credentials: Credentials In Files"),
    (_r(r"\b(default cred|weak password|admin:admin|guessable|reused password)\b"),
     "TA0001 Initial Access", "T1078", "Valid Accounts"),
    # ---- Injection / web exploitation ----------------------------------
    (_r(r"\b(sql[ -]?inj|sqli|error-based|union select|sqlmap)\b"),
     "TA0001 Initial Access", "T1190", "Exploit Public-Facing Application"),
    (_r(r"\b(xss|cross[ -]?site script|dalfox|reflected|stored script)\b"),
     "TA0001 Initial Access", "T1190", "Exploit Public-Facing Application"),
    (_r(r"\b(rce|remote code|command inj|cmdi|deserial|ssti|template inj|lfi|rfi|path travers|file inclusion)\b"),
     "TA0001 Initial Access", "T1190", "Exploit Public-Facing Application"),
    (_r(r"\b(ssrf|server-side request)\b"),
     "TA0001 Initial Access", "T1190", "Exploit Public-Facing Application"),
    (_r(r"\b(upload|unrestricted file|webshell)\b"),
     "TA0001 Initial Access", "T1190", "Exploit Public-Facing Application"),
    # ---- Known-vulnerable / outdated software --------------------------
    (_r(r"\b(CVE-\d{4}-\d+|outdated|end[- ]of[- ]life|eol|unpatched|vulnerable version|appliance cve)\b"),
     "TA0001 Initial Access", "T1190", "Exploit Public-Facing Application"),
    # ---- Cloud / takeover ----------------------------------------------
    (_r(r"\b(subdomain takeover|dangling|takeover)\b"),
     "TA0001 Initial Access", "T1584.001", "Compromise Infrastructure: Domains"),
    (_r(r"\b(s3 bucket|blob|gcs|public bucket|open storage|cloud storage)\b"),
     "TA0009 Collection", "T1530", "Data from Cloud Storage"),
    # ---- Transport / crypto --------------------------------------------
    (_r(r"\b(tls|ssl|cipher|heartbleed|weak protocol|self-signed|expired cert|sslv|poodle|beast)\b"),
     "TA0006 Credential Access", "T1557", "Adversary-in-the-Middle"),
    # ---- Info disclosure / exposure ------------------------------------
    (_r(r"\b(directory listing|dir listing|info(rmation)? disclosure|backup file|exposed panel|server-status|actuator|swagger|openapi|debug)\b"),
     "TA0043 Reconnaissance", "T1592", "Gather Victim Host Information"),
    (_r(r"\b(open port|service detect|banner|nmap|version detection)\b"),
     "TA0007 Discovery", "T1046", "Network Service Discovery"),
    # ---- SMB / AD -------------------------------------------------------
    (_r(r"\b(smb|null session|guest access|share|rid cycl)\b"),
     "TA0007 Discovery", "T1135", "Network Share Discovery"),
    (_r(r"\b(kerberos|ldap|active directory|domain controller|asrep|kerberoast|spn)\b"),
     "TA0007 Discovery", "T1087.002", "Account Discovery: Domain Account"),
    # ---- DNS / OSINT ---------------------------------------------------
    (_r(r"\b(dns|zone transfer|subdomain|axfr)\b"),
     "TA0043 Reconnaissance", "T1590.002", "Gather Victim Network Information: DNS"),
    (_r(r"\b(email|breach|leaked|osint|employee|linkedin)\b"),
     "TA0043 Reconnaissance", "T1589", "Gather Victim Identity Information"),
]

# Fallbacks by loose category when no keyword rule matches.
_CATEGORY_FALLBACK = {
    "zap-dast": ("TA0001 Initial Access", "T1190", "Exploit Public-Facing Application"),
    "web": ("TA0001 Initial Access", "T1190", "Exploit Public-Facing Application"),
    "nuclei": ("TA0001 Initial Access", "T1190", "Exploit Public-Facing Application"),
}
# Last-resort technique for anything an authorised scan surfaced.
_DEFAULT = ("TA0043 Reconnaissance", "T1595", "Active Scanning")


def _haystack(finding):
    bits = [str(finding.get("category") or ""), str(finding.get("title") or ""),
            str(finding.get("name") or "")]
    tags = finding.get("tags")
    if isinstance(tags, (list, tuple)):
        bits.append(" ".join(str(t) for t in tags))
    elif tags:
        bits.append(str(tags))
    for c in (finding.get("cves") or []):
        bits.append(str(c))
    if finding.get("cve"):
        bits.append(str(finding["cve"]))
    return " ".join(bits)


def map_finding(finding):
    """Return a de-duplicated list of ATT&CK techniques a finding enables.

    Each technique is {tactic, technique_id, technique_name}. Deterministic:
    keyword rules first, then a category fallback, then a recon default.
    """
    hay = _haystack(finding)
    out, seen = [], set()
    for pat, tactic, tid, tname in _RULES:
        if pat.search(hay):
            if tid not in seen:
                seen.add(tid)
                out.append({"tactic": tactic, "technique_id": tid,
                            "technique_name": tname})
    if not out:
        cat = str(finding.get("category") or "").lower()
        tactic, tid, tname = _CATEGORY_FALLBACK.get(cat, _DEFAULT)
        out.append({"tactic": tactic, "technique_id": tid, "technique_name": tname})
    return out


# --- Composite risk scoring ----------------------------------------------
# Verdict weight: a confirmed finding carries its full score; a false-positive
# is all but eliminated regardless of nominal severity.
_VERDICT_WEIGHT = {
    "CONFIRMED": 1.0, "LIKELY": 0.92, "NEEDS_REVIEW": 0.75,
    "FALSE_POSITIVE": 0.12,
}
_KEV_BOOST = 1.5   # additive, on the 0..10 scale, when an exploit is public


def _base10(finding):
    """0..10 base for a finding: exact CVSS vector if present, else severity."""
    for key in ("cvss_vector", "cvss", "cvss_v3", "cvss31"):
        v = finding.get(key)
        if isinstance(v, str) and "/" in v:
            try:
                return cvss.base_score(v), "cvss:%s" % _short_vec(v)
            except ValueError:
                pass
        if isinstance(v, (int, float)) and 0 <= v <= 10:
            return float(v), "cvss-score"
    sev = str(finding.get("severity") or "INFO").upper()
    return cvss.nominal_score(sev), "severity:%s" % sev


def _short_vec(v):
    return v.split("CVSS:")[-1][:40]


def risk_for(finding):
    """Composite risk for one finding -> {score:int 0..100, band, basis:str}."""
    base, basis = _base10(finding)
    factors = [basis]

    exploit = bool(finding.get("exploit_available") or finding.get("in_kev"))
    if exploit:
        base = min(10.0, base + _KEV_BOOST)
        factors.append("exploit-public")

    verdict = str(finding.get("verdict") or "").upper()
    weight = _VERDICT_WEIGHT.get(verdict, 0.85 if not verdict else 1.0)
    if verdict:
        factors.append("verdict:%s" % verdict.lower())

    conf = finding.get("confidence")
    conf_factor = 1.0
    if isinstance(conf, (int, float)) and 0 <= conf <= 100:
        conf_factor = 0.5 + 0.5 * (conf / 100.0)
        factors.append("confidence:%d" % int(conf))

    effective = base * weight * conf_factor
    score = max(0, min(100, int(round(effective * 10))))
    return {"score": score, "band": _risk_band(score), "basis": " · ".join(factors)}


def _risk_band(score):
    if score >= 90:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 15:
        return "LOW"
    return "INFO"


# --- Kill-chain rollup ----------------------------------------------------
def kill_chain(findings):
    """Aggregate mapped techniques into a tactic-ordered kill-chain view."""
    # Canonical ATT&CK tactic order for presentation.
    order = ["TA0043 Reconnaissance", "TA0042 Resource Development",
             "TA0001 Initial Access", "TA0002 Execution",
             "TA0003 Persistence", "TA0004 Privilege Escalation",
             "TA0005 Defense Evasion", "TA0006 Credential Access",
             "TA0007 Discovery", "TA0008 Lateral Movement",
             "TA0009 Collection", "TA0011 Command and Control",
             "TA0010 Exfiltration", "TA0040 Impact"]
    by_tactic = {}
    for f in findings:
        for tech in (f.get("attack") or map_finding(f)):
            t = by_tactic.setdefault(tech["tactic"], {})
            row = t.setdefault(tech["technique_id"],
                               {"technique_id": tech["technique_id"],
                                "technique_name": tech["technique_name"],
                                "count": 0})
            row["count"] += 1
    chain = []
    for tactic in order:
        if tactic in by_tactic:
            techs = sorted(by_tactic[tactic].values(),
                           key=lambda r: -r["count"])
            chain.append({"tactic": tactic,
                          "techniques": techs,
                          "count": sum(t["count"] for t in techs)})
    # Any non-canonical tactic (shouldn't happen) appended at the end.
    for tactic in by_tactic:
        if tactic not in order:
            techs = sorted(by_tactic[tactic].values(), key=lambda r: -r["count"])
            chain.append({"tactic": tactic, "techniques": techs,
                          "count": sum(t["count"] for t in techs)})
    return chain


def annotate(findings):
    """Stamp `attack` and `risk` onto each finding in place; return findings."""
    for f in findings:
        f["attack"] = map_finding(f)
        f["risk"] = risk_for(f)
    return findings


def build_summary(findings):
    """The attack_map.json payload: kill-chain, technique counts, top risks."""
    tech_counts = {}
    for f in findings:
        for tech in (f.get("attack") or []):
            key = tech["technique_id"]
            row = tech_counts.setdefault(
                key, {"technique_id": key,
                      "technique_name": tech["technique_name"],
                      "tactic": tech["tactic"], "count": 0})
            row["count"] += 1
    top = sorted(
        ({"title": f.get("title") or f.get("name") or "(untitled)",
          "severity": f.get("severity", "INFO"),
          "risk": f.get("risk", {}).get("score", 0),
          "band": f.get("risk", {}).get("band", "INFO"),
          "attack": [t["technique_id"] for t in (f.get("attack") or [])]}
         for f in findings),
        key=lambda r: -r["risk"])[:25]
    return {
        "schema": "aptr-attack-map/1.0",
        "finding_count": len(findings),
        "kill_chain": kill_chain(findings),
        "techniques": sorted(tech_counts.values(), key=lambda r: -r["count"]),
        "top_risks": top,
    }


def _load(run):
    p = os.path.join(run, "attack_surface.json")
    if not os.path.isfile(p):
        return None, p
    with open(p, encoding="utf-8", errors="replace") as fh:
        return json.load(fh), p


def main(argv=None):
    ap = argparse.ArgumentParser(description="Map findings to MITRE ATT&CK and score risk.")
    ap.add_argument("-i", "--input", required=True, help="run directory")
    ap.add_argument("-o", "--out", default=None, help="summary path (default <run>/attack_map.json)")
    ap.add_argument("--apply", action="store_true",
                    help="stamp attack/risk onto attack_surface.json findings")
    args = ap.parse_args(argv)

    model, model_path = _load(args.input)
    if model is None:
        print("attack_map: no attack_surface.json in %s (skip)" % args.input, file=sys.stderr)
        return 1
    findings = model.get("findings") or []
    annotate(findings)
    summary = build_summary(findings)

    out = args.out or os.path.join(args.input, "attack_map.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    if args.apply:
        model["findings"] = findings
        model["attack_map"] = {"techniques": summary["techniques"],
                               "kill_chain": summary["kill_chain"]}
        with open(model_path, "w", encoding="utf-8") as fh:
            json.dump(model, fh, indent=2)

    print("attack_map: %d findings, %d techniques, %d tactics -> %s%s" % (
        len(findings), len(summary["techniques"]), len(summary["kill_chain"]),
        os.path.relpath(out, args.input), " (applied)" if args.apply else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
