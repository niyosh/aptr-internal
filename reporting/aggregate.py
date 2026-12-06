#!/usr/bin/env python3
# ==========================================================================
# aggregate.py  -  Fuse every phase's structured output into ONE canonical
# attack-surface model: <run>/attack_surface.json. This is the single source
# of truth a senior operator (or another tool, or the dashboard) reads to see
# the whole engagement: hosts -> services/roles/exposures/CVEs, the AI findings
# across phases, the AI-planned detections, and their results.
#
# Reads only files already produced in the run dir; no network activity. Robust
# to missing inputs (any subset of phases may have run).
#
# Usage: aggregate.py -i <run-dir> [--mode ext|int] [-o out.json]
# ==========================================================================
import argparse
import glob
import json
import os
import re
import sys


def _load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def _lines(path):
    if not path or not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as fh:
        return [x.rstrip("\n") for x in fh if x.strip()]


def _count(path):
    return len(_lines(path))


# ---- Cross-phase finding rules (mirror the report heuristics, structured). --
# Each rule fires when its file/glob exists & non-empty (and, if given, `match`
# is found or `min_lines` reached). Ported from 08/x08 risk() so the unified
# model carries findings from EVERY phase, not just port-scan/OSINT.
RULES = {
    "internal": [
        ("07-vuln/smb_vuln_summary.txt", "ms17-010|VULNERABLE", None, "CRITICAL", "smb", "MS17-010 / SMB EternalBlue indicated"),
        ("07-vuln/nxc_vuln_summary.txt", "zerologon|VULNERABLE", None, "CRITICAL", "ad", "Zerologon / netexec vuln-module hit"),
        ("07-vuln/smbghost.txt", "VULNERABLE|cve-2020-0796", None, "CRITICAL", "smb", "SMBGhost (CVE-2020-0796) indicated"),
        ("07-vuln/bluekeep.txt", "VULNERABLE", None, "CRITICAL", "rdp", "BlueKeep (CVE-2019-0708) candidate"),
        ("07-vuln/nuclei_critical.txt", None, None, "CRITICAL", "web", "High-impact web CVE (Log4Shell/ProxyShell/etc.)"),
        ("06-ad-recon/adcs_summary.txt", None, None, "CRITICAL", "adcs", "ADCS vulnerable certificate template (ESCx)"),
        ("03-smb-ad/gpp_creds.txt", None, None, "HIGH", "credentials", "GPP cpassword credentials recovered from SYSVOL"),
        ("03-smb-ad/axfr_*.txt", None, None, "HIGH", "dns", "DNS zone transfer (AXFR) allowed"),
        ("03-smb-ad/ldap_anon_*.txt", None, None, "HIGH", "ldap", "Anonymous LDAP bind allowed"),
        ("03-smb-ad/nfs_exports.txt", None, None, "HIGH", "nfs", "NFS exports reachable"),
        ("06-ad-recon/kerberoast_hashes.txt", None, 1, "HIGH", "ad", "Kerberoastable accounts (crack offline)"),
        ("06-ad-recon/asrep_hashes.txt", None, 1, "HIGH", "ad", "AS-REP roastable accounts (crack offline)"),
        ("06-ad-recon/timeroast_hashes.txt", None, 1, "HIGH", "ad", "Timeroastable computer accounts (crack offline)"),
        ("06-ad-recon/ldap/desc_creds.txt", None, None, "HIGH", "credentials", "Passwords in AD user description / attributes"),
        ("05-db/db_nse.nmap", "empty.password|No password was|Login Success", None, "HIGH", "database", "Database with empty/weak password"),
        ("04-web/exposures.txt", None, None, "HIGH", "web", "Exposed sensitive web paths (.git/.env/backups)"),
        ("secrets_report.txt", None, None, "HIGH", "secrets", "Secrets detected in collected loot (noseyparker)"),
        ("07-vuln/snmp_hits.txt", r"\[", None, "MEDIUM", "snmp", "SNMP default community string"),
        ("07-vuln/snmp_walk.txt", None, None, "MEDIUM", "snmp", "SNMP information disclosure (walked)"),
    ],
    "external": [
        ("07-vuln/appliance_cve.txt", None, None, "CRITICAL", "appliance", "Edge/VPN appliance with known CVE indicated"),
        ("07-vuln/nuclei_cve.txt", None, None, "CRITICAL", "web", "High/critical web CVE (nuclei)"),
        ("06-takeover/takeover.txt", "vulnerable|takeover|is taken|can be", None, "CRITICAL", "takeover", "Subdomain takeover candidate"),
        ("06-takeover/buckets.txt", "PUBLIC-LISTABLE", None, "CRITICAL", "cloud", "Publicly listable cloud storage bucket"),
        ("05-exposure/databases.txt", "empty.password|no password|Login Success", None, "CRITICAL", "database", "Internet-exposed database with empty/no password"),
        ("risky_services.txt", "CRITICAL", None, "CRITICAL", "exposure", "Critical internet-exposed service (Docker/K8s/etcd)"),
        ("risky_services.txt", "RDP|SMB|DB |VNC|Telnet|WinRM|rsync", None, "HIGH", "exposure", "Risky management/datastore service exposed to Internet"),
        ("05-exposure/appliances.txt", None, None, "HIGH", "appliance", "Internet-facing edge/VPN appliance"),
        ("04-web/exposures.txt", None, None, "HIGH", "web", "Exposed sensitive web paths (.git/.env/backups)"),
        ("06-takeover/exposed_git.txt", None, None, "HIGH", "secrets", "Exposed source repository / secret file"),
        ("07-vuln/smtp.txt", "open relay|relay.*allowed", None, "HIGH", "smtp", "SMTP open relay"),
        ("secrets_report.txt", None, None, "HIGH", "secrets", "Secrets detected in collected loot (noseyparker)"),
        ("02-osint/internetdb.txt", r"vulns=\[CVE", None, "HIGH", "web", "Known CVEs on exposed hosts (Shodan InternetDB)"),
        ("07-vuln/tls_audit.txt", "SSLv2|SSLv3|TLSv1\\.0|RC4|EXPORT|NULL|self-signed|expired", None, "MEDIUM", "tls", "Weak TLS configuration / certificate issues"),
        ("05-exposure/snmp.txt", r"\[", None, "MEDIUM", "snmp", "SNMP default community string exposed"),
        ("05-exposure/panels.txt", None, None, "MEDIUM", "web", "Internet-facing admin/login panels"),
        ("06-takeover/dangling_cnames.txt", None, None, "MEDIUM", "dns", "Dangling CNAMEs to third-party services"),
        ("02-osint/email_security.txt", "MISSING", None, "MEDIUM", "email", "Weak/missing SPF or DMARC (spoofing risk)"),
    ],
}

# Curated per-phase evidence artefacts to index (present + line count).
EVIDENCE = {
    "internal": [
        "02-portscan/host_ports.txt", "03-smb-ad/users.txt", "03-smb-ad/gpp_creds.txt",
        "04-web/nuclei.txt", "04-web/exposures.txt", "05-db/db_nse.nmap",
        "06-ad-recon/kerberoast_hashes.txt", "06-ad-recon/asrep_hashes.txt",
        "06-ad-recon/adcs_summary.txt", "07-vuln/smb_vuln_summary.txt",
        "07-vuln/nuclei_critical.txt", "secrets_report.txt",
    ],
    "external": [
        "02-osint/subdomains.txt", "02-osint/internetdb.txt", "resolved_hosts.txt",
        "risky_services.txt", "03-portscan/host_ports.txt", "04-web/nuclei.txt",
        "04-web/exposures.txt", "05-exposure/databases.txt", "05-exposure/appliances.txt",
        "06-takeover/takeover.txt", "06-takeover/buckets.txt", "07-vuln/nuclei_cve.txt",
        "07-vuln/appliance_cve.txt", "07-vuln/tls_audit.txt", "secrets_report.txt",
    ],
}


# A line that must NEVER count as a vulnerability hit:
#   * a negative result ("does NOT appear vulnerable", "[-] ...")
#   * a tool command echo / header (nmap's "# Nmap ... --script ...", "$ cmd")
#     — these repeat the CVE id / script name / output PATH, which naively
#     matched rules like smb-vuln-cve-2020-0796 and produced phantom findings
#   * a tool error ("did not match a category", NSE loader noise)
_NEGATIVE = re.compile(
    r"not\s+(?:appear|be|seem)|does\s*n[o']?t|n[o']t\s+vulnerable|\[-\]"
    r"|isn't|not vulnerable|no\b[^.]*vuln"
    r"|^\s*#\s*nmap|--script|-o[NAGX]\b|did not match|nse_main\.lua|^\s*\$\s",
    re.I)


def _rule_fires(run, path, match, min_lines):
    if "*" in path:
        files = [f for f in glob.glob(os.path.join(run, path)) if os.path.getsize(f) > 0]
    else:
        fp = os.path.join(run, path)
        files = [fp] if (os.path.isfile(fp) and os.path.getsize(fp) > 0) else []
    if not files:
        return None
    total = sum(_count(f) for f in files)
    if match:
        hit = False
        for f in files:
            try:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        # Line-based, and skip NEGATIVE results — a whole-file
                        # search matched "VULNERABLE" inside "does NOT appear
                        # vulnerable", producing false Zerologon/SMBGhost hits.
                        if re.search(match, line, re.I) and not _NEGATIVE.search(line):
                            hit = True
                            break
            except Exception:
                pass
            if hit:
                break
        if not hit:
            return None
    if min_lines and total < min_lines:
        return None
    return files, total


def extract_findings(run, mode):
    out = []
    for path, match, min_lines, sev, cat, title in RULES.get(mode, []):
        res = _rule_fires(run, path, match, min_lines)
        if not res:
            continue
        files, total = res
        m = re.search(r"(\d{2}-[a-z][a-z0-9-]*)", path)
        out.append({
            "severity": sev, "category": cat, "title": title,
            "evidence": os.path.relpath(files[0], run).replace(os.sep, "/"),
            "phase": m.group(1) if m else "", "count": total,
        })
    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    out.sort(key=lambda f: rank.get(f["severity"], 4))
    return out


_ZAP_SEV = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def parse_zap(run):
    """OWASP ZAP JSON alerts (04-web/zap/*.json) -> findings, deduped by name.
    So DAST results land in the dashboard/model alongside the rule-based
    findings (and then flow through AI verification like everything else)."""
    zdir = os.path.join(run, "04-web", "zap")
    if not os.path.isdir(zdir):
        return []
    out = {}
    for fn in sorted(os.listdir(zdir)):
        if not fn.endswith(".json"):
            continue
        data = _load(os.path.join(zdir, fn))
        if not data:
            continue
        sites = data.get("site") or []
        if isinstance(sites, dict):
            sites = [sites]
        rel = "04-web/zap/" + fn
        for site in sites:
            for a in (site.get("alerts") or []):
                name = str(a.get("name") or a.get("alert") or "").strip()
                if not name:
                    continue
                sev = _ZAP_SEV.get(str(a.get("riskcode", "")))
                if not sev:
                    rd = str(a.get("riskdesc") or "").upper()
                    sev = next((s for s in ("HIGH", "MEDIUM", "LOW", "INFO")
                                if rd.startswith(s)), "INFO")
                try:
                    cnt = int(a.get("count") or len(a.get("instances") or []) or 1)
                except Exception:
                    cnt = 1
                cur = out.get(name.lower())
                if cur:
                    cur["count"] += cnt
                    if _SEV_RANK.get(sev, 4) < _SEV_RANK.get(cur["severity"], 4):
                        cur["severity"] = sev
                else:
                    out[name.lower()] = {
                        "severity": sev, "category": "zap-dast",
                        # No "ZAP:" prefix — the tool name is metadata, not part
                        # of the vulnerability's name.
                        "title": name, "source": "zap", "evidence": rel,
                        "phase": "04-web", "count": cnt}
    return list(out.values())


# nuclei severity tag -> our vocabulary.
_NUCLEI_SEV = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
               "low": "LOW", "info": "INFO", "unknown": "INFO"}
_NUCLEI_FILES = ["04-web/nuclei.txt", "04-web/nuclei_ai.txt",
                 "07-vuln/nuclei_cve.txt", "07-vuln/nuclei_critical.txt",
                 "07-vuln/appliance_cve.txt"]
# e.g. "[CVE-2020-1938] [tcp] [critical] 172.19.0.2:8009"
_NUCLEI_RE = re.compile(r"\[([^\]]+)\]\s*\[[^\]]*\]\s*\[(critical|high|medium|low|info|unknown)\]\s*(\S+)", re.I)


def parse_nuclei(run):
    """nuclei text output -> findings, so every template hit is documented
    (previously only a whole-file 'critical' rule surfaced these)."""
    out = {}
    for rel in _NUCLEI_FILES:
        p = os.path.join(run, rel)
        if not (os.path.isfile(p) and os.path.getsize(p) > 0):
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    m = _NUCLEI_RE.search(line)
                    if not m:
                        continue
                    tmpl, sev, target = m.group(1), m.group(2).lower(), m.group(3)
                    key = tmpl.lower()
                    sv = _NUCLEI_SEV.get(sev, "INFO")
                    if key in out:
                        out[key]["count"] += 1
                    else:
                        out[key] = {
                            "severity": sv, "category": "nuclei",
                            "title": "%s (%s)" % (tmpl, target),
                            "source": "nuclei", "evidence": rel,
                            "phase": _phase_of(rel), "count": 1,
                            "cves": ([tmpl.upper()] if tmpl.upper().startswith("CVE-") else []),
                        }
        except OSError:
            pass
    return list(out.values())


# Severity for a risky open service, by its label (classic pentest weightings).
def _risky_severity(existing):
    return existing if existing in _SEV_RANK else "MEDIUM"


def risky_findings(hosts):
    """Turn each host's risky open service into a finding, and every remaining
    open port into an INFO 'exposure' finding — so 'lots of open ports' is
    actually documented rather than only living in the host model."""
    out = []
    for hv in hosts.values():
        ip = hv.get("ip")
        risky_ports = set()
        for ex in (hv.get("risky") or []):
            port = ex.get("port")
            risky_ports.add(port)
            out.append({
                "severity": _risky_severity(ex.get("severity")),
                "category": "exposure",
                "title": "%s exposed on %s:%s" % (ex.get("label") or "Risky service",
                                                  ip, port),
                "source": "portscan", "evidence": "02-portscan/host_ports.txt",
                "phase": "02-portscan", "count": 1, "host": ip, "port": port,
            })
        for p in (hv.get("ports") or []):
            port = p.get("port")
            if port in risky_ports:
                continue
            svc = p.get("service") or p.get("name") or ""
            out.append({
                "severity": "INFO", "category": "exposure",
                "title": "Open port %s/tcp%s on %s" % (
                    port, (" (%s)" % svc if svc else ""), ip),
                "source": "portscan", "evidence": "02-portscan/host_ports.txt",
                "phase": "02-portscan", "count": 1, "host": ip, "port": port,
            })
    return out


def ai_vuln_findings(run):
    """Merge the AI-authored vulnerabilities (ai/xlsx-report.json) into the main
    findings list so the dashboard shows the same rich set as the Excel."""
    out = []
    d = _load(os.path.join(run, "ai", "xlsx-report.json")) or {}
    for v in (d.get("vulnerabilities") or []):
        name = str(v.get("name") or v.get("title") or "").strip()
        if not name:
            continue
        cves = []
        cve = str(v.get("cve_ref") or "").strip()
        if cve.upper().startswith("CVE-"):
            cves = [cve.upper()]
        out.append({
            "severity": str(v.get("severity") or "INFO").upper(),
            "category": v.get("category") or "ai",
            "title": name, "source": "ai",
            "rationale": v.get("description") or v.get("rationale") or "",
            "evidence": "ai/xlsx-report.json", "phase": "ai", "count": 1,
            "cves": cves,
        })
    return out


def _phase_of(rel):
    m = re.search(r"(\d{2}-[a-z][a-z0-9-]*)", rel)
    return m.group(1) if m else "root"


def ai_usage(run):
    """Summarise LLM spend for this run from ai/usage.jsonl so it can be shown
    on the dashboard / run page (calls, tokens, est cost, provider, per phase)."""
    p = os.path.join(run, "ai", "usage.jsonl")
    if not os.path.isfile(p):
        return None
    calls = cache_hits = inp = outp = 0
    cost = 0.0
    providers, models, by_phase = set(), set(), {}
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                calls += 1
                cache_hits += 1 if r.get("cached") else 0
                inp += int(r.get("input_tokens") or 0)
                outp += int(r.get("output_tokens") or 0)
                cost += float(r.get("est_cost_usd") or 0)
                if r.get("provider"):
                    providers.add(r["provider"])
                if r.get("model"):
                    models.add(r["model"])
                name = r.get("name") or "?"
                ph = by_phase.setdefault(name, {"calls": 0, "input": 0,
                                                "output": 0, "cost": 0.0})
                ph["calls"] += 1
                ph["input"] += int(r.get("input_tokens") or 0)
                ph["output"] += int(r.get("output_tokens") or 0)
                ph["cost"] += float(r.get("est_cost_usd") or 0)
    except OSError:
        return None
    if not calls:
        return None
    return {
        "calls": calls, "cache_hits": cache_hits,
        "input_tokens": inp, "output_tokens": outp,
        "total_tokens": inp + outp,
        "est_cost_usd": round(cost, 4),
        "providers": sorted(providers), "models": sorted(models),
        "by_phase": [{"phase": k, **v} for k, v in
                     sorted(by_phase.items(), key=lambda kv: -kv[1]["cost"])],
    }


def _norm_title(t):
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9 ]", "", str(t or "").lower())).strip()


def merge_findings(*groups):
    """Union all finding sources, de-duplicated by (host, normalised title),
    keeping the highest severity and richest record. INFO/LOW are preserved."""
    merged = {}
    for group in groups:
        for f in group:
            key = (f.get("host") or "", _norm_title(f.get("title")))
            cur = merged.get(key)
            if not cur:
                merged[key] = dict(f)
                continue
            cur["count"] = cur.get("count", 1) + f.get("count", 1)
            if _SEV_RANK.get(f.get("severity"), 4) < _SEV_RANK.get(cur.get("severity"), 4):
                cur["severity"] = f["severity"]
            # keep any extra intel the duplicate carries
            for k in ("rationale", "cves", "cve"):
                if f.get(k) and not cur.get(k):
                    cur[k] = f[k]
    return list(merged.values())


def index_evidence(run, mode):
    idx = []
    for rel in EVIDENCE.get(mode, []):
        n = _count(os.path.join(run, rel))
        if n:
            m = re.search(r"(\d{2}-[a-z][a-z0-9-]*)", rel)
            idx.append({"phase": m.group(1) if m else "root",
                        "artifact": rel, "lines": n})
    return idx


def main():
    ap = argparse.ArgumentParser(description="Unified attack-surface model")
    ap.add_argument("-i", "--run-dir", required=True)
    ap.add_argument("--mode", default=os.environ.get("KIT_MODE", "external"))
    ap.add_argument("-o", "--out")
    args = ap.parse_args()

    run = args.run_dir
    scan_dir = os.path.join(run, "03-portscan" if args.mode == "external"
                            else "02-portscan")
    portscan = _load(os.path.join(scan_dir, "portscan_summary.json")) or {}
    osint = _load(os.path.join(run, "02-osint", "osint_summary.json")) or {}
    meta = _load(os.path.join(run, "run_metadata.json")) or {}
    coverage = _load(os.path.join(run, "coverage.json")) or {}
    enrich = _load(os.path.join(run, "cve_enrichment.json")) or {}
    kev_set = set(enrich.get("kev_cves", []) or [])

    # ---- Host model: start from the port-scan inventory, then enrich. -------
    hosts = {}
    for h in portscan.get("hosts", []):
        ip = h.get("ip")
        if not ip:
            continue
        hosts.setdefault(ip, {"ip": ip, "ports": [], "roles": [], "risky": [],
                              "cves": [], "cdn": False})
        hosts[ip]["ports"] = h.get("ports", [])
    # roles
    for role, ips in (portscan.get("roles", {}) or {}).items():
        for ip in ips:
            hosts.setdefault(ip, {"ip": ip, "ports": [], "roles": [],
                                  "risky": [], "cves": [], "cdn": False})
            if role not in hosts[ip]["roles"]:
                hosts[ip]["roles"].append(role)
    # risky exposures
    for ex in portscan.get("risky_exposures", []):
        ip = ex.get("ip")
        if ip in hosts:
            hosts[ip]["risky"].append(
                {"port": ex.get("port"), "label": ex.get("label"),
                 "severity": ex.get("severity")})
    # CDN flag (external)
    for c in (osint.get("cdn_hosts", []) or []):
        ip = c.get("ip")
        if ip in hosts:
            hosts[ip]["cdn"] = True
    # InternetDB CVEs
    for ch in (osint.get("internetdb_cve_hosts", []) or []):
        ip = ch.get("ip")
        if ip in hosts:
            hosts[ip]["cves"] = ch.get("cves", [])
    # Flag hosts carrying a KEV (actively-exploited) CVE.
    if kev_set:
        for hv in hosts.values():
            hv["kev_cves"] = sorted(set(hv.get("cves", [])) & kev_set)

    # ---- AI findings aggregated across phases (ai/NN-*.json). ---------------
    ai_findings = []
    for jp in sorted(glob.glob(os.path.join(run, "ai", "*.json"))):
        base = os.path.basename(jp)
        if base in ("exec-summary.json", "xlsx-report.json", "detections.json"):
            continue
        j = _load(jp) or {}
        for kf in j.get("key_findings", []) or []:
            ai_findings.append({
                "phase": base.replace(".json", ""),
                "severity": kf.get("severity", "INFO"),
                "title": kf.get("title", ""),
                "rationale": kf.get("rationale", ""),
                "evidence": kf.get("evidence", ""),
            })
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    ai_findings.sort(key=lambda f: sev_rank.get(f["severity"], 4))

    # ---- AI-planned detections + their results. ----------------------------
    plan = _load(os.path.join(run, "ai", "detections.json")) or {}
    detections = [{"id": j.get("id"), "type": j.get("type"),
                   "priority": j.get("priority"), "reason": j.get("reason")}
                  for j in plan.get("jobs", [])]
    detection_results = []
    for tp in sorted(glob.glob(os.path.join(run, "*-vuln", "targeted", "*.txt"))):
        detection_results.append({"id": os.path.basename(tp)[:-4],
                                   "hits": _count(tp)})

    flat_services = [{"ip": ip, **p} for ip, hv in hosts.items()
                     for p in hv["ports"]]

    # Comprehensive findings: rule-based + ZAP + nuclei + risky open ports + the
    # AI-authored vulnerabilities, unified into ONE list (deduped, INFO/LOW kept)
    # so the dashboard and the Excel show the same full picture.
    findings = merge_findings(
        extract_findings(run, args.mode),
        parse_zap(run),
        parse_nuclei(run),
        risky_findings(hosts),
        ai_vuln_findings(run),
    )
    # Re-sort by severity and assign stable ids so evidence/verification can join.
    findings.sort(key=lambda f: _SEV_RANK.get(f.get("severity"), 4))
    for i, f in enumerate(findings, 1):
        f.setdefault("id", "F%d" % i)
    evidence = index_evidence(run, args.mode)
    fcounts = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        fcounts[f["severity"]] = fcounts.get(f["severity"], 0) + 1

    data = {
        "schema": "aptr-attack-surface/1.0",
        "mode": args.mode,
        "engagement": "recon-only",
        "run_metadata": meta or None,
        "stats": {
            "hosts": len(hosts),
            "services": len(flat_services),
            "roles": portscan.get("role_counts", {}) or {},
            "risky_exposures": len(portscan.get("risky_exposures", [])),
            "web_targets": _count(os.path.join(run, "web_urls.txt")),
            "subdomains": (osint.get("footprint", {}) or {}).get("subdomains", 0),
            "cdn_hosts": (osint.get("scope_hygiene", {}) or {}).get("cdn_waf_ips", 0),
            "ai_findings": len(ai_findings),
            "findings": len(findings),
            "findings_by_severity": fcounts,
            "planned_detections": len(detections),
            "detection_hits": sum(d["hits"] for d in detection_results),
            "phases_with_evidence": len(set(e["phase"] for e in evidence)),
            "coverage_score": coverage.get("coverage_score"),
            "cves": (enrich.get("summary", {}) or {}).get("cves_found", 0),
            "kev_actively_exploited": (enrich.get("summary", {}) or {}).get("kev_actively_exploited", 0),
        },
        "cve_enrichment": enrich.get("summary", enrich) if enrich else {},
        "kev_cves": enrich.get("kev_cves", []),
        "coverage": {
            "score": coverage.get("coverage_score"),
            "phases_complete": coverage.get("phases_complete"),
            "missing_required_tools": (coverage.get("tools") or {}).get("missing_required", []),
            "warnings": coverage.get("warnings", []),
        } if coverage else {},
        "findings": findings,
        "phase_evidence": evidence,
        "hosts": [hosts[k] for k in sorted(hosts)],
        "services": flat_services,
        "exposures": portscan.get("risky_exposures", []),
        "osint": {
            "footprint": osint.get("footprint", {}),
            "email_weak_domains": osint.get("email_weak_domains", []),
            "internetdb_cve_hosts": osint.get("internetdb_cve_hosts", []),
        } if osint else {},
        "ai_findings": ai_findings,
        "recommended_detections": detections,
        "detection_results": detection_results,
        "ai_usage": ai_usage(run),
    }

    out = args.out or os.path.join(run, "attack_surface.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)

    s = data["stats"]
    print("aggregate: %d hosts, %d services, %d findings "
          "(C:%d H:%d M:%d), %d CVEs (%d KEV actively-exploited) across "
          "%d phases, %d AI findings, %d planned detections (%d hits) -> %s"
          % (s["hosts"], s["services"], s["findings"],
             fcounts["CRITICAL"], fcounts["HIGH"], fcounts["MEDIUM"],
             s["cves"], s["kev_actively_exploited"],
             s["phases_with_evidence"], s["ai_findings"],
             s["planned_detections"], s["detection_hits"],
             os.path.basename(out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
