#!/usr/bin/env python3
# ==========================================================================
# plan_detections.py  -  Turn structured scan results + AI triage into an
# ORDERED, allowlisted plan of NON-EXPLOITATIVE detection jobs, written to
# <run>/ai/detections.json. lib/detect.sh (run_detections) executes it and
# RE-VALIDATES every job against its own hard allowlist.
#
# This is the "use the results to feed another scanner to test" bridge, done
# the way a senior operator would: prioritise the highest-value targets, pick
# the right *detection* checks per service, and hand a scanner a tight worklist.
#
# SAFETY: this planner only ever emits detection/version/info + safe-vuln checks
# (nuclei detection tags, safe nmap NSE, TLS audit). It never emits exploitation,
# brute force, spraying, DoS or fuzzing. Dangerous tags are stripped here too.
#
# Usage: plan_detections.py -i <run-dir> [--mode ext|int] [-o out.json]
# ==========================================================================
import argparse
import glob
import json
import os
import re
import sys

TAG_DENY = re.compile(
    r"^(dos|denial|fuzz|fuzzing|intrusive|brute|bruteforce|spray|spraying|"
    r"exploit|exploitation|malware|backdoor|c2|worm|miner)$")

# Per-service SAFE nmap NSE detection scripts (info/version/safe-vuln only).
NSE_BY_SERVICE = {
    "ssh": "ssh2-enum-algos,ssh-hostkey",
    "ftp": "ftp-anon,ftp-syst",
    "ftps": "ftp-anon,ftp-syst,ssl-cert",
    "smtp": "smtp-commands,smtp-open-relay,smtp-ntlm-info",
    "smtps": "smtp-commands,ssl-cert",
    "submission": "smtp-commands",
    "snmp": "snmp-info,snmp-sysdescr",
    "ms-wbt-server": "rdp-ntlm-info,rdp-enum-encryption",
    "rdp": "rdp-ntlm-info,rdp-enum-encryption",
    "microsoft-ds": "smb-protocols,smb2-security-mode,smb-os-discovery",
    "netbios-ssn": "smb-protocols,smb-os-discovery,nbstat",
    "smb": "smb-protocols,smb2-security-mode,smb-os-discovery",
    "vnc": "vnc-info,vnc-title",
    "mysql": "mysql-info",
    "ms-sql-s": "ms-sql-info",
    "mongodb": "mongodb-info,mongodb-databases",
    "redis": "redis-info",
    "rsync": "rsync-list-modules",
    "nfs": "nfs-showmount,rpcinfo",
    "rpcbind": "rpcinfo,nfs-showmount",
    "mountd": "nfs-showmount",
    "ldap": "ldap-rootdse",
    "domain": "dns-recursion,dns-nsid",
    "isakmp": "ike-version",
    "http": "http-title,http-headers,http-methods,http-security-headers",
    "https": "http-title,http-security-headers,ssl-cert,ssl-enum-ciphers",
}
NSE_BY_PORT = {
    22: "ssh2-enum-algos,ssh-hostkey", 21: "ftp-anon,ftp-syst",
    25: "smtp-commands,smtp-open-relay", 161: "snmp-info,snmp-sysdescr",
    3389: "rdp-ntlm-info,rdp-enum-encryption",
    445: "smb-protocols,smb2-security-mode,smb-os-discovery",
    139: "smb-protocols,nbstat", 5900: "vnc-info", 5901: "vnc-info",
    3306: "mysql-info", 1433: "ms-sql-info", 27017: "mongodb-info,mongodb-databases",
    6379: "redis-info", 873: "rsync-list-modules", 2049: "nfs-showmount,rpcinfo",
    111: "rpcinfo,nfs-showmount", 389: "ldap-rootdse", 636: "ldap-rootdse",
    53: "dns-recursion,dns-nsid", 500: "ike-version",
}
# Product/name token -> nuclei detection tag (drives targeted CVE templates).
PRODUCT_TAGS = [
    "nginx", "apache", "iis", "tomcat", "jboss", "weblogic", "websphere",
    "jenkins", "gitlab", "jira", "confluence", "grafana", "kibana", "zabbix",
    "wordpress", "drupal", "joomla", "magento", "spring", "struts", "solr",
    "elasticsearch", "phpmyadmin", "adminer", "citrix", "fortinet", "pulse",
    "ivanti", "globalprotect", "panos", "bigip", "f5", "sonicwall", "exchange",
    "vmware", "vcenter", "openssh", "proftpd", "vsftpd", "exim", "postfix",
    "rabbitmq", "kubernetes", "docker", "consul", "jupyter", "sonarqube",
]

SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _safe_tags(tags):
    out = []
    for t in tags:
        t = re.sub(r"[^a-z0-9_-]", "", str(t).lower())
        if t and not TAG_DENY.match(t) and t not in out:
            out.append(t)
    return out


def _lines(path):
    if not path or not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as fh:
        return [x.strip() for x in fh if x.strip()]


def _load_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser(description="Plan non-exploitative detections")
    ap.add_argument("-i", "--run-dir", required=True)
    ap.add_argument("--mode", default=os.environ.get("KIT_MODE", "external"))
    ap.add_argument("-o", "--out")
    ap.add_argument("--max-nse", type=int, default=60)
    ap.add_argument("--max-tls", type=int, default=40)
    ap.add_argument("--max-web", type=int, default=1000)
    args = ap.parse_args()

    run = args.run_dir
    scan_dir = os.path.join(run, "03-portscan" if args.mode == "external"
                            else "02-portscan")
    summary = _load_json(os.path.join(scan_dir, "portscan_summary.json")) or {}
    hosts = summary.get("hosts", [])
    risky = summary.get("risky_exposures", [])
    tally = summary.get("service_tally", {})

    priority = set(_lines(os.path.join(run, "ai", "priority_hosts.txt")))
    # InternetDB hosts with known CVEs (external) — top priority for web CVE scan.
    cve_hosts = set()
    for ln in _lines(os.path.join(run, "02-osint", "internetdb.txt")):
        if "vulns=[CVE" in ln:
            m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})", ln)
            if m:
                cve_hosts.add(m.group(1))

    # AI-suggested nuclei tags (already sanitised on disk if present).
    ai_tags = _lines(os.path.join(run, "04-web", "ai_nuclei_tags.txt"))
    web_json = _load_json(os.path.join(run, "ai", "04-web.json")) or {}
    ai_tags += web_json.get("nuclei_tags", []) or []
    # Product tags from the service inventory.
    prod_tags = []
    tally_blob = " ".join(tally.keys()).lower()
    inv_blob = " ".join(
        "%s %s" % (p.get("product", ""), p.get("service", ""))
        for h in hosts for p in h.get("ports", [])).lower()
    for tok in PRODUCT_TAGS:
        if tok in tally_blob or tok in inv_blob:
            prod_tags.append(tok)
    tags = _safe_tags(["cve", "exposure", "misconfig", "default-login"]
                      + ai_tags + prod_tags)

    jobs = []

    # 1) Web CVE/misconfig detection (nuclei). Priority targets first.
    web_urls = _lines(os.path.join(run, "04-web", "live_urls.txt")) \
        or _lines(os.path.join(run, "web_urls.txt"))
    web_urls = [u for u in web_urls if re.match(r"^https?://", u)]

    def _is_priority(u):
        host = re.sub(r"^https?://", "", u).split(":")[0].split("/")[0]
        return host in priority or host in cve_hosts
    prio_urls = [u for u in web_urls if _is_priority(u)]
    rest_urls = [u for u in web_urls if not _is_priority(u)]
    if prio_urls:
        jobs.append({
            "id": "nuclei-priority-web", "type": "nuclei", "category": "detection",
            "priority": 1, "targets": prio_urls[:args.max_web],
            "params": {"tags": ",".join(tags), "severity": "medium,high,critical"},
            "reason": "High-value web targets (AI priority hosts / known-CVE IPs).",
        })
    if rest_urls or (web_urls and not prio_urls):
        jobs.append({
            "id": "nuclei-web", "type": "nuclei", "category": "detection",
            "priority": 3, "targets": (rest_urls or web_urls)[:args.max_web],
            "params": {"tags": ",".join(tags), "severity": "high,critical"},
            "reason": "Broad web CVE/exposure/misconfig detection sweep.",
        })

    # 2) Per-service NSE detection on risky/interesting exposures.
    seen_nse = set()
    nse_added = 0
    for ex in sorted(risky, key=lambda x: SEV_RANK.get(x.get("severity"), 4)):
        if nse_added >= args.max_nse:
            break
        ip, port, svc = ex.get("ip"), ex.get("port"), (ex.get("service") or "")
        scripts = NSE_BY_SERVICE.get(svc) or NSE_BY_PORT.get(port)
        if not (ip and port and scripts):
            continue
        key = (ip, port)
        if key in seen_nse:
            continue
        seen_nse.add(key)
        nse_added += 1
        jobs.append({
            "id": "nse-%s-%s" % (ip.replace(".", "_"), port), "type": "nse",
            "category": "detection",
            "priority": 1 if (ip in priority or ip in cve_hosts) else 2,
            "target": ip, "params": {"port": port, "scripts": scripts},
            "reason": "Safe NSE detection for %s (%s/%d)." % (ex.get("label", svc), svc, port),
        })

    # 3) TLS hygiene on every TLS-bearing service.
    tls_added = 0
    seen_tls = set()
    for h in hosts:
        for p in h.get("ports", []):
            if tls_added >= args.max_tls:
                break
            is_tls = (p.get("tunnel") == "ssl" or p.get("service") in
                      ("https", "https-alt", "smtps", "imaps", "pop3s", "ldapssl")
                      or p.get("port") in (443, 8443, 9443, 993, 995, 465, 636))
            if not is_tls:
                continue
            hp = "%s:%s" % (h["ip"], p["port"])
            if hp in seen_tls:
                continue
            seen_tls.add(hp)
            tls_added += 1
            jobs.append({
                "id": "tls-%s-%s" % (h["ip"].replace(".", "_"), p["port"]),
                "type": "tls", "category": "detection",
                "priority": 2 if h["ip"] in priority else 3, "target": hp,
                "params": {}, "reason": "TLS/SSL hygiene audit.",
            })

    jobs.sort(key=lambda j: j.get("priority", 3))
    data = {
        "schema": "aptr-detections/1.0",
        "mode": args.mode,
        "engagement": "recon-only",
        "note": ("Non-exploitative detection jobs only. The runner re-validates "
                 "every job against a hard allowlist (lib/detect.sh)."),
        "generated_from": {
            "hosts": len(hosts), "risky_exposures": len(risky),
            "priority_hosts": len(priority), "cve_hosts": len(cve_hosts),
            "web_targets": len(web_urls),
        },
        "jobs": jobs,
    }

    out = args.out or os.path.join(run, "ai", "detections.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)

    kinds = {}
    for j in jobs:
        kinds[j["type"]] = kinds.get(j["type"], 0) + 1
    print("plan_detections: %d job(s) [%s] -> %s"
          % (len(jobs), ", ".join("%s=%d" % kv for kv in sorted(kinds.items()))
             or "none", os.path.basename(out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
