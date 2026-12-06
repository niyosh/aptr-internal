#!/usr/bin/env python3
# ==========================================================================
# nmap_summary.py  -  Parse the per-host nmap service XML produced by the port-
# scan phase into machine-readable artefacts the AI triage + later phases + the
# reports consume:
#
#   portscan_summary.json  - totals, service tally, role buckets, risky exposures,
#                            and a full host -> ports/services inventory.
#   services.tsv           - one flat, greppable row per open service:
#                            ip<TAB>port<TAB>proto<TAB>service<TAB>product<TAB>version
#
# Reads <scan-dir>/hosts/*/service.xml (nmap -oA output). No network activity.
#
# Usage: nmap_summary.py --scan-dir <run>/03-portscan --mode external [-o out.json]
# ==========================================================================
import argparse
import glob
import json
import os
import sys
import xml.etree.ElementTree as ET

# Service-name -> role (nmap's <service name=...>). Broad on purpose.
SERVICE_ROLE = {
    "http": "web", "https": "web", "http-proxy": "web", "http-alt": "web",
    "https-alt": "web", "sip": "voip", "sip-tls": "voip",
    "microsoft-ds": "smb", "netbios-ssn": "smb", "smb": "smb",
    "ms-wbt-server": "rdp", "rdp": "rdp",
    "ssh": "ssh", "ftp": "ftp", "ftps": "ftp", "telnet": "telnet",
    "vnc": "vnc", "vnc-http": "vnc",
    "ms-sql-s": "db", "mysql": "db", "postgresql": "db", "oracle-tns": "db",
    "mongodb": "db", "redis": "db", "elasticsearch": "db", "cassandra": "db",
    "couchdb": "db", "memcached": "db", "db2": "db", "riak": "db",
    "ldap": "ldap", "ldapssl": "ldap", "globalcatLDAP": "ldap",
    "kerberos-sec": "kerberos", "kpasswd5": "kerberos",
    "smtp": "smtp", "smtps": "smtp", "submission": "smtp",
    "imap": "mail", "imaps": "mail", "pop3": "mail", "pop3s": "mail",
    "domain": "dns", "snmp": "snmp", "msrpc": "rpc", "ncacn_http": "rpc",
    "nfs": "nfs", "mountd": "nfs", "rpcbind": "nfs",
    "winrm": "winrm", "wsman": "winrm", "rsync": "rsync",
    "docker": "docker", "kubernetes": "k8s", "etcd": "etcd",
}
# Port -> role, so an unfingerprinted ("unknown"/"tcpwrapped") port still buckets.
PORT_ROLE = {
    80: "web", 81: "web", 443: "web", 591: "web", 2480: "web", 3000: "web",
    5000: "web", 7001: "web", 8000: "web", 8008: "web", 8080: "web", 8081: "web",
    8088: "web", 8180: "web", 8443: "web", 8888: "web", 9000: "web", 9090: "web",
    9200: "db", 9443: "web", 10000: "web", 5601: "web",
    445: "smb", 139: "smb", 3389: "rdp", 22: "ssh", 21: "ftp", 23: "telnet",
    5900: "vnc", 5901: "vnc", 1433: "db", 3306: "db", 5432: "db", 1521: "db",
    27017: "db", 6379: "db", 9042: "db", 5984: "db", 11211: "db", 5433: "db",
    389: "ldap", 636: "ldap", 3268: "ldap", 3269: "ldap", 88: "kerberos",
    25: "smtp", 465: "smtp", 587: "smtp", 143: "mail", 110: "mail",
    993: "mail", 995: "mail", 53: "dns", 161: "snmp", 135: "rpc", 593: "rpc",
    2049: "nfs", 111: "nfs", 5985: "winrm", 5986: "winrm", 873: "rsync",
    5060: "voip", 5061: "voip", 2375: "docker", 2376: "docker",
    6443: "k8s", 10250: "k8s", 2379: "etcd", 2380: "etcd",
}
# Port -> (label, severity) for services that should not face the Internet.
RISKY = {
    3389: ("RDP", "HIGH"), 445: ("SMB", "HIGH"), 139: ("SMB", "HIGH"),
    23: ("Telnet (cleartext)", "HIGH"), 21: ("FTP", "MEDIUM"),
    5900: ("VNC", "HIGH"), 5901: ("VNC", "HIGH"),
    5985: ("WinRM", "HIGH"), 5986: ("WinRM", "HIGH"),
    1433: ("MSSQL", "HIGH"), 3306: ("MySQL", "HIGH"), 5432: ("PostgreSQL", "HIGH"),
    1521: ("Oracle", "HIGH"), 27017: ("MongoDB", "HIGH"), 6379: ("Redis", "HIGH"),
    9200: ("Elasticsearch", "HIGH"), 9042: ("Cassandra", "HIGH"),
    5984: ("CouchDB", "HIGH"), 11211: ("Memcached", "HIGH"),
    389: ("LDAP", "MEDIUM"), 636: ("LDAPS", "MEDIUM"),
    135: ("MS-RPC", "MEDIUM"), 593: ("MS-RPC", "MEDIUM"),
    2049: ("NFS", "HIGH"), 111: ("rpcbind", "MEDIUM"), 161: ("SNMP", "MEDIUM"),
    873: ("rsync", "HIGH"), 512: ("rexec", "HIGH"), 513: ("rlogin", "HIGH"),
    514: ("rsh", "HIGH"), 1723: ("PPTP VPN", "MEDIUM"),
    500: ("IKE/VPN", "LOW"), 4500: ("IPsec-NAT-T", "LOW"),
    2375: ("Docker API (unauth)", "CRITICAL"), 2376: ("Docker API (TLS)", "HIGH"),
    6443: ("Kubernetes API", "CRITICAL"), 10250: ("kubelet", "CRITICAL"),
    2379: ("etcd", "CRITICAL"), 2380: ("etcd peer", "CRITICAL"),
    2181: ("ZooKeeper", "HIGH"), 9000: ("app/console", "LOW"),
}


def role_of(port, service):
    return SERVICE_ROLE.get(service) or PORT_ROLE.get(port) or None


def parse_host(xml_path):
    try:
        root = ET.parse(xml_path).getroot()
    except Exception:
        return None
    host_el = root.find("host")
    if host_el is None:
        return None
    ip = ""
    for a in host_el.findall("address"):
        if a.get("addrtype", "").startswith("ipv4"):
            ip = a.get("addr", "")
            break
    if not ip:
        a = host_el.find("address")
        ip = a.get("addr", "") if a is not None else ""
    ports = []
    pe = host_el.find("ports")
    if pe is not None:
        for p in pe.findall("port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = p.find("service")
            ports.append({
                "port": int(p.get("portid", "0")),
                "proto": p.get("protocol", "tcp"),
                "service": (svc.get("name") if svc is not None else "") or "",
                "product": (svc.get("product") if svc is not None else "") or "",
                "version": (svc.get("version") if svc is not None else "") or "",
                "extrainfo": (svc.get("extrainfo") if svc is not None else "") or "",
                "tunnel": (svc.get("tunnel") if svc is not None else "") or "",
            })
    return {"ip": ip, "ports": ports} if ip else None


def main():
    ap = argparse.ArgumentParser(description="nmap XML -> structured summary")
    ap.add_argument("--scan-dir", required=True, help="phase port-scan dir (has hosts/*/service.xml)")
    ap.add_argument("--mode", default=os.environ.get("KIT_MODE", "external"))
    ap.add_argument("-o", "--out", help="portscan_summary.json path")
    ap.add_argument("--tsv", help="services.tsv path")
    args = ap.parse_args()

    xmls = sorted(glob.glob(os.path.join(args.scan_dir, "hosts", "*", "service.xml")))
    hosts, roles, risky, tally = [], {}, [], {}
    for xp in xmls:
        h = parse_host(xp)
        if not h:
            continue
        hosts.append(h)
        for pr in h["ports"]:
            svc = pr["service"] or "unknown"
            tally[svc] = tally.get(svc, 0) + 1
            r = role_of(pr["port"], pr["service"])
            if r:
                roles.setdefault(r, set()).add(h["ip"])
            if pr["port"] in RISKY:
                label, sev = RISKY[pr["port"]]
                risky.append({"ip": h["ip"], "port": pr["port"],
                              "service": pr["service"], "label": label,
                              "severity": sev})

    open_ports = sum(len(h["ports"]) for h in hosts)
    data = {
        "schema": "aptr-portscan-summary/1.0",
        "mode": args.mode,
        "engagement": "recon-only",
        "totals": {
            "hosts_with_open_ports": len(hosts),
            "open_services": open_ports,
            "distinct_services": len(tally),
        },
        "service_tally": dict(sorted(tally.items(), key=lambda kv: -kv[1])),
        "roles": {r: sorted(ips) for r, ips in sorted(roles.items())},
        "role_counts": {r: len(ips) for r, ips in sorted(roles.items())},
        "risky_exposures": sorted(
            risky, key=lambda x: ({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2,
                                   "LOW": 3}.get(x["severity"], 4), x["ip"])),
        "hosts": sorted(hosts, key=lambda h: h["ip"]),
    }

    scan_dir = args.scan_dir
    out = args.out or os.path.join(scan_dir, "portscan_summary.json")
    tsv = args.tsv or os.path.join(scan_dir, "services.tsv")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    with open(tsv, "w", encoding="utf-8") as fh:
        for h in data["hosts"]:
            for p in h["ports"]:
                fh.write("\t".join(str(x) for x in (
                    h["ip"], p["port"], p["proto"], p["service"],
                    p["product"], p["version"])) + "\n")

    t = data["totals"]
    print("nmap_summary: %d hosts, %d open services, %d distinct; %d risky "
          "exposure(s); roles: %s -> %s, %s"
          % (t["hosts_with_open_ports"], t["open_services"],
             t["distinct_services"], len(data["risky_exposures"]),
             ", ".join("%s=%d" % (r, c) for r, c in data["role_counts"].items())
             or "none", os.path.basename(out), os.path.basename(tsv)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
