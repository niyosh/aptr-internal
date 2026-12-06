#!/usr/bin/env python3
# ==========================================================================
# scopefilter.py  -  Hard-drop out-of-scope URLs before they reach nuclei.
#
# The crawl step (katana JS-crawl + feroxbuster) happily follows links off to
# CDNs, third-party widgets and external redirects, so the consolidated target
# list can contain hosts you are NOT authorised to scan. This filter is the
# deterministic scope gate: it keeps ONLY URLs whose host is inside scope.txt
# (plus any --allow allowlists), matching the engine's own entry taxonomy:
#
#   ip     a.b.c.d          exact host
#   cidr   a.b.c.d/p        host inside the network
#   range  a.b.c.d-e        nmap last-octet range (a.b.c.d .. a.b.c.e)
#   domain example.com      the domain itself and any subdomain (*.example.com)
#
# Scope is a legal boundary, so this is intentionally strict and deterministic
# — no DNS, no guessing. A hostname URL matches only by domain suffix; an
# IP-literal URL matches only ip/cidr/range entries. Anything that matches
# nothing is dropped and counted.
#
#   python3 scopefilter.py nuclei_targets.txt --scope scope.txt \
#       --allow live_hosts.txt --allow domain_targets.txt -o nuclei_targets.txt
# ==========================================================================

import argparse
import ipaddress
import os
import sys
from urllib.parse import urlsplit


def _clean(path):
    """Yield non-comment, non-blank, stripped entries from a scope/allow file."""
    if not path or not os.path.exists(path):
        return
    with open(path, encoding="utf8", errors="ignore") as fh:
        for line in fh:
            entry = line.strip()
            if entry and not entry.startswith("#"):
                yield entry


class Scope:
    """In-scope matcher built from scope.txt-style entries (ip/cidr/range/domain)."""

    def __init__(self):
        self.ips = set()          # exact IPv4 ints
        self.cidrs = []           # ipaddress.IPv4Network
        self.ranges = []          # (start_int, end_int)
        self.domains = set()      # lowercase fqdns
        self.hostnames = set()    # exact hostname allowlist (from --allow)

    def add(self, entry):
        e = entry.strip()
        if not e:
            return
        # cidr
        if "/" in e:
            try:
                self.cidrs.append(ipaddress.ip_network(e, strict=False))
                return
            except ValueError:
                pass
        # nmap last-octet range  a.b.c.d-e
        if "-" in e:
            head, _, last = e.rpartition("-")
            if last.isdigit() and head.count(".") == 3:
                try:
                    base = head.rsplit(".", 1)[0]
                    start = int(ipaddress.IPv4Address(head))
                    end = int(ipaddress.IPv4Address(f"{base}.{last}"))
                    if end >= start:
                        self.ranges.append((start, end))
                        return
                except ValueError:
                    pass
        # bare IPv4
        try:
            self.ips.add(int(ipaddress.IPv4Address(e)))
            return
        except ValueError:
            pass
        # otherwise treat as a name: a dotted TLD -> domain (matches subdomains),
        # a bare label -> exact hostname allowlist entry.
        name = e.lower().rstrip(".")
        if "." in name:
            self.domains.add(name)
        else:
            self.hostnames.add(name)

    def contains(self, host):
        if not host:
            return False
        host = host.lower().rstrip(".")
        # IP-literal host: match ip / cidr / range only.
        try:
            ip_obj = ipaddress.IPv4Address(host)
        except ValueError:
            ip_obj = None
        if ip_obj is not None:
            ip = int(ip_obj)
            if ip in self.ips:
                return True
            if any(ip_obj in net for net in self.cidrs):
                return True
            if any(lo <= ip <= hi for lo, hi in self.ranges):
                return True
            return False
        # hostname: exact allowlist, or domain / subdomain-of a scope domain.
        if host in self.hostnames:
            return True
        return any(host == d or host.endswith("." + d) for d in self.domains)

    def empty(self):
        return not (self.ips or self.cidrs or self.ranges
                    or self.domains or self.hostnames)


def filter_urls(files, scope, outfile):
    kept = dropped = 0
    seen = set()
    lines_out = []
    for path in files:
        for raw in _clean(path):
            url = raw.split("#", 1)[0]
            host = urlsplit(url).hostname
            if scope.contains(host):
                if url not in seen:
                    seen.add(url)
                    lines_out.append(url)
                    kept += 1
            else:
                dropped += 1
    # Write only after reading, so in-place filtering (out == in) is safe.
    with open(outfile, "w", encoding="utf8") as out:
        out.write("\n".join(lines_out) + ("\n" if lines_out else ""))
    return kept, dropped


def main():
    ap = argparse.ArgumentParser(
        description="Keep only in-scope URLs (deterministic scope gate for nuclei).")
    ap.add_argument("files", nargs="+", help="URL list(s) to filter")
    ap.add_argument("--scope", required=True, help="scope.txt (authoritative scope)")
    ap.add_argument("--allow", action="append", default=[],
                    help="extra in-scope entries (repeatable): live_hosts.txt, domain_targets.txt, ...")
    ap.add_argument("-o", "--out", required=True, help="filtered URL list output (may equal an input)")
    args = ap.parse_args()

    scope = Scope()
    for entry in _clean(args.scope):
        scope.add(entry)
    for allow in args.allow:
        for entry in _clean(allow):
            scope.add(entry)

    # Fail safe: an empty scope means we cannot prove anything is in scope.
    # Drop everything rather than silently scanning the whole crawled list.
    if scope.empty():
        print("[scopefilter] WARNING: empty scope — cannot validate, keeping nothing.",
              file=sys.stderr)

    kept, dropped = filter_urls(args.files, scope, args.out)
    print(f"[scopefilter] kept {kept} in-scope URLs, dropped {dropped} out-of-scope -> {args.out}")


if __name__ == "__main__":
    main()
