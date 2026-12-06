#!/usr/bin/env python3
# ==========================================================================
# prioritize.py  -  Reorder a target list by an AI priority ranking, losslessly.
#
# The AI triage for each phase returns an ORDERED list of the highest-value
# targets (priority_targets). This floats those entries to the top of a shared
# target list (hosts_*.txt, live_hosts.txt, web_urls.txt, ...) so every later
# phase hits the crown jewels first — WITHOUT dropping anything. Prioritise-only:
# every in-scope entry is preserved, we only change the order. If the AI is off
# or the ranking is empty, the list is returned unchanged.
#
# Matching is host-aware: a ranking entry (an IP or hostname, possibly a URL)
# matches a list entry if they share the same host key (URL host / host:port /
# bare host or IP, lower-cased, default ports and a trailing dot stripped). So a
# ranked IP reorders every URL on that IP, and a ranked host reorders its URLs.
#
#   python3 prioritize.py hosts_smb.txt --rank ai/priority_hosts.txt -o hosts_smb.txt
# ==========================================================================

import argparse
import os
from urllib.parse import urlsplit

_DEFAULT_PORT = {"http": "80", "https": "443"}


def _read(path):
    if not path or not os.path.exists(path):
        return []
    with open(path, encoding="utf8", errors="ignore") as fh:
        return [ln.strip() for ln in fh if ln.strip()]


def host_key(entry):
    """Normalised host key for a list/ranking entry (IP, host, host:port, or URL)."""
    e = entry.strip()
    if not e:
        return ""
    if "://" in e:
        p = urlsplit(e)
        host = (p.hostname or "").lower()
        return host.rstrip(".")
    # strip a :port suffix, but not if it's clearly not host:port
    if e.count(":") == 1:
        left, right = e.split(":", 1)
        if right.isdigit():
            e = left
    return e.lower().rstrip(".")


def reorder(list_file, rank_file, outfile):
    entries = _read(list_file)
    ranking = _read(rank_file)

    # rank position for each host key (first occurrence wins)
    rank_pos = {}
    for i, r in enumerate(ranking):
        k = host_key(r)
        if k and k not in rank_pos:
            rank_pos[k] = i

    BIG = len(rank_pos) + 1
    # stable sort: ranked entries first (by rank), everything else keeps original
    # order after. enumerate index as the tiebreaker preserves stability.
    decorated = []
    moved = 0
    for idx, e in enumerate(entries):
        pos = rank_pos.get(host_key(e), BIG)
        if pos != BIG:
            moved += 1
        decorated.append((pos, idx, e))
    decorated.sort(key=lambda t: (t[0], t[1]))

    ordered = [e for _, _, e in decorated]
    with open(outfile, "w", encoding="utf8") as out:
        out.write("\n".join(ordered) + ("\n" if ordered else ""))
    return len(entries), moved


def main():
    ap = argparse.ArgumentParser(
        description="Reorder a target list by an AI priority ranking (lossless, prioritise-only).")
    ap.add_argument("list", help="target list to reorder")
    ap.add_argument("--rank", required=True, help="AI priority ranking (ordered, one per line)")
    ap.add_argument("-o", "--out", required=True, help="output (may equal the input list)")
    args = ap.parse_args()

    total, moved = reorder(args.list, args.rank, args.out)
    print(f"[prioritize] {moved}/{total} entries matched the AI ranking and floated to top -> {args.out}")


if __name__ == "__main__":
    main()
