#!/usr/bin/env python3
# ==========================================================================
# ai_pick.py  -  Intersect the AI's curated URL picks with what we actually
# discovered, tolerantly, and emit the REAL discovered URLs.
#
# The AI reviews the noisy nuclei_targets.txt and returns the genuine,
# scan-worthy URLs. We must never hand nuclei a hallucinated URL, so every AI
# pick has to be confirmed against the discovered set. A naive exact-string
# match (grep -Fxf) is far too brittle: LLMs normalise URLs (drop :80/:443,
# add/remove a trailing slash, http<->https, drop the query), so the exact
# intersection often comes back EMPTY and the caller silently falls back to the
# full noisy list — the exact bug this replaces.
#
# Here we match on a normalised key but OUTPUT the original discovered URL, so
# the scanner only ever sees a URL that genuinely exists, while the AI's
# de-noising still takes effect. Order follows the discovered list; deduped.
#
#   python3 ai_pick.py --picks ai_urls.txt \
#       --discovered nuclei_targets.txt --discovered live_urls.txt -o out.txt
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


def _keys(url):
    """Return (strict, loose) normalised keys for a URL, or (None, None)."""
    url = url.split("#", 1)[0]
    p = urlsplit(url)
    if not p.scheme or not p.hostname:
        return None, None
    scheme = p.scheme.lower()
    host = p.hostname.lower()
    port = str(p.port) if p.port else _DEFAULT_PORT.get(scheme, "")
    if port == _DEFAULT_PORT.get(scheme, ""):
        port = ""
    path = p.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    strict = (scheme, host, port, path, p.query)   # distinguishes ?a= from ?b=
    loose = (host, path)                            # route only (scheme/port/query agnostic)
    return strict, loose


def pick(picks_file, discovered_files, outfile):
    ordered = []
    for df in discovered_files:
        for url in _read(df):
            s, l = _keys(url)
            if s is None:
                continue
            ordered.append((s, l, url))

    want_strict = set()
    want_loose = set()
    for url in _read(picks_file):
        s, l = _keys(url)
        if s is not None:
            want_strict.add(s)
            want_loose.add(l)

    kept = []
    seen = set()
    for s, l, url in ordered:
        if url in seen:
            continue
        if s in want_strict or l in want_loose:
            seen.add(url)
            kept.append(url)

    with open(outfile, "w", encoding="utf8") as out:
        out.write("\n".join(kept) + ("\n" if kept else ""))
    return len(kept)


def main():
    ap = argparse.ArgumentParser(
        description="Confirm AI URL picks against discovered URLs (tolerant match, real output).")
    ap.add_argument("--picks", required=True, help="AI-returned URL list (one per line)")
    ap.add_argument("--discovered", action="append", default=[], required=True,
                    help="discovered URL list(s) (repeatable): nuclei_targets.txt, live_urls.txt")
    ap.add_argument("-o", "--out", required=True, help="confirmed, de-noised URL list")
    args = ap.parse_args()

    n = pick(args.picks, args.discovered, args.out)
    print(f"[ai_pick] confirmed {n} AI-curated URLs against discovered set -> {args.out}")


if __name__ == "__main__":
    main()
