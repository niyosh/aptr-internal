#!/usr/bin/env python3
# ==========================================================================
# diff.py  -  Run-over-run delta between two attack_surface.json models.
# Enterprises run recon on a cadence and ask "what CHANGED?" — new exposures to
# triage, fixed issues to confirm, and what persists. Produces diff.json.
#
# Finding identity is (phase, category, title) so evidence-path churn doesn't
# create false deltas. Hosts key on IP; exposures on ip:port:label.
#
# Usage: diff.py --current <run-dir|attack_surface.json>
#                --baseline <attack_surface.json> [-o diff.json]
# ==========================================================================
import argparse
import json
import os
import sys


def _load_model(path):
    if os.path.isdir(path):
        path = os.path.join(path, "attack_surface.json")
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def _fkey(f):
    return (f.get("phase", ""), f.get("category", ""), f.get("title", ""))


def _ekey(e):
    return (e.get("ip", ""), e.get("port", ""), e.get("label", ""))


def _index(items, keyfn):
    return {keyfn(x): x for x in items}


def _delta(cur, base, keyfn):
    ci, bi = _index(cur, keyfn), _index(base, keyfn)
    ck, bk = set(ci), set(bi)
    new = [ci[k] for k in sorted(ck - bk)]
    fixed = [bi[k] for k in sorted(bk - ck)]
    persistent = [ci[k] for k in sorted(ck & bk)]
    return new, fixed, persistent


def main():
    ap = argparse.ArgumentParser(description="Run-over-run attack-surface diff")
    ap.add_argument("--current", required=True)
    ap.add_argument("--baseline", required=True)
    ap.add_argument("-o", "--out")
    args = ap.parse_args()

    cur = _load_model(args.current)
    base = _load_model(args.baseline)
    if cur is None:
        print("diff: current model not found (%s)" % args.current, file=sys.stderr)
        return 1
    if base is None:
        print("diff: no baseline (%s) — nothing to compare." % args.baseline,
              file=sys.stderr)
        return 2  # distinct code: caller treats as "first run"

    nf, ff, pf = _delta(cur.get("findings", []), base.get("findings", []), _fkey)
    ne, fe, pe = _delta(cur.get("exposures", []), base.get("exposures", []), _ekey)
    cur_hosts = {h["ip"] for h in cur.get("hosts", [])}
    base_hosts = {h["ip"] for h in base.get("hosts", [])}
    new_hosts = sorted(cur_hosts - base_hosts)
    removed_hosts = sorted(base_hosts - cur_hosts)
    cur_kev = set(cur.get("kev_cves", []))
    base_kev = set(base.get("kev_cves", []))

    data = {
        "schema": "aptr-diff/1.0",
        "current": {"generated": cur.get("generated", ""),
                    "run_dir": cur.get("run_dir", "")},
        "baseline": {"generated": base.get("generated", ""),
                     "run_dir": base.get("run_dir", "")},
        "summary": {
            "new_findings": len(nf), "fixed_findings": len(ff),
            "persistent_findings": len(pf),
            "new_exposures": len(ne), "fixed_exposures": len(fe),
            "new_hosts": len(new_hosts), "removed_hosts": len(removed_hosts),
            "new_kev": len(cur_kev - base_kev),
        },
        "new_findings": nf, "fixed_findings": ff, "persistent_findings": pf,
        "new_exposures": ne, "fixed_exposures": fe,
        "new_hosts": new_hosts, "removed_hosts": removed_hosts,
        "new_kev_cves": sorted(cur_kev - base_kev),
        "fixed_kev_cves": sorted(base_kev - cur_kev),
    }

    out = args.out
    if not out:
        base_dir = args.current if os.path.isdir(args.current) \
            else os.path.dirname(args.current)
        out = os.path.join(base_dir, "diff.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)

    s = data["summary"]
    print("diff: %d new / %d fixed / %d persistent findings · %d new exposures · "
          "%d new hosts · %d new KEV -> %s"
          % (s["new_findings"], s["fixed_findings"], s["persistent_findings"],
             s["new_exposures"], s["new_hosts"], s["new_kev"],
             os.path.basename(out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
