#!/usr/bin/env python3
# ==========================================================================
# verify_apply.py  -  Merge the AI finding-verification (ai/verify.json) into the
# findings register and the unified model, so every finding carries a verdict +
# confidence and the report/UI can rank by it and flag likely false positives.
#
# Reads:  <run>/findings.json          (from findings.py)
#         <run>/ai/verify.json         (from the AI verify stage)
#         <run>/attack_surface.json    (from aggregate.py; optional)
# Writes: patches findings.json + attack_surface.json in place, and re-renders
#         dashboard.html with the confidence column.
#
# Join is by finding id (findings.json <-> verify.json share ids); attack_surface
# findings (a different, rule-based set) are matched best-effort by title. Purely
# offline; no network. A no-op (exit 0) when verify.json is missing.
# ==========================================================================
import argparse
import json
import os
import re
import sys

VERDICTS = {"CONFIRMED", "LIKELY", "NEEDS_REVIEW", "FALSE_POSITIVE"}


def _load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def _dump(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)


def _norm_title(t):
    return re.sub(r"[^a-z0-9]+", " ", str(t or "").lower()).strip()


def _clamp_conf(v):
    try:
        return max(0, min(100, int(round(float(v)))))
    except Exception:
        return None


def _index(verify):
    """Return (by_id, by_title) maps from the verify.json verifications."""
    by_id, by_title = {}, {}
    for v in (verify.get("verifications") or []):
        verdict = str(v.get("verdict", "")).upper().replace("-", "_")
        if verdict not in VERDICTS:
            verdict = "NEEDS_REVIEW"
        rec = {"verdict": verdict,
               "confidence": _clamp_conf(v.get("confidence")),
               "verify_rationale": str(v.get("rationale", "")).strip()}
        if v.get("id"):
            by_id[str(v["id"]).strip()] = rec
        if v.get("title"):
            by_title.setdefault(_norm_title(v["title"]), rec)
    return by_id, by_title


def _apply(findings, by_id, by_title):
    """Attach verdict/confidence to each finding (by id, else by title). Returns
    counts by verdict."""
    counts = {v: 0 for v in VERDICTS}
    for f in findings:
        rec = by_id.get(str(f.get("id", "")).strip()) or by_title.get(_norm_title(f.get("title")))
        if not rec:
            continue
        f["verdict"] = rec["verdict"]
        if rec["confidence"] is not None:
            f["confidence"] = rec["confidence"]
        if rec["verify_rationale"]:
            f["verify_rationale"] = rec["verify_rationale"]
        counts[rec["verdict"]] += 1
    return counts


_VERDICT_RANK = {"CONFIRMED": 0, "LIKELY": 1, "NEEDS_REVIEW": 2, "FALSE_POSITIVE": 3}
_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _resort(findings):
    """Severity first (unchanged priority), then verdict (FPs last), then
    higher confidence first. Stable for items lacking a verdict."""
    findings.sort(key=lambda f: (
        _SEV_RANK.get(f.get("severity"), 4),
        _VERDICT_RANK.get(f.get("verdict"), 1),
        -(f.get("confidence") if isinstance(f.get("confidence"), int) else 50),
    ))


def _summary(counts, verify):
    total = sum(counts.values())
    return {
        "reviewed": total,
        "confirmed": counts["CONFIRMED"],
        "likely": counts["LIKELY"],
        "needs_review": counts["NEEDS_REVIEW"],
        "false_positive": counts["FALSE_POSITIVE"],
        "summary": str(verify.get("summary", "")).strip(),
    }


def main():
    ap = argparse.ArgumentParser(description="Apply AI finding-verification to the reports.")
    ap.add_argument("-i", "--run-dir", required=True)
    args = ap.parse_args()
    run = args.run_dir

    verify = _load(os.path.join(run, "ai", "verify.json"))
    if not verify or not isinstance(verify.get("verifications"), list):
        print("verify_apply: no ai/verify.json — nothing to merge.")
        return 0
    by_id, by_title = _index(verify)

    # --- findings.json (+ re-render dashboard.html) ------------------------
    fj_path = os.path.join(run, "findings.json")
    fj = _load(fj_path)
    counts = {v: 0 for v in VERDICTS}
    if fj and isinstance(fj.get("findings"), list):
        counts = _apply(fj["findings"], by_id, by_title)
        _resort(fj["findings"])
        fj["verification"] = _summary(counts, verify)
        _dump(fj_path, fj)
        # Re-render the dashboard with the confidence column.
        try:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import findings as _f
            meta = {"title": fj.get("report_title", "")}
            page = _f.build_html(fj, meta, run)
            with open(os.path.join(run, "dashboard.html"), "w", encoding="utf-8") as fh:
                fh.write(page)
        except Exception as e:  # dashboard is best-effort
            print("verify_apply: dashboard re-render skipped (%s)" % e, file=sys.stderr)

    # --- attack_surface.json (the UI model) --------------------------------
    asf_path = os.path.join(run, "attack_surface.json")
    asf = _load(asf_path)
    if asf:
        for key in ("findings", "ai_findings"):
            if isinstance(asf.get(key), list):
                _apply(asf[key], by_id, by_title)
        asf["verification"] = _summary(counts, verify)
        _dump(asf_path, asf)

    print("verify_apply: confirmed %d · likely %d · needs-review %d · false-positive %d "
          "-> findings.json, dashboard.html, attack_surface.json"
          % (counts["CONFIRMED"], counts["LIKELY"], counts["NEEDS_REVIEW"],
             counts["FALSE_POSITIVE"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
