#!/usr/bin/env python3
# ==========================================================================
# cvss.py  -  Deterministic CVSS v3.1 base-score engine.
#
# Heuristic severity labels ("HIGH", "MEDIUM") are coarse. When a finding or its
# CVE carries a CVSS v3.1 vector string, this module derives the exact base
# score and the standard qualitative band from the published FIRST.org
# specification (https://www.first.org/cvss/v3.1/specification-document) — no
# network, no third-party library, no lookup table beyond the spec constants.
#
# Public API:
#   parse_vector(vec)      -> dict of metric->value (raises ValueError if bad)
#   base_score(vec)        -> float 0.0..10.0 (CVSS v3.1 base)
#   severity_band(score)   -> "CRITICAL|HIGH|MEDIUM|LOW|INFO"
#   score_and_band(vec)    -> (score, band)
#
# Recon-only note: a CVSS score describes a vulnerability's *potential* impact.
# APTR reports it as detection intelligence, never as an exploited outcome.
# ==========================================================================
import math
import re

# --- Spec constant tables (CVSS v3.1, section 7.4) -----------------------
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.00}
# Privileges Required is scope-dependent: the changed-scope column applies when
# Scope=Changed (the extra reach a scope change grants a low/high-priv attacker).
_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.50},
}

# Base metric -> allowed values. Mandatory metrics only (temporal/environmental
# are intentionally out of scope for a base-score engine).
_METRICS = {
    "AV": set(_AV), "AC": set(_AC), "PR": {"N", "L", "H"},
    "UI": set(_UI), "S": {"U", "C"},
    "C": set(_CIA), "I": set(_CIA), "A": set(_CIA),
}

# Value side is permissive (base metric values are single letters, but the
# optional CVSS version token carries "3.1"); unknown metrics are dropped below.
_VECTOR_TOKEN = re.compile(r"^([A-Za-z]+):([0-9A-Za-z.]+)$")


def parse_vector(vec):
    """Parse a CVSS v3.x base vector into {metric: value}.

    Accepts an optional 'CVSS:3.0/' or 'CVSS:3.1/' prefix. Ignores temporal and
    environmental metrics if present (only base metrics are scored). Raises
    ValueError when a mandatory base metric is missing or a value is invalid.
    """
    if not vec or not isinstance(vec, str):
        raise ValueError("empty CVSS vector")
    parts = [p for p in vec.strip().split("/") if p]
    metrics = {}
    for part in parts:
        m = _VECTOR_TOKEN.match(part)
        if not m:
            raise ValueError("malformed vector token: %r" % part)
        key, val = m.group(1), m.group(2)
        if key == "CVSS":            # version prefix, e.g. CVSS:3.1
            continue
        if key not in _METRICS:      # temporal/environmental/unknown -> ignore
            continue
        if val not in _METRICS[key]:
            raise ValueError("invalid value %s for metric %s" % (val, key))
        metrics[key] = val
    missing = [k for k in _METRICS if k not in metrics]
    if missing:
        raise ValueError("missing base metrics: %s" % ",".join(sorted(missing)))
    return metrics


def _roundup(x):
    """CVSS v3.1 Roundup: smallest number to 1 decimal place that is >= x.

    Implemented per the spec's integer form to avoid binary-float artefacts.
    """
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def base_score(vec):
    """CVSS v3.1 base score (0.0..10.0) for a vector string or parsed dict."""
    m = vec if isinstance(vec, dict) else parse_vector(vec)
    scope_changed = m["S"] == "C"

    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    pr = _PR["C" if scope_changed else "U"][m["PR"]]
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]

    if impact <= 0:
        return 0.0
    raw = impact + exploitability
    if scope_changed:
        raw *= 1.08
    return _roundup(min(raw, 10.0))


# CVSS v3.1 qualitative rating scale (section 5), mapped to APTR's vocabulary.
def severity_band(score):
    """Map a 0..10 base score to APTR's severity label."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "INFO"
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s >= 0.1:
        return "LOW"
    return "INFO"


def score_and_band(vec):
    s = base_score(vec)
    return s, severity_band(s)


# Nominal 0..10 score for a bare severity label (no vector available) — the
# midpoint-ish anchor of each band, so risk scoring degrades gracefully.
NOMINAL = {"CRITICAL": 9.5, "HIGH": 8.0, "MEDIUM": 5.5, "LOW": 3.0, "INFO": 1.0}


def nominal_score(severity):
    return NOMINAL.get(str(severity or "INFO").upper(), 1.0)


if __name__ == "__main__":  # pragma: no cover - tiny CLI convenience
    import sys
    if len(sys.argv) != 2:
        print("usage: cvss.py 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'")
        raise SystemExit(2)
    try:
        sc, band = score_and_band(sys.argv[1])
    except ValueError as e:
        print("error:", e)
        raise SystemExit(1)
    print("%.1f  %s" % (sc, band))
