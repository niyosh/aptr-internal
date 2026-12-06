#!/usr/bin/env python3
# ==========================================================================
# chain_planner.py  -  Turn enriched findings into a proposed attack chain.
#
# The agent should PLAN the whole kill chain autonomously; a human authorises the
# acts. This module does the planning half, deterministically: it reads the
# enriched model (findings with ATT&CK technique, risk, CVEs, exploit
# availability) and proposes an ordered chain of candidate actions —
# exploitation of what recon confirmed, then post-exploitation proof-of-access —
# each mapped to a catalog action, tagged with its risk class, and annotated with
# the authorization verdict it would need (from authz.py). It never executes and
# never proposes a `destructive` action (those are blocked by the gate anyway).
#
# Output: <run>/chain_plan.json — the reviewable plan the operator approves step
# by step. Optionally also stamps `chain_plan` onto attack_surface.json.
#
# Usage: chain_planner.py -i <run-dir> [--apply] [-o chain_plan.json]
# ==========================================================================
import argparse
import importlib.util
import json
import os
import re
import sys
from urllib.parse import urlsplit

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load_mod(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


authz = _load_mod("authz")

_HOST_RE = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})", re.I)


def _target_of(f, kind, hosts=None):
    """Best-effort target for a finding: explicit field, then url/host parsed
    from an explicit field, the title, or the engagement's hosts. `kind` is
    'url' or 'host'.

    Crucially it NEVER parses the `evidence` field — that is a file path (e.g.
    05-db/db_nse.nmap), and treating "db_nse.nmap" as the domain nse.nmap put a
    bogus, out-of-scope target on every step."""
    if kind == "url":
        for src in (f.get("url"), f.get("target"), f.get("title")):
            m = _URL_IN_TEXT.search(str(src or ""))
            if m:
                url = m.group(0).rstrip(".,);'\"")
                if _valid_host(_host(url)):
                    return url
    # Resolve a host: explicit field -> IP in the title -> engagement host.
    host = None
    for key in ("host", "url", "target"):
        v = f.get(key)
        if v and _valid_host(_host(v)):
            host = _host(v)
            break
    if not host:
        m = _IP_RE.search(str(f.get("title") or ""))
        if m:
            host = m.group(0)
    if not host and hosts:
        host = hosts[0]
    if not host:
        return None
    return host if kind == "host" else ("https://%s/" % host)


# A "host" that is really a filename (…nse.nmap, foo.txt) must be rejected.
_FILE_EXT_RE = re.compile(
    r"\.(txt|nmap|gnmap|xml|json|log|html?|csv|md|pdf|jpe?g|png|zip|sarif|tsv|conf)$", re.I)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_IN_TEXT = re.compile(r"https?://[^\s()\"'<>]+", re.I)


def _valid_host(h):
    if not h:
        return False
    if _IP_RE.fullmatch(h):
        return True
    if _FILE_EXT_RE.search(h):
        return False                       # e.g. db_nse.nmap, exposures.txt
    return bool(re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", h, re.I))


def _host(v):
    t = str(v or "").strip()
    if "://" in t:
        return (urlsplit(t).hostname or "").lower()
    if t.count(":") == 1 and t.rsplit(":", 1)[1].isdigit():
        t = t.rsplit(":", 1)[0]
    return t.lower().rstrip(".")


def _techs(f):
    return {t.get("technique_id") for t in (f.get("attack") or [])}


def _hay(f):
    return " ".join(str(f.get(k) or "") for k in ("category", "title", "name"))


def _exploit_step_for(f):
    """Return (action, target_kind) proposing how to exploit a finding, or None
    if it isn't an exploitation candidate (a pure recon/info finding)."""
    hay = _hay(f)
    techs = _techs(f)
    verdict = str(f.get("verdict") or "").upper()
    # Don't propose exploiting a finding already judged a false positive.
    if verdict == "FALSE_POSITIVE":
        return None
    if re.search(r"\bsql|sqli|injection\b", hay, re.I) and "T1190" in techs:
        return ("exploit_sqli", "url")
    cves = f.get("cves") or ([f["cve"]] if f.get("cve") else [])
    if cves and f.get("exploit_available"):
        return ("exploit_cve", "host")
    if re.search(r"default cred|weak password|guessable|admin:admin", hay, re.I) \
            or "T1078" in techs:
        web = re.search(r"web|http|tomcat|manager|login|panel|cms|wordpress", hay, re.I)
        return ("cred_test", "url" if web else "host")
    return None


def build_plan(model):
    findings = model.get("findings") or []
    # The engagement's real hosts — used as the target fallback so a finding
    # without an explicit target aims at the actual scanned host, never a
    # filename parsed out of an evidence path.
    hosts = [h.get("ip") for h in (model.get("hosts") or [])
             if h.get("ip") and _valid_host(h["ip"])]
    az = authz.Authorizer.__new__(authz.Authorizer)   # policy-only, no run dir
    az.policy = dict(authz.DEFAULT_POLICY)
    az.enabled_classes = set()

    steps = []
    order = 0
    seen = set()

    def add(phase, action, target, rationale, depends_on=None, args=None):
        nonlocal order
        if not target or (action, target) in seen:
            return None
        seen.add((action, target))
        order += 1
        cls = authz.classify(action)
        step = {
            "order": order, "phase": phase, "action": action, "target": target,
            "class": cls,
            "authorization": az.policy.get(cls, "block"),
            "rationale": rationale,
            "args": args or {},          # carried through to the executor's builder
            "depends_on": depends_on or [],
        }
        steps.append(step)
        return order

    # Highest composite risk first — the chain leads with the best foothold.
    ranked = sorted(findings, key=lambda f: -((f.get("risk") or {}).get("score", 0)))
    for f in ranked:
        prop = _exploit_step_for(f)
        if not prop:
            continue
        action, kind = prop
        target = _target_of(f, kind, hosts)
        if not target:
            continue
        step_args = {}
        if action == "exploit_cve":
            # exploit_cve needs the specific CVE id, or its builder can't run.
            cves = f.get("cves") or ([f["cve"]] if f.get("cve") else [])
            cve = next((c for c in cves if str(c).upper().startswith("CVE-")), None)
            if not cve:
                continue                 # no CVE id -> not a runnable exploit_cve
            step_args = {"cve": str(cve).upper()}
        rid = add("exploit", action, target,
                  "Exploit candidate from finding: %s (risk %s)"
                  % (f.get("title", "?"), (f.get("risk") or {}).get("score", "?")),
                  args=step_args)
        if rid is None:
            continue
        # Post-exploitation proof rides the SQL-injection channel (sqlmap), the
        # only channel APTR can drive without a session/C2 layer. So it is only
        # proposed off a SQLi foothold, and reuses that step's URL — never a bare
        # host (which the postex builder can't turn into a sqlmap target).
        if action == "exploit_sqli":
            add("postex", "postex_enum", target,
                "Enumerate DB privileges via the confirmed SQLi channel",
                depends_on=[rid], args={"channel": "sql"})
            add("postex", "proof_access", target,
                "Prove file-read access via the confirmed SQLi channel",
                depends_on=[rid], args={"channel": "sql"})

    return {
        "schema": "aptr-chain-plan/1.0",
        "step_count": len(steps),
        "steps": steps,
        "summary": _summary(steps),
        "note": ("Proposed plan only. Every non-passive step requires operator "
                 "approval at run time; destructive actions are never proposed "
                 "or permitted."),
    }


def _summary(steps):
    by_class, by_phase, by_auth = {}, {}, {}
    for s in steps:
        by_class[s["class"]] = by_class.get(s["class"], 0) + 1
        by_phase[s["phase"]] = by_phase.get(s["phase"], 0) + 1
        by_auth[s["authorization"]] = by_auth.get(s["authorization"], 0) + 1
    return {"by_class": by_class, "by_phase": by_phase, "by_authorization": by_auth}


def _load(run):
    p = os.path.join(run, "attack_surface.json")
    if not os.path.isfile(p):
        return None, p
    with open(p, encoding="utf-8", errors="replace") as fh:
        return json.load(fh), p


def main(argv=None):
    ap = argparse.ArgumentParser(description="Propose an attack chain from findings.")
    ap.add_argument("-i", "--input", required=True)
    ap.add_argument("-o", "--out", default=None)
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args(argv)

    model, model_path = _load(args.input)
    if model is None:
        print("chain_planner: no attack_surface.json in %s (skip)" % args.input,
              file=sys.stderr)
        return 1
    plan = build_plan(model)
    out = args.out or os.path.join(args.input, "chain_plan.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(plan, fh, indent=2)
    if args.apply:
        model["chain_plan"] = plan
        with open(model_path, "w", encoding="utf-8") as fh:
            json.dump(model, fh, indent=2)
    s = plan["summary"]
    print("chain_planner: %d step(s) proposed — phases %s, auth %s -> %s%s" % (
        plan["step_count"], s["by_phase"], s["by_authorization"],
        os.path.relpath(out, args.input), " (applied)" if args.apply else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
