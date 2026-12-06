#!/usr/bin/env python3
# ==========================================================================
# agent.py  -  Brain of the autonomous agent loop (pure, offline, testable).
#
# The loop in lib/agent.sh is deliberately thin: it asks the AI for the next
# actions, and this module does everything that must be SAFE and deterministic:
#
#   build-state : summarise current knowledge (targets, findings, history) from
#                 the run dir -> agent/state.json  (the AI's situational input)
#   validate    : take the AI's proposed plan and APPROVE only actions that are
#                 (a) in the whitelisted catalog, (b) aimed at a target we already
#                 discovered, (c) inside scope, (d) allowed under PASSIVE_ONLY,
#                 and (e) well-formed -> agent/validated.json
#   record      : append an executed action + its result to agent/history.jsonl
#
# The AI never gets to run a command. It picks an action NAME + a target from
# what we already know; bash maps that to a fixed, parameter-checked tool call.
# This is the whole safety model — no eval, no free-form shell, scope enforced
# deterministically (reusing scopefilter's Scope), active actions gated.
# ==========================================================================
import argparse
import json
import os
import re
import sys
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scopefilter  # noqa: E402  (same dir; provides the deterministic Scope)

# ---- Whitelisted action catalog -------------------------------------------
# active=True actions send attack traffic (gated by PASSIVE_ONLY). target is the
# kind of identifier the action operates on. args maps optional arg -> regex.
CATALOG = {
    "waf_check":      {"desc": "Detect WAF/CDN fronting a web root", "active": False,
                       "target": "url", "args": {}},
    "exposure_check": {"desc": "Probe high-value exposed paths on a web root", "active": False,
                       "target": "url", "args": {}},
    "tls_audit":      {"desc": "Audit TLS/SSL of a host:port", "active": False,
                       "target": "host", "args": {}},
    "nuclei_scan":    {"desc": "Run nuclei templates against a URL (optionally tag-focused)",
                       "active": False, "target": "url", "args": {"tags": r"^[a-z0-9,_-]{0,120}$"}},
    "service_probe":  {"desc": "nmap -sCV a host to (re)fingerprint services", "active": True,
                       "target": "host", "args": {"ports": r"^[0-9,\-]{0,60}$"}},
    "api_scan":       {"desc": "Scan a discovered OpenAPI/Swagger endpoint", "active": True,
                       "target": "url", "args": {}},
    "zap_scan":       {"desc": "OWASP ZAP scan a web root", "active": True,
                       "target": "url", "args": {}},
    "confirm_xss":    {"desc": "Confirm reflected XSS on a URL with dalfox", "active": True,
                       "target": "url", "args": {}},
    "confirm_sqli":   {"desc": "Confirm SQLi on a URL with sqlmap (batch, read-only)", "active": True,
                       "target": "url", "args": {}},
}


def _load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def _lines(path, limit=5000):
    out = []
    if os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as fh:
            for i, ln in enumerate(fh):
                if i >= limit:
                    break
                ln = ln.strip()
                if ln:
                    out.append(ln)
    return out


def _host(target):
    t = (target or "").strip()
    if "://" in t:
        return (urlsplit(t).hostname or "").lower()
    if t.count(":") == 1 and t.rsplit(":", 1)[1].isdigit():
        t = t.rsplit(":", 1)[0]
    return t.lower().rstrip(".")


# ---- State ----------------------------------------------------------------
def build_state(run, mode, max_steps):
    web = os.path.join(run, "04-web")
    findings = []
    fj = _load(os.path.join(run, "findings.json")) or {}
    for f in (fj.get("findings") or [])[:60]:
        findings.append({k: f.get(k) for k in
                         ("id", "severity", "title", "verdict", "confidence",
                          "exploit_available", "waf_fronted") if f.get(k) is not None})
    # discovered API specs = exposed swagger/openapi URLs
    specs = [ln.split()[-1] for ln in _lines(os.path.join(web, "exposures.txt"))
             if re.search(r"swagger|openapi|api-docs", ln, re.I)]
    history = []
    hpath = os.path.join(run, "agent", "history.jsonl")
    if os.path.isfile(hpath):
        for ln in _lines(hpath):
            try:
                history.append(json.loads(ln))
            except Exception:
                pass
    return {
        "run": os.path.abspath(run), "mode": mode,
        "step": len(history) + 1,
        "budget": {"max_steps": max_steps, "used": len(history)},
        "targets": {
            "web_roots": _lines(os.path.join(run, "web_urls.txt"), 500),
            "hosts": _lines(os.path.join(run, "live_hosts.txt"), 500),
            "api_specs": sorted(set(specs))[:50],
        },
        "findings": findings,
        "actions_done": [{"action": h.get("action"), "target": h.get("target"),
                          "step": h.get("step")} for h in history],
    }


# ---- Validation (the safety gate) -----------------------------------------
def _known_targets(state):
    t = state.get("targets", {})
    urls = set(t.get("web_roots", []) or []) | set(t.get("api_specs", []) or [])
    hosts = set(t.get("hosts", []) or [])
    # a URL's host also counts as a known host, and vice-versa
    host_set = {_host(u) for u in urls} | {_host(h) for h in hosts}
    return urls, hosts, host_set


def _scope_from(run, scope_file):
    scope = scopefilter.Scope()
    for entry in scopefilter._clean(scope_file):
        scope.add(entry)
    for allow in ("live_hosts.txt", "domain_targets.txt"):
        for entry in scopefilter._clean(os.path.join(run, allow)):
            scope.add(entry)
    return scope


def validate_plan(state, plan, scope, passive_only):
    urls, hosts, host_set = _known_targets(state)
    done = {(a.get("action"), a.get("target")) for a in state.get("actions_done", [])}
    approved, rejected = [], []
    for a in (plan.get("actions") or []):
        name = a.get("action")
        target = (a.get("target") or "").strip()
        args = a.get("args") or {}
        spec = CATALOG.get(name)
        reason = None
        if not spec:
            reason = "not in action catalog"
        elif not target:
            reason = "no target"
        elif spec["target"] == "url" and target not in urls:
            reason = "url is not a discovered target"
        elif spec["target"] == "host" and _host(target) not in host_set:
            reason = "host is not a discovered target"
        elif not scope.contains(_host(target)):
            reason = "target host is OUT OF SCOPE"
        elif spec["active"] and passive_only:
            reason = "active action blocked by PASSIVE_ONLY"
        elif (name, target) in done:
            reason = "already performed this run"
        else:
            for k, v in args.items():
                pat = spec["args"].get(k)
                if pat is None:
                    reason = "unknown arg '%s'" % k
                    break
                if not re.fullmatch(pat, str(v)):
                    reason = "arg '%s' fails validation" % k
                    break
        if reason:
            rejected.append({"action": name, "target": target, "reason": reason})
        else:
            approved.append({"action": name, "target": target,
                             "args": args, "reason": a.get("reason", "")})
    return {"approved": approved, "rejected": rejected}


# ---- CLI ------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Autonomous agent brain (state + validation).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build-state"); b.add_argument("-i", required=True)
    b.add_argument("--mode", default="external"); b.add_argument("--max-steps", type=int, default=12)
    v = sub.add_parser("validate"); v.add_argument("-i", required=True)
    v.add_argument("--plan", required=True); v.add_argument("--scope", required=True)
    v.add_argument("--passive", action="store_true")
    r = sub.add_parser("record"); r.add_argument("-i", required=True)
    r.add_argument("--action", required=True); r.add_argument("--target", required=True)
    r.add_argument("--step", type=int, required=True); r.add_argument("--result", default="")
    c = sub.add_parser("catalog")
    args = ap.parse_args()

    if args.cmd == "catalog":
        print(json.dumps(CATALOG, indent=2)); return 0

    run = args.i
    os.makedirs(os.path.join(run, "agent"), exist_ok=True)

    if args.cmd == "build-state":
        state = build_state(run, args.mode, args.max_steps)
        with open(os.path.join(run, "agent", "state.json"), "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2, ensure_ascii=False)
        print("agent: state step %d/%d — %d web roots, %d hosts, %d findings"
              % (state["step"], state["budget"]["max_steps"],
                 len(state["targets"]["web_roots"]), len(state["targets"]["hosts"]),
                 len(state["findings"])))
        return 0

    if args.cmd == "validate":
        state = _load(os.path.join(run, "agent", "state.json")) or {}
        plan = _load(args.plan) or {}
        scope = _scope_from(run, args.scope)
        out = validate_plan(state, plan, scope, args.passive)
        with open(os.path.join(run, "agent", "validated.json"), "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=2, ensure_ascii=False)
        print("agent: %d action(s) approved, %d rejected"
              % (len(out["approved"]), len(out["rejected"])))
        for r_ in out["rejected"]:
            print("  reject %s -> %s: %s" % (r_["action"], r_["target"], r_["reason"]))
        return 0

    if args.cmd == "record":
        rec = {"action": args.action, "target": args.target, "step": args.step,
               "result": args.result[:400]}
        with open(os.path.join(run, "agent", "history.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return 0


if __name__ == "__main__":
    sys.exit(main())
