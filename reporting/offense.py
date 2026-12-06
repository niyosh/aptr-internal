#!/usr/bin/env python3
# ==========================================================================
# offense.py  -  Orchestrate the gated attack chain: plan -> approve -> execute.
#
# This is the operator workflow that ties the offensive layer together while
# keeping the human in the loop:
#
#   plan    : build the attack chain (chain_planner) and enqueue an approval
#             request for every non-passive step -> they appear in the UI/CLI
#             approval queue. Writes chain_plan.json (steps carry their req_id).
#   status  : show each step with its live approval state.
#   execute : run ONLY the steps the operator approved, each through the safety
#             funnel (scope -> gate -> checked argv -> bounded run -> proof).
#             DRY-RUN by default; real tools run only with --live. Honours the
#             kill-switch between every step.
#
# Deterministic scope comes from scopefilter (never the plan). Executors come
# from exploit.py / postex.py. Nothing here can run a destructive action — the
# gate blocks that class regardless.
# ==========================================================================
import argparse
import datetime
import importlib.util
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)


def _logger(run):
    """Append-only progress logger for the attack-chain execute, mirrored to
    <run>/offense.log so the UI can tail what is running live (like run.log)."""
    logp = os.path.join(run, "offense.log")

    def _log(msg):
        line = "[%s] %s" % (datetime.datetime.now().strftime("%H:%M:%S"), msg)
        try:
            with open(logp, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except Exception:
            pass
        print(line)
    return _log


def _mod(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


authz = _mod("authz")
exploit = _mod("exploit")
postex = _mod("postex")
chain_planner = _mod("chain_planner")
agent = _mod("agent")

EXPLOIT_ACTIONS = set(exploit.BUILDERS)
POSTEX_ACTIONS = set(postex.BUILDERS)


def _load_model(run):
    p = os.path.join(run, "attack_surface.json")
    if not os.path.isfile(p):
        return None
    with open(p, encoding="utf-8", errors="replace") as fh:
        return json.load(fh)


def _scope_ok(run, scope_file):
    scope = agent._scope_from(run, scope_file)
    return lambda host: scope.contains(host)


def plan(run, az=None, scope_file=None):
    """Build the chain and enqueue an approval request per non-passive step."""
    model = _load_model(run)
    if model is None:
        return None
    az = az or authz.Authorizer(run)
    chain = chain_planner.build_plan(model)
    for step in chain["steps"]:
        # Reuse an existing request for the same (action, target) so re-planning
        # (e.g. reopening the UI) never duplicates the approval queue.
        existing = az.existing_request(step["action"], step["target"])
        if existing:
            step["verdict"] = az.effective_verdict(step["class"])
            step["req_id"] = existing
            continue
        # authorize() enqueues gate-class steps and returns their req_id.
        d = az.authorize(step["action"], step["target"],
                         meta={"phase": step["phase"], "rationale": step["rationale"]})
        step["verdict"] = d.verdict
        step["req_id"] = d.req_id
    out = os.path.join(run, "chain_plan.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(chain, fh, indent=2)
    return chain


def _dispatch(action):
    if action in EXPLOIT_ACTIONS:
        return exploit.run_action
    if action in POSTEX_ACTIONS:
        return postex.run_action
    return None


def execute(run, az=None, scope_file=None, live=False, runner=None):
    """Run the approved steps of the current plan through the safety funnel."""
    chain = None
    p = os.path.join(run, "chain_plan.json")
    if os.path.isfile(p):
        with open(p, encoding="utf-8", errors="replace") as fh:
            chain = json.load(fh)
    if not chain:
        return {"ran": [], "skipped": [], "note": "no chain_plan.json — run plan first"}

    az = az or authz.Authorizer(run, dry_run=not live)
    az.dry_run = not live
    scope_ok = _scope_ok(run, scope_file or os.path.join(run, "scope.txt"))

    log = _logger(run)
    log("=== attack-chain execute (%s) — %d step(s) ==="
        % ("LIVE" if live else "DRY-RUN", len(chain["steps"])))

    ran, skipped = [], []
    for step in chain["steps"]:
        action, target = step.get("action", "?"), step.get("target", "?")
        if az.killed():
            log("  SKIP  %s %s — kill-switch engaged" % (action, target))
            skipped.append({**_slim(step), "reason": "kill-switch engaged"})
            continue
        req_id = step.get("req_id")
        if not (req_id and az.is_approved(req_id)):
            log("  SKIP  %s %s — not approved" % (action, target))
            skipped.append({**_slim(step), "reason": "not approved"})
            continue
        fn = _dispatch(step["action"])
        if not fn:
            log("  SKIP  %s %s — no executor" % (action, target))
            skipped.append({**_slim(step), "reason": "no executor"})
            continue
        log("▸ RUN   %s %s …" % (action, target))
        res = fn(az, step["action"], step["target"],
                 args=step.get("args") or step.get("meta") or {}, runner=runner,
                 scope_ok=scope_ok, req_id=req_id)
        log("  %s %s %s%s"
            % ("OK  " if res.get("ok") else "FAIL", action, target,
               (" — " + str(res.get("reason"))) if res.get("reason") else ""))
        if res.get("proof"):
            log("        proof: %s" % str(res["proof"])[:300])
        ran.append({**_slim(step), "ok": res["ok"], "executed": res["executed"],
                    "proof": res["proof"], "reason": res["reason"]})

    log("=== done: ran %d, skipped %d (%s) ==="
        % (len(ran), len(skipped), "LIVE" if live else "dry-run"))
    out = {"ran": ran, "skipped": skipped, "live": live}
    with open(os.path.join(run, "offense_results.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
    return out


def _slim(step):
    return {k: step.get(k) for k in ("order", "phase", "action", "target", "class")}


def status(run, az=None):
    p = os.path.join(run, "chain_plan.json")
    if not os.path.isfile(p):
        return []
    with open(p, encoding="utf-8", errors="replace") as fh:
        chain = json.load(fh)
    az = az or authz.Authorizer(run)
    rows = []
    for step in chain.get("steps", []):
        rid = step.get("req_id")
        rows.append({**_slim(step),
                     "approval": az.approval_state(rid) if rid else "n/a",
                     "req_id": rid})
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description="Orchestrate the gated attack chain.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "status"):
        s = sub.add_parser(name); s.add_argument("-i", required=True)
        s.add_argument("--scope", default=None)
    e = sub.add_parser("execute"); e.add_argument("-i", required=True)
    e.add_argument("--scope", default=None)
    e.add_argument("--live", action="store_true",
                   help="actually run tools (default: dry-run)")
    args = ap.parse_args(argv)
    run = args.i

    if args.cmd == "plan":
        chain = plan(run, scope_file=args.scope)
        if chain is None:
            print("offense: no attack_surface.json (skip)", file=sys.stderr)
            return 1
        s = chain["summary"]
        print("offense: planned %d step(s) — %s; approve them, then execute"
              % (chain["step_count"], s["by_authorization"]))
        return 0
    if args.cmd == "status":
        for r in status(run):
            print("%2s  %-8s %-13s %-30s [%s]" % (
                r["order"], r["phase"], r["action"], r["target"], r["approval"]))
        return 0
    if args.cmd == "execute":
        out = execute(run, scope_file=args.scope, live=args.live)
        print("offense: ran %d, skipped %d (%s)" % (
            len(out["ran"]), len(out["skipped"]),
            "LIVE" if args.live else "dry-run"))
        for r in out["ran"]:
            print("  %s %s -> %s" % (r["action"], r["target"],
                                     r["proof"] if r["executed"] else r["reason"]))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
