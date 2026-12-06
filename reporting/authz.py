#!/usr/bin/env python3
# ==========================================================================
# authz.py  -  The safety/authorization layer for ACTIVE actions.
#
# APTR's agent brain (agent.py) already enforces the deterministic gate: an
# action must be in the catalog, aimed at a discovered target, in scope, and
# well-formed. This module adds the second half needed once the toolkit goes
# beyond recon into exploitation / post-exploitation: a HUMAN-IN-THE-LOOP
# authorization gate on anything that changes state or is irreversible.
#
# Model:
#   * Every action has a RISK CLASS: passive < active < exploit < postex <
#     destructive.
#   * A POLICY maps each class to a verdict: allow (auto) | gate (needs a human
#     approval) | block (never, by this tool).
#   * Defaults: passive->allow, active->gate, exploit->gate, postex->gate,
#     destructive->BLOCK. Destructive (bulk exfiltration, persistence/backdoors,
#     anything that damages or steals) is hard-blocked and cannot be promoted to
#     allow — the tool will not autonomously perform those.
#   * DRY-RUN is the default: nothing executes unless dry_run is explicitly off.
#   * A kill-switch (agent/STOP file or AGENT_KILL=1) halts everything.
#   * Every decision is written to an append-only audit log (agent/audit.jsonl),
#     and gated actions land in an approval queue the operator (CLI or UI)
#     approves or denies before they can run.
#
# Pure stdlib, offline, fully testable. This is the checkpoint that keeps an
# autonomous plan lawful: the agent may PLAN the whole kill chain, but a human
# authorizes each act that cannot be undone.
# ==========================================================================
import json
import os
import time
import uuid

# Risk classes, low -> high. Ordering is used for policy comparisons + display.
CLASSES = ("passive", "active", "exploit", "postex", "destructive")
_RANK = {c: i for i, c in enumerate(CLASSES)}

# Action -> risk class. Recon/confirmation actions mirror agent.py's catalog;
# the exploitation / post-ex actions are added by later phases. Anything that
# writes to, persists on, or steals from a target is `destructive` (blocked).
ACTION_CLASS = {
    # passive (safe, read-only probing)
    "waf_check": "passive", "exposure_check": "passive", "tls_audit": "passive",
    "nuclei_scan": "passive",
    # active (attack traffic, non-destructive)
    "service_probe": "active", "api_scan": "active", "zap_scan": "active",
    "confirm_xss": "active", "confirm_sqli": "active",
    # exploit (weaponised — can alter a target; always gated)
    "exploit_sqli": "exploit", "exploit_cve": "exploit", "cred_test": "exploit",
    # post-exploitation (assessment + proof of access on an authorised host)
    "postex_enum": "postex", "proof_access": "postex",
    # destructive — hard blocked (documented here to mark the boundary)
    "persist": "destructive", "exfil": "destructive", "wipe": "destructive",
    "ransom": "destructive", "lateral_compromise": "destructive",
}

DEFAULT_POLICY = {
    "passive": "allow", "active": "gate", "exploit": "gate",
    "postex": "gate", "destructive": "block",
}

VERDICTS = ("allow", "gate", "block")


def classify(action):
    """Risk class for an action name; unknown actions are treated as exploit
    (gated) rather than allowed, so a new capability is never auto-run."""
    return ACTION_CLASS.get(action, "exploit")


class Decision:
    __slots__ = ("verdict", "cls", "reason", "action", "target", "req_id")

    def __init__(self, verdict, cls, reason, action="", target="", req_id=None):
        self.verdict = verdict
        self.cls = cls
        self.reason = reason
        self.action = action
        self.target = target
        self.req_id = req_id

    def to_dict(self):
        return {"verdict": self.verdict, "class": self.cls, "reason": self.reason,
                "action": self.action, "target": self.target, "req_id": self.req_id}


class Authorizer:
    def __init__(self, run_dir, policy=None, dry_run=True, enabled_classes=None):
        self.run_dir = run_dir
        self.agent_dir = os.path.join(run_dir, "agent")
        os.makedirs(self.agent_dir, exist_ok=True)
        self.dry_run = dry_run
        # Operator may pre-authorise gate-classes in bulk (a lab convenience) —
        # EXCEPT destructive, which can never be promoted to allow.
        self.enabled_classes = set(enabled_classes or ())
        self.enabled_classes.discard("destructive")
        self.policy = dict(DEFAULT_POLICY)
        if policy:
            for cls, verdict in policy.items():
                if cls == "destructive":
                    continue          # cannot be relaxed
                if cls in self.policy and verdict in VERDICTS:
                    self.policy[cls] = verdict

    # ---- Paths ----------------------------------------------------------
    @property
    def audit_path(self):
        return os.path.join(self.agent_dir, "audit.jsonl")

    @property
    def approvals_path(self):
        return os.path.join(self.agent_dir, "approvals.jsonl")

    @property
    def stop_path(self):
        return os.path.join(self.agent_dir, "STOP")

    # ---- Kill-switch ----------------------------------------------------
    def killed(self):
        return os.path.exists(self.stop_path) or os.environ.get("AGENT_KILL") == "1"

    def kill(self, reason="operator kill-switch"):
        with open(self.stop_path, "w", encoding="utf-8") as fh:
            fh.write(reason + "\n")
        self.audit("kill", reason=reason)

    # ---- Audit ----------------------------------------------------------
    def audit(self, event, **fields):
        rec = {"ts": _now(), "event": event}
        rec.update(fields)
        with open(self.audit_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return rec

    def audit_records(self):
        return _read_jsonl(self.audit_path)

    # ---- Authorization --------------------------------------------------
    def effective_verdict(self, cls):
        base = self.policy.get(cls, "block")
        if base == "gate" and cls in self.enabled_classes:
            return "allow"        # operator pre-authorised this class
        return base

    def authorize(self, action, target, meta=None):
        """Classify + apply policy + kill-switch. Returns a Decision. For a
        `gate` verdict this also enqueues an approval request (req_id set)."""
        cls = classify(action)
        if self.killed():
            d = Decision("block", cls, "kill-switch engaged", action, target)
            self.audit("blocked", action=action, target=target, cls=cls,
                       reason=d.reason)
            return d
        verdict = self.effective_verdict(cls)
        if verdict == "block":
            reason = ("destructive class is hard-blocked"
                      if cls == "destructive" else "blocked by policy")
            d = Decision("block", cls, reason, action, target)
            self.audit("blocked", action=action, target=target, cls=cls, reason=reason)
            return d
        if verdict == "allow":
            d = Decision("allow", cls, "auto-authorised (%s)" % cls, action, target)
            self.audit("authorized", action=action, target=target, cls=cls,
                       verdict="allow")
            return d
        # gate -> enqueue for human approval
        req_id = self.request_approval(action, target, cls, meta or {})
        return Decision("gate", cls, "awaiting operator approval", action, target,
                        req_id=req_id)

    # ---- Approval queue -------------------------------------------------
    def request_approval(self, action, target, cls, meta):
        req_id = uuid.uuid4().hex[:12]
        rec = {"req_id": req_id, "ts": _now(), "action": action, "target": target,
               "class": cls, "state": "pending", "meta": meta}
        _append_jsonl(self.approvals_path, rec)
        self.audit("gated", req_id=req_id, action=action, target=target, cls=cls)
        return req_id

    def pending_approvals(self):
        latest = self._approval_states()
        return [r for r in latest.values() if r.get("state") == "pending"]

    def _approval_states(self):
        """Fold the approvals journal into the latest state per req_id."""
        latest = {}
        for rec in _read_jsonl(self.approvals_path):
            rid = rec.get("req_id")
            if not rid:
                continue
            prev = latest.get(rid, {})
            prev.update(rec)
            latest[rid] = prev
        return latest

    def decide(self, req_id, approve, operator="operator", note=""):
        """Record an operator approve/deny for a queued request."""
        states = self._approval_states()
        if req_id not in states:
            return False
        state = "approved" if approve else "denied"
        _append_jsonl(self.approvals_path,
                      {"req_id": req_id, "ts": _now(), "state": state,
                       "operator": operator, "note": note})
        self.audit(state, req_id=req_id, operator=operator, note=note)
        return True

    def existing_request(self, action, target):
        """The most recent approval request for this (action, target), if any —
        so re-planning reuses it instead of enqueueing a duplicate."""
        match = None
        for rec in _read_jsonl(self.approvals_path):
            if rec.get("action") == action and rec.get("target") == target \
                    and rec.get("req_id"):
                match = rec["req_id"]
        return match

    def approval_state(self, req_id):
        return self._approval_states().get(req_id, {}).get("state", "unknown")

    def is_approved(self, req_id):
        return self.approval_state(req_id) == "approved"

    # ---- Execution gate -------------------------------------------------
    def can_execute(self, action, target, req_id=None):
        """Final gate a runner calls immediately before doing anything.
        Returns (ok: bool, reason: str). Enforces kill-switch, policy verdict,
        approval-for-gated, and dry-run."""
        if self.killed():
            return False, "kill-switch engaged"
        cls = classify(action)
        verdict = self.effective_verdict(cls)
        if verdict == "block":
            return False, "blocked (%s)" % cls
        if verdict == "gate":
            if not req_id or not self.is_approved(req_id):
                return False, "requires operator approval (not approved)"
        if self.dry_run:
            return False, "dry-run (no execution)"
        return True, "authorised"

    def record_execution(self, action, target, result="", ok=True, req_id=None):
        self.audit("executed" if ok else "execute_failed", action=action,
                   target=target, req_id=req_id, result=str(result)[:400], ok=ok)


# ---- helpers -------------------------------------------------------------
def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"


def _append_jsonl(path, rec):
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def _read_jsonl(path):
    out = []
    if os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                ln = ln.strip()
                if ln:
                    try:
                        out.append(json.loads(ln))
                    except ValueError:
                        pass
    return out


# ---- CLI (operator drives the approval queue) ----------------------------
def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Active-action authorization gate.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("pending", "audit"):
        s = sub.add_parser(name); s.add_argument("-i", required=True)
    for name in ("approve", "deny"):
        s = sub.add_parser(name); s.add_argument("-i", required=True)
        s.add_argument("--req", required=True); s.add_argument("--note", default="")
    s = sub.add_parser("kill"); s.add_argument("-i", required=True)
    s = sub.add_parser("classify"); s.add_argument("--action", required=True)
    args = ap.parse_args(argv)

    if args.cmd == "classify":
        print("%s -> %s" % (args.action, classify(args.action)))
        return 0

    az = Authorizer(args.i)
    if args.cmd == "pending":
        for r in az.pending_approvals():
            print("%s  %s -> %s  [%s]" % (r["req_id"], r["action"],
                                          r["target"], r["class"]))
        return 0
    if args.cmd == "audit":
        for r in az.audit_records():
            print(json.dumps(r, ensure_ascii=False))
        return 0
    if args.cmd in ("approve", "deny"):
        ok = az.decide(args.req, approve=(args.cmd == "approve"), note=args.note)
        print("%s %s" % (args.cmd, "ok" if ok else "unknown req_id"))
        return 0 if ok else 1
    if args.cmd == "kill":
        az.kill()
        print("kill-switch engaged")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
