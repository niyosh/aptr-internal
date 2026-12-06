#!/usr/bin/env python3
# ==========================================================================
# postex.py  -  Post-exploitation as ASSESSMENT + PROOF-OF-ACCESS (gated).
#
# Once a foothold is confirmed, a professional engagement demonstrates IMPACT —
# it does not steal the data. This module rides the channels APTR can actually
# drive (today: the SQL-injection channel via sqlmap) to produce that proof,
# through the same safety funnel as exploit.py (scope -> authz gate -> checked
# argv -> bounded run -> proof + audit):
#
#   proof_access : read ONE small, non-sensitive proof file (from a FIXED
#                  allowlist — /etc/hostname, /etc/issue, win.ini) to prove
#                  file-read access. The target file is NOT operator/AI-chosen,
#                  so this can never be turned into "read /etc/shadow" or dump a
#                  database.
#   postex_enum  : enumerate the account's PRIVILEGE level (current user, DBA
#                  status, granted privileges) — proof of how far the access
#                  reaches. Never dumps table data.
#
# Deliberately NOT here: bulk data exfiltration, persistence/backdoors, lateral
# compromise. Those are the `destructive` class the gate hard-blocks. Driving a
# generic command channel / C2 session is also intentionally out of scope.
# ==========================================================================
import importlib.util
import os
import re

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("exploit", os.path.join(_HERE, "exploit.py"))
exploit = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(exploit)

# Fixed allowlist of harmless proof-of-read files. NOT caller-extensible.
ALLOWED_PROOF_FILES = {
    "/etc/hostname", "/etc/issue", "/etc/os-release",
    "C:\\Windows\\win.ini", "C:/Windows/win.ini",
}
DEFAULT_PROOF_FILE = "/etc/hostname"


def _build_proof_access(target, args):
    args = args or {}
    channel = str(args.get("channel") or "sql").lower()
    if channel != "sql":
        # Other channels need a session/C2 layer APTR intentionally does not ship.
        raise ValueError("proof_access supports the 'sql' channel only")
    url = exploit._need_url(target)
    proof_file = str(args.get("proof_file") or DEFAULT_PROOF_FILE)
    if proof_file not in ALLOWED_PROOF_FILES:
        raise ValueError("proof_file must be one of the fixed allowlist")
    # sqlmap file-read of a single, harmless file — proves read access.
    argv = ["sqlmap", "-u", url, "--batch", "--disable-coloring",
            "--file-read", proof_file]
    def parse(out):
        if re.search(r"the local file .* has been saved|files? saved to|has been written",
                     out or "", re.I):
            return "file-read proven: %s" % proof_file
        return ""
    return argv, parse


def _build_postex_enum(target, args):
    args = args or {}
    channel = str(args.get("channel") or "sql").lower()
    if channel != "sql":
        raise ValueError("postex_enum supports the 'sql' channel only")
    url = exploit._need_url(target)
    # Privilege enumeration only — identity + DBA + granted privileges. No data.
    argv = ["sqlmap", "-u", url, "--batch", "--disable-coloring",
            "--current-user", "--is-dba", "--privileges"]
    def parse(out):
        bits = []
        m = re.search(r"current user:\s*'([^']+)'", out or "", re.I)
        if m:
            bits.append("user=%s" % m.group(1))
        m = re.search(r"current user is DBA:\s*(\w+)", out or "", re.I)
        if m:
            bits.append("dba=%s" % m.group(1))
        if re.search(r"privileges:", out or "", re.I):
            bits.append("privileges enumerated")
        return ("privilege level proven (" + ", ".join(bits) + ")") if bits else ""
    return argv, parse


BUILDERS = {
    "proof_access": _build_proof_access,
    "postex_enum": _build_postex_enum,
}


def run_action(az, action, target, args=None, runner=None, scope_ok=None,
               req_id=None, proof_dir=None, timeout=600):
    """Run a post-ex action through the shared safety funnel (post-ex builders)."""
    return exploit.run_action(az, action, target, args=args, runner=runner,
                              scope_ok=scope_ok, req_id=req_id,
                              proof_dir=proof_dir, timeout=timeout,
                              builders=BUILDERS)
