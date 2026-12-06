#!/usr/bin/env bash
# ==========================================================================
# 01-prep.sh  -  Preflight checks + build live_hosts.txt from scope.txt.
#                All IPs in scope are treated as reachable; no ping gating.
# ==========================================================================
set -euo pipefail
cd "$(dirname "$0")"
source ./config.sh
source ./lib/common.sh
require_scope
RUN="${RUN:?RUN not set — launch via run.sh}"

phase "Preflight"

# ---- Sub-task: scope validation ----------------------------------------------
# Internal targets are IPs only: a single IP, a CIDR, or an nmap-style last-octet
# range (a.b.c.d-e). Uses the shared scope_kind() so octet/prefix bounds are
# enforced (999.x and /33 are rejected here, not later inside nmap) and the
# accepted forms match both the README quick-start and external mode.
t_validate_scope() {
  log "Validating scope.txt (IP / CIDR / a.b.c.d-e range)"
  local line kind bad=()
  while read -r line; do
    [[ -n "$line" ]] || continue
    kind="$(scope_kind "$line")"
    case "$kind" in
      ip|cidr|range) : ;;
      domain) bad+=("$line   (hostnames are not allowed in internal mode — use IPs/CIDRs)") ;;
      *)      bad+=("$line") ;;
    esac
  done < <(clean_scope)
  if [[ ${#bad[@]} -gt 0 ]]; then
    err "scope.txt has invalid internal entries (need IP, CIDR, or a.b.c.d-e range):"
    printf '  %s\n' "${bad[@]}"
    exit 1
  fi
  ok "Scope entries: $(clean_scope | wc -l)"
}

# ---- Sub-task: preflight environment checks ----------------------------------
t_preflight() { preflight_checks; }

# ---- Sub-task: run manifest (audit / reproducibility) ------------------------
t_manifest() { write_run_manifest; }

# ---- Sub-task: tool checks ---------------------------------------------------
# Tool list comes from the single source of truth (lib/tools.sh / kit_tools), so
# this preflight and 00-setup can never drift. Required tools hard-fail; optional
# ones just warn (their phases skip gracefully).
t_check_tools() {
  log "Checking tools (source: lib/tools.sh)"
  local bin apt hint flag missing_req=() missing_opt=()
  while IFS=':' read -r bin apt hint flag; do
    [[ -n "$bin" ]] || continue
    have "$bin" && continue
    if [[ "$flag" == "req" ]]; then missing_req+=("$bin"); else missing_opt+=("$bin"); fi
  done < <(kit_tools internal)
  # sudo is required for the privileged scans (sudo nmap -sS / masscan).
  have sudo || missing_req+=("sudo")

  if [[ ${#missing_req[@]} -gt 0 ]]; then
    err "Missing REQUIRED tools: ${missing_req[*]}"
    err "Install with: ./00-setup.sh"
    exit 1
  fi
  [[ ${#missing_opt[@]} -gt 0 ]] && warn "Optional tools missing (their phases will skip): ${missing_opt[*]}"
  # Name-tolerant resolvers (handled outside kit_tools).
  httpx_bin >/dev/null 2>&1 || warn "ProjectDiscovery httpx not found (install httpx-toolkit) — web fingerprint degrades."
  nxc_bin   >/dev/null 2>&1 || warn "NetExec/CrackMapExec not found — SMB/AD enumeration degrades."
  cov_snapshot_tools   # record present/missing tools for the coverage report
  ok "Tool check complete"
}

# ---- Sub-task: build live host list ------------------------------------------
t_build_hosts() {
  log "Building live_hosts.txt from scope.txt"
  clean_scope | sort -u -t. -k1,1n -k2,2n -k3,3n -k4,4n > "$RUN/live_hosts.txt"
  ok "$(wc -l < "$RUN/live_hosts.txt") hosts loaded -> $RUN/live_hosts.txt"
  column "$RUN/live_hosts.txt" 2>/dev/null || cat "$RUN/live_hosts.txt"
}

task validate_scope "Validate scope.txt (IP/CIDR/range syntax)"     t_validate_scope
task check_tools    "Check required + optional tools are installed" t_check_tools
task preflight      "Preflight environment checks (sudo/DNS/disk)"  t_preflight
task build_hosts    "Build live_hosts.txt from scope"               t_build_hosts
task manifest       "Write run_metadata.json (audit / repro)"       t_manifest
run_tasks
