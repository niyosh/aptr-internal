#!/usr/bin/env bash
# ==========================================================================
# lib/detect.sh  -  AI-prioritised, allowlisted TARGETED DETECTION runner.
#
# This is the "recon results -> feed a scanner -> targeted test" bridge. The
# planner (reporting/plan_detections.py) reads the structured scan results + AI
# triage and writes an ORDERED plan of detection jobs to $RUN/ai/detections.json.
# run_detections() executes them.
#
# SECURITY CONTRACT (read before touching this file):
#   * DETECTION ONLY. Every job is a non-exploitative check — vulnerability
#     *detection*, version/info disclosure, TLS hygiene. No exploitation, no
#     brute force, no password spraying, no DoS/fuzzing.
#   * DEFENCE IN DEPTH. The planner only emits safe jobs, AND this runner
#     RE-VALIDATES every job against a hard allowlist here. If detections.json
#     were ever tampered with, unsafe tags/scripts are still dropped.
#   * The AI influences WHICH targets and WHICH detection categories run — it
#     never supplies a raw command. nuclei tags are sanitised + deny-listed;
#     nmap NSE scripts are intersected with a fixed safe set; TLS is fixed.
# ==========================================================================

# nuclei tags that must NEVER run (active/destructive categories), matched after
# sanitising to [a-z0-9_-]. Everything else is allowed as a detection tag.
_DETECT_TAG_DENY='dos|denial|fuzz|fuzzing|intrusive|brute|bruteforce|spray|spraying|exploit|exploitation|malware|backdoor|c2|worm|miner'
# nuclei template categories always excluded via -etags (belt and braces).
_DETECT_NUCLEI_ETAGS='dos,fuzzing,intrusive,brute'
# The ONLY nmap NSE scripts the runner will run — all detection/info/version and
# safe vuln checks. A requested script not in this set is silently dropped.
_DETECT_NSE_SAFE='banner,ssl-cert,ssl-enum-ciphers,ssl-dh-params,ssl-known-key,ssl-heartbleed,ssl-poodle,ssl-ccs-injection,http-title,http-headers,http-server-header,http-methods,http-security-headers,http-robots.txt,http-git,http-open-proxy,ssh2-enum-algos,ssh-hostkey,ftp-anon,ftp-syst,smtp-commands,smtp-open-relay,smtp-ntlm-info,dns-recursion,dns-nsid,snmp-info,snmp-sysdescr,rdp-ntlm-info,rdp-enum-encryption,nbstat,smb-protocols,smb2-security-mode,smb-os-discovery,vnc-info,vnc-title,mysql-info,ms-sql-info,mongodb-info,mongodb-databases,redis-info,rsync-list-modules,rpcinfo,nfs-showmount,ldap-rootdse,ike-version,vulners'

# --- Sanitisers (the security boundary; unit-tested by tools/check.sh) ------
# stdin: comma/space/newline tags -> stdout: safe, lowercased, deny-filtered CSV.
_detect_safe_tags() {
  tr ',[:space:]' '\n' | tr 'A-Z' 'a-z' | grep -oE '[a-z0-9_-]+' \
    | grep -vE "^(${_DETECT_TAG_DENY})$" | sort -u | paste -sd, - | sed 's/^,//; s/,$//'
}
# stdin: requested script names -> stdout: only those in the safe set, CSV.
_detect_safe_scripts() {
  local safe=",${_DETECT_NSE_SAFE}," s out=()
  while read -r s; do
    s=$(printf '%s' "$s" | tr 'A-Z' 'a-z' | grep -oE '[a-z0-9_.-]+' | head -1)
    [[ -n "$s" && "$safe" == *",$s,"* ]] && out+=("$s")
  done < <(tr ',[:space:]' '\n')
  (( ${#out[@]} )) && printf '%s\n' "${out[@]}" | sort -u | paste -sd, -
}

# --- Per-type executors ----------------------------------------------------
_detect_jq() { jq -r "$1" "$2" 2>/dev/null; }

_detect_run_nuclei() {   # <plan> <idx> <id> <outdir>
  local plan="$1" i="$2" id="$3" od="$4"
  have nuclei || { warn "detect[$id]: nuclei missing — skipping."; return 0; }
  local tf; tf=$(mktemp)
  _detect_jq ".jobs[$i].targets[]?" "$plan" | grep -E '^https?://' | sort -u > "$tf"
  [[ -s "$tf" ]] || { rm -f "$tf"; warn "detect[$id]: no valid targets."; return 0; }
  local tags sev
  tags=$(_detect_jq ".jobs[$i].params.tags // empty" "$plan" | _detect_safe_tags)
  sev=$(_detect_jq ".jobs[$i].params.severity // \"high,critical\"" "$plan" \
        | tr -cd 'a-z,' )
  [[ -n "$sev" ]] || sev="high,critical"
  log "detect[$id]: nuclei on $(wc -l <"$tf") target(s)${tags:+ tags=$tags} sev=$sev"
  local -a targs=(nuclei -l "$tf" -severity "$sev" -etags "$_DETECT_NUCLEI_ETAGS"
                  -timeout "${NUCLEI_TIMEOUT:-10}" -retries 1 -rl "${NUCLEI_RATELIMIT:-100}"
                  -c 25 -o "$od/targeted/$id.txt" -stats)
  [[ -n "$tags" ]] && targs+=(-tags "$tags")
  "${targs[@]}" >/dev/null 2>&1 || true
  [[ -s "$od/targeted/$id.txt" ]] && warn "detect[$id]: hits -> $od/targeted/$id.txt"
  rm -f "$tf"
}

_detect_run_nse() {   # <plan> <idx> <id> <outdir>
  local plan="$1" i="$2" id="$3" od="$4"
  have nmap || { warn "detect[$id]: nmap missing — skipping."; return 0; }
  local host port scripts
  host=$(_detect_jq ".jobs[$i].target // empty" "$plan" | grep -oE '^[0-9.]+' | head -1)
  port=$(_detect_jq ".jobs[$i].params.port // empty" "$plan" | grep -oE '^[0-9]+' | head -1)
  scripts=$(_detect_jq ".jobs[$i].params.scripts // empty" "$plan" | _detect_safe_scripts)
  { [[ -n "$host" && -n "$port" && -n "$scripts" ]]; } || { warn "detect[$id]: incomplete/no safe scripts — skipping."; return 0; }
  log "detect[$id]: nmap NSE $host:$port ($scripts)"
  $(priv) nmap -Pn -p"$port" --script "$scripts" "$host" \
    -oN "$od/targeted/$id.txt" >/dev/null 2>&1 || true
}

_detect_run_tls() {   # <plan> <idx> <id> <outdir>
  local plan="$1" i="$2" id="$3" od="$4"
  local hp host port
  hp=$(_detect_jq ".jobs[$i].target // empty" "$plan")
  host=${hp%%:*}; port=${hp##*:}; [[ "$port" == "$host" || -z "$port" ]] && port=443
  [[ -n "$host" ]] || { warn "detect[$id]: no TLS target."; return 0; }
  if have testssl.sh || have testssl; then
    local TS; TS=$(command -v testssl.sh || command -v testssl)
    log "detect[$id]: testssl $host:$port"
    "$TS" --quiet --color 0 --severity LOW "$host:$port" > "$od/targeted/$id.txt" 2>/dev/null || true
  elif have nmap; then
    log "detect[$id]: nmap ssl NSE $host:$port"
    $(priv) nmap -Pn -p"$port" --script "ssl-enum-ciphers,ssl-cert,ssl-dh-params" "$host" \
      -oN "$od/targeted/$id.txt" >/dev/null 2>&1 || true
  fi
}

# --- The runner ------------------------------------------------------------
# run_detections <output-dir>  -  execute the plan at $RUN/ai/detections.json.
run_detections() {
  local od="${1:-$RUN/07-vuln}"
  local plan="$RUN/ai/detections.json"
  { [[ -s "$plan" ]] && have jq; } || { warn "No detection plan ($plan) or jq missing — skipping targeted detections."; return 0; }
  mkdir -p "$od/targeted"
  local n; n=$(jq '.jobs | length' "$plan" 2>/dev/null || echo 0)
  [[ "$n" -gt 0 ]] || { log "Detection plan is empty — nothing to run."; return 0; }
  log "Running $n AI-prioritised targeted detection job(s) — DETECTION ONLY."
  local i id type
  for ((i=0; i<n; i++)); do
    id=$(jq -r ".jobs[$i].id // \"job$i\"" "$plan" 2>/dev/null | tr -cd 'A-Za-z0-9_.-'); id=${id:-job$i}
    type=$(jq -r ".jobs[$i].type // empty" "$plan" 2>/dev/null)
    case "$type" in
      nuclei) _detect_run_nuclei "$plan" "$i" "$id" "$od" ;;
      nse)    _detect_run_nse    "$plan" "$i" "$id" "$od" ;;
      tls)    _detect_run_tls    "$plan" "$i" "$id" "$od" ;;
      *)      warn "detect[$id]: unknown/unsafe job type '$type' — refused." ;;
    esac
  done
  ok "Targeted detections complete -> $od/targeted/"
}
