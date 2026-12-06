#!/usr/bin/env bash
# ==========================================================================
# lib/common.sh  -  Shared functions sourced by every module.
# ==========================================================================

# ---- Colours --------------------------------------------------------------
if [[ -t 1 ]]; then
  C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YEL=$'\e[33m'
  C_BLU=$'\e[34m'; C_CYN=$'\e[36m'; C_DIM=$'\e[2m'; C_RST=$'\e[0m'
else
  C_RED=; C_GRN=; C_YEL=; C_BLU=; C_CYN=; C_DIM=; C_RST=
fi

log()   { printf '%s[*]%s %s\n'  "$C_BLU" "$C_RST" "$*"; }
ok()    { printf '%s[+]%s %s\n'  "$C_GRN" "$C_RST" "$*"; }
warn()  { printf '%s[!]%s %s\n'  "$C_YEL" "$C_RST" "$*"; }
err()   { printf '%s[x]%s %s\n'  "$C_RED" "$C_RST" "$*" >&2; }
phase() { printf '\n%s===== %s =====%s\n' "$C_CYN" "$*" "$C_RST"; }

# Mask secrets (the AD password / NT hash entered at the CLI) in a command line
# before it is echoed to the screen or written to a log, so run.log never holds
# the credentials. Quoted patterns -> literal match (safe for passwords with
# glob chars like * ? [ ).
_redact_secrets() {
  local s="$1"
  [[ -n "${PASSWORD:-}" ]] && s="${s//"$PASSWORD"/********}"
  [[ -n "${NTHASH:-}"   ]] && s="${s//"$NTHASH"/********}"
  printf '%s' "$s"
}

# Log a command line then run it, tee'ing output to a logfile.
# Honours RUN_TIMEOUT (seconds): when set, the tool is run under a hard timeout
# (SIGTERM, then SIGKILL after 10s) so an unresponsive host/DC can never hang an
# unattended scan. The AD phases set this (see ad_timeouts_on).
run() {
  local logfile="$1"; shift
  local shown; shown="$(_redact_secrets "$*")"
  printf '%s$ %s%s\n' "$C_DIM" "$shown" "$C_RST"
  printf '$ %s\n' "$shown" >> "$logfile"
  if [[ -n "${RUN_TIMEOUT:-}" ]] && command -v timeout >/dev/null 2>&1; then
    timeout --preserve-status -k 10 "$RUN_TIMEOUT" "$@" 2>&1 | tee -a "$logfile"
  else
    "$@" 2>&1 | tee -a "$logfile"
  fi
  return "${PIPESTATUS[0]}"
}

# ---- Hard tool timeouts (the AD phases are the usual hang culprits) ----------
# ad_timeouts_on : called at the top of a phase that can hang on an unresponsive
# host/DC. Sets RUN_TIMEOUT (so every `run` call is capped) and builds a $TMO
# prefix array for the phase's DIRECT (non-run) tool calls:  "${TMO[@]}" tool …
# Tunable via AD_TIMEOUT (config.sh, default 180s). No-op prefix if `timeout`
# is unavailable.
ad_timeouts_on() {
  RUN_TIMEOUT="${AD_TIMEOUT:-180}"; export RUN_TIMEOUT AD_TIMEOUT
  if command -v timeout >/dev/null 2>&1; then
    TMO=(timeout --preserve-status -k 10 "${AD_TIMEOUT:-180}")
  else
    TMO=()
  fi
}

# ---- Skippable tool run (operator can abort JUST this tool) ----------------
# run_skip <logfile> <label> <cmd...>
# Like run(), but the operator can SKIP the currently-running tool and let the
# phase continue to its next step — without killing the whole scan. The UI's
# "Skip current tool" button (or, on the CLI, `touch $RUN/.control/skip`) drops
# a sentinel file; this wrapper notices it, terminates the tool, and returns 0
# so the sub-task framework moves on. Output routing + exit code match run():
# the tool's real PIPESTATUS is preserved on normal completion.
#
# While a tool runs, its human LABEL is written to $RUN/.control/current.label
# so the UI can show what is running. With no $RUN set (a phase run standalone)
# it degrades to a plain foreground run() — identical classic behaviour.
run_skip() {
  local logfile="$1" label="$2"; shift 2
  local shown; shown="$(_redact_secrets "$*")"
  printf '%s$ %s%s\n' "$C_DIM" "$shown" "$C_RST"
  printf '$ %s\n' "$shown" >> "$logfile"
  if [[ -z "${RUN:-}" ]]; then
    "$@" 2>&1 | tee -a "$logfile"; return "${PIPESTATUS[0]}"
  fi

  local cdir="$RUN/.control"; mkdir -p "$cdir" 2>/dev/null || true
  local pidf="$cdir/current.pid" labf="$cdir/current.label"
  local skipf="$cdir/skip" rcf="$cdir/current.rc"
  rm -f "$skipf" "$rcf" 2>/dev/null || true

  # Background the tool in THIS process group (so CLI Ctrl-C still reaches it),
  # capturing the tool's true exit code into rcf. set +e in the subshell so a
  # failing tool does not abort the group before rcf is written.
  { set +e; "$@" 2>&1 | tee -a "$logfile"; echo "${PIPESTATUS[0]}" > "$rcf"; } &
  local pid=$!
  echo "$pid" > "$pidf" 2>/dev/null || true
  printf '%s\n' "$label" > "$labf" 2>/dev/null || true
  date +%s > "$cdir/current.started" 2>/dev/null || true   # for the UI's live timer

  local skipped=0
  while kill -0 "$pid" 2>/dev/null; do
    if [[ -f "$skipf" ]]; then
      skipped=1
      warn "SKIP requested — stopping '$label' and continuing to the next step."
      # Kill the tool (child of the backgrounded group) and any direct children.
      pkill -TERM -P "$pid" 2>/dev/null || true; kill -TERM "$pid" 2>/dev/null || true
      sleep 1
      pkill -KILL -P "$pid" 2>/dev/null || true; kill -KILL "$pid" 2>/dev/null || true
      break
    fi
    sleep 1
  done
  wait "$pid" 2>/dev/null || true
  rm -f "$pidf" "$labf" "$skipf" "$cdir/current.started" 2>/dev/null || true

  if (( skipped )); then
    rm -f "$rcf" 2>/dev/null || true
    ok "skipped '$label' — moved on to the next step."
    return 0
  fi
  local rc=0
  [[ -f "$rcf" ]] && { rc=$(<"$rcf"); rm -f "$rcf" 2>/dev/null || true; }
  [[ "$rc" =~ ^[0-9]+$ ]] || rc=0
  return "$rc"
}

# True if a skip was requested (sentinel present). Looped tools (ZAP per target,
# TLS per host) call this between iterations to stop the rest of the step.
skip_requested() { [[ -n "${RUN:-}" && -f "$RUN/.control/skip" ]]; }
# Consume the sentinel (so the next step is not also skipped) and log it.
skip_consume() { [[ -n "${RUN:-}" ]] && rm -f "$RUN/.control/skip" 2>/dev/null || true; }

have() { command -v "$1" >/dev/null 2>&1; }

# Privilege prefix for raw-socket scans (nmap -sS/-sU, masscan). Prints "sudo"
# when we are NOT root and sudo exists, empty when already root (or no sudo).
# Use UNQUOTED so it word-splits away when empty:  $(priv) nmap -sS ...
# Fixes the external scan silently no-op'ing when run as a non-root user without
# an explicit sudo, and lets the internal scans run cleanly when already root.
priv() {
  [[ "$(id -u 2>/dev/null || echo 0)" == "0" ]] && return 0   # root: no prefix
  have sudo && printf 'sudo'
  return 0
}

# Resolve the CrackMapExec / NetExec binary (name changed across releases).
nxc_bin() {
  if   have nxc;          then echo nxc
  elif have netexec;      then echo netexec
  elif have crackmapexec; then echo crackmapexec
  else return 1; fi
}

# Resolve ProjectDiscovery's httpx (the HTTP probe/fingerprint tool the kit
# uses), NOT the unrelated Python `httpx` HTTP-client CLI that shares the name.
# On Kali the PD build is the `httpx-toolkit` package/binary, so prefer that;
# otherwise accept a bare `httpx` only if its help advertises PD-specific flags
# (so a python-httpx on PATH is correctly rejected and the phase degrades).
HTTPX_BIN=""
httpx_bin() {
  [[ -n "$HTTPX_BIN" ]] && { echo "$HTTPX_BIN"; return 0; }
  if have httpx-toolkit; then HTTPX_BIN=httpx-toolkit
  elif have httpx && httpx -h 2>&1 | grep -qiE 'projectdiscovery|tech-detect'; then HTTPX_BIN=httpx
  else return 1; fi
  echo "$HTTPX_BIN"
}

# Run up to $THREADS jobs in parallel from stdin (one arg per line).
# Usage:  cat hosts | parallelize my_func
parallelize() {
  local fn="$1"
  export -f "$fn" 2>/dev/null || true
  xargs -P "${THREADS:-10}" -I{} bash -c "$fn"' "$@"' _ {}
}

require_scope() {
  [[ -s "$SCOPE_FILE" ]] || { err "Scope file '$SCOPE_FILE' missing/empty."; exit 1; }
}

# Strip comments/blanks from scope file. Tolerant of CRLF (scope files written
# by the UI/browser or hand-edited on Windows carry a trailing \r that would
# otherwise make scope_kind reject a perfectly valid IP) and of stray leading/
# trailing whitespace. Every scope consumer goes through this, so one fix here
# keeps validation, live_hosts, and prioritisation all honest.
clean_scope() {
  tr -d '\r' < "$SCOPE_FILE" \
    | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' \
    | grep -vE '^(#|$)'
}

# ---- API scanning (OpenAPI / Swagger) -------------------------------------
# Discover OpenAPI/Swagger specs (from exposure checks + common well-known paths
# on the nmap web roots) and scan them with ZAP's API scanner (or nuclei as a
# fallback). Modern apps are API-first; this reaches endpoints a page-spider
# never sees. Degrades gracefully. Writes reports under <outdir>.
api_scan() {
  local run="$1" outdir="$2" logf="${3:-/dev/null}"
  [[ "${WEB_API_SCAN:-true}" == "true" ]] || { warn "WEB_API_SCAN disabled — skipping API scan."; return 0; }
  mkdir -p "$outdir"
  local specs="$outdir/.api_specs"; : > "$specs"
  grep -hiE 'swagger|openapi|api-docs' "$run/04-web/exposures.txt" 2>/dev/null \
    | grep -oE 'https?://[^ ]+' >> "$specs" || true
  local root p url code
  if [[ -s "$run/web_urls.txt" ]]; then
    while read -r root; do
      [[ -n "$root" ]] || continue
      for p in swagger.json openapi.json api/swagger.json v2/api-docs \
               v3/api-docs swagger/v1/swagger.json api-docs; do
        url="${root%/}/$p"
        code=$(curl -k -s -o /dev/null -m 8 -w '%{http_code}' "$url" 2>/dev/null || echo 000)
        [[ "$code" == "200" ]] && echo "$url" >> "$specs"
      done
    done < "$run/web_urls.txt"
  fi
  sort -u "$specs" -o "$specs" 2>/dev/null || true
  [[ -s "$specs" ]] || { warn "No OpenAPI/Swagger specs discovered — skipping API scan."; return 0; }
  ok "Discovered $(wc -l <"$specs") API spec(s) -> scanning"
  local safe
  while read -r url; do
    [[ -n "$url" ]] || continue
    safe=$(sed 's#[^A-Za-z0-9]#_#g' <<<"$url"); safe="${safe:0:50}"
    if have zap-api-scan.py; then
      ( cd "$outdir" && zap-api-scan.py -t "$url" -f openapi -I \
          -J "api_${safe}.json" -r "api_${safe}.html" >>"$logf" 2>&1 ) || true
    elif have nuclei; then
      nuclei -u "$url" -tags exposure,misconfig,api -o "$outdir/api_${safe}.txt" >>"$logf" 2>&1 || true
    else
      warn "No zap-api-scan.py / nuclei for API scan."; break
    fi
  done < "$specs"
  ok "API scan complete -> $outdir"
}

# ---- Active confirmation: reflected XSS (dalfox) --------------------------
# Turn LIKELY web findings into CONFIRMED: dalfox actively verifies reflected XSS
# on the PARAMETERISED URLs (only those are worth it). Active testing — honours
# CONFIRM_XSS + PASSIVE_ONLY. Writes a PoC file the verification stage can cite.
confirm_xss() {
  local urlfile="$1" outfile="$2" logf="${3:-/dev/null}"
  [[ "${CONFIRM_XSS:-true}" == "true" && "${PASSIVE_ONLY:-false}" != "true" ]] \
    || { warn "XSS confirmation disabled (CONFIRM_XSS/PASSIVE_ONLY) — skipping."; return 0; }
  have dalfox || { warn "dalfox not found — skipping XSS confirmation."; return 0; }
  [[ -s "$urlfile" ]] || { warn "No URLs for XSS confirmation — skipping."; return 0; }
  grep -h '?' "$urlfile" 2>/dev/null | sort -u | head -50 > "$outfile.in" || true
  [[ -s "$outfile.in" ]] || { warn "No parameterised URLs — skipping XSS confirmation."; return 0; }
  log "dalfox XSS confirmation over $(wc -l <"$outfile.in") parameterised URL(s)"
  # Skippable: the operator can abort dalfox and continue to the next step.
  run_skip "$logf" "dalfox — XSS confirmation" dalfox file "$outfile.in" --no-color --skip-bav -o "$outfile" || true
  ok "XSS confirmation -> $outfile ($( [[ -s "$outfile" ]] && echo 'PoC(s) found' || echo 'none' ))"
}

# ---- WAF/CDN detection (wafw00f) ------------------------------------------
# Detect a WAF/CDN fronting the nmap-derived web roots. A fronting WAF is a major
# false-positive source (its block pages get flagged as findings; scans reach the
# edge, not the origin), so the result is fed to the AI triage + finding
# verification to discount accordingly. Writes a clean (ANSI-stripped) <outfile>.
# Degrades gracefully (warn + skip) when wafw00f or the targets are missing.
waf_detect() {
  local urlfile="$1" outfile="$2"
  [[ "${WEB_WAF:-true}" == "true" ]] || { warn "WEB_WAF disabled — skipping WAF/CDN detection."; return 0; }
  have wafw00f || { warn "wafw00f not found — skipping WAF/CDN detection (install wafw00f)."; return 0; }
  [[ -s "$urlfile" ]] || { warn "No web roots ($urlfile) — skipping WAF/CDN detection."; return 0; }
  log "wafw00f WAF/CDN detection over $(wc -l <"$urlfile") web root(s)"
  wafw00f -i "$urlfile" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' > "$outfile" || true
  local n=0
  [[ -s "$outfile" ]] && n=$(grep -ciE 'is behind|seems to be behind|detected' "$outfile" 2>/dev/null || echo 0)
  ok "WAF/CDN detection -> $outfile (${n} root(s) appear WAF/CDN-fronted)"
}

# ---- OWASP ZAP web-app scan -----------------------------------------------
# Resolve the ZAP CLI wrapper for the requested mode (full = active scan,
# baseline = spider + passive). Prints the script name; non-zero if none found.
# A baseline (passive) request NEVER resolves to the active script — safer to
# skip than to silently send attack payloads under PASSIVE_ONLY. A full request
# may degrade to the passive baseline script when the active one is missing.
zap_bin() {
  local mode="${1:-full}"
  if [[ "$mode" == "full" ]]; then
    have zap-full-scan.py && { echo zap-full-scan.py; return 0; }
    have zap-baseline.py  && { echo zap-baseline.py;  return 0; }   # degrade active -> passive
  else
    have zap-baseline.py  && { echo zap-baseline.py;  return 0; }   # baseline: passive ONLY
  fi
  return 1
}

# zap_scan <urlfile> <outdir> [logfile]
# Drive OWASP ZAP against each nmap-derived web root in <urlfile> (capped by
# ZAP_TARGET_CAP). ZAP_MODE=full runs the ACTIVE scan; PASSIVE_ONLY=true forces
# the baseline (spider+passive) even if ZAP_MODE=full. Per-target JSON + HTML
# reports land in <outdir>. Degrades gracefully (warn + skip) when ZAP or the
# targets are missing — never aborts the phase.
zap_scan() {
  local urlfile="$1" outdir="$2" logf="${3:-/dev/null}"
  [[ "${WEB_ZAP:-true}" == "true" ]] || { warn "WEB_ZAP disabled — skipping OWASP ZAP."; return 0; }
  [[ -s "$urlfile" ]] || { warn "No nmap-derived web URLs ($urlfile) — skipping OWASP ZAP."; return 0; }
  local mode="${ZAP_MODE:-full}"
  [[ "${PASSIVE_ONLY:-false}" == "true" ]] && mode="baseline"
  local zb; zb="$(zap_bin "$mode")" || {
    warn "OWASP ZAP CLI not found — need zap-full-scan.py / zap-baseline.py on PATH"
    warn "  (install 'zaproxy', or run the zaproxy Docker image). Skipping ZAP scan."
    return 0
  }
  # The ACTIVE scan is only actually happening if the active script resolved.
  local active="passive"; [[ "$zb" == "zap-full-scan.py" ]] && active="ACTIVE"
  [[ "$active" == "ACTIVE" ]] && warn "OWASP ZAP ACTIVE scan sends attack payloads (XSS/SQLi/injection) — ensure your authorisation covers active testing of these targets."
  mkdir -p "$outdir"
  local mins="${ZAP_MAX_MINS:-5}" cap="${ZAP_TARGET_CAP:-20}" n=0 done=0 url safe
  log "OWASP ZAP $active scan ($zb) over nmap web roots — up to $cap target(s), ${mins}m spider each"
  while read -r url; do
    [[ -n "$url" ]] || continue
    # Operator skip: stop the remaining (slow) ZAP targets and move on.
    if skip_requested; then skip_consume; warn "SKIP requested — stopping remaining OWASP ZAP targets."; break; fi
    (( n++ )); (( n > cap )) && { warn "ZAP target cap ($cap) reached — stopping. Raise ZAP_TARGET_CAP to scan more."; break; }
    safe=$(sed 's#[^A-Za-z0-9]#_#g' <<<"$url")
    log "ZAP [$active] $url"
    ( cd "$outdir" && "$zb" -t "$url" -m "$mins" -I \
        -J "zap_${safe}.json" -r "zap_${safe}.html" >>"$logf" 2>&1 ) || true
    (( done++ ))
  done < "$urlfile"
  ok "OWASP ZAP: scanned $done target(s) -> $outdir ($(ls "$outdir"/zap_*.json 2>/dev/null | wc -l | tr -d ' ') report(s))"
}

# ---- Scope classification / validation ------------------------------------
# Shared by both prep phases so internal and external validate scope the SAME
# way (and can never drift). scope_kind normalises one entry to a kind token
# and REJECTS malformed values (octets > 255, CIDR prefix > 32) that would
# otherwise slip through to nmap and fail there with a cryptic error.

# All args are decimal octets in 0..255? (base-10 forced so leading zeros are
# not mis-read as octal). Returns 0 if every arg is in range.
_octets_ok() { local o; for o in "$@"; do (( 10#$o >= 0 && 10#$o <= 255 )) || return 1; done; return 0; }

# scope_kind <entry> -> prints one of: ip | cidr | range | domain | bad
#   ip     a.b.c.d                 (each octet 0-255)
#   cidr   a.b.c.d/p               (p 0-32)
#   range  a.b.c.d-e               (nmap last-octet range, e>=d, e 0-255)
#   domain fully-qualified name    (has a dotted TLD)
#   bad    anything else / out-of-range
scope_kind() {
  local e="$1" a b c d p
  if [[ "$e" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]}
    _octets_ok "$a" "$b" "$c" "$d" && { echo ip; return; }; echo bad; return
  fi
  if [[ "$e" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$ ]]; then
    a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]} p=${BASH_REMATCH[5]}
    { _octets_ok "$a" "$b" "$c" "$d" && (( 10#$p <= 32 )); } && { echo cidr; return; }; echo bad; return
  fi
  if [[ "$e" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})-([0-9]{1,3})$ ]]; then
    a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]} p=${BASH_REMATCH[5]}
    { _octets_ok "$a" "$b" "$c" "$d" "$p" && (( 10#$p >= 10#$d )); } && { echo range; return; }; echo bad; return
  fi
  if [[ "$e" =~ ^([a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$ ]]; then
    echo domain; return
  fi
  echo bad
}

# Host count implied by a CIDR (2^(32-p)); 0 for a non-CIDR. Used to warn on
# accidentally-huge scans (e.g. a stray /8).
cidr_hosts() {
  local e="$1" p
  [[ "$e" =~ /([0-9]{1,2})$ ]] || { echo 0; return; }
  p=${BASH_REMATCH[1]}; (( p <= 32 )) || { echo 0; return; }
  echo $(( 1 << (32 - p) ))
}

# ---- IPv4 membership / classification -------------------------------------
# Small integer-math helpers used by the external OSINT phase to keep the active
# scan honest: never fold non-routable (bogon) IPs into scope, and split off
# CDN/WAF edge IPs (usually out of authorisation) from real origin hosts.

# Dotted IPv4 -> 32-bit integer (base-10 forced). Empty/invalid -> return 1.
ip_to_int() {
  local a b c d
  IFS=. read -r a b c d <<<"$1"
  [[ "$a$b$c$d" =~ ^[0-9]+$ ]] || return 1
  echo $(( (10#$a<<24) | (10#$b<<16) | (10#$c<<8) | 10#$d ))
}

# ip_in_cidr <ip> <a.b.c.d/p>  -> 0 if ip is inside the CIDR.
ip_in_cidr() {
  local ip="$1" cidr="$2" net pfx ipi neti mask
  [[ "$cidr" == */* ]] || return 1
  net=${cidr%/*}; pfx=${cidr#*/}
  [[ "$pfx" =~ ^[0-9]+$ ]] && (( pfx >= 0 && pfx <= 32 )) || return 1
  ipi=$(ip_to_int "$ip") || return 1
  neti=$(ip_to_int "$net") || return 1
  (( pfx == 0 )) && return 0
  mask=$(( (0xFFFFFFFF << (32 - pfx)) & 0xFFFFFFFF ))
  (( (ipi & mask) == (neti & mask) ))
}

# is_bogon <ip>  -> 0 if the IP is private / loopback / link-local / reserved /
# multicast — i.e. NOT a routable public target. Such IPs must never be folded
# into the external scan list even if a public name resolves to them.
is_bogon() {
  local ip="$1" c
  for c in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 \
           172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 \
           198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 \
           240.0.0.0/4 255.255.255.255/32; do
    ip_in_cidr "$ip" "$c" && return 0
  done
  return 1
}

# Built-in CDN/WAF IPv4 ranges (heuristic — providers add/rotate ranges, so this
# is a high-signal starter set, not exhaustive). Each entry is "provider cidr".
# Extend at runtime by pointing CDN_RANGES_FILE at a file of the same "name cidr"
# lines (one per line, '#' comments allowed).
_CDN_RANGES=(
  # Cloudflare (published)
  "cloudflare 173.245.48.0/20" "cloudflare 103.21.244.0/22" "cloudflare 103.22.200.0/22"
  "cloudflare 103.31.4.0/22"   "cloudflare 141.101.64.0/18" "cloudflare 108.162.192.0/18"
  "cloudflare 190.93.240.0/20" "cloudflare 188.114.96.0/20" "cloudflare 197.234.240.0/22"
  "cloudflare 198.41.128.0/17" "cloudflare 162.158.0.0/15"  "cloudflare 104.16.0.0/13"
  "cloudflare 104.24.0.0/14"   "cloudflare 172.64.0.0/13"   "cloudflare 131.0.72.0/22"
  # Fastly (published, major ranges)
  "fastly 151.101.0.0/16" "fastly 199.232.0.0/16" "fastly 23.235.32.0/20" "fastly 43.249.72.0/22"
)

# Load extra ranges from CDN_RANGES_FILE once, if set and readable.
_cdn_ranges_loaded=0
_cdn_load_extra() {
  (( _cdn_ranges_loaded )) && return 0
  _cdn_ranges_loaded=1
  [[ -n "${CDN_RANGES_FILE:-}" && -r "${CDN_RANGES_FILE:-}" ]] || return 0
  local name cidr
  while read -r name cidr _; do
    [[ -z "$name" || "$name" == \#* || -z "$cidr" ]] && continue
    _CDN_RANGES+=("$name $cidr")
  done < "$CDN_RANGES_FILE"
}

# cdn_ip_match <ip>  -> prints "provider" and returns 0 if ip is a known CDN edge.
cdn_ip_match() {
  _cdn_load_extra
  local ip="$1" entry name cidr
  for entry in "${_CDN_RANGES[@]}"; do
    name=${entry%% *}; cidr=${entry#* }
    ip_in_cidr "$ip" "$cidr" && { printf '%s' "$name"; return 0; }
  done
  return 1
}

# CNAME suffixes that identify a CDN/WAF regardless of IP (covers providers whose
# IP space is too large/dynamic to list, e.g. Akamai, CloudFront, Azure).
CDN_CNAME_RE='(cloudflare\.net|akamai(edge|ized)?\.net|edgekey\.net|edgesuite\.net|akamai\.net|fastly(lb)?\.net|cloudfront\.net|azureedge\.net|azurefd\.net|trafficmanager\.net|incapdns\.net|impervadns\.net|sucuri\.net|cdn77\.|stackpathcdn\.com|b-cdn\.net|llnwd\.net|footprint\.net|edgecastcdn\.net)'

# ---- Run manifest ---------------------------------------------------------
# Write $RUN/run_metadata.json — an audit / reproducibility record for the
# engagement (kit version, mode, operator, host, start time, scope hash + size,
# key tunables, and resolved versions of the core tools). Best-effort and never
# fatal; needs python3 for robust JSON (skips with a note otherwise). findings.py
# folds this into the report if present.
write_run_manifest() {
  [[ -n "${RUN:-}" ]] || return 0
  have python3 || { warn "python3 not found — skipping run manifest."; return 0; }
  local kitdir kit_ver scope_sha tools
  kitdir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  kit_ver="$(git -C "$kitdir" rev-parse --short HEAD 2>/dev/null || echo unknown)"
  scope_sha="$( { sha256sum "$SCOPE_FILE" 2>/dev/null || shasum -a 256 "$SCOPE_FILE" 2>/dev/null; } | awk '{print $1}')"
  # Resolved versions of the core tools for this mode (best-effort, one line each).
  tools=""
  local t ver
  local core=(nmap nuclei); [[ "${KIT_MODE:-internal}" == external ]] && core+=(subfinder masscan httpx-toolkit) || core+=(masscan)
  for t in "${core[@]}"; do
    have "$t" || continue
    ver="$("$t" --version 2>&1 | head -1 | tr -d '\r' 2>/dev/null || true)"
    [[ -n "$ver" ]] && tools+="${t}=${ver}"$'\n'
  done
  MF_KIT_VER="$kit_ver" MF_MODE="${KIT_MODE:-internal}" MF_OPERATOR="$(id -un 2>/dev/null || echo "${USER:-unknown}")" \
  MF_HOST="$(hostname 2>/dev/null || echo unknown)" MF_START="$(date -u +%FT%TZ)" \
  MF_SCOPE="$SCOPE_FILE" MF_SCOPE_SHA="$scope_sha" MF_SCOPE_N="$(clean_scope | wc -l | tr -d ' ')" \
  MF_THREADS="${THREADS:-}" MF_MIN_RATE="${MIN_RATE:-}" MF_NMAP_TIMING="${NMAP_TIMING:-}" \
  MF_PASSIVE="${PASSIVE_ONLY:-}" MF_AI="${AI_PROVIDER:-none}" MF_TOOLS="$tools" MF_OUT="$RUN/run_metadata.json" \
  python3 - <<'PY' 2>/dev/null || { warn "run manifest: python3 failed — skipping."; return 0; }
import json, os
tools = {}
for line in os.environ.get("MF_TOOLS", "").splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        tools[k] = v.strip()
m = {
    "schema": "aptr-run-metadata/1.0",
    "kit_version": os.environ.get("MF_KIT_VER", ""),
    "mode": os.environ.get("MF_MODE", ""),
    "operator": os.environ.get("MF_OPERATOR", ""),
    "host": os.environ.get("MF_HOST", ""),
    "started": os.environ.get("MF_START", ""),
    "scope": {
        "file": os.environ.get("MF_SCOPE", ""),
        "sha256": os.environ.get("MF_SCOPE_SHA", ""),
        "entries": int(os.environ.get("MF_SCOPE_N") or 0),
    },
    "settings": {
        "threads": os.environ.get("MF_THREADS", ""),
        "min_rate": os.environ.get("MF_MIN_RATE", ""),
        "nmap_timing": os.environ.get("MF_NMAP_TIMING", ""),
        "passive_only": os.environ.get("MF_PASSIVE", ""),
        "ai_provider": os.environ.get("MF_AI", "none"),
    },
    "tool_versions": tools,
    "engagement": "recon-only",
}
with open(os.environ["MF_OUT"], "w", encoding="utf-8") as fh:
    json.dump(m, fh, indent=2)
PY
  [[ -s "$RUN/run_metadata.json" ]] && ok "Run manifest -> $RUN/run_metadata.json (kit $kit_ver, scope ${scope_sha:0:12}…)"
  return 0
}

# ---- Preflight environment checks -----------------------------------------
# Advisory sanity checks that catch the failures that silently waste a whole
# engagement: a sudo password prompt that will stall mid-scan, an unwritable
# run dir, no DNS resolver (external), or an accidentally huge CIDR. Never
# fatal — every issue is a warning so the operator can decide.
preflight_checks() {
  local issues=0
  _pf_warn() { warn "preflight: $*"; issues=$((issues+1)); }

  # Privileged scans use raw sockets (sudo nmap -sS / masscan). If we are not
  # root and `sudo -n` needs a password, the scan phase will block on a prompt.
  if [[ "$(id -u 2>/dev/null || echo 1000)" != "0" ]]; then
    if have sudo; then
      sudo -n true 2>/dev/null || _pf_warn "sudo needs a password — privileged scans (nmap -sS/masscan) may stall on a prompt. Run 'sudo -v' first, or configure NOPASSWD."
    else
      _pf_warn "not root and sudo not found — SYN/masscan scans will fall back or fail."
    fi
  fi

  # Output directory must be writable.
  [[ -w "$RUN" ]] || _pf_warn "run directory '$RUN' is not writable."

  # Free space on the run dir's filesystem (evidence + screenshots add up).
  local freek
  freek="$(df -Pk "$RUN" 2>/dev/null | awk 'NR==2{print $4}')"
  [[ "$freek" =~ ^[0-9]+$ ]] && (( freek < 512000 )) && _pf_warn "low disk space on run volume (<500 MB free) — captures/screens may fail."

  # DNS resolver reachability matters for the external OSINT/resolve phases.
  if [[ "${KIT_MODE:-internal}" == external ]]; then
    local probe="example.com"
    [[ -s "$RUN/domain_targets.txt" ]] && probe="$(head -1 "$RUN/domain_targets.txt")"
    if have dig; then
      dig +time=2 +tries=1 +short "$probe" >/dev/null 2>&1 || _pf_warn "DNS resolution of '$probe' failed — check your resolver/egress before OSINT."
    elif have getent; then
      getent hosts "$probe" >/dev/null 2>&1 || _pf_warn "cannot resolve '$probe' — check your resolver/egress before OSINT."
    fi
  fi

  # Warn on oversized CIDRs (a stray /8 is 16.7M addresses).
  local e n
  while read -r e; do
    [[ -n "$e" ]] || continue
    n="$(cidr_hosts "$e")"
    (( n >= 131072 )) && _pf_warn "large scope entry '$e' = $n addresses — this will be slow; consider tightening the scope or raising SKIP_UDP."
  done < <(clean_scope)

  if (( issues )); then
    warn "preflight: $issues advisory issue(s) above — continuing (none are fatal)."
  else
    ok "preflight: environment OK"
  fi
  return 0
}

# ---- Sub-task framework ---------------------------------------------------
# Each phase splits its work into named sub-tasks (bash functions) registered
# with `task`. `run_tasks` then either:
#   * runs every registered task in order   (normal phase run; ./run.sh path),
#   * runs a single task                     (TASK_ONLY=<id>; menu "run task"),
#   * prints the task catalogue and exits    (TASK_LIST=1;     menu listing).
# This keeps the full-chain behaviour identical while enabling manual,
# per-task execution from the interactive menu.
_TASK_IDS=(); declare -A _TASK_DESC=(); declare -A _TASK_FN=()

task() {                       # task <id> <description> <function-name>
  _TASK_IDS+=("$1"); _TASK_DESC["$1"]="$2"; _TASK_FN["$1"]="$3"
}

# True when the phase was launched only to enumerate its tasks for the menu.
# Phases use this to skip their "prerequisite missing -> exit" gates so the
# catalogue can be listed before earlier phases have produced their output.
task_listing() { [[ "${TASK_LIST:-0}" == "1" ]]; }

run_tasks() {
  (( ${#_TASK_IDS[@]} )) || return 0
  local id
  if task_listing; then
    # Sentinel-prefixed, tab-separated so the menu can parse cleanly even amid
    # other stdout noise from phase setup.
    for id in "${_TASK_IDS[@]}"; do printf 'TASK\t%s\t%s\n' "$id" "${_TASK_DESC[$id]}"; done
    return 0
  fi
  local only="${TASK_ONLY:-}" ran=0

  # ---- Sub-task resume ----------------------------------------------------
  # On a normal full-phase run (no TASK_ONLY) launched via run.sh, PHASE_ID is
  # exported and we drop a per-task marker on success. A phase that died partway
  # therefore resumes at the first UNFINISHED task next time instead of redoing
  # the whole phase. Marker logic is OFF for single-task (menu) runs and when
  # PHASE_ID/RUN are absent (a phase run standalone behaves exactly as before).
  local use_markers=0 tdir="" marker=""
  if [[ -z "$only" && -n "${PHASE_ID:-}" && -n "${RUN:-}" ]]; then
    use_markers=1; tdir="$RUN/.tasks"; mkdir -p "$tdir" 2>/dev/null || true
  fi

  for id in "${_TASK_IDS[@]}"; do
    [[ -n "$only" && "$only" != "$id" ]] && continue
    if (( use_markers )); then
      marker="$tdir/${PHASE_ID}-${id}.done"
      if [[ -f "$marker" ]]; then
        ok "sub-task '$id' already complete — skipping (rm $marker to redo)"
        continue
      fi
    fi
    ran=1
    phase "▸ $id — ${_TASK_DESC[$id]}"
    if "${_TASK_FN[$id]}"; then
      (( use_markers )) && touch "$marker"
    else
      warn "sub-task '$id' exited non-zero (continuing)."
    fi
  done
  if [[ -n "$only" && "$ran" -eq 0 ]]; then err "No such sub-task: '$only'"; return 1; fi
  return 0
}

# ---- Coverage accounting --------------------------------------------------
# Methodology integrity: record which tools are present/missing for this mode so
# the coverage reporter can flag capability gaps ("masscan absent -> slower
# discovery", "nuclei absent -> no web CVE scan"). Written once at prep time.
cov_snapshot_tools() {
  [[ -n "${RUN:-}" ]] || return 0
  mkdir -p "$RUN/coverage" 2>/dev/null || true
  local bin apt hint flag st
  {
    while IFS=':' read -r bin apt hint flag; do
      [[ -n "$bin" ]] || continue
      if have "$bin"; then st=present; else st=missing; fi
      printf '%s\t%s\t%s\n' "$bin" "$st" "${flag:-opt}"
    done < <(kit_tools "${KIT_MODE:-internal}")
    if have sudo || [[ "$(id -u 2>/dev/null || echo 0)" == "0" ]]; then
      printf 'sudo\tpresent\treq\n'
    else
      printf 'sudo\tmissing\treq\n'
    fi
  } > "$RUN/coverage/tools.tsv" 2>/dev/null || true
}

# Append a free-form coverage note (phase skipped a step, degraded, etc.). Cheap
# to sprinkle at skip points; the reporter surfaces them. JSONL, best-effort.
cov_note() {   # <phase> <status: skipped|degraded|ok> <message>
  [[ -n "${RUN:-}" ]] && have jq || return 0
  mkdir -p "$RUN/coverage" 2>/dev/null || true
  jq -cn --arg ts "$(date -u +%FT%TZ)" --arg p "${1:-?}" --arg s "${2:-note}" --arg m "${3:-}" \
    '{ts:$ts,phase:$p,status:$s,message:$m}' >> "$RUN/coverage/notes.jsonl" 2>/dev/null || true
}

# ---- Startup config validation -------------------------------------------
# Advisory pre-flight on config.sh: surfaces obvious foot-guns (missing
# wordlists, an AI provider selected with no API key) loudly but does NOT
# hard-fail — the kit degrades gracefully, this just stops silent surprises.
validate_config() {
  local issues=0
  _vc_warn() { warn "config: $*"; issues=$((issues+1)); }

  # Wordlists referenced by the web / dns / vhost phases.
  [[ -s "${WEB_WORDLIST:-/nonexistent}" ]] || _vc_warn "WEB_WORDLIST not found ('${WEB_WORDLIST:-}') — content discovery will skip."
  if [[ "${KIT_MODE:-internal}" == "external" ]]; then
    [[ -s "${DNS_WORDLIST:-/nonexistent}" ]] || _vc_warn "DNS_WORDLIST not found ('${DNS_WORDLIST:-}') — active DNS brute will skip."
  fi
  if [[ -n "${VHOST_WORDLIST:-}" && ! -s "${VHOST_WORDLIST}" ]]; then
    _vc_warn "VHOST_WORDLIST set but not found ('${VHOST_WORDLIST}') — vhost discovery will skip."
  fi

  # AI provider selected but its key is missing (ollama needs none).
  case "${AI_PROVIDER:-none}" in
    anthropic) [[ -n "${ANTHROPIC_API_KEY:-}" ]] || _vc_warn "AI_PROVIDER=anthropic but ANTHROPIC_API_KEY is empty — AI analysis will be skipped." ;;
    openai)    [[ -n "${OPENAI_API_KEY:-}"    ]] || _vc_warn "AI_PROVIDER=openai but OPENAI_API_KEY is empty — AI analysis will be skipped." ;;
    gemini)    [[ -n "${GEMINI_API_KEY:-}"    ]] || _vc_warn "AI_PROVIDER=gemini but GEMINI_API_KEY is empty — AI analysis will be skipped." ;;
    ollama|none) : ;;
    *) _vc_warn "AI_PROVIDER='${AI_PROVIDER}' is not one of none|anthropic|openai|gemini|ollama." ;;
  esac

  # Numeric sanity (cheap guard against typos like THREADS=).
  [[ "${THREADS:-1}"  =~ ^[0-9]+$ ]] || _vc_warn "THREADS is not a number ('${THREADS:-}')."
  [[ "${MIN_RATE:-1}" =~ ^[0-9]+$ ]] || _vc_warn "MIN_RATE is not a number ('${MIN_RATE:-}')."

  if (( issues )); then
    warn "config validation: $issues issue(s) above — continuing (the kit degrades gracefully)."
  else
    ok "config validation: OK"
  fi
  return 0
}

# ---- Tool inventory (single source of truth) ------------------------------
# Provides kit_tools, shared by 00-setup.sh and the prep phases.
source "$(dirname "${BASH_SOURCE[0]}")/tools.sh"

# ---- Targeted-detection runner (AI-prioritised, allowlisted; recon-only) ---
source "$(dirname "${BASH_SOURCE[0]}")/detect.sh"

# ---- Recon-plus: fast discovery, URL/param harvesting, soft-404 exposure,
# fast TLS, OAST args (all opt-in + graceful). See lib/recon-plus.sh.
source "$(dirname "${BASH_SOURCE[0]}")/recon-plus.sh"

# NOTE: apty-internal is a NO-AI build. There is no AI analysis layer — the
# scanner only runs tools and saves their raw output; analyse it later (see
# REPORT_PROMPT.md). No ai_* libraries are sourced.
