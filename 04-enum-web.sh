#!/usr/bin/env bash
# ==========================================================================
# 04-enum-web.sh  -  Probe, fingerprint, screenshot, content-discover, scan
# all HTTP/S services found in the port scan.
# ==========================================================================
set -euo pipefail
cd "$(dirname "$0")"
source ./config.sh
source ./lib/common.sh
RUN="${RUN:?RUN not set}"
OUT="$RUN/04-web"; mkdir -p "$OUT"; LOG="$OUT/web.log"
URLS="$RUN/web_urls.txt"
LIVE_URLS="$OUT/live_urls.txt"
NUCLEI_TARGETS="$LIVE_URLS"

if ! task_listing; then
  [[ -s "$URLS" ]] || { warn "No web URLs (run 02 first). Skipping."; exit 0; }
  cp "$URLS" "$LIVE_URLS"          # stable target list every sub-task can read
  phase "Web Enumeration ($(wc -l <"$URLS") targets)"
fi

# ---- Sub-task: probe + fingerprint (httpx / whatweb / favicon) ------------
# Run httpx for fingerprint detail only (titles, tech, status). We deliberately
# do NOT use httpx to filter the target list: it can silently drop slow-but-live
# services (e.g. Tomcat on 8180), and nmap -sCV already confirmed these ports
# speak HTTP. Trusting nmap keeps every discovered web port in scope.
t_fingerprint() {
  local HX; HX=$(httpx_bin 2>/dev/null || true)
  [[ -z "$HX" ]] && have httpx && warn "Found python 'httpx' on PATH, not ProjectDiscovery httpx — install httpx-toolkit. Skipping httpx steps."
  if [[ -n "$HX" ]]; then
    log "httpx ($HX): titles, tech, status, redirects"
    run "$LOG" "$HX" -silent -l "$URLS" \
      -title -tech-detect -status-code -server -web-server -location -ip \
      -o "$OUT/httpx.txt" || true
  fi
  if have whatweb; then
    log "whatweb fingerprint (aggression 3)"
    run "$LOG" whatweb -a3 --no-errors -i "$LIVE_URLS" \
      --log-brief="$OUT/whatweb.txt" || true
  fi
  if [[ -n "$HX" ]]; then
    log "favicon hashing (mmh3)"
    "$HX" -silent -l "$LIVE_URLS" -favicon -o "$OUT/favicon.txt" 2>/dev/null || true
  fi
}

# ---- Sub-task: screenshots (gowitness) ------------------------------------
t_screenshots() {
  [[ "$SCREENSHOTS" == "true" ]] && have gowitness || { warn "Screenshots disabled or gowitness missing — skipping."; return 0; }
  log "gowitness screenshots"
  if gowitness scan --help >/dev/null 2>&1; then
    run "$LOG" gowitness scan file -f "$LIVE_URLS" \
      --write-db --screenshot-path "$OUT/screens" 2>/dev/null || true
  else
    run "$LOG" gowitness file -f "$LIVE_URLS" -P "$OUT/screens" 2>/dev/null || true
  fi
  ok "Screenshots -> $OUT/screens"
}

# ---- Sub-task: exposure checks (read-only GETs of high-value paths) -------
# Concurrent httpx probe with soft-404 baselining (recon-plus) to cut catch-all
# false positives; falls back to the sequential curl loop when httpx is absent.
t_exposures() {
  exposure_scan "$LIVE_URLS" "$OUT/exposures.txt" "$LOG"
}

# ---- Sub-task: URL + parameter harvest (katana/gau/gf/arjun) --------------
# High-signal parameterised URL set for the nuclei fallback + dalfox/sqlmap
# confirmation. Recon-only (crawl/GET). See lib/recon-plus.sh.
t_harvest() {
  url_harvest "$RUN" "$OUT/harvest" "$LOG"
}

# ---- Sub-task: WordPress deep-scan (passive enumeration) ------------------
t_wpscan() {
  have wpscan && [[ -s "$OUT/whatweb.txt" ]] || { warn "wpscan missing or no whatweb output (run fingerprint first) — skipping."; return 0; }
  local wpurls u safe
  wpurls=$(grep -iE 'wordpress' "$OUT/whatweb.txt" | grep -oE 'https?://[^ ]+' | sort -u || true)
  for u in $wpurls; do
    safe=$(sed 's#[^A-Za-z0-9]#_#g' <<<"$u")
    log "wpscan $u (passive)"
    wpscan --url "$u" --no-banner --no-update --random-user-agent \
      --plugins-detection passive --enumerate vp,vt,cb,dbe \
      -o "$OUT/wpscan_$safe.txt" 2>/dev/null || true
  done
  [[ -n "$wpurls" ]] && ok "WordPress scans -> $OUT/wpscan_*.txt"
}

# ---- Sub-task: NTLM endpoint recon (leaks internal AD domain/host/OS) -----
t_ntlmrecon() {
  have ntlmrecon || { warn "ntlmrecon missing — skipping."; return 0; }
  log "NTLMRecon (extract internal AD domain/host/OS from NTLM challenges)"
  ntlmrecon --infile "$LIVE_URLS" --outfile "$OUT/ntlmrecon.csv" --output csv 2>/dev/null \
    || while read -r u; do ntlmrecon --input "$u" >> "$OUT/ntlmrecon.txt" 2>/dev/null || true; done < "$LIVE_URLS"
  { [[ -s "$OUT/ntlmrecon.csv" ]] || [[ -s "$OUT/ntlmrecon.txt" ]]; } && ok "NTLM recon -> $OUT/ntlmrecon.*"
}

# ---- Sub-task: IIS 8.3 short-name disclosure (shortscan) ------------------
t_shortscan() {
  have shortscan || { warn "shortscan missing — skipping."; return 0; }
  log "shortscan (IIS tilde / 8.3 short-name enumeration)"
  local u
  while read -r u; do
    shortscan "$u" >> "$OUT/shortscan.txt" 2>/dev/null || true
  done < "$LIVE_URLS"
  grep -iE 'vulnerable|IIS short' "$OUT/shortscan.txt" 2>/dev/null && warn "IIS short-name disclosure -> $OUT/shortscan.txt" || true
}

# ---- Sub-task: CMS enumeration (optional, CMSeeK) -------------------------
t_cmseek() {
  [[ "${WEB_CMS:-false}" == "true" ]] && have cmseek || { warn "WEB_CMS disabled or cmseek missing — skipping."; return 0; }
  log "CMSeeK CMS enumeration"
  local u
  while read -r u; do
    cmseek -u "$u" --batch >> "$OUT/cmseek.txt" 2>/dev/null || true
  done < "$LIVE_URLS"
  [[ -s "$OUT/cmseek.txt" ]] && ok "CMSeeK -> $OUT/cmseek.txt"
}

# ---- Sub-task: virtual-host discovery (optional: ffuf + VHOST_WORDLIST) ----
t_vhost() {
  { have ffuf && [[ -n "${VHOST_WORDLIST:-}" && -s "${VHOST_WORDLIST:-/nonexistent}" && -n "${DOMAIN:-}" ]]; } \
    || { warn "ffuf/VHOST_WORDLIST/DOMAIN not all set — skipping vhost discovery."; return 0; }
  log "vhost discovery against ${DOMAIN}"
  local base host safe
  while read -r base; do
    host=$(sed -E 's#https?://##; s#/.*##' <<<"$base")
    safe=$(sed 's#[^A-Za-z0-9]#_#g' <<<"$base")
    ffuf -u "$base" -H "Host: FUZZ.${DOMAIN}" -w "$VHOST_WORDLIST" \
      -ac -of csv -o "$OUT/vhost_$safe.csv" 2>/dev/null || true
  done < "$LIVE_URLS"
}

# ---- Sub-task: WAF/CDN detection (wafw00f) --------------------------------
# Runs EARLY so the AI triage + finding-verification know whether a WAF/CDN
# fronts each web root (a major false-positive source). See waf_detect.
t_waf() {
  waf_detect "$URLS" "$OUT/waf.txt"
}

# ---- Sub-task: API scan (OpenAPI/Swagger) ---------------------------------
t_api() {
  api_scan "$RUN" "$OUT/api" "$LOG"
}

# ---- Sub-task: OWASP ZAP web-app scan -------------------------------------
# Drive OWASP ZAP against the web roots the nmap service scan found (web_urls.txt)
# — ZAP does its own spidering + (active) scanning, so no katana/feroxbuster
# crawling is used and no crawl-discovered URLs reach the scanners. Reports land
# under 04-web/zap/. See zap_scan / config.sh (ZAP_MODE, ZAP_TARGET_CAP).
t_zap() {
  zap_scan "$URLS" "$OUT/zap" "$LOG"
}

# ---- Deterministic scope gate ---------------------------------------------
# Keep only in-scope URLs in the given file (in place). Scope is scope.txt plus
# the resolved in-scope hosts/domains this run already built (live_hosts.txt,
# domain_targets.txt). Fail-closed: an empty/absent scope keeps nothing. This is
# a hard boundary and never delegated to the LLM — the AI only reduces volume
# WITHIN what this gate allows.
_scope_gate() {
  local f="$1" before
  [[ -s "$f" ]] || return 0
  have python3 || { warn "python3 missing — cannot scope-filter ${f##*/}"; return 0; }
  before=$(wc -l <"$f")
  local allow=()
  [[ -n "${RUN:-}" && -s "$RUN/live_hosts.txt" ]]     && allow+=(--allow "$RUN/live_hosts.txt")
  [[ -n "${RUN:-}" && -s "$RUN/domain_targets.txt" ]] && allow+=(--allow "$RUN/domain_targets.txt")
  if python3 reporting/scopefilter.py "$f" --scope "$SCOPE_FILE" "${allow[@]}" -o "$f" 2>>"$LOG"; then
    ok "scope gate: $(wc -l <"$f")/$before URLs in scope [${f##*/}]"
  else
    warn "scope gate failed on ${f##*/} (left unchanged)"
  fi
}

# ---- Sub-task: vuln scan (nuclei) -----------------------------------------
# ONE nuclei run over the harvested/crawl-consolidated targets (nuclei_targets.txt
# from the harvest step), or the live web roots if there was no harvest. No AI.
t_nuclei() {
  have nuclei || { warn "nuclei missing — skipping."; return 0; }

  local targets="$LIVE_URLS" src="live roots"
  [[ -s "$OUT/nuclei_targets.txt" ]] && { targets="$OUT/nuclei_targets.txt"; src="crawl-consolidated"; }

  # Defense-in-depth: re-apply the scope gate to the final list right before
  # nuclei runs (copied so shared inputs like live_urls.txt are never mutated).
  cp "$targets" "$OUT/nuclei_final_targets.txt" 2>/dev/null || : > "$OUT/nuclei_final_targets.txt"
  _scope_gate "$OUT/nuclei_final_targets.txt"
  targets="$OUT/nuclei_final_targets.txt"
  [[ -s "$targets" ]] || { warn "No in-scope targets after scope gate — skipping nuclei."; return 0; }

  # OAST / interactsh args for blind-bug callback proof (recon-plus; not AI).
  local OOB=(); mapfile -t OOB < <(oob_nuclei_args)

  log "nuclei (severity: ${NUCLEI_SEVERITY:-low,medium,high,critical}) over $(wc -l <"$targets") targets [$src]"
  run_skip "$LOG" "nuclei — web vuln scan" nuclei -l "$targets" "${OOB[@]}" \
    -severity "${NUCLEI_SEVERITY:-low,medium,high,critical}" \
    -timeout "${NUCLEI_TIMEOUT:-10}" -retries 1 \
    -rl 150 -c 25 -o "$OUT/nuclei.txt" -stats 2>/dev/null || true
  ok "nuclei findings: $( [[ -f "$OUT/nuclei.txt" ]] && wc -l <"$OUT/nuclei.txt" || echo 0 )"
}

# --- Task pipeline (passive identification -> discovery -> active scanning) -
# Passive identification
task fingerprint "Probe + fingerprint (httpx, whatweb, favicon)"      t_fingerprint
task screenshots "Screenshot web roots (gowitness)"                   t_screenshots
# Passive content / exposure checks
task exposures   "Exposure checks (.git/.env/backups/status)"         t_exposures
task wpscan      "WordPress passive deep-scan (wpscan)"               t_wpscan
task ntlmrecon   "NTLM endpoint recon (internal AD info leak)"        t_ntlmrecon
task shortscan   "IIS 8.3 short-name disclosure (shortscan)"          t_shortscan
task cmseek      "CMS enumeration (CMSeeK; needs WEB_CMS=true)"        t_cmseek
# Discovery / spidering
task vhost       "Virtual-host discovery (ffuf; needs VHOST_WORDLIST)" t_vhost
# Vulnerability scanning
task waf         "WAF/CDN detection (wafw00f)"                       t_waf
task harvest     "URL + param harvest (katana/gau/gf/arjun)"         t_harvest
task nuclei      "Web vuln scan (nuclei, AI-targeted + OAST)"        t_nuclei
task api         "API scan (OpenAPI/Swagger)"                        t_api
task zap         "OWASP ZAP web-app scan (from nmap URLs)"           t_zap
run_tasks

ok "Web enumeration complete -> $OUT"
