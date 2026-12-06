#!/usr/bin/env bash
# ==========================================================================
# lib/recon-plus.sh  -  Additive recon helpers: faster discovery, deeper web
# surface, and fewer false positives. Sourced by lib/common.sh so every phase
# gets these helpers. Every function is OPT-IN (config flag) and degrades
# gracefully (warn + fall back / skip) when its tool is absent — nothing here
# ever aborts a phase, and with the flags off the classic behaviour is intact.
#
# Design notes (recon-only, scope-safe):
#   * apty-internal uses nmap for port discovery AND the authoritative service
#     fingerprint (nmap -sCV); naabu is not part of this internal build.
#   * URL harvesting is crawl/GET only and every harvested URL is re-run through
#     the deterministic scope gate (reporting/scopefilter.py) before it is used.
#   * OAST (interactsh) is for BLIND-bug callback proof; it adds confidence, it
#     does not widen scope.
# ==========================================================================

# ---- Apply the deterministic scope gate to a URL/host file in place --------
# The phase-local _scope_gate lives inside the web phases; this is the same
# idea, callable from the shared helpers. Best-effort, fail-open-unchanged.
recon_scope_gate() {
  local f="$1" logf="${2:-/dev/null}" before
  [[ -s "$f" ]] || return 0
  have python3 || return 0
  before=$(wc -l <"$f" 2>/dev/null || echo 0)
  local allow=()
  [[ -n "${RUN:-}" && -s "$RUN/live_hosts.txt" ]]     && allow+=(--allow "$RUN/live_hosts.txt")
  [[ -n "${RUN:-}" && -s "$RUN/domain_targets.txt" ]] && allow+=(--allow "$RUN/domain_targets.txt")
  if python3 reporting/scopefilter.py "$f" --scope "$SCOPE_FILE" "${allow[@]}" -o "$f" 2>>"$logf"; then
    ok "scope gate: $(wc -l <"$f" 2>/dev/null || echo 0)/$before in scope [${f##*/}]"
  fi
}

# NOTE: apty-internal uses nmap for port discovery (see 02-portscan.sh); naabu
# is intentionally not included in this internal-only build.

# ---- URL + parameter harvesting -> parameterised target set ---------------
# url_harvest <run-dir> <out-dir> [logfile]
# Produces, under <out-dir>:
#   harvest_urls.txt    all discovered URLs (deduped, scope-gated, capped)
#   harvest_params.txt  URLs carrying query params (?k=v) + arjun-found params
#   harvest_inject.txt  gf-tagged likely-injectable (xss/ssrf/sqli/redirect/...)
# and merges a high-signal set into <run>/04-web/nuclei_targets.txt so the
# existing "crawl-consolidated" nuclei fallback and the dalfox/sqlmap confirm
# step get real injectable endpoints. Recon-only; degrades per tool.
url_harvest() {
  local run="$1" outdir="$2" logf="${3:-/dev/null}"
  [[ "${URL_HARVEST:-true}" == "true" ]] || { warn "URL_HARVEST disabled — skipping harvest."; return 0; }
  mkdir -p "$outdir"
  local roots="$run/04-web/live_urls.txt"
  [[ -s "$roots" ]] || roots="$run/web_urls.txt"
  [[ -s "$roots" ]] || { warn "No web roots for URL harvest — skipping."; return 0; }

  local all="$outdir/harvest_urls.txt"; : > "$all"
  local max="${HARVEST_MAX_URLS:-2000}"

  # katana — live crawl, depth-limited, JS-aware.
  if have katana; then
    log "katana crawl (depth ${HARVEST_CRAWL_DEPTH:-2}) over $(wc -l <"$roots") root(s)"
    katana -list "$roots" -d "${HARVEST_CRAWL_DEPTH:-2}" -silent -jc -kf all \
      -c 15 -rl 150 >> "$all" 2>>"$logf" || true
  else
    warn "katana not found — skipping crawl (install katana for deeper harvest)."
  fi

  # gau — passive historical URLs (Wayback/CommonCrawl/OTX), per host.
  if have gau; then
    log "gau historical URL collection (passive)"
    sed -E 's#https?://##; s#[:/].*##' "$roots" | sort -u | while read -r h; do
      [[ -n "$h" ]] || continue
      gau --threads 5 "$h" 2>>"$logf" || true
    done >> "$all" || true
  fi

  # Normalise -> dedup -> scope-gate -> cap.
  grep -oiE 'https?://[^ "'"'"'<>]+' "$all" 2>/dev/null | sort -u > "$all.norm" || true
  mv "$all.norm" "$all" 2>/dev/null || true
  recon_scope_gate "$all" "$logf"
  if [[ -s "$all" ]]; then head -n "$max" "$all" > "$all.cap" && mv "$all.cap" "$all"; fi

  # Parameterised subset.
  grep -E '\?[^ ]+=.' "$all" 2>/dev/null | sort -u > "$outdir/harvest_params.txt" || true

  # gf injectable tagging (needs gf patterns installed under ~/.gf).
  : > "$outdir/harvest_inject.txt"
  if have gf && [[ -s "$outdir/harvest_params.txt" ]]; then
    local pat
    for pat in xss ssrf sqli redirect ssti lfi rce idor; do
      gf "$pat" < "$outdir/harvest_params.txt" 2>/dev/null || true
    done | sort -u >> "$outdir/harvest_inject.txt" || true
  fi
  # Fall back to all parameterised URLs when gf tagged nothing.
  [[ -s "$outdir/harvest_inject.txt" ]] || cp "$outdir/harvest_params.txt" "$outdir/harvest_inject.txt" 2>/dev/null || true

  # arjun — hidden-parameter discovery on a capped set of roots (it is slow).
  if [[ "${HARVEST_ARJUN:-true}" == "true" ]] && have arjun; then
    local cap="${HARVEST_ARJUN_CAP:-15}" i=0 u
    log "arjun hidden-parameter discovery (<= $cap host(s))"
    while read -r u; do
      [[ -n "$u" ]] || continue
      (( i++ )); (( i > cap )) && break
      arjun -u "$u" -oT "$outdir/arjun_$i.txt" >>"$logf" 2>&1 || true
      [[ -s "$outdir/arjun_$i.txt" ]] \
        && grep -oiE 'https?://[^ ]+' "$outdir/arjun_$i.txt" >> "$outdir/harvest_params.txt" 2>/dev/null || true
    done < <(sort -u "$roots")
    sort -u -o "$outdir/harvest_params.txt" "$outdir/harvest_params.txt" 2>/dev/null || true
  fi

  # Feed the existing nuclei "crawl-consolidated" fallback: roots + injectable
  # URLs, deduped + scope-gated. (The AI-only path is unchanged; this only
  # enriches the non-AI / fallback targeting.)
  local nt="$run/04-web/nuclei_targets.txt"
  { cat "$roots" "$outdir/harvest_inject.txt" 2>/dev/null; } | sort -u > "$nt.tmp" 2>/dev/null || true
  mv "$nt.tmp" "$nt" 2>/dev/null || true
  recon_scope_gate "$nt" "$logf"

  ok "URL harvest: $(wc -l <"$all" 2>/dev/null || echo 0) URLs, $(wc -l <"$outdir/harvest_params.txt" 2>/dev/null || echo 0) parameterised, $(wc -l <"$outdir/harvest_inject.txt" 2>/dev/null || echo 0) injectable-tagged -> $outdir"
}

# ---- Preferred parameterised URL list for active confirmation -------------
# Prints the best available parameterised/injectable URL file for dalfox/sqlmap:
# the gf-tagged harvest, else the parameterised harvest, else the AI-curated
# priority URLs, else all web URLs. Used by the vuln phase confirm step.
confirm_url_source() {
  local run="${1:-$RUN}"
  if [[ -s "$run/04-web/harvest/harvest_inject.txt" ]]; then echo "$run/04-web/harvest/harvest_inject.txt"; return; fi
  if [[ -s "$run/04-web/harvest/harvest_params.txt" ]]; then echo "$run/04-web/harvest/harvest_params.txt"; return; fi
  if [[ -s "$run/04-web/ai_priority_urls.txt" ]];       then echo "$run/04-web/ai_priority_urls.txt"; return; fi
  echo "$run/web_urls.txt"
}

# ---- nuclei OAST / interactsh args ----------------------------------------
# Echo the nuclei flags that enable out-of-band blind detection. nuclei's
# built-in public OAST is ON by default, so with no self-hosted server we emit
# nothing (OOB stays on). A self-hosted INTERACTSH_SERVER wires private OAST.
# Capture with:  mapfile -t OOB < <(oob_nuclei_args)
oob_nuclei_args() {
  [[ "${OOB_INTERACTSH:-true}" == "true" ]] || { printf '%s\n' "-no-interactsh"; return 0; }
  [[ -n "${INTERACTSH_SERVER:-}" ]] || return 0
  printf '%s\n%s\n' "-interactsh-server" "$INTERACTSH_SERVER"
  [[ -n "${INTERACTSH_TOKEN:-}" ]] && printf '%s\n%s\n' "-interactsh-token" "$INTERACTSH_TOKEN"
  return 0
}

# ---- Concurrent exposure checks + soft-404 baselining ---------------------
# exposure_scan <roots-file> <out-file> [logfile]
# Fast, lower-false-positive replacement for the per-path curl loop:
#   * httpx probes all base×path URLs concurrently (falls back to curl loop).
#   * With EXPOSURE_SOFT404, each host's response to a RANDOM path is baselined
#     (status + body length); a candidate that merely matches that baseline is a
#     soft-404/catch-all and is dropped. 401/403 are kept but tagged LOW.
# Output lines:  <code>  <url>  [tag]   (tag = SOFT404-FILTERED note or AUTH).
exposure_scan() {
  local roots="$1" outfile="$2" logf="${3:-/dev/null}"
  : > "$outfile"
  [[ -s "$roots" ]] || { warn "No web roots for exposure checks — skipping."; return 0; }

  local EXPOSE_PATHS=(
    .git/HEAD .git/config .svn/entries .env .DS_Store .htaccess web.config
    config.php.bak config.bak backup.zip backup.tar.gz dump.sql db.sql
    robots.txt sitemap.xml server-status server-info phpinfo.php
    .well-known/security.txt actuator/env actuator/health actuator
    swagger.json api/swagger.json openapi.json .aws/credentials
    wp-config.php.bak .git-credentials id_rsa .npmrc .dockerenv
    .vscode/sftp.json .idea/workspace.xml
  )

  local HX; HX="$(httpx_bin 2>/dev/null || true)"
  local soft404="${EXPOSURE_SOFT404:-true}"

  # ---- Fast path: ProjectDiscovery httpx over the full URL matrix ---------
  if [[ "${EXPOSURE_FAST:-true}" == "true" && -n "$HX" ]]; then
    local matrix base pth; matrix="$(mktemp)"
    while read -r base; do
      [[ -n "$base" ]] || continue
      for pth in "${EXPOSE_PATHS[@]}"; do printf '%s/%s\n' "${base%/}" "$pth"; done
    done < "$roots" > "$matrix"

    # Baseline each host with a random, certainly-absent path so catch-all 200s
    # are recognised (status + content-length captured as "host<TAB>code<TAB>len").
    local baseline; baseline="$(mktemp)"
    if [[ "$soft404" == "true" ]]; then
      local rnd="aptr-404-$RANDOM$RANDOM"
      awk -v r="$rnd" '{print $0 "/" r}' <(sort -u "$roots") > "$matrix.bl" 2>/dev/null || true
      "$HX" -silent -l "$matrix.bl" -status-code -content-length -no-color 2>/dev/null \
        | sed -E 's/\x1b\[[0-9;]*m//g' > "$baseline" || true
      rm -f "$matrix.bl"
    fi

    log "exposure probe via httpx over $(wc -l <"$matrix") URL(s)${soft404:+ (soft-404 baselined)}"
    local probe; probe="$(mktemp)"
    "$HX" -silent -l "$matrix" -status-code -content-length -no-color 2>/dev/null \
      | sed -E 's/\x1b\[[0-9;]*m//g' > "$probe" || true

    # Each httpx line looks like:  https://h/p [200] [1234]
    local url code len host blcode bllen tag
    while read -r line; do
      url="$(awk '{print $1}' <<<"$line")"
      code="$(grep -oE '\[[0-9]{3}\]' <<<"$line" | head -1 | tr -dc '0-9')"
      len="$(grep -oE '\[[0-9]+\]' <<<"$line" | sed -n '2p' | tr -dc '0-9')"
      [[ -n "$url" && -n "$code" ]] || continue
      [[ "$code" =~ ^(200|301|302|401|403)$ ]] || continue
      tag=""
      [[ "$code" =~ ^(401|403)$ ]] && tag="AUTH"
      if [[ "$soft404" == "true" && "$code" == "200" ]]; then
        host="$(sed -E 's#(https?://[^/]+).*#\1#' <<<"$url")"
        blcode="$(grep -F "$host/" "$baseline" | grep -oE '\[[0-9]{3}\]' | head -1 | tr -dc '0-9')"
        bllen="$(grep -F "$host/" "$baseline" | grep -oE '\[[0-9]+\]' | sed -n '2p' | tr -dc '0-9')"
        # Host answers 200 to a random path (catch-all) AND the candidate's body
        # length matches that baseline -> soft-404, drop it.
        if [[ "$blcode" == "200" && -n "$bllen" && "$len" == "$bllen" ]]; then
          continue
        fi
      fi
      printf '%s  %s%s\n' "$code" "$url" "${tag:+  $tag}" >> "$outfile"
    done < "$probe"
    rm -f "$matrix" "$baseline" "$probe"
    if [[ -s "$outfile" ]]; then
      sort -u -o "$outfile" "$outfile"
      warn "Exposed paths -> $outfile ($(wc -l <"$outfile"))"
    else
      ok "No exposed paths flagged."
    fi
    return 0
  fi

  # ---- Fallback: classic sequential curl loop ----------------------------
  log "exposure probe via curl (httpx not found; install httpx-toolkit for the fast path)"
  local base pth url code
  while read -r base; do
    [[ -n "$base" ]] || continue
    for pth in "${EXPOSE_PATHS[@]}"; do
      url="${base%/}/$pth"
      code=$(curl -k -s -o /dev/null -m 8 -w '%{http_code}' "$url" 2>/dev/null || echo 000)
      [[ "$code" =~ ^(200|301|302|401|403)$ ]] && printf '%s  %s\n' "$code" "$url" >> "$outfile"
    done
  done < "$roots"
  if [[ -s "$outfile" ]]; then
    sort -u -o "$outfile" "$outfile"
    warn "Exposed paths -> $outfile ($(wc -l <"$outfile"))"
  fi
  return 0
}

# ---- Fast TLS sweep (sslyze / tlsx) ---------------------------------------
# tls_fast <web-urls-file> <out-dir> [logfile]
# Quick TLS posture over the whole HTTPS surface. Returns 0 if it produced
# output (caller skips the slow per-host testssl/nmap sweep), 1 to fall back.
tls_fast() {
  local webl="$1" outdir="$2" logf="${3:-/dev/null}"
  [[ "${TLS_FAST:-true}" == "true" ]] || return 1
  [[ -s "$webl" ]] || return 1
  mkdir -p "$outdir"
  local hosts="$outdir/tls_hosts.txt"
  grep -E '^https' "$webl" 2>/dev/null | sed 's#https://##' | sort -u > "$hosts" || true
  [[ -s "$hosts" ]] || return 1

  if have tlsx; then
    log "Fast TLS sweep via tlsx over $(wc -l <"$hosts") host(s)"
    tlsx -l "$hosts" -silent -so -ex -cipher -ptr -json -o "$outdir/tlsx.json" >>"$logf" 2>&1 || true
    tlsx -l "$hosts" -silent -so -ex -cipher          -o "$outdir/tls_summary.txt" >>"$logf" 2>&1 || true
    [[ -s "$outdir/tlsx.json" || -s "$outdir/tls_summary.txt" ]] && { ok "tlsx -> $outdir/"; return 0; }
  fi
  if have sslyze; then
    log "Fast TLS sweep via sslyze over $(wc -l <"$hosts") host(s)"
    sslyze --targets_in="$hosts" --json_out="$outdir/sslyze.json" >>"$logf" 2>&1 || true
    [[ -s "$outdir/sslyze.json" ]] && { ok "sslyze -> $outdir/sslyze.json"; return 0; }
  fi
  return 1
}
