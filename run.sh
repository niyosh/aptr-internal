#!/usr/bin/env bash
# ==========================================================================
# run.sh  -  apty-internal orchestrator. Runs the INTERNAL network recon phases
#            in order against your scope. This is the dedicated internal-only
#            scanner (a fork of APTR); there is no external mode here — use
#            apty-external for internet-facing attack-surface work.
#
#   ./run.sh                 # full internal chain (phases 01–07, raw output)
#   ./run.sh 01 02 04        # run only selected phases (forces re-run)
#   ./run.sh menu            # interactive menu: pick a phase, then a task
#
# RECON-ONLY: no exploitation, no password spraying, no credential brute force,
# no service-disruptive actions. Authenticated internal phases require read-only
# domain creds.
# ==========================================================================
set -euo pipefail
cd "$(dirname "$0")"

# ---- Internal-only build: mode is always internal -------------------------
# No mode prompt — this scanner only does internal network recon. A leading
# "internal"/"int"/"i" argument (muscle memory) is tolerated and dropped; a
# stray "external" is refused so you never think you launched an external scan.
case "${1:-}" in
  internal|int|i) shift ;;
  external|ext|e|x)
    echo "This is the INTERNAL-only scanner (apty-internal). Use apty-external for external mode." >&2
    exit 1 ;;
esac
MODE=internal
export KIT_MODE="$MODE"
source ./config.sh
source ./lib/common.sh

# ---- Presentation, phase registry (internal network recon) ----------------
BANNER=$(cat <<'B'
   █████╗ ██████╗ ████████╗██████╗
  ██╔══██╗██╔══██╗╚══██╔══╝██╔══██╗
  ███████║██████╔╝   ██║   ██████╔╝
  ██╔══██║██╔═══╝    ██║   ██╔══██╗
  ██║  ██║██║        ██║   ██║  ██║
  ╚═╝  ╚═╝╚═╝        ╚═╝   ╚═╝  ╚═╝
   apty-internal · internal network recon — NO AI, raw tool output only
B
)
MENU_TITLE='apty-internal · internal network assessment (no AI)'
# Phases 01–07 only: run the tools and SAVE THEIR RAW OUTPUT. There is no report/
# analysis phase — analyse the raw output later (see REPORT_PROMPT.md).
PHASE_ORDER=(01 02 03 04 05 06 07)
declare -A MODULE=(
  [01]=01-prep.sh        [02]=02-portscan.sh   [03]=03-enum-smb-ad.sh
  [04]=04-enum-web.sh    [05]=05-enum-db.sh    [06]=06-ad-recon.sh
  [07]=07-vuln-scan.sh
)
declare -A PHASE_DESC=(
  [01]="Preflight & live-host list"   [02]="Port & service scan"
  [03]="SMB / AD enumeration"         [04]="Web enumeration"
  [05]="Database enumeration"         [06]="AD recon (roasting / BloodHound)"
  [07]="Vulnerability detection"
)

printf '%s%s%s\n' "$C_CYN" "$BANNER" "$C_RST"

# ---- Config sanity (advisory; never hard-fails) --------------------------
validate_config

# ---- Project selection ----------------------------------------------------
# The output is namespaced by a PROJECT name. Re-using a name RESUMES that
# project (completed phases AND sub-tasks are skipped); a brand-new name starts
# a fresh scan. Provide it non-interactively via the PROJECT env var, else prompt.
PROJECT="${PROJECT:-}"
if [[ -z "$PROJECT" ]]; then
  read -rp "$(printf ' %sproject name%s (re-use to resume, new name to start fresh) ▸ ' "$C_CYN" "$C_RST")" PROJECT
fi
# Sanitise to a filesystem-safe slug: spaces -> '_', keep [A-Za-z0-9._-] only.
PROJECT=$(printf '%s' "$PROJECT" | tr ' ' '_' | tr -cd 'A-Za-z0-9._-')
[[ -n "$PROJECT" ]] || { err "A project name is required. Exiting."; exit 1; }
PROJECT_DIR="$OUTPUT_BASE/$PROJECT"

# ---- Scope (per project) --------------------------------------------------
# Each project keeps its OWN scope at <project>/scope.txt, shared by that
# project's internal and external runs. First use seeds it from the root scope
# (config's SCOPE_FILE); after that the project copy is authoritative, so editing
# it never disturbs another engagement.
PROJ_SCOPE="$PROJECT_DIR/scope.txt"
if [[ -s "$PROJ_SCOPE" ]]; then
  SCOPE_FILE="$PROJ_SCOPE"
  ok "Using project scope: $PROJ_SCOPE"
elif [[ -s "$SCOPE_FILE" ]]; then
  mkdir -p "$PROJECT_DIR"
  cp "$SCOPE_FILE" "$PROJ_SCOPE"
  SCOPE_FILE="$PROJ_SCOPE"
  ok "Seeded project scope from root scope.txt -> $PROJ_SCOPE (edit it for project-specific targets)"
fi
# Absolutise so phases that cd elsewhere still resolve it.
_sdir="$(cd "$(dirname "$SCOPE_FILE")" 2>/dev/null && pwd || true)"
[[ -n "$_sdir" ]] && SCOPE_FILE="$_sdir/$(basename "$SCOPE_FILE")"
export SCOPE_FILE

# ---- Authorisation / scope gate ------------------------------------------
require_scope
N=$(clean_scope | wc -l)
if [[ "$KIT_MODE" == "external" ]]; then
  warn "Scope: $N entries from '$SCOPE_FILE'. This runs ACTIVE recon against INTERNET-FACING assets."
  warn "Only proceed if you have WRITTEN authorisation covering every target IP/range/domain."
  warn "External scanning crosses third-party networks — confirm your rules of engagement (rate limits, hours, source IP)."
else
  warn "Scope: $N entries from '$SCOPE_FILE'. This runs ACTIVE recon scanning against them."
  warn "Only proceed if you have WRITTEN authorisation covering every target."
fi
read -rp "Type the word AUTHORISED to continue: " a
[[ "$a" == "AUTHORISED" ]] || { err "Not confirmed. Exiting."; exit 1; }

# ---- Optional authenticated AD recon (creds entered once, remembered) --------
# apty-internal does NOT hardcode domain creds in config.sh. The FIRST time a
# project runs with authenticated AD recon, the operator enters read-only domain
# creds (DC IP / domain / username / password-or-hash); they are saved per project
# at <project>/.ad_creds (chmod 600, plaintext, gitignored) and reused on every
# later run of that project — no re-typing. Precedence: environment/.env > saved
# project creds > interactive prompt. This runs BEFORE the run.log transcript
# starts and the password is read with NO echo; it is never written to run.log.
AD_CREDS_FILE="$PROJECT_DIR/.ad_creds"

_save_ad_creds() {
  mkdir -p "$PROJECT_DIR" 2>/dev/null || true
  ( umask 077
    {
      echo "# apty-internal — remembered read-only AD creds for project '$PROJECT'."
      echo "# PLAINTEXT secrets. chmod 600, gitignored. Delete this file to forget."
      printf 'DOMAIN=%q\n'   "${DOMAIN:-}"
      printf 'DC_IP=%q\n'    "${DC_IP:-}"
      printf 'USERNAME=%q\n' "${USERNAME:-}"
      printf 'PASSWORD=%q\n' "${PASSWORD:-}"
      printf 'NTHASH=%q\n'   "${NTHASH:-}"
    } > "$AD_CREDS_FILE" )
  chmod 600 "$AD_CREDS_FILE" 2>/dev/null || true
  ok "Saved AD creds for project '$PROJECT' -> $AD_CREDS_FILE (chmod 600; reused next run)."
}

prompt_ad_creds() {
  # 1) Environment / .env creds win. Keyed on DOMAIN (no OS sets it); a bare
  #    USERNAME is NOT treated as "creds provided" — it collides with the OS
  #    login env var.
  if [[ -n "${DOMAIN:-}" ]]; then
    ok "Using AD creds from the environment/.env (domain='${DOMAIN}', user='${USERNAME:-?}')."
    return 0
  fi
  # 2) Remembered creds for this project (saved on a previous run).
  if [[ -s "$AD_CREDS_FILE" ]]; then
    DOMAIN="" DC_IP="" USERNAME="" PASSWORD="" NTHASH=""
    # shellcheck disable=SC1090
    source "$AD_CREDS_FILE"
    export DOMAIN DC_IP USERNAME PASSWORD NTHASH
    ok "Loaded saved AD creds for project '$PROJECT' (domain='${DOMAIN:-?}', user='${USERNAME:-?}')."
    log "  (stored at $AD_CREDS_FILE — delete it to re-enter or go unauthenticated.)"
    return 0
  fi
  # 3) Unattended run with nothing saved -> unauthenticated. Clear OS USERNAME.
  if [[ ! -t 0 ]]; then
    export DOMAIN="" DC_IP="" USERNAME="" PASSWORD="" NTHASH=""
    log "Non-interactive run — staying UNAUTHENTICATED (no AD creds)."
    return 0
  fi
  # 4) First time, interactive: offer to enter + remember.
  local ans
  read -rp "Use authenticated AD recon with read-only domain creds? [y/N] " ans || ans=""
  if [[ ! "$ans" =~ ^([Yy]|yes)$ ]]; then
    export DOMAIN="" DC_IP="" USERNAME="" PASSWORD="" NTHASH=""
    ok "Proceeding UNAUTHENTICATED (no AD creds)."
    return 0
  fi
  read -rp "  Domain (e.g. CORP.LOCAL): " DOMAIN
  read -rp "  Domain Controller IP (e.g. 10.10.10.10): " DC_IP
  read -rp "  Username (read-only): " USERNAME
  read -rp "  Authenticate with [p]assword or NT [h]ash? [p/h] " ans
  PASSWORD=""; NTHASH=""
  if [[ "$ans" =~ ^[Hh] ]]; then
    read -rp "  NT hash: " NTHASH
  else
    read -rsp "  Password (hidden): " PASSWORD; printf '\n'
  fi
  export DOMAIN DC_IP USERNAME PASSWORD NTHASH
  ok "AD creds captured (domain='${DOMAIN:-?}', DC='${DC_IP:-?}', user='${USERNAME:-?}') — read-only, never sprayed, not echoed."
  read -rp "  Remember these creds for project '$PROJECT' (reuse next run)? [Y/n] " ans || ans=""
  if [[ "$ans" =~ ^([Nn]|no)$ ]]; then
    ok "Not saved — creds used for this run only."
  else
    _save_ad_creds
  fi
}
prompt_ad_creds

# ---- Run directory (per project + mode — re-runs resume from the first
# unfinished phase, and within a phase from the first unfinished sub-task). A
# re-run of the SAME project name picks up where it left off. Force a phase to
# re-run by naming it explicitly (./run.sh <mode> 04) or deleting its marker; a
# NEW project name gets a fresh directory and runs from the beginning. Internal
# and external live in separate sub-dirs so their markers never clash.
export RUN="$PROJECT_DIR/$KIT_MODE"
if [[ -d "$RUN" ]] && compgen -G "$RUN/.done-*" >/dev/null 2>&1; then
  ok "Resuming project '$PROJECT' ($KIT_MODE) — completed phases/sub-tasks will be skipped."
else
  ok "Starting new scan — project '$PROJECT' ($KIT_MODE)."
fi
mkdir -p "$RUN"
# Resolve RUN to an ABSOLUTE path. Phases that `cd` elsewhere (e.g. the phase-09
# archive task does `cd "$RUN"`) must still be able to reference "$RUN", which a
# relative path would break.
RUN="$(cd "$RUN" && pwd)"; export RUN
cp "$SCOPE_FILE" "$RUN/scope.txt"
ok "Output directory: $RUN"
exec > >(tee -a "$RUN/run.log") 2>&1   # full transcript

# Menu styling (bold tracks whether colours are enabled; BAR = left accent).
C_BLD=''; [[ -n "$C_CYN" ]] && C_BLD=$'\e[1m'
BAR="${C_CYN}┃${C_RST}"

# Run one phase (all its sub-tasks). Exports PHASE_ID so the sub-task framework
# can drop per-task resume markers. fresh=1 (default) clears any prior sub-task
# markers for this phase so it fully re-runs; fresh=0 keeps them so a phase that
# died partway resumes at its first unfinished sub-task.
run_phase() {
  local p="$1" fresh="${2:-1}" script="${MODULE[$1]:-}"
  [[ -n "$script" ]] || { warn "Unknown phase '$p' — skipping."; return 0; }
  if (( fresh )); then rm -f "$RUN/.tasks/$p-"*.done 2>/dev/null || true; fi
  phase "PHASE $p — $script"
  if PHASE_ID="$p" RUN="$RUN" bash "./$script"; then
    touch "$RUN/.done-$p"
  else
    warn "Phase $p exited non-zero — not marking complete; it will retry (resuming sub-tasks) next run."
  fi
}

# Run a list of phases. In resume mode (explicit=false) phases with a .done
# marker are skipped and partial phases RESUME their sub-tasks (fresh=0);
# explicit selection always re-runs the whole phase cleanly (fresh=1).
run_phases() {
  local explicit="$1"; shift
  local p fresh=0
  [[ "$explicit" == "true" ]] && fresh=1
  for p in "$@"; do
    [[ -n "${MODULE[$p]:-}" ]] || { warn "Unknown phase '$p' — skipping."; continue; }
    if [[ "$explicit" == "false" && -f "$RUN/.done-$p" ]]; then
      ok "PHASE $p — ${MODULE[$p]} already complete — skipping (rm $RUN/.done-$p to redo)."
      continue
    fi
    run_phase "$p" "$fresh"
  done
}

# Run a single sub-task within a phase (manual mode; no .done marker).
run_phase_task() {
  phase "PHASE $1 — sub-task '$2'"
  TASK_ONLY="$2" RUN="$RUN" bash "./${MODULE[$1]}" || warn "Sub-task '$2' exited non-zero."
}

# Print a phase's sub-tasks as "id<TAB>description" lines (no side effects).
phase_tasks() {
  TASK_LIST=1 RUN="$RUN" bash "./${MODULE[$1]}" 2>/dev/null \
    | awk -F'\t' '$1=="TASK"{print $2"\t"$3}'
}

print_summary() {
  ok "All RAW tool output under: $RUN"
  echo
  log "No report is generated (no AI). Zip this folder and analyse it later"
  log "(see REPORT_PROMPT.md). Key raw outputs:"
  echo "  - $RUN/run.log                       (full run transcript)"
  echo "  - $RUN/run_metadata.json             (scope, tool versions, timing)"
  echo "  - $RUN/live_hosts.txt                (live hosts) + hosts_*.txt (role lists)"
  echo "  - $RUN/02-portscan/                  (nmap: host_ports.txt, services.tsv, hosts/<ip>/service.nmap)"
  echo "  - $RUN/03-smb-ad/                    (SMB shares, null sessions, users, LDAP/AXFR, enum4linux)"
  echo "  - $RUN/04-web/                       (httpx, whatweb, nuclei.txt, exposures.txt, harvest/)"
  echo "  - $RUN/05-db/                        (db_nse.nmap — DB/empty-password checks)"
  echo "  - $RUN/06-ad-recon/                  (*hashes.txt — crack OFFLINE w/ hashcat; bloodhound, certipy)"
  echo "  - $RUN/07-vuln/                      (*_summary.txt EternalBlue/Zerologon/…, nuclei_critical, tls, snmp)"
  echo
  log "Make a shareable archive:  (cd \"$RUN/..\" && zip -r raw_output.zip \"$(basename "$RUN")\")"
}

# ---- Interactive sub-task menu: phase 01..09 -> sub-task -> run -----------
task_submenu() {
  local p="$1" lines ids=() descs=() id desc i sel
  lines=$(phase_tasks "$p")
  if [[ -z "$lines" ]]; then warn "No sub-tasks found for phase $p."; return 0; fi
  while IFS=$'\t' read -r id desc; do
    [[ -n "$id" ]] && { ids+=("$id"); descs+=("$desc"); }
  done <<<"$lines"
  while true; do
    printf '\n %s\n' "$BAR"
    printf ' %s  %s%sPhase %s%s  %s%s%s\n' "$BAR" "$C_BLD" "$C_CYN" "$p" "$C_RST" "$C_DIM" "${PHASE_DESC[$p]}" "$C_RST"
    printf ' %s  %spick a sub-task to run on its own%s\n' "$BAR" "$C_DIM" "$C_RST"
    printf ' %s\n' "$BAR"
    for i in "${!ids[@]}"; do
      printf ' %s   %s%2d%s  %s%-13s%s %s%s%s\n' \
        "$BAR" "$C_YEL" "$((i+1))" "$C_RST" "$C_GRN" "${ids[$i]}" "$C_RST" "$C_DIM" "${descs[$i]}" "$C_RST"
    done
    printf ' %s\n' "$BAR"
    printf ' %s   %sa%s  %s▶%s run the whole phase %s\n' "$BAR" "$C_YEL" "$C_RST" "$C_GRN" "$C_RST" "$p"
    printf ' %s   %sb%s  %s◂%s back to phase list\n'     "$BAR" "$C_YEL" "$C_RST" "$C_BLU" "$C_RST"
    printf ' %s\n' "$BAR"
    read -rp "$(printf ' %stask ▸%s ' "$C_CYN" "$C_RST")" sel || { echo; return 0; }
    case "$sel" in
      b|B|"") return 0 ;;
      a|A)    run_phase "$p" ;;
      *)
        if [[ "$sel" =~ ^[0-9]+$ ]] && (( sel>=1 && sel<=${#ids[@]} )); then
          run_phase_task "$p" "${ids[$((sel-1))]}"
        else
          warn "Invalid selection: '$sel'"
        fi ;;
    esac
  done
}

interactive_menu() {
  local p choice
  while true; do
    printf '\n %s\n' "$BAR"
    printf ' %s  %s%s%s%s\n' "$BAR" "$C_BLD" "$C_CYN" "$MENU_TITLE" "$C_RST"
    printf ' %s  %spick a phase, then a sub-task — or run everything%s\n' "$BAR" "$C_DIM" "$C_RST"
    printf ' %s\n' "$BAR"
    for p in "${PHASE_ORDER[@]}"; do
      if [[ -f "$RUN/.done-$p" ]]; then
        printf ' %s   %s✓%s  %s%s%s  %s\n' "$BAR" "$C_GRN" "$C_RST" "$C_CYN" "$p" "$C_RST" "${PHASE_DESC[$p]}"
      else
        printf ' %s   %s·%s  %s%s%s  %s\n' "$BAR" "$C_DIM" "$C_RST" "$C_CYN" "$p" "$C_RST" "${PHASE_DESC[$p]}"
      fi
    done
    printf ' %s\n' "$BAR"
    printf ' %s   %sa%s  %s▶%s run ALL phases  %s(full chain, resume-aware)%s\n' \
      "$BAR" "$C_YEL" "$C_RST" "$C_GRN" "$C_RST" "$C_DIM" "$C_RST"
    printf ' %s   %sq%s  %s✕%s quit\n' "$BAR" "$C_YEL" "$C_RST" "$C_RED" "$C_RST"
    printf ' %s\n' "$BAR"
    read -rp "$(printf ' %sphase ▸%s ' "$C_CYN" "$C_RST")" choice || { echo; return 0; }
    case "$choice" in
      q|Q|"") return 0 ;;
      a|A)    run_phases false "${PHASE_ORDER[@]}" ;;
      *)
        if [[ -n "${MODULE[$choice]:-}" ]]; then task_submenu "$choice"
        else warn "Unknown phase: '$choice'"; fi ;;
    esac
  done
}

# ---- Dispatch -------------------------------------------------------------
if [[ "${1:-}" =~ ^(menu|-i|--menu|--interactive)$ ]]; then
  interactive_menu
  echo
  print_summary
  exit 0
fi

# Explicit phase selection forces those phases to re-run (ignoring markers);
# the default full chain resumes, skipping already-completed phases.
EXPLICIT=true
PHASES=("$@")
[[ ${#PHASES[@]} -eq 0 ]] && { PHASES=("${PHASE_ORDER[@]}"); EXPLICIT=false; }

START=$(date +%s)
run_phases "$EXPLICIT" "${PHASES[@]}"
DUR=$(( $(date +%s) - START ))
phase "DONE in $((DUR/60))m $((DUR%60))s"
print_summary
