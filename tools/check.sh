#!/usr/bin/env bash
# ==========================================================================
# tools/check.sh  -  Developer guardrail: lint + smoke-test the kit.
#
#   tools/check.sh           # run everything (syntax + shellcheck + smoke)
#   tools/check.sh syntax    # bash -n on every script
#   tools/check.sh lint      # shellcheck (skipped with a note if not installed)
#   tools/check.sh smoke     # list every phase's sub-tasks in both modes
#
# Wrapped by the Makefile, but works standalone (no `make` needed). Exits
# non-zero if any check fails — suitable for CI / a pre-commit hook.
# ==========================================================================
set -uo pipefail
cd "$(dirname "$0")/.."   # kit root

C_G=$'\e[32m'; C_R=$'\e[31m'; C_Y=$'\e[33m'; C_0=$'\e[0m'
pass=0; fail=0
ok()   { printf '%s  ok%s  %s\n'   "$C_G" "$C_0" "$*"; pass=$((pass+1)); }
bad()  { printf '%s FAIL%s %s\n'   "$C_R" "$C_0" "$*"; fail=$((fail+1)); }
note() { printf '%s  ..%s  %s\n'   "$C_Y" "$C_0" "$*"; }

ALL_SH=( *.sh lib/*.sh tools/*.sh )

do_syntax() {
  printf '\n== syntax (bash -n) ==\n'
  local f
  for f in "${ALL_SH[@]}"; do
    if bash -n "$f" 2>/tmp/_cberr; then ok "$f"; else bad "$f"; cat /tmp/_cberr; fi
  done
}

do_lint() {
  printf '\n== shellcheck ==\n'
  if ! command -v shellcheck >/dev/null 2>&1; then
    note "shellcheck not installed — skipping (apt install shellcheck). Not counted as failure."
    return 0
  fi
  local f
  for f in "${ALL_SH[@]}"; do
    if shellcheck -x "$f"; then ok "$f"; else bad "shellcheck: $f"; fi
  done
}

# Unit: shared scope classifier (lib/common.sh scope_kind) must bound octets /
# prefixes and classify IP/CIDR/range/domain correctly — the prep phases rely
# on it to reject garbage before it reaches nmap.
do_unit() {
  printf '\n== unit (scope_kind) ==\n'
  local out
  out=$(KIT_MODE=internal SCOPE_FILE=/dev/null bash -c '
    source ./config.sh >/dev/null 2>&1; source ./lib/common.sh >/dev/null 2>&1
    declare -A want=(
      [10.10.10.5]=ip [10.0.0.0/24]=cidr [192.168.50.10-50]=range
      [example.com]=domain [999.1.1.1]=bad [10.0.0.1/33]=bad
      [1.2.3.4-2]=bad [10.0.0.256]=bad [not_a_host]=bad )
    rc=0
    for e in "${!want[@]}"; do
      g=$(scope_kind "$e")
      [[ "$g" == "${want[$e]}" ]] || { echo "MISMATCH $e -> $g (want ${want[$e]})"; rc=1; }
    done
    [[ $(cidr_hosts 10.0.0.0/24) == 256 ]] || { echo "cidr_hosts /24 wrong"; rc=1; }
    # network helpers used by external OSINT scope hygiene
    ip_in_cidr 104.16.5.5 104.16.0.0/13 || { echo "ip_in_cidr cloudflare miss"; rc=1; }
    ip_in_cidr 8.8.8.8 104.16.0.0/13 && { echo "ip_in_cidr false positive"; rc=1; }
    is_bogon 10.1.2.3 || { echo "is_bogon private miss"; rc=1; }
    is_bogon 8.8.8.8 && { echo "is_bogon public false positive"; rc=1; }
    [[ $(cdn_ip_match 104.16.5.5) == cloudflare ]] || { echo "cdn_ip_match cloudflare wrong"; rc=1; }
    [[ $(cdn_ip_match 151.101.1.1) == fastly ]] || { echo "cdn_ip_match fastly wrong"; rc=1; }
    cdn_ip_match 8.8.8.8 >/dev/null && { echo "cdn_ip_match false positive"; rc=1; }
    # SECURITY BOUNDARY: targeted-detection allowlist must drop dangerous items.
    t=$(echo "cve,dos,brute,exploit,fuzzing,intrusive,log4j,fortinet" | _detect_safe_tags)
    echo "$t" | grep -qE "(^|,)(dos|brute|exploit|fuzzing|intrusive)(,|$)" && { echo "detect: dangerous nuclei tag leaked!"; rc=1; }
    { echo "$t" | grep -q "cve" && echo "$t" | grep -q "log4j"; } || { echo "detect: safe tag dropped"; rc=1; }
    s=$(echo "ssl-cert,smb-brute,ssh-brute,http-shellshock,ftp-anon" | _detect_safe_scripts)
    echo "$s" | grep -qE "brute|shellshock" && { echo "detect: unsafe NSE script leaked!"; rc=1; }
    { echo "$s" | grep -q "ssl-cert" && echo "$s" | grep -q "ftp-anon"; } || { echo "detect: safe NSE dropped"; rc=1; }
    exit $rc' 2>&1)
  if [[ -z "$out" ]]; then ok "scope_kind + net helpers + detection allowlist"; else bad "unit checks"; printf '%s\n' "$out"; fi
}

# Python reporters: byte-compile every reporting/*.py, then functionally
# smoke-test findings.py — feed it a synthetic REPORT.md and assert it emits
# valid JSON + SARIF + an HTML dashboard. Skipped (not failed) without python3.
do_python() {
  printf '\n== python reporters ==\n'
  if ! command -v python3 >/dev/null 2>&1; then
    note "python3 not installed — skipping python checks. Not counted as failure."
    return 0
  fi
  local f
  for f in reporting/*.py; do
    [[ -f "$f" ]] || continue
    if python3 -m py_compile "$f" 2>/tmp/_pyerr; then ok "py_compile $f"; else bad "py_compile $f"; cat /tmp/_pyerr; fi
  done
  # Functional smoke for findings.py (the structured-output exporter).
  local tmp; tmp=$(mktemp -d)
  cat > "$tmp/REPORT.md" <<'MD'
# Internal Network Recon Report

- **Scope file:** `x` (3 entries)

## Asset Summary

| Metric | Count |
|--------|-------|
| SMB hosts | 2 |

## Executive Summary — Top Risks (prioritised)

| ID | Severity | Finding | Evidence |
|----|----------|---------|----------|
| RK-001 | **CRITICAL** | MS17-010 indicated | `x/07-vuln/smb_vuln_summary.txt` |
| RK-002 | **MEDIUM** | SMB signing disabled | `x/02-portscan/hosts/` |
MD
  if python3 reporting/findings.py -i "$tmp" --mode internal >/dev/null 2>/tmp/_fnderr \
     && python3 - "$tmp" <<'PY' 2>/tmp/_fnderr
import json,sys,os
d=json.load(open(os.path.join(sys.argv[1],"findings.json"),encoding="utf-8"))
assert d["counts"]["total"]==2, d["counts"]
assert d["counts"]["CRITICAL"]==1 and d["counts"]["MEDIUM"]==1
json.load(open(os.path.join(sys.argv[1],"findings.sarif"),encoding="utf-8"))
assert os.path.getsize(os.path.join(sys.argv[1],"dashboard.html"))>500
PY
  then ok "findings.py smoke (JSON/SARIF/HTML)"; else bad "findings.py smoke"; cat /tmp/_fnderr 2>/dev/null; fi
  rm -rf "$tmp"

  # Functional smoke for osint_summary.py (external OSINT summariser).
  local otmp; otmp=$(mktemp -d); mkdir -p "$otmp/02-osint"
  printf 'a.example.com\nb.example.com\n' > "$otmp/02-osint/subdomains.txt"
  printf '203.0.113.5\n104.16.1.1\n'      > "$otmp/resolved_hosts.txt"
  printf '203.0.113.5\n'                  > "$otmp/02-osint/resolved.txt"
  printf '104.16.1.1\tcloudflare\n'       > "$otmp/02-osint/cdn_hosts.txt"
  printf 'example.com\n'                  > "$otmp/domain_targets.txt"
  printf 'http://a.example.com/old\n'     > "$otmp/02-osint/wayback_urls.txt"
  printf '8.8.8.8 ports=[443] vulns=[CVE-2021-1] cpes=[] tags=[]\n' > "$otmp/02-osint/internetdb.txt"
  printf '===== example.com =====\nSPF:   *** MISSING ***\nDMARC: *** MISSING ***\nDNSSEC: unsigned\n' > "$otmp/02-osint/email_security.txt"
  if python3 reporting/osint_summary.py -i "$otmp" >/dev/null 2>/tmp/_oserr \
     && python3 - "$otmp" <<'PY' 2>/tmp/_oserr
import json,sys,os
d=json.load(open(os.path.join(sys.argv[1],"02-osint","osint_summary.json"),encoding="utf-8"))
assert d["scope_hygiene"]["cdn_waf_ips"]==1, d
assert d["footprint"]["scannable_ips"]==1
assert d["footprint"]["wayback_urls"]==1
assert len(d["internetdb_cve_hosts"])==1 and d["internetdb_cve_hosts"][0]["cves"]==["CVE-2021-1"]
assert d["email_authentication"]["example.com"]["dnssec"] is False
assert "example.com" in d["email_weak_domains"]
PY
  then ok "osint_summary.py smoke (JSON)"; else bad "osint_summary.py smoke"; cat /tmp/_oserr 2>/dev/null; fi
  rm -rf "$otmp"

  # Functional smoke for nmap_summary.py (portscan XML -> JSON + services.tsv).
  local ntmp; ntmp=$(mktemp -d); mkdir -p "$ntmp/hosts/10.0.0.5"
  cat > "$ntmp/hosts/10.0.0.5/service.xml" <<'XML'
<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="2375"><state state="open"/><service name="docker"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.18"/></port>
<port protocol="tcp" portid="9"><state state="closed"/><service name="x"/></port>
</ports></host></nmaprun>
XML
  if python3 reporting/nmap_summary.py --scan-dir "$ntmp" --mode external >/dev/null 2>/tmp/_nmerr \
     && python3 - "$ntmp" <<'PY' 2>/tmp/_nmerr
import json,sys,os
d=json.load(open(os.path.join(sys.argv[1],"portscan_summary.json"),encoding="utf-8"))
assert d["totals"]["open_services"]==2, d["totals"]
assert "docker" in d["roles"] and "web" in d["roles"]
sev={r["port"]:r["severity"] for r in d["risky_exposures"]}
assert sev[2375]=="CRITICAL", sev
assert os.path.getsize(os.path.join(sys.argv[1],"services.tsv"))>0
PY
  then ok "nmap_summary.py smoke (JSON/TSV)"; else bad "nmap_summary.py smoke"; cat /tmp/_nmerr 2>/dev/null; fi
  rm -rf "$ntmp"

  # Functional smoke for plan_detections.py — must emit only SAFE jobs.
  local ptmp; ptmp=$(mktemp -d); mkdir -p "$ptmp/03-portscan" "$ptmp/04-web" "$ptmp/ai"
  cat > "$ptmp/03-portscan/portscan_summary.json" <<'JSON'
{"hosts":[{"ip":"8.8.8.8","ports":[{"port":443,"service":"https","tunnel":"ssl"},{"port":22,"service":"ssh"}]}],
"service_tally":{"https":1,"ssh":1},"risky_exposures":[{"ip":"8.8.8.8","port":22,"service":"ssh","label":"ssh","severity":"LOW"}]}
JSON
  printf 'https://8.8.8.8:443/\n' > "$ptmp/web_urls.txt"
  printf 'cve\ndos\nbrute\njenkins\n' > "$ptmp/04-web/ai_nuclei_tags.txt"
  if python3 reporting/plan_detections.py -i "$ptmp" --mode external >/dev/null 2>/tmp/_plerr \
     && python3 - "$ptmp" <<'PY' 2>/tmp/_plerr
import json,sys,os
d=json.load(open(os.path.join(sys.argv[1],"ai","detections.json"),encoding="utf-8"))
tags=",".join(j["params"].get("tags","") for j in d["jobs"] if j["type"]=="nuclei").split(",")
assert "dos" not in tags and "brute" not in tags, tags
assert "cve" in tags and "jenkins" in tags
for j in d["jobs"]:
    assert j["type"] in ("nuclei","nse","tls"), j
    if j["type"]=="nse":
        assert "brute" not in j["params"]["scripts"] and "exploit" not in j["params"]["scripts"]
PY
  then ok "plan_detections.py smoke (safe jobs only)"; else bad "plan_detections.py smoke"; cat /tmp/_plerr 2>/dev/null; fi
  rm -rf "$ptmp"

  # Functional smoke for aggregate.py (unified attack_surface.json).
  local atmp; atmp=$(mktemp -d); mkdir -p "$atmp/03-portscan" "$atmp/ai"
  mkdir -p "$atmp/07-vuln" "$atmp/06-takeover"
  cat > "$atmp/03-portscan/portscan_summary.json" <<'JSON'
{"hosts":[{"ip":"8.8.8.8","ports":[{"port":443,"service":"https"}]}],
"roles":{"web":["8.8.8.8"]},"role_counts":{"web":1},
"risky_exposures":[{"ip":"8.8.8.8","port":443,"label":"web","severity":"LOW"}]}
JSON
  printf '{"key_findings":[{"severity":"HIGH","title":"t","rationale":"r","evidence":"e"}]}' > "$atmp/ai/03-portscan.json"
  printf 'CVE-2021-44228 log4j http://y\n' > "$atmp/07-vuln/nuclei_cve.txt"
  printf 'app.x is vulnerable to takeover\n' > "$atmp/06-takeover/takeover.txt"
  if python3 reporting/aggregate.py -i "$atmp" --mode external >/dev/null 2>/tmp/_agerr \
     && python3 - "$atmp" <<'PY' 2>/tmp/_agerr
import json,sys,os
d=json.load(open(os.path.join(sys.argv[1],"attack_surface.json"),encoding="utf-8"))
assert d["stats"]["hosts"]==1 and d["stats"]["ai_findings"]==1, d["stats"]
assert d["hosts"][0]["roles"]==["web"]
# cross-phase deterministic findings must fire (07-vuln + 06-takeover)
ph=set(f["phase"] for f in d["findings"])
assert "07-vuln" in ph and "06-takeover" in ph, ph
assert d["stats"]["findings"]>=2
PY
  then ok "aggregate.py smoke (attack_surface.json)"; else bad "aggregate.py smoke"; cat /tmp/_agerr 2>/dev/null; fi
  rm -rf "$atmp"

  # Functional smoke for coverage.py (completeness/gap report).
  local ctmp; ctmp=$(mktemp -d); mkdir -p "$ctmp/coverage"
  printf 'nmap\tpresent\treq\nnuclei\tmissing\t\nsudo\tmissing\treq\n' > "$ctmp/coverage/tools.tsv"
  touch "$ctmp/.done-01" "$ctmp/.done-02"
  if python3 reporting/coverage.py -i "$ctmp" --mode external >/dev/null 2>/tmp/_cverr \
     && python3 - "$ctmp" <<'PY' 2>/tmp/_cverr
import json,sys,os
d=json.load(open(os.path.join(sys.argv[1],"coverage.json"),encoding="utf-8"))
assert "sudo" in d["tools"]["missing_required"] and "nuclei" in d["tools"]["missing_optional"]
assert d["phases_complete"]==2 and 0 <= d["coverage_score"] <= 100
assert any("nuclei" in w for w in d["warnings"])
PY
  then ok "coverage.py smoke (gaps + score)"; else bad "coverage.py smoke"; cat /tmp/_cverr 2>/dev/null; fi
  rm -rf "$ctmp"

  # Functional smoke for enrich.py (CVE -> KEV/EPSS risk enrichment).
  local etmp; etmp=$(mktemp -d); mkdir -p "$etmp/07-vuln" "$etmp/data"
  printf 'CVE-2021-44228 log4shell\nCVE-2099-0001 unknown\n' > "$etmp/07-vuln/nuclei_cve.txt"
  printf '{"vulnerabilities":[{"cveID":"CVE-2021-44228","dateAdded":"2021-12-10","knownRansomwareCampaignUse":"Known"}]}' > "$etmp/data/kev.json"
  printf 'cve,epss,percentile\nCVE-2021-44228,0.97,0.99\n' > "$etmp/data/epss.csv"
  if python3 reporting/enrich.py -i "$etmp" --kev "$etmp/data/kev.json" --epss "$etmp/data/epss.csv" >/dev/null 2>/tmp/_enerr \
     && python3 - "$etmp" <<'PY' 2>/tmp/_enerr
import json,sys,os
d=json.load(open(os.path.join(sys.argv[1],"cve_enrichment.json"),encoding="utf-8"))
assert d["summary"]["cves_found"]==2 and d["summary"]["kev_actively_exploited"]==1
assert d["kev_cves"]==["CVE-2021-44228"]
assert d["cves"][0]["kev"] is True and d["cves"][0]["kev_ransomware"] is True
PY
  then ok "enrich.py smoke (KEV/EPSS)"; else bad "enrich.py smoke"; cat /tmp/_enerr 2>/dev/null; fi
  rm -rf "$etmp"

  # Functional smoke for diff.py (run-over-run delta).
  local dtmp; dtmp=$(mktemp -d)
  printf '{"findings":[{"phase":"07-vuln","category":"web","title":"A"}],"exposures":[],"hosts":[{"ip":"1.1.1.1"}],"kev_cves":[]}' > "$dtmp/base.json"
  printf '{"findings":[{"phase":"07-vuln","category":"web","title":"B"}],"exposures":[],"hosts":[{"ip":"2.2.2.2"}],"kev_cves":["CVE-1"]}' > "$dtmp/cur.json"
  if python3 reporting/diff.py --current "$dtmp/cur.json" --baseline "$dtmp/base.json" -o "$dtmp/diff.json" >/dev/null 2>/tmp/_dferr \
     && python3 - "$dtmp" <<'PY' 2>/tmp/_dferr
import json,sys,os
d=json.load(open(os.path.join(sys.argv[1],"diff.json"),encoding="utf-8"))
assert d["summary"]["new_findings"]==1 and d["summary"]["fixed_findings"]==1
assert d["new_hosts"]==["2.2.2.2"] and d["summary"]["new_kev"]==1
PY
  then ok "diff.py smoke (new/fixed/persistent)"; else bad "diff.py smoke"; cat /tmp/_dferr 2>/dev/null; fi
  rm -rf "$dtmp"
}

# Smoke: every phase must list its sub-tasks (TASK_LIST=1) cleanly in both modes.
# Needs a throwaway scope + RUN dir; nothing is actually scanned.
do_smoke() {
  printf '\n== smoke (phase task listing, both modes) ==\n'
  local tmp scope mode script ids
  tmp=$(mktemp -d); scope="$tmp/scope.txt"; printf '203.0.113.10\n' > "$scope"
  export SCOPE_FILE="$scope" RUN="$tmp/run"; mkdir -p "$RUN"
  printf 'http://203.0.113.10\n' > "$RUN/web_urls.txt"
  printf '203.0.113.10\n' > "$RUN/live_hosts.txt"
  for mode in internal external; do
    local prefix=""; [[ "$mode" == external ]] && prefix="x"
    for script in "${prefix}0"{1..9}-*.sh; do
      [[ -f "$script" ]] || continue
      ids=$(KIT_MODE="$mode" TASK_LIST=1 bash "./$script" 2>/dev/null \
            | awk -F'\t' '$1=="TASK"{c++} END{print c+0}')
      if [[ "${ids:-0}" -ge 1 ]]; then ok "$mode/$script ($ids tasks)"; else bad "$mode/$script listed no tasks"; fi
    done
  done
  rm -rf "$tmp"
}

case "${1:-all}" in
  syntax) do_syntax ;;
  lint)   do_lint ;;
  unit)   do_unit ;;
  smoke)  do_smoke ;;
  python) do_python ;;
  all)    do_syntax; do_lint; do_unit; do_python; do_smoke ;;
  *) echo "usage: $0 [all|syntax|lint|unit|python|smoke]" >&2; exit 2 ;;
esac

printf '\n== summary: %s passed, %s failed ==\n' "$pass" "$fail"
[[ "$fail" -eq 0 ]]
