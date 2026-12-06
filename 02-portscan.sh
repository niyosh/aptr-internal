#!/usr/bin/env bash
# ==========================================================================
# 02-portscan.sh  -  Full TCP + top UDP, then service/version + default NSE.
# Produces per-host service files and role-based host lists for later modules.
# ==========================================================================
set -euo pipefail
cd "$(dirname "$0")"
source ./config.sh
source ./lib/common.sh
RUN="${RUN:?RUN not set}"
OUT="$RUN/02-portscan"; mkdir -p "$OUT"; LOG="$OUT/portscan.log"
SCOPE_TMP=$(mktemp /tmp/scope_XXXXXX.txt)
clean_scope > "$SCOPE_TMP"
trap 'rm -f "$SCOPE_TMP"' EXIT
LIVE="$RUN/live_hosts.txt"
# Root-aware privilege prefix (empty when already root); exported so the parallel
# per-host service scan (child bash via xargs) inherits it.
SUDO="$(priv)"; export SUDO
task_listing || [[ -s "$LIVE" ]] || { err "No live hosts. Run 01 first."; exit 1; }

phase "Port & Service Scanning"

# ---- helper: build host:ports map from the nmap discovery scan ------------
build_map() {
  if [[ -f "$OUT/full_tcp.gnmap" ]]; then
    grep '/open/' "$OUT/full_tcp.gnmap" | while read -r line; do
      ip=$(awk '{print $2}' <<<"$line")
      ports=$(grep -oE '[0-9]+/open' <<<"$line" | cut -d/ -f1 | paste -sd, -)
      [[ -n "$ports" ]] && echo "$ip $ports"
    done
  fi
}

scan_host() {
  local ip="$1" ports="$2"
  local hd="$OUT/hosts/$ip"; mkdir -p "$hd"
  printf '%s[sCV]%s %s -> %s\n' "$C_DIM" "$C_RST" "$ip" "$ports"
  $SUDO nmap -sCV -Pn -p"$ports" -T"$NMAP_TIMING" \
    --version-intensity 6 "$ip" -oA "$hd/service" >/dev/null 2>&1 || true
}

classify() {
  local pat="$1" outfile="$2"
  # A no-match grep exits 1; under `set -euo pipefail` that would abort the
  # whole module, so swallow it — an empty role list is a valid outcome.
  grep -rilE "$pat" "$OUT/hosts"/*/service.nmap 2>/dev/null \
    | sed 's#.*/hosts/##; s#/service.nmap##' | sort -u > "$RUN/$outfile" || true
}

# ---- Sub-task: full-TCP discovery -> host_ports.txt -----------------------
# nmap-only by design: masscan's stateless flooding drops replies on busy or
# rate-limited networks (ports appear "closed" that are actually open), so this
# phase uses nmap's reliable SYN scan for discovery.
t_discover() {
  # nmap-only discovery (apty-internal): reliable SYN scan on busy/rate-limited
  # internal LANs. Skippable via the ⏭ control; service/version is confirmed by
  # t_service_scan (nmap -sCV) on the open ports found here.
  log "Full TCP port discovery (nmap -sS -p-)"
  run_skip "$LOG" "nmap — TCP discovery" $SUDO nmap -sS -p- -Pn --min-rate "$MIN_RATE" -T"$NMAP_TIMING" \
    --open -iL "$LIVE" -oA "$OUT/full_tcp" || true
  build_map | sort -u > "$OUT/host_ports.txt"
  ok "Hosts with open TCP ports: $(wc -l < "$OUT/host_ports.txt")"
}

# ---- Sub-task: targeted -sCV on discovered open ports (per host) ----------
t_service_scan() {
  [[ -s "$OUT/host_ports.txt" ]] || { warn "No host_ports.txt — run the 'discover' task first."; return 0; }
  export -f scan_host; export OUT C_DIM C_RST NMAP_TIMING
  log "Service/version + default scripts on open ports (parallel x$THREADS)"
  while read -r ip ports; do printf '%s\t%s\n' "$ip" "$ports"; done < "$OUT/host_ports.txt" \
    | xargs -P "$THREADS" -d '\n' -I{} bash -c 'IFS=$'"'"'\t'"'"' read -r ip ports <<<"{}"; scan_host "$ip" "$ports"'
}

# ---- Sub-task: top UDP (slow) ---------------------------------------------
t_udp() {
  if [[ "$SKIP_UDP" != "true" ]]; then
    log "Top-${UDP_TOP_PORTS:-500} UDP scan (SNMP/DNS/NetBIOS/etc.)"
    run "$LOG" $SUDO nmap -sU --top-ports "${UDP_TOP_PORTS:-500}" -Pn --open --min-rate "$((MIN_RATE/2))" \
      -iL "$LIVE" -oA "$OUT/udp_top" || true
  else
    log "SKIP_UDP=true — skipping UDP scan."
  fi
}

# ---- Sub-task: classify hosts into role buckets + web URL list ------------
t_classify() {
  phase "Role classification (from service scans)"
  # Broad classification so later phases (SMB/AD, DB, web, vuln) get rich target
  # lists. Match nmap service names AND well-known port numbers so a port nmap
  # fails to fingerprint still buckets.
  classify 'microsoft-ds|netbios-ssn|port 445|port 139'                "hosts_smb.txt"
  classify 'ldap|kerberos-sec|port 88|microsoft-ds.*Active'            "hosts_dc.txt"
  classify 'ldap|port 389|port 636|port 3268|port 3269'               "hosts_ldap.txt"
  classify 'http|https|ssl/http'                                       "hosts_web.txt"
  classify 'ms-sql|mysql|postgresql|oracle|mongodb|redis|elasticsearch|cassandra|couchdb|memcached|db2|port 1433|port 3306|port 5432|port 1521|port 27017|port 6379|port 9200|port 9042|port 5984|port 11211' "hosts_db.txt"
  classify 'ms-wbt-server|rdp|port 3389'                              "hosts_rdp.txt"
  classify 'winrm|wsman|port 5985|port 5986'                          "hosts_winrm.txt"
  classify 'nfs|mountd|rpcbind|portmapper|port 2049|port 111'         "hosts_nfs.txt"
  classify '\bssh\b|port 22'                                          "hosts_ssh.txt"
  classify '\bftp\b|port 21'                                          "hosts_ftp.txt"
  classify 'telnet|port 23'                                           "hosts_telnet.txt"
  classify '\bvnc\b|port 5900|port 5901'                             "hosts_vnc.txt"
  classify 'smtp|port 25|port 465|port 587'                          "hosts_smtp.txt"
  classify 'imap|pop3|port 143|port 110|port 993|port 995'           "hosts_mail.txt"
  classify 'domain|port 53'                                          "hosts_dns.txt"
  classify 'snmp|port 161'                                           "hosts_snmp.txt"
  classify 'msrpc|port 135|port 593'                                 "hosts_rpc.txt"
  classify 'docker|port 2375|port 2376'                             "hosts_docker.txt"
  classify 'kubernetes|port 6443|port 10250|etcd|port 2379'         "hosts_k8s.txt"

  local f n
  for f in hosts_smb hosts_dc hosts_ldap hosts_web hosts_db hosts_rdp hosts_winrm \
           hosts_nfs hosts_ssh hosts_ftp hosts_telnet hosts_vnc hosts_smtp hosts_mail \
           hosts_dns hosts_snmp hosts_rpc hosts_docker hosts_k8s; do
    n=$( [[ -f "$RUN/$f.txt" ]] && wc -l < "$RUN/$f.txt" || echo 0 )
    (( n > 0 )) && ok "$(printf '%-12s' "$f"): $n hosts"
  done

  # Build a web URL list (http/https) for the web module.
  # Match on the service name AND on common web port numbers, so a port that
  # nmap fails to fingerprint (e.g. a slow Tomcat that comes back as "unknown")
  # is still treated as web. Surround with spaces for whole-token matching.
  local WEB_PORTS_HTTP=" 80 81 591 2480 3000 5000 7001 7070 7080 8000 8008 8080 8081 8082 8088 8180 8280 8888 9000 9080 9090 "
  local WEB_PORTS_HTTPS=" 443 832 981 1311 4443 7443 8243 8443 9443 "
  : > "$RUN/web_urls.txt"
  local nmapf ip port line
  for nmapf in "$OUT"/hosts/*/service.nmap; do
    [[ -f "$nmapf" ]] || continue          # glob didn't match -> no hosts
    ip=$(basename "$(dirname "$nmapf")")
    { grep -E '^[0-9]+/tcp +open' "$nmapf" 2>/dev/null || true; } | while read -r line; do
      port=$(cut -d/ -f1 <<<"$line")
      if   grep -qiE 'https|ssl/http' <<<"$line" || [[ "$WEB_PORTS_HTTPS" == *" $port "* ]]; then
        echo "https://$ip:$port"
      elif grep -qiE 'http'           <<<"$line" || [[ "$WEB_PORTS_HTTP"  == *" $port "* ]]; then
        echo "http://$ip:$port"
      fi
    done
  done | sort -u >> "$RUN/web_urls.txt"
  ok "Web URLs: $(wc -l < "$RUN/web_urls.txt") -> $RUN/web_urls.txt"
}

# ---- Sub-task: structured scan summary (JSON + services.tsv) --------------
t_portscan_summary() {
  have python3 || { warn "python3 not found — skipping portscan_summary.json."; return 0; }
  if python3 reporting/nmap_summary.py --scan-dir "$OUT" --mode "${KIT_MODE:-internal}"; then
    ok "Structured scan summary -> $OUT/portscan_summary.json + $OUT/services.tsv"
  else
    warn "nmap_summary.py failed — per-host XML still available."
  fi
}

task discover     "Full TCP discovery (nmap -sS -p-) -> host_ports.txt" t_discover
task service_scan "Service/version + NSE on open ports (nmap -sCV)"     t_service_scan
task udp          "Top-${UDP_TOP_PORTS:-500} UDP scan (set SKIP_UDP=true to skip)" t_udp
task classify     "Classify hosts by role + build web_urls.txt"         t_classify
task summary      "Structured scan summary (portscan_summary.json)"     t_portscan_summary
run_tasks
