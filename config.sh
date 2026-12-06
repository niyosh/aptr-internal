#!/usr/bin/env bash
# ==========================================================================
# config.sh  -  Central configuration. EDIT THIS before running anything.
#
# This kit is RECON-ONLY: discovery, enumeration, fingerprinting, and
# non-exploitative vulnerability DETECTION. It performs no exploitation, no
# password spraying, no credential brute force, and no service-disruptive
# actions.
#
# The kit runs in one of two MODES, chosen by run.sh (internal | external) and
# exported as KIT_MODE:
#   internal  -  internal network recon (the original APTR behaviour)
#   external  -  external attack-surface recon (the original APTR behaviour)
# Settings below that apply to only one mode are tagged [internal] / [external];
# the other mode simply ignores them. Performance defaults differ per mode.
# ==========================================================================

# Default to internal when a phase is launched standalone (run.sh sets this).
KIT_MODE="${KIT_MODE:-internal}"

# --- Local secrets / overrides (gitignored) --------------------------------
# Keep CREDENTIALS and API KEYS out of this tracked file. If a `.env` exists
# next to this config, it is sourced FIRST so anything it sets (DOMAIN, USERNAME,
# PASSWORD, NTHASH, *_API_KEY, …) wins over the `${VAR:-default}` defaults below.
# Copy .env.example to .env and fill it in. `.env` is in .gitignore.
_ENV_FILE="$(dirname "${BASH_SOURCE[0]}")/.env"
[[ -f "$_ENV_FILE" ]] && source "$_ENV_FILE"

# --- Scope -----------------------------------------------------------------
# One target per line. Comments (#) and blanks ignored.
#   internal : an IP, range, or CIDR.
#   external : a public IP, IP range, CIDR, or a root DOMAIN. Domains are
#              expanded by the OSINT phase (subdomains -> resolved IPs) and the
#              resolved hosts are folded back into scope.
SCOPE_FILE="${SCOPE_FILE:-scope.txt}"

# Where all output lands. run.sh asks for a PROJECT name and creates
# $OUTPUT_BASE/<project>/<mode>/ underneath; re-using a project name resumes it.
OUTPUT_BASE="${OUTPUT_BASE:-./reconoutput}"

# --- Engagement identity ---------------------------------------------------
# [external] A primary root domain for the target org (drives subdomain/CT/email
# checks). Optional — leave blank for an IP-only engagement. Extra domains can
# simply be listed in scope.txt.
TARGET_DOMAIN="${TARGET_DOMAIN:-}"     # e.g. example.com

# --- Performance -----------------------------------------------------------
# External scanning crosses someone else's links and IDS, so its defaults are
# deliberately gentler than an internal run. Raise only with authorisation.
if [[ "$KIT_MODE" == "external" ]]; then
  THREADS="${THREADS:-15}"        # parallel per-host tasks
  MIN_RATE="${MIN_RATE:-500}"     # nmap packet rate (KEEP LOW on the Internet)
  NMAP_TIMING="${NMAP_TIMING:-3}" # -T value (3 = polite; 4 = aggressive)
  SKIP_UDP="${SKIP_UDP:-false}"   # UDP scan ON by default; set true to skip
else
  THREADS="${THREADS:-20}"        # parallel per-host tasks
  MIN_RATE="${MIN_RATE:-2000}"    # nmap packet rate (lower if unstable links)
  NMAP_TIMING="${NMAP_TIMING:-4}" # -T value (4 = aggressive, 3 = polite)
  SKIP_UDP="${SKIP_UDP:-false}"   # UDP scan ON by default; set true to skip
fi
MAX_RETRIES="${MAX_RETRIES:-2}"   # [external] nmap --max-retries (drop on lossy WAN)
UDP_TOP_PORTS="${UDP_TOP_PORTS:-500}"  # nmap --top-ports for the UDP scan (both modes)

# [external] Full TCP sweep of all 65535 ports by default (matches internal
# mode, just rate-limited for the public Internet). Set TCP_FULL=false to fall
# back to a fast top-ports scan when time/stealth matters more than coverage.
TCP_FULL="${TCP_FULL:-true}"
TCP_TOP_PORTS="${TCP_TOP_PORTS:-1000}"  # nmap --top-ports when TCP_FULL=false

# [external] Opt-in masscan discovery (fast full-range sweep). OFF by default —
# masscan is aggressive; only enable with authorisation and a sane MIN_RATE.
# When true AND masscan is installed, phase 03 uses it for discovery instead of
# nmap -sS (nmap still does the -sCV service scan on what masscan finds).
EXT_MASSCAN="${EXT_MASSCAN:-false}"

# --- Active Directory credentials (OPTIONAL) -------------------------------
# [internal] Leave blank for fully unauthenticated recon. Supply read-only creds
# to enable authenticated directory enumeration (LDAP dump, BloodHound, SPN/
# AS-REP collection). No credentials are ever sprayed or brute-forced.
DOMAIN="${DOMAIN:-}"            # e.g. CORP.LOCAL
DC_IP="${DC_IP:-}"             # e.g. 10.10.10.10
USERNAME="${USERNAME:-}"
PASSWORD="${PASSWORD:-}"
NTHASH="${NTHASH:-}"           # NTLM hash for pass-the-hash auth (instead of PASSWORD)

# --- Wordlists -------------------------------------------------------------
WEB_WORDLIST="${WEB_WORDLIST:-/usr/share/wordlists/dirb/common.txt}"
USER_WORDLIST="${USER_WORDLIST:-/usr/share/seclists/Usernames/xato-net-10-million-usernames-dup.txt}"  # [internal]
DNS_WORDLIST="${DNS_WORDLIST:-/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt}"        # [external]
# Set a wordlist to enable ffuf vhost brute against web hosts (uses $DOMAIN /
# $TARGET_DOMAIN).
VHOST_WORDLIST="${VHOST_WORDLIST:-}"

# --- Behaviour flags -------------------------------------------------------
SCREENSHOTS="${SCREENSHOTS:-true}"      # web screenshots via gowitness
BLOODHOUND="${BLOODHOUND:-true}"        # [internal] phase 06 BloodHound collection (needs read-only creds)
NFS_MOUNT="${NFS_MOUNT:-true}"          # [internal] read-only mount NFS exports to list top-level contents
ALLOW_BANNER_GRAB="${ALLOW_BANNER_GRAB:-true}"  # [external] light banner reads on exposed services (no auth attempts)

# --- OSINT / passive recon -------------------------------------------------
# [external]
SUBDOMAIN_ENUM="${SUBDOMAIN_ENUM:-true}"   # subfinder/amass/crt.sh subdomain discovery
PASSIVE_ONLY="${PASSIVE_ONLY:-false}"      # true = OSINT + passive sources only; skip active scans
RESOLVE_SUBDOMAINS="${RESOLVE_SUBDOMAINS:-true}" # resolve discovered subdomains and fold IPs into scope
AMASS_ACTIVE="${AMASS_ACTIVE:-false}"      # amass active enum (DNS brute / zone walk); off = passive
CT_LOGS="${CT_LOGS:-true}"                 # certificate-transparency lookups (crt.sh)

# Scope hygiene for resolved subdomains (phase 02). Non-routable (bogon/private)
# IPs are ALWAYS dropped before folding. CDN/WAF edge IPs (Cloudflare/Fastly/
# Akamai/CloudFront/…) are usually OUT of your authorisation, so by default they
# are recorded to cdn_hosts.txt but NOT actively scanned — set SCAN_CDN=true to
# scan them anyway. WILDCARD_FILTER drops answers that match a domain's wildcard
# (*.domain) record so catch-all DNS doesn't inflate scope with phantom hosts.
SCAN_CDN="${SCAN_CDN:-false}"              # true = fold CDN/WAF edge IPs into the active scan too
WILDCARD_FILTER="${WILDCARD_FILTER:-true}" # drop wildcard-DNS (catch-all) answers
CDN_RANGES_FILE="${CDN_RANGES_FILE:-}"     # optional extra "provider cidr" lines to extend CDN detection

# Extra passive OSINT sources (phase 02). These query PUBLIC third-party data
# ABOUT the target (threat-intel, archives, BGP) — they never touch the target
# itself — but they do make outbound calls to those services. Set OSINT_APIS=false
# to disable ALL of them (keeps only subfinder/amass/crt.sh + DNS). Individual
# toggles below. All degrade gracefully (need curl+jq; skip on error).
OSINT_APIS="${OSINT_APIS:-true}"           # master switch for third-party OSINT API calls
OSINT_HTTP_TIMEOUT="${OSINT_HTTP_TIMEOUT:-25}"  # per-request curl timeout (s)
PASSIVE_DNS="${PASSIVE_DNS:-true}"         # AlienVault OTX / HackerTarget / RapidDNS passive DNS
WAYBACK="${WAYBACK:-true}"                 # Wayback Machine (CDX) historical URLs + subdomains
SHODAN_INTERNETDB="${SHODAN_INTERNETDB:-true}"  # free Shodan InternetDB per-IP (ports/CVEs/CPEs; NO key)
INTERNETDB_MAX_IPS="${INTERNETDB_MAX_IPS:-256}" # cap InternetDB lookups (be polite)
ASN_INTEL="${ASN_INTEL:-true}"             # map resolved IPs -> ASN + announced prefixes (bgpview, intel only)
GEN_DORKS="${GEN_DORKS:-true}"             # generate a ready-to-run Google/GitHub/Shodan dork pack

# Optional passive-source API keys. When present, phase 02 enriches from these;
# absent keys are simply skipped. (subfinder also consumes SHODAN/CENSYS/etc via
# its own provider config; these are used directly by the kit's enrichment tasks.)
SHODAN_API_KEY="${SHODAN_API_KEY:-}"
CENSYS_API_ID="${CENSYS_API_ID:-}"
CENSYS_API_SECRET="${CENSYS_API_SECRET:-}"
SECURITYTRAILS_API_KEY="${SECURITYTRAILS_API_KEY:-}"
VIRUSTOTAL_API_KEY="${VIRUSTOTAL_API_KEY:-}"

# --- Web app scanning (OWASP ZAP) ------------------------------------------
# The web phase drives OWASP ZAP against the web roots discovered by the nmap
# service scan (web_urls.txt) — ZAP does its own spidering, so katana/feroxbuster
# crawling is no longer used (WEB_CRAWL defaults off; katana-discovered URLs are
# never fed to the scanners). ZAP_MODE=full runs the ACTIVE scan (spider +
# attack payloads: XSS/SQLi/injection probes) — active testing, so make sure your
# authorisation covers it; PASSIVE_ONLY=true forces the baseline (spider+passive)
# scan instead. Reports (JSON + HTML) land per-target under 04-web/zap/.
# WAF/CDN detection (wafw00f) runs EARLY over the web roots. A fronting WAF/CDN
# is a major false-positive source (block pages flagged as findings; scans hit
# the edge, not the origin), so we detect it up front and feed the result to the
# AI triage + finding-verification so they can discount accordingly.
WEB_WAF="${WEB_WAF:-true}"                # detect WAF/CDN in front of web apps
WEB_API_SCAN="${WEB_API_SCAN:-true}"      # discover + scan OpenAPI/Swagger specs
WEB_ZAP="${WEB_ZAP:-true}"                # run OWASP ZAP in the web phase
ZAP_MODE="${ZAP_MODE:-full}"             # full = active scan | baseline = spider+passive
ZAP_MAX_MINS="${ZAP_MAX_MINS:-5}"        # spider time budget per target (minutes)
ZAP_TARGET_CAP="${ZAP_TARGET_CAP:-20}"   # max web roots to scan (active scans are slow)
WEB_CRAWL="${WEB_CRAWL:-false}"          # legacy katana+feroxbuster crawl (superseded by ZAP)
KATANA_DEPTH="${KATANA_DEPTH:-2}"        # katana crawl depth (only if WEB_CRAWL re-enabled)

# --- nuclei ----------------------------------------------------------------
# 'info' templates are by far the noisiest and balloon scan time/requests, so
# they are OFF by default now (fewer false positives, much faster). Add 'info,'
# back here if you want the full informational catalogue.
NUCLEI_SEVERITY="${NUCLEI_SEVERITY:-low,medium,high,critical}"
NUCLEI_TIMEOUT="${NUCLEI_TIMEOUT:-10}"  # per-request timeout (s); guards fragile hosts
NUCLEI_RATELIMIT="${NUCLEI_RATELIMIT:-100}"  # [external] global requests/sec cap (be gentle)

# ==========================================================================
# --- Recon-plus: faster, deeper, fewer false positives ---------------------
# Additive upgrades wired through lib/recon-plus.sh. Each one degrades
# gracefully when its tool is missing (install via 00-setup.sh) and can be
# toggled off to restore the classic behaviour. See lib/recon-plus.sh.
# ==========================================================================

# Port discovery is nmap-only in apty-internal (reliable on busy/rate-limited
# internal LANs; naabu is intentionally not used here). Phase 02 runs
# `nmap -sS -p-` for discovery, then `nmap -sCV` for service/version.

# URL + parameter harvesting (katana crawl + gau historical + gf tagging +
# arjun hidden-param discovery). Builds a high-signal, PARAMETERISED URL set
# (04-web/harvest/) that feeds the nuclei fallback and the dalfox/sqlmap
# confirmation, so active confirmation fires on real injectable endpoints
# instead of bare roots. Recon-only (crawl/GET). Degrades per tool.
URL_HARVEST="${URL_HARVEST:-true}"
HARVEST_MAX_URLS="${HARVEST_MAX_URLS:-2000}"    # cap harvested URLs (keep scans sane)
HARVEST_CRAWL_DEPTH="${HARVEST_CRAWL_DEPTH:-2}" # katana crawl depth
HARVEST_ARJUN="${HARVEST_ARJUN:-true}"          # arjun hidden-parameter discovery
HARVEST_ARJUN_CAP="${HARVEST_ARJUN_CAP:-15}"    # max hosts arjun probes (it is slow)

# Out-of-band (OAST) blind-bug detection. nuclei uses an interactsh collaborator
# to catch BLIND ssrf/rce/xss (no reflection) with real callback proof — near
# zero false positives. nuclei's built-in public OAST is on by default; set
# INTERACTSH_SERVER to a self-hosted interactsh server for private engagements.
OOB_INTERACTSH="${OOB_INTERACTSH:-true}"
INTERACTSH_SERVER="${INTERACTSH_SERVER:-}"      # blank = nuclei built-in public OAST
INTERACTSH_TOKEN="${INTERACTSH_TOKEN:-}"        # auth token for a self-hosted server

# Faster exposure checks + soft-404 baselining (fewer false positives). The
# exposure probe uses concurrent httpx when available (far faster than the
# sequential curl loop) and, with SOFT404 on, first fingerprints each host's
# response to a RANDOM non-existent path so catch-all 200s / soft-404 pages are
# not reported as real exposures; 401/403 are recorded but down-ranked. Falls
# back to the classic curl loop when httpx is absent.
EXPOSURE_FAST="${EXPOSURE_FAST:-true}"
EXPOSURE_SOFT404="${EXPOSURE_SOFT404:-true}"

# Fast TLS sweep. sslyze/tlsx cover the whole web surface quickly; the classic
# per-host testssl.sh / nmap-NSE audit is reserved for the deep second pass.
# Off keeps the classic sweep.
TLS_FAST="${TLS_FAST:-true}"

# Deterministic WAF/CDN confidence discount (phase 08). Findings on a web root
# that wafw00f/cdncheck flagged as WAF/CDN-fronted get their confidence reduced
# and a flag set — WITHOUT relying on the LLM — because the scan likely hit the
# edge, not the origin. Complements the AI verification.
CDN_DISCOUNT="${CDN_DISCOUNT:-true}"

# Cross-source finding de-duplication + corroboration (phase 08). Collapse the
# same issue reported by nuclei + ZAP + API scan into one finding, and flag any
# HIGH/CRITICAL web finding that has only a single unconfirmed signal so it is
# triaged before reporting. Reduces inflated / duplicate findings.
FINDINGS_DEDUP="${FINDINGS_DEDUP:-true}"

# --- Subdomain takeover + cloud --------------------------------------------
# [external]
TAKEOVER_CHECK="${TAKEOVER_CHECK:-true}"   # dangling-CNAME / subdomain-takeover detection
CLOUD_BUCKETS="${CLOUD_BUCKETS:-true}"     # open S3/Azure/GCS bucket discovery (read-only listing)

# --- Extra recon engines ---------------------------------------------------
WEB_CMS="${WEB_CMS:-false}"            # [internal] CMSeeK CMS enumeration in the web phase
SECRET_SCAN="${SECRET_SCAN:-true}"     # noseyparker secret-scan over collected loot (phase 08)

# --- CVE risk enrichment (phase 08) ----------------------------------------
# Enrich discovered CVE IDs with real prioritisation signals: CISA KEV (known
# EXPLOITED in the wild → patch now) and EPSS (exploit probability). Datasets are
# LOCAL files you refresh out of band (they change daily); enrichment degrades
# gracefully to a plain CVE list if absent. Refresh with `make data` (see README).
CVE_ENRICH="${CVE_ENRICH:-true}"
KEV_FILE="${KEV_FILE:-data/cisa_kev.json}"   # CISA Known Exploited Vulnerabilities catalog (JSON)
EPSS_FILE="${EPSS_FILE:-data/epss.csv}"       # FIRST EPSS scores (cve,epss,percentile CSV)

# ==========================================================================
# --- NO AI ----------------------------------------------------------------
# apty-internal is a NO-AI build: it only runs tools and saves their raw output
# (analyse it later — see REPORT_PROMPT.md). No LLM is ever contacted; the
# settings below just keep the tool paths deterministic and bound AD hangs.
# ==========================================================================

# Hard per-tool timeout for the AD phases (03/06) so an unresponsive host/DC can
# never hang an unattended scan. Seconds per AD/LDAP tool invocation; raise for
# very large domains, lower for faster fail-out.
AD_TIMEOUT="${AD_TIMEOUT:-180}"

# nuclei targeting: scan the crawl/live targets deterministically (no AI curation).
NUCLEI_AI_ONLY="${NUCLEI_AI_ONLY:-false}"

# --- Active confirmation tools (turn LIKELY findings into CONFIRMED) --------
CONFIRM_XSS="${CONFIRM_XSS:-true}"         # dalfox reflected-XSS confirmation (phase 07)
CONFIRM_SQLI="${CONFIRM_SQLI:-false}"      # sqlmap SQLi confirmation (active; opt-in)
