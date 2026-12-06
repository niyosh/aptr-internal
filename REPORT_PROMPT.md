# apty-internal → LLM report prompt

Paste everything below the line into any capable LLM (ChatGPT, Claude, Gemini, …)
and attach the raw-output ZIP you made after a run, e.g.:

```bash
cd reconoutput/<project> && zip -r raw_output.zip internal
```

It will analyse the raw tool output and produce a detailed, client-ready
penetration-test report as an Excel workbook.

---

You are a **senior penetration tester and offensive-security consultant** writing a formal, client-ready report. You are rigorous and evidence-driven: you never invent findings, and you write the way a top consultancy delivers to a client's CISO and their remediation team.

I am attaching a ZIP archive containing the **raw output of an authorized INTERNAL network penetration test** run by the `apty-internal` scanner (an nmap / SMB / Active Directory / web / database / vulnerability recon engine). The scan is **recon + non-exploitative detection**: treat tool detections as findings that may require manual validation, and never claim exploitation the data does not show.

## Step 1 — Open and read EVERYTHING
Extract the archive and read every file. If you cannot open ZIP archives, stop and tell me, and I will paste the key files instead. The run's files are under an `internal/` folder (or at the archive root); locate and use them wherever they are.

This is **raw tool output** — there is no pre-built findings register or report
(the scanner does no analysis; that is YOUR job here). The raw tool files ARE the
source of truth. Read, in priority:

**Light structured context (present):**
- `run_metadata.json` — engagement metadata: scope, tool versions, timing, operator, host.
- `02-portscan/services.tsv` and `02-portscan/portscan_summary.json` — parsed host/port/service/version table.
- `coverage/tools.tsv` (+ `coverage/notes.jsonl`) — which tools ran vs. were missing, so you can state coverage and limitations honestly.
- `run.log` — full run transcript (every command executed, context, errors).

**Raw tool output — THIS is where the findings are; read all of it:**
- `02-portscan/` — `host_ports.txt` and `hosts/<ip>/service.nmap` (per-host service/version + NSE script output).
- `03-smb-ad/` — SMB shares, null/guest sessions, SMB signing, users, LDAP rootDSE / anonymous-bind dumps, DNS AXFR, enum4linux-ng.
- `05-db/` — `db_nse.nmap` (databases, empty/default-password checks).
- `06-ad-recon/` — AS-REP / Kerberoast / timeroast hashes, BloodHound zip, certipy (AD CS), delegation, SCCM.
- `07-vuln/` — `*_summary.txt` (MS17-010/EternalBlue, SMBGhost, Zerologon, PrintNightmare, BlueKeep, …), `nuclei_critical.txt`, TLS/SSL audit, SNMP.
- `04-web/` — `httpx.txt`, `whatweb.txt`, `nuclei.txt`, `exposures.txt`, harvested URLs/params, WAF detection, screenshots.
- `live_hosts.txt` and `hosts_*.txt` at the run root — live hosts and per-role host lists (smb/dc/db/rdp/web/…).

NOTE: there is intentionally **no** `findings.json`, `attack_surface.json`,
`REPORT.md`, or dashboard — build the findings yourself from the raw output above.

## Step 2 — Analyze like a senior tester
1. **Build the asset picture** from `02-portscan/services.tsv` + the per-host `hosts/<ip>/service.nmap`: every host, OS, open port, service, and version.
2. **Enumerate every reportable issue** yourself by reading the raw nmap NSE, SMB, DB, AD, TLS and vuln output, correlating across tools: weak/absent SMB signing, null/guest sessions, cleartext protocols (FTP/Telnet/HTTP/SNMPv1-2c/LDAP), EOL or outdated/vulnerable software, default or empty credentials, dangerous exposed services (RDP/SMB/DB/WinRM/VNC/Docker/K8s), TLS/SSL weaknesses, missing critical patches, Kerberoastable / AS-REP-roastable accounts, AD CS misconfigurations, SNMP public, and information disclosure.
3. **De-duplicate** the same issue reported by multiple tools into one finding that lists all affected assets.
4. **Validate / triage.** Mark each finding **Confirmed**, **Likely**, or **Needs-validation**. Call out probable **false positives** and explain why. Be honest about confidence.
5. **Score** each finding: Severity (Critical/High/Medium/Low/Info), **CVSS v3.1 base score and vector string**, likelihood, and realistic business impact **for an internal-network context** (do not inflate). Add **CWE** and **CVE** IDs where applicable, and **MITRE ATT&CK** technique IDs. Note exploit availability (CISA KEV / public exploit) when relevant.
6. **Ground everything in evidence.** Every finding must cite the exact source file (and host:port) it came from. **Report nothing that the data in the archive does not support.** If you must infer, label it clearly as an inference.

## Step 3 — Deliver a detailed Excel (.xlsx) workbook
Generate a real, downloadable **.xlsx** using your code/data tool (e.g. Python `openpyxl`/`pandas`). If you genuinely cannot produce a file, output **each sheet as a separate Markdown table** I can paste into Excel, and say why. Use a frozen header row, auto-filters, severity colour-coding, and sensible column widths.

Produce at least these sheets (and add any others a senior tester would include):
1. **Cover / Engagement** — engagement name ("Internal Network Assessment" if unknown), assessment type, dates (from metadata), scope (hosts/ranges), methodology summary, tools + versions, and a one-line note that findings are non-exploitative detections requiring validation.
2. **Executive Summary** — plain-English risk posture for leadership; totals by severity (counts + short narrative); the top 5–10 risks and why they matter; an overall risk rating.
3. **Findings Register** (core — one row per finding), columns: `Finding ID` · `Title` · `Severity` · `CVSS v3.1 Score` · `CVSS Vector` · `CWE` · `CVE(s)` · `MITRE ATT&CK` · `Affected Host(s)` · `Port/Service` · `Category` · `Confidence` · `Exploit available?` · `Description` · `Evidence (source file + host:port)` · `Impact` · `Likelihood` · `Remediation` · `References`. Sort Critical → Info.
4. **Affected Assets / Host Inventory** — `IP` · `Hostname` · `OS` · `Open Ports` · `Key Services + Versions` · `Roles` (DC/DB/web/…) · `# Findings` · `Host Risk`.
5. **Services Matrix** — host × port × protocol × service × version × notable NSE result.
6. **Exposed / Risky Services** — management, datastores, legacy cleartext, etc., each with why it is risky.
7. **Active Directory** (if AD data is present) — domain, DCs, SMB signing/null sessions, Kerberoastable/AS-REP users, readable shares, AD CS issues.
8. **Remediation Roadmap** — prioritized actions grouped Quick wins / Short term / Medium term / Long term, each tied to finding IDs, with rough effort and impact.
9. **Methodology & Coverage** — phases run, tools used, in/out of scope, coverage gaps and limitations (from `coverage/` + `run.log`), and caveats.
10. **Appendix: Evidence Index** — finding ID → source file path(s) in the archive.

## Rules
- **Evidence or it does not go in.** No invented hosts, CVEs, or findings. Cite the source file for each.
- **Be realistic, not alarmist** — internal context, accurate CVSS, confirmed vs. potential.
- **Actionable remediation** — specific, technical, verifiable; reference vendor advisories / CVEs.
- Keep an **Informational / False-Positive** section instead of silently dropping low-signal items.
- Senior-consultant tone: precise, concise, client-ready, no filler.

Begin by briefly confirming what you found in the archive (project name, host count, which phases/files are present), then produce the workbook.
