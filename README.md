# apty-internal

A dedicated **internal network** recon scanner — a fork of the APTR engine,
**no AI**, that just runs the tools and **saves their raw output** for you to
analyse later (see `REPORT_PROMPT.md`). Internal mode only; there is no external
attack-surface mode (see **apty-external** for internet-facing work).

Recon-only: no exploitation, no password spraying, no credential brute force, no
service-disruptive actions. A scope file and a typed `AUTHORISED` confirmation
are required before anything runs.

## What it does (phases 01–07, raw output only)

| Phase | Script | Does |
|-------|--------|------|
| 01 | `01-prep.sh` | Preflight + live-host discovery |
| 02 | `02-portscan.sh` | Port & service scan — **nmap** `-sS -p-` discovery → `-sCV` (no naabu) |
| 03 | `03-enum-smb-ad.sh` | SMB / Active Directory enumeration |
| 04 | `04-enum-web.sh` | Web enumeration (httpx, whatweb, nuclei, URL/param harvest, ZAP) |
| 05 | `05-enum-db.sh` | Database enumeration |
| 06 | `06-ad-recon.sh` | AD recon (AS-REP / Kerberoast / BloodHound / certipy) |
| 07 | `07-vuln-scan.sh` | Vulnerability detection (EternalBlue, Zerologon, TLS, …) |

There is **no report/analysis phase** — the tool only collects. Each phase
writes its raw output under `reconoutput/<project>/internal/<phase>/`. Analyse it
later with any LLM using `REPORT_PROMPT.md`.

Self-contained engine bits: `lib/`, `reporting/`, `tools/`, `config.sh`,
`00-setup.sh`.

## Install (Kali / Debian)

```bash
cd apty-internal && chmod +x *.sh lib/*.sh tools/*.sh
AUTO_INSTALL=1 ./00-setup.sh          # installs the internal toolset
```

`00-setup.sh` self-provisions missing tools: apt first, then a Go build
(`go install` + copy onto PATH) for Go tools, then pipx/pip for Python tools.

## Use it

```bash
# 1) Put your in-scope internal targets (IP / range / CIDR), one per line:
cp scope.txt.example scope.txt && $EDITOR scope.txt

# 2) Run the full internal chain (prompts for a project name + AUTHORISED):
./run.sh

# Other forms:
./run.sh 01 02 04     # only selected phases (forces re-run)
./run.sh menu         # interactive phase/sub-task menu
```

When it finishes, zip the run folder and feed it to an LLM with `REPORT_PROMPT.md`:

```bash
cd reconoutput/<project> && zip -r raw_output.zip internal
```

## No AI

This build contains **no AI**: no LLM is ever contacted, no API key is needed,
and no AI libraries ship with it. It is a pure, deterministic tool runner.

## AD credentials — entered once, remembered per project

Authenticated AD phases (LDAP dump, BloodHound, AS-REP/Kerberoast, ADCS) are
**optional**. The **first time** a project runs them, the scanner asks:

```
Use authenticated AD recon with read-only domain creds? [y/N]
  Domain (e.g. CORP.LOCAL): ...
  Domain Controller IP (e.g. 10.10.10.10): ...
  Username (read-only): ...
  Authenticate with [p]assword or NT [h]ash? [p/h]
  Password (hidden): ...                       # not echoed, not logged
  Remember these creds for project '<name>'? [Y/n]
```

If you say yes, the creds are saved to `reconoutput/<project>/.ad_creds`
(`chmod 600`, plaintext) and **reused automatically on every later run of that
project** — no re-typing. Precedence: environment/`.env` → saved project creds →
interactive prompt. Delete the `.ad_creds` file to forget / re-enter.

Security notes: nothing is hardcoded in `config.sh`; the password is read with no
echo; it is **redacted from `run.log`** (masked in every logged command line);
the `.ad_creds` file is 600 and lives outside the per-run folder, so it is not
included when you zip `internal/` to share. Answer **N** for fully unauthenticated
recon. No credentials are ever sprayed.

## AD hang protection

Every AD/LDAP tool (netexec, ldapsearch, enum4linux-ng, kerbrute, certipy,
bloodhound-python, dnsrecon, dig AXFR, showmount, …) runs under a hard timeout so
an unresponsive host/DC can never hang an unattended scan. Tune with
`AD_TIMEOUT` (seconds, default 180) in `config.sh` or the environment.
