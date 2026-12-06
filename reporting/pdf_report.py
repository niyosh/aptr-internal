#!/usr/bin/env python3
# ==========================================================================
# pdf_report.py  -  Assemble the client-facing PDF from the engagement model.
#
# The XLSX/HTML outputs are for triage; the PDF is the deliverable a client
# reads: title page, executive summary (posture + severity/risk rollup),
# prioritised findings (risk score + ATT&CK + evidence), and the compliance
# mapping (OWASP Top 10 / PCI DSS) with the methodology reference.
#
# Reads <run>/attack_surface.json (already enriched by attack_map.py +
# compliance.py) and writes <run>/pentest_report.pdf using the dependency-free
# pdfwriter. Recon-only: every row is a detection, not an exploited result.
#
# Usage: pdf_report.py -i <run-dir> [-o pentest_report.pdf] [--project NAME]
# ==========================================================================
import argparse
import importlib.util
import json
import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load_mod(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pdfwriter = _load_mod("pdfwriter")
attack_map = _load_mod("attack_map")
compliance = _load_mod("compliance")

_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _risk(f):
    return (f.get("risk") or {}).get("score", 0)


def _is_open_port_noise(f):
    """A bare open port (INFO inventory) is excluded from the leadership PDF —
    only vulnerabilities/exposures are shown. Risky services are kept."""
    title = re.sub(r"[^a-z0-9 ]", "", str(f.get("title") or "").lower()).strip()
    if title.startswith("open port"):
        return True
    return f.get("source") == "portscan" and str(f.get("severity")).upper() == "INFO"


def build(model, project="engagement", mode="", exec_summary=None):
    findings = model.get("findings") or []
    # Ensure enrichment exists even if the report is generated standalone.
    if findings and "attack" not in findings[0]:
        attack_map.annotate(findings)
    if findings and "compliance" not in findings[0]:
        compliance.annotate(findings)

    # Leadership deliverable = vulnerabilities only; drop the open-port inventory.
    findings = [f for f in findings if not _is_open_port_noise(f)]

    stats = model.get("stats") or {}
    cov = model.get("coverage") or {}
    ver = model.get("verification") or {}
    expl = model.get("exploit_summary") or {}

    totals = {s: 0 for s in _SEV_ORDER}
    for f in findings:
        totals[f.get("severity", "INFO")] = totals.get(f.get("severity", "INFO"), 0) + 1

    doc = pdfwriter.PDF(title="APTR Penetration Test Report",
                        subtitle="%s%s" % (project, (" · " + mode) if mode else ""))
    doc.title_block()

    # ---- Executive summary (AI-authored, business-facing) --------------
    doc.heading("Executive summary")
    if exec_summary and exec_summary.get("executive_summary"):
        if exec_summary.get("overall_risk"):
            doc.kv("Overall risk", str(exec_summary["overall_risk"]).upper())
            doc.spacer(2)
        doc.paragraph(exec_summary["executive_summary"])
    else:
        doc.paragraph(
            "This report summarises the security assessment of %s. %d "
            "vulnerabilities were identified across %d host(s), prioritised by "
            "business risk below." % (project, len(findings), stats.get("hosts", 0)))
    doc.spacer(4)
    doc.kv("Vulnerabilities",
           " · ".join("%s %d" % (s, totals[s]) for s in _SEV_ORDER if totals[s])
           or "none")
    if expl.get("exploitable"):
        doc.kv("Exploitable now",
               "%s of %s CVE(s) have a public exploit (CISA KEV / ExploitDB)"
               % (expl.get("exploitable"), expl.get("cves", "?")))

    # ---- Top risks with business impact (from the AI summary) ----------
    top_risks = (exec_summary or {}).get("top_risks") or []
    if top_risks:
        doc.heading("Top risks & business impact")
        for item in top_risks:
            doc.kv("%s" % str(item.get("severity", "")).upper(),
                   item.get("finding", ""))
            if item.get("business_impact"):
                doc.paragraph("Impact: %s" % item["business_impact"], size=9)
            if item.get("remediation"):
                doc.paragraph("Remediation: %s" % item["remediation"], size=9)
            doc.spacer(3)

    # ---- Full findings table (no evidence column, no open-port noise) --
    doc.heading("Vulnerability register")
    rows = []
    for f in sorted(findings, key=_risk, reverse=True):
        ttps = ", ".join(t.get("technique_id", "")
                         for t in (f.get("attack") or []))
        rows.append([
            f.get("severity", "INFO"),
            str(_risk(f)),
            f.get("title", "")[:110],
            ttps,
        ])
    if rows:
        doc.table(["Sev", "Risk", "Vulnerability", "ATT&CK"],
                  rows, [56, 40, 300, 108], sev_col=0)
    else:
        doc.paragraph("No vulnerabilities were recorded for this run.")

    # ---- Compliance mapping --------------------------------------------
    matrix = model.get("compliance") or compliance.build_matrix(findings)
    doc.heading("Compliance mapping")
    doc.paragraph("Methodology: %s." % matrix.get("methodology",
                                                   compliance.METHODOLOGY))
    doc.spacer(2)
    owasp_rows = [[r["id"], r["name"], str(r["count"])]
                  for r in matrix.get("owasp_2021", []) if r["count"]]
    if owasp_rows:
        doc.paragraph("OWASP Top 10 (2021) categories with findings:", size=10)
        doc.table(["ID", "Category", "#"], owasp_rows, [46, 400, 58])
    pci_rows = [[r["id"], r["name"], str(r["count"])]
                for r in matrix.get("pci_dss_40", []) if r["count"]]
    if pci_rows:
        doc.spacer(4)
        doc.paragraph("PCI DSS 4.0 requirements implicated:", size=10)
        doc.table(["Req", "Requirement", "#"], pci_rows, [46, 400, 58])

    # ---- Footer note ----------------------------------------------------
    doc.heading("Scope & authorisation", size=12)
    doc.paragraph("This assessment was performed under explicit written "
                  "authorisation against the agreed scope. All active testing "
                  "was operator-approved and scope-restricted; destructive "
                  "actions (data exfiltration, persistence) were neither "
                  "attempted nor permitted. Every action is recorded in the "
                  "engagement audit log.", size=9)
    return doc


def main(argv=None):
    ap = argparse.ArgumentParser(description="Generate the client PDF report.")
    ap.add_argument("-i", "--input", required=True, help="run directory")
    ap.add_argument("-o", "--out", default=None)
    ap.add_argument("--project", default=None)
    ap.add_argument("--mode", default="")
    args = ap.parse_args(argv)

    p = os.path.join(args.input, "attack_surface.json")
    if not os.path.isfile(p):
        print("pdf_report: no attack_surface.json in %s (skip)" % args.input,
              file=sys.stderr)
        return 1
    with open(p, encoding="utf-8", errors="replace") as fh:
        model = json.load(fh)

    project = args.project or os.path.basename(os.path.dirname(os.path.abspath(args.input))) or "engagement"
    out = args.out or os.path.join(args.input, "pentest_report.pdf")
    # The AI-authored, leadership-facing executive summary, if the AI stage ran.
    exec_summary = None
    esp = os.path.join(args.input, "ai", "exec-summary.json")
    if os.path.isfile(esp):
        try:
            with open(esp, encoding="utf-8") as fh:
                exec_summary = json.load(fh)
        except Exception:
            exec_summary = None
    doc = build(model, project=project, mode=args.mode, exec_summary=exec_summary)
    doc.save(out)
    print("pdf_report: %d findings -> %s" % (
        len(model.get("findings") or []), os.path.relpath(out, args.input)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
