#!/usr/bin/env python3
# ==========================================================================
# xlsx_report.py  -  Render the AI-produced findings JSON into the client
# vulnerability-report .xlsx (two sheets, matching the house template):
#
#   Sheet 1  "Vulnerabilities"        - one row per finding, severity-ranked
#   Sheet 2  "Attack Paths & Chains"  - realistic attacker chains
#
# Input JSON shape (produced by ai_xlsx_report in lib/ai.sh):
#   {
#     "vulnerabilities": [ { severity,name,cve_ref,category,affected_hosts,
#                            description,impact,remediation,cvss,tool_source } ],
#     "attack_chains":   [ { chain_name,initial_access,lateral_escalation,
#                            impact,findings_used,severity } ]
#   }
#
# Usage: xlsx_report.py --json findings.json -o report.xlsx
# Pure presentation: no formulas, so no LibreOffice recalc step is needed.
# ==========================================================================
import argparse
import json
import os
import re
import sys

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

# ---- Palette (lifted from the template) ----------------------------------
NAVY = "1C2833"      # header background
ROWBLUE = "EBF5FB"   # zebra band
WHITE = "FFFFFF"
SUBTITLE = "2E4057"  # attack-paths subtitle band

SEV_FILL = {"CRITICAL": "C00000", "HIGH": "ED7D31", "MEDIUM": "FFC000",
            "LOW": "70AD47", "INFO": "5B9BD5"}
SEV_FONT = {"CRITICAL": "FFFFFF", "HIGH": "FFFFFF", "MEDIUM": "1C2833",
            "LOW": "FFFFFF", "INFO": "FFFFFF"}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

FONT = "Arial"
THIN = Side(style="thin")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)

ATTACK_SUBTITLE = ("The following chains demonstrate realistic attacker paths "
                   "from initial access to full domain compromise based on "
                   "discovered vulnerabilities.")


def norm_sev(s):
    s = str(s or "").strip().upper()
    return s if s in SEV_FILL else "INFO"


def header_cell(cell, text, size=10):
    cell.value = text
    cell.font = Font(name=FONT, size=size, bold=True, color=WHITE)
    cell.fill = PatternFill("solid", fgColor=NAVY)
    cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    cell.border = BORDER


def data_cell(cell, value, fill, *, bold=False, center=False, color=NAVY):
    cell.value = value
    cell.font = Font(name=FONT, size=9, bold=bold, color=color)
    cell.fill = PatternFill("solid", fgColor=fill)
    cell.alignment = Alignment(horizontal="center" if center else "left",
                               vertical="center" if center else "top",
                               wrap_text=True)
    cell.border = BORDER


def sev_badge(cell, severity):
    sev = norm_sev(severity)
    cell.value = sev
    cell.font = Font(name=FONT, size=9, bold=True, color=SEV_FONT[sev])
    cell.fill = PatternFill("solid", fgColor=SEV_FILL[sev])
    cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    cell.border = BORDER


# ---- Sheet 1: Vulnerabilities --------------------------------------------
def build_vulns(ws, vulns):
    headers = ["#", "Severity", "Vulnerability / Finding", "CVE / Ref", "Category",
               "Affected Host(s)", "Description", "Impact", "Remediation", "CVSS",
               "Tool / Source"]
    widths = [5, 8, 35, 12, 18, 28, 50, 45, 40, 12, 20]
    for i, (h, w) in enumerate(zip(headers, widths), 1):
        header_cell(ws.cell(1, i), h)
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.row_dimensions[1].height = 22
    ws.freeze_panes = "A2"

    vulns = sorted(vulns, key=lambda v: SEV_ORDER.get(norm_sev(v.get("severity")), 4))
    if not vulns:
        data_cell(ws.cell(2, 1), "—", WHITE, center=True)
        data_cell(ws.cell(2, 3), "No findings recorded for this engagement.", WHITE)
        return

    for idx, v in enumerate(vulns, start=1):
        r = idx + 1
        ws.row_dimensions[r].height = 80
        base = ROWBLUE if r % 2 == 0 else WHITE
        data_cell(ws.cell(r, 1), idx, base, bold=True, center=True)
        sev_badge(ws.cell(r, 2), v.get("severity"))
        data_cell(ws.cell(r, 3), v.get("name", ""), base, bold=True)
        data_cell(ws.cell(r, 4), v.get("cve_ref", ""), base, center=True)
        data_cell(ws.cell(r, 5), v.get("category", ""), base)
        data_cell(ws.cell(r, 6), v.get("affected_hosts", ""), base)
        data_cell(ws.cell(r, 7), v.get("description", ""), base)
        data_cell(ws.cell(r, 8), v.get("impact", ""), base)
        data_cell(ws.cell(r, 9), v.get("remediation", ""), base)
        data_cell(ws.cell(r, 10), v.get("cvss", ""), base, center=True)
        data_cell(ws.cell(r, 11), v.get("tool_source", ""), base)


# ---- Sheet 2: Attack Paths & Chains --------------------------------------
def build_chains(ws, chains):
    widths = {"A": 5, "B": 22, "C": 50, "D": 45, "E": 40, "F": 28, "G": 15}
    for col, w in widths.items():
        ws.column_dimensions[col].width = w

    # Banner (B1:G1) and subtitle (B2:G2) — fill every cell in the merge so the
    # band reads solid, then write text into the top-left.
    ws.merge_cells("B1:G1")
    ws.merge_cells("B2:G2")
    for col in range(1, 8):
        b = ws.cell(1, col); b.fill = PatternFill("solid", fgColor=NAVY); b.border = BORDER
        s = ws.cell(2, col); s.fill = PatternFill("solid", fgColor=SUBTITLE); s.border = BORDER
    ws.cell(1, 2).value = "ATTACK PATHS & EXPLOITATION CHAINS"
    ws.cell(1, 2).font = Font(name=FONT, size=14, bold=True, color=WHITE)
    ws.cell(1, 2).alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    ws.cell(2, 2).value = ATTACK_SUBTITLE
    ws.cell(2, 2).font = Font(name=FONT, size=9, color=WHITE)
    ws.cell(2, 2).alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    ws.row_dimensions[1].height = 30
    ws.row_dimensions[2].height = 18

    headers = ["#", "Chain Name", "Step 1 – Initial Access",
               "Step 2 – Lateral / Escalation", "Step 3 – Impact",
               "Findings Used", "Severity"]
    for i, h in enumerate(headers, 1):
        header_cell(ws.cell(3, i), h)
    ws.row_dimensions[3].height = 22
    ws.freeze_panes = "A4"

    chains = sorted(chains, key=lambda c: SEV_ORDER.get(norm_sev(c.get("severity")), 4))
    if not chains:
        data_cell(ws.cell(4, 1), "—", WHITE, center=True)
        data_cell(ws.cell(4, 2), "No attack chains synthesised.", WHITE)
        return

    for idx, c in enumerate(chains, start=1):
        r = idx + 3
        ws.row_dimensions[r].height = 100
        base = ROWBLUE if r % 2 == 0 else WHITE
        data_cell(ws.cell(r, 1), idx, base, bold=True, center=True)
        data_cell(ws.cell(r, 2), c.get("chain_name", ""), base, bold=True)
        data_cell(ws.cell(r, 3), c.get("initial_access", ""), base)
        data_cell(ws.cell(r, 4), c.get("lateral_escalation", ""), base)
        data_cell(ws.cell(r, 5), c.get("impact", ""), base)
        data_cell(ws.cell(r, 6), c.get("findings_used", ""), base)
        sev_badge(ws.cell(r, 7), c.get("severity"))


def _norm(s):
    return re.sub(r"[^a-z0-9]+", " ", str(s or "").lower()).strip()


def _is_open_port_noise(f):
    """Leadership deliverable = vulnerabilities only. A bare open port (INFO,
    source=portscan, 'Open port N…') is inventory, not a vulnerability, so it is
    excluded from the client Excel/PDF. Risky services (Telnet, VNC…) stay —
    they are real exposures."""
    title = _norm(f.get("title"))
    sev = str(f.get("severity") or "").upper()
    if title.startswith("open port"):
        return True
    if f.get("source") == "portscan" and sev == "INFO":
        return True
    return False


def merge_model_findings(vulns, model_path):
    """Union the AI-authored vulns with the attack_surface.json findings so the
    Excel matches the dashboard's real vulnerabilities — but WITHOUT the bare
    open-port inventory (that's noise for leadership)."""
    try:
        with open(model_path, encoding="utf-8") as fh:
            model = json.load(fh)
    except Exception:
        return vulns
    have = {_norm(v.get("name")) for v in vulns}
    for f in (model.get("findings") or []):
        if _is_open_port_noise(f):
            continue
        name = f.get("title") or f.get("name") or ""
        if not name or _norm(name) in have:
            continue
        have.add(_norm(name))
        cves = f.get("cves") or ([f["cve"]] if f.get("cve") else [])
        vulns.append({
            "severity": f.get("severity", "INFO"),
            "name": name,
            "cve_ref": cves[0] if cves else "",
            "category": f.get("category", ""),
            "affected_hosts": f.get("host", ""),
            "description": f.get("rationale", ""),
            "impact": "", "remediation": "",
            "cvss": (f.get("risk") or {}).get("score", ""),
            "tool_source": f.get("source", ""),
        })
    return vulns


# ---- Sheet 0: Executive Summary (leadership) -----------------------------
def build_exec_summary(ws, summary):
    """Leadership-facing overview from the AI's ai/exec-summary.json: overall
    risk, the narrative summary, and a ranked top-risks table with business
    impact + remediation. No tool jargon, no evidence paths."""
    ws.column_dimensions["A"].width = 4
    ws.column_dimensions["B"].width = 26
    for col in ("C", "D", "E"):
        ws.column_dimensions[col].width = 46

    ws.merge_cells("B1:E1")
    t = ws.cell(1, 2, "Executive Summary")
    t.font = Font(name=FONT, size=16, bold=True, color=WHITE)
    t.fill = PatternFill("solid", fgColor=NAVY)
    t.alignment = Alignment(horizontal="left", vertical="center")
    ws.row_dimensions[1].height = 28

    overall = norm_sev(summary.get("overall_risk"))
    ws.cell(3, 2, "Overall risk").font = Font(name=FONT, size=11, bold=True)
    sev_badge(ws.cell(3, 3), overall)

    ws.merge_cells("B5:E5")
    ws.cell(5, 2, "Assessment summary").font = Font(name=FONT, size=11, bold=True)
    ws.merge_cells("B6:E12")
    body = ws.cell(6, 2, summary.get("executive_summary", ""))
    body.font = Font(name=FONT, size=10)
    body.alignment = Alignment(wrap_text=True, vertical="top")

    top = summary.get("top_risks") or []
    if top:
        r = 14
        ws.merge_cells("B%d:E%d" % (r, r))
        ws.cell(r, 2, "Top risks (business impact)").font = Font(name=FONT, size=12, bold=True)
        r += 1
        for ci, h in zip(("B", "C", "D", "E"),
                         ["Rank", "Severity / Finding", "Business impact", "Remediation"]):
            c = ws[ci + str(r)]
            header_cell(c, h)
        r += 1
        for item in top:
            band = ROWBLUE if (r % 2 == 0) else WHITE
            data_cell(ws["B%d" % r], item.get("rank", ""), band, center=True)
            data_cell(ws["C%d" % r],
                      "%s — %s" % (norm_sev(item.get("severity")), item.get("finding", "")),
                      band, bold=True)
            data_cell(ws["D%d" % r], item.get("business_impact", ""), band)
            data_cell(ws["E%d" % r], item.get("remediation", ""), band)
            r += 1


def _load_exec_summary(model_path):
    if not model_path:
        return None
    p = os.path.join(os.path.dirname(os.path.abspath(model_path)), "ai", "exec-summary.json")
    if not os.path.isfile(p):
        return None
    try:
        with open(p, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", required=True, help="findings JSON from ai_xlsx_report")
    ap.add_argument("--model", default=None,
                    help="attack_surface.json to union in (comprehensive findings)")
    ap.add_argument("-o", "--out", required=True, help="output .xlsx path")
    args = ap.parse_args(argv)

    try:
        with open(args.json, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as e:
        print(f"xlsx_report: cannot read {args.json}: {e}", file=sys.stderr)
        return 1

    vulns = data.get("vulnerabilities", []) or []
    chains = data.get("attack_chains", []) or []
    if args.model and os.path.isfile(args.model):
        vulns = merge_model_findings(vulns, args.model)
    exec_summary = _load_exec_summary(args.model)

    wb = Workbook()
    # Leadership reads the Executive Summary first, so it's sheet 1 when present.
    if exec_summary:
        build_exec_summary(wb.active, exec_summary)
        wb.active.title = "Executive Summary"
        build_vulns(wb.create_sheet("Vulnerabilities"), vulns)
    else:
        build_vulns(wb.active, vulns)
        wb.active.title = "Vulnerabilities"
    build_chains(wb.create_sheet("Attack Paths & Chains"), chains)
    wb.save(args.out)
    print(f"xlsx_report: wrote {args.out} "
          f"({len(vulns)} findings, {len(chains)} chains"
          f"{', +exec summary' if exec_summary else ''})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
