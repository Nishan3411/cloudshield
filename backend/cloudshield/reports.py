"""Compliance report as HTML, CSV or PDF, from the last scan."""

from __future__ import annotations

import csv
import io
from html import escape
from typing import Any

from fpdf import FPDF

from .queries import Queries

FRAMEWORK_NAMES = {"cis_aws_3_0": "CIS AWS 3.0", "cis_azure_2_0": "CIS Azure 2.0", "cis_gcp_2_0": "CIS GCP 2.0"}
STATUS_NAMES = {"fail": "Failing", "accepted": "Accepted risk", "unknown": "Not readable", "pass": "Passing", "no_resources": "No resources"}
DISCLAIMER = (
    "Control numbers are references to CIS Benchmarks for orientation. This report covers only the listed automated checks; "
    "it is not a certification, and CloudShield is not affiliated with the Center for Internet Security."
)


def report_data(queries: Queries) -> dict[str, Any]:
    scan = queries.latest_scan()
    if scan is None:
        raise LookupError("Run a scan before creating a report")
    return {
        "scan": scan, "policies": queries.compliance(scan["id"]), "findings": queries.findings(limit=100000)["items"],
        "demo": any(a["mode"] == "demo" for a in scan["summary"].get("accounts", [])),
        "exceptions": queries.db.all("SELECT * FROM exceptions WHERE revoked_at IS NULL ORDER BY expires_at"),
    }


def _controls(p: dict[str, Any]) -> str:
    return "; ".join(f"{FRAMEWORK_NAMES[f]} {', '.join(c)}" for f, c in (p["frameworks"] or {}).items())


def _cell(value: Any) -> str:
    """Stops spreadsheet programs from running cell contents as formulas."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(data: dict[str, Any]) -> bytes:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["policy", "title", "severity", "category", "cis_controls", "resource", "resource_id", "provider", "account", "region", "status", "opened_at", "exception_reason", "exception_expires"])
    controls = {p["id"]: _controls(p) for p in data["policies"]}
    for f in data["findings"]:
        if f["status"] != "resolved":
            e = f.get("exception") or {}
            writer.writerow([_cell(v) for v in (f["policy"], f["title"], f["severity"], f["category"], controls.get(f["policy"], ""), f["name"], f["uid"], f["provider"], f["account_id"], f["region"], f["status"], f["opened_at"], e.get("reason"), e.get("expires_at"))])
    return out.getvalue().encode()


def _headline(data: dict[str, Any]) -> list[tuple[str, str]]:
    scan, policies = data["scan"], data["policies"]
    coverage = scan["summary"].get("coverage")
    return [
        ("Security score", f"{scan['score']} / 100"), ("Checks passing", f"{sum(p['status'] == 'pass' for p in policies)} of {sum(p['status'] != 'no_resources' for p in policies)}"),
        ("Open findings", str(sum(f["status"] == "open" for f in data["findings"]))), ("Accepted risks", str(sum(f["status"] == "suppressed" for f in data["findings"]))),
        ("Settings readable", f"{coverage * 100:.0f}%" if coverage is not None else "n/a"),
    ]


def to_html(data: dict[str, Any]) -> bytes:
    scan, e = data["scan"], lambda v: escape(str(v if v is not None else ""))
    rows = "".join(
        f"<tr class='{p['status']}'><td><code>{e(p['id'])}</code></td><td>{e(p['title'])}</td><td>{e(p['severity'])}</td><td>{e(_controls(p)) or '&ndash;'}</td>"
        f"<td>{p['passed']}</td><td>{p['failed']}</td><td>{p['suppressed']}</td><td>{p['unknown']}</td><td><b>{STATUS_NAMES[p['status']]}</b></td></tr>" for p in data["policies"])
    findings = "".join(
        f"<tr><td>{e(f['severity'])}</td><td>{e(f['title'])}</td><td>{e(f['name'])}<br><code>{e(f['uid'])}</code></td><td>{e(f['opened_at'][:10])}</td><td>{'Accepted until ' + e(f['exception']['expires_at'][:10]) + ': ' + e(f['exception']['reason']) if f['status'] == 'suppressed' else 'Open'}</td></tr>"
        for f in data["findings"] if f["status"] != "resolved")
    tiles = "".join(f"<div><span>{e(k)}</span><b>{e(v)}</b></div>" for k, v in _headline(data))
    demo = "<p class='demo'>This report was generated from demonstration data about an invented company.</p>" if data["demo"] else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>CloudShield compliance report</title><style>
body{{font:14px/1.5 system-ui,sans-serif;color:#13201f;max-width:1100px;margin:40px auto;padding:0 24px}}h1{{font-size:28px;margin:0}}h2{{margin-top:36px;font-size:18px}}
.tiles{{display:flex;flex-wrap:wrap;gap:28px;margin:24px 0}}.tiles span{{display:block;color:#4d5d5b}}.tiles b{{font-size:22px}}table{{border-collapse:collapse;width:100%}}
th,td{{text-align:left;padding:7px 10px;border-bottom:1px solid #d5dcda;vertical-align:top}}th{{color:#4d5d5b;font-weight:600}}code{{font-size:12px;word-break:break-all}}
tr.fail b{{color:#b3261e}}tr.pass b{{color:#0a6b3d}}.demo{{background:#fff3cf;padding:10px 14px}}.note{{color:#4d5d5b}}@media print{{body{{margin:0}}tr{{break-inside:avoid}}}}
</style></head><body><h1>Compliance report</h1><p class="note">Scan {scan['id']}, {e(scan['started_at'][:16].replace('T', ' '))} UTC. {e(', '.join(a['name'] for a in scan['summary'].get('accounts', [])))}</p>{demo}
<div class="tiles">{tiles}</div><h2>Checks</h2><table><thead><tr><th>Policy</th><th>Check</th><th>Severity</th><th>CIS reference</th><th>Pass</th><th>Fail</th><th>Accepted</th><th>Unknown</th><th>Result</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Open findings and accepted risks</h2><table><thead><tr><th>Severity</th><th>Finding</th><th>Resource</th><th>Since</th><th>Status</th></tr></thead><tbody>{findings}</tbody></table><p class="note">{e(DISCLAIMER)}</p></body></html>""".encode()


def _latin(value: Any) -> str:
    """The built-in PDF fonts cover Latin-1. Other characters are replaced visibly instead of failing."""
    return str(value if value is not None else "").encode("latin-1", "replace").decode("latin-1")


class _Pdf(FPDF):
    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Helvetica", size=8)
        self.set_text_color(90)
        self.cell(0, 6, f"CloudShield compliance report, page {self.page_no()} of {{nb}}", align="C")


def to_pdf(data: dict[str, Any]) -> bytes:
    pdf = _Pdf(orientation="L", format="A4")
    pdf.set_auto_page_break(True, margin=16)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 20)
    pdf.cell(0, 10, "Compliance report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", size=10)
    scan = data["scan"]
    pdf.multi_cell(0, 5, _latin(f"Scan {scan['id']}, {scan['started_at'][:16].replace('T', ' ')} UTC. " + ", ".join(a["name"] for a in scan["summary"].get("accounts", []))), new_x="LMARGIN", new_y="NEXT")
    if data["demo"]:
        pdf.set_fill_color(255, 243, 207)
        pdf.cell(0, 7, "Generated from demonstration data about an invented company.", fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)
    for label, value in _headline(data):
        pdf.set_font("Helvetica", size=10)
        pdf.cell(45, 6, label)
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(0, 6, _latin(value), new_x="LMARGIN", new_y="NEXT")

    def table(title: str, widths: tuple[int, ...], header: tuple[str, ...], rows: list[tuple[Any, ...]]) -> None:
        pdf.ln(5)
        pdf.set_font("Helvetica", "B", 13)
        pdf.cell(0, 8, title, new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", size=8)
        with pdf.table(col_widths=widths, line_height=4.6, text_align="LEFT", borders_layout="HORIZONTAL_LINES", padding=1) as t:
            for row in (header, *rows):
                line = t.row()
                for value in row:
                    line.cell(_latin(value))

    table("Checks", (30, 92, 18, 45, 13, 13, 18, 30), ("Policy", "Check", "Severity", "CIS reference", "Pass", "Fail", "Accepted", "Result"),
          [(p["id"], p["title"], p["severity"], _controls(p) or "-", p["passed"], p["failed"], p["suppressed"], STATUS_NAMES[p["status"]]) for p in data["policies"]])
    current = [f for f in data["findings"] if f["status"] != "resolved"]
    table("Open findings and accepted risks", (18, 85, 60, 22, 80), ("Severity", "Finding", "Resource", "Since", "Status"),
          [(f["severity"], f["title"], f["name"], f["opened_at"][:10], f"Accepted until {f['exception']['expires_at'][:10]}: {f['exception']['reason']}" if f["status"] == "suppressed" else "Open") for f in current[:1000]])
    pdf.ln(4)
    pdf.set_font("Helvetica", size=8)
    pdf.multi_cell(0, 4, DISCLAIMER + (f" Only the first 1000 of {len(current)} findings are listed." if len(current) > 1000 else ""))
    return bytes(pdf.output())
