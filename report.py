import json
from datetime import datetime
from xml.sax.saxutils import escape
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

SEV_COLORS = {
    "Critical": colors.HexColor("#b71c1c"),
    "High": colors.HexColor("#e65100"),
    "Medium": colors.HexColor("#f9a825"),
    "Low": colors.HexColor("#2e7d32"),
    "Unknown": colors.grey,
}

def load(name):
    with open(name) as f:
        return json.load(f)

def build_report(path="report.pdf"):
    ports = load("scan_results.json")
    findings = load("findings.json")
    cve_count = {p["port"]: len(p["cves"]) for p in findings}

    styles = getSampleStyleSheet() 
    styles["Heading3"].keepWithNext = 1
    small = ParagraphStyle("small", parent=styles["Normal"], fontSize=8, leading=10)
    doc = SimpleDocTemplate(path, pagesize=A4, title="Vulnerability Assessment Report", topMargin=36, bottomMargin=36)
    story = []

    target = ports[0]["host"] if ports else "unknown"
    story.append(Paragraph("Vulnerability Assessment Report", styles["Title"]))
    story.append(Paragraph(
        f"Target: {escape(target)} | Generated: {datetime.now():%d %b %Y %H:%M}",
        styles["Normal"]))
    story.append(Spacer(1, 12))

    story.append(Paragraph("1. Open ports summary", styles["Heading2"]))
    rows = [["Port", "Service", "Product / Version", "CVEs"]]
    for p in ports:
        name = f'{p["product"]} {p["version"]}'.strip() or "unidentified"
        rows.append([str(p["port"]), p["service"], name, str(cve_count.get(p["port"], "n/a"))])
    t = Table(rows, colWidths=[50, 90, 260, 50], repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263238")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story.append(t)
    story.append(Spacer(1, 16))

    story.append(Paragraph("2. Potential vulnerabilities", styles["Heading2"]))
    for p in findings:
        title = f'{p["product"]} {p["version"]} (port {p["port"]})'.strip()
        story.append(Paragraph(escape(title), styles["Heading3"]))
        if not p["cves"]:
            story.append(Paragraph("No matching CVEs found by keyword search.", styles["Normal"]))
            continue
        rows = [["CVE ID", "Severity", "Score", "Description"]]
        for c in p["cves"]:
            rows.append([c["id"], c["severity"], str(c["score"]),
                         Paragraph(escape(c["description"]), small)])
        t = Table(rows, colWidths=[90, 55, 40, 266], repeatRows=1)
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263238")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]
        for i, c in enumerate(p["cves"], start=1):
            style.append(("TEXTCOLOR", (1, i), (1, i), SEV_COLORS.get(c["severity"], colors.black)))
        t.setStyle(TableStyle(style))
        story.append(t)
        story.append(Spacer(1, 10))

    story.append(Paragraph("3. Notes and limitations", styles["Heading2"]))
    story.append(Paragraph(
        "CVEs were matched by keyword against the NVD database, so some results may not apply "
        "to the exact installed version. Every finding requires manual verification before it "
        "is reported as confirmed. Services without a detected version may produce false positives.",
        styles["Normal"]))

    doc.build(story)
    print(f"Report saved to {path}")

if __name__ == "__main__":
    build_report()