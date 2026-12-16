import os, tempfile
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.units import mm

def create_pdf(scan):
    fd, path = tempfile.mkstemp(suffix=".pdf")
    os.close(fd)
    doc = SimpleDocTemplate(path, pagesize=A4, rightMargin=16*mm, leftMargin=16*mm,
                            topMargin=16*mm, bottomMargin=16*mm)
    styles = getSampleStyleSheet()
    story = [Paragraph("CloudGuard AI - Cloud Security Assessment", styles["Title"]),
             Spacer(1, 8),
             Paragraph(f"Scan ID: {scan['id']} | Date: {scan['created_at']}", styles["Normal"]),
             Paragraph(f"Mode: {scan['mode']} | Region: {scan['region']} | Account: {scan['account']}", styles["Normal"]),
             Spacer(1, 12), Paragraph("Finding Summary", styles["Heading2"])]
    summary = [["Severity", "Count"]] + [[k, str(v)] for k,v in scan["counts"].items()]
    t = Table(summary, colWidths=[70*mm, 30*mm])
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#243247")),
                           ("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.4,colors.grey),
                           ("PADDING",(0,0),(-1,-1),6)]))
    story += [t, Spacer(1, 12), Paragraph("Detailed Findings", styles["Heading2"])]
    for f in scan["findings"]:
        story += [Paragraph(f"<b>{f['severity']} - {f['title']}</b>", styles["Normal"]),
                  Paragraph(f"Resource: {f['resource_type']} / {f['resource_id']}", styles["Normal"]),
                  Paragraph(f"Description: {f['description']}", styles["Normal"]),
                  Paragraph(f"Recommendation: {f['recommendation']}", styles["Normal"]),
                  Spacer(1, 8)]
    doc.build(story)
    return path
