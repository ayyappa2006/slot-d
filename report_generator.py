"""
Security Assessment Report Generator Module
Generates professional PDF reports using ReportLab and CSV exports.
"""

import os
import csv
from datetime import datetime
from typing import List, Dict, Any

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, KeepTogether
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch

REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'reports')


def _get_severity_color(severity: str):
    """Return ReportLab color corresponding to severity level."""
    s = (severity or "").lower()
    if s == "critical":
        return colors.HexColor("#dc2626")  # Red
    elif s == "high":
        return colors.HexColor("#ea580c")  # Orange
    elif s == "medium":
        return colors.HexColor("#d97706")  # Amber/Yellow
    elif s == "low":
        return colors.HexColor("#16a34a")  # Green
    return colors.HexColor("#64748b")       # Slate


def generate_pdf_report(vulnerabilities: List[Dict[str, Any]], stats: Dict[str, Any], filepath: str = None) -> str:
    """
    Generate an executive cybersecurity assessment PDF report.
    Returns: absolute file path of created PDF.
    """
    os.makedirs(REPORTS_DIR, exist_ok=True)
    if not filepath:
        timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = os.path.join(REPORTS_DIR, f"VulnGuard_Security_Assessment_{timestamp_str}.pdf")

    doc = SimpleDocTemplate(
        filepath,
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=18,
        leading=22,
        textColor=colors.HexColor('#0f172a'),
        spaceAfter=4
    )
    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=13,
        textColor=colors.HexColor('#475569'),
        spaceAfter=12
    )
    h2_style = ParagraphStyle(
        'SectionHeading',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=12,
        leading=15,
        textColor=colors.HexColor('#0284c7'),
        spaceBefore=10,
        spaceAfter=6
    )
    body_style = ParagraphStyle(
        'BodyDark',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8,
        leading=11,
        textColor=colors.HexColor('#334155')
    )
    body_bold = ParagraphStyle(
        'BodyBold',
        parent=body_style,
        fontName='Helvetica-Bold',
        textColor=colors.HexColor('#0f172a')
    )
    th_style = ParagraphStyle(
        'TableHeader',
        parent=body_style,
        fontName='Helvetica-Bold',
        fontSize=8,
        leading=10,
        textColor=colors.white
    )

    elements = []

    # 1. Header & Title Block
    elements.append(Paragraph("Intelligent Vulnerability Severity Prediction & Assessment", title_style))
    elements.append(Paragraph(
        "Ethical Hacking Academic Framework &bull; Automated Security Assessment Report &bull; VulnGuard AI",
        subtitle_style
    ))
    elements.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor('#0284c7'), spaceAfter=12))

    # 2. Executive Metadata Box
    date_str = datetime.now().strftime("%B %d, %Y - %H:%M:%S UTC")
    meta_table_data = [
        [
            Paragraph("<b>Assessment Target:</b> Enterprise Web & Infrastructure", body_style),
            Paragraph(f"<b>Generated On:</b> {date_str}", body_style)
        ],
        [
            Paragraph(f"<b>Total Vulnerabilities Assessed:</b> {stats.get('total_vulnerabilities', len(vulnerabilities))}", body_style),
            Paragraph("<b>Framework Status:</b> Operational", body_style)
        ],
        [
            Paragraph("<b>Academic Guidance:</b> Dr. Nagarajan Babu", body_style),
            Paragraph("<b>Subject:</b> ITA1432 - Ethical Hacking", body_style)
        ]
    ]
    meta_table = Table(meta_table_data, colWidths=[270, 270])
    meta_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')),
        ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#e2e8f0')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ('LEFTPADDING', (0, 0), (-1, -1), 8),
        ('RIGHTPADDING', (0, 0), (-1, -1), 8),
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 14))

    # 3. Severity Distribution Summary Metrics
    elements.append(Paragraph("1. Executive Severity Distribution", h2_style))
    stats_data = [
        [
            Paragraph("<b>Critical (P1)</b>", body_style),
            Paragraph("<b>High (P2)</b>", body_style),
            Paragraph("<b>Medium (P3)</b>", body_style),
            Paragraph("<b>Low (P4)</b>", body_style),
            Paragraph("<b>Model Accuracy</b>", body_style)
        ],
        [
            Paragraph(f"<font color='#dc2626'><b>{stats.get('critical_vulnerabilities', 0)}</b></font>", body_bold),
            Paragraph(f"<font color='#ea580c'><b>{stats.get('high_vulnerabilities', 0)}</b></font>", body_bold),
            Paragraph(f"<font color='#d97706'><b>{stats.get('medium_vulnerabilities', 0)}</b></font>", body_bold),
            Paragraph(f"<font color='#16a34a'><b>{stats.get('low_vulnerabilities', 0)}</b></font>", body_bold),
            Paragraph(f"<font color='#0284c7'><b>{stats.get('model_accuracy', 80.0)}%</b></font>", body_bold)
        ]
    ]
    stat_table = Table(stats_data, colWidths=[108, 108, 108, 108, 108])
    stat_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#ffffff')),
        ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
    ]))
    elements.append(stat_table)
    elements.append(Spacer(1, 14))

    # 4. Prioritized Vulnerability Table
    elements.append(Paragraph("2. Prioritized Vulnerability Findings (Ranked P1 - P4)", h2_style))

    table_rows = [
        [
            Paragraph("CVE ID", th_style),
            Paragraph("System", th_style),
            Paragraph("CVSS", th_style),
            Paragraph("Severity", th_style),
            Paragraph("Priority", th_style),
            Paragraph("Recommended Solution", th_style)
        ]
    ]

    for v in vulnerabilities[:35]:  # Top 35 in PDF
        cve = v.get('cve_id') or 'N/A'
        sys_name = (v.get('affected_system') or 'Software')[:20]
        cvss = str(v.get('cvss_score', 'N/A'))
        sev = v.get('severity') or 'Medium'
        prio = v.get('priority') or ('P1' if sev == 'Critical' else 'P2' if sev == 'High' else 'P3' if sev == 'Medium' else 'P4')
        sol = (v.get('remediation') or v.get('description') or 'Apply vendor patches.')[:75] + '...'

        sev_color = _get_severity_color(sev).hexval()

        table_rows.append([
            Paragraph(f"<b>{cve}</b>", body_style),
            Paragraph(sys_name, body_style),
            Paragraph(f"<b>{cvss}</b>", body_style),
            Paragraph(f"<font color='{sev_color}'><b>{sev}</b></font>", body_style),
            Paragraph(f"<b>{prio[:2]}</b>", body_style),
            Paragraph(sol, body_style)
        ])

    vuln_table = Table(table_rows, colWidths=[75, 85, 35, 55, 45, 245])
    vuln_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('ALIGN', (2, 0), (4, -1), 'CENTER'),
        ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING', (0, 0), (-1, -1), 4),
        ('RIGHTPADDING', (0, 0), (-1, -1), 4),
    ]))
    elements.append(vuln_table)
    elements.append(Spacer(1, 16))

    # 5. Security Assessment Summary & Project Sign-off
    summary_text = (
        "<b>Security Assessment Summary:</b> This automated security assessment evaluated public vulnerability "
        "telemetry and system configurations using an AI Random Forest classification model. High and Critical severity "
        "vulnerabilities must be remediated in accordance with their assigned SLAs (24 hours for Critical, 72 hours for High). "
        "Regular automated re-assessments should be performed to detect newly disclosed CVEs."
    )
    elements.append(KeepTogether([
        Paragraph("3. Assessment Summary & Compliance Guidance", h2_style),
        Paragraph(summary_text, body_style),
        Spacer(1, 10),
        HRFlowable(width="100%", thickness=1, color=colors.HexColor('#cbd5e1'), spaceAfter=8),
        Paragraph(
            "<b>Presented By:</b> G. Ayyappa Venkata Sai (192372111), N. Murali Sai (192372309), N. Srikanth (192411139) &bull; "
            "<b>Guided By:</b> Dr. Nagarajan Babu &bull; <b>Department:</b> CSE &bull; <b>VulnGuard AI</b>",
            subtitle_style
        )
    ]))

    doc.build(elements)
    return filepath


def generate_csv_report(vulnerabilities: List[Dict[str, Any]], filepath: str = None) -> str:
    """
    Generate standard CSV security assessment report.
    Returns: absolute file path of created CSV.
    """
    os.makedirs(REPORTS_DIR, exist_ok=True)
    if not filepath:
        timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = os.path.join(REPORTS_DIR, f"VulnGuard_Security_Assessment_{timestamp_str}.csv")

    fieldnames = [
        "cve_id", "severity", "priority", "cvss_score", "affected_system",
        "category", "attack_vector", "remediation", "published_date", "description"
    ]

    with open(filepath, mode="w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for v in vulnerabilities:
            row = dict(v)
            if 'priority' not in row:
                sev = row.get('severity', 'Medium')
                row['priority'] = 'P1' if sev == 'Critical' else 'P2' if sev == 'High' else 'P3' if sev == 'Medium' else 'P4'
            writer.writerow(row)

    return filepath
