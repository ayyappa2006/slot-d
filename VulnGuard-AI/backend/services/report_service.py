"""VulnGuard AI - Report Generation Service
Generates professional PDF, Excel, and CSV security assessment reports.
Supports individual vulnerability profiles, full assessments, severity summaries,
priority matrixes, remediation tracking, and ML prediction history.
"""
import os
import csv
import logging
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional

import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

logger = logging.getLogger(__name__)


def _format_date(dt: Optional[datetime]) -> str:
    """Format datetime safely."""
    if not dt:
        return "N/A"
    if isinstance(dt, str):
        return dt[:19]
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _severity_color(severity: str):
    """Return ReportLab color for given severity."""
    s = (severity or "").upper()
    if s == "CRITICAL":
        return colors.HexColor("#dc2626")  # Red
    elif s == "HIGH":
        return colors.HexColor("#ea580c")  # Orange-Red
    elif s == "MEDIUM":
        return colors.HexColor("#d97706")  # Amber
    elif s == "LOW":
        return colors.HexColor("#16a34a")  # Green
    return colors.HexColor("#64748b")       # Gray


def generate_pdf_report(report_type: str, data: Dict[str, Any], filepath: str) -> str:
    """
    Generate a styled PDF report using ReportLab.

    Args:
        report_type: One of 'individual', 'full_assessment', 'severity_summary',
                     'priority', 'remediation', 'prediction_history'
        data: Context dictionary containing vulnerability data, stats, metadata
        filepath: Target output file path

    Returns:
        Absolute filepath of the generated PDF.
    """
    os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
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
        fontSize=20,
        leading=24,
        textColor=colors.HexColor('#0f172a'),
        spaceAfter=4
    )
    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=14,
        textColor=colors.HexColor('#64748b'),
        spaceAfter=12
    )
    h2_style = ParagraphStyle(
        'Heading2Custom',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=13,
        leading=16,
        textColor=colors.HexColor('#1e293b'),
        spaceBefore=12,
        spaceAfter=6
    )
    body_style = ParagraphStyle(
        'BodyCustom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=12,
        textColor=colors.HexColor('#334155')
    )
    cell_bold = ParagraphStyle(
        'CellBold',
        parent=body_style,
        fontName='Helvetica-Bold',
        textColor=colors.HexColor('#0f172a')
    )
    th_style = ParagraphStyle(
        'THCustom',
        parent=body_style,
        fontName='Helvetica-Bold',
        fontSize=8,
        leading=10,
        textColor=colors.white
    )
    td_style = ParagraphStyle(
        'TDCustom',
        parent=body_style,
        fontSize=8,
        leading=11
    )

    elements = []

    # Header / Branding banner
    header_data = [
        [
            Paragraph("<b>VulnGuard AI</b> | Cybersecurity Assessment", ParagraphStyle('BHeader', parent=body_style, fontSize=11, fontName='Helvetica-Bold', textColor=colors.HexColor('#2563eb'))),
            Paragraph(f"Generated: {_format_date(datetime.now(timezone.utc))}", ParagraphStyle('BDate', parent=body_style, fontSize=9, alignment=2, textColor=colors.HexColor('#64748b')))
        ]
    ]
    t_header = Table(header_data, colWidths=[340, 200])
    t_header.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
    ]))
    elements.append(t_header)
    elements.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#2563eb'), spaceBefore=4, spaceAfter=12))

    # Report Title
    report_title = data.get("title") or f"{report_type.replace('_', ' ').title()} Report"
    report_id = data.get("report_id") or f"VG-{int(datetime.now().timestamp())}"
    elements.append(Paragraph(report_title, title_style))
    elements.append(Paragraph(f"Report ID: {report_id} &bull; Scope: {report_type.upper()} &bull; System: VulnGuard AI Platform", subtitle_style))

    # Build report body depending on report_type
    if report_type == 'individual':
        v = data.get('vulnerability', {})
        p = data.get('prediction', {})

        # Overview Table
        elements.append(Paragraph("1. Vulnerability Overview", h2_style))
        overview_data = [
            [Paragraph("CVE ID", cell_bold), Paragraph(str(v.get('cve_id') or 'N/A'), td_style),
             Paragraph("CVSS Score", cell_bold), Paragraph(f"{v.get('cvss_score') or 'N/A'} ({v.get('cvss_severity') or 'N/A'})", td_style)],
            [Paragraph("Vendor", cell_bold), Paragraph(str(v.get('vendor') or 'N/A'), td_style),
             Paragraph("Product", cell_bold), Paragraph(str(v.get('product') or 'N/A'), td_style)],
            [Paragraph("CWE ID", cell_bold), Paragraph(str(v.get('cwe_id') or 'N/A'), td_style),
             Paragraph("Attack Vector", cell_bold), Paragraph(str(v.get('attack_vector') or 'N/A'), td_style)],
            [Paragraph("EPSS Score", cell_bold), Paragraph(f"{(v.get('epss_score') or 0)*100:.2f}% (Percentile: {v.get('epss_percentile') or 'N/A'})", td_style),
             Paragraph("CISA KEV", cell_bold), Paragraph("YES (Actively Exploited)" if v.get('kev_status') else "No", td_style)],
            [Paragraph("Risk Score", cell_bold), Paragraph(str(v.get('risk_score') or 'N/A'), td_style),
             Paragraph("Priority Level", cell_bold), Paragraph(str(v.get('priority_level') or 'N/A'), td_style)],
            [Paragraph("Asset Criticality", cell_bold), Paragraph(str(v.get('asset_criticality') or 'Medium'), td_style),
             Paragraph("Remediation", cell_bold), Paragraph(str(v.get('remediation_status') or 'Open'), td_style)]
        ]
        t_overview = Table(overview_data, colWidths=[100, 170, 110, 160])
        t_overview.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        elements.append(t_overview)
        elements.append(Spacer(1, 10))

        # Description
        elements.append(Paragraph("2. Description & Impact", h2_style))
        elements.append(Paragraph(v.get('description') or 'No description provided.', body_style))
        elements.append(Spacer(1, 10))

        # ML Prediction Section
        elements.append(Paragraph("3. AI/ML Risk Analysis", h2_style))
        if p:
            pred_data = [
                [Paragraph("Predicted Severity", cell_bold), Paragraph(str(p.get('predicted_severity') or 'N/A'), td_style)],
                [Paragraph("Confidence", cell_bold), Paragraph(f"{(p.get('confidence') or 0)*100:.1f}%", td_style)],
                [Paragraph("Risk Explanation", cell_bold), Paragraph(str(p.get('risk_explanation') or 'N/A'), td_style)],
                [Paragraph("Recommended Advice", cell_bold), Paragraph(str(p.get('remediation_advice') or 'N/A'), td_style)],
            ]
            t_pred = Table(pred_data, colWidths=[130, 410])
            t_pred.setStyle(TableStyle([
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
                ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f1f5f9')),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            elements.append(t_pred)
        else:
            elements.append(Paragraph("No automated ML prediction recorded for this item yet.", body_style))

    else:
        # Table of vulnerabilities for full_assessment, priority, severity_summary, remediation
        vulns = data.get('vulnerabilities', [])

        # Summary Metrics Box
        summary = data.get('summary', {})
        if summary:
            elements.append(Paragraph("Executive Summary", h2_style))
            summary_cells = [
                [
                    Paragraph(f"<b>Total Items:</b> {summary.get('total', len(vulns))}", body_style),
                    Paragraph(f"<b>Critical:</b> {summary.get('critical', 0)}", body_style),
                    Paragraph(f"<b>High:</b> {summary.get('high', 0)}", body_style),
                    Paragraph(f"<b>In KEV:</b> {summary.get('kev_count', 0)}", body_style),
                ]
            ]
            t_sum = Table(summary_cells, colWidths=[135, 135, 135, 135])
            t_sum.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f1f5f9')),
                ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#94a3b8')),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ]))
            elements.append(t_sum)
            elements.append(Spacer(1, 12))

        elements.append(Paragraph("Vulnerability Records", h2_style))

        # Table rows
        headers = ["CVE ID", "Title / Product", "CVSS", "Severity", "EPSS", "KEV", "Priority", "Status"]
        table_rows = [[Paragraph(h, th_style) for h in headers]]

        for item in vulns[:100]:  # Cap at 100 in single PDF report for performance
            cve = item.get('cve_id') or 'N/A'
            prod = (item.get('product') or item.get('title') or '')[:30]
            cvss = f"{item.get('cvss_score') or 'N/A'}"
            sev = item.get('cvss_severity') or 'N/A'
            epss_val = item.get('epss_score')
            epss_str = f"{epss_val*100:.1f}%" if epss_val is not None else "N/A"
            kev_str = "YES" if item.get('kev_status') else "No"
            prio = item.get('priority_level') or 'N/A'
            status = item.get('remediation_status') or 'Open'

            table_rows.append([
                Paragraph(cve, td_style),
                Paragraph(prod, td_style),
                Paragraph(cvss, td_style),
                Paragraph(sev, td_style),
                Paragraph(epss_str, td_style),
                Paragraph(kev_str, td_style),
                Paragraph(prio, td_style),
                Paragraph(status, td_style)
            ])

        t_vulns = Table(table_rows, colWidths=[70, 140, 40, 60, 45, 35, 60, 90])
        t_vulns.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e293b')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')]),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        elements.append(t_vulns)

    # Footer note
    elements.append(Spacer(1, 16))
    elements.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor('#cbd5e1'), spaceBefore=8, spaceAfter=8))
    elements.append(Paragraph(
        "CONFIDENTIAL &bull; Generated by VulnGuard AI Security Suite. Data sourced from NIST NVD, FIRST EPSS, CISA KEV, and internal machine learning models.",
        ParagraphStyle('Footer', parent=body_style, fontSize=7, textColor=colors.HexColor('#94a3b8'), alignment=1)
    ))

    doc.build(elements)
    return os.path.abspath(filepath)


def generate_excel_report(report_type: str, data: Dict[str, Any], filepath: str) -> str:
    """
    Generate a styled XLSX Excel report using openpyxl.

    Args:
        report_type: Report category
        data: Data payload containing records and summary
        filepath: Target output file path

    Returns:
        Absolute filepath of generated Excel file.
    """
    os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
    wb = openpyxl.Workbook()

    # Sheet 1: Main Data
    ws = wb.active
    ws.title = "Vulnerabilities"

    # Styling elements
    header_fill = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
    header_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    cell_font = Font(name="Calibri", size=10)
    thin_border = Border(
        left=Side(style='thin', color='E2E8F0'),
        right=Side(style='thin', color='E2E8F0'),
        top=Side(style='thin', color='E2E8F0'),
        bottom=Side(style='thin', color='E2E8F0')
    )

    # Header Row
    columns = [
        "CVE ID", "Title", "Vendor", "Product", "CVSS Score", "Severity",
        "Attack Vector", "CWE ID", "EPSS Score", "EPSS Percentile",
        "CISA KEV", "KEV Due Date", "Risk Score", "Priority Level",
        "Asset Criticality", "Remediation Status", "Remediation Notes",
        "Published Date", "Source"
    ]

    ws.append(columns)
    for col_idx in range(1, len(columns) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center")

    vulns = data.get('vulnerabilities', [])
    if not vulns and data.get('vulnerability'):
        vulns = [data.get('vulnerability')]

    for r_idx, v in enumerate(vulns, start=2):
        row_vals = [
            v.get('cve_id') or '',
            v.get('title') or '',
            v.get('vendor') or '',
            v.get('product') or '',
            v.get('cvss_score') if v.get('cvss_score') is not None else '',
            v.get('cvss_severity') or '',
            v.get('attack_vector') or '',
            v.get('cwe_id') or '',
            v.get('epss_score') if v.get('epss_score') is not None else '',
            v.get('epss_percentile') if v.get('epss_percentile') is not None else '',
            "YES" if v.get('kev_status') else "NO",
            _format_date(v.get('kev_due_date')),
            v.get('risk_score') if v.get('risk_score') is not None else '',
            v.get('priority_level') or '',
            v.get('asset_criticality') or 'Medium',
            v.get('remediation_status') or 'Open',
            v.get('remediation_notes') or '',
            _format_date(v.get('published_date')),
            v.get('source') or 'nvd'
        ]
        ws.append(row_vals)
        for col_idx in range(1, len(columns) + 1):
            cell = ws.cell(row=r_idx, column=col_idx)
            cell.font = cell_font
            cell.border = thin_border
            if col_idx in (5, 9, 10, 13):
                cell.alignment = Alignment(horizontal="right")
            elif col_idx in (1, 6, 11, 14, 15, 16):
                cell.alignment = Alignment(horizontal="center")

    # Auto-fit columns
    for col in ws.columns:
        max_len = 0
        col_letter = get_column_letter(col[0].column)
        for cell in col:
            val_str = str(cell.value or "")
            if len(val_str) > max_len:
                max_len = len(val_str)
        ws.column_dimensions[col_letter].width = min(max(max_len + 3, 10), 45)

    # Sheet 2: Summary Metadata
    ws_meta = wb.create_sheet(title="Report Metadata")
    ws_meta.append(["Parameter", "Value"])
    meta_rows = [
        ("Report Title", data.get("title", f"{report_type} Report")),
        ("Report ID", data.get("report_id", "N/A")),
        ("Generated At", _format_date(datetime.now(timezone.utc))),
        ("Report Type", report_type),
        ("Total Records", len(vulns)),
        ("Generated By", "VulnGuard AI Platform")
    ]
    for p, v in meta_rows:
        ws_meta.append([p, v])

    for col in ws_meta.columns:
        col_letter = get_column_letter(col[0].column)
        ws_meta.column_dimensions[col_letter].width = 30

    wb.save(filepath)
    return os.path.abspath(filepath)


def generate_csv_report(report_type: str, data: Dict[str, Any], filepath: str) -> str:
    """
    Generate a standard CSV export report.

    Args:
        report_type: Report type
        data: Data containing vulnerability records
        filepath: Target CSV file path

    Returns:
        Absolute filepath of generated CSV.
    """
    os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)

    vulns = data.get('vulnerabilities', [])
    if not vulns and data.get('vulnerability'):
        vulns = [data.get('vulnerability')]

    fieldnames = [
        "cve_id", "title", "vendor", "product", "affected_versions",
        "cvss_score", "cvss_severity", "attack_vector", "cwe_id",
        "epss_score", "epss_percentile", "kev_status", "kev_due_date",
        "risk_score", "priority_level", "asset_criticality",
        "remediation_status", "remediation_notes", "published_date", "source"
    ]

    with open(filepath, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for v in vulns:
            # Flatten / normalize fields
            row = dict(v)
            row['kev_status'] = "YES" if row.get('kev_status') else "NO"
            row['published_date'] = _format_date(row.get('published_date'))
            row['kev_due_date'] = _format_date(row.get('kev_due_date'))
            writer.writerow(row)

    return os.path.abspath(filepath)


def generate_report(report_type: str, file_format: str, data: Dict[str, Any], filepath: str) -> int:
    """
    Master dispatch function for report generation.

    Args:
        report_type: Report category ('individual', 'full_assessment', etc.)
        file_format: Output format ('pdf', 'excel', 'xlsx', 'csv')
        data: Report contents
        filepath: Target output file path

    Returns:
        Generated file size in bytes.
    """
    fmt = (file_format or 'pdf').lower()
    if fmt in ('xlsx', 'excel'):
        abs_path = generate_excel_report(report_type, data, filepath)
    elif fmt == 'csv':
        abs_path = generate_csv_report(report_type, data, filepath)
    else:
        abs_path = generate_pdf_report(report_type, data, filepath)

    if os.path.exists(abs_path):
        return os.path.getsize(abs_path)
    return 0
