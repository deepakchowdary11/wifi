"""Report generation utilities for scan results."""

import csv
import os
import datetime
from typing import List, Dict, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph
from reportlab.lib.styles import getSampleStyleSheet


def export_csv(path: str, scans: List[Dict]) -> None:
    """Export scan results to a CSV file."""
    fieldnames = [
        "timestamp",
        "ssid",
        "bssid",
        "signal",
        "security",
        "channel",
        "frequency",
        "risk_score",
        "risk_label",
        "detection_reasons",
    ]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in scans:
            writer.writerow({k: row.get(k, "") for k in fieldnames})


def export_pdf(path: str, scans: List[Dict], report_title: Optional[str] = None) -> None:
    """Export scan results to a PDF report."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    doc = SimpleDocTemplate(path, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []

    title = report_title or "WiFi Scan Report"
    story.append(Paragraph(title, styles["Title"]))

    summary = f"Generated: {datetime.datetime.utcnow().isoformat()} UTC"
    story.append(Paragraph(summary, styles["Normal"]))
    story.append(Paragraph(" ", styles["Normal"]))

    data = [
        [
            "Timestamp",
            "SSID",
            "BSSID",
            "Signal",
            "Security",
            "Risk",
            "Label",
        ]
    ]
    for row in scans:
        data.append([
            row.get("timestamp", ""),
            row.get("ssid", ""),
            row.get("bssid", ""),
            f"{row.get('signal', '')}",
            row.get("security", ""),
            f"{row.get('risk_score', '')}",
            row.get("risk_label", ""),
        ])

    table = Table(data, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
            ]
        )
    )
    story.append(table)

    doc.build(story)
