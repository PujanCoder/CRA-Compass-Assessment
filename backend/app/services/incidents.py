"""Article 14 incident workflow: deadlines, report drafts and exports.

The 24-hour, 72-hour and final-report periods are modelled separately because
they have different triggers and, for the final report, different rules for
actively exploited vulnerabilities and severe incidents.  Nothing here decides
whether an event is reportable: that remains the manufacturer's responsibility.
"""

from __future__ import annotations

import calendar
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from io import BytesIO
from typing import Any
from html import escape

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ValidationAppError
from app.models.compliance import IncidentProduct, IncidentTimeline, RegulatoryReport, SecurityIncident
from app.models.enums import IncidentType, ReportType
from app.models.product import Product
from app.models.security import Evidence, Vulnerability

REPORTABILITY_DISCLAIMER = (
    "CRA Compass prepares reporting material. It does not determine reportability, does not "
    "submit anything to ENISA or a CSIRT, and does not constitute legal advice. The manufacturer "
    "remains responsible for deciding whether an event is reportable and for completing the "
    "required submissions."
)

STAGE_DEFINITIONS: dict[ReportType, dict[str, Any]] = {
    ReportType.EARLY_WARNING: {
        "label": "Early warning",
        "deadline_hours": 24,
        "trigger": "awareness",
        "description": (
            "Early warning submitted without undue delay and in any event within 24 hours of "
            "becoming aware (Article 14(2)(a))."
        ),
    },
    ReportType.VULNERABILITY_NOTIFICATION: {
        "label": "Notification",
        "deadline_hours": 72,
        "trigger": "awareness",
        "description": (
            "Notification submitted without undue delay and in any event within 72 hours of "
            "becoming aware, with severity, impact and corrective or mitigating measures "
            "(Article 14(2)(b))."
        ),
    },
    ReportType.FINAL_REPORT: {
        "label": "Final report",
        "deadline_hours": None,
        "trigger": "measure_or_notification",
        "description": (
            "For an actively exploited vulnerability: no later than 14 days after a corrective or "
            "mitigating measure becomes available. For a severe incident: within one month of the "
            "72-hour notification (Article 14(2)(c) and 14(3))."
        ),
    },
}


def add_months(value: datetime, months: int) -> datetime:
    month_index = value.month - 1 + months
    year = value.year + month_index // 12
    month = month_index % 12 + 1
    day = min(value.day, calendar.monthrange(year, month)[1])
    return value.replace(year=year, month=month, day=day)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


@dataclass(slots=True)
class Deadline:
    stage: str
    label: str
    due_at: datetime | None
    basis: str
    state: str
    hours_remaining: float | None
    description: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "label": self.label,
            "due_at": self.due_at.isoformat() if self.due_at else None,
            "basis": self.basis,
            "state": self.state,
            "hours_remaining": round(self.hours_remaining, 2) if self.hours_remaining is not None else None,
            "description": self.description,
        }


def compute_deadlines(incident: SecurityIncident, now: datetime | None = None) -> list[Deadline]:
    now = now or datetime.now(UTC)
    awareness = _aware(incident.awareness_at)
    deadlines: list[Deadline] = []
    for report_type, definition in STAGE_DEFINITIONS.items():
        due_at: datetime | None = None
        basis = ""
        if report_type is not ReportType.FINAL_REPORT:
            if awareness is not None:
                due_at = awareness + timedelta(hours=definition["deadline_hours"])
                basis = f"{definition['deadline_hours']} hours after the moment of awareness"
            else:
                basis = "Awaiting the moment of awareness"
        else:
            measure_at = _aware(incident.corrective_measure_available_at)
            if incident.incident_type is IncidentType.ACTIVELY_EXPLOITED:
                if measure_at is not None:
                    due_at = measure_at + timedelta(days=14)
                    basis = "14 days after a corrective or mitigating measure became available"
                else:
                    basis = "Awaiting the date a corrective or mitigating measure becomes available"
            else:
                if awareness is not None:
                    due_at = add_months(awareness + timedelta(hours=72), 1)
                    basis = "One month after the 72-hour notification"
                else:
                    basis = "Awaiting the moment of awareness"

        state = "not_started"
        hours_remaining: float | None = None
        if due_at is not None:
            hours_remaining = (due_at - now).total_seconds() / 3600
            if incident.closed_at is not None:
                state = "closed"
            elif hours_remaining < 0:
                state = "overdue"
            elif hours_remaining <= 24:
                state = "due_soon"
            else:
                state = "upcoming"
        deadlines.append(
            Deadline(
                stage=report_type.value,
                label=definition["label"],
                due_at=due_at,
                basis=basis,
                state=state,
                hours_remaining=hours_remaining,
                description=definition["description"],
            )
        )
    return deadlines


def next_deadline(incident: SecurityIncident, now: datetime | None = None) -> Deadline | None:
    candidates = [
        d for d in compute_deadlines(incident, now) if d.due_at is not None and d.state != "closed"
    ]
    if not candidates:
        return None
    return min(candidates, key=lambda d: d.due_at or datetime.max.replace(tzinfo=UTC))


def build_report_content(
    db: Session, incident: SecurityIncident, report_type: ReportType, version: int
) -> dict[str, Any]:
    product_links = db.execute(
        select(IncidentProduct).where(IncidentProduct.incident_id == incident.id)
    ).scalars().all()
    products = []
    for link in product_links:
        product = db.get(Product, link.product_id)
        if product is not None:
            products.append(
                {
                    "id": str(product.id),
                    "name": product.name,
                    "version": product.version,
                    "manufacturer": product.manufacturer,
                    "affected_versions": link.affected_versions,
                    "category": product.category,
                }
            )
    vulnerability_payload = None
    if incident.vulnerability_id:
        vulnerability = db.get(Vulnerability, incident.vulnerability_id)
        if vulnerability is not None:
            vulnerability_payload = {
                "canonical_id": vulnerability.canonical_id,
                "cve_id": vulnerability.cve_id,
                "summary": vulnerability.summary,
                "severity": vulnerability.severity.value,
                "cvss_score": vulnerability.cvss_score,
                "cvss_vector": vulnerability.cvss_vector,
                "known_exploited": vulnerability.is_known_exploited,
                "epss_score": vulnerability.epss_score,
                "published_at": vulnerability.published_at.isoformat()
                if vulnerability.published_at
                else None,
                "references": vulnerability.references[:10],
            }
    timeline = db.execute(
        select(IncidentTimeline)
        .where(IncidentTimeline.incident_id == incident.id)
        .order_by(IncidentTimeline.occurred_at)
    ).scalars().all()
    evidence_items = db.execute(
        select(Evidence)
        .where(
            Evidence.organisation_id == incident.organisation_id,
            Evidence.related_incident_id == incident.id,
        )
        .order_by(Evidence.collected_at)
    ).scalars().all()

    deadlines = [deadline.as_dict() for deadline in compute_deadlines(incident)]
    return {
        "document_type": f"CRA Article 14 {STAGE_DEFINITIONS[report_type]['label']}",
        "report_type": report_type.value,
        "version": version,
        "generated_at": datetime.now(UTC).isoformat(),
        "generated_by": "CRA Compass",
        "disclaimer": REPORTABILITY_DISCLAIMER,
        "incident": {
            "reference": incident.reference,
            "title": incident.title,
            "description": incident.description,
            "incident_type": incident.incident_type.value,
            "severity": incident.severity.value,
            "status": incident.status.value,
            "detected_at": incident.detected_at.isoformat() if incident.detected_at else None,
            "awareness_at": incident.awareness_at.isoformat() if incident.awareness_at else None,
            "actively_exploited": incident.actively_exploited,
            "reportable": incident.reportable,
            "reportability_rationale": incident.reportability_rationale,
            "corrective_measures": incident.corrective_measures,
            "corrective_measure_available_at": incident.corrective_measure_available_at.isoformat()
            if incident.corrective_measure_available_at
            else None,
        },
        "products": products,
        "vulnerability": vulnerability_payload,
        "timeline": [
            {
                "occurred_at": entry.occurred_at.isoformat(),
                "event_type": entry.event_type,
                "title": entry.title,
                "description": entry.description,
            }
            for entry in timeline
        ],
        "evidence": [
            {
                "id": str(item.id),
                "type": item.evidence_type.value,
                "title": item.title,
                "source": item.source,
                "collected_at": item.collected_at.isoformat(),
                "sha256": item.sha256,
                "verification_status": item.verification_status.value,
            }
            for item in evidence_items
        ],
        "deadlines": deadlines,
        "manufacturer_responsibility": (
            "The manufacturer is responsible for determining reportability and for submitting the "
            "report to the CSIRT designated as coordinator and to ENISA through the single reporting "
            "platform. CRA Compass has not transmitted this document to any authority."
        ),
    }


def _paragraph(text: str, style: Any) -> Any:
    from reportlab.platypus import Paragraph

    return Paragraph(escape(text).replace("\n", "<br/>"), style)


def render_report_pdf(content: dict[str, Any]) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        PageBreak,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=content.get("document_type", "CRA Article 14 report"),
        author="CRA Compass",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CRATitle", parent=styles["Title"], fontSize=18, spaceAfter=6, textColor=colors.HexColor("#0f172a")
    )
    h2 = ParagraphStyle(
        "CRAH2", parent=styles["Heading2"], fontSize=12, spaceBefore=10, spaceAfter=4,
        textColor=colors.HexColor("#1e3a8a"),
    )
    body = ParagraphStyle("CRABody", parent=styles["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("CRASmall", parent=styles["BodyText"], fontSize=8, leading=10, textColor=colors.grey)

    story: list[Any] = []
    story.append(_paragraph("CRA Compass - reporting preparation", small))
    story.append(_paragraph(content.get("document_type", "CRA report"), title_style))
    story.append(
        _paragraph(
            f"Report version {content.get('version')} | Generated {content.get('generated_at')}",
            small,
        )
    )
    story.append(Spacer(1, 6))

    disclaimer_table = Table(
        [[_paragraph(content.get("disclaimer", ""), body)]],
        colWidths=[174 * mm],
    )
    disclaimer_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fef3c7")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#d97706")),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(disclaimer_table)
    story.append(Spacer(1, 10))

    incident = content.get("incident", {})
    story.append(_paragraph("1. Incident summary", h2))
    rows = [
        ["Reference", incident.get("reference", "")],
        ["Title", incident.get("title", "")],
        ["Type", incident.get("incident_type", "")],
        ["Severity", incident.get("severity", "")],
        ["Status", incident.get("status", "")],
        ["Detected at", incident.get("detected_at") or "not recorded"],
        ["Moment of awareness", incident.get("awareness_at") or "not recorded"],
        ["Actively exploited", str(incident.get("actively_exploited"))],
        ["Assessed reportable", str(incident.get("reportable"))],
    ]
    table = Table(
        [[_paragraph(str(a), body), _paragraph(str(b), body)] for a, b in rows],
        colWidths=[45 * mm, 129 * mm],
    )
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(table)
    story.append(_paragraph(incident.get("description", ""), body))
    story.append(_paragraph("Reportability rationale: " + (incident.get("reportability_rationale") or "not recorded"), body))

    story.append(_paragraph("2. Affected products", h2))
    products = content.get("products", [])
    if not products:
        story.append(_paragraph("No products linked to this incident.", body))
    for product in products:
        story.append(
            _paragraph(
                f"{product.get('name')} {product.get('version')} - manufacturer: "
                f"{product.get('manufacturer') or 'not recorded'}; affected versions: "
                f"{product.get('affected_versions') or 'not specified'}",
                body,
            )
        )

    vulnerability = content.get("vulnerability")
    story.append(_paragraph("3. Vulnerability information", h2))
    if vulnerability:
        for key in ("canonical_id", "cve_id", "severity", "cvss_score", "cvss_vector", "epss_score", "known_exploited"):
            story.append(_paragraph(f"{key}: {vulnerability.get(key)}", body))
        story.append(_paragraph(vulnerability.get("summary") or "", body))
    else:
        story.append(_paragraph("No vulnerability linked to this incident.", body))

    story.append(_paragraph("4. Timeline", h2))
    timeline = content.get("timeline", [])
    if not timeline:
        story.append(_paragraph("No timeline entries recorded.", body))
    for entry in timeline:
        story.append(
            _paragraph(
                f"{entry.get('occurred_at')} - {entry.get('event_type')}: {entry.get('title')}"
                + (f" ({entry.get('description')})" if entry.get("description") else ""),
                body,
            )
        )

    story.append(_paragraph("5. Corrective and mitigating measures", h2))
    story.append(_paragraph(incident.get("corrective_measures") or "Not recorded.", body))

    story.append(_paragraph("6. Reporting deadlines (Article 14)", h2))
    deadline_rows = [
        [
            _paragraph(d.get("label", ""), body),
            _paragraph(d.get("due_at") or "not determinable", body),
            _paragraph(d.get("state", ""), body),
            _paragraph(d.get("basis", ""), body),
        ]
        for d in content.get("deadlines", [])
    ]
    if deadline_rows:
        deadline_table = Table(
            [[_paragraph("Stage", body), _paragraph("Due", body), _paragraph("State", body), _paragraph("Basis", body)]]
            + deadline_rows,
            colWidths=[30 * mm, 42 * mm, 22 * mm, 80 * mm],
        )
        deadline_table.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(deadline_table)

    story.append(PageBreak())
    story.append(_paragraph("7. Supporting evidence", h2))
    evidence = content.get("evidence", [])
    if not evidence:
        story.append(_paragraph("No evidence attached to this incident.", body))
    for item in evidence:
        story.append(
            _paragraph(
                f"[{item.get('type')}] {item.get('title')} - source {item.get('source')}, "
                f"collected {item.get('collected_at')}, SHA-256 {item.get('sha256')} "
                f"({item.get('verification_status')})",
                body,
            )
        )

    story.append(_paragraph("8. Manufacturer responsibility", h2))
    story.append(_paragraph(content.get("manufacturer_responsibility", ""), body))
    story.append(Spacer(1, 8))
    story.append(
        _paragraph(
            "Generated by CRA Compass. This document supports, but does not replace, the "
            "manufacturer's own regulatory assessment and submission.",
            small,
        )
    )

    document.build(story)
    return buffer.getvalue()


def export_report_json(content: dict[str, Any]) -> bytes:
    return json.dumps(content, indent=2, default=str).encode("utf-8")


def create_report_draft(
    db: Session,
    *,
    incident: SecurityIncident,
    report_type: ReportType,
    actor_id: uuid.UUID | None,
    due_at: datetime | None = None,
) -> RegulatoryReport:
    previous = db.execute(
        select(RegulatoryReport)
        .where(
            RegulatoryReport.incident_id == incident.id,
            RegulatoryReport.report_type == report_type,
        )
        .order_by(RegulatoryReport.version.desc())
    ).scalars().first()
    version = (previous.version + 1) if previous else 1
    content = build_report_content(db, incident, report_type, version)
    if due_at is None:
        for deadline in compute_deadlines(incident):
            if deadline.stage == report_type.value:
                due_at = deadline.due_at
                break
    report = RegulatoryReport(
        organisation_id=incident.organisation_id,
        incident_id=incident.id,
        report_type=report_type,
        version=version,
        content=content,
        due_at=due_at,
        prepared_by_id=actor_id,
    )
    db.add(report)
    db.flush()
    if previous is not None:
        previous.superseded_by_id = report.id
        previous.status = previous.status.__class__("superseded") if previous.status else None
    return report


def validate_report_transition(current: str, target: str) -> None:
    allowed = {
        "draft": {"in_review", "approved", "draft"},
        "in_review": {"approved", "draft", "in_review"},
        "approved": {"submitted", "approved"},
        "submitted": {"submitted"},
        "superseded": {"superseded"},
    }
    if target not in allowed.get(current, set()):
        raise ValidationAppError(f"Cannot move a report from '{current}' to '{target}'")
