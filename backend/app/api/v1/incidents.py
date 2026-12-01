"""Article 14 incident management and regulatory report endpoints."""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal, overload

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import (
    OrgContext,
    PageParams,
    Permission,
    page_params,
    paginate,
    require_permission,
)
from app.api.v1.common import get_incident, get_product, get_vulnerability
from app.core.errors import NotFoundError, ValidationAppError
from app.db.session import get_db
from app.models.compliance import (
    IncidentProduct,
    IncidentTimeline,
    RegulatoryReport,
    SecurityIncident,
)
from app.models.enums import (
    IncidentStatus,
    IncidentType,
    NotificationType,
    ReportStatus,
    ReportType,
    Severity,
)
from app.schemas.api import (
    IncidentCreate,
    IncidentDetail,
    IncidentOut,
    IncidentUpdate,
    Page,
    ReportCreate,
    ReportOut,
    ReportSubmit,
    ReportTransition,
    TimelineCreate,
    TimelineOut,
)
from app.services.audit import notify, record_audit
from app.services.incidents import (
    REPORTABILITY_DISCLAIMER,
    build_report_content,
    compute_deadlines,
    create_report_draft,
    export_report_json,
    render_report_pdf,
    validate_report_transition,
)

router = APIRouter(tags=["incidents"])


def _next_reference(db: Session, organisation_id: uuid.UUID) -> str:
    count = db.execute(
        select(func.count())
        .select_from(SecurityIncident)
        .where(SecurityIncident.organisation_id == organisation_id)
    ).scalar_one()
    return f"INC-{datetime.now(UTC).year}-{count + 1:04d}"


@overload
def _incident_out(db: Session, incident: SecurityIncident, detail: Literal[False] = False) -> IncidentOut: ...


@overload
def _incident_out(db: Session, incident: SecurityIncident, detail: Literal[True]) -> IncidentDetail: ...


def _incident_out(db: Session, incident: SecurityIncident, detail: bool = False) -> IncidentOut | IncidentDetail:
    products = db.execute(
        select(IncidentProduct).where(IncidentProduct.incident_id == incident.id)
    ).scalars().all()
    reports = db.execute(
        select(RegulatoryReport)
        .where(RegulatoryReport.incident_id == incident.id)
        .order_by(RegulatoryReport.created_at.desc())
    ).scalars().all()
    payload = {
        **IncidentOut.model_validate(incident).model_dump(),
        "products": [
            {"id": link.id, "product_id": link.product_id, "affected_versions": link.affected_versions}
            for link in products
        ],
        "deadlines": [deadline.as_dict() for deadline in compute_deadlines(incident)],
        "report_count": len(reports),
    }
    if not detail:
        return IncidentOut(**payload)
    timeline = db.execute(
        select(IncidentTimeline)
        .where(IncidentTimeline.incident_id == incident.id)
        .order_by(IncidentTimeline.occurred_at)
    ).scalars().all()
    return IncidentDetail(
        **payload,
        timeline=[TimelineOut.model_validate(entry) for entry in timeline],
        reports=[ReportOut.model_validate(report) for report in reports],
    )


@router.get("/incidents", response_model=Page[IncidentOut])
def list_incidents(
    context: Annotated[OrgContext, Depends(require_permission(Permission.INCIDENT_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    status_filter: Annotated[IncidentStatus | None, Query(alias="status")] = None,
    incident_type: IncidentType | None = None,
    reportable: bool | None = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
) -> Page[IncidentOut]:
    query = select(SecurityIncident).where(
        SecurityIncident.organisation_id == context.organisation_id
    )
    if status_filter is not None:
        query = query.where(SecurityIncident.status == status_filter)
    if incident_type is not None:
        query = query.where(SecurityIncident.incident_type == incident_type)
    if reportable is not None:
        query = query.where(SecurityIncident.reportable == reportable)
    if q:
        pattern = f"%{q.strip().lower()}%"
        query = query.where(
            func.lower(SecurityIncident.title).like(pattern)
            | func.lower(SecurityIncident.reference).like(pattern)
        )
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = db.execute(
        query.order_by(SecurityIncident.created_at.desc())
        .offset(params.offset)
        .limit(params.page_size)
    ).scalars().all()
    items = [_incident_out(db, row) for row in rows]
    return Page[IncidentOut](**paginate(items, total, params))


@router.post("/incidents", response_model=IncidentDetail, status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.INCIDENT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> IncidentDetail:
    if payload.vulnerability_id is not None:
        get_vulnerability(db, payload.vulnerability_id)
    for product_id in payload.product_ids:
        get_product(db, context.organisation_id, product_id)
    if payload.incident_type is IncidentType.ACTIVELY_EXPLOITED and not payload.actively_exploited:
        raise ValidationAppError(
            "An actively exploited vulnerability incident must be marked as actively exploited"
        )
    if payload.reportable and payload.awareness_at is None:
        raise ValidationAppError(
            "A reportable incident requires the moment of awareness so that deadlines can be computed"
        )

    incident = SecurityIncident(
        organisation_id=context.organisation_id,
        reference=_next_reference(db, context.organisation_id),
        title=payload.title,
        description=payload.description,
        incident_type=payload.incident_type,
        severity=payload.severity,
        status=IncidentStatus.OPEN,
        vulnerability_id=payload.vulnerability_id,
        detected_at=payload.detected_at or datetime.now(UTC),
        awareness_at=payload.awareness_at,
        actively_exploited=payload.actively_exploited,
        reportable=payload.reportable,
        reportability_rationale=payload.reportability_rationale,
        corrective_measures=payload.corrective_measures,
        corrective_measure_available_at=payload.corrective_measure_available_at,
        created_by_id=context.user.id,
    )
    db.add(incident)
    db.flush()
    for product_id in payload.product_ids:
        db.add(IncidentProduct(incident_id=incident.id, product_id=product_id))
    db.add(
        IncidentTimeline(
            incident_id=incident.id,
            event_type="created",
            title="Incident record created",
            description=f"Created by {context.user.full_name}",
            occurred_at=datetime.now(UTC),
            created_by_id=context.user.id,
        )
    )
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="incident.created",
        entity_type="incident",
        entity_id=incident.id,
        changes={"reference": incident.reference, "reportable": incident.reportable},
    )
    if incident.reportable:
        notify(
            db,
            organisation_id=context.organisation_id,
            notification_type=NotificationType.INCIDENT_DEADLINE,
            severity=Severity.CRITICAL,
            title=f"Reportable incident {incident.reference} opened",
            message=(
                "Article 14 deadlines are now tracked for this incident. The manufacturer remains "
                "responsible for determining reportability and submitting reports."
            ),
            link=f"/incidents/{incident.id}",
        )
    db.commit()
    return _incident_out(db, incident, detail=True)


@router.get("/incidents/{incident_id}", response_model=IncidentDetail)
def get_incident_detail(
    incident_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.INCIDENT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> IncidentDetail:
    incident = get_incident(db, context.organisation_id, incident_id)
    return _incident_out(db, incident, detail=True)


@router.patch("/incidents/{incident_id}", response_model=IncidentDetail)
def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.INCIDENT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> IncidentDetail:
    incident = get_incident(db, context.organisation_id, incident_id)
    changes = payload.model_dump(exclude_unset=True)
    for key, value in changes.items():
        if value is not None:
            setattr(incident, key, value)
    if changes.get("status") is IncidentStatus.CLOSED:
        incident.closed_at = datetime.now(UTC)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="incident.updated",
        entity_type="incident",
        entity_id=incident.id,
        changes={key: str(value)[:200] for key, value in changes.items()},
    )
    db.commit()
    return _incident_out(db, incident, detail=True)


@router.post("/incidents/{incident_id}/timeline", response_model=TimelineOut, status_code=status.HTTP_201_CREATED)
def add_timeline_entry(
    incident_id: uuid.UUID,
    payload: TimelineCreate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.INCIDENT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> TimelineOut:
    incident = get_incident(db, context.organisation_id, incident_id)
    entry = IncidentTimeline(
        incident_id=incident.id,
        event_type=payload.event_type,
        title=payload.title,
        description=payload.description,
        occurred_at=payload.occurred_at,
        evidence_id=payload.evidence_id,
        created_by_id=context.user.id,
    )
    db.add(entry)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="incident.timeline_entry_added",
        entity_type="incident",
        entity_id=incident.id,
        changes={"title": payload.title, "event_type": payload.event_type},
    )
    db.commit()
    return TimelineOut.model_validate(entry)


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------
@router.get("/reports", response_model=Page[ReportOut])
def list_reports(
    context: Annotated[OrgContext, Depends(require_permission(Permission.INCIDENT_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    incident_id: uuid.UUID | None = None,
    status_filter: Annotated[ReportStatus | None, Query(alias="status")] = None,
    report_type: ReportType | None = None,
) -> Page[ReportOut]:
    query = select(RegulatoryReport).where(
        RegulatoryReport.organisation_id == context.organisation_id
    )
    if incident_id:
        get_incident(db, context.organisation_id, incident_id)
        query = query.where(RegulatoryReport.incident_id == incident_id)
    if status_filter is not None:
        query = query.where(RegulatoryReport.status == status_filter)
    if report_type is not None:
        query = query.where(RegulatoryReport.report_type == report_type)
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = db.execute(
        query.order_by(RegulatoryReport.created_at.desc())
        .offset(params.offset)
        .limit(params.page_size)
    ).scalars().all()
    return Page[ReportOut](
        **paginate([ReportOut.model_validate(row) for row in rows], total, params)
    )


@router.post("/incidents/{incident_id}/reports", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
def create_report(
    incident_id: uuid.UUID,
    payload: ReportCreate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.INCIDENT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> ReportOut:
    incident = get_incident(db, context.organisation_id, incident_id)
    report = create_report_draft(
        db,
        incident=incident,
        report_type=payload.report_type,
        actor_id=context.user.id,
        due_at=payload.due_at,
    )
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="report.draft_created",
        entity_type="report",
        entity_id=report.id,
        changes={
            "report_type": payload.report_type.value,
            "version": report.version,
            "due_at": report.due_at.isoformat() if report.due_at else None,
        },
    )
    db.commit()
    return ReportOut.model_validate(report)


@router.get("/reports/{report_id}", response_model=ReportOut)
def get_report(
    report_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.INCIDENT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> ReportOut:
    report = db.execute(
        select(RegulatoryReport).where(
            RegulatoryReport.id == report_id,
            RegulatoryReport.organisation_id == context.organisation_id,
        )
    ).scalar_one_or_none()
    if report is None:
        raise NotFoundError("Report not found")
    return ReportOut.model_validate(report)


@router.post("/reports/{report_id}/transition", response_model=ReportOut)
def transition_report(
    report_id: uuid.UUID,
    payload: ReportTransition,
    context: Annotated[OrgContext, Depends(require_permission(Permission.INCIDENT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> ReportOut:
    report = db.execute(
        select(RegulatoryReport).where(
            RegulatoryReport.id == report_id,
            RegulatoryReport.organisation_id == context.organisation_id,
        )
    ).scalar_one_or_none()
    if report is None:
        raise NotFoundError("Report not found")
    validate_report_transition(report.status.value, payload.status.value)
    if payload.status is ReportStatus.APPROVED and not context.can(Permission.REPORT_APPROVE):
        raise ValidationAppError("Only a compliance officer or organisation admin can approve reports")
    if payload.status is ReportStatus.APPROVED:
        incident = get_incident(db, context.organisation_id, report.incident_id)
        content = build_report_content(db, incident, report.report_type, report.version)
        report.content = content
        report.sha256 = hashlib.sha256(export_report_json(content)).hexdigest()
        report.approved_by_id = context.user.id
        report.approved_at = datetime.now(UTC)
    report.status = payload.status
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="report.status_changed",
        entity_type="report",
        entity_id=report.id,
        changes={"status": payload.status.value, "comment": payload.comment},
    )
    db.commit()
    return ReportOut.model_validate(report)


@router.post("/reports/{report_id}/submit", response_model=ReportOut)
def submit_report(
    report_id: uuid.UUID,
    payload: ReportSubmit,
    context: Annotated[OrgContext, Depends(require_permission(Permission.REPORT_APPROVE))],
    db: Annotated[Session, Depends(get_db)],
) -> ReportOut:
    report = db.execute(
        select(RegulatoryReport).where(
            RegulatoryReport.id == report_id,
            RegulatoryReport.organisation_id == context.organisation_id,
        )
    ).scalar_one_or_none()
    if report is None:
        raise NotFoundError("Report not found")
    if report.status is not ReportStatus.APPROVED:
        raise ValidationAppError("Only an approved report can be recorded as submitted")
    report.status = ReportStatus.SUBMITTED
    report.submitted_at = payload.submitted_at or datetime.now(UTC)
    report.submission_reference = payload.submission_reference
    report.submission_channel = payload.submission_channel
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="report.submission_recorded",
        entity_type="report",
        entity_id=report.id,
        changes={
            "submission_reference": payload.submission_reference,
            "submission_channel": payload.submission_channel,
        },
    )
    db.commit()
    return ReportOut.model_validate(report)


@router.post("/reports/{report_id}/export")
def export_report(
    report_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.INCIDENT_READ))],
    db: Annotated[Session, Depends(get_db)],
    export_format: Annotated[str, Query(pattern="^(pdf|json)$", alias="format")] = "pdf",
) -> Response:
    report = db.execute(
        select(RegulatoryReport).where(
            RegulatoryReport.id == report_id,
            RegulatoryReport.organisation_id == context.organisation_id,
        )
    ).scalar_one_or_none()
    if report is None:
        raise NotFoundError("Report not found")
    incident = get_incident(db, context.organisation_id, report.incident_id)
    content = build_report_content(db, incident, report.report_type, report.version)
    safe_reference = re.sub(r"[^A-Za-z0-9._-]+", "_", incident.reference)
    filename = f"{safe_reference}-{report.report_type.value}-v{report.version}.{export_format}"
    if export_format == "json":
        body = export_report_json(content)
        media_type = "application/json"
    else:
        body = render_report_pdf(content)
        media_type = "application/pdf"
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="report.exported",
        entity_type="report",
        entity_id=report.id,
        changes={"format": export_format},
    )
    db.commit()
    return Response(
        content=body,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Report-Disclaimer": REPORTABILITY_DISCLAIMER[:200],
        },
    )
