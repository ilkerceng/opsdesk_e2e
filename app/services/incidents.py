"""Incident queries.

OPS-201 requirement: filtering must happen in the database query, not in
Python after loading every row.
"""

from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Incident, IncidentLog
from app.schemas import Severity, Status


def list_incidents(
    session: Session,
    severity: Severity | None = None,
    status: Status | None = None,
) -> Sequence[Incident]:
    """Return incidents ordered by id, optionally filtered by severity and/or status."""
    stmt = select(Incident).order_by(Incident.id)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if status:
        stmt = stmt.where(Incident.status == status)
    return session.scalars(stmt).all()


def get_incident(session: Session, incident_id: str) -> Incident | None:
    return session.get(Incident, incident_id)


def list_incident_logs(session: Session, incident_id: str) -> Sequence[IncidentLog]:
    stmt = (
        select(IncidentLog)
        .where(IncidentLog.incident_id == incident_id)
        .order_by(IncidentLog.timestamp, IncidentLog.id)
    )
    return session.scalars(stmt).all()


def count_incidents(session: Session) -> int:
    return session.scalar(select(func.count()).select_from(Incident)) or 0
