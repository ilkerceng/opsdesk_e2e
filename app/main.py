"""OpsDesk HTTP API (read-only).

Run from the project root:

    python -m uvicorn app.main:app --reload --port 8000
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi import Path as PathParam
from sqlalchemy.orm import Session

from app import __version__
from app.database import create_db_engine, create_session_factory, init_db, resolve_db_path
from app.schemas import INCIDENT_ID_PATTERN, HealthOut, IncidentLogOut, IncidentOut, Severity, Status
from app.seed import seed_if_empty
from app.services import incidents as incident_service

router = APIRouter()


def get_session(request: Request) -> Iterator[Session]:
    with request.app.state.session_factory() as session:
        yield session


SessionDep = Annotated[Session, Depends(get_session)]
IncidentId = Annotated[str, PathParam(pattern=INCIDENT_ID_PATTERN, examples=["OPS-201"])]


@router.get("/health", response_model=HealthOut)
def health(session: SessionDep) -> HealthOut:
    return HealthOut(status="ok", incidents=incident_service.count_incidents(session))


@router.get("/incidents", response_model=list[IncidentOut])
def list_incidents(
    session: SessionDep,
    severity: Annotated[
        Severity | None,
        Query(description="Filter by severity: critical, high, medium or low."),
    ] = None,
    status: Annotated[Status | None, Query(description="Filter by status.")] = None,
):
    return incident_service.list_incidents(session, severity=severity, status=status)


@router.get("/incidents/{incident_id}", response_model=IncidentOut)
def get_incident(incident_id: IncidentId, session: SessionDep):
    incident = incident_service.get_incident(session, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return incident


@router.get("/incidents/{incident_id}/logs", response_model=list[IncidentLogOut])
def get_incident_logs(incident_id: IncidentId, session: SessionDep):
    if incident_service.get_incident(session, incident_id) is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return incident_service.list_incident_logs(session, incident_id)


def create_app(db_path: str | Path | None = None) -> FastAPI:
    """Build the application. The database is created and seeded on startup if empty."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = create_db_engine(resolve_db_path(db_path))
        init_db(engine)
        session_factory = create_session_factory(engine)
        with session_factory() as session:
            seed_if_empty(session)
        app.state.engine = engine
        app.state.session_factory = session_factory
        try:
            yield
        finally:
            engine.dispose()

    application = FastAPI(
        title="OpsDesk",
        version=__version__,
        description="Synthetic airport operations incident desk (training application, read-only).",
        lifespan=lifespan,
    )
    application.include_router(router)
    return application


app = create_app()
