"""FastAPI endpoints for event ingestion and incident triage."""

from __future__ import annotations

import hmac
import os
from datetime import datetime, timezone
from ipaddress import ip_address

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import AwareDatetime, BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.database import Base, engine, get_db
from src.engine import WINDOW, EngineAlert, run_detection_engine
from src.log_parser import AuthEvent
from src.models import AlertRecord, EventRecord, IncidentRecord

INCIDENT_STATUSES = {"NEW", "INVESTIGATING", "ESCALATED", "RESOLVED"}


def require_api_key(x_api_key: str = Header(default="")) -> None:
    """Fail closed: without a configured key, no request is accepted."""
    expected = os.getenv("SENTINEL_API_KEY", "")
    if not expected:
        raise HTTPException(503, "SENTINEL_API_KEY is not configured on the server")
    if not hmac.compare_digest(x_api_key.encode(), expected.encode()):
        raise HTTPException(401, "missing or invalid X-API-Key header")


app = FastAPI(
    title="Sentinel SOC Lite API",
    version="2.0.0",
    description="Defensive authentication telemetry and triage API",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Content-Type", "X-API-Key"],
)
Base.metadata.create_all(bind=engine)
api = APIRouter(prefix="/api/v1", dependencies=[Depends(require_api_key)])


class EventInput(BaseModel):
    timestamp: AwareDatetime
    username: str = Field(min_length=1, max_length=128)
    source_ip: str = Field(min_length=3, max_length=45)
    status: str

    @field_validator("status")
    @classmethod
    def known_status(cls, value: str) -> str:
        if value.upper() not in {"SUCCESS", "FAILED"}:
            raise ValueError("status must be SUCCESS or FAILED")
        return value.upper()

    @field_validator("source_ip")
    @classmethod
    def valid_ip(cls, value: str) -> str:
        return str(ip_address(value))


class IngestRequest(BaseModel):
    events: list[EventInput] = Field(min_length=1, max_length=5000)


class StatusInput(BaseModel):
    status: str


def _utc(value: datetime) -> datetime:
    """SQLite drops the offset; every stored timestamp is UTC."""
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _already_reported(db: Session, alert: EngineAlert) -> bool:
    """True when the same rule and target already raised an alert for this burst of activity."""
    first, last = datetime.fromisoformat(alert.first_seen), datetime.fromisoformat(alert.last_seen)
    rows = db.scalars(
        select(AlertRecord).where(AlertRecord.rule_id == alert.rule_id, AlertRecord.source_ip == alert.source_ip)
    )
    for row in rows:
        # Distributed attacks share the source label "multiple", so compare the target account too.
        if alert.source_ip == "multiple" and list(alert.usernames) != row.usernames:
            continue
        if datetime.fromisoformat(row.first_seen) - WINDOW <= last and first <= datetime.fromisoformat(row.last_seen) + WINDOW:
            return True
    return False


@app.get("/health")
def health():
    return {"status": "ok", "service": "sentinel-soc-lite"}


@api.get("/summary")
def summary(db: Session = Depends(get_db)):
    def count(model, *where):
        return db.scalar(select(func.count()).select_from(model).where(*where)) or 0

    return {
        "events": count(EventRecord),
        "alerts": count(AlertRecord),
        "incidents_open": count(IncidentRecord, IncidentRecord.status != "RESOLVED"),
    }


@api.post("/events/ingest")
def ingest(payload: IngestRequest, db: Session = Depends(get_db)):
    for item in payload.events:
        db.add(EventRecord(timestamp=_utc(item.timestamp), username=item.username, source_ip=item.source_ip, status=item.status))
    db.flush()

    # Re-read stored events around this batch, so an attack split over several requests is still seen.
    times = [_utc(item.timestamp) for item in payload.events]
    stored = db.scalars(
        select(EventRecord).where(EventRecord.timestamp >= min(times) - WINDOW, EventRecord.timestamp <= max(times) + WINDOW)
    )
    created = []
    for a in run_detection_engine(AuthEvent(_utc(e.timestamp), e.username, e.source_ip, e.status) for e in stored):
        if _already_reported(db, a):
            continue
        db.add(AlertRecord(
            id=a.alert_id, rule_id=a.rule_id, title=a.title, severity=a.severity, source_ip=a.source_ip,
            usernames=list(a.usernames), attempts=a.attempts, first_seen=a.first_seen, last_seen=a.last_seen,
            evidence=list(a.evidence), mitre_technique=a.mitre_technique, recommendation=a.recommendation, risk_score=a.risk_score,
        ))
        db.add(IncidentRecord(
            id="INC-" + a.alert_id[4:], title=a.title, severity=a.severity, risk_score=a.risk_score,
            source_ip=a.source_ip, alert_ids=[a.alert_id], first_seen=a.first_seen, last_seen=a.last_seen,
        ))
        db.flush()
        created.append(a.alert_id)
    db.commit()
    return {"ingested": len(payload.events), "alerts_created": len(created), "alert_ids": created}


@api.get("/alerts")
def alerts(limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    fields = ("id", "rule_id", "title", "severity", "source_ip", "usernames", "attempts", "first_seen",
              "last_seen", "evidence", "mitre_technique", "recommendation", "risk_score")
    rows = db.scalars(select(AlertRecord).order_by(AlertRecord.created_at.desc()).limit(limit))
    return [{name: getattr(row, name) for name in fields} for row in rows]


@api.get("/incidents")
def incidents(limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    fields = ("id", "title", "severity", "risk_score", "source_ip", "alert_ids", "status", "first_seen", "last_seen")
    rows = db.scalars(select(IncidentRecord).order_by(IncidentRecord.first_seen.desc()).limit(limit))
    return [{name: getattr(row, name) for name in fields} for row in rows]


@api.patch("/incidents/{incident_id}")
def update_incident(incident_id: str, payload: StatusInput, db: Session = Depends(get_db)):
    if payload.status not in INCIDENT_STATUSES:
        raise HTTPException(422, "unsupported status")
    row = db.get(IncidentRecord, incident_id)
    if row is None:
        raise HTTPException(404, "incident not found")
    row.status = payload.status
    db.commit()
    return {"id": row.id, "status": row.status}


app.include_router(api)
