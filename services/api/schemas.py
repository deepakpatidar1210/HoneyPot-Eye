"""Pydantic v2 request/event schemas for API validation."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

SourceType = Literal["live_sensor", "lab_simulation"]
ServiceType = Literal["ssh", "http", "ftp", "smb", "mysql", "redis"]
SeverityType = Literal["low", "medium", "high", "critical"]
CaseStatus = Literal["open", "investigating", "mitigated", "closed"]


class IngestEventSchema(BaseModel):
    """Unified schema accepted on POST /api/ingest from sensors or the Lab Portal."""

    service: ServiceType
    action: str = Field(min_length=1, max_length=64)
    src_ip: str = Field(min_length=1, max_length=64)
    src_port: int = 0
    dst_port: int = 0
    session_id: str = Field(default="", max_length=128)
    sensor_id: str = Field(default="sensor-01", max_length=64)
    source: SourceType = "live_sensor"
    username: str = Field(default="", max_length=128)
    password: str = Field(default="", max_length=128)
    payload: str = Field(default="", max_length=4096)
    tool_signature: str = Field(default="", max_length=64)
    metadata: dict[str, Any] = Field(default_factory=dict)
    timestamp: str | None = None


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=128)
    password: str = Field(min_length=1, max_length=128)


class CreateCaseRequest(BaseModel):
    title: str = Field(min_length=3, max_length=160)
    src_ip: str = Field(min_length=1, max_length=64)
    severity: SeverityType = "high"
    source: SourceType = "live_sensor"
    summary: str = Field(default="", max_length=1000)


class UpdateCaseRequest(BaseModel):
    status: CaseStatus | None = None
    severity: SeverityType | None = None
    note: str | None = Field(default=None, max_length=1000)
