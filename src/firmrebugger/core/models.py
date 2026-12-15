import time
from typing import Any

from sqlalchemy import JSON, Column, UniqueConstraint
from sqlmodel import Field, SQLModel


class Job(SQLModel, table=True):
    __tablename__ = "jobs"

    id: str = Field(primary_key=True)
    mode: str = Field(index=True)
    benchmark: str
    binary: str
    fuzzer: str
    run_name: str = Field(index=True)
    duration: int
    runs: int
    cores: int | None = None
    queue_pos: int | None = Field(default=None, index=True)
    auto_triage: bool = True
    memory_limit: int | None = None
    stop_requested: bool = False
    manually_stopped: bool = False
    created_at: float = Field(default_factory=time.time)
    started_at: float | None = None
    ended_at: float | None = None
    progress: float | None = None
    source: str = Field(default="native", index=True)
    source_path: str | None = None
    source_mtime: float | None = None
    legacy: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))


class Run(SQLModel, table=True):
    __tablename__ = "runs"
    __table_args__ = (UniqueConstraint("job_id", "run_number", "attempt"),)

    id: str = Field(primary_key=True)
    job_id: str = Field(foreign_key="jobs.id", index=True, ondelete="CASCADE")
    run_number: int
    attempt: int = 1
    state: str = Field(default="queued", index=True)
    cores: list[int] = Field(default_factory=list, sa_column=Column(JSON))
    container_name: str | None = None
    container_id: str | None = None
    created_at: float = Field(default_factory=time.time)
    started_at: float | None = None
    ended_at: float | None = None
    exit_code: int | None = None
    oom_killed: bool = False
    fail_reason: str | None = None
    stop_reason: str | None = None


class Event(SQLModel, table=True):
    __tablename__ = "events"

    id: int | None = Field(default=None, primary_key=True)
    ts: float = Field(default_factory=time.time, index=True)
    kind: str = Field(index=True)
    job_id: str | None = Field(default=None, index=True)
    run_id: str | None = None
    message: str = ""
    data: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))


class HostSample(SQLModel, table=True):
    __tablename__ = "host_samples"

    ts: float = Field(default_factory=time.time, primary_key=True)
    cpu_percent: float
    mem_used: int
    mem_total: int
    disk_free: int
    disk_total: int
    inodes_free: int
    inodes_total: int
