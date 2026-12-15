from functools import cache
from pathlib import Path

from pydantic import AliasChoices, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from firmrebugger.base_dir import resolve_base_dir


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="FRB_", extra="ignore")

    base_dir: Path = Field(
        validation_alias=AliasChoices("FIRMREBUGGER_BASE_DIR", "FRB_BASE_DIR")
    )
    data_dir: Path | None = None
    db_path: Path | None = None
    log_dir: Path | None = None
    reserved_cores: int = 2
    grace_period: int = 30
    min_free_disk_percent: float = 5.0
    min_free_inodes_percent: float = 5.0
    triage_min_cores: int = 10
    triage_max_cores: int | None = None
    auto_archive: bool = True
    archive_workers: int = 2
    extract_ahead: int = 4
    preflight_interval: float = 10.0
    tick_interval: float = 2.0
    stop_timeout: float = 15.0
    docker_timeout: int = 600
    docker_transient_retries: int = 5
    host_sample_interval: float = 30.0
    host_sample_retention_days: float = 7.0
    ulimit_nofile_soft: int = 524288
    ulimit_nofile_hard: int | None = None
    ulimit_core_soft: int = 0
    ulimit_core_hard: int | None = None

    @model_validator(mode="after")
    def _derive_paths(self):
        self.base_dir = self.base_dir.resolve()
        self.data_dir = (self.data_dir or self.base_dir).resolve()
        self.db_path = self.db_path or self.data_dir / ".frb" / "frb.db"
        self.log_dir = self.log_dir or self.data_dir / ".frb" / "logs"
        return self

    @property
    def outputs_dir(self) -> Path:
        return self.data_dir / "outputs"

    def job_dir(self, run_name: str, benchmark: str, binary: str, fuzzer: str) -> Path:
        return self.outputs_dir / run_name / f"{benchmark}-{binary}-{fuzzer}"


@cache
def get_settings() -> Settings:
    return Settings(base_dir=resolve_base_dir())
