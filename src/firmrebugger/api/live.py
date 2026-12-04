import json
import threading
import time

import psutil
from sqlmodel import Session

from firmrebugger.core.db import get_engine
from firmrebugger.core.jobs import serialize_job, visible_views


class JobsSnapshot:
    def __init__(self, ttl: float = 1.0):
        self.ttl = ttl
        self.lock = threading.Lock()
        self.refreshed_at = 0.0
        self.fingerprint = ""
        self.version = 0
        self.updated_at = 0.0
        self.jobs: list[dict] = []

    def get(self) -> dict:
        with self.lock:
            now = time.time()
            if now - self.refreshed_at >= self.ttl:
                with Session(get_engine()) as session:
                    jobs = [serialize_job(view, now) for view in visible_views(session)]
                fingerprint = json.dumps(jobs, sort_keys=True, separators=(",", ":"))
                if fingerprint != self.fingerprint:
                    self.version += 1
                    self.fingerprint = fingerprint
                    self.updated_at = now
                    self.jobs = jobs
                self.refreshed_at = now
            return {
                "jobs": self.jobs,
                "count": len(self.jobs),
                "version": self.version,
                "updatedAt": self.updated_at,
            }

    def invalidate(self) -> None:
        with self.lock:
            self.refreshed_at = 0.0


class CpuSampler:
    def __init__(self, interval: float = 1.0):
        self.interval = interval
        self.values: list[float] = []
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        if self.thread is None:
            self.values = [
                round(v, 2) for v in psutil.cpu_percent(interval=0.1, percpu=True)
            ]
            self.thread = threading.Thread(target=self.loop, daemon=True)
            self.thread.start()

    def loop(self) -> None:
        while True:
            self.values = [
                round(v, 2)
                for v in psutil.cpu_percent(interval=self.interval, percpu=True)
            ]


jobs_snapshot = JobsSnapshot()
cpu_sampler = CpuSampler()
