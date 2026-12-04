import os
import time
from dataclasses import dataclass

import psutil

from firmrebugger.core.config import get_settings
from firmrebugger.core.models import HostSample


@dataclass
class DiskStatus:
    free_bytes: int
    total_bytes: int
    free_inodes: int
    total_inodes: int

    @property
    def free_percent(self) -> float:
        return 100 * self.free_bytes / self.total_bytes if self.total_bytes else 100

    @property
    def free_inodes_percent(self) -> float:
        return 100 * self.free_inodes / self.total_inodes if self.total_inodes else 100

    def low_reason(self) -> str | None:
        settings = get_settings()
        if self.free_inodes_percent < settings.min_free_inodes_percent:
            return f"only {self.free_inodes_percent:.1f}% inodes free"
        if self.free_percent < settings.min_free_disk_percent:
            return f"only {self.free_percent:.1f}% disk free"
        return None


def disk_status() -> DiskStatus:
    path = get_settings().outputs_dir
    path.mkdir(parents=True, exist_ok=True)
    stats = os.statvfs(path)
    return DiskStatus(
        free_bytes=stats.f_bavail * stats.f_frsize,
        total_bytes=stats.f_blocks * stats.f_frsize,
        free_inodes=stats.f_favail,
        total_inodes=stats.f_files,
    )


def core_pool() -> list[int]:
    return list(range(max(1, psutil.cpu_count() - get_settings().reserved_cores)))


def cpu_percents() -> list[float]:
    return psutil.cpu_percent(interval=None, percpu=True)


def host_sample() -> HostSample:
    memory = psutil.virtual_memory()
    disk = disk_status()
    return HostSample(
        ts=time.time(),
        cpu_percent=psutil.cpu_percent(interval=None),
        mem_used=memory.total - memory.available,
        mem_total=memory.total,
        disk_free=disk.free_bytes,
        disk_total=disk.total_bytes,
        inodes_free=disk.free_inodes,
        inodes_total=disk.total_inodes,
    )
