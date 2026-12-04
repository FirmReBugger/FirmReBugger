import asyncio
import json
import time

from fastapi import APIRouter
from sse_starlette import EventSourceResponse

from firmrebugger.api.live import cpu_sampler
from firmrebugger.engine.lock import engine_running
from firmrebugger.engine.preflight import host_checks
from firmrebugger.engine.resources import disk_status

router = APIRouter(prefix="/api")


def cpu_payload() -> dict:
    values = cpu_sampler.values
    return {"cpu_usage": values, "core_count": len(values)}


@router.get("/config")
def config():
    return {"apiUrl": ""}


@router.get("/system/cpu")
def system_cpu():
    return cpu_payload()


@router.get("/system/cpu/stream")
async def stream_cpu():
    async def events():
        while True:
            yield {
                "event": "cpu",
                "data": json.dumps({**cpu_payload(), "updatedAt": time.time()}),
            }
            await asyncio.sleep(2)

    return EventSourceResponse(events(), headers={"X-Accel-Buffering": "no"})


@router.get("/system/status")
def system_status():
    disk = disk_status()
    checks = host_checks()
    return {
        "engineRunning": engine_running(),
        "checks": [check.as_dict() for check in checks],
        "problems": [check.as_dict() for check in checks if not check.ok],
        "diskFreePercent": round(disk.free_percent, 2),
        "inodesFreePercent": round(disk.free_inodes_percent, 2),
        "schedulingBlocked": disk.low_reason(),
    }
