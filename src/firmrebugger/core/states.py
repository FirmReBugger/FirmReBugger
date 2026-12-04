from collections.abc import Iterable

from statemachine import State, StateMachine

from firmrebugger.core.models import Run


class RunLifecycle(StateMachine):
    queued = State(initial=True)
    preparing = State()
    running = State()
    stopping = State()
    finishing = State()
    succeeded = State(final=True)
    failed = State(final=True)
    stopped = State(final=True)

    provision = queued.to(preparing)
    launch = preparing.to(running)
    request_stop = running.to(stopping) | preparing.to(stopping)
    exited = running.to(finishing) | stopping.to(finishing)
    succeed = finishing.to(succeeded)
    halt = finishing.to(stopped) | queued.to(stopped) | stopping.to(stopped)
    fail = (
        queued.to(failed)
        | preparing.to(failed)
        | running.to(failed)
        | stopping.to(failed)
        | finishing.to(failed)
    )


TERMINAL = {"succeeded", "failed", "stopped"}
ACTIVE = {"preparing", "running", "stopping", "finishing"}

LEGACY_TASK_STATUS = {
    "queued": "queued",
    "preparing": "running",
    "running": "running",
    "stopping": "stopping",
    "finishing": "stopping",
    "succeeded": "completed",
    "failed": "error",
    "stopped": "stopped",
}

FROM_LEGACY_TASK_STATUS = {
    "queued": "queued",
    "running": "running",
    "stopping": "stopping",
    "completed": "succeeded",
    "error": "failed",
    "stopped": "stopped",
}


def lifecycle(run: Run) -> RunLifecycle:
    return RunLifecycle(model=run, state_field="state")


def latest_attempts(runs: Iterable[Run]) -> list[Run]:
    latest: dict[int, Run] = {}
    for run in runs:
        current = latest.get(run.run_number)
        if current is None or run.attempt > current.attempt:
            latest[run.run_number] = run
    return [latest[n] for n in sorted(latest)]


def job_status(runs: Iterable[Run]) -> str:
    statuses = [LEGACY_TASK_STATUS[r.state] for r in latest_attempts(runs)]
    if not statuses:
        return "queued"
    if all(s == "completed" for s in statuses):
        return "completed"
    if "stopping" in statuses:
        return "stopping"
    if "running" in statuses:
        return "running"
    if all(s == "queued" for s in statuses):
        return "queued"
    if "queued" in statuses:
        return "running"
    if "queued" not in statuses and "error" in statuses:
        return "error"
    if "queued" not in statuses and "stopped" in statuses:
        return "stopped"
    return "partial"
