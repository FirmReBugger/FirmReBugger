import click

from firmrebugger.engine.lock import engine_running
from firmrebugger.engine.preflight import failed, host_checks


def report_checks() -> bool:
    checks = host_checks()
    for check in checks:
        mark = (
            click.style("ok  ", fg="green")
            if check.ok
            else click.style("FAIL", fg="red", bold=True)
        )
        click.echo(f"[{mark}] {check.message}")
        if not check.ok and check.fix:
            click.echo(f"       fix: {click.style(check.fix, bold=True)}")
    engine = engine_running()
    state = (
        click.style("running", fg="green")
        if engine
        else click.style("not running", fg="yellow")
    )
    click.echo(f"[info] engine is {state}")
    return not failed(checks)


def run_doctor() -> None:
    if not report_checks():
        click.echo(
            "\nFix the problems above before starting runs; the engine will not start runs until they pass."
        )
        raise SystemExit(1)
    click.echo("\nAll checks passed.")
