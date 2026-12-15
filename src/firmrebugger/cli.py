import os
import subprocess
import sys

import click

from firmrebugger.app_utils import check_fuzzers
from firmrebugger.commands.bug_analyzer import run_bug_analyzer
from firmrebugger.commands.bug_registry import run_bug_registry
from firmrebugger.commands.build import build_fuzzers
from firmrebugger.commands.charting_tool import run_charting_tool
from firmrebugger.commands.gen_symbols import run_gen_symbols
from firmrebugger.commands.port_layout import run_port_layout
from firmrebugger.common import get_frb_base_dir, menu, parse_fuzzing_time


def check_docker_nosudo():
    """Check if Docker can be run without sudo."""
    try:
        result = subprocess.run(
            ["docker", "info"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        if result.returncode == 0:
            click.echo("[+] Docker can be run without sudo.")
            return True
        else:
            click.echo("[!] Docker cannot be run without sudo.", err=True)
            click.echo(
                "    To fix this, run: sudo usermod -aG docker $USER and restart your session.",
                err=True,
            )
            return False
    except (subprocess.TimeoutExpired, FileNotFoundError):
        click.echo("[!] Docker is not installed or not accessible.", err=True)
        return False


HELP_TEXT = """
FirmReBugger Benchmark Tool

\b
Commands:
  fuzz            Fuzz using FirmReBugger Benchmarks.
  build           Build fuzzers with Docker.
  bug-analyzer    Generate FirmReBugger bug reports.
  bug-registry    Regenerate the bug ID registry (bug_analysis/README.md).
  charting-tool   Visualizes data from FirmReBugger reports.
  gen-symbols     Generate symbols.txt from an ELF file.
  port-layout     Migrate an old folder layout to the current one.
  app             Run the engine and the web application together.
  web             Run only the web UI and API.
  engine          Run only the engine that schedules and runs jobs.
  doctor          Check the host is set up correctly for fuzzing.
  archive         Pack finished run folders into .tar.zst to free inodes.
  unpack          Unpack archived run folders back to output-XX/.
  import          Import existing results into the FirmReBugger database.
Note:
  It is recommended to build the FirmReBugger versions locally.
"""


class FrbGroup(click.Group):
    def invoke(self, ctx):
        from firmrebugger.base_dir import BaseDirError

        try:
            return super().invoke(ctx)
        except BaseDirError as error:
            raise click.ClickException(str(error)) from None


@click.group(
    cls=FrbGroup,
    help=HELP_TEXT,
    context_settings={"help_option_names": ["-h", "--help"]},
)
@click.version_option(version="0.1.0")
def main():
    """FirmReBugger CLI"""
    pass


@main.command()
@click.option(
    "--time", "-t", default="24h", help="Duration (s,m,h) for this single fuzz run"
)
@click.option(
    "--num-trials",
    "-n",
    type=int,
    default=1,
    help="Number of trials (kept for API compatibility)",
)
@click.option(
    "--output-name", "-o", default="fuzzing_results", help="Name for output directory"
)
def fuzz_cmd(time, num_trials, output_name):
    """Fuzz using FirmReBugger Benchmarks."""
    fuzzing_time_seconds = int(parse_fuzzing_time(time))

    base_dir = get_frb_base_dir()
    benchmarks = ["FirmBench", "FirmBenchDMA", "FirmBenchX"]
    selected_bench = menu("Select benchmark", benchmarks)
    if not selected_bench:
        click.echo("No benchmark selected, aborting.")
        return
    benchmark = selected_bench[0]

    fuzzers = check_fuzzers(benchmark)
    selected_fuzzer = menu("Select fuzzer", fuzzers)
    if not selected_fuzzer:
        click.echo("No fuzzer selected, aborting.")
        return
    fuzzer = selected_fuzzer[0]

    # Gather binaries that contain this fuzzer
    binaries = []
    for item in os.listdir(os.path.join(base_dir, benchmark)):
        fuzzer_path = os.path.join(base_dir, benchmark, item, fuzzer)
        if os.path.isdir(fuzzer_path):
            binaries.append(item)

    if not binaries:
        click.echo(f"No binaries found for fuzzer {fuzzer} in benchmark {benchmark}")
        return

    selected_binary = menu("Select binary", binaries)
    if not selected_binary:
        click.echo("No binary selected, aborting.")
        return
    binary = selected_binary[0]

    from firmrebugger.commands.fuzz import fuzz

    status = fuzz(
        fuzzing_time_seconds,
        num_trials,
        output_name,
        benchmark=benchmark,
        fuzzer=fuzzer,
        binary=binary,
    )
    click.echo(f"Fuzz run finished with status: {status}")


@main.command()
@click.option(
    "--use-prebuilt",
    is_flag=True,
    default=False,
    help="Pull prebuilt images from a registry instead of building locally.",
)
@click.option(
    "--registry-prefix",
    default="ghcr.io/firmrebugger",
    show_default=True,
    help="Registry prefix used with --use-prebuilt (expects /frb:<fuzzer> and /frb_original:<fuzzer>).",
)
def build(use_prebuilt, registry_prefix):
    """Build fuzzers with Docker."""
    if not check_docker_nosudo():
        sys.exit(1)

    # Determine which UID to use for Docker builds:
    env_uid = os.environ.get("USERID")
    if env_uid is not None:
        try:
            user_id = int(env_uid)
        except ValueError:
            try:
                user_id = os.getuid()
            except AttributeError:
                user_id = 1000
    else:
        try:
            user_id = os.getuid()
        except AttributeError:
            user_id = 1000

    os.environ["USERID"] = str(user_id)
    if use_prebuilt:
        click.echo(f"[+] Pulling prebuilt Docker images from {registry_prefix}")
    else:
        click.echo(f"[+] Building Docker images with USERID={user_id}")

    build_fuzzers(use_prebuilt=use_prebuilt, registry_prefix=registry_prefix)


@main.command("bug-analyzer")
@click.argument("fuzzing_results_dir", default="./")
@click.argument("descriptor_path", default="./bug_descriptor.c")
def bug_analyzer(fuzzing_results_dir, descriptor_path):
    """
    Generate FirmReBugger bug reports.

    \b
    Arguments:
      FUZZING_RESULTS_DIR  Directory with fuzzing results [default: ./]
    """
    run_bug_analyzer(fuzzing_results_dir, descriptor_path)


@main.command("bug-registry")
@click.option(
    "--next",
    "next_prefix",
    default=None,
    help="Print the next free bug ID for PREFIX (e.g. FRB) and exit, without regenerating bug_analysis/README.md.",
)
def bug_registry(next_prefix):
    """Regenerate the bug ID registry (bug_analysis/README.md).

    Cross-checks documented bugs under bug_analysis/ against the bug IDs
    actually reported in bug_descriptor.c, flags collisions/undocumented
    IDs, and reports the next free number per prefix.
    """
    run_bug_registry(next_prefix=next_prefix)


@main.command("gen-symbols")
@click.argument("elf_path")
@click.option(
    "--output",
    "-o",
    default=None,
    help="Output path for symbols.txt [default: next to the ELF]",
)
def gen_symbols(elf_path, output):
    """Generate symbols.txt from an ELF file.

    \b
    Arguments:
      ELF_PATH  Path to the ARM ELF binary.
    """
    run_gen_symbols(elf_path, output)


@main.command("port-layout")
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Preview what would be moved without touching anything.",
)
@click.option(
    "--yes",
    "-y",
    "assume_yes",
    is_flag=True,
    default=False,
    help="Don't prompt for confirmation before moving files.",
)
def port_layout(dry_run, assume_yes):
    """Migrate an old FirmReBugger folder layout to the current one.

    \b
    Old layout:
      <Benchmark>/<Binary>/binary/<elf>
      <Benchmark>/<Binary>/fuzzers/<Fuzzer>/fuzzing_out/<run_name>/
    New layout:
      <Benchmark>/<Binary>/<elf>
      <Benchmark>/<Binary>/<Fuzzer>/
      outputs/<run_name>/<Benchmark>-<Binary>-<Fuzzer>/

    Run this if FirmReBugger refuses to start with a message about an old
    directory layout.
    """
    run_port_layout(dry_run=dry_run, assume_yes=assume_yes)


@main.command("charting-tool")
def charting_tool():
    """Visualizes data from FirmReBugger reports."""
    run_charting_tool()


@main.command("app", help="Run the engine and the web application together.")
@click.option("--port", "-p", default=5000, help="Port to serve on")
@click.option(
    "--host",
    "-h",
    default="127.0.0.1",
    show_default=True,
    help="Host interface to bind to",
)
def app(port, host):
    from firmrebugger.api.app import run_web
    from firmrebugger.commands.doctor import report_checks
    from firmrebugger.engine.lock import engine_running, spawn_engine, stop_spawned

    if not report_checks():
        click.echo(
            "Runs will not start until the failed checks above are fixed "
            "(the UI shows them too).",
            err=True,
        )
    spawned = None if engine_running() else spawn_engine()
    try:
        run_web(port, host)
    finally:
        stop_spawned(spawned)


@main.command("doctor", help="Check the host is set up correctly for fuzzing.")
def doctor():
    from firmrebugger.commands.doctor import run_doctor

    run_doctor()


@main.command("archive", help="Pack finished run folders into .tar.zst to free inodes.")
@click.argument("targets", nargs=-1)
@click.option(
    "--include-untriaged",
    is_flag=True,
    help="Also pack job folders that have no frb_report.json yet.",
)
@click.option(
    "--workers", "-j", default=4, show_default=True, help="Folders packed in parallel."
)
def archive(targets, include_untriaged, workers):
    from firmrebugger.commands.archive import run_archive

    run_archive(targets, include_untriaged, workers)


@main.command("unpack", help="Unpack archived run folders back to output-XX/.")
@click.argument("targets", nargs=-1)
@click.option(
    "--workers",
    "-j",
    default=4,
    show_default=True,
    help="Folders unpacked in parallel.",
)
def unpack(targets, workers):
    from firmrebugger.commands.archive import run_unpack

    run_unpack(targets, workers)


@main.command("import", help="Import existing results into the FirmReBugger database.")
@click.option("--force", is_flag=True, help="Re-import jobs even if unchanged.")
def import_cmd(force):
    from firmrebugger.core.db import migrate, session_scope
    from firmrebugger.core.logging import setup_logging
    from firmrebugger.storage.importer import import_legacy

    setup_logging("import")
    migrate()
    with session_scope() as session:
        stats = import_legacy(session, force=force)
    click.echo(
        f"Imported {stats.imported}, updated {stats.updated}, unchanged {stats.unchanged}, "
        f"skipped {stats.skipped_native} native, {len(stats.invalid)} invalid."
    )
    for problem in stats.invalid:
        click.echo(f"  invalid: {problem}", err=True)


@main.command("web", help="Run the new FirmReBugger web UI and API.")
@click.option("--port", "-p", default=5000, help="Port to serve on")
@click.option(
    "--host",
    "-h",
    default="127.0.0.1",
    show_default=True,
    help="Host interface to bind to",
)
def web(port, host):
    from firmrebugger.api.app import run_web

    run_web(port, host)


@main.command(
    "engine", help="Run the FirmReBugger engine that schedules and runs jobs."
)
def engine():
    from firmrebugger.engine.main import run_engine

    run_engine()
