import base64
import io
import json
import re
import subprocess
import tempfile
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
from fastapi import APIRouter
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from firmrebugger.app_utils import (
    check_binaries,
    check_binaries_with_support,
    check_fuzzers,
    check_run_name_available,
    get_benchmark_binaries,
    get_binary_bug_ids,
    get_reports,
    get_table_json,
)
from firmrebugger.charting_tool_utils.generate_latex_tables import (
    escape_latex,
    reshape_and_convert_to_latex,
)
from firmrebugger.charting_tool_utils.generate_upset_plot import upset_plot
from firmrebugger.charting_tool_utils.summarize_data import summarize_data
from firmrebugger.core.config import get_settings

router = APIRouter(prefix="/api")

LATEX_TEMPLATE = r"""
\documentclass{article}
\usepackage{graphicx}
\usepackage[table,xcdraw]{xcolor}
\usepackage[a4paper,margin=0.5in,landscape]{geometry}
\pagestyle{empty}
\usepackage{pdflscape}
\newcommand{\missing}{\makebox[2em][c]{--}}
\begin{document}
    TABLE_CODE
\end{document}
"""


class ReportBody(BaseModel):
    report_paths: list[str] = []
    selected_binaries: list[str] = []
    fuzzers: list[str] = []
    benchmark: str | None = None
    metric: str = "triggered"
    ignore_multi_raven: bool = False


class FuzzerSelection(BaseModel):
    benchmark: str = "FirmBench"
    fuzzers: list[str] = []


class RunNameBody(BaseModel):
    benchmark: str = "FirmBench"
    binary_name: str = ""
    fuzzers_selected: list[str] = []
    run_name: str = ""


def error(message: str, status_code: int = 400) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status_code)


def combined_reports(
    report_paths: list[str], ignore_multi_raven: bool = False
) -> pd.DataFrame | None:
    frames = [summarize_data(path, ignore_multi_raven) for path in report_paths]
    if not frames:
        return None
    return frames[0] if len(frames) == 1 else pd.concat(frames, ignore_index=True)


def unique_fuzzers(frame: pd.DataFrame) -> list[str]:
    return [f for f in frame["Fuzzer"].drop_duplicates() if isinstance(f, str) and f]


def with_missing_binaries(
    frame: pd.DataFrame | None, benchmark: str, binaries: list[str]
) -> pd.DataFrame | None:
    binaries = list(dict.fromkeys(binaries))
    existing = set()
    if frame is not None and not frame.empty and "Binary" in frame:
        existing = set(frame["Binary"].dropna())
    rows = [
        {
            "Binary": binary,
            "Fuzzer": "",
            "BugID": bug_id,
            "NumRuns": None,
            "MedianReachedTime": None,
            "MedianTriggeredTime": None,
            "MedianDetectedTime": None,
            "ReachedCount": None,
            "TriggeredCount": None,
            "DetectedCount": None,
        }
        for binary in binaries
        if binary not in existing
        for bug_id in get_binary_bug_ids(benchmark, binary)
    ]
    if not rows:
        return frame
    placeholder = pd.DataFrame(rows)
    if frame is None or frame.empty:
        return placeholder
    return pd.concat([frame, placeholder], ignore_index=True, sort=False)


def render_latex_pdf(table_code: str) -> bytes:
    with tempfile.TemporaryDirectory(prefix="frb-latex-") as tmpdir:
        tex_path = Path(tmpdir) / "table.tex"
        pdf_path = Path(tmpdir) / "table.pdf"
        tex_path.write_text(LATEX_TEMPLATE.replace("TABLE_CODE", table_code))
        result = subprocess.run(
            [
                "pdflatex",
                "-interaction=nonstopmode",
                "-halt-on-error",
                "-output-directory",
                tmpdir,
                str(tex_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0 or not pdf_path.exists():
            stdout_tail = "\n".join((result.stdout or "").splitlines()[-30:])
            stderr_tail = "\n".join((result.stderr or "").splitlines()[-30:])
            raise RuntimeError(
                f"Failed to render LaTeX table to PDF. stdout:\n{stdout_tail}\n\nstderr:\n{stderr_tail}"
            )
        return pdf_path.read_bytes()


@router.post("/table/generate")
def generate_table(body: ReportBody):
    if not body.selected_binaries:
        return error("No binaries selected")
    table_data = get_table_json(
        body.report_paths,
        benchmark=body.benchmark or "FirmBench",
        selected_binaries=body.selected_binaries,
        ignore_multi_raven=body.ignore_multi_raven,
    )
    if not table_data:
        return error("No bug data to visualize")
    return {"table_data": table_data, "fuzzers": body.fuzzers}


@router.post("/report/export-latex")
def export_latex(body: ReportBody):
    benchmark = body.benchmark or "Report"
    if not body.selected_binaries:
        return error("No binaries selected")
    frame = with_missing_binaries(
        combined_reports(body.report_paths, body.ignore_multi_raven),
        benchmark,
        body.selected_binaries,
    )
    if frame is None or frame.empty:
        return error("No bug data to export")
    frame = frame.map(lambda x: escape_latex(x) if isinstance(x, str) else x)
    latex_code = reshape_and_convert_to_latex(
        frame, body.fuzzers or unique_fuzzers(frame)
    )
    pdf_b64, pdf_error = "", None
    try:
        pdf_b64 = base64.b64encode(render_latex_pdf(latex_code)).decode("ascii")
    except (RuntimeError, OSError) as render_error:
        pdf_error = str(render_error)
    return {
        "benchmark": benchmark,
        "preview_pdf_base64": pdf_b64,
        "pdf_base64": pdf_b64,
        "pdf_error": pdf_error,
        "latex_code": latex_code,
        "filename": f"{benchmark.lower()}_summary_table.pdf",
        "report_count": len(body.report_paths),
    }


@router.post("/report/export-csv")
def export_csv(body: ReportBody):
    benchmark = body.benchmark or "Report"
    if not body.selected_binaries:
        return error("No binaries selected")
    frame = with_missing_binaries(
        combined_reports(body.report_paths, body.ignore_multi_raven),
        benchmark,
        body.selected_binaries,
    )
    if frame is None or frame.empty:
        return error("No bug data to export")
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", benchmark).strip("_")
    filename = f"{(safe or 'report').lower()}_summary_table.csv"
    return Response(
        frame.to_csv(index=False),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/report/export-upset")
def export_upset(body: ReportBody):
    benchmark = body.benchmark or "Report"
    metric = body.metric.lower()
    if metric not in {"reached", "triggered", "detected"}:
        metric = "triggered"
    if not body.report_paths:
        return error("No report paths provided")
    frame = combined_reports(body.report_paths, body.ignore_multi_raven)
    if frame is None or frame.empty:
        return error("No bug data to export")
    figure = upset_plot(frame.sort_values(by="Fuzzer"), metric=metric)
    png, pdf = io.BytesIO(), io.BytesIO()
    figure.savefig(png, format="png", dpi=180, bbox_inches="tight")
    figure.savefig(pdf, format="pdf", bbox_inches="tight")
    plt.close(figure)
    return {
        "benchmark": benchmark,
        "metric": metric,
        "preview_png_base64": base64.b64encode(png.getvalue()).decode("ascii"),
        "pdf_base64": base64.b64encode(pdf.getvalue()).decode("ascii"),
        "filename": f"{benchmark.lower()}_{metric}_upset_plot.pdf",
        "report_count": len(body.report_paths),
    }


@router.post("/get_reports")
def reports(body: FuzzerSelection):
    details = get_reports(body.benchmark, body.fuzzers)
    paths = [r["reportPath"] for r in details]
    durations = {}
    for path in paths:
        try:
            durations[path] = json.loads(Path(path).read_text()).get("Trial-Time")
        except (OSError, ValueError):
            durations[path] = None
    return {
        "valid_reports": paths,
        "report_details": details,
        "report_durations": durations,
        "binaries": get_benchmark_binaries(body.benchmark),
        "benchmark": body.benchmark,
        "fuzzers": body.fuzzers,
    }


@router.get("/check_fuzzers")
def valid_fuzzers(benchmark: str = "FirmBench"):
    return {"valid_fuzzers": check_fuzzers(benchmark), "benchmark": benchmark}


@router.post("/check_binaries")
def valid_binaries(body: FuzzerSelection):
    return {
        "valid_binaries": check_binaries(body.benchmark, body.fuzzers),
        "binary_support": check_binaries_with_support(body.benchmark, body.fuzzers),
        "benchmark": body.benchmark,
        "fuzzers": body.fuzzers,
    }


@router.post("/check_run_name")
def run_name_available(body: RunNameBody):
    is_valid = check_run_name_available(
        body.benchmark, body.binary_name, body.fuzzers_selected, body.run_name
    )
    return {"is_valid": is_valid, "exists": not is_valid}


@router.get("/fuzzers/list")
def list_fuzzers():
    base_dir = get_settings().base_dir
    fuzzers_path = base_dir / "Fuzzers"
    if not fuzzers_path.is_dir():
        return JSONResponse(
            {"error": "Fuzzers directory not found", "path": str(fuzzers_path)},
            status_code=404,
        )
    items = [
        {
            "name": item.name,
            "type": "directory" if item.is_dir() else "file",
            "path": str(item.relative_to(base_dir)),
        }
        for item in sorted(fuzzers_path.iterdir())
    ]
    return {
        "base_dir": str(base_dir),
        "path": "Fuzzers",
        "items": items,
        "count": len(items),
    }
