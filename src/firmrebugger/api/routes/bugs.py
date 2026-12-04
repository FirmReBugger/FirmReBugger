import re
from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from firmrebugger.commands.bug_registry import (
    _ID_RE,
    _parse_detail_file,
    _scan_bug_descriptor_ids,
)
from firmrebugger.core.config import get_settings

router = APIRouter(prefix="/api")

FUNCTION_SIGNATURE = re.compile(
    r"^[A-Za-z_][\w \*]*?\b\w+\s*\([^)]*\)\s*\{", re.MULTILINE
)


def function_containing(content: str, offset: int) -> str | None:
    signature = None
    for match in FUNCTION_SIGNATURE.finditer(content):
        if match.start() > offset:
            break
        signature = match
    if signature is None:
        return None
    depth = 0
    for index in range(signature.end() - 1, len(content)):
        if content[index] == "{":
            depth += 1
        elif content[index] == "}":
            depth -= 1
            if depth == 0:
                return content[signature.start() : index + 1]
    return None


def ravens_for(base_dir: Path, bug_id: str) -> list[dict]:
    id_match = _ID_RE.match(bug_id)
    if not id_match:
        return []
    key = (id_match.group(1), int(id_match.group(2)))
    locations = _scan_bug_descriptor_ids(str(base_dir)).get(key, [])
    call = re.compile(
        r'report_(?:detected_triggered|reached)\(\s*"(FP_)?' + re.escape(bug_id) + r'"'
    )
    ravens = []
    seen = set()
    for benchmark, binary in sorted(set(locations)):
        try:
            content = (base_dir / benchmark / binary / "bug_descriptor.c").read_text(
                errors="replace"
            )
        except OSError:
            continue
        call_match = call.search(content)
        if not call_match:
            continue
        code = function_containing(content, call_match.start())
        if not code or code in seen:
            continue
        seen.add(code)
        ravens.append(
            {
                "benchmark": benchmark,
                "binary": binary,
                "reported_id": ("FP_" if call_match.group(1) else "") + bug_id,
                "code": code,
            }
        )
    return ravens


@router.get("/bug_analysis/{bug_id}")
def bug_analysis(bug_id: str):
    base_dir = get_settings().base_dir
    bugs_dir = (base_dir / "bug_analysis" / "bugs").resolve()
    path = (bugs_dir / f"{bug_id}.md").resolve()
    if not path.is_relative_to(bugs_dir) or not path.is_file():
        return JSONResponse({"error": "not_found"}, status_code=404)
    entry, parse_error = _parse_detail_file(str(path))
    if parse_error:
        return JSONResponse({"error": parse_error}, status_code=500)
    entry["ravens"] = ravens_for(base_dir, bug_id)
    return entry
