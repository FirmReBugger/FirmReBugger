import os
from pathlib import Path

BASE_DIR_VARS = ("FIRMREBUGGER_BASE_DIR", "FRB_BASE_DIR")


class BaseDirError(Exception):
    pass


def is_base_dir(path: Path) -> bool:
    return (path / "src" / "firmrebugger").is_dir() and (
        path / "pyproject.toml"
    ).is_file()


def find_base_dir() -> Path | None:
    for start in (Path.cwd(), Path(__file__).resolve().parent):
        for candidate in (start, *start.parents):
            if is_base_dir(candidate):
                return candidate
    return None


def resolve_base_dir() -> Path:
    for name in BASE_DIR_VARS:
        value = os.environ.get(name)
        if not value:
            continue
        path = Path(value).expanduser().resolve()
        if not is_base_dir(path):
            raise BaseDirError(
                f"{name} is set to {path}, but that is not a FirmReBugger checkout "
                "(no src/firmrebugger or pyproject.toml there). Point it at the "
                "repository folder, or unset it to detect the folder automatically."
            )
        return path
    found = find_base_dir()
    if found is None:
        raise BaseDirError(
            "Could not find the FirmReBugger folder. Run frb from inside the "
            "repository, or set FIRMREBUGGER_BASE_DIR to its path, e.g.\n"
            "  export FIRMREBUGGER_BASE_DIR=/path/to/FirmReBugger"
        )
    os.environ["FIRMREBUGGER_BASE_DIR"] = str(found)
    return found
