"""Structured logging with exact source file, line number, and code snippet reporting."""

from __future__ import annotations

import inspect
import linecache
import logging
import traceback
from datetime import datetime
from pathlib import Path


class RelativeLocationFilter(logging.Filter):
    """Attach project-relative path information to every log record."""

    def __init__(self, project_root: Path) -> None:
        super().__init__()
        self.project_root = project_root.resolve()

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rel = Path(record.pathname).resolve().relative_to(self.project_root)
            record.relpath = rel.as_posix()
        except Exception:
            record.relpath = Path(record.pathname).name
        return True


def close_logger_handlers(logger: logging.Logger) -> None:
    """Flush and close all active handlers attached to a logger cleanly."""
    for h in list(logger.handlers):
        try:
            h.flush()
            h.close()
        except Exception:
            pass
    logger.handlers.clear()


def setup_audit_logger(log_dir: Path, verbose: bool = False) -> tuple[logging.Logger, Path]:
    """Configure dual console and file logging with exact source locations."""
    log_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_path = log_dir / f"site_audit_{ts}.log"

    logger = logging.getLogger("site_checker")
    logger.setLevel(logging.DEBUG)
    close_logger_handlers(logger)
    logger.propagate = False

    project_root = Path(__file__).resolve().parent.parent
    loc_filter = RelativeLocationFilter(project_root)

    file_fmt = logging.Formatter(
        "%(asctime)s | %(levelname)-7s | %(relpath)s:%(lineno)d [%(funcName)s] | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    console_fmt = logging.Formatter(
        "%(levelname)-7s | %(relpath)s:%(lineno)d [%(funcName)s] | %(message)s"
    )

    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(file_fmt)
    file_handler.addFilter(loc_filter)

    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    console_handler.setFormatter(console_fmt)
    console_handler.addFilter(loc_filter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger, log_path


def format_path_for_log(raw_path: str, project_root: Path) -> str:
    """Convert an absolute path to a project-relative POSIX path when possible."""
    try:
        return Path(raw_path).resolve().relative_to(project_root.resolve()).as_posix()
    except Exception:
        return raw_path


def handler_location(handler: object, project_root: Path) -> str:
    """Return file:line and function name for a callable handler."""
    try:
        src_file = inspect.getsourcefile(handler) or ""
        _, start_line = inspect.getsourcelines(handler)
        func_name = getattr(handler, "__name__", "<callable>")
        rel = format_path_for_log(src_file, project_root)
        return f"{rel}:{start_line} in {func_name}()"
    except Exception:
        return repr(handler)


def extract_code_context(filename: str, lineno: int, radius: int = 1) -> list[str]:
    """Read source lines around the failing line using linecache."""
    linecache.checkcache(filename)
    lines: list[str] = []
    start = max(1, lineno - radius)
    end = lineno + radius
    for num in range(start, end + 1):
        raw = linecache.getline(filename, num)
        if not raw:
            continue
        marker = ">>" if num == lineno else "  "
        lines.append(f"    {marker} {num:4d}: {raw.rstrip()}")
    return lines


def describe_exception(exc: BaseException, project_root: Path) -> tuple[str, str]:
    """Return (single_line_location, detailed_traceback_with_source_snippets)."""
    frames = traceback.extract_tb(exc.__traceback__)
    if not frames:
        return "<unknown>", f"{type(exc).__name__}: {exc}"

    last = frames[-1]
    last_rel = format_path_for_log(last.filename, project_root)
    code_line = (last.line or "").strip()
    short_loc = f"{last_rel}:{last.lineno} in {last.name}() | `{code_line}`"

    detail_lines = [f"Exception: {type(exc).__name__}: {exc}", "Call stack with source lines:"]
    for idx, frame in enumerate(frames, 1):
        rel = format_path_for_log(frame.filename, project_root)
        detail_lines.append(f"  [{idx}] {rel}:{frame.lineno} in {frame.name}()")
        ctx = extract_code_context(frame.filename, frame.lineno, radius=1)
        detail_lines.extend(ctx)
    return short_loc, "\n".join(detail_lines)
