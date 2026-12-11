"""Benign HTTP request-building and baseline comparison helpers."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlencode

from site_checker.client import HttpResponseSnapshot


@dataclass(frozen=True)
class ResponseDelta:
    """Comparison summary between a baseline response and a test response."""

    status_changed: bool
    base_status: int
    test_status: int
    length_delta: int
    elapsed_ms_delta: float
    marker_present_in_test: bool


def build_query_route(route: str, **params: str) -> str:
    """Append URL-encoded query parameters to a route safely."""
    clean = {k: v for k, v in params.items() if v != ""}
    if not clean:
        return route
    sep = "&" if "?" in route else "?"
    return f"{route}{sep}{urlencode(clean)}"


def build_multipart_body(
    field_name: str,
    filename: str,
    content: bytes,
    content_type: str = "application/octet-stream",
    extra_fields: dict[str, str] | None = None,
    boundary: str = "----SiteAuditBoundary7f9a",
) -> tuple[bytes, str]:
    """Build a standard multipart/form-data payload and its Content-Type header value."""
    chunks: list[bytes] = []
    for k, v in (extra_fields or {}).items():
        chunks.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
            f"{v}\r\n".encode("utf-8")
        )
    chunks.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n".encode("utf-8")
        + content
        + f"\r\n--{boundary}--\r\n".encode("utf-8")
    )
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def compare_responses(
    base: HttpResponseSnapshot,
    test: HttpResponseSnapshot,
    expected_marker: str = "",
) -> ResponseDelta:
    """Compare status code, body length, latency, and expected marker presence."""
    marker_found = bool(expected_marker and expected_marker in test.body_text)
    return ResponseDelta(
        status_changed=base.status != test.status,
        base_status=base.status,
        test_status=test.status,
        length_delta=len(test.body_text) - len(base.body_text),
        elapsed_ms_delta=round(test.elapsed_ms - base.elapsed_ms, 2),
        marker_present_in_test=marker_found,
    )
