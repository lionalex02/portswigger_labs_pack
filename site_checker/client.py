"""Dry-run-first HTTP client wrapper and defensive response assertions."""

from __future__ import annotations

import logging
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urljoin


@dataclass
class HttpResponseSnapshot:
    """Captured HTTP response metrics for defensive inspection."""

    method: str
    url: str
    status: int
    headers: dict[str, str]
    set_cookie_headers: list[str]
    body_text: str
    elapsed_ms: float


@dataclass
class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent automatic redirect following when inspecting 3xx behavior."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


@dataclass
class HttpClient:
    """Configurable standard-library HTTP helper with mandatory dry-run safety."""

    base_url: str
    logger: logging.Logger
    timeout_sec: float = 10.0
    verify_tls: bool = True
    proxy_url: str = ""
    rate_limit_delay_sec: float = 0.0
    default_headers: dict[str, str] = field(default_factory=dict)
    dry_run: bool = True

    def build_url(self, route: str) -> str:
        """Join configured base_url with a route path safely."""
        if route.startswith("http://") or route.startswith("https://"):
            return route
        base = self.base_url.rstrip("/") + "/"
        return urljoin(base, route.lstrip("/"))

    def request(
        self,
        method: str,
        route: str,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        body: bytes | None = None,
        follow_redirects: bool = True,
    ) -> HttpResponseSnapshot:
        """Execute an authorized HTTP request, or log intent when dry_run is True."""
        full_url = self.build_url(route)
        if self.dry_run:
            self.logger.info("DRY-RUN %s %s (no network call made)", method.upper(), full_url)
            return HttpResponseSnapshot(
                method=method.upper(),
                url=full_url,
                status=0,
                headers={},
                set_cookie_headers=[],
                body_text="",
                elapsed_ms=0.0,
            )

        if self.rate_limit_delay_sec > 0:
            time.sleep(self.rate_limit_delay_sec)

        merged_headers = dict(self.default_headers)
        if headers:
            merged_headers.update(headers)
        if cookies:
            cookie_pair = "; ".join(f"{k}={v}" for k, v in cookies.items() if v)
            if cookie_pair:
                merged_headers["Cookie"] = cookie_pair

        req = urllib.request.Request(full_url, data=body, headers=merged_headers, method=method.upper())
        handlers: list[urllib.request.BaseHandler] = []
        if not follow_redirects:
            handlers.append(NoRedirectHandler())
        if not self.verify_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        if self.proxy_url:
            handlers.append(urllib.request.ProxyHandler({"http": self.proxy_url, "https": self.proxy_url}))

        opener = urllib.request.build_opener(*handlers)
        started = time.perf_counter()
        try:
            with opener.open(req, timeout=self.timeout_sec) as resp:
                raw = resp.read()
                elapsed = (time.perf_counter() - started) * 1000.0
                return HttpResponseSnapshot(
                    method=method.upper(),
                    url=full_url,
                    status=resp.status,
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    set_cookie_headers=resp.headers.get_all("Set-Cookie") or [],
                    body_text=raw.decode("utf-8", errors="replace"),
                    elapsed_ms=elapsed,
                )
        except urllib.error.HTTPError as err:
            raw = err.read() if err.fp else b""
            elapsed = (time.perf_counter() - started) * 1000.0
            hdrs = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
            sc = err.headers.get_all("Set-Cookie") if err.headers else []
            return HttpResponseSnapshot(
                method=method.upper(),
                url=full_url,
                status=err.code,
                headers=hdrs,
                set_cookie_headers=sc or [],
                body_text=raw.decode("utf-8", errors="replace"),
                elapsed_ms=elapsed,
            )


class ResponseAssertions:
    """Reusable defensive checks for HTTP responses and security posture."""

    @staticmethod
    def find_stacktrace_markers(resp: HttpResponseSnapshot, markers: Iterable[str]) -> list[str]:
        """Return any stack-trace or framework error markers seen in body_text."""
        body_lower = resp.body_text.lower()
        return [m for m in markers if m.lower() in body_lower]

    @staticmethod
    def check_cookie_security_flags(resp: HttpResponseSnapshot, cookie_name: str) -> dict[str, bool]:
        """Inspect Set-Cookie headers for HttpOnly, Secure, and SameSite flags."""
        for header_val in resp.set_cookie_headers:
            if header_val.startswith(f"{cookie_name}="):
                lower = header_val.lower()
                return {
                    "found": True,
                    "httponly": "httponly" in lower,
                    "secure": "secure" in lower,
                    "samesite": "samesite=" in lower,
                }
        return {"found": False, "httponly": False, "secure": False, "samesite": False}

    @staticmethod
    def check_cors_headers(resp: HttpResponseSnapshot) -> tuple[str, str]:
        """Return (Access-Control-Allow-Origin, Access-Control-Allow-Credentials)."""
        return (
            resp.headers.get("access-control-allow-origin", ""),
            resp.headers.get("access-control-allow-credentials", ""),
        )
