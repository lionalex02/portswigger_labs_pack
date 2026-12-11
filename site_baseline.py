#!/usr/bin/env python3
"""Проверка HTTPS, HTTP-заголовков и cookie на указанных страницах."""

import argparse
import logging
import http.client
import json
import math
import re
import ssl
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from email.message import Message
from pathlib import Path
from typing import AbstractSet
from urllib.error import HTTPError, URLError
from urllib.parse import SplitResult, quote, urljoin, urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, OpenerDirector, Request, build_opener


TRACE = logging.getLogger("portswigger.run.baseline")
SESSION_NAMES = frozenset({
    "phpsessid", "jsessionid", "asp.net_sessionid", "connect.sid", "sessionid",
    "session", "__host-session", "__secure-session",
})
REDIRECT_CODES = {301, 302, 303, 307, 308}
MAX_REDIRECTS = 5


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class Report:
    url: str
    http_chain: list[int]
    checks: list[Check]


class InspectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def parse_url(value: str) -> SplitResult:
    if "\\" in value or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("URL содержит недопустимые символы.")
    url = urlsplit(value)
    if (
        url.scheme not in {"http", "https"} or not url.hostname
        or url.username is not None or url.port == 0
    ):
        raise ValueError("Укажи URL http:// или https:// без логина и пароля.")
    host = url.hostname.encode("idna").decode("ascii")
    netloc = f"[{host}]" if ":" in host else host
    if url.port is not None:
        netloc = f"{netloc}:{url.port}"
    return url._replace(
        netloc=netloc,
        path=quote(url.path, safe="/%:@!$&'()*+,;="),
        query=quote(url.query, safe="/?%:@!$&'()*+,;=[]"),
        fragment="",
    )


def redirect_allowed(current: SplitResult, destination: SplitResult) -> bool:
    if current.hostname != destination.hostname:
        return False
    if current.scheme == destination.scheme:
        default = 443 if current.scheme == "https" else 80
        return (current.port or default) == (destination.port or default)
    return (
        current.scheme == "http" and destination.scheme == "https"
        and current.port in {None, 80} and destination.port in {None, 443}
    )


def csp_directives(headers: Message) -> list[dict[str, list[str]]]:
    policies = []
    for field in headers.get_all("Content-Security-Policy", []):
        for policy in field.split(","):
            directives = {}
            for entry in policy.split(";"):
                words = entry.lower().split()
                if words:
                    directives.setdefault(words[0], words[1:])
            if directives:
                policies.append(directives)
    return policies


def check_headers(headers: Message, scheme: str) -> list[Check]:
    checks = []
    hsts = headers.get_all("Strict-Transport-Security", [])
    if scheme == "http":
        checks.append(Check("HSTS", "SKIPPED", "Браузер принимает HSTS только по HTTPS."))
    else:
        directives = hsts[0].lower().split(";") if len(hsts) == 1 else []
        parameters = [directive.partition("=") for directive in directives]
        ages = [value.strip() for name, _, value in parameters if name.strip() == "max-age"]
        enabled = (
            len(ages) == 1
            and bool(re.fullmatch(r'[0-9]+|"[0-9]+"', ages[0]))
            and bool(ages[0].strip('"0'))
        )
        detail = "Указан положительный max-age." if enabled else "Нет однозначного положительного max-age."
        checks.append(Check("HSTS", "PASS" if enabled else "REVIEW", detail))

    nosniff = [value.strip().lower() for value in headers.get_all("X-Content-Type-Options", [])]
    if nosniff == ["nosniff"]:
        checks.append(Check("X-Content-Type-Options", "PASS", "Указан nosniff."))
    else:
        checks.append(Check("X-Content-Type-Options", "REVIEW", "Проверь, что сервер отправляет nosniff."))

    if headers.get_content_type() not in {"text/html", "application/xhtml+xml"}:
        checks.extend(Check(name, "SKIPPED", "Ответ не обозначен как HTML.") for name in (
            "CSP", "Защита от встраивания", "Referrer-Policy",
        ))
        return checks

    policies = csp_directives(headers)
    if policies:
        checks.append(Check("CSP", "OBSERVED", "Заголовок присутствует. Строгость политики не оценивалась."))
    elif headers.get("Content-Security-Policy-Report-Only"):
        checks.append(Check("CSP", "REVIEW", "Политика работает в режиме Report-Only."))
    else:
        checks.append(Check("CSP", "REVIEW", "Заголовок Content-Security-Policy отсутствует."))

    ancestors = [p["frame-ancestors"] for p in policies if "frame-ancestors" in p]
    frame_options = [v.strip().lower() for v in headers.get_all("X-Frame-Options", [])]
    restrictive = any(a in (["'none'"], ["'self'"]) for a in ancestors)
    if restrictive:
        checks.append(Check("Защита от встраивания", "PASS", "CSP запрещает встраивание или разрешает его только с того же origin."))
    elif not ancestors and frame_options in (["deny"], ["sameorigin"]):
        checks.append(Check("Защита от встраивания", "PASS", "Указан X-Frame-Options."))
    else:
        checks.append(Check("Защита от встраивания", "REVIEW", "Проверь разрешённые источники или задай ограничение."))

    referrer = [v.strip().lower() for h in headers.get_all("Referrer-Policy", []) for v in h.split(",")]
    restrictive_policies = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
    known_policies = restrictive_policies | {"no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "unsafe-url"}
    policy = next((value for value in reversed(referrer) if value in known_policies), None)
    if policy in restrictive_policies:
        checks.append(Check("Referrer-Policy", "PASS", "Указана политика, ограничивающая Referer."))
    else:
        checks.append(Check("Referrer-Policy", "REVIEW", "Проверь явную политику передачи Referer."))
    return checks


def check_cookies(observed: list[tuple[str, str]], session_names: AbstractSet[str]) -> list[Check]:
    sessions = []
    for scheme, field in observed:
        pair, *attributes = field.split(";")
        name, sep, _ = pair.partition("=")
        if not sep or name.strip().lower() not in session_names:
            continue
        flags = {}
        for attribute in attributes:
            key, _, value = attribute.strip().partition("=")
            flags[key.strip().lower()] = value.strip().lower()
        sessions.append((scheme, flags))
    if not sessions:
        return [Check("Сессионные cookie", "SKIPPED", "Ответы не установили cookie с известным сессионным именем.")]

    counts = {
        "Secure по HTTPS": sum(scheme != "https" or "secure" not in flags for scheme, flags in sessions),
        "HttpOnly": sum("httponly" not in flags for _, flags in sessions),
        "SameSite": sum(flags.get("samesite") not in {"lax", "strict", "none"} for _, flags in sessions),
    }
    return [
        Check(f"Cookie / {name}", "REVIEW" if count else "PASS", f"Требуется проверка для {count} из {len(sessions)} заголовков Set-Cookie.")
        for name, count in counts.items()
    ]


def inspect(target: SplitResult, opener: OpenerDirector, timeout: float, session_names: AbstractSet[str]) -> Report:
    shown_url = target._replace(query="").geturl()
    current = target
    chain = []
    cookies = []
    visited = set()
    try:
        for _ in range(MAX_REDIRECTS + 1):
            current_url = current.geturl()
            if current_url in visited:
                return Report(shown_url, chain, [Check("Редирект", "ERROR", "Обнаружена петля редиректов.")])
            visited.add(current_url)
            request = Request(current_url, headers={"User-Agent": "SiteBaseline/1.0"}, method="GET")
            try:
                response = opener.open(request, timeout=timeout)
            except HTTPError as error:
                response = error
            with response:
                status = response.code
                headers = response.headers
            chain.append(status)
            cookies.extend((current.scheme, header) for header in headers.get_all("Set-Cookie", []))

            if status not in REDIRECT_CODES:
                break
            location = headers.get("Location")
            if not location:
                return Report(shown_url, chain, [Check("Редирект", "ERROR", "Сервер не указал Location.")])
            try:
                destination = parse_url(urljoin(current_url, location))
            except ValueError:
                return Report(shown_url, chain, [Check("Редирект", "ERROR", "Недопустимый URL в Location.")])
            if not redirect_allowed(current, destination):
                return Report(shown_url, chain, [
                    Check("Редирект", "REVIEW", "Переход на другой хост или порт либо понижение до HTTP остановлены."),
                    *check_cookies(cookies, session_names),
                ])
            current = destination
        else:
            return Report(shown_url, chain, [Check("Редирект", "ERROR", f"Больше {MAX_REDIRECTS} переходов.")])
    except (URLError, OSError, ValueError, http.client.HTTPException) as error:
        reason = error.reason if isinstance(error, URLError) else error
        if isinstance(reason, ssl.SSLCertVerificationError):
            detail = "Не удалось подтвердить TLS-сертификат. Проверь имя хоста, срок и цепочку доверия."
        elif isinstance(reason, TimeoutError):
            detail = "Истекло время ожидания ответа."
        else:
            detail = f"Соединение не проверено ({type(reason).__name__}). Проверь URL, DNS и доступ из сети."
        TRACE.info(detail, exc_info=True, extra={"phase": "HTTP"})
        return Report(shown_url, chain, [Check("Соединение", "ERROR", detail)])

    http_status = "PASS" if 200 <= status < 300 else "REVIEW" if status < 500 else "ERROR"
    checks = [Check("Ответ сервера", http_status, f"HTTP {status}.")]
    if current.scheme == "https":
        detail = "Получен HTTPS-ответ с проверкой сертификата."
        if target.scheme == "http":
            detail += " Начальный HTTP-запрос перенаправлен на HTTPS."
        checks.append(Check("HTTPS", "PASS", detail))
    else:
        checks.append(Check("HTTPS", "REVIEW", "Ответ получен по HTTP."))
    checks.extend(check_headers(headers, current.scheme))
    checks.extend(check_cookies(cookies, session_names))
    return Report(shown_url, chain, checks)


def save_reports(reports: list[Report], folder: Path) -> tuple[Path, Path]:
    folder.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    stem = now.strftime("baseline_%Y%m%d_%H%M%S_%fZ")
    json_file = folder / f"{stem}.json"
    markdown_file = folder / f"{stem}.md"
    data = {"created_at": now.isoformat(), "targets": [asdict(report) for report in reports]}
    json_file.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    lines = ["# Проверка сайтов", "", f"Дата UTC — {now.isoformat()}", ""]
    for i, report in enumerate(reports, 1):
        url = report.url.replace("`", "%60")
        chain = " → ".join(map(str, report.http_chain)) or "ответа нет"
        lines.extend([f"## Адрес {i}", "", f"`{url}`", "", f"Цепочка HTTP — {chain}", ""])
        lines.extend(f"- **{check.status} · {check.name}** — {check.detail}" for check in report.checks)
        lines.append("")
    markdown_file.write_text("\n".join(lines), encoding="utf-8")
    return json_file, markdown_file


def main(argv: list[str] | None = None, *, prog: str | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=prog,
        description=__doc__,
        epilog="Код завершения 0 — замечаний нет, 1 — есть замечания, 2 — ошибка запуска или проверки.",
    )
    parser.add_argument("urls", nargs="*", metavar="URL", help="Один или несколько адресов, включая путь к странице.")
    parser.add_argument("--url-list", type=Path, help="UTF-8 файл с одним URL на строку.")
    parser.add_argument("--session-cookie", action="append", default=[], metavar="NAME",
                        help="Дополнительное имя сессионной cookie. Можно указать несколько раз.")
    parser.add_argument("--ca-file", type=Path, help="PEM с дополнительными доверенными сертификатами.")
    parser.add_argument("--timeout", type=float, default=8, help="Таймаут одного запроса в секундах.")
    parser.add_argument("--out", type=Path, default=Path("logs/baseline"), help="Каталог JSON и Markdown отчётов.")
    args = parser.parse_args(argv)
    TRACE.info("Проверяю параметры подключения", extra={"phase": "Настройки", "progress": True})
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout должен быть положительным числом.")
    urls = args.urls
    if args.url_list:
        try:
            lines = args.url_list.read_text(encoding="utf-8-sig").splitlines()
        except (OSError, UnicodeError):
            parser.error("Не удалось прочитать файл --url-list в UTF-8.")
        urls += [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]
    if not urls:
        parser.error("Укажи хотя бы один URL или передай файл --url-list.")
    targets = []
    for i, url in enumerate(urls, 1):
        try:
            targets.append(parse_url(url))
        except ValueError:
            parser.error(f"Некорректный адрес №{i}. Нужен URL http:// или https:// без логина и пароля.")

    try:
        ssl_context = ssl.create_default_context()
        if args.ca_file:
            ssl_context.load_verify_locations(cafile=str(args.ca_file))
    except OSError:
        parser.error("Не удалось загрузить сертификаты TLS. Проверь путь и формат PEM.")
    opener = build_opener(InspectRedirects(), HTTPSHandler(context=ssl_context))
    names = SESSION_NAMES.union(name.strip().lower() for name in args.session_cookie)
    reports = []
    for number, target in enumerate(targets, 1):
        TRACE.info("Запрос %s/%s · %s", number, len(targets), target.hostname,
                   extra={"phase": "HTTP", "progress": True})
        report = inspect(target, opener, args.timeout, names)
        reports.append(report)
        TRACE.info("Коды HTTP: %s", report.http_chain or "ответ отсутствует", extra={"phase": "Анализ"})
        for check in report.checks:
            TRACE.debug("%s · %s", check.status, check.name)
    for report in reports:
        print(report.url)
        for check in report.checks:
            print(f"  {check.status:<8} {check.name} — {check.detail}")
    try:
        TRACE.info("Сохраняю JSON и Markdown", extra={"phase": "Запись", "progress": True})
        for path in save_reports(reports, args.out):
            TRACE.info("Отчёт: %s", path)
            print(path)
    except OSError:
        TRACE.info("Не удалось сохранить отчёт.", exc_info=True)
        print("Не удалось сохранить отчёт. Проверь доступ к каталогу --out.", file=sys.stderr)
        return 2
    statuses = {check.status for report in reports for check in report.checks}
    return 2 if "ERROR" in statuses else 1 if "REVIEW" in statuses else 0


if __name__ == "__main__":
    raise SystemExit(main())
