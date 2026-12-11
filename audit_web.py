"""Transport, scope and ordinary sign-in for the diagnostic commands."""

import http.client
import http.cookiejar
import json
import logging
import math
import re
import ssl
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from email.message import Message
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, unquote, urlencode, urljoin
from urllib.request import HTTPCookieProcessor, HTTPSHandler, Request, build_opener

from site_baseline import InspectRedirects, MAX_REDIRECTS, REDIRECT_CODES, parse_url, redirect_allowed


BODY_LIMIT = 1024 * 1024
ACTION_PATH = re.compile(
    r"(?i)(?:^|[/._-])(?:log[-_]?out|sign[-_]?out|delete|remove|purge|destroy|"
    r"disable|reset|unsubscribe|activate|confirm|checkout|purchase)(?:$|[/._-])"
)
ENV_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


TRACE = logging.getLogger("portswigger.run.http")


class AuditError(Exception):
    """A message safe to print or to place in the report."""


def read_env(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    values = {}
    try:
        with path.open(encoding="utf-8-sig") as file:
            for number, line in enumerate(file, 1):
                line = line.rstrip("\r\n")
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                key, sep, value = line.partition("=")
                key = key.strip()
                if not sep or not ENV_KEY.fullmatch(key) or key in values:
                    raise AuditError(f"Некорректная или повторная переменная env в строке {number}.")
                values[key] = value
    except (OSError, UnicodeError) as error:
        raise AuditError("Не удалось прочитать файл env в UTF-8.") from error
    return values


def origin(url: str) -> tuple[str, str, int]:
    parsed = parse_url(url)
    return parsed.scheme, parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)


def clean_path(value: str) -> str:
    decoded = unquote(value)
    if (
        unquote(decoded) != decoded or "\\" in decoded
        or any(ord(char) < 32 or ord(char) == 127 for char in decoded)
        or decoded.startswith("//") or any(piece in {".", ".."} for piece in decoded.split("/"))
    ):
        raise ValueError("invalid path")
    return str(PurePosixPath("/" + decoded.lstrip("/")))


def text_list(value: object, key: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise AuditError(f"Поле {key} должно содержать список непустых строк.")
    return tuple(value)


@dataclass(frozen=True)
class Site:
    base: str
    starts: tuple[str, ...]
    allowed_paths: tuple[str, ...]
    excluded_paths: tuple[str, ...]
    query_keys: tuple[str, ...]
    session_names: tuple[str, ...]
    max_requests: int
    max_depth: int
    delay: float
    timeout: float
    ca_file: Path | None
    auth: dict

    def in_origin(self, url: str) -> bool:
        source = origin(self.base)
        destination = origin(url)
        return destination == source or (
            self.auth.get("mode", "none") == "none"
            and source == ("http", destination[1], 80)
            and destination[0::2] == ("https", 443)
        )

    def allowed(self, url: str, *, discovered: bool = False, navigation: bool = True) -> bool:
        try:
            if not self.in_origin(url):
                return False
            parsed = parse_url(url)
            path = clean_path(parsed.path or "/")
            if navigation and ACTION_PATH.search(path):
                return False
            if discovered and any(
                key not in self.query_keys for key, _ in parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=50)
            ):
                return False
        except ValueError:
            return False
        def matches(prefix: str) -> bool:
            return prefix == "/" or path == prefix or path.startswith(prefix + "/")
        return any(map(matches, self.allowed_paths)) and not any(map(matches, self.excluded_paths))


def load_site(path: Path | None, url: str | None) -> Site:
    data = {}
    if path:
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeError, ValueError) as error:
            raise AuditError("Не удалось прочитать профиль сайта в формате JSON.") from error
        if not isinstance(data, dict):
            raise AuditError("Профиль сайта должен быть объектом JSON.")
    try:
        root = parse_url(data.get("origin") or url or "")
        if path and (root.path not in {"", "/"} or root.query):
            raise ValueError
        base = root._replace(path="/", query="").geturl()
        allowed_paths = text_list(data.get("allow_paths", ["/"]), "allow_paths")
        excluded_paths = text_list(data.get("exclude_paths", []), "exclude_paths")
        if not all(item.startswith("/") and "?" not in item and "#" not in item for item in (*allowed_paths, *excluded_paths)):
            raise ValueError
        allowed = tuple(clean_path(prefix) for prefix in allowed_paths)
        excluded = tuple(clean_path(prefix) for prefix in excluded_paths)
    except (ValueError, TypeError, AttributeError) as error:
        raise AuditError("Укажи корректный URL или origin сайта и допустимые префиксы путей.") from error

    requests = data.get("max_requests", 200)
    depth = data.get("max_depth", 5)
    delay = data.get("delay_seconds", 1)
    timeout = data.get("timeout_seconds", 8)
    if type(requests) is not int or not 1 <= requests <= 10000 or type(depth) is not int or not 0 <= depth <= 50:
        raise AuditError("max_requests должен быть от 1 до 10000, max_depth от 0 до 50.")
    if (
        type(delay) not in {int, float} or not 0 <= delay <= 60
        or type(timeout) not in {int, float} or not 0 < timeout <= 120
    ):
        raise AuditError("Некорректный таймаут или задержка между запросами.")
    ca_file = data.get("ca_file")
    if ca_file is not None and (not isinstance(ca_file, str) or not ca_file):
        raise AuditError("ca_file должен содержать путь к PEM.")
    auth = data.get("auth", {})
    if not isinstance(auth, dict) or auth.get("mode", "none") not in ("none", "form", "cookie", "bearer"):
        raise AuditError("Допустимые режимы входа — none, form, cookie и bearer.")
    if auth.get("mode", "none") != "none" and root.scheme != "https":
        raise AuditError("Для авторизованной проверки укажи HTTPS origin.")
    starts = list(text_list(data.get("start_urls", ["/"] if url is None else []), "start_urls"))
    if url is not None:
        starts.insert(0, url)
    if not starts:
        raise AuditError("Укажи хотя бы одну начальную страницу.")
    try:
        initial = tuple(parse_url(urljoin(base, item)).geturl() for item in starts)
    except ValueError as error:
        raise AuditError("Некорректный начальный адрес в профиле.") from error
    return Site(
        base, initial, allowed, excluded, text_list(data.get("navigation_query_keys", []), "navigation_query_keys"),
        text_list(data.get("session_cookie_names", []), "session_cookie_names"), requests, depth,
        float(delay), float(timeout), (path.parent / ca_file) if ca_file else None, auth,
    )


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[tuple[dict, list[dict]]] = []
        self.current: list[dict] | None = None

    def handle_starttag(self, tag, attrs):
        data = dict(attrs)
        if tag == "a" and data.get("href"):
            self.links.append(data["href"])
        if tag == "form":
            self.current = []
            self.forms.append((data, self.current))
        if tag == "input" and self.current is not None and data.get("name") and "disabled" not in data:
            self.current.append(data)

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


def parse_page(body: str) -> Page:
    page = Page()
    try:
        page.feed(body)
        page.close()
    except (ValueError, AssertionError):
        pass
    return page


@dataclass(frozen=True)
class SavedResponse:
    path: str
    size: int
    complete: bool | None
    representation: str


class ResponseArchive:
    def __init__(self, staged: Path) -> None:
        self.folder = staged / "responses"
        self.count = 0

    def next_path(self) -> Path:
        self.folder.mkdir(exist_ok=True)
        self.count += 1
        return self.folder / f"{self.count:04d}.body"

    def save_har(self, body: bytes, representation: str) -> SavedResponse:
        path = self.next_path()
        path.write_bytes(body)
        return SavedResponse(f"responses/{path.name}", len(body), None, representation)

    def read_live(self, response, method: str) -> tuple[bytes, SavedResponse, str]:
        prefix = bytearray()
        size = 0
        issue = ""
        try:
            path = self.next_path()
            with path.open("xb") as file:
                while True:
                    try:
                        block = response.read(64 * 1024)
                    except (OSError, http.client.HTTPException) as error:
                        issue = f"Ответ оборвался при чтении тела ({type(error).__name__})."
                        block = error.partial if isinstance(error, http.client.IncompleteRead) else b""
                    if block:
                        file.write(block)
                        size += len(block)
                        prefix.extend(block[: BODY_LIMIT + 1 - len(prefix)])
                    if issue or not block:
                        break
        except OSError as error:
            raise AuditError("Не удалось записать тело HTTP-ответа в каталог responses.") from error

        expected = response.headers.get("Content-Length", "")
        expects_body = method != "HEAD" and response.code not in {204, 304} and response.code >= 200
        declared_length = isinstance(expected, str) and re.fullmatch(r"[0-9]{1,20}", expected)
        if not issue and expects_body and declared_length and not response.headers.get("Transfer-Encoding"):
            if size != int(expected):
                issue = "Размер полученного тела не совпал с Content-Length."
        saved = SavedResponse(f"responses/{path.name}", size, not issue, "http-body")
        return bytes(prefix), saved, issue


@dataclass
class Observation:
    url: str
    method: str = "GET"
    http_status: int = 0
    headers: Message = field(default_factory=Message)
    body: str = ""
    har_index: int | None = None
    issue: str = ""
    issue_status: str = "ERROR"
    partial: bool = False
    headers_available: bool = True
    saved: SavedResponse | None = None


class Session:
    def __init__(self, site: Site) -> None:
        self.site = site
        self.remaining = site.max_requests
        self.last_request = -math.inf
        self.archive: ResponseArchive | None = None
        self.auth_headers: dict[str, str] = {}
        self.jar = http.cookiejar.CookieJar()
        try:
            context = ssl.create_default_context()
            if site.ca_file:
                context.load_verify_locations(cafile=str(site.ca_file))
        except OSError as error:
            raise AuditError("Не удалось загрузить сертификаты TLS из профиля.") from error
        self.opener = build_opener(InspectRedirects(), HTTPSHandler(context=context), HTTPCookieProcessor(self.jar))

    def request(self, url: str, method: str = "GET", data: bytes | None = None) -> Observation:
        if not self.remaining:
            return Observation(url, method, issue="Исчерпан лимит запросов.")
        if not self.site.in_origin(url):
            return Observation(url, method, issue="Адрес за пределами origin сайта.")
        self.remaining -= 1
        pause = self.site.delay - (time.monotonic() - self.last_request)
        if pause > 0:
            time.sleep(pause)
        self.last_request = time.monotonic()
        headers = {"User-Agent": "SiteAuditDiagnostics/1.0", "Accept-Encoding": "identity", **self.auth_headers}
        try:
            req = Request(url, data=data, method=method, headers=headers)
            try:
                response = self.opener.open(req, timeout=self.site.timeout)
            except HTTPError as error:
                response = error
            with response:
                if self.archive is None:
                    raw = response.read(BODY_LIMIT + 1)
                    saved, issue = None, ""
                else:
                    raw, saved, issue = self.archive.read_live(response, method)
                charset = response.headers.get_content_charset() or "utf-8"
                try:
                    body = raw[:BODY_LIMIT].decode(charset, errors="replace")
                except LookupError:
                    body = raw[:BODY_LIMIT].decode("utf-8", errors="replace")
                return Observation(url, method, response.code, response.headers, body,
                                   issue=issue, partial=bool(issue) or len(raw) > BODY_LIMIT, saved=saved)
        except (URLError, OSError, ValueError, http.client.HTTPException) as error:
            reason = error.reason if isinstance(error, URLError) else error
            if isinstance(reason, ssl.SSLCertVerificationError):
                issue = "Проверка TLS-сертификата не прошла."
            elif isinstance(reason, TimeoutError):
                issue = "Истекло время ожидания ответа."
            else:
                issue = "Не удалось получить HTTP-ответ."
            TRACE.info("%s · %s (%s)", method, issue, type(reason).__name__, exc_info=True,
                       extra={"phase": "HTTP"})
            return Observation(url, method, issue=issue)

    def visit(self, url: str, *, login: bool = False) -> list[Observation]:
        responses = []
        seen = set()
        for _ in range(MAX_REDIRECTS + 1):
            seen.add(url)
            observation = self.request(url)
            responses.append(observation)
            if observation.issue or observation.http_status not in REDIRECT_CODES:
                return responses
            location = observation.headers.get("Location")
            if not location:
                observation.issue = "В ответе редиректа отсутствует Location."
                return responses
            try:
                next_url = parse_url(urljoin(url, location)).geturl()
                permitted = redirect_allowed(parse_url(url), parse_url(next_url)) and (
                    self.site.in_origin(next_url) and not ACTION_PATH.search(clean_path(parse_url(next_url).path or "/"))
                    if login else self.site.allowed(next_url, discovered=True)
                )
            except ValueError:
                permitted = False
            if not permitted:
                observation.issue = "Переход за пределы разрешённой области или на HTTP остановлен."
                observation.issue_status = "REVIEW"
                return responses
            if next_url in seen:
                observation.issue = "Обнаружена петля редиректов."
                return responses
            url = next_url
        responses[-1].issue = "Достигнут предел переходов."
        return responses

    def login(self, values: dict[str, str]) -> None:
        auth = self.site.auth
        mode = auth.get("mode", "none")
        if mode == "none":
            return

        def required(source: dict, key: str) -> str:
            value = source.get(key)
            if not isinstance(value, str) or not value:
                raise AuditError(f"Для входа заполни поле {key}.")
            return value

        def local(key: str) -> str:
            try:
                url = parse_url(urljoin(self.site.base, required(auth, key))).geturl()
                if self.site.in_origin(url):
                    return url
            except ValueError:
                pass
            raise AuditError(f"Поле {key} должно вести на HTTPS origin из профиля.")

        probe = local("probe_path")
        marker = required(auth, "success_marker")
        if mode == "form":
            login_page = local("login_path")
            destination = local("submit_path")
            username = required(values, "AUDIT_USERNAME")
            password = required(values, "AUDIT_PASSWORD")
            user_field = required(auth, "username_field")
            password_field = required(auth, "password_field")
            if user_field == password_field:
                raise AuditError("Поля логина и пароля должны иметь разные имена.")
            try:
                action_path = clean_path(parse_url(destination).path or "/")
            except ValueError as error:
                raise AuditError("Недопустимый путь формы входа.") from error
            if ACTION_PATH.search(action_path):
                raise AuditError("Укажи URL обычного входа в submit_path.")
            form = self.visit(login_page, login=True)[-1]
            if not 200 <= form.http_status < 300 or form.issue:
                raise AuditError("Не удалось открыть страницу входа.")
            fields = None
            for attrs, inputs in parse_page(form.body).forms:
                action = attrs.get("action") or form.url
                try:
                    target = parse_url(urljoin(form.url, action)).geturl()
                except ValueError:
                    continue
                names = {item["name"] for item in inputs}
                if (
                    target == destination and (attrs.get("method") or "").lower() == "post"
                    and (attrs.get("enctype") or "application/x-www-form-urlencoded").lower()
                    == "application/x-www-form-urlencoded"
                    and {user_field, password_field} <= names
                ):
                    if fields is not None:
                        raise AuditError("Найдено несколько подходящих форм входа.")
                    fields = {
                        item["name"]: item.get("value") or "" for item in inputs
                        if (item.get("type") or "").lower() == "hidden"
                    }
            if fields is None:
                raise AuditError("Форма входа не совпала с настройками профиля.")
            fields.update({user_field: username, password_field: password})
            sign_in = self.request(destination, "POST", urlencode(fields).encode("ascii"))
            if sign_in.issue or not 200 <= sign_in.http_status < 400:
                raise AuditError("Обычный вход через форму завершился ошибкой.")
        else:
            key = "AUDIT_SESSION_COOKIE" if mode == "cookie" else "AUDIT_BEARER_TOKEN"
            value = required(values, key)
            if any(not 32 <= ord(char) < 127 for char in value):
                raise AuditError(f"Некорректное значение {key}.")
            if mode == "cookie":
                self.auth_headers["Cookie"] = value
            else:
                self.auth_headers["Authorization"] = "Bearer " + value
        result = self.visit(probe, login=True)[-1]
        if result.issue or not 200 <= result.http_status < 300 or marker not in result.body:
            raise AuditError("Тестовая сессия не прошла проверку входа.")


def crawl(session: Session, skipped: Counter):
    site = session.site
    queue = deque((url, 0) for url in dict.fromkeys(site.starts))
    scheduled = {url for url, _ in queue}
    visited = set()
    while queue and session.remaining:
        url, depth = queue.popleft()
        if url in visited:
            continue
        if not site.allowed(url):
            skipped["вне разрешённой области"] += 1
            continue
        responses = session.visit(url)
        visited.update(item.url for item in responses)
        yield from responses
        page = responses[-1]
        if page.issue or not 200 <= page.http_status < 300 or page.headers.get_content_type() != "text/html":
            continue
        for link in parse_page(page.body).links:
            try:
                destination = parse_url(urljoin(page.url, link)).geturl()
            except ValueError:
                skipped["недопустимая ссылка"] += 1
                continue
            if destination in scheduled or destination in visited:
                continue
            if not site.allowed(destination, discovered=True):
                skipped["вне разрешённой области или параметров"] += 1
                continue
            if depth >= site.max_depth:
                skipped["предел глубины"] += 1
                continue
            if len(queue) >= site.max_requests:
                skipped["предел очереди"] += 1
                continue
            scheduled.add(destination)
            queue.append((destination, depth + 1))
    if queue:
        skipped["предел запросов"] += len(queue)
