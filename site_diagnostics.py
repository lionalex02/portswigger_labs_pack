#!/usr/bin/env python3
"""Пассивная диагностика сайта, разбор HAR и инструкции по результатам."""

import argparse
import logging
import base64
import binascii
import hashlib
import json
import os
import re
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

from audit_web import AuditError, BODY_LIMIT, Observation, ResponseArchive, Session, crawl, load_site, read_env
from site_baseline import REDIRECT_CODES, SESSION_NAMES, Check, check_cookies, check_headers, parse_url


TRACE = logging.getLogger("portswigger.run.diagnostics")
HAR_LIMIT = 25 * 1024 * 1024
SENSITIVE_HEADER = re.compile(r"cookie|auth|token|api[-_]?key|session|secret|password|credential", re.I)
HTTP_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
DEBUG_MARKERS = {
    "PHP": re.compile(r"(?:fatal error|uncaught (?:error|exception)).{0,1800}(?:stack trace:|on line \d+|\bin .+?:\d+)", re.I | re.S),
    "PHP Warning/PDOException": re.compile(r"\b(?:PHP Warning|PDOException)\b", re.I),
    "Python": re.compile(r"Traceback \(most recent call last\):\s+File [^\n]{1,400}, line \d+"),
    "Java": re.compile(r"(?:Exception|Error):[^\n]{0,400}\n\s+at [\w.$]+\([^)\n]+\.java:\d+\)"),
}
DEBUG_PAGE_MARKERS = {
    "phpinfo": re.compile(r"<title[^>]*>\s*phpinfo\(\)\s*</title>|phpinfo\(\).{0,800}PHP Version", re.I | re.S),
    "Werkzeug Debugger": re.compile(r"<title[^>]*>[^<]{0,250}Werkzeug Debugger\s*</title>", re.I),
    "Symfony Web Profiler": re.compile(r"<title[^>]*>[^<]{0,250}Symfony Web Profiler\s*</title>", re.I),
}
TOKEN_SEGMENT = re.compile(r"(?i)(?:[a-z0-9_-]{24,}|[0-9a-f]{8}(?:-[0-9a-f]+){3,})\Z")


@dataclass(frozen=True)
class Rule:
    title: str
    inspect: str
    fix: str
    labs: tuple[tuple[str, str], ...] = ()


RULES = {
    "http.status": Rule("Ответ сервера", "Проверь код состояния ответа.", "Устрани ошибки сервера и проверь доступность страницы для нужной роли."),
    "http.redirect": Rule("Редирект", "Посмотри код 3xx и заголовок Location.", "Настрой ожидаемый адрес перехода и убери петли редиректов."),
    "https.transport": Rule("HTTPS", "Проверь протокол запроса и действительность цепочки TLS.", "Включи HTTPS с доверенным сертификатом и настрой переход с HTTP."),
    "header.hsts": Rule("HSTS", "Проверь Strict-Transport-Security и положительный max-age в HTTPS-ответе.", "Задай политику HSTS после проверки поддержки HTTPS для нужных хостов."),
    "header.nosniff": Rule("X-Content-Type-Options", "Найди X-Content-Type-Options со значением nosniff.", "Отправляй nosniff и корректный Content-Type."),
    "header.csp": Rule("CSP", "Найди действующий Content-Security-Policy в HTML-ответе.", "Разверни ограничивающую CSP, подходящую для скриптов и ресурсов страницы."),
    "header.frame": Rule("Защита от встраивания", "Проверь frame-ancestors в CSP либо X-Frame-Options.", "Ограничь, какие сайты могут встраивать страницу.", (
        ("Basic clickjacking with CSRF token protection", "https://portswigger.net/web-security/clickjacking/lab-basic-csrf-protected"),
    )),
    "header.referrer": Rule("Referrer-Policy", "Проверь значение Referrer-Policy.", "Задай политику, ограничивающую передачу Referer между сайтами."),
    "cookie.session": Rule("Сессионные cookie", "Проверь, что ответ устанавливает ожидаемую сессионную cookie.", "Уточни имя сессионной cookie и проверь ответ после обычного входа."),
    "cookie.secure": Rule("Cookie / Secure по HTTPS", "Проверь Secure в Set-Cookie и протокол ответа.", "Устанавливай сессионную cookie с Secure через HTTPS."),
    "cookie.httponly": Rule("Cookie / HttpOnly", "Найди HttpOnly в Set-Cookie сессионной cookie.", "Включи HttpOnly для сессионной cookie.", (
        ("Exploiting cross-site scripting to steal cookies", "https://portswigger.net/web-security/cross-site-scripting/exploiting/lab-stealing-cookies"),
    )),
    "cookie.samesite": Rule("Cookie / SameSite", "Проверь явное значение SameSite в Set-Cookie.", "Задай SameSite согласно штатному сценарию сессии и входа."),
    "response.debug": Rule("Отладочная информация", "Проверь тело обычного ответа на сообщения об исключениях и стеки.", "Показывай общую страницу ошибки. Подробности оставляй в журнале приложения.", (
        ("Information disclosure in error messages", "https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-error-messages"),
    )),
    "response.debug-page": Rule("Публичная страница диагностики",
        "В теле полученного ответа проверь подпись инструмента диагностики. В отчёте достаточно названия инструмента.",
        "Ожидается ответ приложения без отладочного интерфейса и диагностических данных.", (
            ("Information disclosure on debug page", "https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-on-debug-page"),
        )),
}
RULE_BY_NAME = {rule.title: key for key, rule in RULES.items()}


class Redactor:
    def __init__(self, values: dict[str, str]) -> None:
        secrets = {value for key, value in values.items() if key.startswith("AUDIT_") and value}
        secrets.update(
            pair.partition("=")[2].strip() for pair in values.get("AUDIT_SESSION_COOKIE", "").split(";")
            if pair.partition("=")[2].strip()
        )
        self.secrets = sorted(secrets, key=len, reverse=True)

    def response_headers(self, headers) -> list[dict]:
        result = []
        for name, value in headers.raw_items():
            if SENSITIVE_HEADER.search(name) or name.lower() in {"location", "content-location", "refresh", "link"}:
                value = "[redacted]"
            else:
                for secret in self.secrets:
                    value = value.replace(secret, "[redacted]")
            result.append({"name": name, "value": value})
        return result

    def url(self, value: str) -> tuple[str, bool]:
        parsed = parse_url(value)
        parts = []
        redact_next = False
        changed = False
        for part in parsed.path.split("/"):
            plain = unquote(part)
            private = redact_next or bool(TOKEN_SEGMENT.fullmatch(plain)) or any(secret in plain for secret in self.secrets)
            parts.append("[redacted]" if private and part else part)
            changed |= bool(private and part)
            redact_next = plain.lower() in {"token", "reset", "reset-password", "invitation", "invite", "verify"}
        shown = parsed._replace(path="/".join(parts), query="", fragment="").geturl()
        return shown, not changed and not parsed.query


def load_har(path: Path, site, skipped: Counter, *, archive=None, index_filter=None, url_filter=None):
    try:
        with path.open("rb") as file:
            data = file.read(HAR_LIMIT + 1)
        if len(data) > HAR_LIMIT:
            raise AuditError("HAR больше 25 МиБ. Экспортируй нужную часть истории.")
        entries = json.loads(data.decode("utf-8-sig"))["log"]["entries"]
    except (OSError, UnicodeError, ValueError, KeyError, TypeError) as error:
        raise AuditError("Не удалось прочитать HAR. Нужен JSON с log.entries.") from error
    if not isinstance(entries, list):
        raise AuditError("Поле log.entries в HAR должно быть списком.")
    if len(entries) > 5000:
        raise AuditError("В HAR больше 5000 записей. Экспортируй нужную часть истории.")
    for index, entry in enumerate(entries, 1):
        try:
            request, response = entry["request"], entry["response"]
            url = parse_url(request["url"]).geturl()
            status, method = response["status"], request["method"]
            if type(status) is not int or not 100 <= status <= 599 or not re.fullmatch(r"[A-Z]{1,12}", method):
                raise ValueError
        except (KeyError, AttributeError, TypeError, ValueError):
            skipped["неполная запись HAR"] += 1
            continue
        if not site.allowed(url, navigation=False):
            skipped["запись HAR вне области"] += 1
            continue
        if (index_filter is not None and index_filter != index) or (url_filter is not None and url_filter != url):
            continue
        observation = Observation(url, method, status, har_index=index)
        fields = response.get("headers")
        observation.headers_available = bool(fields) and isinstance(fields, list)
        for item in fields if isinstance(fields, list) else ():
            if not isinstance(item, dict):
                continue
            name, value = item.get("name"), item.get("value")
            if (
                isinstance(name, str) and HTTP_HEADER_NAME.fullmatch(name) and isinstance(value, str)
                and len(value) <= 65536 and "\n" not in value and "\r" not in value
            ):
                observation.headers[name] = value
        content = response.get("content")
        if isinstance(content, dict):
            mime = content.get("mimeType")
            if isinstance(mime, str) and "Content-Type" not in observation.headers and re.fullmatch(r"[\w.+-]+/[\w.+-]+", mime):
                observation.headers["Content-Type"] = mime
            body = content.get("text")
            if isinstance(body, str):
                if content.get("encoding") == "base64":
                    try:
                        raw = base64.b64decode(body, validate=True)
                    except (ValueError, binascii.Error):
                        skipped["повреждённое тело HAR"] += 1
                    else:
                        observation.body = raw[:BODY_LIMIT].decode("utf-8", errors="replace")
                        observation.partial = len(raw) > BODY_LIMIT
                        if archive is not None:
                            observation.saved = archive.save_har(raw, "har-base64")
                else:
                    observation.body = body[:BODY_LIMIT]
                    observation.partial = len(body) > BODY_LIMIT
                    if archive is not None:
                        observation.saved = archive.save_har(body.encode("utf-8", errors="surrogatepass"), "har-text-utf8")
        yield observation


def assess(observation: Observation, selected: str | None, session_names, *, include_all=False) -> list[dict]:
    url = parse_url(observation.url)
    checks = []
    status = observation.http_status
    if status:
        result = "PASS" if 200 <= status < 400 else "REVIEW" if status < 500 else "ERROR"
        checks.append(Check("Ответ сервера", result, f"HTTP {status}."))
    if observation.issue:
        title = "HTTPS" if "TLS-сертификата" in observation.issue else "Редирект" if 300 <= status < 400 else "Ответ сервера"
        checks = [check for check in checks if check.name != title]
        checks.append(Check(title, observation.issue_status, observation.issue))
    elif status in REDIRECT_CODES:
        if observation.har_index is None:
            checks.append(Check("Редирект", "PASS", "Переход остался в разрешённой области."))
        else:
            checks.append(Check("Редирект", "SKIPPED", "В HAR зафиксирован код перехода. Повторный запрос не отправлялся."))
    if status and status not in REDIRECT_CODES:
        if observation.har_index is not None:
            checks.append(Check("HTTPS", "SKIPPED", "В HAR виден протокол, доверие к сертификату требуется проверить отдельно."))
        elif url.scheme == "https":
            checks.append(Check("HTTPS", "PASS", "HTTPS-ответ получен с проверкой сертификата."))
        else:
            checks.append(Check("HTTPS", "REVIEW", "Ответ получен по HTTP."))
        if observation.headers_available:
            checks.extend(check_headers(observation.headers, url.scheme))
        else:
            checks.extend(
                Check(rule.title, "SKIPPED", "В HAR отсутствуют заголовки ответа.")
                for key, rule in RULES.items() if key.startswith("header.")
            )
        markers = [label for label, pattern in DEBUG_MARKERS.items() if pattern.search(observation.body)]
        if markers:
            checks.append(Check("Отладочная информация", "REVIEW", "Признак стека или сообщения об исключении — " + ", ".join(markers) + "."))
        elif not observation.body or observation.partial:
            checks.append(Check("Отладочная информация", "SKIPPED", "Тело ответа отсутствует или получено частично."))
        else:
            detail = f"В полученном HTTP {status} известных признаков диагностики нет."
            if 200 <= status < 300:
                detail += " Вывод касается этого ответа. Для оценки обработки ошибок нужен штатный ответ 4xx/5xx."
            checks.append(Check("Отладочная информация", "PASS", detail))
        debug_pages = [label for label, pattern in DEBUG_PAGE_MARKERS.items() if pattern.search(observation.body)]
        if debug_pages:
            checks.append(Check("Публичная страница диагностики", "REVIEW", "Признаки отладочной страницы — " + ", ".join(debug_pages) + "."))
        elif not observation.body or observation.partial:
            checks.append(Check("Публичная страница диагностики", "SKIPPED", "Тело ответа отсутствует или получено частично."))
        else:
            checks.append(Check("Публичная страница диагностики", "PASS", "В этом ответе нет известных признаков отладочной страницы."))
    if status:
        raw_cookies = observation.headers.get_all("Set-Cookie", [])
        flags = check_cookies([(url.scheme, value) for value in raw_cookies], session_names)
        if flags[0].name != "Сессионные cookie":
            checks.append(Check("Сессионные cookie", "OBSERVED", "Ответ устанавливает известную сессионную cookie."))
        checks.extend(flags)
    results = [{"rule": RULE_BY_NAME[c.name], "status": c.status, "detail": c.detail} for c in checks]
    if selected:
        relevant = [result for result in results if result["rule"] == selected]
        return relevant or [{
            "rule": selected, "status": "ERROR" if not status and observation.issue else "SKIPPED",
            "detail": observation.issue or "В этом ответе нет данных для выбранного правила.",
        }]
    if include_all:
        by_rule = {result["rule"]: result for result in results}
        for rule in RULES.keys() - by_rule.keys():
            detail = "В полученном ответе нет данных для этого правила."
            if rule == "http.redirect" and status and status not in REDIRECT_CODES:
                detail = "Для этого ответа перенаправления не было."
            by_rule[rule] = {"rule": rule, "status": "SKIPPED", "detail": detail}
        return [by_rule[rule] for rule in RULES]
    return results


def make_report(observations, redactor, selected, names, skipped, invocation, *, include_all=False):
    findings = {}
    pages = []
    counts = Counter()
    for observation in observations:
        shown, can_repeat = redactor.url(observation.url)
        source = "har" if observation.har_index is not None else "live"
        results = assess(observation, selected, names, include_all=include_all)
        counts.update(result["status"] for result in results)
        page = {
            "url": shown, "source": source, "har_index": observation.har_index,
            "method": observation.method, "http_status": observation.http_status,
            "partial": observation.partial, "checks": results,
        }
        if observation.saved:
            page["response_body"] = {
                "file": observation.saved.path,
                "bytes": observation.saved.size,
                "complete": observation.saved.complete,
                "representation": observation.saved.representation,
            }
        if observation.headers_available and observation.http_status:
            page["response_headers"] = redactor.response_headers(observation.headers)
        pages.append(page)
        TRACE.debug("Ответ %s · %s · HTTP %s · неполный: %s", len(pages), source,
                    observation.http_status or "нет", observation.partial, extra={"phase": "Анализ"})
        if observation.issue:
            TRACE.info("Ответ %s · %s", len(pages), observation.issue, extra={"phase": "HTTP"})
        for result in results:
            if result["status"] in {"REVIEW", "ERROR"}:
                TRACE.debug("Ответ %s · %s · %s", len(pages), result["status"], result["rule"],
                            extra={"phase": "Анализ"})
        for result in results:
            if result["status"] not in {"ERROR", "REVIEW"}:
                continue
            rule = RULES[result["rule"]]
            key = "|".join((source, observation.method, shown, str(observation.har_index), result["rule"]))
            identifier = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
            previous = findings.get(identifier)
            if previous:
                previous_rank = previous["status"] == "ERROR", previous["replayable"]
                current_rank = result["status"] == "ERROR", can_repeat
                if previous_rank >= current_rank:
                    continue
            findings[identifier] = {
                **result, "id": identifier, "title": rule.title, "url": shown, "source": source,
                "http_status": observation.http_status,
                "har_index": observation.har_index, "method": observation.method, "replayable": can_repeat,
                "fix": rule.fix, "labs": [{"title": title, "url": url} for title, url in rule.labs],
            }
    return {
        "version": 1, "created_at": datetime.now(timezone.utc).isoformat(), "invocation": invocation,
        "coverage": {"responses": len(pages), "skipped": dict(skipped), "checks": dict(counts)},
        "findings": list(findings.values()), "pages": pages,
    }


def env_text(findings: list[dict]) -> str:
    lines = ["# Данные прогона SiteAudit. UTF-8, формат KEY=VALUE.", f"AUDIT_FINDING_COUNT={len(findings)}"]
    for number, item in enumerate(findings, 1):
        prefix = f"AUDIT_FINDING_{number}_"
        for key in ("id", "rule", "url", "source", "har_index"):
            value = item[key]
            lines.append(f"{prefix}{key.upper()}={value if value is not None else ''}")
        lines.append(f"{prefix}REPLAYABLE={int(item['replayable'])}")
    return "\n".join(lines) + "\n"


def find_item(path: Path, identifier: str) -> dict:
    values = read_env(path)
    match = next(
        (key[:-2] for key, value in values.items() if re.fullmatch(r"AUDIT_FINDING_\d+_ID", key) and value == identifier),
        None,
    )
    if not match:
        raise AuditError("ID находки отсутствует в findings.env.")
    item = {key.lower(): values.get(match + key, "") for key in ("RULE", "URL", "SOURCE", "HAR_INDEX", "REPLAYABLE")}
    if item["rule"] not in RULES or item["source"] not in {"live", "har"}:
        raise AuditError("Некорректная запись в findings.env.")
    if item["source"] == "har" and not re.fullmatch(r"[1-9][0-9]{0,3}", item["har_index"]):
        raise AuditError("В findings.env отсутствует номер записи HAR.")
    return item


def markdown_url(value: str) -> str:
    tick = chr(96)
    return tick + value.replace(tick, "%60").replace("\r", "").replace("\n", "") + tick


def quote_ps(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def render_guide(report: dict, findings_path: Path, chosen: str | None = None) -> str:
    findings = [item for item in report["findings"] if chosen is None or item["id"] == chosen]
    if chosen and not findings:
        raise AuditError("Указанная находка отсутствует в отчёте.")
    invocation = report["invocation"]
    lines = ["# Перепроверка в Burp", "", "Используй обычный запрос приложения и сравни ответ до и после исправления.", ""]
    if lab := invocation.get("lab"):
        lines.extend([f"Лабораторная — {lab.get('label', lab['name'])}.", ""])
    if not findings:
        lines.append("В этом прогоне нет карточек с замечаниями.")
        if invocation.get("lab") and report.get("pages"):
            lines.extend(["", "## Как сверить полученный ответ", ""])
            for page in report["pages"]:
                lines.extend([f"### {page['method']} {markdown_url(page['url'])} · HTTP {page['http_status'] or 'нет ответа'}", ""])
                for check in page["checks"]:
                    lines.extend([
                        "1. В Burp → Proxy → HTTP history выбери штатный запрос с этим методом и адресом.",
                        f"2. В Response сравни код HTTP и тело. {RULES[check['rule']].inspect}",
                        f"3. Сверь с отчётом. {check['status']} — {check['detail']}", "",
                    ])
            lines.append("Вывод относится к перечисленным HTTP-ответам.")
    for item in findings:
        rule = RULES[item["rule"]]
        lines.extend([
            f"## {rule.title} · {item['id']}", "", f"{item['method']} {markdown_url(item['url'])}", "",
            "1. Открой Burp → Proxy → HTTP history. Выбери запрос по методу и адресу выше. "
            "Если записи нет, выполни штатное действие в браузере Burp и открой появившийся запрос.",
            f"2. Перейди на вкладку Response. {rule.inspect}",
            f"3. Сравни со значениями из прогона. HTTP — {item.get('http_status') or 'см. отчёт'}; "
            f"наблюдение — {item['detail']}",
            f"4. После исправления повтори штатное действие и сравни новый ответ. Ожидание — {rule.fix}", "",
        ])
        command = [
            "py -3 -X utf8", quote_ps(".\\" + invocation["entrypoint"]),
            "check", "--finding", quote_ps(item["id"]), "--findings-env", quote_ps(str(findings_path)),
        ]
        if invocation.get("profile"):
            command.extend(("--profile", quote_ps(invocation["profile"])))
        if item["source"] == "har" and invocation.get("har"):
            command.extend(("--har", quote_ps(invocation["har"])))
        elif item["source"] == "live":
            if invocation.get("env_file"):
                command.extend(("--env-file", quote_ps(invocation["env_file"])))
            if not item["replayable"]:
                command.extend(("--url", quote_ps("<твой URL с нужными параметрами>")))
                lines.extend(["Подставь исходный URL со страницы. Параметры запроса скрыты в отчёте.", ""])
        lines.extend(["~~~powershell", " ".join(command), "~~~", ""])
    return "\n".join(lines) + "\n"


def render_report(report: dict) -> str:
    coverage = report["coverage"]
    counts = ", ".join(f"{key} — {value}" for key, value in sorted(coverage["checks"].items()))
    lines = ["# Проверка сайта", "", f"Ответов проверено — {coverage['responses']}.", f"Результаты — {counts or 'ответов нет'}.", ""]
    lines.extend(f"- Пропущено — {reason} ({count})" for reason, count in sorted(coverage["skipped"].items()))
    if coverage.get("access_denied"):
        lines.extend(["", f"Сервер ограничил доступ (HTTP 401/403) для {coverage['access_denied']} ответов. "
                           "Для закрытой области можно задать профиль входа или приложить HAR из авторизованной сессии."])
    if "lab_overview" in report:
        lines.extend(["", "[Результаты по лабораторным](labs.md)"])
    saved_pages = [page for page in report["pages"] if page.get("response_body")]
    if saved_pages:
        lines.extend(["", "## Сохранённые ответы", ""])
        for page in saved_pages:
            body = page["response_body"]
            state = " · получена только часть" if body["complete"] is False else ""
            lines.append(f"- {page['method']} {markdown_url(page['url'])} · HTTP {page['http_status']} · "
                         f"[тело ответа]({body['file']}) ({body['bytes']} байт){state}")
        lines.extend(["", "Заголовки каждого ответа находятся в report.json. Значения чувствительных заголовков скрыты."])
    invocation = report.get("invocation", {})
    if lab := invocation.get("lab"):
        lines.extend(["", f"Лабораторная — {lab.get('label', lab['name'])}.", ""])
    if invocation.get("rules") == "all" or invocation.get("lab"):
        lines.extend(["", "## Проверки по ответам", ""])
        for page in report["pages"]:
            lines.extend([f"### {page['method']} {markdown_url(page['url'])} · HTTP {page['http_status'] or 'нет ответа'}", ""])
            lines.extend(f"- {check['status']} · {check['rule']} · {check['detail']}" for check in page["checks"])
            lines.append("")
    for item in report["findings"]:
        rule = RULES[item["rule"]]
        lines.extend([
            "", f"## {rule.title} · {item['id']}", "",
            f"{item['status']} · {item['source']} · {item['method']} {markdown_url(item['url'])}", "",
            item["detail"], "", rule.fix, "",
        ])
        labs = " · ".join(f"[{name}]({url})" for name, url in rule.labs)
        lines.append(f"Связанные лабораторные — {labs}" if labs else "Прямого соответствия лабораторной нет.")
    return "\n".join(lines) + "\n"


def write_report(output: Path, report: dict, staged: Path) -> None:
    if output.exists() or output.is_symlink():
        raise AuditError("Каталог --out уже существует. Укажи новый каталог прогона.")
    output.parent.mkdir(parents=True, exist_ok=True)
    findings_path = output / "findings.env"
    artifacts = {
        "report.json": json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        "report.md": render_report(report),
        "burp.md": render_guide(report, findings_path),
        "findings.env": env_text(report["findings"]),
    }
    if "lab_overview" in report:
        from site_checker.lab_catalog import render_lab_overview

        artifacts["labs.md"] = render_lab_overview(report["lab_overview"], markdown_url)
    for name, contents in artifacts.items():
        with (staged / name).open("x", encoding="utf-8", newline="\n") as file:
            file.write(contents)
    os.rename(staged, output)


def build_parser(prog: str | None):
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    crawl_cmd = commands.add_parser("crawl", help="Обойти сайт и собрать отчёт.")
    check_cmd = commands.add_parser("check", help="Проверить все правила, одно правило или находку.")
    lab_cmd = commands.add_parser("lab", help="Выбрать защитную проверку по названию лабораторной.")
    lab_cmd.add_argument("name", nargs="?", help="ID скрипта, название лабораторной или фрагмент для --list.")
    lab_cmd.add_argument("--list", action="store_true", help="Показать каталог и статус проверок.")
    for command in (crawl_cmd, check_cmd, lab_cmd):
        command.add_argument("--url", help="Начальный URL или адрес проверяемой страницы.")
        command.add_argument("--profile", type=Path, help="Профиль сайта в JSON.")
        command.add_argument("--env-file", type=Path, help="Локальный файл учётных данных.")
        command.add_argument("--har", type=Path, help="Локальный HAR.")
        command.add_argument("--out", type=Path, help="Папка нового прогона.")
    crawl_cmd.add_argument("--har-only", action="store_true", help="Анализировать только HAR, без сетевых запросов.")
    crawl_cmd.add_argument("--by-lab", action="store_true", help="Добавить отчёт по лабораторным без указания названий.")
    choice = check_cmd.add_mutually_exclusive_group(required=True)
    choice.add_argument("--id", choices=RULES, help="ID одного правила.")
    choice.add_argument("--all", action="store_true", help="Проверить все пассивные правила на полученных ответах.")
    choice.add_argument("--finding", help="ID карточки из findings.env.")
    choice.add_argument("--list", action="store_true", help="Список правил.")
    check_cmd.add_argument("--findings-env", type=Path, help="Файл находок для --finding.")
    for command in (check_cmd, lab_cmd):
        command.add_argument("--har-index", type=int, help="Порядковый номер записи в HAR с единицы.")
    guide_cmd = commands.add_parser("guide", help="Сформировать инструкции по отчёту.")
    guide_cmd.add_argument("--report", type=Path, required=True)
    guide_cmd.add_argument("--finding")
    guide_cmd.add_argument("--out", type=Path, help="Файл инструкций. По умолчанию вывод в консоль.")
    return parser


def select_lab(args):
    from site_checker.lab_catalog import key, read_catalog

    try:
        catalog = read_catalog(RULES)
    except (OSError, UnicodeError) as error:
        raise AuditError("Не удалось прочитать локальный каталог лаб.") from error
    query = key(args.name or "")
    matches = [lab for lab in catalog if any(query in key(name) for name in lab.names())]
    if args.list:
        for lab in matches:
            print(f"{'READY' if lab.rule else 'MANUAL':6}  {lab.label}")
        ready = sum(lab.rule is not None for lab in matches)
        print(f"Названий — {len(matches)}. С проверкой ответа — {ready}.")
        return None
    if not query:
        raise AuditError("Укажи ID или название лабораторной. Каталог открывается через lab --list.")
    exact = [lab for lab in matches if any(query == key(name) for name in lab.names())]
    candidates = exact or matches
    if len(candidates) != 1:
        for lab in candidates[:8]:
            print(lab.label)
        raise AuditError("Уточни ID или название. Поиск доступен через lab --list «фрагмент».")
    lab = candidates[0]
    print(f"{lab.label} · {'защитная проверка' if lab.rule else 'ручная проверка'}")
    if lab.file:
        print(f"Файл задачи — site_checker/tasks/{lab.file.name}")
    if not lab.rule:
        if lab.card and isinstance(lab.card.get("purpose"), str):
            print(lab.card["purpose"])
        print("Автоматическая проверка для этого названия пока недоступна.")
        return None
    TRACE.info("Задача %s · правило %s", lab.script_id, lab.rule, extra={"phase": "Каталог", "progress": True})
    return lab


def run(args, entrypoint: str) -> int:
    if args.command == "guide":
        TRACE.info("Читаю отчёт и собираю инструкцию Burp", extra={"phase": "Отчёт", "progress": True})
        path = args.report
        try:
            if path.is_dir():
                path = path / "report.json"
            report = json.loads(path.read_text(encoding="utf-8-sig"))
            if report["version"] != 1:
                raise ValueError
        except FileNotFoundError as error:
            raise AuditError("Файл report.json не найден. Укажи каталог прогона или путь к отчёту.") from error
        except PermissionError as error:
            raise AuditError("Нет доступа к report.json. Проверь права на файл и каталог прогона.") from error
        except (OSError, UnicodeError, ValueError, KeyError, TypeError) as error:
            raise AuditError("Не удалось прочитать report.json из прогона.") from error
        try:
            guide = render_guide(report, path.with_name("findings.env"), args.finding)
        except (KeyError, TypeError, AttributeError) as error:
            raise AuditError("В report.json отсутствуют данные для инструкции.") from error
        if args.out:
            TRACE.info("Сохраняю инструкцию Burp", extra={"phase": "Запись", "progress": True})
            with args.out.open("x", encoding="utf-8", newline="\n") as file:
                file.write(guide)
        else:
            print(guide, end="")
        return 0

    lab = None
    if args.command == "lab":
        lab = select_lab(args)
        if lab is None:
            return 0 if args.list else 3
        if not (args.url or args.har):
            print(RULES[lab.rule].inspect)
            print("Для запуска укажи URL штатного ответа или локальный HAR с URL из записи.")
            return 0
    check = args.command in {"check", "lab"}
    TRACE.info("Проверяю параметры и настройки", extra={"phase": "Настройки", "progress": True})
    if check and args.list:
        for key, rule in RULES.items():
            print(f"{key:<20} {rule.title}")
        return 0
    if args.out and (args.out.exists() or args.out.is_symlink()):
        raise AuditError("Каталог --out уже существует. Укажи новый каталог прогона.")
    selected = lab.rule if lab else args.id if check else None
    index = args.har_index if check else None
    url = args.url
    if args.command == "check" and args.finding:
        if not args.findings_env:
            raise AuditError("Для --finding укажи --findings-env.")
        item = find_item(args.findings_env, args.finding)
        selected = item["rule"]
        if item["source"] == "har":
            if not args.har:
                raise AuditError("Для перепроверки записи из HAR укажи исходный файл --har.")
            index = int(item["har_index"])
        elif args.har:
            raise AuditError("Находка получена при обходе сайта. Для проверки записи HAR укажи --id.")
        elif url is None and item["replayable"] != "1":
            raise AuditError("Адрес находки скрыт в отчёте. Укажи точный --url.")
        url = url or item["url"]
    offline = bool(args.har) and (check or args.har_only)
    if not check and args.har_only and not args.har:
        raise AuditError("Для --har-only укажи --har.")
    if index is not None and (index < 1 or not args.har):
        raise AuditError("--har-index — номер записи с единицы и применяется вместе с --har.")
    if check and not offline and not url:
        raise AuditError("Для точечной проверки укажи --url.")
    site = load_site(args.profile, url)
    lab_catalog = None
    if getattr(args, "by_lab", False):
        from site_checker.lab_catalog import read_catalog, summarize_labs

        try:
            lab_catalog = read_catalog(RULES)
        except (OSError, UnicodeError) as error:
            raise AuditError("Не удалось прочитать локальный каталог лаб.") from error
    TRACE.info("Читаю настройки учётных данных", extra={"phase": "Учётные данные"})
    secrets = read_env(args.env_file)
    if args.env_file and not offline and site.auth.get("mode", "none") == "none":
        TRACE.info("Публичный доступ. Для входа нужен режим form, cookie или bearer в профиле JSON.",
                   extra={"phase": "Вход", "progress": True})
    skipped = Counter()
    def observations(archive):
        if args.har:
            TRACE.info("Читаю сохранённые ответы HAR", extra={"phase": "HAR", "progress": True})
            found = False
            har_url = site.starts[0] if check and index is None and url else None
            for response in load_har(args.har, site, skipped, archive=archive, index_filter=index, url_filter=har_url):
                found = True
                yield response
            if offline and check and not found:
                raise AuditError("В области проверки нет подходящей записи HAR.")
        if not offline:
            if check and not site.allowed(site.starts[0]):
                raise AuditError("Адрес находится за пределами разрешённой области.")
            try:
                TRACE.info("Настраиваю HTTP-сессию и способ входа", extra={"phase": "Вход", "progress": True})
                session = Session(site)
                session.login(secrets)
            except AuditError as error:
                TRACE.info("Сбой настройки HTTP-сессии: %s", error, exc_info=True, extra={"phase": "Вход"})
                yield Observation(site.starts[0], issue=str(error))
                return
            session.archive = archive
            TRACE.info("Получаю и сохраняю HTTP-ответы", extra={"phase": "HTTP", "progress": True})
            if check:
                yield from session.visit(site.starts[0])
            else:
                yield from crawl(session, skipped)
    invocation = {"entrypoint": entrypoint}
    include_all = args.command == "crawl" or getattr(args, "all", False)
    if lab:
        invocation["lab"] = {"id": lab.script_id, "name": lab.name, "label": lab.label, "rule": lab.rule}
    if include_all:
        invocation["rules"] = "all"
    for key in ("profile", "env_file", "har"):
        value = getattr(args, key)
        if value is not None:
            invocation[key] = str(value)
    output = args.out or Path("logs/diagnostics") / datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%fZ")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".audit-", dir=output.parent) as staged_name:
        staged = Path(staged_name)
        archive = ResponseArchive(staged)
        report = make_report(
            observations(archive), Redactor(secrets), selected,
            SESSION_NAMES.union(name.lower() for name in site.session_names), skipped, invocation, include_all=include_all,
        )
        denied = sum(page["http_status"] in {401, 403} for page in report["pages"])
        if denied:
            report["coverage"]["access_denied"] = denied
        if lab_catalog is not None:
            report["lab_overview"] = summarize_labs(lab_catalog, report["pages"])
        TRACE.info("Сохраняю отчёт и инструкцию Burp", extra={"phase": "Запись", "progress": True})
        write_report(output, report, staged)
    TRACE.info("Файлы прогона: %s", output)
    TRACE.info("Проверки: %s · Пропуски: %s", report["coverage"]["checks"], report["coverage"]["skipped"])
    responses = report["coverage"]["responses"]
    print(f"Проверено ответов — {responses}. Карточек — {len(report['findings'])}.")
    print(f"Отчёт, инструкции и findings.env — {output}")
    if denied:
        print(f"Ограничен доступ к {denied} ответам (HTTP 401/403). Для закрытых страниц подойдёт профиль входа или HAR.")
    if "lab_overview" in report:
        counts = " · ".join(f"{state} {count}" for state, count in sorted(report["lab_overview"]["counts"].items()))
        print(f"Сводка по лабам — {output / 'labs.md'} ({counts}).")
    if archive.count:
        print(f"Тела ответов — {output / 'responses'} ({archive.count} файлов). Заголовки — в report.json.")
    statuses = report["coverage"]["checks"]
    if lab:
        for page in report["pages"]:
            http_status = page["http_status"] or "нет ответа"
            for check in page["checks"]:
                message = f"{check['status']} · {page['method']} {page['url']} · HTTP {http_status} · {check['detail']}"
                print(message)
                TRACE.info("%s", message, extra={"phase": "Анализ"})
    if include_all or lab:
        outcomes = " · ".join(f"{status} {count}" for status, count in sorted(statuses.items()))
        print(f"Правил в наборе — {len(RULES) if include_all else 1}. Результаты по ответам — {outcomes}.")
    if lab and statuses and set(statuses) == {"SKIPPED"}:
        return 3
    return 2 if not responses or statuses.get("ERROR") else 1 if statuses.get("REVIEW") else 0


def main(argv: list[str] | None = None, *, prog: str | None = None) -> int:
    args = build_parser(prog).parse_args(argv)
    try:
        return run(args, prog or "site_diagnostics.py")
    except AuditError as error:
        TRACE.info("%s", error, exc_info=True)
        print(error, file=sys.stderr)
    except OSError:
        TRACE.info("Не удалось прочитать или сохранить файл.", exc_info=True)
        print("Не удалось прочитать или сохранить файл. Проверь пути и доступ.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
