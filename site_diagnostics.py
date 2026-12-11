#!/usr/bin/env python3
"""Пассивная диагностика сайта, разбор HAR и инструкции по результатам."""

import argparse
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

from audit_web import AuditError, BODY_LIMIT, Observation, Session, crawl, load_site, read_env
from site_baseline import REDIRECT_CODES, SESSION_NAMES, Check, check_cookies, check_headers, parse_url


HAR_LIMIT = 25 * 1024 * 1024
HAR_HEADERS = {
    "content-type", "strict-transport-security", "content-security-policy",
    "content-security-policy-report-only", "x-content-type-options", "x-frame-options",
    "referrer-policy", "set-cookie",
}
DEBUG_MARKERS = {
    "PHP": re.compile(r"(?:fatal error|uncaught (?:error|exception)).{0,1800}(?:stack trace:|on line \d+|\bin .+?:\d+)", re.I | re.S),
    "Python": re.compile(r"Traceback \(most recent call last\):\s+File [^\n]{1,400}, line \d+"),
    "Java": re.compile(r"(?:Exception|Error):[^\n]{0,400}\n\s+at [\w.$]+\([^)\n]+\.java:\d+\)"),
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
    "header.frame": Rule("Защита от встраивания", "Проверь frame-ancestors в CSP либо X-Frame-Options.", "Ограничь, какие сайты могут встраивать страницу."),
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


def load_har(path: Path, site, skipped: Counter):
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
        observation = Observation(url, method, status, har_index=index)
        fields = response.get("headers")
        observation.headers_available = bool(fields) and isinstance(fields, list)
        for item in fields if isinstance(fields, list) else ():
            if not isinstance(item, dict):
                continue
            name, value = item.get("name"), item.get("value")
            if (
                isinstance(name, str) and name.lower() in HAR_HEADERS and isinstance(value, str)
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
                        chunk = (BODY_LIMIT + 2) // 3 * 4
                        body = base64.b64decode(body[:chunk], validate=True).decode("utf-8", errors="replace")
                    except (ValueError, binascii.Error):
                        body = ""
                observation.body = body[:BODY_LIMIT]
                observation.partial = len(body) > BODY_LIMIT
        yield observation


def assess(observation: Observation, selected: str | None, session_names) -> list[dict]:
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
            checks.append(Check("Отладочная информация", "PASS", "Известные признаки отладочных сообщений не найдены."))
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
    return results


def make_report(observations, redactor, selected, names, skipped, invocation):
    findings = {}
    pages = []
    counts = Counter()
    for observation in observations:
        shown, can_repeat = redactor.url(observation.url)
        source = "har" if observation.har_index is not None else "live"
        results = assess(observation, selected, names)
        counts.update(result["status"] for result in results)
        page = {
            "url": shown, "source": source, "har_index": observation.har_index,
            "method": observation.method, "http_status": observation.http_status,
            "partial": observation.partial, "checks": results,
        }
        pages.append(page)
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
    if not findings:
        lines.append("В этом прогоне нет карточек для перепроверки.")
    for item in findings:
        rule = RULES[item["rule"]]
        lines.extend([
            f"## {rule.title} · {item['id']}", "", f"{item['method']} {markdown_url(item['url'])}", "",
            "1. Открой Proxy → HTTP history и выбери обычный запрос к этой странице.",
            f"2. Открой ответ. {rule.inspect}",
            f"3. После исправления повтори штатный запрос. {rule.fix}", "",
            f"Наблюдение — {item['detail']}", "",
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


def write_report(folder: Path | None, report: dict) -> Path:
    output = folder or Path("logs/diagnostics") / datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%fZ")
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
    with tempfile.TemporaryDirectory(prefix=".audit-", dir=output.parent) as staged:
        for name, contents in artifacts.items():
            with (Path(staged) / name).open("x", encoding="utf-8", newline="\n") as file:
                file.write(contents)
        os.rename(staged, output)
    return output


def build_parser(prog: str | None):
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    crawl_cmd = commands.add_parser("crawl", help="Обойти сайт и собрать отчёт.")
    check_cmd = commands.add_parser("check", help="Перепроверить одно правило или находку.")
    for command in (crawl_cmd, check_cmd):
        command.add_argument("--url", help="Начальный URL или адрес проверяемой страницы.")
        command.add_argument("--profile", type=Path, help="Профиль сайта в JSON.")
        command.add_argument("--env-file", type=Path, help="Локальный файл учётных данных.")
        command.add_argument("--har", type=Path, help="Локальный HAR.")
        command.add_argument("--out", type=Path, help="Папка нового прогона.")
    crawl_cmd.add_argument("--har-only", action="store_true", help="Анализировать только HAR, без сетевых запросов.")
    choice = check_cmd.add_mutually_exclusive_group(required=True)
    choice.add_argument("--id", choices=RULES, help="ID одного правила.")
    choice.add_argument("--finding", help="ID карточки из findings.env.")
    choice.add_argument("--list", action="store_true", help="Список правил.")
    check_cmd.add_argument("--findings-env", type=Path, help="Файл находок для --finding.")
    check_cmd.add_argument("--har-index", type=int, help="Порядковый номер записи в HAR с единицы.")
    guide_cmd = commands.add_parser("guide", help="Сформировать инструкции по отчёту.")
    guide_cmd.add_argument("--report", type=Path, required=True)
    guide_cmd.add_argument("--finding")
    guide_cmd.add_argument("--out", type=Path, help="Файл инструкций. По умолчанию вывод в консоль.")
    return parser


def run(args, entrypoint: str) -> int:
    if args.command == "guide":
        try:
            report = json.loads(args.report.read_text(encoding="utf-8-sig"))
            if report["version"] != 1:
                raise ValueError
            guide = render_guide(report, args.report.with_name("findings.env"), args.finding)
        except (OSError, UnicodeError, ValueError, KeyError, TypeError, AttributeError) as error:
            raise AuditError("Не удалось прочитать report.json из прогона.") from error
        if args.out:
            with args.out.open("x", encoding="utf-8", newline="\n") as file:
                file.write(guide)
        else:
            print(guide, end="")
        return 0

    check = args.command == "check"
    if check and args.list:
        for key, rule in RULES.items():
            print(f"{key:<20} {rule.title}")
        return 0
    if args.out and (args.out.exists() or args.out.is_symlink()):
        raise AuditError("Каталог --out уже существует. Укажи новый каталог прогона.")
    selected = args.id if check else None
    index = args.har_index if check else None
    url = args.url
    if check and args.finding:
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
    secrets = read_env(args.env_file)
    skipped = Counter()
    def observations():
        if args.har:
            found = False
            for response in load_har(args.har, site, skipped):
                if not check or (
                    (index is None or response.har_index == index)
                    and (index is not None or not url or response.url == site.starts[0])
                ):
                    found = True
                    yield response
            if offline and check and not found:
                raise AuditError("В области проверки нет подходящей записи HAR.")
        if not offline:
            if check and not site.allowed(site.starts[0]):
                raise AuditError("Адрес находится за пределами разрешённой области.")
            try:
                session = Session(site)
                session.login(secrets)
            except AuditError as error:
                yield Observation(site.starts[0], issue=str(error))
                return
            if check:
                yield from session.visit(site.starts[0])
            else:
                yield from crawl(session, skipped)
    invocation = {"entrypoint": entrypoint}
    for key in ("profile", "env_file", "har"):
        value = getattr(args, key)
        if value is not None:
            invocation[key] = str(value)
    report = make_report(
        observations(), Redactor(secrets), selected,
        SESSION_NAMES.union(name.lower() for name in site.session_names), skipped, invocation,
    )
    output = write_report(args.out, report)
    responses = report["coverage"]["responses"]
    print(f"Проверено ответов — {responses}. Карточек — {len(report['findings'])}.")
    print(f"Отчёт, инструкции и findings.env — {output}")
    statuses = report["coverage"]["checks"]
    return 2 if not responses or statuses.get("ERROR") else 1 if statuses.get("REVIEW") else 0


def main(argv: list[str] | None = None, *, prog: str | None = None) -> int:
    args = build_parser(prog).parse_args(argv)
    try:
        return run(args, prog or "site_diagnostics.py")
    except AuditError as error:
        print(error, file=sys.stderr)
    except OSError:
        print("Не удалось прочитать или сохранить файл. Проверь пути и доступ.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
