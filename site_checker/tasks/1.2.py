# 1.2 — Information disclosure on debug page
"""Prepare a manual review of a saved response for task 1.2."""
 
import argparse
import json
import logging
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
 
TASK = {
    "id": "1.2",
    "title": "Раскрытие информации на странице отладки",
    "topic": "information-disclosure",
    "purpose": "Проверка наличия отладочных страниц в production-сборке.",
    "steps": [
        "Сверь таблицу маршрутов production и файлы релиза с реестром инструментов разработки.",
        "Проверь настройки подключения отладочных модулей. Для разбора штатного публичного ответа сохрани его тело локально.",
        "Запусти tasks run 1.2 --url <адрес> --input <файл> и открой report.json и burp.md. "
        "Для заготовки отчёта достаточно --url. Ключ --save-body сохраняет копию тела в папке прогона.",
    ],
    "done_when": "отладочные инструменты исключены из production, а публичные ответы не содержат диагностических данных.",
    "lab": "Information disclosure on debug page",
    "reference": "<u>https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-on-debug-page</u>",
}
 
TRACE = logging.getLogger("portswigger.run.task.1.2")
BODY_LIMIT = 256 * 1024
EXIT_CODES = {"PASS": 0, "REVIEW": 1, "SKIPPED": 3}
 
DEBUG_MARKERS = (
    ("xdebug", "Xdebug"),
    ("xdebug_session_start", "XDEBUG_SESSION_START"),
    ("xdebug_var_dump", "var_dump из Xdebug"),
    ("/etc/passwd", "путь /etc/passwd"),
    ("root:x:0:0", "строка root из /etc/passwd"),
    ("phpinfo()", "вывод phpinfo()"),
    ("debug mode", "сообщение о debug-режиме"),
    ("debug = true", "debug = true"),
    ("traceback (most recent call last)", "трейсбек Python"),
    ("werkzeug", "страница отладки Werkzeug"),
    ("django.core", "страница ошибок Django"),
    ("stack trace", "стек-трейс"),
    ("sqlstate", "ошибка SQL"),
    ("fatal error:", "фатальная ошибка"),
    ("warning:", "предупреждение"),
    ("notice:", "уведомление"),
    ("deprecated:", "сообщение deprecated"),
    ("__viewstate", "__VIEWSTATE"),
    ("asmx.local", "отладочный хост"),
)
 
PASSWD_FIELDS = 7
 
def _passwd_leak(text: str) -> bool:
    """Признак строки вида user:x:uid:gid:gecos:/home:...:/bin/sh."""
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < PASSWD_FIELDS:
            continue
        if not parts[0].isalnum():
            continue
        if not parts[2].isdigit() or not parts[3].isdigit():
            continue
        if parts[5].lstrip().startswith("/"):
            return True
    return False
 
def assess_response(body: bytes, *, truncated: bool) -> tuple[str, str]:
    """Return the review status and explanation for the saved body."""
    # Добавь здесь свою оценку. При усечении доступно только начало тела.
    if not body.strip():
        return "SKIPPED", "Тело ответа пустое — сверять отладочные данные нечем."
 
    text = body.decode("utf-8", errors="replace")
    lowered = text.lower()
 
    found = [label for marker, label in DEBUG_MARKERS if marker in lowered]
    if not found and _passwd_leak(text):
        found.append("похоже на содержимое /etc/passwd")
 
    if found:
        detail = "Отладочные признаки в теле: " + ", ".join(found[:4])
        if len(found) > 4:
            detail += f" (+{len(found) - 4})"
        if truncated:
            detail += ". Тело обрезано — проверь остаток в Burp."
        return "REVIEW", detail
 
    if truncated:
        return (
            "REVIEW",
            f"Признаков нет, но тело обрезано до {BODY_LIMIT // 1024} КБ — ручная сверка полного ответа обязательна.",
        )
 
    return "PASS", "Отладочных признаков в теле ответа не обнаружено."
 
def burp_guide(report: dict) -> str:
    return (
        "# 1.2. Ручная сверка ответа\n\n"
        f"Результат — {report['result']}. {report['detail']}\n\n"
        "1. В Burp открой уже сохранённую пару запроса и ответа для указанного адреса.\n"
        "2. Запиши время, HTTP-статус и своё наблюдение по ответу.\n"
        "3. Сверь наблюдение с маршрутами и настройками production-сборки.\n"
        "4. Приложи к отчёту подтверждающие скриншоты запроса и ответа, если они есть.\n"
    )
 
def run_saved(*, url: str, out_dir: Path, save_body: bool, input_path: Path | None) -> int:
    TRACE.info("Проверяю адрес ответа", extra={"phase": "Ввод", "progress": True})
    if not url or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError("Укажи HTTP(S) URL без пробелов и управляющих символов.")
    target = urlsplit(url)
    if target.scheme not in {"http", "https"} or not target.hostname or target.username is not None:
        raise ValueError("Укажи HTTP(S) URL сайта без учётных данных.")
    if "#" in url:
        raise ValueError("Укажи URL без фрагмента после #.")
    if target.port == 0:
        raise ValueError("Укажи порт от 1 до 65535.")
    if save_body and input_path is None:
        raise ValueError("Для --save-body укажи --input с локальным телом ответа.")
 
    body = None
    truncated = None
    result = "SKIPPED"
    detail = "Создана заготовка для ручной проверки."
    if input_path is not None:
        TRACE.info("Читаю сохранённое тело ответа", extra={"phase": "Ввод", "progress": True})
        with input_path.open("rb") as source:
            body = source.read(BODY_LIMIT + 1)
        truncated = len(body) > BODY_LIMIT
        body = body[:BODY_LIMIT]
        result, detail = assess_response(body, truncated=truncated)
 
    report = {
        "task_id": TASK["id"],
        "time_utc": datetime.now(timezone.utc).isoformat(),
        "url": target._replace(path=target.path or "/", query="").geturl(),
        "query_used": "?" in url,
        "source": "local_body" if body is not None else "manual",
        "body_bytes": len(body) if body is not None else None,
        "body_truncated": truncated,
        "body_file": "response.body" if save_body else None,
        "result": result,
        "detail": detail,
    }
    TRACE.info("Сохраняю файлы прогона", extra={"phase": "Запись", "progress": True})
    out_dir.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="1.2-", dir=out_dir))
    if save_body and body is not None:
        (folder / "response.body").write_bytes(body)
    (folder / "burp.md").write_text(burp_guide(report), encoding="utf-8")
    (folder / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
 
    print(f"{result}  {detail}")
    print(f"Файлы прогона — {folder.resolve()}")
    print("Сохранено — report.json, burp.md" + (", response.body" if save_body else ""))
    return EXIT_CODES[result]
 
def run(*, url: str, out_dir: Path, save_body: bool) -> int:
    return run_saved(url=url, out_dir=out_dir, save_body=save_body, input_path=None)
 
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{TASK['id']}. {TASK['title']}")
    parser.add_argument("--url", required=True, help="Адрес ответа для отчёта.")
    parser.add_argument("--input", type=Path, help="Локальный файл с телом ответа.")
    parser.add_argument("--out-dir", type=Path, default=Path("reports") / "1.2", help="Папка для прогонов.")
    parser.add_argument("--save-body", action="store_true", help="Сохранить копию тела в response.body.")
    args = parser.parse_args(argv)
    try:
        return run_saved(url=args.url, out_dir=args.out_dir, save_body=args.save_body, input_path=args.input)
    except (OSError, ValueError) as error:
        print(f"{TASK['id']}  ERROR  {error}", file=sys.stderr)
        return 2
 
if __name__ == "__main__":
    raise SystemExit(main())