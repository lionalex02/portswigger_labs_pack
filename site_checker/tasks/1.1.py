#!/usr/bin/env python3
# 1.1 — Information disclosure in error messages
"""Check a regular HTTP response for PHP diagnostic text."""
 
import argparse
import logging
import http.client
import html
import json
import re
import sys
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
 
TASK = {
    "id": "1.1",
    "title": "Раскрытие информации в сообщениях об ошибках",
    "topic": "information-disclosure",
    "purpose": "Проверить, попадает ли текст диагностики PHP в штатный HTTP-ответ.",
    "steps": [
        "Укажи URL обычного запроса или штатной страницы ошибки тестового стенда.",
        "Запусти run 1.1 с этим URL и открой report.json и <u>burp.md</u> из папки прогона.",
        "Открой тот же URL в браузере Burp и сравни код HTTP и видимые признаки в ответе.",
    ],
    "done_when": "в проверенном ответе ошибки виден общий текст, а подробности записаны в серверный журнал.",
    "lab": "Information disclosure in error messages",
    "reference": "<u>https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-error-messages</u>",
}
 
TRACE = logging.getLogger("portswigger.run.task.1.1")
BODY_LIMIT = 256 * 1024
MARKERS = {
    "PHP Fatal error": r"\b(?:PHP\s+Fatal error\b|Fatal error\s*:\s*Uncaught\b)",
    "PHP Warning": r"\b(?:PHP\s+Warning\b|Warning\s*:[^\r\n]{0,400}\.php\s+on line\s+\d+)",
    "PHP Parse error": r"\b(?:PHP\s+Parse error\b|Parse error\s*:\s*syntax error\b)",
    "Stack trace": r"\bStack trace\s*:",
    "PDOException": r"\bPDOException\b",
}
 
def assess_response(code, body, content_type, encoding, charset, truncated):
    textual = content_type is None or content_type.startswith("text/") or content_type in {
        "application/json", "application/problem+json", "application/xhtml+xml",
    }
    markers = []
    if not (300 <= code < 400) and body and textual and encoding == "identity":
        try:
            text = body.decode(charset, errors="replace")
        except LookupError:
            text = body.decode("utf-8", errors="replace")
        if content_type in {"text/html", "application/xhtml+xml"}:
            text = html.unescape(re.sub(r"</?[a-zA-Z][^>]*>", "", text))
        markers = [label for label, pattern in MARKERS.items() if re.search(pattern, text, re.IGNORECASE)]

    if markers:
        result, reason = "REVIEW", "diagnostic_markers"
        detail = "В полученном теле есть признаки диагностики. Сверь ответ в Burp."
    elif 300 <= code < 400:
        result, reason = "SKIPPED", "redirect"
        detail = f"Сервер вернул перенаправление HTTP {code}. Проверен только первый ответ."
    elif not body:
        result, reason = "SKIPPED", "empty_body"
        detail = f"Сервер ответил HTTP {code} с пустым телом. Анализировать текст нечего."
    elif not textual or encoding != "identity":
        result, reason = "SKIPPED", "unreadable_body"
        detail = f"Сервер ответил HTTP {code}, но формат или кодирование тела не поддерживается проверкой."
    elif truncated:
        result, reason = "SKIPPED", "body_truncated"
        detail = f"Получен HTTP {code}. Прочитана только часть тела ответа, поэтому вывода нет."
    elif 400 <= code < 600:
        result, reason = "PASS", "checked_error"
        detail = "В этом ответе ошибки известных признаков диагностики не найдено."
    else:
        result, reason = "PASS", "checked_response"
        detail = (
            f"В полученном HTTP {code} известных признаков диагностики не найдено. "
            "Вывод касается этого ответа. Для проверки обработчика ошибок понадобится штатный ответ 4xx или 5xx."
        )
    return {"result": result, "reason": reason, "detail": detail, "markers": markers}


def burp_guide(report: dict) -> str:
    markers = ", ".join(report["markers"]) or "совпадений нет"
    return (
        "# 1.1. Ответ сервера в Burp\n\n"
        "1. Открой **Proxy → Intercept → Open browser** и оставь **Intercept off**.\n"
        "2. Введи в браузере тот же URL, который передавал в `--url`.\n"
        "3. В **Proxy → HTTP history** выбери запись с методом `GET` для этого адреса.\n"
        "4. В нижней панели **Response** сравни код HTTP с отчётом. "
        "В теле поищи признаки, перечисленные ниже.\n"
        "5. После исправления повтори открытие того же адреса. "
        "Для страницы ошибки ожидается общее сообщение, а подробности остаются в журнале приложения.\n\n"
        f"**{report['result']} · HTTP {report['http_status']}**. {report['detail']}\n\n"
        f"Признаки в теле — {markers}.\n\n"
        "[Документация Burp HTTP history](https://portswigger.net/burp/documentation/desktop/tools/proxy/http-history)\n"
    )
 
def run(*, url: str, out_dir: Path, save_body: bool) -> int:
    TRACE.info("Проверяю адрес страницы", extra={"phase": "Ввод", "progress": True})
    if not url or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError("В URL нельзя использовать пробелы и управляющие символы.")
    target = urlsplit(url)
    if target.scheme not in {"http", "https"} or not target.hostname or target.username is not None:
        raise ValueError("Укажи HTTP(S) URL сайта без учётных данных.")
    if target.fragment:
        raise ValueError("Укажи URL без фрагмента после #.")
    resource = target.path or "/"
    connection_type = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
    connection = connection_type(target.hostname, target.port, timeout=10)
    try:
        path = f"{resource}?{target.query}" if target.query else resource
        TRACE.info("Отправляю GET и жду ответ (до 10 с)", extra={"phase": "HTTP", "progress": True})
        connection.request("GET", path, headers={"Accept-Encoding": "identity"})
        with connection.getresponse() as response:
            code = response.status
            content_type = response.headers.get_content_type() if response.getheader("Content-Type") else None
            encoding = (response.getheader("Content-Encoding") or "identity").strip().lower()
            received = response.read(BODY_LIMIT + 1)
            charset = response.headers.get_content_charset() or "utf-8"
        TRACE.info("HTTP %s · получено %s байт", code, len(received), extra={"phase": "HTTP", "progress": True})
    except (http.client.HTTPException, OSError, UnicodeError) as error:
        TRACE.info("HTTP-ответ не получен (%s).", type(error).__name__, exc_info=True)
        raise ValueError(f"Не удалось получить HTTP-ответ ({type(error).__name__}).") from error
    finally:
        connection.close()
 
    truncated = len(received) > BODY_LIMIT
    body = received[:BODY_LIMIT]
    analysis = assess_response(code, body, content_type, encoding, charset, truncated)
    result, detail = analysis["result"], analysis["detail"]
 
    TRACE.info("%s · %s", result, detail, extra={"phase": "Анализ"})
    report = {
        "task_id": TASK["id"],
        "time_utc": datetime.now(timezone.utc).isoformat(),
        "method": "GET",
        "url": f"{target.scheme}://{target.netloc}{resource}",
        "query_used": bool(target.query),
        "http_status": code,
        "content_type": content_type,
        "body_bytes": len(body),
        "body_truncated": truncated,
        "body_file": "response.body" if save_body else None,
        **analysis,
    }
    TRACE.info("Сохраняю файлы прогона", extra={"phase": "Запись", "progress": True})
    out_dir.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="1.1-", dir=out_dir))
    if save_body:
        (folder / "response.body").write_bytes(body)
    (folder / "burp.md").write_text(burp_guide(report), encoding="utf-8")
    (folder / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    TRACE.info("Файлы прогона: %s", folder.resolve())
    saved_files = "report.json, burp.md, response.body" if save_body else "report.json, burp.md"
    TRACE.info("Сохранено: %s", saved_files)
    print(f"{result}  HTTP {code}  {detail}")
    print(f"Файлы прогона — {folder.resolve()}")
    print(f"Сохранено: {saved_files}")
    return {"PASS": 0, "REVIEW": 1, "SKIPPED": 3}[result]
 
class DemoServerHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        demo_responses = {
            "/error": (500, "PHP Fatal error: synthetic demo text\nStack trace:\nexample()\n"),
            "/handled": (500, "Произошла ошибка сервера.\n"),
        }
        code, message = demo_responses.get(self.path, (200, "Демонстрационный сайт доступен.\n"))
        body = message.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
 
def serve(*, port: int) -> int:
    TRACE.info("Запускаю демонстрационный сервер на 127.0.0.1:%s", port,
               extra={"phase": "Локальный сервер", "progress": True})
    with ThreadingHTTPServer(("127.0.0.1", port), DemoServerHandler) as server:
        base = f"http://127.0.0.1:{server.server_port}"
        print(f"{base}/error — пример с диагностикой\n{base}/handled — пример с общим сообщением", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0
 
def self_test(*, out_dir: Path, save_body: bool) -> int:
    """Прогнать три эталонных адреса демо-сервера и сверить итоги."""
    TRACE.info("Проверяю три эталонных HTTP-ответа", extra={"phase": "Самопроверка", "progress": True})
    expected = {"/": "PASS", "/error": "REVIEW", "/handled": "PASS"}
    by_code = {0: "PASS", 1: "REVIEW", 3: "SKIPPED"}
    with ThreadingHTTPServer(("127.0.0.1", 0), DemoServerHandler) as server:
        base = f"http://127.0.0.1:{server.server_port}"
        worker = threading.Thread(target=server.serve_forever, name="demo-1.1", daemon=True)
        worker.start()
        got = {}
        try:
            for path, want in expected.items():
                print(f"\n=== {base}{path} (ожидается {want}) ===")
                code = run(url=base + path, out_dir=out_dir, save_body=save_body)
                got[path] = by_code.get(code, "ERROR")
        finally:
            server.shutdown()
            worker.join(timeout=5)
 
    print()
    if got == expected:
        print(f"SELF-TEST OK — все {len(expected)} ответа обработаны как ожидалось.")
        return 0
    print(f"SELF-TEST FAILED — получено {got}, ожидалось {expected}.")
    return 1
 
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="infoleak-1.1",
        description=f"{TASK['id']}. {TASK['title']} — {TASK['purpose']}",
        epilog=(
            "Коды возврата: 0 — PASS, 1 — REVIEW, 2 — ошибка ввода или записи, "
            "3 — SKIPPED. Папка прогона содержит report.json, burp.md и, "
            "при --save-body, response.body."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--url", help="URL обычного запроса или штатной страницы ошибки стенда.")
    mode.add_argument("--serve", action="store_true", help="Поднять демонстрационный сервер и показать примеры.")
    mode.add_argument("--self-test", action="store_true", help="Прогнать проверку по трем адресам демо-сервера.")
    parser.add_argument("--out-dir", type=Path, default=Path("reports") / "1.1", help="Папка для прогонов.")
    parser.add_argument("--save-body", action="store_true", help="Сохранить тело ответа в response.body.")
    parser.add_argument("--port", type=int, default=8081, help="Порт для --serve; 0 — свободный порт.")
    return parser
 
def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
 
    if args.serve:
        if not 0 <= args.port <= 65535:
            parser.error("--port должен быть в диапазоне 0–65535.")
        return serve(port=args.port)
 
    print(f"{TASK['id']}. {TASK['title']}\n{TASK['reference']}")
 
    if args.self_test:
        return self_test(out_dir=args.out_dir, save_body=args.save_body)
 
    try:
        return run(url=args.url, out_dir=args.out_dir, save_body=args.save_body)
    except ValueError as error:
        print(f"{TASK['id']}  ERROR  {error}", file=sys.stderr)
        return 2
    except OSError as error:
        print(
            f"{TASK['id']}  ERROR  не удалось записать отчёт "
            f"({type(error).__name__}: {error}).",
            file=sys.stderr,
        )
        return 2
 
if __name__ == "__main__":
    raise SystemExit(main())