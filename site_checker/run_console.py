"""Interactive launcher and per-run logging for site_audit.py."""

import logging
import sys
import tempfile
import traceback
from pathlib import Path
from time import perf_counter


ROOT = Path(__file__).resolve().parents[1]
LOG = logging.getLogger("portswigger.run")
LOG.addHandler(logging.NullHandler())
RESULTS = {0: "OK", 1: "REVIEW", 2: "ERROR", 3: "SKIPPED", 130: "CANCELLED"}

MENU = """
┌──────────────────────────────────────────┐
│             Проверка сайта               │
├──────────────────────────────────────────┤
│ 1  Обход с отчётом по лабам               │
│ 2  Полный обход и все правила            │
│ 3  Инструкция Burp по отчёту              │
│ 0  Выход                                 │
└──────────────────────────────────────────┘
"""


class RunFormatter(logging.Formatter):
    def formatException(self, exc_info):
        error = exc_info[1]
        parts = []
        while error is not None:
            parts.append(type(error).__name__)
            for frame in traceback.extract_tb(error.__traceback__)[-5:]:
                path = Path(frame.filename)
                shown = path.relative_to(ROOT) if path.is_relative_to(ROOT) else path.name
                parts.append(f"    {shown}:{frame.lineno} ({frame.name})")
            error = error.__cause__
        return "\n".join(parts)


class RunProgress(logging.Filter):
    def __init__(self, *, announce=True):
        super().__init__()
        self.phase = "Запуск"
        self.announce = announce

    def filter(self, record):
        self.phase = getattr(record, "phase", self.phase)
        record.phase = self.phase
        if self.announce and getattr(record, "progress", False):
            print(f"  › {record.getMessage()}", file=sys.stderr, flush=True)
        return True


def run_logged(label, action):
    start = perf_counter()
    folder = ROOT / "logs" / "runs"
    path = None
    try:
        folder.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(prefix=f"{label}-", suffix=".log", dir=folder, delete=False) as file:
            path = Path(file.name)
        handler = logging.FileHandler(path, encoding="utf-8")
        handler.setFormatter(RunFormatter("%(asctime)s | %(levelname)-7s | %(phase)s | %(message)s"))
    except OSError as error:
        print(f"  ! Не удалось открыть журнал в {folder} ({type(error).__name__}).", file=sys.stderr)
        path = None
        handler = logging.StreamHandler(sys.stderr)
        handler.setLevel(logging.INFO)
        handler.setFormatter(RunFormatter("  %(phase)s · %(message)s"))
    handler.addFilter(RunProgress(announce=path is not None))
    previous_level, previous_propagate = LOG.level, LOG.propagate
    LOG.setLevel(logging.DEBUG)
    LOG.propagate = False
    LOG.addHandler(handler)
    try:
        LOG.info("Режим %s", label, extra={"progress": True})
        try:
            code = action()
        except SystemExit as error:
            code = error.code if isinstance(error.code, int) else 2
            if code:
                LOG.error("Команда остановлена. Подробность параметра показана в консоли.",
                          exc_info=True, extra={"phase": "Ввод"})
        except KeyboardInterrupt:
            code = 130
        except Exception:
            code = 2
            LOG.error("Непредвиденная ошибка. См. место вызова в журнале.",
                      exc_info=True, extra={"progress": True})
        status = RESULTS.get(code, "ERROR")
        if code == 1 and label == "tasks-self-test":
            status = "ERROR"
        message = f"{status} · код {code} · {perf_counter() - start:.2f} с"
        LOG.log(logging.ERROR if status == "ERROR" else logging.INFO, message, extra={"phase": "Итог"})
        print(f"  ── {message}", file=sys.stderr, flush=True)
        if path is not None:
            print(f"  Журнал  {path}", file=sys.stderr, flush=True)
        return code
    finally:
        LOG.removeHandler(handler)
        handler.close()
        LOG.setLevel(previous_level)
        LOG.propagate = previous_propagate


def ask(prompt, default=None):
    suffix = f" [{default}]" if default else ""
    while True:
        value = input(f"  {prompt}{suffix} > ").strip().strip('"')
        if value:
            return value
        if default is not None:
            return default
        print("  Введи значение. Ctrl+C вернёт в меню.")


def menu_args(choice):
    if choice in {"1", "2"}:
        if choice == "1":
            name = ask("ID или название для одной лабы, Enter — обход по всем", "")
            if name:
                url = ask("URL штатного ответа, Enter — описание проверки", "")
                return ["lab", name, "--url", url] if url else ["lab", name]
        url = ask("Начальный URL, Enter — адрес из профиля", "")
        profile = ask("Путь к профилю JSON, Enter — без профиля", "" if url else None)
        args = ["crawl", "--by-lab"] if choice == "1" else ["crawl"]
        if url:
            args.extend(("--url", url))
        if profile:
            args.extend(("--profile", profile))
            env = ask("Путь к файлу учётных данных .env, Enter — пропустить", "")
            if env:
                args.extend(("--env-file", env))
        har = ask("HAR с записанными ответами, Enter — пропустить", "")
        if har:
            args.extend(("--har", har))
        return args
    if choice == "3":
        args = ["guide", "--report", ask("Каталог прогона или путь к report.json")]
        output = ask("Путь для записи инструкции, Enter — показать в консоли", "")
        return [*args, "--out", output] if output else args
    print("  Выбери пункт от 0 до 3.")
    return None


def show_menu(dispatch):
    while True:
        try:
            print(MENU)
            choice = ask("Номер пункта", "0")
            if choice == "0":
                return 0
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        try:
            args = menu_args(choice)
            if args:
                dispatch(args)
        except EOFError:
            print()
            return 0
        except KeyboardInterrupt:
            print("\n  Ввод отменён.")
