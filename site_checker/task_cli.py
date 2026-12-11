"""Read or run one defensive check at a time."""

import argparse
import logging
import json
import re
import runpy
from pathlib import Path


TRACE = logging.getLogger("portswigger.run.tasks")
TASKS_DIR = Path(__file__).resolve().with_name("tasks")
TASK_ID = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")


def read_object(path: Path) -> dict:
    with path.open(encoding="utf-8-sig") as file:
        value = json.load(file)
    if not isinstance(value, dict):
        raise ValueError(f"В {path.name} ожидается объект JSON.")
    return value


def load_task(task_id: str) -> dict:
    if not TASK_ID.fullmatch(task_id):
        raise ValueError(f"Некорректный ID задачи — {task_id!r}.")
    script = TASKS_DIR / f"{task_id}.py"
    if script.is_file():
        return runpy.run_path(str(script))
    return {"TASK": read_object(TASKS_DIR / f"{task_id}.json")}


def task_info(task_id: str, module: dict) -> dict:
    task = module["TASK"]
    if task.get("id") != task_id:
        raise ValueError(f"Поле id в задаче {task_id} должно совпадать с именем файла.")
    return task


def show_task(task: dict) -> None:
    print(f"{task['id']} — {task.get('lab', task['title'])}")
    print(f"Назначение — {task['purpose']}")
    for number, step in enumerate(task["steps"], 1):
        print(f"{number}. {step}")
    print(f"Готово, когда {task['done_when']}")
    if task.get("reference_labs"):
        print(f"Лаб в теме — {task['reference_labs']}")
    print(f"Ссылка — {task['reference']}")


def main(argv: list[str] | None = None, *, prog: str | None = None) -> int:
    parser = argparse.ArgumentParser(prog=prog, description="Отдельные задачи защитной проверки сайта")
    commands = parser.add_subparsers(dest="command", required=True)
    list_parser = commands.add_parser("list", help="Показать задачи и их статус")
    list_parser.add_argument("--topic", help="Показать задачи выбранной темы")
    show_parser = commands.add_parser("show", help="Прочитать инструкцию одной задачи")
    show_parser.add_argument("id")
    run_parser = commands.add_parser("run", help="Запустить одну задачу проверки")
    run_parser.add_argument("id")
    run_parser.add_argument("--url", help="Точный адрес штатной страницы или тестового ответа")
    run_parser.add_argument("--input", type=Path, help="Сохранённое тело ответа для задач с офлайн-вводом")
    run_parser.add_argument("--out", type=Path, default=TASKS_DIR.parents[1] / "logs" / "tasks", help="Папка для отчётов")
    run_parser.add_argument("--save-body", action="store_true", help="Сохранить полученное тело в отдельный файл")
    test_parser = commands.add_parser("self-test", help="Проверить задачу на локальном демо-сервере")
    test_parser.add_argument("id")
    test_parser.add_argument("--out", type=Path, default=run_parser.get_default("out"))
    test_parser.add_argument("--save-body", action="store_true")
    serve_parser = commands.add_parser("serve", help="Запустить локальный демонстрационный HTTP-сервер")
    serve_parser.add_argument("id")
    serve_parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)

    try:
        TRACE.info("Читаю каталог задач", extra={"phase": "Задачи", "progress": True})
        if args.command == "list":
            task_ids = {path.stem for path in TASKS_DIR.iterdir() if path.suffix in {".py", ".json"}}
            for task_id in sorted(task_ids):
                module = load_task(task_id)
                task = task_info(task_id, module)
                if args.topic is None or args.topic == task["topic"]:
                    status = "READY" if "run" in module else "TODO"
                    print(f"{status:5}  {task['id']} — {task.get('lab', task['title'])}")
            return 0

        if TASK_ID.fullmatch(args.id):
            TRACE.info("Задача %s · %s", args.id, args.command, extra={"phase": "Задачи", "progress": True})
        module = load_task(args.id)
        task = task_info(args.id, module)
        if args.command == "show":
            show_task(task)
            return 0
        action = module.get(args.command.replace("-", "_"))
        if action is None:
            TRACE.info("Для задачи ещё нет обработчика этого режима.")
            print(f"TODO  {args.id} — инструкция доступна через show {args.id}.")
            return 3
        if args.command == "serve":
            if not 0 <= args.port <= 65535:
                serve_parser.error("порт должен быть в диапазоне от 0 до 65535")
            return action(port=args.port)
        if args.command == "self-test":
            return action(out_dir=args.out, save_body=args.save_body)
        if args.url is None:
            run_parser.error("укажи --url")
        if args.input is not None:
            run_saved = module.get("run_saved")
            if run_saved is None:
                run_parser.error(f"задача {args.id} не поддерживает --input")
            return run_saved(url=args.url, out_dir=args.out, save_body=args.save_body, input_path=args.input)
        return action(url=args.url, out_dir=args.out, save_body=args.save_body)
    except (OSError, ValueError) as error:
        TRACE.info("Не удалось выполнить операцию с задачей.", exc_info=True)
        parser.exit(2, f"Ошибка — {error}\n")
