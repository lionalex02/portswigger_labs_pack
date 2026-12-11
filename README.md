# PortSwigger Labs, Solution Chats & Site Audit Pack

Автономный комплект для работы с лабораторными PortSwigger Web Security Academy и проверки собственного сайта (без посторонних диалогов из общей истории).

Все пути ниже указаны относительно начала этой папки (`./`).

## Запуск из корня проекта

Запусти `py -3 -X utf8 .\site_audit.py`. В меню три действия.

1. **Обход с отчётом по лабам** — `site_audit.py crawl --by-lab --url <URL>`. Название целевой лабы не требуется. Для выбора одной по ID есть `site_audit.py lab 1.1 --url <URL>`.
2. **Полный обход** — `site_audit.py crawl --url <URL>`. Отчёт показывает итог каждого пассивного правила по каждому полученному ответу.
3. **Инструкция для Burp** — `site_audit.py guide --report <путь к report.json>`. При обходе файл `burp.md` сохраняется автоматически.

Подробнее об аргументах, отчётах и локальных HAR — в [инструкции по диагностике](DIAGNOSTICS_RU.md).

---

## 1. Карта файлов и папок (относительно `./`)

### Корень пакета (`./`)

| Путь от `./` | Назначение |
| :--- | :--- |
| `./README.md` | Полная инструкция по всему пакету: что где лежит относительно корня, структура конфига, команды CLI и порядок доработки проверок. |
| `./ALL_LABS_SOLUTIONS.md` | Сводная база решений по Блокам 1-11 (`1.1`-`11.13`, 109 уникальных лаб / 110 пунктов оглавления с учетом дубля `2.3`/`2.19`): векторы, payload-ы, разбор логики уязвимостей и ссылки на переписки в `./exported_chats/`. |
| `./PORTSWIGGER_ALL_273_LABS.md` | Полный каталог всех 31 тем и 273 лаб PortSwigger Web Security Academy (`61 Apprentice`, `173 Practitioner`, `39 Expert`). У 7 записей XSS и 1 DOM-записи пустые ссылки из-за исходного парсинга каталога. |
| `./site_audit.py` | Главный CLI-скрипт аудита сайта: читает конфиг, фильтрует проверки по темам/блокам/ID, запускает обработчики и сохраняет отчеты в `./logs/`. |
| `./audit_config.json` | Единый конфигурационный файл на старте: целевой домен, тестовые учетки и куки, 27 маршрутов, 19 параметров, тестовые ID, внешние хосты, базовые ожидания и 109 слотов `check_inputs`. |
| `./.gitignore` | Исключает из Git временные файлы Python (`__pycache__/`, `*.pyc`), папку отчетов `./logs/`, `.env` и архивы `*.zip`. |

### Чаты с решениями лаб (`./exported_chats/`)

Включены только тематические переписки Antigravity и Codex по лабораторным работам (без посторонних диалогов по другим проектам):

| Путь от `./` | Содержимое |
| :--- | :--- |
| `./exported_chats/README.md` | Индекс всех 21 файлов тематических выгрузок (даты в UTC, темы, номера лаб и примечания по полноте). |
| `./exported_chats/ag_252c7dc1_main_walkthrough.md` | Основной сквозной разбор Блоков 1-11 (`1.1`-`11.13`) и текстов отчетов. |
| `./exported_chats/ag_3d5f5385_info_disclosure_guide.md` | Методичка по 1-му блоку и ранним лабам (`1.1-1.5`, `4.1-4.6`, `3.1-3.5`, `5.1-5.6`, `2.1-2.12`). |
| `./exported_chats/ag_9f09e0fe_info_disclosure_writeups.md` | Исходный запрос субагенту по `1.1-1.5`. |
| `./exported_chats/ag_3bc7ce81_portswigger_topics_list.md` | Выгрузка списка всех 31 тем и 273 лаб PortSwigger. |
| `./exported_chats/artifact_portswigger_all_topics_and_labs.md` | Исходный файл каталога всех тем и 273 лаб. |
| `./exported_chats/ag_bbeca2be_sqli_cast_side_question.md` | Отладка Visible error-based SQLi (`2.14` / `CAST`). |
| `./exported_chats/ag_680d7a3a_xss_html_context.md` | Запрос по базовой Reflected XSS (`6.1`). |
| `./exported_chats/ag_b2e2ed0b_dom_xss_jquery.md` | Разбор DOM XSS в jQuery (`6.7`). |
| `./exported_chats/ag_76a7cc57_xss_js_string_and_angular.md` | Разбор контекстов XSS, AngularJS sandbox и эксплуатации (`6.21`, `6.24`-`6.28`). |
| `./exported_chats/ag_ef1df172_xss_cookie_theft.md` | Попытка разбора кражи cookie через Stored XSS (`6.26`). |
| `./exported_chats/ag_c5746126_cors_xss_debug.md` | Разбор ошибок сторонних объяснений по CORS `8.3`. |
| `./exported_chats/ag_85df8745_lab_8_3_report.md` | Финальный код и отчет по CORS `8.3` с обходом HTTPS-First. |
| `./exported_chats/codex_2026-11-11_01a1cbb6_xss_style_and_6_24.md` | Разбор XSS и промптов (`6.8`, `6.22`-`6.24`). |
| `./exported_chats/codex_2026-11-13_01a1d636_xss_6_24_6_25.md` | Подсказка по `6.24` (`Ctrl+L`) и условие `6.25`. |
| `./exported_chats/codex_2026-11-13_01a1d63c_xss_6_25.md` | Начальный запрос по `6.25`. |
| `./exported_chats/codex_2026-11-14_01a1d6f9_split_reports.md` | Разделение отчетов № 1, № 2, № 3 и редактура (`1.1-11.13`). |
| `./exported_chats/codex_2026-11-23_01a20795_report3_paid_toc.md` | Пересборка отчета № 3 и раздел платных лаб (`2.18, 3.5, 6.25, 6.26, 7.9, 9.6, 9.7, 8.3`). |
| `./exported_chats/codex_2026-11-29_01a2266d_missing_labs_audit.md` | Аудит невыполненных и платных лаб. |
| `./exported_chats/codex_2026-12-06_01a24c69_cors_8_3.md` | Разбор по CORS `8.3`. |
| `./exported_chats/codex_2026-12-06_01a24c6e_cors_daybreak.md` | Запрос с эксплойтом `8.3`. |
| `./exported_chats/codex_2026-12-06_01a24c6e_cors_daybreak2.md` | Повторный запрос без URL по `8.3`. |

### Пакет движка (`./site_checker/`)

| Путь от `./` | Назначение |
| :--- | :--- |
| `./site_checker/__init__.py` | Инициализация пакета `site_checker`. |
| `./site_checker/models.py` | Структуры данных: `CheckStatus` (`PASSED`, `FAILED`, `ERROR`, `SKIPPED`, `NOT_IMPLEMENTED`), `LabReference`, `AuditContext`, `CheckResult`, `CheckSpec`, `TopicSpec`. |
| `./site_checker/config.py` | Dataclass-модели секций `./audit_config.json`, загрузка/сохранение JSON, проверка обязательных ключей (`resolve_dotted`, `validate_paths`) и генератор шаблона `build_default_config()`. |
| `./site_checker/client.py` | HTTP-клиент `HttpClient` на стандартной библиотеке `urllib` (по умолчанию `dry_run=True` без выхода в сеть), `HttpResponseSnapshot`, `NoRedirectHandler` и `ResponseAssertions` (проверка стектрейсов, флагов кук и CORS-заголовков). |
| `./site_checker/diff.py` | Конструкторы запросов (`build_query_route()`, `build_multipart_body()`) и сравнение базового/тестового ответа (`compare_responses()` -> `ResponseDelta`). |
| `./site_checker/logger.py` | Файловое и консольное логирование (`setup_audit_logger`), освобождение файловых дескрипторов (`close_logger_handlers`) и трассировщик исключений (`describe_exception`) с точным файлом, номером строки, фрагментом кода (`>>`) и стеком вызовов. |
| `./site_checker/reporter.py` | Генератор итоговых отчетов `write_audit_reports()` в JSON и Markdown в `./logs/` (с экранированием `|` в таблицах и отдельной секцией `Detailed Error Tracebacks`). |
| `./site_checker/runner.py` | Исполнитель `AuditRunner`: фильтрация по темам, блокам и ID (`select_checks`), перехват исключений до строки кода (`run`) и печать списка тем (`format_topic_catalog`). |

### Модули проверок по темам (`./site_checker/topics/`)

| Путь от `./` | Сайт # | `--topic` slug | Блок | Кол-во проверок |
| :--- | :---: | :--- | :--- | :---: |
| `./site_checker/topics/__init__.py` | - | - | - | Автозагрузка и сортировка всех 31 тем (`get_registered_topics`) |
| `./site_checker/topics/_base.py` | - | - | - | Реестр `TOPIC_REGISTRY`, структура `BoundInputs`, `build_checks`, `prepare_check_inputs`, стандартная заглушка `run_unimplemented_stub` |
| `./site_checker/topics/sql_injection.py` | `#01` | `sql-injection` | Block 2 | 18 (`2.1`-`2.18`) |
| `./site_checker/topics/path_traversal.py` | `#03` | `path-traversal` | Block 4 | 6 (`4.1`-`4.6`) |
| `./site_checker/topics/os_command_injection.py` | `#04` | `os-command-injection` | Block 3 | 5 (`3.1`-`3.5`) |
| `./site_checker/topics/information_disclosure.py` | `#06` | `information-disclosure` | Block 1 | 5 (`1.1`-`1.5`) |
| `./site_checker/topics/access_control.py` | `#07` | `access-control` | Block 11 | 13 (`11.1`-`11.13`) |
| `./site_checker/topics/file_upload.py` | `#08` | `file-upload` | Block 5 | 7 (`5.1`-`5.7`) |
| `./site_checker/topics/ssrf.py` | `#10` | `ssrf` | Block 9 | 7 (`9.1`-`9.7`) |
| `./site_checker/topics/nosql_injection.py` | `#12` | `nosql-injection` | Block 10 | 4 (`10.1`-`10.4`) |
| `./site_checker/topics/xss.py` | `#15` | `xss` | Block 6 | 30 (`6.1`-`6.30`) |
| `./site_checker/topics/csrf.py` | `#16` | `csrf` | Block 7 | 11 (`7.1`-`7.11`) |
| `./site_checker/topics/cors.py` | `#17` | `cors` | Block 8 | 3 (`8.1`-`8.3`) |
| `./site_checker/topics/additional_topics.py` | `#02`..`#31` | 20 доп. тем | extra | 20 заглушек `site-<num>` (покрытие оставшихся 164 лаб каталога) |

### Тесты и выходные логи

| Путь от `./` | Назначение |
| :--- | :--- |
| `./tests/test_site_checker.py` | 5 unit-тестов: сверка реестра тем и 109 проверок с `./ALL_LABS_SOLUTIONS.md`, сохранение и валидация конфига, селективный фильтр с `--demo-error` и отчетами, `dry_run` + локальный HTTP-стенд и статус `SKIPPED` при незаполненном конфиге. |
| `./logs/` | Создается автоматически при первом запуске `./site_audit.py`. Содержит пары `site_audit_*.log`, `site_report_*.json` и `site_report_*.md`. |

---

## 2. Быстрый старт и настройка `./audit_config.json`

1. Заполните `./audit_config.json` под ваш сайт (однократно перед проверками):
   - `target`: `base_url`, `timeout_sec`, `verify_tls`, `proxy_url` (например `http://127.0.0.1:8080` для проксирования в Burp Suite), `rate_limit_delay_sec`, `custom_headers`.
   - `identities`: `primary`, `secondary`, `admin` (`username`, `password`, `session_cookie`, `csrf_token`, `user_id`, `role`), а также имена параметров/кук (`session_cookie_name`, `tracking_cookie_name`, `csrf_cookie_name`, `csrf_param_name`).
   - `routes`: 27 маршрутов приложения (`home`, `catalog_filter`, `search`, `product`, `stock_check`, `login`, `my_account`, `account_details`, `change_email`, `avatar_upload`, `avatar_files_dir`, `blog_post`, `post_comment`, `comment_confirm`, `feedback`, `feedback_submit`, `image_fetch`, `next_product`, `user_lookup`, `forgot_password`, `chat_download`, `chat_websocket`, `admin_panel`, `role_upgrade`, `robots_txt`, `git_dir`, `debug_endpoint`).
   - `params`: 19 имен query/form/JSON параметров (`category`, `search`, `product_id`, `store_id`, `stock_api`, `filename`, `return_path`, `post_id`, `comment`, `website`, `email`, `username`, `password`, `user_lookup_key`, `user_id`, `role_id`, `redirect_path`, `csp_token`, `method_override`).
   - `test_ids`: тестовые ID (`sample_category`, `sample_product_id`, `sample_store_id`, `sample_post_id`, `sample_image_name`, `sample_transcript_id`, `target_delete_username`, `target_user_guid`, `target_reset_token_prefix`, `expected_safe_cors_origins`).
   - `external`: тестовые внешние домены (`callback_host`, `test_harness_origin`, `sibling_subdomain_url`, `trusted_stock_host`, `internal_admin_url_pattern`).
   - `expectations`: `required_security_headers`, `require_session_httponly`, `require_session_samesite`, `forbid_stacktrace_markers`.
   - `check_inputs`: 109 индивидуальных слотов (`route_override`, `param_override`, `test_value`, `expected_marker`, `notes`) с ключами от `1.1` до `11.13`.

2. Проверьте каталог и готовность конфигурации:
   ```powershell
   python site_audit.py --list
   python site_audit.py --list --labs --topic sql-injection
   python site_audit.py --check-config
   python site_audit.py --check-config --topic cors
   ```
   При пустых обязательных ключах из `required_config` проверка автоматически пропускается со статусом `SKIPPED` и указанием недостающих ключей.

3. Запускайте проверки выборочно или целиком (по умолчанию клиент работает в режиме `dry_run=True` без реальных HTTP-запросов):
   ```powershell
   python site_audit.py --topic sql-injection --topic xss
   python site_audit.py --topic block-6 --lab 6.25,6.26
   python site_audit.py --lab 2.12,8.3,11.11
   python site_audit.py --all
   python site_audit.py --all --include-extra
   ```

4. Проверка логирования трассировки ошибок до строки кода:
   ```powershell
   python site_audit.py --topic sql-injection --lab 2.1 --demo-error 2.1
   ```

5. Боевой запуск по своему стенду после реализации обработчиков (отключает `dry_run`):
   ```powershell
   python site_audit.py --target https://staging.my-site.local --topic access-control --live
   ```

6. Запуск автотестов:
   ```powershell
   python -m unittest discover -s tests -v
   ```

---

## 3. Все флаги CLI `./site_audit.py`

| Флаг | Описание |
| :--- | :--- |
| `--config <path>` | Путь к JSON-конфигу (по умолчанию `./audit_config.json`). |
| `--init-config` | Создать или сбросить шаблон конфига с 109 слотами `check_inputs`. |
| `--check-config` | Проверить наличие обязательных ключей конфига (`READY` / `MISSING(...)`). |
| `--target <url>` | Временно переопределить `target.base_url`. |
| `--list` | Показать список всех 31 тем PortSwigger. |
| `--labs` | Вместе с `--list` раскрывает проверки, требуемые ключи конфига и ссылки на `./ALL_LABS_SOLUTIONS.md`. |
| `--topic <filter>` | Выбор темы по slug (`sql-injection`), номеру на сайте (`1`, `site-1`), названию или блоку (`block-2`, `b2`). |
| `--lab <id>` | Выбор конкретных проверок по ID (`2.12`, `6.25`, `site-2`; поддерживаются CSV и повторный флаг). |
| `--all` | Выбрать все 109 проверок основных модулей (Блоки 1-11). |
| `--include-extra` | Включить 20 дополнительных тем из `./site_checker/topics/additional_topics.py`. |
| `--live` | Включить реальную отправку HTTP-запросов (снимает `dry_run`). |
| `--demo-error <target>` | Смоделировать исключение в проверке/теме (`2.1`, `sql-injection`, `all`) для проверки логов. |
| `--strict` | Выбрасывать `NotImplementedError` на заглушках вместо статуса `NOT_IMPLEMENTED`. |
| `--stop-on-error` | Остановить прогон на первой неперехваченной ошибке в обработчике. |
| `--log-dir <dir>` | Каталог сохранения `.log`, `.json` и `.md` (по умолчанию `./logs`). |
| `--verbose` | Дублировать `DEBUG`-сообщения в консоль. |

Коды завершения: `0` при отсутствии `ERROR`/`FAILED`, `1` при наличии `ERROR` или `FAILED`, `2` если фильтры не совпали ни с одной проверкой.

---

## 4. Дополнительные темы (`./site_checker/topics/additional_topics.py`)

Кроме 109 детальных проверок Блоков 1-11, в `./site_checker/topics/additional_topics.py` зарегистрированы остальные 20 тем (164 лабы в `./PORTSWIGGER_ALL_273_LABS.md`) в виде общих заглушек `site-<num>`:
- `#02` `authentication` (14 лаб)
- `#05` `business-logic-vulnerabilities` (12 лаб)
- `#09` `race-conditions` (6 лаб)
- `#11` `xxe-injection` (9 лаб)
- `#13` `api-testing` (5 лаб)
- `#14` `web-cache-deception` (5 лаб)
- `#18` `clickjacking` (5 лаб)
- `#19` `dom-based-vulnerabilities` (7 лаб)
- `#20` `websockets` (3 лабы)
- `#21` `insecure-deserialization` (10 лаб)
- `#22` `web-llm-attacks` (8 лаб)
- `#23` `graphql-api-vulnerabilities` (5 лаб)
- `#24` `server-side-template-injection` (7 лаб)
- `#25` `web-cache-poisoning` (13 лаб)
- `#26` `http-host-header-attacks` (7 лаб)
- `#27` `http-request-smuggling` (22 лабы)
- `#28` `oauth-authentication` (6 лаб)
- `#29` `jwt-attacks` (8 лаб)
- `#30` `prototype-pollution` (10 лаб)
- `#31` `essential-skills` (2 лабы)

---

## 5. Доработка заглушек руками или с помощью другой модели

### 5.1. Как заменить заглушку в `./site_checker/topics/<topic>.py`

После `bound, early = prepare_check_inputs(ctx, spec, handler_fn)` внутри обработчика уже доступны поля `bound` (`route`, `param_name`, `test_value`, `expected_marker`, `primary_cookie`, `secondary_cookie`, `admin_cookie`, `csrf_token`, `callback_host`, `resolved`). Вместо `return run_unimplemented_stub(...)` используется `ctx.client.request(...)`, сравнение базового и тестового ответов через `compare_responses(...)` и `ResponseAssertions` (`find_stacktrace_markers`, `check_cookie_security_flags`, `check_cors_headers`), после чего возвращается `CheckResult` со статусом `CheckStatus.PASSED` или `CheckStatus.FAILED`.

Исключения Python в коде проверки перехватывать не нужно: `AuditRunner.run` поймает исключение, запишет `CheckStatus.ERROR`, файл, номер строки, имя функции, три строки кода вокруг ошибки (`>>`) и полный стек вызовов в `./logs/site_audit_*.log`, `./logs/site_report_*.json` и `./logs/site_report_*.md`.

### 5.2. Как расширить каркас на все 273 лабы

1. Выберите тему из `./site_checker/topics/additional_topics.py` и ее лабы в `./PORTSWIGGER_ALL_273_LABS.md`.
2. Вынесите тему в отдельный файл `./site_checker/topics/<name>.py` по образцу `./site_checker/topics/sql_injection.py`, подключите импорт в `./site_checker/topics/__init__.py` и уберите ее кортеж из `ADDITIONAL_SITE_TOPICS` в `additional_topics.py`.
3. Добавьте слоты в `./audit_config.json` (`check_inputs`).
4. В `./tests/test_site_checker.py` тест `test_topic_and_lab_registry_matches_solutions_doc` проверяет `len(runner.topics) == 31` и сравнивает темы с заданным `report_block` со списком 109 лаб в `./ALL_LABS_SOLUTIONS.md`. Для новых тем оставляйте `report_block=None` или обновите условие этого теста.

### 5.3. Что передать другой LLM-модели

- Для реализации проверок Блоков 1-11: нужный файл из `./site_checker/topics/*.py`, `./site_checker/topics/_base.py`, `./site_checker/models.py`, `./site_checker/client.py`, `./site_checker/diff.py`, нужные разделы `./ALL_LABS_SOLUTIONS.md` (или конкретные чаты из `./exported_chats/`) и ваш `./audit_config.json`.
- Для выноса остальных 20 тем до всех 273 лаб дополнительно: `./site_checker/topics/additional_topics.py`, `./site_checker/topics/__init__.py`, `./site_checker/config.py`, `./PORTSWIGGER_ALL_273_LABS.md` и `./tests/test_site_checker.py`.
