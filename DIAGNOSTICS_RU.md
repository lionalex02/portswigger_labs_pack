# Проверка сайта

Нужен Python 3.10+ без дополнительных пакетов. В отдельном архиве запускай **site_diagnostics.py**, в репозитории после применения патча — **site_audit.py**. Аргументы одинаковые.

Патч подготовлен для исходного коммита **913aca7**. Для установки из корня репозитория запусти **git apply --ignore-space-change site-audit-diagnostics.patch**. Параметр учитывает разницу окончаний строк в Windows.

## Запуск в PowerShell

~~~powershell
py -3 -X utf8 .\site_diagnostics.py crawl --url 'https://my-site.example/'
py -3 -X utf8 .\site_diagnostics.py check --list
py -3 -X utf8 .\site_diagnostics.py check --id header.csp --url 'https://my-site.example/login'
~~~

Каждый прогон сохраняется в отдельную папку под **logs/diagnostics**. Путь появится в консоли. Чтобы задать имя папки заранее, добавь **--out .\logs\my-run** с ещё не использованным именем. Папка содержит **report.md**, **report.json**, **burp.md** и **findings.env**.

В **burp.md** для каждой карточки есть команда перепроверки. Например, для уже созданного прогона можно посмотреть одну инструкцию и запустить проверку по ID из отчёта.

~~~powershell
py -3 -X utf8 .\site_diagnostics.py guide --report .\logs\my-run\report.json --finding '<ID из отчёта>'
py -3 -X utf8 .\site_diagnostics.py check --finding '<ID из отчёта>' --findings-env .\logs\my-run\findings.env
~~~

Код завершения 0 означает, что для проверенных ответов нет замечаний. Код 1 означает замечания, код 2 — ошибку прогона или отсутствие ответов. Статус **SKIPPED** в отчёте показывает, каких данных не хватило для правила.

## Профиль и вход

Скопируй **site.example.json** в **site.json** и замени адрес и пути на свой сайт. **start_urls** задаёт стартовые страницы, **allow_paths** и **exclude_paths** — разрешённые и исключённые префиксы. **navigation_query_keys** разрешает указанные параметры у найденных ссылок. Если нужен внутренний центр сертификации, добавь **ca_file** с путём к PEM относительно профиля.

Для входа скопируй **.env.example** в **.env** либо в отдельный **имя-сайта.credentials.env**. После знака равенства пиши значение как есть. Используй тестовую учётную запись.

- **none** подходит для открытых страниц.
- **form** использует **AUDIT_USERNAME** и **AUDIT_PASSWORD** и отправляет штатную форму входа. Пример настроек **auth** приведён ниже.
- **cookie** читает **AUDIT_SESSION_COOKIE** в формате значения заголовка Cookie. **bearer** читает токен из **AUDIT_BEARER_TOKEN**. В обоих случаях укажи **probe_path** и **success_marker**, чтобы проверить готовую сессию.

~~~json
{
  "mode": "form",
  "login_path": "/login",
  "submit_path": "/login",
  "username_field": "username",
  "password_field": "password",
  "probe_path": "/account",
  "success_marker": "Личный кабинет"
}
~~~

~~~powershell
py -3 -X utf8 .\site_diagnostics.py crawl --profile .\site.json --env-file .\.env --out .\logs\my-run
~~~

## HAR и покрытие

**--har** добавляет записанные в браузере ответы. Добавь **--har-only**, чтобы анализировать только файл. Указывай профиль нужного сайта или его URL. Для точечного анализа записи можно использовать **--har-index** с номером с единицы.

~~~powershell
py -3 -X utf8 .\site_diagnostics.py crawl --profile .\site.json --har .\site.har --har-only
py -3 -X utf8 .\site_diagnostics.py check --id response.debug --profile .\site.json --har .\site.har --har-index 5
~~~

Скрипт проверяет наблюдаемые ответы и конфигурацию. Охват зависит от области обхода, доступных ссылок, лимитов и состава HAR. Связанные лабы объясняют класс проблемы. Отладочные сообщения помечаются по известным признакам и требуют проверки.
