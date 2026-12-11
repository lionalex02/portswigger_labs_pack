# Codex Chat: Найти невыполненные лабораторные
- Session ID: `01a2266d-11d2-7d10-a28b-530ddb334657`
- CWD: `C:\Users\liona\Desktop\MyProjects\texts`
- Source: `C:\Users\liona\.codex\sessions\2026\11\29\rollout-2026-11-29T13-30-11-01a2266d-11d2-7d10-a28b-530ddb334657.jsonl.zst`

---

## [2026-11-29T08:30:14.111Z] USER

вот папка найди в документах где какие лабораторные невыполнены, дай их список с названиями лаб, рядом с некоторыми ссылка, ищи среди пдф остальные дублирующие

## [2026-11-29T08:30:17.187Z] ASSISTANT

Проверю документы и PDF, сверю отметки о выполнении и соберу список без дублей. Для разбора файлов использую навыки PDF и Documents, а для оформления списка — personal-writing-style.

## [2026-11-29T08:32:05.442Z] ASSISTANT

Нашёл три отчёта в папке «Безопасность». PDF первых двух отчётов короче версий Word, поэтому сверяю обе версии, чтобы учесть поздние правки и не посчитать повторяющиеся лабы дважды.

## [2026-11-29T08:36:29.209Z] ASSISTANT

В папке «Безопасность» нашёл **7 пропущенных или незасчитанных лаб**. Ещё по одной есть описание попытки, но результат в отчёте не указан.

**Отчёт № 1**, стр. 25 и 29. :codex-file-citation{path="C:/Users/liona/Desktop/Безопасность/ЮнусовАВ_report1.pdf" purpose="source"}

- **2.18 Слепая SQL-инъекция с внеполосной утечкой данных** — пропущена с пометкой «слишком платно». В тексте эта пометка стоит под номером **2.19** из-за сдвига нумерации.
- **3.5 Слепое внедрение команд ОС с внеполосной эксфильтрацией данных** — пометка «платно».

**Отчёт № 2**, стр. 16, 17 и 22. :codex-file-citation{path="C:/Users/liona/Desktop/Безопасность/ЮнусовАВ_report2.pdf" purpose="source"}

- **6.25 Выход из песочницы AngularJS и обход CSP** — на скриншоте статус `Not solved`.
- **6.26 Использование XSS для кражи cookie** — пометка «платно».
- **7.9 Лабораторная работа с платным доступом** — так она записана в оглавлении раздела CSRF. Точного названия в отчёте нет.

**Отчёт № 3**, стр. 5. :codex-file-citation{path="C:/Users/liona/Desktop/Безопасность/ЮнусовАВ_report3.pdf" purpose="source"}

- **9.6 Слепой SSRF с обнаружением вне основного канала** — пометка «платно». [Задание PortSwigger](https://portswigger.net/web-security/ssrf/blind/lab-out-of-band-detection)
- **9.7 Слепой SSRF и Shellshock** — пометка «платно». [Задание PortSwigger](https://portswigger.net/web-security/ssrf/blind/lab-shellshock-exploitation)

**Проверить отдельно:** **2.16 Слепая SQL-инъекция с задержкой по времени и извлечением данных**. На стр. 25 первого отчёта попытка описана под номером **2.17**, итог не указан. Скриншот `Solved` выше относится к **2.15**, где задача только на задержку.

<oai-mem-citation>
<citation_entries>
MEMORY.md:626-628|note=[located the security reports and identified the repeated block]
rollout_summaries/2026-11-13T22-13-48-Olrl-report3_ai_detection_restore_block_9.md:8-8|note=[located the reports folder]
</citation_entries>
<rollout_ids>
01a1d6f9-598a-79e3-8bce-b1c27dc7af43
</rollout_ids>
</oai-mem-citation>

