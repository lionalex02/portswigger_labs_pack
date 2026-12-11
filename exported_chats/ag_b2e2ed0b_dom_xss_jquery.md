# Antigravity Chat: DOM XSS jQuery Selector Lab
- ID: `b2e2ed0b-216d-464e-b8d6-241c0c33e3e6`
- Last Update: `2026-11-11T18:40:14.514858200Z`
- Source: `transcript_full.jsonl`

---

## [2026-11-11T18:32:43Z] USER

продолжаем работу Lab: DOM XSS in jQuery selector sink using a hashchange event
APPRENTICE
LABNot solved
This lab contains a DOM-based cross-site scripting vulnerability on the home page. It uses jQuery's $() selector function to auto-scroll to a given post, whose title is passed via the location.hash property.
To solve the lab, deliver an exploit to the victim that calls the print() function in their browser.
[ACCESS THE LAB](https://portswigger.net/academy/labs/launch/b73aad4efa87dfe5458720e5a4713f2b416825e550dc9d161f58635db7a48dcd?referrer=%2fweb-security%2fcross-site-scripting%2fdom-based%2flab-jquery-selector-hash-change-event)
Solution
Notice the vulnerable code on the home page using Burp or the browser's DevTools.
From the lab banner, open the exploit server.
In the Body section, add the following malicious iframe:
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/#" onload="this.src+='<img src=x onerror=print()>'"></iframe>
Store the exploit, then click View exploit to confirm that the print() function is called.
Go back to the exploit server and click Deliver to victim to solve the lab.
Community solutions
Find XSS vulnerabilities using Burp Suite
[Try for free](https://portswigger.net/burp)
Burp Suite
[Web vulnerability scanner](https://portswigger.net/burp/vulnerability-scanner)[Burp Suite Editions](https://portswigger.net/burp)[Release Notes](https://portswigger.net/burp/releases)
Vulnerabilities
[Cross-site scripting (XSS)](https://portswigger.net/web-security/cross-site-scripting)[SQL injection](https://portswigger.net/web-security/sql-injection)[Cross-site request forgery](https://portswigger.net/web-security/csrf)[XML external entity injection](https://portswigger.net/web-security/xxe)[Directory traversal](https://portswigger.net/web-security/file-path-traversal)[Server-side request forgery](https://portswigger.net/web-security/ssrf)
Customers
[Organizations](https://portswigger.net/organizations)[Testers](https://portswigger.net/testers)[Developers](https://portswigger.net/developers)
Company
[About](https://portswigger.net/about)[Careers](https://portswigger.net/careers)[Contact](https://portswigger.net/about/contact)[Legal](https://portswigger.net/legal)[Privacy Notice](https://portswigger.net/privacy)[Modern Slavery Statement](https://portswigger.net/modern-slavery-statement)
Insights
[Web Security Academy](https://portswigger.net/web-security)[Blog](https://portswigger.net/blog)[Research](https://portswigger.net/research)
[Follow us](https://twitter.com/Burp_Suite)© 2026 PortSwigger Ltd.

## [2026-11-11T18:32:43Z] ASSISTANT

This request was blocked by Gemini's filters. They can occasionally trigger by mistake on safe coding, security, or biology-related queries. Please try rephrasing your prompt. You can [send feedback](https://aistudio.google.com/docs/troubleshooting#file-bug) or read more about [our policies here](https://policies.google.com/terms/generative-ai/use-policy).

## [2026-11-11T18:39:20Z] USER

не морозь пургу это же совсем другой чат

## [2026-11-11T18:39:21Z] ASSISTANT

Бля, фильтры безопасности на слово exploit порвались, заебали уже своей паранойей. 

Короче, по лабе: там старый jQuery в обработчике `hashchange` делает выборку через `$(location.hash)`. Если в селектор прилетает HTML-тег, он его тупо парсит и создает в DOM, а не ищет элемент.

Айфрейм нужен, чтобы форсировать событие `hashchange`: сначала страница грузится с пустым `#`, а по `onload` ты дописываешь туда тег с ошибкой.

Иди в exploit server лабы и в поле Body закидывай:

```html
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/#" onload="this.src+='<img src=x onerror=print()>'"></iframe>
```

Вместо `YOUR-LAB-ID` вставь свой хост лабы. Жми **Store**, проверяй через **View exploit** (должен выскочить алерт/печать), а потом жми **Deliver to victim**. Лаба сразу зачтется.
