# Полный каталог тем и лабораторных Web Security Academy (PortSwigger)

База знаний PortSwigger Web Security Academy содержит 31 тему и 273 практических лаборатории.

Распределение сложности лаб:
- **Apprentice** (базовый уровень): 61 лаба
- **Practitioner** (уровень специалиста): 173 лабы
- **Expert** (продвинутый/исследовательский уровень): 39 лаб
- **Всего**: 273 лабы в 31 категории

## Общая структура разделов

| Категория | Количество тем | Количество лабораторий |
|---|---|---|
| Server-side topics | 14 | 116 |
| Client-side topics | 6 | 59 |
| Advanced topics | 11 | 98 |
| **Итого** | **31** | **273** |


# Server-side topics

## 1. SQL injection
**URL темы:** [https://portswigger.net/web-security/sql-injection](https://portswigger.net/web-security/sql-injection)  
**Всего лабораторий:** 18

### Ключевые концепции и рассматриваемые темы:
- What is SQL injection (SQLi)?
- What is the impact of a successful SQL injection attack?
- How to detect SQL injection vulnerabilities
- SQL injection in different parts of the query
- SQL injection examples
- Retrieving hidden data
- Subverting application logic
- Retrieving data from other database tables
- Blind SQL injection vulnerabilities
- Second-order SQL injection
- Examining the database
- SQL injection in different contexts
- How to prevent SQL injection

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/sql-injection/blind
- https://portswigger.net/web-security/sql-injection/cheat-sheet
- https://portswigger.net/web-security/sql-injection/examining-the-database
- https://portswigger.net/web-security/sql-injection/union-attacks

### Практические лаборатории:
- `[APPRENTICE]` [SQL injection vulnerability in WHERE clause allowing retrieval of hidden data](https://portswigger.net/web-security/sql-injection/lab-retrieve-hidden-data)
- `[APPRENTICE]` [SQL injection vulnerability allowing login bypass](https://portswigger.net/web-security/sql-injection/lab-login-bypass)
- `[PRACTITIONER]` [SQL injection attack, querying the database type and version on Oracle](https://portswigger.net/web-security/sql-injection/examining-the-database/lab-querying-database-version-oracle)
- `[PRACTITIONER]` [SQL injection attack, querying the database type and version on MySQL and Microsoft](https://portswigger.net/web-security/sql-injection/examining-the-database/lab-querying-database-version-mysql-microsoft)
- `[PRACTITIONER]` [SQL injection attack, listing the database contents on non-Oracle databases](https://portswigger.net/web-security/sql-injection/examining-the-database/lab-listing-database-contents-non-oracle)
- `[PRACTITIONER]` [SQL injection attack, listing the database contents on Oracle](https://portswigger.net/web-security/sql-injection/examining-the-database/lab-listing-database-contents-oracle)
- `[PRACTITIONER]` [SQL injection UNION attack, determining the number of columns returned by the query](https://portswigger.net/web-security/sql-injection/union-attacks/lab-determine-number-of-columns)
- `[PRACTITIONER]` [SQL injection UNION attack, finding a column containing text](https://portswigger.net/web-security/sql-injection/union-attacks/lab-find-column-containing-text)
- `[PRACTITIONER]` [SQL injection UNION attack, retrieving data from other tables](https://portswigger.net/web-security/sql-injection/union-attacks/lab-retrieve-data-from-other-tables)
- `[PRACTITIONER]` [SQL injection UNION attack, retrieving multiple values in a single column](https://portswigger.net/web-security/sql-injection/union-attacks/lab-retrieve-multiple-values-in-single-column)
- `[PRACTITIONER]` [Blind SQL injection with conditional responses](https://portswigger.net/web-security/sql-injection/blind/lab-conditional-responses)
- `[PRACTITIONER]` [Blind SQL injection with conditional errors](https://portswigger.net/web-security/sql-injection/blind/lab-conditional-errors)
- `[PRACTITIONER]` [Visible error-based SQL injection](https://portswigger.net/web-security/sql-injection/blind/lab-sql-injection-visible-error-based)
- `[PRACTITIONER]` [Blind SQL injection with time delays](https://portswigger.net/web-security/sql-injection/blind/lab-time-delays)
- `[PRACTITIONER]` [Blind SQL injection with time delays and information retrieval](https://portswigger.net/web-security/sql-injection/blind/lab-time-delays-info-retrieval)
- `[PRACTITIONER]` [Blind SQL injection with out-of-band interaction](https://portswigger.net/web-security/sql-injection/blind/lab-out-of-band)
- `[PRACTITIONER]` [Blind SQL injection with out-of-band data exfiltration](https://portswigger.net/web-security/sql-injection/blind/lab-out-of-band-data-exfiltration)
- `[PRACTITIONER]` [SQL injection with filter bypass via XML encoding](https://portswigger.net/web-security/sql-injection/lab-sql-injection-with-filter-bypass-via-xml-encoding)

---

## 2. Authentication
**URL темы:** [https://portswigger.net/web-security/authentication](https://portswigger.net/web-security/authentication)  
**Всего лабораторий:** 14

### Ключевые концепции и рассматриваемые темы:
- Labs
- What is authentication?
- How do authentication vulnerabilities arise?
- What is the impact of vulnerable authentication?
- Vulnerabilities in authentication mechanisms
- Preventing attacks on your own authentication mechanisms

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/authentication/auth-lab-passwords
- https://portswigger.net/web-security/authentication/auth-lab-usernames
- https://portswigger.net/web-security/authentication/multi-factor
- https://portswigger.net/web-security/authentication/other-mechanisms
- https://portswigger.net/web-security/authentication/password-based
- https://portswigger.net/web-security/authentication/securing

### Практические лаборатории:
- `[APPRENTICE]` [Username enumeration via different responses](https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-different-responses)
- `[APPRENTICE]` [2FA simple bypass](https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-simple-bypass)
- `[APPRENTICE]` [Password reset broken logic](https://portswigger.net/web-security/authentication/other-mechanisms/lab-password-reset-broken-logic)
- `[PRACTITIONER]` [Username enumeration via subtly different responses](https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-subtly-different-responses)
- `[PRACTITIONER]` [Username enumeration via response timing](https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-response-timing)
- `[PRACTITIONER]` [Broken brute-force protection, IP block](https://portswigger.net/web-security/authentication/password-based/lab-broken-bruteforce-protection-ip-block)
- `[PRACTITIONER]` [Username enumeration via account lock](https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-account-lock)
- `[PRACTITIONER]` [2FA broken logic](https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-broken-logic)
- `[PRACTITIONER]` [Brute-forcing a stay-logged-in cookie](https://portswigger.net/web-security/authentication/other-mechanisms/lab-brute-forcing-a-stay-logged-in-cookie)
- `[PRACTITIONER]` [Offline password cracking](https://portswigger.net/web-security/authentication/other-mechanisms/lab-offline-password-cracking)
- `[PRACTITIONER]` [Password reset poisoning via middleware](https://portswigger.net/web-security/authentication/other-mechanisms/lab-password-reset-poisoning-via-middleware)
- `[PRACTITIONER]` [Password brute-force via password change](https://portswigger.net/web-security/authentication/other-mechanisms/lab-password-brute-force-via-password-change)
- `[EXPERT]` [Broken brute-force protection, multiple credentials per request](https://portswigger.net/web-security/authentication/password-based/lab-broken-brute-force-protection-multiple-credentials-per-request)
- `[EXPERT]` [2FA bypass using a brute-force attack](https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-bypass-using-a-brute-force-attack)

---

## 3. Path traversal
**URL темы:** [https://portswigger.net/web-security/file-path-traversal](https://portswigger.net/web-security/file-path-traversal)  
**Всего лабораторий:** 6

### Ключевые концепции и рассматриваемые темы:
- What is path traversal?
- Reading arbitrary files via path traversal
- Common obstacles to exploiting path traversal vulnerabilities
- How to prevent a path traversal attack

### Практические лаборатории:
- `[APPRENTICE]` [File path traversal, simple case](https://portswigger.net/web-security/file-path-traversal/lab-simple)
- `[PRACTITIONER]` [File path traversal, traversal sequences blocked with absolute path bypass](https://portswigger.net/web-security/file-path-traversal/lab-absolute-path-bypass)
- `[PRACTITIONER]` [File path traversal, traversal sequences stripped non-recursively](https://portswigger.net/web-security/file-path-traversal/lab-sequences-stripped-non-recursively)
- `[PRACTITIONER]` [File path traversal, traversal sequences stripped with superfluous URL-decode](https://portswigger.net/web-security/file-path-traversal/lab-superfluous-url-decode)
- `[PRACTITIONER]` [File path traversal, validation of start of path](https://portswigger.net/web-security/file-path-traversal/lab-validate-start-of-path)
- `[PRACTITIONER]` [File path traversal, validation of file extension with null byte bypass](https://portswigger.net/web-security/file-path-traversal/lab-validate-file-extension-null-byte-bypass)

---

## 4. Command injection
**URL темы:** [https://portswigger.net/web-security/os-command-injection](https://portswigger.net/web-security/os-command-injection)  
**Всего лабораторий:** 5

### Ключевые концепции и рассматриваемые темы:
- What is OS command injection?
- Injecting OS commands
- Useful commands
- Blind OS command injection vulnerabilities
- Ways of injecting OS commands
- How to prevent OS command injection attacks

### Практические лаборатории:
- `[APPRENTICE]` [OS command injection, simple case](https://portswigger.net/web-security/os-command-injection/lab-simple)
- `[PRACTITIONER]` [Blind OS command injection with time delays](https://portswigger.net/web-security/os-command-injection/lab-blind-time-delays)
- `[PRACTITIONER]` [Blind OS command injection with output redirection](https://portswigger.net/web-security/os-command-injection/lab-blind-output-redirection)
- `[PRACTITIONER]` [Blind OS command injection with out-of-band interaction](https://portswigger.net/web-security/os-command-injection/lab-blind-out-of-band)
- `[PRACTITIONER]` [Blind OS command injection with out-of-band data exfiltration](https://portswigger.net/web-security/os-command-injection/lab-blind-out-of-band-data-exfiltration)

---

## 5. Business logic vulnerabilities
**URL темы:** [https://portswigger.net/web-security/logic-flaws](https://portswigger.net/web-security/logic-flaws)  
**Всего лабораторий:** 12

### Ключевые концепции и рассматриваемые темы:
- What are business logic vulnerabilities?
- How do business logic vulnerabilities arise?
- What is the impact of business logic vulnerabilities?
- What are some examples of business logic vulnerabilities?
- How to prevent business logic vulnerabilities

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/logic-flaws/examples

### Практические лаборатории:
- `[APPRENTICE]` [Excessive trust in client-side controls](https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-excessive-trust-in-client-side-controls)
- `[APPRENTICE]` [High-level logic vulnerability](https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-high-level)
- `[APPRENTICE]` [Inconsistent security controls](https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-inconsistent-security-controls)
- `[APPRENTICE]` [Flawed enforcement of business rules](https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-flawed-enforcement-of-business-rules)
- `[PRACTITIONER]` [Low-level logic flaw](https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-low-level)
- `[PRACTITIONER]` [Inconsistent handling of exceptional input](https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-inconsistent-handling-of-exceptional-input)
- `[PRACTITIONER]` [Weak isolation on dual-use endpoint](https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-weak-isolation-on-dual-use-endpoint)
- `[PRACTITIONER]` [Insufficient workflow validation](https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-insufficient-workflow-validation)
- `[PRACTITIONER]` [Authentication bypass via flawed state machine](https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-authentication-bypass-via-flawed-state-machine)
- `[PRACTITIONER]` [Infinite money logic flaw](https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-infinite-money)
- `[PRACTITIONER]` [Authentication bypass via encryption oracle](https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-authentication-bypass-via-encryption-oracle)
- `[EXPERT]` [Bypassing access controls using email address parsing discrepancies](https://portswigger.net/web-security/logic-flaws/examples/lab-logic-flaws-bypassing-access-controls-using-email-address-parsing-discrepancies)

---

## 6. Information disclosure
**URL темы:** [https://portswigger.net/web-security/information-disclosure](https://portswigger.net/web-security/information-disclosure)  
**Всего лабораторий:** 5

### Ключевые концепции и рассматриваемые темы:
- What is information disclosure?
- How do information disclosure vulnerabilities arise?
- What is the impact of information disclosure vulnerabilities?
- Exploiting information disclosure
- How to prevent information disclosure vulnerabilities

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/information-disclosure/exploiting

### Практические лаборатории:
- `[APPRENTICE]` [Information disclosure in error messages](https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-error-messages)
- `[APPRENTICE]` [Information disclosure on debug page](https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-on-debug-page)
- `[APPRENTICE]` [Source code disclosure via backup files](https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-via-backup-files)
- `[APPRENTICE]` [Authentication bypass via information disclosure](https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-authentication-bypass)
- `[PRACTITIONER]` [Information disclosure in version control history](https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-version-control-history)

---

## 7. Access control
**URL темы:** [https://portswigger.net/web-security/access-control](https://portswigger.net/web-security/access-control)  
**Всего лабораторий:** 13

### Ключевые концепции и рассматриваемые темы:
- What is access control?
- Examples of broken access controls
- How to prevent access control vulnerabilities

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/access-control/idor
- https://portswigger.net/web-security/access-control/security-models

### Практические лаборатории:
- `[APPRENTICE]` [Unprotected admin functionality](https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality)
- `[APPRENTICE]` [Unprotected admin functionality with unpredictable URL](https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality-with-unpredictable-url)
- `[APPRENTICE]` [User role controlled by request parameter](https://portswigger.net/web-security/access-control/lab-user-role-controlled-by-request-parameter)
- `[APPRENTICE]` [User role can be modified in user profile](https://portswigger.net/web-security/access-control/lab-user-role-can-be-modified-in-user-profile)
- `[APPRENTICE]` [User ID controlled by request parameter](https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter)
- `[APPRENTICE]` [User ID controlled by request parameter, with unpredictable user IDs](https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-unpredictable-user-ids)
- `[APPRENTICE]` [User ID controlled by request parameter with data leakage in redirect](https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-data-leakage-in-redirect)
- `[APPRENTICE]` [User ID controlled by request parameter with password disclosure](https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-password-disclosure)
- `[APPRENTICE]` [Insecure direct object references](https://portswigger.net/web-security/access-control/lab-insecure-direct-object-references)
- `[PRACTITIONER]` [URL-based access control can be circumvented](https://portswigger.net/web-security/access-control/lab-url-based-access-control-can-be-circumvented)
- `[PRACTITIONER]` [Method-based access control can be circumvented](https://portswigger.net/web-security/access-control/lab-method-based-access-control-can-be-circumvented)
- `[PRACTITIONER]` [Multi-step process with no access control on one step](https://portswigger.net/web-security/access-control/lab-multi-step-process-with-no-access-control-on-one-step)
- `[PRACTITIONER]` [Referer-based access control](https://portswigger.net/web-security/access-control/lab-referer-based-access-control)

---

## 8. File upload vulnerabilities
**URL темы:** [https://portswigger.net/web-security/file-upload](https://portswigger.net/web-security/file-upload)  
**Всего лабораторий:** 7

### Ключевые концепции и рассматриваемые темы:
- What are file upload vulnerabilities?
- What is the impact of file upload vulnerabilities?
- How do file upload vulnerabilities arise?
- How do web servers handle requests for static files?
- Exploiting unrestricted file uploads to deploy a web shell
- Exploiting flawed validation of file uploads
- Exploiting file upload vulnerabilities without remote code execution
- Uploading files using PUT
- How to prevent file upload vulnerabilities

### Практические лаборатории:
- `[APPRENTICE]` [Remote code execution via web shell upload](https://portswigger.net/web-security/file-upload/lab-file-upload-remote-code-execution-via-web-shell-upload)
- `[APPRENTICE]` [Web shell upload via Content-Type restriction bypass](https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-content-type-restriction-bypass)
- `[PRACTITIONER]` [Web shell upload via path traversal](https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-path-traversal)
- `[PRACTITIONER]` [Web shell upload via extension blacklist bypass](https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-extension-blacklist-bypass)
- `[PRACTITIONER]` [Web shell upload via obfuscated file extension](https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-obfuscated-file-extension)
- `[PRACTITIONER]` [Remote code execution via polyglot web shell upload](https://portswigger.net/web-security/file-upload/lab-file-upload-remote-code-execution-via-polyglot-web-shell-upload)
- `[EXPERT]` [Web shell upload via race condition](https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-race-condition)

---

## 9. Race conditions
**URL темы:** [https://portswigger.net/web-security/race-conditions](https://portswigger.net/web-security/race-conditions)  
**Всего лабораторий:** 6

### Ключевые концепции и рассматриваемые темы:
- Limit overrun race conditions
- Hidden multi-step sequences
- Methodology
- Multi-endpoint race conditions
- Single-endpoint race conditions
- Session-based locking mechanisms
- Partial construction race conditions
- Time-sensitive attacks
- How to prevent race condition vulnerabilities

### Практические лаборатории:
- `[APPRENTICE]` [Limit overrun race conditions](https://portswigger.net/web-security/race-conditions/lab-race-conditions-limit-overrun)
- `[PRACTITIONER]` [Bypassing rate limits via race conditions](https://portswigger.net/web-security/race-conditions/lab-race-conditions-bypassing-rate-limits)
- `[PRACTITIONER]` [Multi-endpoint race conditions](https://portswigger.net/web-security/race-conditions/lab-race-conditions-multi-endpoint)
- `[PRACTITIONER]` [Single-endpoint race conditions](https://portswigger.net/web-security/race-conditions/lab-race-conditions-single-endpoint)
- `[PRACTITIONER]` [Exploiting time-sensitive vulnerabilities](https://portswigger.net/web-security/race-conditions/lab-race-conditions-exploiting-time-sensitive-vulnerabilities)
- `[EXPERT]` [Partial construction race conditions](https://portswigger.net/web-security/race-conditions/lab-race-conditions-partial-construction)

---

## 10. Server-side request forgery (SSRF)
**URL темы:** [https://portswigger.net/web-security/ssrf](https://portswigger.net/web-security/ssrf)  
**Всего лабораторий:** 7

### Ключевые концепции и рассматриваемые темы:
- What is SSRF?
- Labs
- What is the impact of SSRF attacks?
- Common SSRF attacks
- Circumventing common SSRF defenses
- Blind SSRF vulnerabilities
- Finding hidden attack surface for SSRF vulnerabilities

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/ssrf/blind
- https://portswigger.net/web-security/ssrf/url-validation-bypass-cheat-sheet

### Практические лаборатории:
- `[APPRENTICE]` [Basic SSRF against the local server](https://portswigger.net/web-security/ssrf/lab-basic-ssrf-against-localhost)
- `[APPRENTICE]` [Basic SSRF against another back-end system](https://portswigger.net/web-security/ssrf/lab-basic-ssrf-against-backend-system)
- `[PRACTITIONER]` [Blind SSRF with out-of-band detection](https://portswigger.net/web-security/ssrf/blind/lab-out-of-band-detection)
- `[PRACTITIONER]` [SSRF with blacklist-based input filter](https://portswigger.net/web-security/ssrf/lab-ssrf-with-blacklist-filter)
- `[PRACTITIONER]` [SSRF with filter bypass via open redirection vulnerability](https://portswigger.net/web-security/ssrf/lab-ssrf-filter-bypass-via-open-redirection)
- `[EXPERT]` [Blind SSRF with Shellshock exploitation](https://portswigger.net/web-security/ssrf/blind/lab-shellshock-exploitation)
- `[EXPERT]` [SSRF with whitelist-based input filter](https://portswigger.net/web-security/ssrf/lab-ssrf-with-whitelist-filter)

---

## 11. XXE injection
**URL темы:** [https://portswigger.net/web-security/xxe](https://portswigger.net/web-security/xxe)  
**Всего лабораторий:** 9

### Ключевые концепции и рассматриваемые темы:
- What is XML external entity injection?
- How do XXE vulnerabilities arise?
- What are the types of XXE attacks?
- Exploiting XXE to retrieve files
- Exploiting XXE to perform SSRF attacks
- Blind XXE vulnerabilities
- Finding hidden attack surface for XXE injection
- How to find and test for XXE vulnerabilities
- How to prevent XXE vulnerabilities

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/xxe/blind
- https://portswigger.net/web-security/xxe/xml-entities

### Практические лаборатории:
- `[APPRENTICE]` [Exploiting XXE using external entities to retrieve files](https://portswigger.net/web-security/xxe/lab-exploiting-xxe-to-retrieve-files)
- `[APPRENTICE]` [Exploiting XXE to perform SSRF attacks](https://portswigger.net/web-security/xxe/lab-exploiting-xxe-to-perform-ssrf)
- `[PRACTITIONER]` [Blind XXE with out-of-band interaction](https://portswigger.net/web-security/xxe/blind/lab-xxe-with-out-of-band-interaction)
- `[PRACTITIONER]` [Blind XXE with out-of-band interaction via XML parameter entities](https://portswigger.net/web-security/xxe/blind/lab-xxe-with-out-of-band-interaction-using-parameter-entities)
- `[PRACTITIONER]` [Exploiting blind XXE to exfiltrate data using a malicious external DTD](https://portswigger.net/web-security/xxe/blind/lab-xxe-with-out-of-band-exfiltration)
- `[PRACTITIONER]` [Exploiting blind XXE to retrieve data via error messages](https://portswigger.net/web-security/xxe/blind/lab-xxe-with-data-retrieval-via-error-messages)
- `[PRACTITIONER]` [Exploiting XInclude to retrieve files](https://portswigger.net/web-security/xxe/lab-xinclude-attack)
- `[PRACTITIONER]` [Exploiting XXE via image file upload](https://portswigger.net/web-security/xxe/lab-xxe-via-file-upload)
- `[EXPERT]` [Exploiting XXE to retrieve data by repurposing a local DTD](https://portswigger.net/web-security/xxe/blind/lab-xxe-trigger-error-message-by-repurposing-local-dtd)

---

## 12. NoSQL injection
**URL темы:** [https://portswigger.net/web-security/nosql-injection](https://portswigger.net/web-security/nosql-injection)  
**Всего лабораторий:** 4

### Ключевые концепции и рассматриваемые темы:
- Types of NoSQL injection
- NoSQL syntax injection
- NoSQL operator injection
- Exploiting syntax injection to extract data
- Exploiting NoSQL operator injection to extract data
- Timing based injection
- Preventing NoSQL injection

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/nosql-injection/nosql-databases

### Практические лаборатории:
- `[APPRENTICE]` [Detecting NoSQL injection](https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-detection)
- `[APPRENTICE]` [Exploiting NoSQL operator injection to bypass authentication](https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-bypass-authentication)
- `[PRACTITIONER]` [Exploiting NoSQL injection to extract data](https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-data)
- `[PRACTITIONER]` [Exploiting NoSQL operator injection to extract unknown fields](https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-unknown-fields)

---

## 13. API testing
**URL темы:** [https://portswigger.net/web-security/api-testing](https://portswigger.net/web-security/api-testing)  
**Всего лабораторий:** 5

### Ключевые концепции и рассматриваемые темы:
- API recon
- API documentation
- Identifying API endpoints
- Finding hidden parameters
- Preventing vulnerabilities in APIs

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/api-testing/server-side-parameter-pollution
- https://portswigger.net/web-security/api-testing/top-10-api-vulnerabilities

### Практические лаборатории:
- `[APPRENTICE]` [Exploiting an API endpoint using documentation](https://portswigger.net/web-security/api-testing/lab-exploiting-api-endpoint-using-documentation)
- `[PRACTITIONER]` [Exploiting server-side parameter pollution in a query string](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution/lab-exploiting-server-side-parameter-pollution-in-query-string)
- `[PRACTITIONER]` [Finding and exploiting an unused API endpoint](https://portswigger.net/web-security/api-testing/lab-exploiting-unused-api-endpoint)
- `[PRACTITIONER]` [Exploiting a mass assignment vulnerability](https://portswigger.net/web-security/api-testing/lab-exploiting-mass-assignment-vulnerability)
- `[EXPERT]` [Exploiting server-side parameter pollution in a REST URL](https://portswigger.net/web-security/api-testing/server-side-parameter-pollution/lab-exploiting-server-side-parameter-pollution-in-rest-url)

---

## 14. Web cache deception
**URL темы:** [https://portswigger.net/web-security/web-cache-deception](https://portswigger.net/web-security/web-cache-deception)  
**Всего лабораторий:** 5

### Ключевые концепции и рассматриваемые темы:
- PortSwigger research
- Web caches
- Constructing a web cache deception attack
- Exploiting static extension cache rules
- Exploiting static directory cache rules
- Exploiting file name cache rules
- Preventing web cache deception vulnerabilities

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/web-cache-deception/wcd-lab-delimiter-list

### Практические лаборатории:
- `[APPRENTICE]` [Exploiting path mapping for web cache deception](https://portswigger.net/web-security/web-cache-deception/lab-wcd-exploiting-path-mapping)
- `[PRACTITIONER]` [Exploiting path delimiters for web cache deception](https://portswigger.net/web-security/web-cache-deception/lab-wcd-exploiting-path-delimiters)
- `[PRACTITIONER]` [Exploiting origin server normalization for web cache deception](https://portswigger.net/web-security/web-cache-deception/lab-wcd-exploiting-origin-server-normalization)
- `[PRACTITIONER]` [Exploiting cache server normalization for web cache deception](https://portswigger.net/web-security/web-cache-deception/lab-wcd-exploiting-cache-server-normalization)
- `[EXPERT]` [Exploiting exact-match cache rules for web cache deception](https://portswigger.net/web-security/web-cache-deception/lab-wcd-exploiting-exact-match-cache-rules)

---


# Client-side topics

## 15. Cross-site scripting (XSS)
**URL темы:** [https://portswigger.net/web-security/cross-site-scripting](https://portswigger.net/web-security/cross-site-scripting)  
**Всего лабораторий:** 30

### Ключевые концепции и рассматриваемые темы:
- What is cross-site scripting (XSS)?
- How does XSS work?
- XSS proof of concept
- What are the types of XSS attacks?
- Reflected cross-site scripting
- Stored cross-site scripting
- DOM-based cross-site scripting
- What can XSS be used for?
- Impact of XSS vulnerabilities
- How to find and test for XSS vulnerabilities
- Content security policy
- Dangling markup injection
- How to prevent XSS attacks
- Common questions about cross-site scripting

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/cross-site-scripting/cheat-sheet
- https://portswigger.net/web-security/cross-site-scripting/content-security-policy
- https://portswigger.net/web-security/cross-site-scripting/contexts
- https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection
- https://portswigger.net/web-security/cross-site-scripting/dangling-markup
- https://portswigger.net/web-security/cross-site-scripting/dom-based
- https://portswigger.net/web-security/cross-site-scripting/exploiting
- https://portswigger.net/web-security/cross-site-scripting/preventing
- https://portswigger.net/web-security/cross-site-scripting/reflected
- https://portswigger.net/web-security/cross-site-scripting/stored

### Практические лаборатории:
- `[APPRENTICE]` [Reflected XSS into HTML context with nothing encoded](https://portswigger.net/web-security/cross-site-scripting/reflected/lab-html-context-nothing-encoded)
- `[APPRENTICE]` [Stored XSS into HTML context with nothing encoded](https://portswigger.net/web-security/cross-site-scripting/stored/lab-html-context-nothing-encoded)
- `[APPRENTICE]` []()
- `[APPRENTICE]` []()
- `[APPRENTICE]` []()
- `[APPRENTICE]` [DOM XSS in jQuery selector sink using a hashchange event](https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-jquery-selector-hash-change-event)
- `[APPRENTICE]` [Reflected XSS into attribute with angle brackets HTML-encoded](https://portswigger.net/web-security/cross-site-scripting/contexts/lab-attribute-angle-brackets-html-encoded)
- `[APPRENTICE]` []()
- `[APPRENTICE]` [Reflected XSS into a JavaScript string with angle brackets HTML encoded](https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-string-angle-brackets-html-encoded)
- `[PRACTITIONER]` []()
- `[PRACTITIONER]` [DOM XSS in AngularJS expression with angle brackets and double quotes HTML-encoded](https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-angularjs-expression)
- `[PRACTITIONER]` [Reflected DOM XSS](https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-dom-xss-reflected)
- `[PRACTITIONER]` [Stored DOM XSS](https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-dom-xss-stored)
- `[PRACTITIONER]` [Reflected XSS into HTML context with most tags and attributes blocked](https://portswigger.net/web-security/cross-site-scripting/contexts/lab-html-context-with-most-tags-and-attributes-blocked)
- `[PRACTITIONER]` [Reflected XSS into HTML context with all tags blocked except custom ones](https://portswigger.net/web-security/cross-site-scripting/contexts/lab-html-context-with-all-standard-tags-blocked)
- `[PRACTITIONER]` [Reflected XSS with some SVG markup allowed](https://portswigger.net/web-security/cross-site-scripting/contexts/lab-some-svg-markup-allowed)
- `[PRACTITIONER]` [Reflected XSS in canonical link tag](https://portswigger.net/web-security/cross-site-scripting/contexts/lab-canonical-link-tag)
- `[PRACTITIONER]` [Reflected XSS into a JavaScript string with single quote and backslash escaped](https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-string-single-quote-backslash-escaped)
- `[PRACTITIONER]` [Reflected XSS into a JavaScript string with angle brackets and double quotes HTML-encoded and single quotes escaped](https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-string-angle-brackets-double-quotes-encoded-single-quotes-escaped)
- `[PRACTITIONER]` []()
- `[PRACTITIONER]` [Reflected XSS into a template literal with angle brackets, single, double quotes, backslash and backticks Unicode-escaped](https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-template-literal-angle-brackets-single-double-quotes-backslash-backticks-escaped)
- `[PRACTITIONER]` [Exploiting cross-site scripting to steal cookies](https://portswigger.net/web-security/cross-site-scripting/exploiting/lab-stealing-cookies)
- `[PRACTITIONER]` [Exploiting cross-site scripting to capture passwords](https://portswigger.net/web-security/cross-site-scripting/exploiting/lab-capturing-passwords)
- `[PRACTITIONER]` [Exploiting XSS to bypass CSRF defenses](https://portswigger.net/web-security/cross-site-scripting/exploiting/lab-perform-csrf)
- `[EXPERT]` [Reflected XSS with AngularJS sandbox escape without strings](https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection/lab-angular-sandbox-escape-without-strings)
- `[EXPERT]` [Reflected XSS with AngularJS sandbox escape and CSP](https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection/lab-angular-sandbox-escape-and-csp)
- `[EXPERT]` []()
- `[EXPERT]` [Reflected XSS in a JavaScript URL with some characters blocked](https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-url-some-characters-blocked)
- `[PRACTITIONER]` [Reflected XSS protected by very strict CSP, with dangling markup attack](https://portswigger.net/web-security/cross-site-scripting/content-security-policy/lab-very-strict-csp-with-dangling-markup-attack)
- `[EXPERT]` [Reflected XSS protected by CSP, with CSP bypass](https://portswigger.net/web-security/cross-site-scripting/content-security-policy/lab-csp-bypass)

---

## 16. Cross-site request forgery (CSRF)
**URL темы:** [https://portswigger.net/web-security/csrf](https://portswigger.net/web-security/csrf)  
**Всего лабораторий:** 11

### Ключевые концепции и рассматриваемые темы:
- What is CSRF?
- What is the impact of a CSRF attack?
- How does CSRF work?
- How to construct a CSRF attack
- How to deliver a CSRF exploit
- Common defences against CSRF

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses
- https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions
- https://portswigger.net/web-security/csrf/bypassing-token-validation
- https://portswigger.net/web-security/csrf/preventing
- https://portswigger.net/web-security/csrf/xss-vs-csrf

### Практические лаборатории:
- `[APPRENTICE]` [CSRF vulnerability with no defenses](https://portswigger.net/web-security/csrf/lab-no-defenses)
- `[PRACTITIONER]` [CSRF where token validation depends on request method](https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-validation-depends-on-request-method)
- `[PRACTITIONER]` [CSRF where token validation depends on token being present](https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-validation-depends-on-token-being-present)
- `[PRACTITIONER]` [CSRF where token is not tied to user session](https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-not-tied-to-user-session)
- `[PRACTITIONER]` [CSRF where token is tied to non-session cookie](https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-tied-to-non-session-cookie)
- `[PRACTITIONER]` [CSRF where token is duplicated in cookie](https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-duplicated-in-cookie)
- `[PRACTITIONER]` [SameSite Lax bypass via method override](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-lax-bypass-via-method-override)
- `[PRACTITIONER]` [SameSite Strict bypass via client-side redirect](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-client-side-redirect)
- `[PRACTITIONER]` [SameSite Strict bypass via sibling domain](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-sibling-domain)
- `[PRACTITIONER]` [CSRF where Referer validation depends on header being present](https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses/lab-referer-validation-depends-on-header-being-present)
- `[PRACTITIONER]` [CSRF with broken Referer validation](https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses/lab-referer-validation-broken)

---

## 17. Cross-origin resource sharing (CORS)
**URL темы:** [https://portswigger.net/web-security/cors](https://portswigger.net/web-security/cors)  
**Всего лабораторий:** 3

### Ключевые концепции и рассматриваемые темы:
- What is CORS (cross-origin resource sharing)?
- Same-origin policy
- Relaxation of the same-origin policy
- Vulnerabilities arising from CORS configuration issues
- How to prevent CORS-based attacks

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/cors/access-control-allow-origin
- https://portswigger.net/web-security/cors/same-origin-policy

### Практические лаборатории:
- `[APPRENTICE]` [CORS vulnerability with basic origin reflection](https://portswigger.net/web-security/cors/lab-basic-origin-reflection-attack)
- `[APPRENTICE]` [CORS vulnerability with trusted null origin](https://portswigger.net/web-security/cors/lab-null-origin-whitelisted-attack)
- `[PRACTITIONER]` [CORS vulnerability with trusted insecure protocols](https://portswigger.net/web-security/cors/lab-breaking-https-attack)

---

## 18. Clickjacking
**URL темы:** [https://portswigger.net/web-security/clickjacking](https://portswigger.net/web-security/clickjacking)  
**Всего лабораторий:** 5

### Ключевые концепции и рассматриваемые темы:
- What is clickjacking?
- How to construct a basic clickjacking attack
- Clickjacking with prefilled form input
- Frame busting scripts
- Combining clickjacking with a DOM XSS attack
- Multistep clickjacking
- How to prevent clickjacking attacks

### Практические лаборатории:
- `[APPRENTICE]` [Basic clickjacking with CSRF token protection](https://portswigger.net/web-security/clickjacking/lab-basic-csrf-protected)
- `[APPRENTICE]` [Clickjacking with form input data prefilled from a URL parameter](https://portswigger.net/web-security/clickjacking/lab-prefilled-form-input)
- `[APPRENTICE]` [Clickjacking with a frame buster script](https://portswigger.net/web-security/clickjacking/lab-frame-buster-script)
- `[PRACTITIONER]` [Exploiting clickjacking vulnerability to trigger DOM-based XSS](https://portswigger.net/web-security/clickjacking/lab-exploiting-to-trigger-dom-based-xss)
- `[PRACTITIONER]` [Multistep clickjacking](https://portswigger.net/web-security/clickjacking/lab-multistep)

---

## 19. DOM-based vulnerabilities
**URL темы:** [https://portswigger.net/web-security/dom-based](https://portswigger.net/web-security/dom-based)  
**Всего лабораторий:** 7

### Ключевые концепции и рассматриваемые темы:
- What is the DOM?
- Taint-flow vulnerabilities
- DOM clobbering

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/dom-based/ajax-request-header-manipulation
- https://portswigger.net/web-security/dom-based/client-side-json-injection
- https://portswigger.net/web-security/dom-based/client-side-sql-injection
- https://portswigger.net/web-security/dom-based/client-side-xpath-injection
- https://portswigger.net/web-security/dom-based/controlling-the-web-message-source
- https://portswigger.net/web-security/dom-based/cookie-manipulation
- https://portswigger.net/web-security/dom-based/denial-of-service
- https://portswigger.net/web-security/dom-based/document-domain-manipulation
- https://portswigger.net/web-security/dom-based/dom-clobbering
- https://portswigger.net/web-security/dom-based/dom-data-manipulation
- https://portswigger.net/web-security/dom-based/html5-storage-manipulation
- https://portswigger.net/web-security/dom-based/javascript-injection
- https://portswigger.net/web-security/dom-based/link-manipulation
- https://portswigger.net/web-security/dom-based/local-file-path-manipulation
- https://portswigger.net/web-security/dom-based/open-redirection
- https://portswigger.net/web-security/dom-based/web-message-manipulation
- https://portswigger.net/web-security/dom-based/websocket-url-poisoning

### Практические лаборатории:
- `[PRACTITIONER]` [DOM XSS using web messages](https://portswigger.net/web-security/dom-based/controlling-the-web-message-source/lab-dom-xss-using-web-messages)
- `[PRACTITIONER]` [DOM XSS using web messages and a JavaScript URL](https://portswigger.net/web-security/dom-based/controlling-the-web-message-source/lab-dom-xss-using-web-messages-and-a-javascript-url)
- `[PRACTITIONER]` []()
- `[PRACTITIONER]` [DOM-based open redirection](https://portswigger.net/web-security/dom-based/open-redirection/lab-dom-open-redirection)
- `[PRACTITIONER]` [DOM-based cookie manipulation](https://portswigger.net/web-security/dom-based/cookie-manipulation/lab-dom-cookie-manipulation)
- `[EXPERT]` [Exploiting DOM clobbering to enable XSS](https://portswigger.net/web-security/dom-based/dom-clobbering/lab-dom-xss-exploiting-dom-clobbering)
- `[EXPERT]` [Clobbering DOM attributes to bypass HTML filters](https://portswigger.net/web-security/dom-based/dom-clobbering/lab-dom-clobbering-attributes-to-bypass-html-filters)

---

## 20. WebSockets
**URL темы:** [https://portswigger.net/web-security/websockets](https://portswigger.net/web-security/websockets)  
**Всего лабораторий:** 3

### Ключевые концепции и рассматриваемые темы:
- WebSockets
- Manipulating WebSocket traffic
- WebSockets security vulnerabilities
- How to secure a WebSocket connection

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking
- https://portswigger.net/web-security/websockets/what-are-websockets

### Практические лаборатории:
- `[APPRENTICE]` [Manipulating WebSocket messages to exploit vulnerabilities](https://portswigger.net/web-security/websockets/lab-manipulating-messages-to-exploit-vulnerabilities)
- `[PRACTITIONER]` [Cross-site WebSocket hijacking](https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking/lab)
- `[PRACTITIONER]` [Manipulating the WebSocket handshake to exploit vulnerabilities](https://portswigger.net/web-security/websockets/lab-manipulating-handshake-to-exploit-vulnerabilities)

---


# Advanced topics

## 21. Insecure deserialization
**URL темы:** [https://portswigger.net/web-security/deserialization](https://portswigger.net/web-security/deserialization)  
**Всего лабораторий:** 10

### Ключевые концепции и рассматриваемые темы:
- What is serialization?
- What is insecure deserialization?
- How do insecure deserialization vulnerabilities arise?
- What is the impact of insecure deserialization?
- How to exploit insecure deserialization vulnerabilities
- How to prevent insecure deserialization vulnerabilities

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/deserialization/exploiting

### Практические лаборатории:
- `[APPRENTICE]` [Modifying serialized objects](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-modifying-serialized-objects)
- `[PRACTITIONER]` [Modifying serialized data types](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-modifying-serialized-data-types)
- `[PRACTITIONER]` [Using application functionality to exploit insecure deserialization](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-using-application-functionality-to-exploit-insecure-deserialization)
- `[PRACTITIONER]` [Arbitrary object injection in PHP](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-arbitrary-object-injection-in-php)
- `[PRACTITIONER]` [Exploiting Java deserialization with Apache Commons](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-exploiting-java-deserialization-with-apache-commons)
- `[PRACTITIONER]` [Exploiting PHP deserialization with a pre-built gadget chain](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-exploiting-php-deserialization-with-a-pre-built-gadget-chain)
- `[PRACTITIONER]` [Exploiting Ruby deserialization using a documented gadget chain](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-exploiting-ruby-deserialization-using-a-documented-gadget-chain)
- `[EXPERT]` [Developing a custom gadget chain for Java deserialization](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-developing-a-custom-gadget-chain-for-java-deserialization)
- `[EXPERT]` [Developing a custom gadget chain for PHP deserialization](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-developing-a-custom-gadget-chain-for-php-deserialization)
- `[EXPERT]` [Using PHAR deserialization to deploy a custom gadget chain](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-using-phar-deserialization-to-deploy-a-custom-gadget-chain)

---

## 22. Web LLM attacks
**URL темы:** [https://portswigger.net/web-security/llm-attacks](https://portswigger.net/web-security/llm-attacks)  
**Всего лабораторий:** 8

### Ключевые концепции и рассматриваемые темы:
- What is a large language model?
- LLM attacks and prompt injection
- Detecting LLM vulnerabilities
- Exploiting LLM APIs, functions, and plugins
- Indirect prompt injection
- Leaking sensitive training data
- Defending against LLM attacks
- AI-powered scanner vulnerabilities

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/llm-attacks/ai-powered-scanner-vulnerabilities

### Практические лаборатории:
- `[APPRENTICE]` [Exploiting LLM APIs with excessive agency](https://portswigger.net/web-security/llm-attacks/lab-exploiting-llm-apis-with-excessive-agency)
- `[PRACTITIONER]` [Exploiting vulnerabilities in LLM APIs](https://portswigger.net/web-security/llm-attacks/lab-exploiting-vulnerabilities-in-llm-apis)
- `[PRACTITIONER]` [Indirect prompt injection](https://portswigger.net/web-security/llm-attacks/lab-indirect-prompt-injection)
- `[EXPERT]` [Exploiting insecure output handling in LLMs](https://portswigger.net/web-security/llm-attacks/lab-exploiting-insecure-output-handling-in-llms)
- `[APPRENTICE]` [Exploiting AI agents to perform destructive actions](https://portswigger.net/web-security/llm-attacks/ai-powered-scanner-vulnerabilities/lab-indirect-prompt-injection-via-ai-powered-scan)
- `[APPRENTICE]` [Exploiting AI agents to exfiltrate sensitive information](https://portswigger.net/web-security/llm-attacks/ai-powered-scanner-vulnerabilities/lab-sensitive-information-exfiltration)
- `[PRACTITIONER]` [Exploiting AI agents to trigger secondary vulnerabilities](https://portswigger.net/web-security/llm-attacks/ai-powered-scanner-vulnerabilities/lab-exploiting-target-website-vulnerabilities-to-bypass-restrictions)
- `[PRACTITIONER]` [Bypassing AI scanner defenses to exfiltrate sensitive information](https://portswigger.net/web-security/llm-attacks/ai-powered-scanner-vulnerabilities/lab-bypassing-ai-scanner-defenses-to-exfiltrate-sensitive-information)

---

## 23. GraphQL API vulnerabilities
**URL темы:** [https://portswigger.net/web-security/graphql](https://portswigger.net/web-security/graphql)  
**Всего лабораторий:** 5

### Ключевые концепции и рассматриваемые темы:
- Finding GraphQL endpoints
- Exploiting unsanitized arguments
- Discovering schema information
- Bypassing GraphQL introspection defenses
- Bypassing rate limiting using aliases
- GraphQL CSRF
- Preventing GraphQL attacks

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/graphql/what-is-graphql

### Практические лаборатории:
- `[APPRENTICE]` [Accessing private GraphQL posts](https://portswigger.net/web-security/graphql/lab-graphql-reading-private-posts)
- `[PRACTITIONER]` [Accidental exposure of private GraphQL fields](https://portswigger.net/web-security/graphql/lab-graphql-accidental-field-exposure)
- `[PRACTITIONER]` [Finding a hidden GraphQL endpoint](https://portswigger.net/web-security/graphql/lab-graphql-find-the-endpoint)
- `[PRACTITIONER]` [Bypassing GraphQL brute force protections](https://portswigger.net/web-security/graphql/lab-graphql-brute-force-protection-bypass)
- `[PRACTITIONER]` [Performing CSRF exploits over GraphQL](https://portswigger.net/web-security/graphql/lab-graphql-csrf-via-graphql-api)

---

## 24. Server-side template injection
**URL темы:** [https://portswigger.net/web-security/server-side-template-injection](https://portswigger.net/web-security/server-side-template-injection)  
**Всего лабораторий:** 7

### Ключевые концепции и рассматриваемые темы:
- What is server-side template injection?
- What is the impact of server-side template injection?
- How do server-side template injection vulnerabilities arise?
- Constructing a server-side template injection attack
- How to prevent server-side template injection vulnerabilities

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/server-side-template-injection/exploiting

### Практические лаборатории:
- `[PRACTITIONER]` [Basic server-side template injection](https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-basic)
- `[PRACTITIONER]` [Basic server-side template injection (code context)](https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-basic-code-context)
- `[PRACTITIONER]` [Server-side template injection using documentation](https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-using-documentation)
- `[PRACTITIONER]` [Server-side template injection in an unknown language with a documented exploit](https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-in-an-unknown-language-with-a-documented-exploit)
- `[PRACTITIONER]` [Server-side template injection with information disclosure via user-supplied objects](https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-with-information-disclosure-via-user-supplied-objects)
- `[EXPERT]` [Server-side template injection in a sandboxed environment](https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-in-a-sandboxed-environment)
- `[EXPERT]` [Server-side template injection with a custom exploit](https://portswigger.net/web-security/server-side-template-injection/exploiting/lab-server-side-template-injection-with-a-custom-exploit)

---

## 25. Web cache poisoning
**URL темы:** [https://portswigger.net/web-security/web-cache-poisoning](https://portswigger.net/web-security/web-cache-poisoning)  
**Всего лабораторий:** 13

### Ключевые концепции и рассматриваемые темы:
- What is web cache poisoning?
- What is the impact of a web cache poisoning attack?
- Constructing a web cache poisoning attack
- Exploiting web cache poisoning vulnerabilities
- How to prevent web cache poisoning vulnerabilities

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws
- https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws

### Практические лаборатории:
- `[PRACTITIONER]` [Web cache poisoning with an unkeyed header](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws/lab-web-cache-poisoning-with-an-unkeyed-header)
- `[PRACTITIONER]` [Web cache poisoning with an unkeyed cookie](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws/lab-web-cache-poisoning-with-an-unkeyed-cookie)
- `[PRACTITIONER]` [Web cache poisoning with multiple headers](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws/lab-web-cache-poisoning-with-multiple-headers)
- `[PRACTITIONER]` [Targeted web cache poisoning using an unknown header](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws/lab-web-cache-poisoning-targeted-using-an-unknown-header)
- `[PRACTITIONER]` [Web cache poisoning via an unkeyed query string](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws/lab-web-cache-poisoning-unkeyed-query)
- `[PRACTITIONER]` [Web cache poisoning via an unkeyed query parameter](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws/lab-web-cache-poisoning-unkeyed-param)
- `[PRACTITIONER]` [Parameter cloaking](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws/lab-web-cache-poisoning-param-cloaking)
- `[PRACTITIONER]` [Web cache poisoning via a fat GET request](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws/lab-web-cache-poisoning-fat-get)
- `[PRACTITIONER]` [URL normalization](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws/lab-web-cache-poisoning-normalization)
- `[EXPERT]` [Web cache poisoning to exploit a DOM vulnerability via a cache with strict cacheability criteria](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws/lab-web-cache-poisoning-to-exploit-a-dom-vulnerability-via-a-cache-with-strict-cacheability-criteria)
- `[EXPERT]` [Combining web cache poisoning vulnerabilities](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws/lab-web-cache-poisoning-combining-vulnerabilities)
- `[EXPERT]` [Cache key injection](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws/lab-web-cache-poisoning-cache-key-injection)
- `[EXPERT]` [Internal cache poisoning](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws/lab-web-cache-poisoning-internal)

---

## 26. HTTP Host header attacks
**URL темы:** [https://portswigger.net/web-security/host-header](https://portswigger.net/web-security/host-header)  
**Всего лабораторий:** 7

### Ключевые концепции и рассматриваемые темы:
- What is the HTTP Host header?
- What is the purpose of the HTTP Host header?
- What is an HTTP Host header attack?
- How do HTTP Host header vulnerabilities arise?
- Exploiting HTTP Host header vulnerabilities
- How to prevent HTTP Host header attacks

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/host-header/exploiting
- https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning

### Практические лаборатории:
- `[APPRENTICE]` [Basic password reset poisoning](https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning/lab-host-header-basic-password-reset-poisoning)
- `[APPRENTICE]` [Host header authentication bypass](https://portswigger.net/web-security/host-header/exploiting/lab-host-header-authentication-bypass)
- `[PRACTITIONER]` [Web cache poisoning via ambiguous requests](https://portswigger.net/web-security/host-header/exploiting/lab-host-header-web-cache-poisoning-via-ambiguous-requests)
- `[PRACTITIONER]` [Routing-based SSRF](https://portswigger.net/web-security/host-header/exploiting/lab-host-header-routing-based-ssrf)
- `[PRACTITIONER]` [SSRF via flawed request parsing](https://portswigger.net/web-security/host-header/exploiting/lab-host-header-ssrf-via-flawed-request-parsing)
- `[PRACTITIONER]` [Host validation bypass via connection state attack](https://portswigger.net/web-security/host-header/exploiting/lab-host-header-host-validation-bypass-via-connection-state-attack)
- `[EXPERT]` [Password reset poisoning via dangling markup](https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning/lab-host-header-password-reset-poisoning-via-dangling-markup)

---

## 27. HTTP request smuggling
**URL темы:** [https://portswigger.net/web-security/request-smuggling](https://portswigger.net/web-security/request-smuggling)  
**Всего лабораторий:** 22

### Ключевые концепции и рассматриваемые темы:
- What is HTTP request smuggling?
- What happens in an HTTP request smuggling attack?
- How do HTTP request smuggling vulnerabilities arise?
- How to perform an HTTP request smuggling attack
- How to identify HTTP request smuggling vulnerabilities
- How to exploit HTTP request smuggling vulnerabilities
- Advanced HTTP request smuggling
- Browser-powered request smuggling
- How to prevent HTTP request smuggling vulnerabilities

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/request-smuggling/advanced
- https://portswigger.net/web-security/request-smuggling/advanced/http2-downgrading
- https://portswigger.net/web-security/request-smuggling/advanced/http2-exclusive-vectors
- https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling
- https://portswigger.net/web-security/request-smuggling/advanced/response-queue-poisoning
- https://portswigger.net/web-security/request-smuggling/browser
- https://portswigger.net/web-security/request-smuggling/browser/cl-0
- https://portswigger.net/web-security/request-smuggling/browser/client-side-desync
- https://portswigger.net/web-security/request-smuggling/browser/pause-based-desync
- https://portswigger.net/web-security/request-smuggling/exploiting
- https://portswigger.net/web-security/request-smuggling/finding

### Практические лаборатории:
- `[PRACTITIONER]` [HTTP request smuggling, confirming a CL.TE vulnerability via differential responses](https://portswigger.net/web-security/request-smuggling/finding/lab-confirming-cl-te-via-differential-responses)
- `[PRACTITIONER]` [HTTP request smuggling, confirming a TE.CL vulnerability via differential responses](https://portswigger.net/web-security/request-smuggling/finding/lab-confirming-te-cl-via-differential-responses)
- `[PRACTITIONER]` [Exploiting HTTP request smuggling to bypass front-end security controls, CL.TE vulnerability](https://portswigger.net/web-security/request-smuggling/exploiting/lab-bypass-front-end-controls-cl-te)
- `[PRACTITIONER]` [Exploiting HTTP request smuggling to bypass front-end security controls, TE.CL vulnerability](https://portswigger.net/web-security/request-smuggling/exploiting/lab-bypass-front-end-controls-te-cl)
- `[PRACTITIONER]` [Exploiting HTTP request smuggling to reveal front-end request rewriting](https://portswigger.net/web-security/request-smuggling/exploiting/lab-reveal-front-end-request-rewriting)
- `[PRACTITIONER]` [Exploiting HTTP request smuggling to capture other users' requests](https://portswigger.net/web-security/request-smuggling/exploiting/lab-capture-other-users-requests)
- `[PRACTITIONER]` [Exploiting HTTP request smuggling to deliver reflected XSS](https://portswigger.net/web-security/request-smuggling/exploiting/lab-deliver-reflected-xss)
- `[PRACTITIONER]` [Response queue poisoning via H2.TE request smuggling](https://portswigger.net/web-security/request-smuggling/advanced/response-queue-poisoning/lab-request-smuggling-h2-response-queue-poisoning-via-te-request-smuggling)
- `[PRACTITIONER]` [H2.CL request smuggling](https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-h2-cl-request-smuggling)
- `[PRACTITIONER]` [HTTP/2 request smuggling via CRLF injection](https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-h2-request-smuggling-via-crlf-injection)
- `[PRACTITIONER]` [HTTP/2 request splitting via CRLF injection](https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-h2-request-splitting-via-crlf-injection)
- `[EXPERT]` [0.CL request smuggling](https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-0cl-request-smuggling)
- `[PRACTITIONER]` [CL.0 request smuggling](https://portswigger.net/web-security/request-smuggling/browser/cl-0/lab-cl-0-request-smuggling)
- `[PRACTITIONER]` [HTTP request smuggling, basic CL.TE vulnerability](https://portswigger.net/web-security/request-smuggling/lab-basic-cl-te)
- `[PRACTITIONER]` [HTTP request smuggling, basic TE.CL vulnerability](https://portswigger.net/web-security/request-smuggling/lab-basic-te-cl)
- `[PRACTITIONER]` [HTTP request smuggling, obfuscating the TE header](https://portswigger.net/web-security/request-smuggling/lab-obfuscating-te-header)
- `[EXPERT]` [Exploiting HTTP request smuggling to perform web cache poisoning](https://portswigger.net/web-security/request-smuggling/exploiting/lab-perform-web-cache-poisoning)
- `[EXPERT]` [Exploiting HTTP request smuggling to perform web cache deception](https://portswigger.net/web-security/request-smuggling/exploiting/lab-perform-web-cache-deception)
- `[EXPERT]` [Bypassing access controls via HTTP/2 request tunnelling](https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling/lab-request-smuggling-h2-bypass-access-controls-via-request-tunnelling)
- `[EXPERT]` [Web cache poisoning via HTTP/2 request tunnelling](https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling/lab-request-smuggling-h2-web-cache-poisoning-via-request-tunnelling)
- `[EXPERT]` [Client-side desync](https://portswigger.net/web-security/request-smuggling/browser/client-side-desync/lab-client-side-desync)
- `[EXPERT]` [Server-side pause-based request smuggling](https://portswigger.net/web-security/request-smuggling/browser/pause-based-desync/lab-server-side-pause-based-request-smuggling)

---

## 28. OAuth authentication
**URL темы:** [https://portswigger.net/web-security/oauth](https://portswigger.net/web-security/oauth)  
**Всего лабораторий:** 6

### Ключевые концепции и рассматриваемые темы:
- What is OAuth?
- How does OAuth 2.0 work?
- How do OAuth authentication vulnerabilities arise?
- Identifying OAuth authentication
- Recon
- Exploiting OAuth authentication vulnerabilities
- Extending OAuth with OpenID Connect
- Preventing OAuth authentication vulnerabilities

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/oauth/grant-types
- https://portswigger.net/web-security/oauth/openid
- https://portswigger.net/web-security/oauth/preventing

### Практические лаборатории:
- `[APPRENTICE]` [Authentication bypass via OAuth implicit flow](https://portswigger.net/web-security/oauth/lab-oauth-authentication-bypass-via-oauth-implicit-flow)
- `[PRACTITIONER]` [SSRF via OpenID dynamic client registration](https://portswigger.net/web-security/oauth/openid/lab-oauth-ssrf-via-openid-dynamic-client-registration)
- `[PRACTITIONER]` [Forced OAuth profile linking](https://portswigger.net/web-security/oauth/lab-oauth-forced-oauth-profile-linking)
- `[PRACTITIONER]` [OAuth account hijacking via redirect_uri](https://portswigger.net/web-security/oauth/lab-oauth-account-hijacking-via-redirect-uri)
- `[PRACTITIONER]` [Stealing OAuth access tokens via an open redirect](https://portswigger.net/web-security/oauth/lab-oauth-stealing-oauth-access-tokens-via-an-open-redirect)
- `[EXPERT]` [Stealing OAuth access tokens via a proxy page](https://portswigger.net/web-security/oauth/lab-oauth-stealing-oauth-access-tokens-via-a-proxy-page)

---

## 29. JWT attacks
**URL темы:** [https://portswigger.net/web-security/jwt](https://portswigger.net/web-security/jwt)  
**Всего лабораторий:** 8

### Ключевые концепции и рассматриваемые темы:
- What are JWTs?
- What are JWT attacks?
- What is the impact of JWT attacks?
- How do vulnerabilities to JWT attacks arise?
- How to work with JWTs in Burp Suite
- Exploiting flawed JWT signature verification
- Brute-forcing secret keys
- JWT header parameter injections
- JWT algorithm confusion
- How to prevent JWT attacks

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/jwt/algorithm-confusion

### Практические лаборатории:
- `[APPRENTICE]` [JWT authentication bypass via unverified signature](https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-unverified-signature)
- `[APPRENTICE]` [JWT authentication bypass via flawed signature verification](https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-flawed-signature-verification)
- `[PRACTITIONER]` [JWT authentication bypass via weak signing key](https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-weak-signing-key)
- `[PRACTITIONER]` [JWT authentication bypass via jwk header injection](https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-jwk-header-injection)
- `[PRACTITIONER]` [JWT authentication bypass via jku header injection](https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-jku-header-injection)
- `[PRACTITIONER]` [JWT authentication bypass via kid header path traversal](https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-kid-header-path-traversal)
- `[EXPERT]` [JWT authentication bypass via algorithm confusion](https://portswigger.net/web-security/jwt/algorithm-confusion/lab-jwt-authentication-bypass-via-algorithm-confusion)
- `[EXPERT]` [JWT authentication bypass via algorithm confusion with no exposed key](https://portswigger.net/web-security/jwt/algorithm-confusion/lab-jwt-authentication-bypass-via-algorithm-confusion-with-no-exposed-key)

---

## 30. Prototype pollution
**URL темы:** [https://portswigger.net/web-security/prototype-pollution](https://portswigger.net/web-security/prototype-pollution)  
**Всего лабораторий:** 10

### Ключевые концепции и рассматриваемые темы:
- How do prototype pollution vulnerabilities arise?
- Prototype pollution sources
- Prototype pollution sinks
- Prototype pollution gadgets

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/prototype-pollution/client-side
- https://portswigger.net/web-security/prototype-pollution/client-side/browser-apis
- https://portswigger.net/web-security/prototype-pollution/javascript-prototypes-and-inheritance
- https://portswigger.net/web-security/prototype-pollution/preventing
- https://portswigger.net/web-security/prototype-pollution/server-side

### Практические лаборатории:
- `[PRACTITIONER]` [Client-side prototype pollution via browser APIs](https://portswigger.net/web-security/prototype-pollution/client-side/browser-apis/lab-prototype-pollution-client-side-prototype-pollution-via-browser-apis)
- `[PRACTITIONER]` [DOM XSS via client-side prototype pollution](https://portswigger.net/web-security/prototype-pollution/client-side/lab-prototype-pollution-dom-xss-via-client-side-prototype-pollution)
- `[PRACTITIONER]` [DOM XSS via an alternative prototype pollution vector](https://portswigger.net/web-security/prototype-pollution/client-side/lab-prototype-pollution-dom-xss-via-an-alternative-prototype-pollution-vector)
- `[PRACTITIONER]` [Client-side prototype pollution via flawed sanitization](https://portswigger.net/web-security/prototype-pollution/client-side/lab-prototype-pollution-client-side-prototype-pollution-via-flawed-sanitization)
- `[PRACTITIONER]` [Client-side prototype pollution in third-party libraries](https://portswigger.net/web-security/prototype-pollution/client-side/lab-prototype-pollution-client-side-prototype-pollution-in-third-party-libraries)
- `[PRACTITIONER]` [Privilege escalation via server-side prototype pollution](https://portswigger.net/web-security/prototype-pollution/server-side/lab-privilege-escalation-via-server-side-prototype-pollution)
- `[PRACTITIONER]` [Detecting server-side prototype pollution without polluted property reflection](https://portswigger.net/web-security/prototype-pollution/server-side/lab-detecting-server-side-prototype-pollution-without-polluted-property-reflection)
- `[PRACTITIONER]` [Bypassing flawed input filters for server-side prototype pollution](https://portswigger.net/web-security/prototype-pollution/server-side/lab-bypassing-flawed-input-filters-for-server-side-prototype-pollution)
- `[PRACTITIONER]` [Remote code execution via server-side prototype pollution](https://portswigger.net/web-security/prototype-pollution/server-side/lab-remote-code-execution-via-server-side-prototype-pollution)
- `[EXPERT]` [Exfiltrating sensitive data via server-side prototype pollution](https://portswigger.net/web-security/prototype-pollution/server-side/lab-exfiltrating-sensitive-data-via-server-side-prototype-pollution)

---

## 31. Essential skills
**URL темы:** [https://portswigger.net/web-security/essential-skills](https://portswigger.net/web-security/essential-skills)  
**Всего лабораторий:** 2

### Ключевые концепции и рассматриваемые темы:
- Obfuscating attacks using encodings
- Using Burp Scanner during manual testing
- Identifying unknown vulnerabilities

### Специализированные подразделы и материалы:
- https://portswigger.net/web-security/essential-skills/obfuscating-attacks-using-encodings
- https://portswigger.net/web-security/essential-skills/using-burp-scanner-during-manual-testing

### Практические лаборатории:
- `[PRACTITIONER]` [Discovering vulnerabilities quickly with targeted scanning](https://portswigger.net/web-security/essential-skills/using-burp-scanner-during-manual-testing/lab-discovering-vulnerabilities-quickly-with-targeted-scanning)
- `[PRACTITIONER]` [Scanning non-standard data structures](https://portswigger.net/web-security/essential-skills/using-burp-scanner-during-manual-testing/lab-scanning-non-standard-data-structures)

---
