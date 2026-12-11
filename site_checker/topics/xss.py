"""Checks for PortSwigger topic #15: Cross-site scripting (XSS) (Block 6)."""

from __future__ import annotations

from site_checker.client import ResponseAssertions  # noqa: F401 - ready for check implementations
from site_checker.diff import build_query_route, compare_responses  # noqa: F401 - ready for baseline vs test diffing
from site_checker.models import AuditContext, CheckResult, CheckSpec, TopicSpec
from site_checker.topics._base import (
    build_checks,
    prepare_check_inputs,
    register_topic,
    run_unimplemented_stub,
)

TOPIC_SLUG = "xss"

def check_html_body_context_encoding(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify reflected and stored HTML body text escapes special markup characters."""
    bound, early = prepare_check_inputs(ctx, spec, check_html_body_context_encoding)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_html_body_context_encoding, bound)

def check_dom_sources_and_sinks(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify client scripts avoid document.write, innerHTML, eval, and unsafe DOM selectors."""
    bound, early = prepare_check_inputs(ctx, spec, check_dom_sources_and_sinks)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_dom_sources_and_sinks, bound)

def check_client_template_frameworks(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify client templates isolate user query parameters from template evaluation."""
    bound, early = prepare_check_inputs(ctx, spec, check_client_template_frameworks)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_client_template_frameworks, bound)

def check_tag_and_svg_allowlists(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify HTML/SVG sanitizers apply strict allowlists over custom tags and events."""
    bound, early = prepare_check_inputs(ctx, spec, check_tag_and_svg_allowlists)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_tag_and_svg_allowlists, bound)

def check_attribute_and_uri_contexts(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify attribute reflections encode quotes and validate URL schemes strictly."""
    bound, early = prepare_check_inputs(ctx, spec, check_attribute_and_uri_contexts)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_attribute_and_uri_contexts, bound)

def check_js_string_and_template_contexts(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify inline JS literals, event attributes, and templates encode cleanly."""
    bound, early = prepare_check_inputs(ctx, spec, check_js_string_and_template_contexts)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_js_string_and_template_contexts, bound)

def check_session_cookie_and_csrf_hardening(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify HttpOnly session cookies and same-origin defenses on sensitive actions."""
    bound, early = prepare_check_inputs(ctx, spec, check_session_cookie_and_csrf_hardening)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_session_cookie_and_csrf_hardening, bound)

def check_csp_header_integrity(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify strict CSP sets base-uri and ignores query injection in report-uri."""
    bound, early = prepare_check_inputs(ctx, spec, check_csp_header_integrity)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_csp_header_integrity, bound)

CHECK_ROWS = [
    (
        '6.1',
        'Отражённый XSS в HTML без кодирования',
        'Reflected XSS into HTML context with nothing encoded',
        'APPRENTICE',
        'https://portswigger.net/web-security/cross-site-scripting/reflected/lab-html-context-nothing-encoded',
        'Check HTML encoding on reflected search output',
        'Angle brackets are HTML-encoded in search headings',
        ('routes.search', 'params.search'),
        check_html_body_context_encoding,
    ),
    (
        '6.2',
        'Хранимый XSS в HTML без кодирования',
        'Stored XSS into HTML context with nothing encoded',
        'APPRENTICE',
        'https://portswigger.net/web-security/cross-site-scripting/stored/lab-html-context-nothing-encoded',
        'Check HTML encoding on stored blog comments',
        'Stored comment HTML characters render safely as plain text',
        ('routes.blog_post', 'routes.post_comment', 'params.comment', 'test_ids.sample_post_id'),
        check_html_body_context_encoding,
    ),
    (
        '6.3',
        'DOM XSS через document.write и location.search',
        'DOM XSS in document.write sink using source location.search',
        'APPRENTICE',
        'https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-document-write-sink',
        'Check DOM safety against location.search into document.write',
        'Client scripts avoid document.write with query strings',
        ('routes.search', 'params.search'),
        check_dom_sources_and_sinks,
    ),
    (
        '6.4',
        'DOM XSS через document.write внутри select',
        'DOM XSS in document.write sink using source location.search inside a select element',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-document-write-sink-inside-select-element',
        'Check DOM safety inside select/option rendering',
        'Store selector options populate via safe DOM methods instead of document.write',
        ('routes.product', 'params.product_id', 'params.store_id', 'test_ids.sample_product_id'),
        check_dom_sources_and_sinks,
    ),
    (
        '6.5',
        'DOM XSS через innerHTML и location.search',
        'DOM XSS in innerHTML sink using source location.search',
        'APPRENTICE',
        'https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-innerhtml-sink',
        'Check DOM safety against innerHTML assignment',
        'Client widgets use textContent instead of innerHTML',
        ('routes.search', 'params.search'),
        check_dom_sources_and_sinks,
    ),
    (
        '6.6',
        'DOM XSS в атрибуте href через jQuery',
        'DOM XSS in jQuery anchor href attribute sink using location.search source',
        'APPRENTICE',
        'https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-jquery-href-attribute-sink',
        'Check anchor href sanitization on returnPath',
        'Back links restrict schemes strictly to relative paths or http/https',
        ('routes.feedback', 'params.return_path'),
        check_dom_sources_and_sinks,
    ),
    (
        '6.7',
        'DOM XSS в селекторе jQuery через hashchange',
        'DOM XSS in jQuery selector sink using a hashchange event',
        'APPRENTICE',
        'https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-jquery-selector-hash-change-event',
        'Check DOM selector handling of location.hash',
        'Hash fragments never flow into jQuery HTML-parsing selectors',
        ('routes.home',),
        check_dom_sources_and_sinks,
    ),
    (
        '6.8',
        'DOM XSS в выражении AngularJS',
        'DOM XSS in AngularJS expression with angle brackets and double quotes HTML-encoded',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-angularjs-expression',
        'Check AngularJS expression isolation in HTML pages',
        'User inputs are never rendered inside ng-app AngularJS templates',
        ('routes.search', 'params.search'),
        check_client_template_frameworks,
    ),
    (
        '6.9',
        'Отражённый DOM XSS',
        'Reflected DOM XSS',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-dom-xss-reflected',
        'Check client JSON parsing safety (no eval + proper escaping)',
        'Client parses search JSON with JSON.parse without eval',
        ('routes.search', 'params.search'),
        check_dom_sources_and_sinks,
    ),
    (
        '6.10',
        'Хранимый DOM XSS',
        'Stored DOM XSS',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-dom-xss-stored',
        'Check stored client comment rendering replaces all HTML delimiters',
        'All occurrences of angle brackets are safely encoded/escaped',
        ('routes.blog_post', 'routes.post_comment', 'params.comment', 'test_ids.sample_post_id'),
        check_dom_sources_and_sinks,
    ),
    (
        '6.11',
        'Отражённый XSS с блокировкой тегов и атрибутов',
        'Reflected XSS into HTML context with most tags and attributes blocked',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/lab-html-context-with-most-tags-and-attributes-blocked',
        'Check sanitizer blocks uncommon body/onresize attributes',
        'Sanitizer applies a strict allowlist rather than partial tag blocklist',
        ('routes.search', 'params.search'),
        check_tag_and_svg_allowlists,
    ),
    (
        '6.12',
        'Отражённый XSS с блокировкой всех тегов, кроме собственных',
        'Reflected XSS into HTML context with all tags blocked except custom ones',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/lab-html-context-with-all-standard-tags-blocked',
        'Check sanitizer blocks custom HTML5 tags and onfocus attributes',
        'Sanitizer permits only explicitly safe standard HTML tags',
        ('routes.search', 'params.search'),
        check_tag_and_svg_allowlists,
    ),
    (
        '6.13',
        'Отражённый XSS с блокировкой обработчиков событий и href',
        'Reflected XSS with event handlers and href attributes blocked',
        'EXPERT',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/lab-event-handlers-and-href-attributes-blocked',
        'Check SVG sanitizer strips animate tags mutating href',
        'SVG animate elements and scripting attributes are removed',
        ('routes.search', 'params.search'),
        check_tag_and_svg_allowlists,
    ),
    (
        '6.14',
        'Отражённый XSS с разрешённой SVG-разметкой',
        'Reflected XSS with some SVG markup allowed',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/lab-some-svg-markup-allowed',
        'Check SVG sanitizer strips animatetransform and onbegin events',
        'SVG animation tags and on* event handlers are rejected',
        ('routes.search', 'params.search'),
        check_tag_and_svg_allowlists,
    ),
    (
        '6.15',
        'Отражённый XSS в атрибуте с кодированием угловых скобок',
        'Reflected XSS into attribute with angle brackets HTML-encoded',
        'APPRENTICE',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/lab-attribute-angle-brackets-html-encoded',
        'Check double-quote encoding inside HTML input attributes',
        'Quotes are HTML-encoded when reflected inside quoted attributes',
        ('routes.search', 'params.search'),
        check_attribute_and_uri_contexts,
    ),
    (
        '6.16',
        'Хранимый XSS в href с кодированием двойных кавычек',
        'Stored XSS into anchor href attribute with double quotes HTML-encoded',
        'APPRENTICE',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/lab-href-attribute-double-quotes-html-encoded',
        'Check URL scheme validation on author website links',
        'Author website field requires http:// or https:// prefix',
        ('routes.blog_post', 'routes.post_comment', 'params.website', 'test_ids.sample_post_id'),
        check_attribute_and_uri_contexts,
    ),
    (
        '6.17',
        'Отражённый XSS в теге canonical',
        'Reflected XSS in canonical link tag',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/lab-canonical-link-tag',
        'Check quote encoding inside canonical link tags',
        'Canonical href properly URL/HTML encodes single quotes and attributes',
        ('routes.home',),
        check_attribute_and_uri_contexts,
    ),
    (
        '6.18',
        'Отражённый XSS в строке JavaScript с экранированием',
        'Reflected XSS into a JavaScript string with single quote and backslash escaped',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-string-single-quote-backslash-escaped',
        'Check inline script breaking via closing script tags',
        'Server data embedded in JS uses strict JSON encoding and escapes /',
        ('routes.search', 'params.search'),
        check_js_string_and_template_contexts,
    ),
    (
        '6.19',
        'Отражённый XSS в строке JavaScript с кодированием',
        'Reflected XSS into a JavaScript string with angle brackets and double quotes HTML-encoded and single quotes escaped',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-string-angle-brackets-double-quotes-encoded-single-quotes-escaped',
        'Check backslash escaping inside JS string literals',
        'Escapers escape backslashes prior to quotes cleanly',
        ('routes.search', 'params.search'),
        check_js_string_and_template_contexts,
    ),
    (
        '6.20',
        'Отражённый XSS в URL JavaScript с блокировкой символов',
        'Reflected XSS in a JavaScript URL with some characters blocked',
        'EXPERT',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-url-some-characters-blocked',
        'Check query interpolation inside javascript: link handlers',
        'Back links avoid building dynamic inline javascript: URL strings',
        ('routes.blog_post', 'params.post_id', 'test_ids.sample_post_id'),
        check_js_string_and_template_contexts,
    ),
    (
        '6.21',
        'Отражённый XSS в JavaScript с кодированием угловых скобок',
        'Reflected XSS into a JavaScript string with angle brackets HTML encoded',
        'APPRENTICE',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-string-angle-brackets-html-encoded',
        'Check single-quote escaping inside JS string variables',
        'Single quotes are escaped when embedded inside JS single-quoted strings',
        ('routes.search', 'params.search'),
        check_js_string_and_template_contexts,
    ),
    (
        '6.22',
        'Хранимый XSS в onclick с экранированием одинарных кавычек',
        'Stored XSS into onclick event with angle brackets and double quotes HTML-encoded and single quotes and backslash escaped',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/lab-onclick-event-angle-brackets-double-quotes-html-encoded-single-quotes-backslash-escaped',
        'Check inline onclick context encoding after HTML entity decode',
        'Data inside event attributes uses context-aware JS + HTML encoding',
        ('routes.blog_post', 'routes.post_comment', 'params.website', 'test_ids.sample_post_id'),
        check_js_string_and_template_contexts,
    ),
    (
        '6.23',
        'Отражённый XSS в шаблонной строке JavaScript',
        'Reflected XSS into a template literal with angle brackets, single, double quotes, backslash and backticks Unicode-escaped',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/lab-javascript-template-literal-angle-brackets-single-double-quotes-backslash-backticks-escaped',
        'Check ES6 template literal interpolation safety',
        'Untrusted strings never interpolate inside backtick template literals',
        ('routes.search', 'params.search'),
        check_js_string_and_template_contexts,
    ),
    (
        '6.24',
        'Выход из песочницы AngularJS без строк',
        'Reflected XSS with AngularJS sandbox escape without strings',
        'EXPERT',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection/lab-angular-sandbox-escape-without-strings',
        'Check AngularJS sandbox isolation against query params',
        'AngularJS is upgraded/removed or user params never hit template evaluation',
        ('routes.search', 'params.search'),
        check_client_template_frameworks,
    ),
    (
        '6.25',
        'Выход из песочницы AngularJS и обход CSP (Отражённый XSS, AngularJS и CSP)',
        'Reflected XSS with AngularJS sandbox escape and CSP',
        'EXPERT',
        'https://portswigger.net/web-security/cross-site-scripting/contexts/client-side-template-injection/lab-angular-sandbox-escape-and-csp',
        'Check CSP paired with AngularJS template isolation',
        'CSP and AngularJS bindings disallow ng-focus/filter expression gadgets',
        ('routes.search', 'params.search', 'external.test_harness_origin'),
        check_client_template_frameworks,
    ),
    (
        '6.26',
        'Использование XSS для кражи cookie (XSS и компрометация cookie)',
        'Exploiting cross-site scripting to steal cookies',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/exploiting/lab-stealing-cookies',
        'Check session cookie HttpOnly protection against XSS reading',
        'Session Set-Cookie headers enforce HttpOnly',
        ('routes.login', 'routes.post_comment', 'identities.session_cookie_name', 'external.callback_host'),
        check_session_cookie_and_csrf_hardening,
    ),
    (
        '6.27',
        'Использование XSS для перехвата паролей',
        'Exploiting cross-site scripting to capture passwords',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/exploiting/lab-capturing-passwords',
        'Check comment rendering prevents form injection targeting autofill',
        'Password autofill views cannot contain arbitrary user-injected inputs',
        ('routes.blog_post', 'routes.post_comment', 'test_ids.sample_post_id'),
        check_session_cookie_and_csrf_hardening,
    ),
    (
        '6.28',
        'Использование XSS для обхода защиты от CSRF',
        'Exploiting XSS to bypass CSRF defenses',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/exploiting/lab-perform-csrf',
        'Check critical actions against same-origin XSS automation',
        'HTML injection is prevented and sensitive actions require step-up verification',
        ('routes.post_comment', 'routes.change_email', 'identities.primary.session_cookie'),
        check_session_cookie_and_csrf_hardening,
    ),
    (
        '6.29',
        'Отражённый XSS со строгой CSP и незавершённой разметкой',
        'Reflected XSS protected by very strict CSP, with dangling markup attack',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cross-site-scripting/content-security-policy/lab-very-strict-csp-with-dangling-markup-attack',
        'Check strict CSP includes base-uri directive against dangling markup',
        "CSP sets base-uri 'none' or 'self' alongside strict script policies",
        ('routes.my_account', 'identities.primary.session_cookie'),
        check_csp_header_integrity,
    ),
    (
        '6.30',
        'Отражённый XSS с обходом CSP',
        'Reflected XSS protected by CSP, with CSP bypass',
        'EXPERT',
        'https://portswigger.net/web-security/cross-site-scripting/content-security-policy/lab-csp-bypass',
        'Check CSP header rejects query parameter injection into report-uri',
        'CSP report-uri strips semicolons or ignores user query tokens',
        ('routes.home', 'params.csp_token'),
        check_csp_header_integrity,
    ),
]

TOPIC = register_topic(
    TopicSpec(
        slug=TOPIC_SLUG,
        site_number=15,
        report_block="Block 6",
        title="Cross-site scripting (XSS)",
        site_url="https://portswigger.net/web-security/cross-site-scripting",
        summary="Reference module for Block 6 (30 labs) in ALL_LABS_SOLUTIONS.md.",
        checks=build_checks(TOPIC_SLUG, CHECK_ROWS),
    )
)
