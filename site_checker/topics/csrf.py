"""Checks for PortSwigger topic #16: Cross-site request forgery (CSRF) (Block 7)."""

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

TOPIC_SLUG = "csrf"

def check_csrf_token_enforcement(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify state-changing endpoints require method-locked, session-bound CSRF tokens."""
    bound, early = prepare_check_inputs(ctx, spec, check_csrf_token_enforcement)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_csrf_token_enforcement, bound)

def check_cookie_injection_and_signing(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify CSRF cookies bind to sessions and reflected parameters strip CRLF."""
    bound, early = prepare_check_inputs(ctx, spec, check_cookie_injection_and_signing)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_cookie_injection_and_signing, bound)

def check_samesite_and_sibling_isolation(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify SameSite policies, confirmation redirects, and WebSocket Origin enforcement."""
    bound, early = prepare_check_inputs(ctx, spec, check_samesite_and_sibling_isolation)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_samesite_and_sibling_isolation, bound)

def check_referer_origin_strictness(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify Referer/Origin validation rejects missing headers and requires exact host match."""
    bound, early = prepare_check_inputs(ctx, spec, check_referer_origin_strictness)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_referer_origin_strictness, bound)

CHECK_ROWS = [
    (
        '7.1',
        'CSRF без защитных механизмов',
        'CSRF vulnerability with no defenses',
        'APPRENTICE',
        'https://portswigger.net/web-security/csrf/lab-no-defenses',
        'Check presence of unpredictable CSRF token on email change',
        'State-changing POST endpoints require valid anti-CSRF tokens',
        ('routes.change_email', 'params.email', 'identities.primary.session_cookie'),
        check_csrf_token_enforcement,
    ),
    (
        '7.2',
        'Проверка CSRF-токена в зависимости от метода запроса',
        'CSRF where token validation depends on request method',
        'PRACTITIONER',
        'https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-validation-depends-on-request-method',
        'Check HTTP method enforcement on CSRF-protected actions',
        'State-changing email updates reject GET requests cleanly',
        ('routes.change_email', 'params.email', 'identities.primary.session_cookie'),
        check_csrf_token_enforcement,
    ),
    (
        '7.3',
        'Проверка CSRF-токена только при его наличии',
        'CSRF where token validation depends on token being present',
        'PRACTITIONER',
        'https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-validation-depends-on-token-being-present',
        'Check CSRF token presence is mandatory on submission',
        'Omitting the csrf parameter causes rejection (400/403)',
        ('routes.change_email', 'identities.csrf_param_name', 'identities.primary.session_cookie'),
        check_csrf_token_enforcement,
    ),
    (
        '7.4',
        'CSRF-токен не привязан к сессии пользователя',
        'CSRF where token is not tied to user session',
        'PRACTITIONER',
        'https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-not-tied-to-user-session',
        'Check CSRF token binding to user session',
        "Another account's CSRF token is rejected for primary user session",
        ('routes.change_email', 'identities.primary.session_cookie', 'identities.secondary.csrf_token'),
        check_csrf_token_enforcement,
    ),
    (
        '7.5',
        'CSRF-токен привязан к отдельному cookie',
        'CSRF where token is tied to non-session cookie',
        'PRACTITIONER',
        'https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-tied-to-non-session-cookie',
        'Check non-session CSRF cookie integrity and CRLF injection',
        'Search/headers strip CRLF and csrfKey binds tightly to session',
        ('routes.change_email', 'routes.search', 'identities.csrf_cookie_name', 'identities.primary.session_cookie'),
        check_cookie_injection_and_signing,
    ),
    (
        '7.6',
        'Дублирование CSRF-токена в cookie',
        'CSRF where token is duplicated in cookie',
        'PRACTITIONER',
        'https://portswigger.net/web-security/csrf/bypassing-token-validation/lab-token-duplicated-in-cookie',
        'Check double-submit CSRF scheme against CRLF cookie overwrite',
        'CSRF tokens use server state or HMAC signing paired with CRLF header blocking',
        ('routes.change_email', 'routes.search', 'params.search', 'identities.primary.session_cookie'),
        check_cookie_injection_and_signing,
    ),
    (
        '7.7',
        'Обход SameSite Lax через подмену метода',
        'SameSite Lax bypass via method override',
        'PRACTITIONER',
        'https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-lax-bypass-via-method-override',
        'Check SameSite=Lax with framework _method override disabled',
        'GET requests cannot spoof POST via _method query override',
        ('routes.change_email', 'params.method_override', 'identities.primary.session_cookie'),
        check_samesite_and_sibling_isolation,
    ),
    (
        '7.8',
        'Обход SameSite Strict через перенаправление на клиенте',
        'SameSite Strict bypass via client-side redirect',
        'PRACTITIONER',
        'https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-client-side-redirect',
        'Check SameSite=Strict against relative client redirect traversal',
        'Confirmation redirects validate target IDs strictly (digits only)',
        ('routes.comment_confirm', 'routes.change_email', 'identities.primary.session_cookie'),
        check_samesite_and_sibling_isolation,
    ),
    (
        '7.9',
        'Лабораторная работа с платным доступом / SameSite Strict и соседний поддомен',
        'SameSite Strict bypass via sibling domain',
        'PRACTITIONER',
        'https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-sibling-domain',
        'Check sibling subdomains and WebSocket CSWSH Origin/token checks',
        'WebSockets verify Origin + CSRF tokens and sibling domains are XSS-free',
        ('routes.chat_websocket', 'external.sibling_subdomain_url', 'external.callback_host'),
        check_samesite_and_sibling_isolation,
    ),
    (
        '7.10',
        'Проверка Referer в зависимости от наличия заголовка',
        'CSRF where Referer validation depends on header being present',
        'PRACTITIONER',
        'https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses/lab-referer-validation-depends-on-header-being-present',
        'Check Referer defense behavior when header is omitted',
        'Requests missing Referer are rejected rather than allowed',
        ('routes.change_email', 'identities.primary.session_cookie'),
        check_referer_origin_strictness,
    ),
    (
        '7.11',
        'Обход некорректной проверки Referer',
        'CSRF with broken Referer validation',
        'PRACTITIONER',
        'https://portswigger.net/web-security/csrf/bypassing-referer-based-defenses/lab-referer-validation-broken',
        'Check Referer hostname equality parsing',
        'Referer validation compares exact URL scheme + host, not substring match',
        ('routes.change_email', 'identities.primary.session_cookie', 'external.test_harness_origin'),
        check_referer_origin_strictness,
    ),
]

TOPIC = register_topic(
    TopicSpec(
        slug=TOPIC_SLUG,
        site_number=16,
        report_block="Block 7",
        title="Cross-site request forgery (CSRF)",
        site_url="https://portswigger.net/web-security/csrf",
        summary="Reference module for Block 7 (11 labs) in ALL_LABS_SOLUTIONS.md.",
        checks=build_checks(TOPIC_SLUG, CHECK_ROWS),
    )
)
