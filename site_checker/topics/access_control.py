"""Checks for PortSwigger topic #7: Access control (Block 11)."""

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

TOPIC_SLUG = "access-control"

def check_unprotected_admin_routes(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify admin endpoints enforce role authentication regardless of path secrecy."""
    bound, early = prepare_check_inputs(ctx, spec, check_unprotected_admin_routes)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_unprotected_admin_routes, bound)

def check_role_and_header_bypass(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify authorization trusts server sessions instead of cookies, methods, mass assignment, or proxy headers."""
    bound, early = prepare_check_inputs(ctx, spec, check_role_and_header_bypass)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_role_and_header_bypass, bound)

def check_idor_and_user_params(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify ownership checks across user profiles, GUIDs, 302 redirects, password inputs, and file downloads."""
    bound, early = prepare_check_inputs(ctx, spec, check_idor_and_user_params)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_idor_and_user_params, bound)

def check_multistep_and_referer_acl(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify every step of privileged workflows validates session roles rather than Referer."""
    bound, early = prepare_check_inputs(ctx, spec, check_multistep_and_referer_acl)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_multistep_and_referer_acl, bound)

CHECK_ROWS = [
    (
        '11.1',
        'Незащищённые функции администратора',
        'Unprotected admin functionality',
        'APPRENTICE',
        'https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality',
        'Check authentication enforcement on robots.txt-listed admin paths',
        'Unauthenticated requests to admin panel URLs receive 401/403',
        ('routes.robots_txt', 'routes.admin_panel'),
        check_unprotected_admin_routes,
    ),
    (
        '11.2',
        'Незащищённые функции администратора с непредсказуемым URL',
        'Unprotected admin functionality with unpredictable URL',
        'APPRENTICE',
        'https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality-with-unpredictable-url',
        'Check authentication enforcement on unpredictable admin URLs',
        'Security never relies on secret URL paths; admin role is verified',
        ('routes.home', 'routes.admin_panel'),
        check_unprotected_admin_routes,
    ),
    (
        '11.3',
        'Роль пользователя в параметре запроса',
        'User role controlled by request parameter',
        'APPRENTICE',
        'https://portswigger.net/web-security/access-control/lab-user-role-controlled-by-request-parameter',
        'Check server-side role trust vs mutable client role cookie',
        'Tampering client role/Admin cookie grants zero administrative access',
        ('routes.my_account', 'routes.admin_panel', 'identities.primary.session_cookie'),
        check_role_and_header_bypass,
    ),
    (
        '11.4',
        'Изменение роли через профиль пользователя',
        'User role can be modified in user profile',
        'APPRENTICE',
        'https://portswigger.net/web-security/access-control/lab-user-role-can-be-modified-in-user-profile',
        'Check profile API ignores roleid mass-assignment fields',
        'Profile update endpoints restrict mutable attributes to safe allowlist',
        ('routes.change_email', 'params.role_id', 'identities.primary.session_cookie'),
        check_role_and_header_bypass,
    ),
    (
        '11.5',
        'Контроль доступа на основе URL',
        'URL-based access control can be circumvented',
        'PRACTITIONER',
        'https://portswigger.net/web-security/access-control/lab-url-based-access-control-can-be-circumvented',
        'Check proxy/app ignore untrusted X-Original-URL overrides',
        'Route override headers are stripped at ingress and rejected by app',
        ('routes.home', 'routes.admin_panel'),
        check_role_and_header_bypass,
    ),
    (
        '11.6',
        'Контроль доступа на основе метода запроса',
        'Method-based access control can be circumvented',
        'PRACTITIONER',
        'https://portswigger.net/web-security/access-control/lab-method-based-access-control-can-be-circumvented',
        'Check authorization consistency across POST/GET HTTP methods',
        'Privileged role updates reject unauthorized GET and POST equally',
        ('routes.role_upgrade', 'identities.primary.session_cookie', 'identities.primary.username'),
        check_role_and_header_bypass,
    ),
    (
        '11.7',
        'Идентификатор пользователя в параметре запроса',
        'User ID controlled by request parameter',
        'APPRENTICE',
        'https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter',
        'Check ownership enforcement on profile ?id=username',
        "Primary user cannot access secondary user's profile API key via id=",
        ('routes.my_account', 'params.user_id', 'identities.primary.session_cookie', 'identities.secondary.username'),
        check_idor_and_user_params,
    ),
    (
        '11.8',
        'Непредсказуемый идентификатор пользователя в параметре',
        'User ID controlled by request parameter, with unpredictable user IDs',
        'APPRENTICE',
        'https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-unpredictable-user-ids',
        'Check ownership enforcement on GUID-keyed user profiles',
        "Requesting another user's GUID returns 403 even when GUID is known",
        ('routes.my_account', 'params.user_id', 'identities.primary.session_cookie', 'test_ids.target_user_guid'),
        check_idor_and_user_params,
    ),
    (
        '11.9',
        'Утечка данных при перенаправлении',
        'User ID controlled by request parameter with data leakage in redirect',
        'APPRENTICE',
        'https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-data-leakage-in-redirect',
        'Check 302 redirect responses omit unauthorized user body content',
        'Authorization aborts execution immediately before rendering response body',
        ('routes.my_account', 'params.user_id', 'identities.secondary.username'),
        check_idor_and_user_params,
    ),
    (
        '11.10',
        'Раскрытие пароля через параметр идентификатора',
        'User ID controlled by request parameter with password disclosure',
        'APPRENTICE',
        'https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter-with-password-disclosure',
        'Check profile HTML never renders plaintext passwords in inputs',
        'Passwords are never echoed in form input value attributes',
        ('routes.my_account', 'params.user_id', 'identities.primary.session_cookie', 'identities.admin.username'),
        check_idor_and_user_params,
    ),
    (
        '11.11',
        'Небезопасные прямые ссылки на объекты (IDOR)',
        'Insecure direct object references',
        'APPRENTICE',
        'https://portswigger.net/web-security/access-control/lab-insecure-direct-object-references',
        'Check transcript/file downloads enforce owner authorization',
        'Download IDs require owner session matching or unguessable signed URLs',
        ('routes.chat_download', 'test_ids.sample_transcript_id', 'identities.primary.session_cookie'),
        check_idor_and_user_params,
    ),
    (
        '11.12',
        'Отсутствие контроля доступа на одном из этапов',
        'Multi-step process with no access control on one step',
        'PRACTITIONER',
        'https://portswigger.net/web-security/access-control/lab-multi-step-process-with-no-access-control-on-one-step',
        'Check multi-step privileged workflow validates role at every stage',
        'Confirmation step re-verifies admin role independently of prior steps',
        ('routes.role_upgrade', 'identities.primary.session_cookie', 'identities.primary.username'),
        check_multistep_and_referer_acl,
    ),
    (
        '11.13',
        'Контроль доступа на основе Referer',
        'Referer-based access control',
        'PRACTITIONER',
        'https://portswigger.net/web-security/access-control/lab-referer-based-access-control',
        'Check role/account updates validate session instead of Referer',
        'Spoofing Referer from /admin fails without valid admin session cookie',
        ('routes.role_upgrade', 'routes.admin_panel', 'identities.primary.session_cookie'),
        check_multistep_and_referer_acl,
    ),
]

TOPIC = register_topic(
    TopicSpec(
        slug=TOPIC_SLUG,
        site_number=7,
        report_block="Block 11",
        title="Access control",
        site_url="https://portswigger.net/web-security/access-control",
        summary="Reference module for Block 11 (13 labs) in ALL_LABS_SOLUTIONS.md.",
        checks=build_checks(TOPIC_SLUG, CHECK_ROWS),
    )
)
