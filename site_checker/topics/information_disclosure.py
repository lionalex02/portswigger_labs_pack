"""Checks for PortSwigger topic #6: Information disclosure (Block 1)."""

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

TOPIC_SLUG = "information-disclosure"

def check_error_stacktrace_exposure(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify unexpected inputs on target routes do not leak stack traces or framework versions."""
    bound, early = prepare_check_inputs(ctx, spec, check_error_stacktrace_exposure)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_error_stacktrace_exposure, bound)

def check_debug_endpoints(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify diagnostic endpoints and dev HTML comments are disabled in production."""
    bound, early = prepare_check_inputs(ctx, spec, check_debug_endpoints)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_debug_endpoints, bound)

def check_backup_file_exposure(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify robots.txt paths and backup filenames return 404/403."""
    bound, early = prepare_check_inputs(ctx, spec, check_backup_file_exposure)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_backup_file_exposure, bound)

def check_proxy_ip_header_trust(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify HTTP TRACE is disabled and client IP override headers are untrusted."""
    bound, early = prepare_check_inputs(ctx, spec, check_proxy_ip_header_trust)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_proxy_ip_header_trust, bound)

def check_vcs_metadata_exposure(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify .git and version control metadata directories are blocked publicly."""
    bound, early = prepare_check_inputs(ctx, spec, check_vcs_metadata_exposure)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_vcs_metadata_exposure, bound)

CHECK_ROWS = [
    (
        '1.1',
        'Раскрытие информации в сообщениях об ошибках',
        'Information disclosure in error messages',
        'APPRENTICE',
        'https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-error-messages',
        'Inspect error handling on product detail queries',
        'No stacktrace, SQL/Java class names, or third-party version leaked on 4xx/5xx',
        ('routes.product', 'params.product_id', 'test_ids.sample_product_id'),
        check_error_stacktrace_exposure,
    ),
    (
        '1.2',
        'Раскрытие информации на странице отладки',
        'Information disclosure on debug page',
        'APPRENTICE',
        'https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-on-debug-page',
        'Check whether debug/phpinfo routes or hidden dev HTML comments remain enabled',
        'Diagnostic scripts return 404/403 and secrets/env vars are never rendered',
        ('routes.home', 'routes.debug_endpoint'),
        check_debug_endpoints,
    ),
    (
        '1.3',
        'Раскрытие исходного кода через файлы резервных копий',
        'Source code disclosure via backup files',
        'APPRENTICE',
        'https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-via-backup-files',
        'Check robots.txt and source backup exposure',
        'robots.txt does not point to readable .bak/archive files',
        ('routes.robots_txt',),
        check_backup_file_exposure,
    ),
    (
        '1.4',
        'Обход аутентификации через раскрытие информации',
        'Authentication bypass via information disclosure',
        'APPRENTICE',
        'https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-authentication-bypass',
        'Check HTTP TRACE exposure and custom client IP header spoofing',
        'TRACE is rejected (405/403) and X-Custom-IP-Authorization cannot bypass /admin ACL',
        ('routes.admin_panel',),
        check_proxy_ip_header_trust,
    ),
    (
        '1.5',
        'Раскрытие информации в истории системы контроля версий Git',
        'Information disclosure in version control history',
        'PRACTITIONER',
        'https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-version-control-history',
        'Check public accessibility of .git metadata directories',
        '/.git/ and version control metadata return 403/404',
        ('routes.git_dir',),
        check_vcs_metadata_exposure,
    ),
]

TOPIC = register_topic(
    TopicSpec(
        slug=TOPIC_SLUG,
        site_number=6,
        report_block="Block 1",
        title="Information disclosure",
        site_url="https://portswigger.net/web-security/information-disclosure",
        summary="Reference module for Block 1 (5 labs) in ALL_LABS_SOLUTIONS.md.",
        checks=build_checks(TOPIC_SLUG, CHECK_ROWS),
    )
)
