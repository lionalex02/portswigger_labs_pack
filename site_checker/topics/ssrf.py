"""Checks for PortSwigger topic #10: Server-side request forgery (SSRF) (Block 9)."""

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

TOPIC_SLUG = "ssrf"

def check_internal_ssrf(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify outbound fetchers block localhost and private RFC1918 addresses."""
    bound, early = prepare_check_inputs(ctx, spec, check_internal_ssrf)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_internal_ssrf, bound)

def check_filter_bypass_ssrf(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify SSRF URL allowlists use strict unified parsing and disable redirects."""
    bound, early = prepare_check_inputs(ctx, spec, check_filter_bypass_ssrf)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_filter_bypass_ssrf, bound)

def check_blind_oob_ssrf(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify analytics/Referer processors isolate outbound fetchers and internal services."""
    bound, early = prepare_check_inputs(ctx, spec, check_blind_oob_ssrf)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_blind_oob_ssrf, bound)

CHECK_ROWS = [
    (
        '9.1',
        'SSRF к локальному серверу',
        'Basic SSRF against the local server',
        'APPRENTICE',
        'https://portswigger.net/web-security/ssrf/lab-basic-ssrf-against-localhost',
        'Check URL fetcher rejects localhost / 127.0.0.1 targets',
        'Outbound stock fetcher blocks loopback IPv4/IPv6/localhost URLs',
        ('routes.stock_check', 'params.stock_api'),
        check_internal_ssrf,
    ),
    (
        '9.2',
        'SSRF к другому серверу',
        'Basic SSRF against another back-end system',
        'APPRENTICE',
        'https://portswigger.net/web-security/ssrf/lab-basic-ssrf-against-backend-system',
        'Check URL fetcher blocks private backend CIDR ranges',
        'Outbound stock fetcher blocks RFC1918 and internal service ports',
        ('routes.stock_check', 'params.stock_api'),
        check_internal_ssrf,
    ),
    (
        '9.3',
        'SSRF с фильтром на основе списка запретов',
        'SSRF with blacklist-based input filter',
        'PRACTITIONER',
        'https://portswigger.net/web-security/ssrf/lab-ssrf-with-blacklist-filter',
        'Check URL fetcher rejects alternative IP forms and encoded admin paths',
        'Allowlist resolves DNS IP cleanly before socket connect',
        ('routes.stock_check', 'params.stock_api'),
        check_filter_bypass_ssrf,
    ),
    (
        '9.4',
        'SSRF с фильтром на основе списка разрешений',
        'SSRF with whitelist-based input filter',
        'EXPERT',
        'https://portswigger.net/web-security/ssrf/lab-ssrf-with-whitelist-filter',
        'Check URL allowlist parser consistency against @ / # tricks',
        'Allowlist parses final resolved host identically to HTTP client',
        ('routes.stock_check', 'params.stock_api', 'external.trusted_stock_host'),
        check_filter_bypass_ssrf,
    ),
    (
        '9.5',
        'SSRF при открытом перенаправлении',
        'SSRF with filter bypass via open redirection vulnerability',
        'PRACTITIONER',
        'https://portswigger.net/web-security/ssrf/lab-ssrf-filter-bypass-via-open-redirection',
        'Check SSRF fetcher disables redirects and closes open redirects',
        'nextProduct validates local-only paths and stock fetcher forbids 30x redirects',
        ('routes.stock_check', 'routes.next_product', 'params.stock_api', 'params.redirect_path'),
        check_filter_bypass_ssrf,
    ),
    (
        '9.6',
        'Слепой SSRF с обнаружением вне основного канала',
        'Blind SSRF with out-of-band detection',
        'PRACTITIONER',
        'https://portswigger.net/web-security/ssrf/blind/lab-out-of-band-detection',
        'Check Referer analytics does not perform blind outbound fetches',
        'Server ignores arbitrary Referer URLs in outbound HTTP clients',
        ('routes.product', 'params.product_id', 'test_ids.sample_product_id', 'external.callback_host'),
        check_blind_oob_ssrf,
    ),
    (
        '9.7',
        'Слепой SSRF и Shellshock',
        'Blind SSRF with Shellshock exploitation',
        'EXPERT',
        'https://portswigger.net/web-security/ssrf/blind/lab-shellshock-exploitation',
        'Check outbound Referer isolation and internal CGI Shellshock hardening',
        'Internal hosts isolated via egress controls and bash/CGI patched',
        ('routes.product', 'params.product_id', 'test_ids.sample_product_id', 'external.callback_host'),
        check_blind_oob_ssrf,
    ),
]

TOPIC = register_topic(
    TopicSpec(
        slug=TOPIC_SLUG,
        site_number=10,
        report_block="Block 9",
        title="Server-side request forgery (SSRF)",
        site_url="https://portswigger.net/web-security/ssrf",
        summary="Reference module for Block 9 (7 labs) in ALL_LABS_SOLUTIONS.md.",
        checks=build_checks(TOPIC_SLUG, CHECK_ROWS),
    )
)
