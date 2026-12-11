"""Checks for PortSwigger topic #17: Cross-origin resource sharing (CORS) (Block 8)."""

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

TOPIC_SLUG = "cors"

def check_cors_origin_allowlist(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify Access-Control-Allow-Origin matches an exact allowlist."""
    bound, early = prepare_check_inputs(ctx, spec, check_cors_origin_allowlist)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_cors_origin_allowlist, bound)

def check_cors_null_origin_policy(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify null origin is rejected when credentials are enabled."""
    bound, early = prepare_check_inputs(ctx, spec, check_cors_null_origin_policy)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_cors_null_origin_policy, bound)

def check_cors_protocol_and_subdomain_trust(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify CORS refuses insecure http:// subdomain origins."""
    bound, early = prepare_check_inputs(ctx, spec, check_cors_protocol_and_subdomain_trust)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_cors_protocol_and_subdomain_trust, bound)

CHECK_ROWS = [
    (
        '8.1',
        'CORS с отражением произвольного Origin',
        'CORS vulnerability with basic origin reflection',
        'APPRENTICE',
        'https://portswigger.net/web-security/cors/lab-basic-origin-reflection-attack',
        'Check Access-Control-Allow-Origin does not echo arbitrary Origin',
        'CORS allowlist permits only explicitly trusted origins',
        ('routes.account_details', 'identities.primary.session_cookie', 'external.test_harness_origin'),
        check_cors_origin_allowlist,
    ),
    (
        '8.2',
        'CORS с доверием к Origin null',
        'CORS vulnerability with trusted null origin',
        'APPRENTICE',
        'https://portswigger.net/web-security/cors/lab-null-origin-whitelisted-attack',
        'Check CORS policy rejects null origin with credentials',
        'Origin: null is never returned alongside Allow-Credentials: true',
        ('routes.account_details', 'identities.primary.session_cookie'),
        check_cors_null_origin_policy,
    ),
    (
        '8.3',
        'CORS с доверием к незащищённым протоколам',
        'CORS vulnerability with trusted insecure protocols',
        'PRACTITIONER',
        'https://portswigger.net/web-security/cors/lab-breaking-https-attack',
        'Check CORS trusts only HTTPS origins and XSS-free subdomains',
        'Insecure http:// subdomain origins are rejected by CORS policy',
        ('routes.account_details', 'external.sibling_subdomain_url', 'identities.primary.session_cookie'),
        check_cors_protocol_and_subdomain_trust,
    ),
]

TOPIC = register_topic(
    TopicSpec(
        slug=TOPIC_SLUG,
        site_number=17,
        report_block="Block 8",
        title="Cross-origin resource sharing (CORS)",
        site_url="https://portswigger.net/web-security/cors",
        summary="Reference module for Block 8 (3 labs) in ALL_LABS_SOLUTIONS.md.",
        checks=build_checks(TOPIC_SLUG, CHECK_ROWS),
    )
)
