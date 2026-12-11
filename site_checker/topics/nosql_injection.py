"""Checks for PortSwigger topic #12: NoSQL injection (Block 10)."""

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

TOPIC_SLUG = "nosql-injection"

def check_nosql_syntax_and_operators(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify document filters escape inputs and JSON endpoints enforce scalar string types."""
    bound, early = prepare_check_inputs(ctx, spec, check_nosql_syntax_and_operators)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_nosql_syntax_and_operators, bound)

def check_nosql_field_and_data_extraction(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify lookup and password-reset endpoints forbid $where JS evaluation and operator discovery."""
    bound, early = prepare_check_inputs(ctx, spec, check_nosql_field_and_data_extraction)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_nosql_field_and_data_extraction, bound)

CHECK_ROWS = [
    (
        '10.1',
        'Обнаружение NoSQL-инъекции',
        'Detecting NoSQL injection',
        'APPRENTICE',
        'https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-detection',
        'Check NoSQL catalog filter parameterization',
        'NoSQL queries avoid dynamic JavaScript $where string concatenation',
        ('routes.catalog_filter', 'params.category', 'test_ids.sample_category'),
        check_nosql_syntax_and_operators,
    ),
    (
        '10.2',
        'Инъекция операторов NoSQL и обход аутентификации',
        'Exploiting NoSQL operator injection to bypass authentication',
        'APPRENTICE',
        'https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-bypass-authentication',
        'Check JSON login rejects NoSQL operator objects ($ne, $regex)',
        'Auth schema requires scalar string types on username and password',
        ('routes.login', 'params.username', 'params.password', 'identities.primary.username'),
        check_nosql_syntax_and_operators,
    ),
    (
        '10.3',
        'Извлечение данных через NoSQL-инъекцию',
        'Exploiting NoSQL injection to extract data',
        'PRACTITIONER',
        'https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-data',
        'Check lookup API blocks $where boolean data extraction',
        'User lookup uses strict field equality queries without JS eval',
        ('routes.user_lookup', 'params.user_lookup_key', 'identities.primary.session_cookie'),
        check_nosql_field_and_data_extraction,
    ),
    (
        '10.4',
        'Извлечение неизвестных полей через инъекцию операторов',
        'Exploiting NoSQL operator injection to extract unknown fields',
        'PRACTITIONER',
        'https://portswigger.net/web-security/nosql-injection/lab-nosql-injection-extract-unknown-fields',
        'Check reset/lookup APIs reject arbitrary operator field discovery',
        'Sensitive tokens stay excluded from lookup predicates and $where disabled',
        ('routes.user_lookup', 'routes.forgot_password', 'params.user_lookup_key', 'identities.primary.session_cookie'),
        check_nosql_field_and_data_extraction,
    ),
]

TOPIC = register_topic(
    TopicSpec(
        slug=TOPIC_SLUG,
        site_number=12,
        report_block="Block 10",
        title="NoSQL injection",
        site_url="https://portswigger.net/web-security/nosql-injection",
        summary="Reference module for Block 10 (4 labs) in ALL_LABS_SOLUTIONS.md.",
        checks=build_checks(TOPIC_SLUG, CHECK_ROWS),
    )
)
