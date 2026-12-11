"""Checks for PortSwigger topic #4: Command injection (Block 3)."""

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

TOPIC_SLUG = "os-command-injection"

def check_shell_invocation_avoidance(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify stock endpoints avoid shell string concatenation."""
    bound, early = prepare_check_inputs(ctx, spec, check_shell_invocation_avoidance)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_shell_invocation_avoidance, bound)

def check_timing_side_channel_commands(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify feedback forms ignore shell command separators and delays."""
    bound, early = prepare_check_inputs(ctx, spec, check_timing_side_channel_commands)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_timing_side_channel_commands, bound)

def check_webroot_write_isolation(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify backend workers cannot write outputs into public web directories."""
    bound, early = prepare_check_inputs(ctx, spec, check_webroot_write_isolation)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_webroot_write_isolation, bound)

def check_outbound_command_isolation(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify async workers isolate inputs and block OOB command DNS lookups."""
    bound, early = prepare_check_inputs(ctx, spec, check_outbound_command_isolation)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_outbound_command_isolation, bound)

CHECK_ROWS = [
    (
        '3.1',
        'Внедрение команд ОС, базовый случай',
        'OS command injection, simple case',
        'APPRENTICE',
        'https://portswigger.net/web-security/os-command-injection/lab-simple',
        'Check stock checker avoids OS shell execution',
        'Stock checks validate integer IDs via API without spawning OS shells',
        ('routes.stock_check', 'params.product_id', 'params.store_id', 'test_ids.sample_product_id', 'test_ids.sample_store_id'),
        check_shell_invocation_avoidance,
    ),
    (
        '3.2',
        'Слепое внедрение команд ОС с задержкой по времени',
        'Blind OS command injection with time delays',
        'PRACTITIONER',
        'https://portswigger.net/web-security/os-command-injection/lab-blind-time-delays',
        'Check feedback form rejects shell command timing payloads',
        'Feedback endpoints sanitize fields and never invoke shell ping/sleep',
        ('routes.feedback_submit', 'params.email', 'identities.primary.csrf_token'),
        check_timing_side_channel_commands,
    ),
    (
        '3.3',
        'Слепое внедрение команд ОС с перенаправлением вывода в файл',
        'Blind OS command injection with output redirection',
        'PRACTITIONER',
        'https://portswigger.net/web-security/os-command-injection/lab-blind-output-redirection',
        'Check feedback form cannot redirect output into public static files',
        'App OS user cannot write files into web image directories',
        ('routes.feedback_submit', 'routes.image_fetch', 'params.email', 'params.filename'),
        check_webroot_write_isolation,
    ),
    (
        '3.4',
        'Слепое внедрение команд ОС с внеполосным сетевым взаимодействием',
        'Blind OS command injection with out-of-band interaction',
        'PRACTITIONER',
        'https://portswigger.net/web-security/os-command-injection/lab-blind-out-of-band',
        'Check async form processing avoids outbound DNS commands',
        'Async background workers reject shell syntax and block OOB DNS lookups',
        ('routes.feedback_submit', 'params.email', 'external.callback_host'),
        check_outbound_command_isolation,
    ),
    (
        '3.5',
        'Слепое внедрение команд ОС с внеполосной эксфильтрацией данных',
        'Blind OS command injection with out-of-band data exfiltration',
        'PRACTITIONER',
        'https://portswigger.net/web-security/os-command-injection/lab-blind-out-of-band-data-exfiltration',
        'Check async form processing avoids OOB OS username exfiltration',
        'Egress DNS filtering and command separation prevent OOB data leaks',
        ('routes.feedback_submit', 'params.email', 'external.callback_host'),
        check_outbound_command_isolation,
    ),
]

TOPIC = register_topic(
    TopicSpec(
        slug=TOPIC_SLUG,
        site_number=4,
        report_block="Block 3",
        title="Command injection",
        site_url="https://portswigger.net/web-security/os-command-injection",
        summary="Reference module for Block 3 (5 labs) in ALL_LABS_SOLUTIONS.md.",
        checks=build_checks(TOPIC_SLUG, CHECK_ROWS),
    )
)
