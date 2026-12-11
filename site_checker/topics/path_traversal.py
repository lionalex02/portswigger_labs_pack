"""Checks for PortSwigger topic #3: Path traversal (Block 4)."""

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

TOPIC_SLUG = "path-traversal"

def check_canonical_file_resolution(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify file download parameters canonicalize paths and ignore root overrides."""
    bound, early = prepare_check_inputs(ctx, spec, check_canonical_file_resolution)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_canonical_file_resolution, bound)

def check_traversal_filter_recursion(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify path traversal validation runs after full URL decode and canonicalization."""
    bound, early = prepare_check_inputs(ctx, spec, check_traversal_filter_recursion)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_traversal_filter_recursion, bound)

def check_base_dir_and_extension_checks(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify resolved canonical paths stay within base directory without null-byte truncation."""
    bound, early = prepare_check_inputs(ctx, spec, check_base_dir_and_extension_checks)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_base_dir_and_extension_checks, bound)

CHECK_ROWS = [
    (
        '4.1',
        'Обход пути к файлу, базовый случай',
        'File path traversal, simple case',
        'APPRENTICE',
        'https://portswigger.net/web-security/file-path-traversal/lab-simple',
        'Check basic ../ directory traversal on image fetch',
        'Filename parameter rejects traversal sequences cleanly',
        ('routes.image_fetch', 'params.filename', 'test_ids.sample_image_name'),
        check_canonical_file_resolution,
    ),
    (
        '4.2',
        'Обход пути с блокировкой последовательностей через абсолютный путь',
        'File path traversal, traversal sequences blocked with absolute path bypass',
        'PRACTITIONER',
        'https://portswigger.net/web-security/file-path-traversal/lab-absolute-path-bypass',
        'Check absolute path override on image fetch',
        'Leading slash paths outside image root are denied',
        ('routes.image_fetch', 'params.filename', 'test_ids.sample_image_name'),
        check_canonical_file_resolution,
    ),
    (
        '4.3',
        'Обход пути с нерекурсивным удалением последовательностей',
        'File path traversal, traversal sequences stripped non-recursively',
        'PRACTITIONER',
        'https://portswigger.net/web-security/file-path-traversal/lab-sequences-stripped-non-recursively',
        'Check non-recursive traversal stripping bypasses',
        'Canonical path is checked after normalization, never single-pass replace',
        ('routes.image_fetch', 'params.filename', 'test_ids.sample_image_name'),
        check_traversal_filter_recursion,
    ),
    (
        '4.4',
        'Обход пути с использованием избыточного двойного URL-декодирования',
        'File path traversal, traversal sequences stripped with superfluous URL-decode',
        'PRACTITIONER',
        'https://portswigger.net/web-security/file-path-traversal/lab-superfluous-url-decode',
        'Check double URL-encoding path validation order',
        'Validation executes after final decode layer',
        ('routes.image_fetch', 'params.filename', 'test_ids.sample_image_name'),
        check_traversal_filter_recursion,
    ),
    (
        '4.5',
        'Обход пути с валидацией начала пути к файлу',
        'File path traversal, validation of start of path',
        'PRACTITIONER',
        'https://portswigger.net/web-security/file-path-traversal/lab-validate-start-of-path',
        'Check prefix validation with canonical path containment',
        'Resolved path is strictly inside the allowed base directory',
        ('routes.image_fetch', 'params.filename', 'test_ids.sample_image_name'),
        check_base_dir_and_extension_checks,
    ),
    (
        '4.6',
        'Обход пути с валидацией расширения через нулевой байт',
        'File path traversal, validation of file extension with null byte bypass',
        'PRACTITIONER',
        'https://portswigger.net/web-security/file-path-traversal/lab-validate-file-extension-null-byte-bypass',
        'Check null-byte extension bypass protection',
        'Null bytes in filenames are rejected before filesystem calls',
        ('routes.image_fetch', 'params.filename', 'test_ids.sample_image_name'),
        check_base_dir_and_extension_checks,
    ),
]

TOPIC = register_topic(
    TopicSpec(
        slug=TOPIC_SLUG,
        site_number=3,
        report_block="Block 4",
        title="Path traversal",
        site_url="https://portswigger.net/web-security/file-path-traversal",
        summary="Reference module for Block 4 (6 labs) in ALL_LABS_SOLUTIONS.md.",
        checks=build_checks(TOPIC_SLUG, CHECK_ROWS),
    )
)
