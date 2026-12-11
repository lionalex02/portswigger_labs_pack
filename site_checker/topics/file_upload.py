"""Checks for PortSwigger topic #8: File upload vulnerabilities (Block 5)."""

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

TOPIC_SLUG = "file-upload"

def check_upload_dir_execution_policy(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify avatar directories block script execution handlers."""
    bound, early = prepare_check_inputs(ctx, spec, check_upload_dir_execution_policy)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_upload_dir_execution_policy, bound)

def check_mime_and_filename_filters(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify uploads validate real file signatures and strip directory traversal in filenames."""
    bound, early = prepare_check_inputs(ctx, spec, check_mime_and_filename_filters)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_mime_and_filename_filters, bound)

def check_server_config_and_nullbyte(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify uploads block .htaccess configs and obfuscated/null-byte extensions."""
    bound, early = prepare_check_inputs(ctx, spec, check_server_config_and_nullbyte)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_server_config_and_nullbyte, bound)

def check_upload_reencoding_and_atomicity(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify uploaded images re-encode cleanly and validate atomically in quarantine."""
    bound, early = prepare_check_inputs(ctx, spec, check_upload_reencoding_and_atomicity)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_upload_reencoding_and_atomicity, bound)

CHECK_ROWS = [
    (
        '5.1',
        'Выполнение кода через прямую загрузку серверного скрипта',
        'Remote code execution via web shell upload',
        'APPRENTICE',
        'https://portswigger.net/web-security/file-upload/lab-file-upload-remote-code-execution-via-web-shell-upload',
        'Check direct script execution isolation in avatar upload dir',
        'Uploaded script extensions are denied or served non-executable',
        ('routes.avatar_upload', 'routes.avatar_files_dir', 'identities.primary.session_cookie'),
        check_upload_dir_execution_policy,
    ),
    (
        '5.2',
        'Обход ограничений загрузки через подмену заголовка Content-Type (в оглавлении report1 переставлена с 5.3)',
        'Web shell upload via Content-Type restriction bypass',
        'APPRENTICE',
        'https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-content-type-restriction-bypass',
        'Check server-side inspection beyond client Content-Type',
        'Uploads inspect magic bytes and extension allowlist, not just Content-Type',
        ('routes.avatar_upload', 'routes.avatar_files_dir', 'identities.primary.session_cookie'),
        check_mime_and_filename_filters,
    ),
    (
        '5.3',
        'Загрузка скрипта с обходом каталога через заголовок filename (в оглавлении report1 указана как 5.2)',
        'Web shell upload via path traversal',
        'PRACTITIONER',
        'https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-path-traversal',
        'Check multipart filename directory traversal sanitization',
        'Uploaded filenames strip paths and encoded slashes before storage',
        ('routes.avatar_upload', 'routes.avatar_files_dir', 'identities.primary.session_cookie'),
        check_mime_and_filename_filters,
    ),
    (
        '5.4',
        'Обход черного списка расширений через конфигурационный файл сервера',
        'Web shell upload via extension blacklist bypass',
        'PRACTITIONER',
        'https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-extension-blacklist-bypass',
        'Check rejection of .htaccess/server config uploads',
        'Dotfiles and server config overrides cannot be uploaded',
        ('routes.avatar_upload', 'routes.avatar_files_dir', 'identities.primary.session_cookie'),
        check_server_config_and_nullbyte,
    ),
    (
        '5.5',
        'Обход проверки расширения файла с использованием нулевого байта',
        'Web shell upload via obfuscated file extension',
        'PRACTITIONER',
        'https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-obfuscated-file-extension',
        'Check rejection of obfuscated/null-byte upload filenames',
        'Random UUID filenames are assigned and null-byte extensions rejected',
        ('routes.avatar_upload', 'routes.avatar_files_dir', 'identities.primary.session_cookie'),
        check_server_config_and_nullbyte,
    ),
    (
        '5.6',
        'Выполнение кода через загрузку полиглот-файла с метаданными',
        'Remote code execution via polyglot web shell upload',
        'PRACTITIONER',
        'https://portswigger.net/web-security/file-upload/lab-file-upload-remote-code-execution-via-polyglot-web-shell-upload',
        'Check uploaded images for polyglot metadata code execution',
        'Images are re-encoded cleanly and saved under safe non-PHP extensions',
        ('routes.avatar_upload', 'routes.avatar_files_dir', 'identities.primary.session_cookie'),
        check_upload_reencoding_and_atomicity,
    ),
    (
        '5.7',
        'Выполнение кода через эксплуатацию состояния гонки при проверке файла',
        'Web shell upload via race condition',
        'EXPERT',
        'https://portswigger.net/web-security/file-upload/lab-file-upload-web-shell-upload-via-race-condition',
        'Check upload validation race-condition window',
        'Files are validated in private quarantine before moving to webroot',
        ('routes.avatar_upload', 'routes.avatar_files_dir', 'identities.primary.session_cookie'),
        check_upload_reencoding_and_atomicity,
    ),
]

TOPIC = register_topic(
    TopicSpec(
        slug=TOPIC_SLUG,
        site_number=8,
        report_block="Block 5",
        title="File upload vulnerabilities",
        site_url="https://portswigger.net/web-security/file-upload",
        summary="Reference module for Block 5 (7 labs) in ALL_LABS_SOLUTIONS.md.",
        checks=build_checks(TOPIC_SLUG, CHECK_ROWS),
    )
)
