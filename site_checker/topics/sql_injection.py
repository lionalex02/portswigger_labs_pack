"""Checks for PortSwigger topic #1: SQL injection (Block 2)."""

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

TOPIC_SLUG = "sql-injection"

def check_query_parameterization(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify filter and login routes isolate user inputs via parameterized SQL queries."""
    bound, early = prepare_check_inputs(ctx, spec, check_query_parameterization)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_query_parameterization, bound)

def check_xml_waf_normalization(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify XML parsers normalize entities prior to security checks and bind SQL values."""
    bound, early = prepare_check_inputs(ctx, spec, check_xml_waf_normalization)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_xml_waf_normalization, bound)

def check_union_query_isolation(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify catalog filters prevent UNION enumeration and cross-table data reads."""
    bound, early = prepare_check_inputs(ctx, spec, check_union_query_isolation)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_union_query_isolation, bound)

def check_db_metadata_isolation(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify database engine banners and system schema views remain unreachable."""
    bound, early = prepare_check_inputs(ctx, spec, check_db_metadata_isolation)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_db_metadata_isolation, bound)

def check_blind_and_error_oracle_isolation(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify tracking cookies and cast errors never leak row state or conditional responses."""
    bound, early = prepare_check_inputs(ctx, spec, check_blind_and_error_oracle_isolation)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_blind_and_error_oracle_isolation, bound)

def check_time_and_oob_db_isolation(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Verify stacked queries, DB sleep calls, and OOB XML/DNS queries are disabled."""
    bound, early = prepare_check_inputs(ctx, spec, check_time_and_oob_db_isolation)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]

    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated check error in {spec.check_id}: {spec.verify_focus}")

    # Bound values available immediately: bound.route, bound.param_name, bound.test_value,
    # bound.expected_marker, bound.primary_cookie, bound.secondary_cookie, bound.admin_cookie, bound.csrf_token.
    # TODO: 1. Baseline check: base_resp = ctx.client.request('GET', bound.route, cookies={ctx.config.identities.session_cookie_name: bound.primary_cookie})
    # TODO: 2. Authorized test request with bound.test_value (via build_query_route / JSON / multipart body)
    # TODO: 3. Evaluate compare_responses(base_resp, test_resp, bound.expected_marker) and ResponseAssertions
    return run_unimplemented_stub(ctx, spec, check_time_and_oob_db_isolation, bound)

CHECK_ROWS = [
    (
        '2.1',
        'SQL-инъекция в предложении WHERE для получения скрытых данных',
        'SQL injection vulnerability in WHERE clause allowing retrieval of hidden data',
        'APPRENTICE',
        'https://portswigger.net/web-security/sql-injection/lab-retrieve-hidden-data',
        'Check category filter query parameterization and unreleased visibility',
        'Filter accepts only expected types/values without leaking hidden items',
        ('routes.catalog_filter', 'params.category', 'test_ids.sample_category'),
        check_query_parameterization,
    ),
    (
        '2.2',
        'SQL-инъекция для обхода проверки подлинности',
        'SQL injection vulnerability allowing login bypass',
        'APPRENTICE',
        'https://portswigger.net/web-security/sql-injection/lab-login-bypass',
        'Check login form SQL parameterization',
        'Login never authenticates without valid password verification',
        ('routes.login', 'params.username', 'params.password', 'identities.primary.username'),
        check_query_parameterization,
    ),
    (
        '2.3',
        'SQL-инъекция с обходом фильтрации через XML-кодирование',
        'SQL injection with filter bypass via XML encoding',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/lab-sql-injection-with-filter-bypass-via-xml-encoding',
        'Check XML endpoint entity decoding before SQL execution',
        'XML parser resolves entities cleanly before parameter binding; raw queries blocked',
        ('routes.stock_check', 'test_ids.sample_product_id', 'test_ids.sample_store_id'),
        check_xml_waf_normalization,
    ),
    (
        '2.4',
        'SQL-инъекция UNION, определение количества возвращаемых столбцов',
        'SQL injection UNION attack, determining the number of columns returned by the query',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/union-attacks/lab-determine-number-of-columns',
        'Check filter resistance against UNION column enumeration',
        'Queries reject or ignore UNION structural probes without HTTP 500',
        ('routes.catalog_filter', 'params.category', 'test_ids.sample_category'),
        check_union_query_isolation,
    ),
    (
        '2.5',
        'SQL-инъекция UNION, поиск столбца с текстовыми данными',
        'SQL injection UNION attack, finding a column containing text',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/union-attacks/lab-find-column-containing-text',
        'Check filter resistance against UNION text-column probing',
        'No unrequested strings render in product listing tables',
        ('routes.catalog_filter', 'params.category', 'test_ids.sample_category'),
        check_union_query_isolation,
    ),
    (
        '2.6',
        'SQL-инъекция UNION, получение нескольких значений в одном столбце',
        'SQL injection UNION attack, retrieving multiple values in a single column',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/union-attacks/lab-retrieve-multiple-values-in-single-column',
        'Check filter resistance against concatenated cross-table reads',
        'No credential strings leak into single-column listing output',
        ('routes.catalog_filter', 'params.category', 'test_ids.sample_category'),
        check_union_query_isolation,
    ),
    (
        '2.7',
        'SQL-инъекция UNION, извлечение данных из других таблиц базы',
        'SQL injection UNION attack, retrieving data from other tables',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/union-attacks/lab-retrieve-data-from-other-tables',
        'Check filter resistance against multi-column UNION table reads',
        'Database account tables are never readable from catalog routes',
        ('routes.catalog_filter', 'params.category', 'test_ids.sample_category'),
        check_union_query_isolation,
    ),
    (
        '2.8',
        'Определение типа и версии базы данных (Oracle)',
        'SQL injection attack, querying the database type and version on Oracle',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/examining-the-database/lab-querying-database-version-oracle',
        'Check Oracle system view isolation (v$version)',
        'DB vendor banner strings never appear in HTTP responses',
        ('routes.catalog_filter', 'params.category', 'test_ids.sample_category'),
        check_db_metadata_isolation,
    ),
    (
        '2.9',
        'Определение типа и версии базы данных (MySQL и Microsoft)',
        'SQL injection attack, querying the database type and version on MySQL and Microsoft',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/examining-the-database/lab-querying-database-version-mysql-microsoft',
        'Check MySQL/MSSQL version variable isolation and comment handling',
        'Database engine version variables remain inaccessible',
        ('routes.catalog_filter', 'params.category', 'test_ids.sample_category'),
        check_db_metadata_isolation,
    ),
    (
        '2.10',
        'Листинг содержимого базы данных (СУБД отличные от Oracle)',
        'SQL injection attack, listing the database contents on non-Oracle databases',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/examining-the-database/lab-listing-database-contents-non-oracle',
        'Check non-Oracle information_schema isolation',
        'System schema table and column names cannot be queried',
        ('routes.catalog_filter', 'params.category', 'test_ids.sample_category'),
        check_db_metadata_isolation,
    ),
    (
        '2.11',
        'Листинг содержимого базы данных (Oracle)',
        'SQL injection attack, listing the database contents on Oracle',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/examining-the-database/lab-listing-database-contents-oracle',
        'Check Oracle all_tables and all_tab_columns isolation',
        'Oracle metadata views are isolated from web queries',
        ('routes.catalog_filter', 'params.category', 'test_ids.sample_category'),
        check_db_metadata_isolation,
    ),
    (
        '2.12',
        'Слепая SQL-инъекция с условными ответами приложения',
        'Blind SQL injection with conditional responses',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/blind/lab-conditional-responses',
        'Check tracking cookie boolean-response oracle isolation',
        'Tracking cookies cannot toggle authenticated UI banners',
        ('routes.home', 'identities.tracking_cookie_name', 'identities.primary.session_cookie'),
        check_blind_and_error_oracle_isolation,
    ),
    (
        '2.13',
        'Слепая SQL-инъекция с вызовом условных ошибок базы',
        'Blind SQL injection with conditional errors',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/blind/lab-conditional-errors',
        'Check tracking cookie conditional HTTP 500 oracle isolation',
        'Malformed cookie inputs return stable non-error status without leaking DB state',
        ('routes.home', 'identities.tracking_cookie_name', 'identities.primary.session_cookie'),
        check_blind_and_error_oracle_isolation,
    ),
    (
        '2.14',
        'SQL-инъекция с явным выводом ошибок базы данных',
        'Visible error-based SQL injection',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/blind/lab-sql-injection-visible-error-based',
        'Check database visible cast-error suppression',
        'Type-cast exceptions never echo raw database values into error bodies',
        ('routes.home', 'identities.tracking_cookie_name', 'identities.primary.session_cookie'),
        check_blind_and_error_oracle_isolation,
    ),
    (
        '2.15',
        'Слепая SQL-инъекция с задержкой по времени',
        'Blind SQL injection with time delays',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/blind/lab-time-delays',
        'Check tracking cookie against synchronous DB sleep timing',
        'Stacked queries or sleep calls cause no artificial response latency',
        ('routes.home', 'identities.tracking_cookie_name'),
        check_time_and_oob_db_isolation,
    ),
    (
        '2.16',
        'Слепая SQL-инъекция с задержкой по времени и извлечением данных',
        'Blind SQL injection with time delays and information retrieval',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/blind/lab-time-delays-info-retrieval',
        'Check tracking cookie against conditional timing side channels',
        'Response latencies remain independent of subquery conditions',
        ('routes.home', 'identities.tracking_cookie_name'),
        check_time_and_oob_db_isolation,
    ),
    (
        '2.17',
        'Слепая SQL-инъекция с внеполосным сетевым взаимодействием',
        'Blind SQL injection with out-of-band interaction',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/blind/lab-out-of-band',
        'Check DB XML processing against outbound DNS OOB interaction',
        'Database XML parsers block external DTD/network lookups',
        ('routes.home', 'identities.tracking_cookie_name', 'external.callback_host'),
        check_time_and_oob_db_isolation,
    ),
    (
        '2.18',
        'Слепая SQL-инъекция с внеполосной утечкой данных',
        'Blind SQL injection with out-of-band data exfiltration',
        'PRACTITIONER',
        'https://portswigger.net/web-security/sql-injection/blind/lab-out-of-band-data-exfiltration',
        'Check DB XML processing against OOB subquery exfiltration',
        'Database cannot concatenate row data into external DNS queries',
        ('routes.home', 'identities.tracking_cookie_name', 'external.callback_host'),
        check_time_and_oob_db_isolation,
    ),
]

TOPIC = register_topic(
    TopicSpec(
        slug=TOPIC_SLUG,
        site_number=1,
        report_block="Block 2",
        title="SQL injection",
        site_url="https://portswigger.net/web-security/sql-injection",
        summary="Reference module for Block 2 (18 labs) in ALL_LABS_SOLUTIONS.md.",
        checks=build_checks(TOPIC_SLUG, CHECK_ROWS),
    )
)
