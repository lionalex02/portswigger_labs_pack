"""Shared helpers, config precondition validation, and topic registry."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from site_checker.logger import handler_location
from site_checker.models import (
    AuditContext,
    CheckHandler,
    CheckResult,
    CheckSpec,
    CheckStatus,
    LabReference,
    TopicSpec,
)

TOPIC_REGISTRY: dict[str, TopicSpec] = {}


@dataclass(frozen=True)
class BoundInputs:
    """Resolved target route, parameter name, identity cookies, and test slot for a check."""

    route: str
    param_name: str
    test_value: str
    expected_marker: str
    primary_cookie: str
    secondary_cookie: str
    admin_cookie: str
    csrf_token: str
    callback_host: str
    resolved: dict[str, Any]


def register_topic(topic: TopicSpec) -> TopicSpec:
    """Register a topic specification in the global registry."""
    TOPIC_REGISTRY[topic.slug] = topic
    return topic


def build_checks(
    topic_slug: str,
    rows: list[tuple[str, str, str, str, str, str, str, tuple[str, ...], CheckHandler]],
) -> tuple[CheckSpec, ...]:
    """Build immutable CheckSpec entries from parameterized lab definition rows."""
    checks: list[CheckSpec] = []
    for report_id, ru_title, en_title, level, url, verify_focus, expected_defense, req_cfg, handler in rows:
        lab = LabReference(
            report_id=report_id,
            ru_title=ru_title,
            en_title=en_title,
            level=level,
            url=url,
            solutions_doc=f"ALL_LABS_SOLUTIONS.md (section {report_id})",
        )
        checks.append(
            CheckSpec(
                check_id=report_id,
                topic_slug=topic_slug,
                verify_focus=verify_focus,
                expected_defense=expected_defense,
                required_config=req_cfg,
                lab=lab,
                handler=handler,
            )
        )
    return tuple(checks)


def extract_bound_inputs(
    ctx: AuditContext,
    spec: CheckSpec,
    resolved: dict[str, Any],
    slot: dict[str, str],
) -> BoundInputs:
    """Bind central audit_config.json values and per-check overrides into a compact struct."""
    route = slot.get("route_override") or next(
        (str(v) for k, v in resolved.items() if k.startswith("routes.")),
        ctx.config.routes.home,
    )
    param_name = slot.get("param_override") or next(
        (str(v) for k, v in resolved.items() if k.startswith("params.")),
        "",
    )
    return BoundInputs(
        route=route,
        param_name=param_name,
        test_value=(slot.get("test_value") or "").strip(),
        expected_marker=(slot.get("expected_marker") or "").strip(),
        primary_cookie=ctx.config.identities.primary.session_cookie,
        secondary_cookie=ctx.config.identities.secondary.session_cookie,
        admin_cookie=ctx.config.identities.admin.session_cookie,
        csrf_token=ctx.config.identities.primary.csrf_token,
        callback_host=ctx.config.external.callback_host,
        resolved=resolved,
    )


def prepare_check_inputs(
    ctx: AuditContext,
    spec: CheckSpec,
    handler_fn: CheckHandler,
) -> tuple[BoundInputs | None, CheckResult | None]:
    """Validate central config slots and return BoundInputs or an early SKIPPED result."""
    loc = handler_location(handler_fn, ctx.project_root)
    resolved, missing = ctx.config.validate_paths(spec.required_config)
    slot = ctx.config.check_inputs.get(spec.check_id) or {}
    bound = extract_bound_inputs(ctx, spec, resolved, slot)

    if missing:
        missing_str = ", ".join(missing)
        ctx.logger.warning(
            "[%s] Skipped: fill missing config keys in audit_config.json (%s) | Stub: %s",
            spec.check_id,
            missing_str,
            loc,
        )
        early = CheckResult(
            check_id=spec.check_id,
            topic_slug=spec.topic_slug,
            status=CheckStatus.SKIPPED,
            summary=f"Missing config values: {missing_str}",
            target_endpoint=bound.route,
            missing_config=missing,
            code_location=loc,
        )
        return bound, early

    return bound, None


def run_unimplemented_stub(
    ctx: AuditContext,
    spec: CheckSpec,
    handler_fn: CheckHandler,
    bound: BoundInputs,
) -> CheckResult:
    """Standard structured placeholder linking central config slots and reference lab."""
    loc = handler_location(handler_fn, ctx.project_root)
    lab_info = (
        f"lab {spec.lab.report_id}: {spec.lab.en_title} [{spec.lab.level}] ({spec.lab.url})"
        if spec.lab
        else "PortSwigger topic documentation"
    )
    slot_status = "configured" if bound.test_value else "empty check_inputs[...].test_value"

    msg = (
        f"[{spec.check_id}] Stub ready (dry_run={ctx.dry_run}, input={slot_status}) | "
        f"Route: {ctx.target_url}{bound.route} (param={bound.param_name or '-'}) | "
        f"Focus: {spec.verify_focus} | Expected defense: {spec.expected_defense} | "
        f"Ref: {lab_info} | Handler: {loc}"
    )
    ctx.logger.warning(msg)

    if ctx.strict_unimplemented:
        raise NotImplementedError(f"Check {spec.check_id} stub is not implemented yet at {loc}")

    return CheckResult(
        check_id=spec.check_id,
        topic_slug=spec.topic_slug,
        status=CheckStatus.NOT_IMPLEMENTED,
        summary=msg,
        target_endpoint=bound.route,
        code_location=loc,
        evidence={"bound_config": ", ".join(f"{k}={v}" for k, v in bound.resolved.items())},
    )
