"""Stub topic modules for remaining PortSwigger Web Security Academy sections."""

from __future__ import annotations

import re

from site_checker.models import AuditContext, CheckResult, CheckSpec, TopicSpec
from site_checker.topics._base import prepare_check_inputs, register_topic, run_unimplemented_stub


def check_additional_topic_stub(ctx: AuditContext, spec: CheckSpec) -> CheckResult:
    """Placeholder handler for additional PortSwigger topics not in Blocks 1-11."""
    bound, early = prepare_check_inputs(ctx, spec, check_additional_topic_stub)
    if early is not None or bound is None:
        return early  # type: ignore[return-value]
    if ctx.should_demo_error(spec.check_id, spec.topic_slug):
        raise RuntimeError(f"Simulated error in additional topic {spec.topic_slug}")
    # TODO: Add topic-specific defensive checks once endpoints are added to audit_config.json
    return run_unimplemented_stub(ctx, spec, check_additional_topic_stub, bound)


ADDITIONAL_SITE_TOPICS = [
    (2, 'Authentication', 'https://portswigger.net/web-security/authentication', 14),
    (5, 'Business logic vulnerabilities', 'https://portswigger.net/web-security/logic-flaws', 12),
    (9, 'Race conditions', 'https://portswigger.net/web-security/race-conditions', 6),
    (11, 'XXE injection', 'https://portswigger.net/web-security/xxe', 9),
    (13, 'API testing', 'https://portswigger.net/web-security/api-testing', 5),
    (14, 'Web cache deception', 'https://portswigger.net/web-security/web-cache-deception', 5),
    (18, 'Clickjacking', 'https://portswigger.net/web-security/clickjacking', 5),
    (19, 'DOM-based vulnerabilities', 'https://portswigger.net/web-security/dom-based', 7),
    (20, 'WebSockets', 'https://portswigger.net/web-security/websockets', 3),
    (21, 'Insecure deserialization', 'https://portswigger.net/web-security/deserialization', 10),
    (22, 'Web LLM attacks', 'https://portswigger.net/web-security/llm-attacks', 8),
    (23, 'GraphQL API vulnerabilities', 'https://portswigger.net/web-security/graphql', 5),
    (24, 'Server-side template injection', 'https://portswigger.net/web-security/server-side-template-injection', 7),
    (25, 'Web cache poisoning', 'https://portswigger.net/web-security/web-cache-poisoning', 13),
    (26, 'HTTP Host header attacks', 'https://portswigger.net/web-security/host-header', 7),
    (27, 'HTTP request smuggling', 'https://portswigger.net/web-security/request-smuggling', 22),
    (28, 'OAuth authentication', 'https://portswigger.net/web-security/oauth', 6),
    (29, 'JWT attacks', 'https://portswigger.net/web-security/jwt', 8),
    (30, 'Prototype pollution', 'https://portswigger.net/web-security/prototype-pollution', 10),
    (31, 'Essential skills', 'https://portswigger.net/web-security/essential-skills', 2),
]


def _slugify_topic(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


for _num, _name, _url, _count in ADDITIONAL_SITE_TOPICS:
    _slug = _slugify_topic(_name)
    _chk = CheckSpec(
        check_id=f"site-{_num}",
        topic_slug=_slug,
        verify_focus=f"Review {_name} ({_count} reference labs) at {_url}",
        expected_defense=f"Enforce {_name} security best practices",
        required_config=('routes.home',),
        lab=None,
        handler=check_additional_topic_stub,
    )
    register_topic(
        TopicSpec(
            slug=_slug,
            site_number=_num,
            report_block=None,
            title=_name,
            site_url=_url,
            summary=f"Additional PortSwigger topic ({_count} labs) cataloged in exported_chats/artifact_portswigger_all_topics_and_labs.md.",
            checks=(_chk,),
        )
    )
