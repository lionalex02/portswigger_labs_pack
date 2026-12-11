"""Selective topic/lab runner with config validation and location-aware error diagnostics."""

from __future__ import annotations

from dataclasses import dataclass, field

from site_checker.logger import describe_exception, handler_location
from site_checker.models import AuditContext, CheckResult, CheckSpec, CheckStatus, TopicSpec
from site_checker.topics import get_registered_topics


@dataclass
class RunSummary:
    """Aggregated audit run counters and results."""

    total: int = 0
    passed: int = 0
    failed: int = 0
    errors: int = 0
    not_implemented: int = 0
    skipped: int = 0
    results: list[CheckResult] = field(default_factory=list)


class AuditRunner:
    """Selects and executes audit checks by PortSwigger topic or specific lab ID."""

    def __init__(self, include_additional: bool = True) -> None:
        self.topics: list[TopicSpec] = get_registered_topics(include_additional=include_additional)

    def _match_topic_token(self, topic: TopicSpec, token: str) -> bool:
        t = token.strip().lower()
        candidates = {
            topic.slug.lower(),
            topic.title.lower(),
            f"site-{topic.site_number}",
            str(topic.site_number),
        }
        if topic.report_block:
            blk_num = topic.report_block.replace("Block ", "").strip()
            candidates.update({topic.report_block.lower(), f"block-{blk_num}", f"b{blk_num}"})
        return t in candidates

    def all_lab_ids(self, include_additional: bool = False) -> list[str]:
        """Return ordered list of registered check IDs."""
        ids: list[str] = []
        for t in self.topics:
            if not include_additional and t.report_block is None:
                continue
            for c in t.checks:
                ids.append(c.check_id)
        return ids

    def select_checks(
        self,
        topic_filters: list[str] | None = None,
        lab_filters: list[str] | None = None,
        run_all: bool = False,
        include_additional: bool = False,
    ) -> list[tuple[TopicSpec, list[CheckSpec]]]:
        """Resolve which topics and checks should execute."""
        norm_topics = [x.strip().lower() for x in (topic_filters or []) if x.strip()]
        norm_labs = {x.strip().lower() for x in (lab_filters or []) if x.strip()}

        selected: list[tuple[TopicSpec, list[CheckSpec]]] = []
        for topic in self.topics:
            if not include_additional and topic.report_block is None and not norm_topics:
                continue

            topic_matches = run_all or any(self._match_topic_token(topic, tok) for tok in norm_topics)
            matched_checks: list[CheckSpec] = []
            for chk in topic.checks:
                if norm_labs and chk.check_id.lower() in norm_labs and (not norm_topics or topic_matches):
                    matched_checks.append(chk)
                elif topic_matches and not norm_labs:
                    matched_checks.append(chk)

            if matched_checks:
                selected.append((topic, matched_checks))

        return selected

    def run(
        self,
        ctx: AuditContext,
        selected: list[tuple[TopicSpec, list[CheckSpec]]],
        stop_on_error: bool = False,
    ) -> RunSummary:
        """Execute selected checks and record detailed location-aware logs."""
        summary = RunSummary()
        ctx.logger.info(
            "Audit run started | target=%s | dry_run=%s | topics=%d",
            ctx.target_url,
            ctx.dry_run,
            len(selected),
        )

        for topic, checks in selected:
            block_tag = f" | {topic.report_block}" if topic.report_block else ""
            ctx.logger.info(
                "=== Topic #%d: %s (%s%s) | %s ===",
                topic.site_number,
                topic.title,
                topic.slug,
                block_tag,
                topic.site_url,
            )

            for spec in checks:
                summary.total += 1
                stub_loc = handler_location(spec.handler, ctx.project_root)
                ctx.logger.debug("Running check %s via %s", spec.check_id, stub_loc)

                try:
                    res = spec.handler(ctx, spec)
                except Exception as exc:
                    short_loc, trace_details = describe_exception(exc, ctx.project_root)
                    ctx.logger.error(
                        "Check %s failed with exception at %s\n%s",
                        spec.check_id,
                        short_loc,
                        trace_details,
                    )
                    res = CheckResult(
                        check_id=spec.check_id,
                        topic_slug=topic.slug,
                        status=CheckStatus.ERROR,
                        summary=f"Exception at {short_loc}",
                        code_location=stub_loc,
                        error_location=short_loc,
                        traceback_text=trace_details,
                    )
                    summary.errors += 1
                    summary.results.append(res)
                    if stop_on_error:
                        ctx.logger.error("Stopping early because --stop-on-error is enabled")
                        return summary
                    continue

                summary.results.append(res)
                if res.status == CheckStatus.PASSED:
                    summary.passed += 1
                elif res.status == CheckStatus.FAILED:
                    summary.failed += 1
                elif res.status == CheckStatus.ERROR:
                    summary.errors += 1
                elif res.status == CheckStatus.SKIPPED:
                    summary.skipped += 1
                else:
                    summary.not_implemented += 1

        ctx.logger.info(
            "Audit finished | total=%d passed=%d failed=%d errors=%d not_implemented=%d skipped=%d",
            summary.total,
            summary.passed,
            summary.failed,
            summary.errors,
            summary.not_implemented,
            summary.skipped,
        )
        return summary


def format_topic_catalog(
    topics: list[TopicSpec],
    topic_filters: list[str] | None = None,
    show_labs: bool = False,
) -> str:
    """Format a readable table of available topics, checks, and required config keys."""
    norm = [x.strip().lower() for x in (topic_filters or []) if x.strip()]
    runner = AuditRunner(include_additional=True)
    lines = ["PortSwigger Web Security Academy Topics & Reference Labs:", ""]

    for t in topics:
        if norm and not any(runner._match_topic_token(t, tok) for tok in norm):
            continue
        blk = f" | {t.report_block}" if t.report_block else " | extra site topic"
        lines.append(
            f"[#{t.site_number:02d}] {t.slug:<26} | {t.title}{blk} | checks={len(t.checks)} | {t.site_url}"
        )
        if show_labs:
            for c in t.checks:
                cfg_str = ", ".join(c.required_config) if c.required_config else "-"
                if c.lab:
                    lines.append(
                        f"      - {c.check_id:<6} [{c.lab.level:<12}] {c.lab.en_title}"
                    )
                    lines.append(
                        f"        cfg: [{cfg_str}] | ref: {c.lab.solutions_doc}"
                    )
                else:
                    lines.append(f"      - {c.check_id:<14} {c.verify_focus}")
    return "\n".join(lines)
