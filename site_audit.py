#!/usr/bin/env python3
"""
CLI entrypoint for the modular defensive site-audit framework.

Edit audit_config.json upfront to fill in target URL, identities, routes, params,
and test IDs, then run checks selectively by PortSwigger topic or lab ID.

Examples:
  python site_audit.py --init-config
  python site_audit.py --check-config --topic cors
  python site_audit.py --list
  python site_audit.py --list --labs --topic sql-injection
  python site_audit.py --topic cors --config audit_config.json
  python site_audit.py --lab 2.12,6.25,8.3
  python site_audit.py --topic sql-injection --demo-error 2.1
  python site_audit.py --all
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from site_checker.client import HttpClient
from site_checker.config import build_default_config, load_config, save_config
from site_checker.logger import close_logger_handlers, setup_audit_logger
from site_checker.models import AuditContext
from site_checker.reporter import write_audit_reports
from site_checker.runner import AuditRunner, format_topic_catalog

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "audit_config.json"


def split_csv_args(values: list[str] | None) -> list[str]:
    items: list[str] = []
    for raw in values or []:
        for part in raw.split(","):
            part = part.strip()
            if part:
                items.append(part)
    return items


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Modular defensive site-audit framework organized by PortSwigger topics.",
        epilog="Commands: menu, lab, crawl, guide. Use a command with --help for its options.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help="Path to centralized audit_config.json containing target URL, routes, IDs, and credentials.",
    )
    parser.add_argument(
        "--init-config",
        action="store_true",
        help="Create or reset audit_config.json with all route, ID, identity, and per-check input slots.",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate which required config keys are filled vs missing for selected checks.",
    )
    parser.add_argument(
        "--target",
        default=None,
        help="Override target.base_url from audit_config.json.",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List all PortSwigger topics (combine with --labs and/or --topic to inspect labs).",
    )
    parser.add_argument(
        "--labs",
        action="store_true",
        help="Include individual lab references and required config keys when using --list.",
    )
    parser.add_argument(
        "--topic",
        action="append",
        help="Topic slug, site number, or block alias (e.g. sql-injection, xss, block-2). Repeatable or CSV.",
    )
    parser.add_argument(
        "--lab",
        action="append",
        help="Specific lab/check ID to run (e.g. 2.12, 6.25, 8.3). Repeatable or CSV.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run all registered core checks (Blocks 1-11; add --include-extra for all 31 topics).",
    )
    parser.add_argument(
        "--include-extra",
        action="store_true",
        help="Include the 20 additional PortSwigger topics beyond Blocks 1-11.",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Enable network calls inside implemented handlers (default is safe dry-run mode).",
    )
    parser.add_argument(
        "--demo-error",
        default=None,
        help="Simulate an error inside a check/topic (e.g. 2.1 or sql-injection) to verify traceback logging.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Raise NotImplementedError on stub checks instead of warning.",
    )
    parser.add_argument(
        "--stop-on-error",
        action="store_true",
        help="Abort the run on the first exception.",
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "logs",
        help="Directory where detailed .log, .json, and .md reports are written.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Also emit DEBUG logs to stdout.",
    )
    return parser


def run_command(argv: list[str]) -> int:
    command = argv[0]
    if command == "baseline":
        from site_baseline import main as baseline_main

        return baseline_main(argv[1:], prog="site_audit.py baseline")
    if command == "tasks":
        from site_checker.task_cli import main as task_main

        return task_main(argv[1:], prog="site_audit.py tasks")

    from site_diagnostics import main as diagnostics_main

    return diagnostics_main(argv, prog="site_audit.py")


def main(argv: list[str] | None = None) -> int:
    from site_checker.run_console import run_logged, show_menu

    argv = sys.argv[1:] if argv is None else argv
    if argv == ["menu"] or (not argv and sys.stdin.isatty() and sys.stdout.isatty()):
        return show_menu(main)
    if argv and argv[0] == "menu":
        parser = argparse.ArgumentParser(prog="site_audit.py menu", description="Интерактивное меню проверок")
        parser.parse_args(argv[1:])
        return show_menu(main)
    if argv and argv[0] in {"lab", "baseline", "crawl", "check", "guide", "tasks"}:
        if "--help" in argv or "-h" in argv:
            return run_command(argv)
        label = argv[0]
        if label == "tasks" and len(argv) > 1 and argv[1] in {"list", "show", "run", "serve", "self-test"}:
            label = f"tasks-{argv[1]}"
        return run_logged(label, lambda: run_command(argv))

    parser = build_parser()
    args = parser.parse_args(argv)

    topic_filters = split_csv_args(args.topic)
    lab_filters = split_csv_args(args.lab)

    runner = AuditRunner(include_additional=True)
    all_core_ids = runner.all_lab_ids(include_additional=False)

    if args.init_config:
        cfg = build_default_config(all_core_ids)
        out = save_config(cfg, args.config)
        print(f"Created default centralized config with {len(all_core_ids)} check_inputs slots: {out}")
        return 0

    if args.list:
        print(format_topic_catalog(runner.topics, topic_filters=topic_filters, show_labs=args.labs))
        return 0

    cfg = load_config(args.config, target_override=args.target, lab_ids=all_core_ids)

    if args.check_config:
        selected = runner.select_checks(
            topic_filters=topic_filters,
            lab_filters=lab_filters,
            run_all=(args.all or (not topic_filters and not lab_filters)),
            include_additional=args.include_extra,
        )
        print(f"Config check against: {args.config} (target={cfg.target.base_url})")
        missing_count = 0
        for topic, checks in selected:
            for spec in checks:
                _, missing = cfg.validate_paths(spec.required_config)
                status = "READY" if not missing else f"MISSING({', '.join(missing)})"
                if missing:
                    missing_count += 1
                print(f"  [{spec.check_id:<6}] {topic.slug:<22} -> {status}")
        print(f"Total checks inspected: {sum(len(c) for _, c in selected)}, with missing config: {missing_count}")
        return 0

    if not args.all and not topic_filters and not lab_filters:
        parser.print_help()
        print("\nTip: start by filling audit_config.json (--init-config if missing), then run --check-config or --topic/--lab.")
        return 0

    logger, log_path = setup_audit_logger(args.log_dir, verbose=args.verbose)
    try:
        logger.info("Log file initialized at %s | config=%s", log_path, args.config)

        selected = runner.select_checks(
            topic_filters=topic_filters,
            lab_filters=lab_filters,
            run_all=args.all,
            include_additional=args.include_extra,
        )
        if not selected:
            logger.error("No matching topics or labs found for topic=%s lab=%s", topic_filters, lab_filters)
            return 2

        dry_run = not args.live
        client = HttpClient(
            base_url=cfg.target.base_url,
            logger=logger,
            timeout_sec=cfg.target.timeout_sec,
            verify_tls=cfg.target.verify_tls,
            proxy_url=cfg.target.proxy_url,
            rate_limit_delay_sec=cfg.target.rate_limit_delay_sec,
            default_headers=cfg.target.custom_headers,
            dry_run=dry_run,
        )
        ctx = AuditContext(
            config=cfg,
            logger=logger,
            client=client,
            dry_run=dry_run,
            demo_error_target=args.demo_error,
            strict_unimplemented=args.strict,
        )
        summary = runner.run(ctx, selected, stop_on_error=args.stop_on_error)
        stem = f"site_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        json_rep, md_rep = write_audit_reports(summary, cfg.target.base_url, args.log_dir, stem)
        logger.info("Detailed log: %s | JSON report: %s | Markdown report: %s", log_path, json_rep, md_rep)
        return 1 if summary.errors > 0 or summary.failed > 0 else 0
    finally:
        close_logger_handlers(logger)


if __name__ == "__main__":
    sys.exit(main())
