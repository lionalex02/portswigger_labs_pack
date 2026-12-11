"""Unit tests for site_checker registry, config, runner, logging, and reports."""

from __future__ import annotations

import json
import re
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from site_audit import main as cli_main
from site_checker.client import HttpClient, ResponseAssertions
from site_checker.config import build_default_config, load_config, save_config
from site_checker.diff import build_multipart_body, build_query_route, compare_responses
from site_checker.logger import close_logger_handlers, setup_audit_logger
from site_checker.models import AuditContext, CheckStatus
from site_checker.reporter import write_audit_reports
from site_checker.runner import AuditRunner

REPO_ROOT = Path(__file__).resolve().parent.parent


class _LoopbackHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b"<html>ok marker=SAFE_OK</html>" if "safe=1" in self.path else b"<html>base</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Set-Cookie", "session=abc; Path=/; HttpOnly; SameSite=Lax")
        self.send_header("Access-Control-Allow-Origin", "https://trusted.example")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class SiteCheckerTests(unittest.TestCase):
    def test_topic_and_lab_registry_matches_solutions_doc(self) -> None:
        runner = AuditRunner(include_additional=True)
        self.assertEqual(len(runner.topics), 31)

        core_topics = [t for t in runner.topics if t.report_block is not None]
        self.assertEqual(len(core_topics), 11)

        core_ids = runner.all_lab_ids(include_additional=False)
        self.assertEqual(len(core_ids), 109)
        self.assertEqual(len(set(core_ids)), 109)

        doc = (REPO_ROOT / "ALL_LABS_SOLUTIONS.md").read_text(encoding="utf-8")
        doc_ids = [
            m.group(1)
            for m in re.finditer(r"(?m)^### (\d+\.\d+)\s+", doc)
            if m.group(1) != "2.19"
        ]
        self.assertEqual(sorted(core_ids), sorted(doc_ids))

    def test_config_roundtrip_and_missing_key_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "audit_config.json"
            cfg = build_default_config(["1.1", "8.1"])
            cfg.target.base_url = "https://staging.example.test/"
            save_config(cfg, cfg_path)

            loaded = load_config(cfg_path)
            self.assertEqual(loaded.target.base_url, "https://staging.example.test/")
            resolved, missing = loaded.validate_paths(("routes.catalog_filter", "identities.primary.session_cookie"))
            self.assertIn("routes.catalog_filter", resolved)
            self.assertEqual(missing, ("identities.primary.session_cookie",))

    def test_selective_filtering_and_error_location_logging_and_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            cfg_path = tmp_dir / "cfg.json"
            log_dir = tmp_dir / "logs"

            runner = AuditRunner(include_additional=True)
            cfg = build_default_config(runner.all_lab_ids())
            save_config(cfg, cfg_path)

            exit_code = cli_main([
                "--config", str(cfg_path),
                "--log-dir", str(log_dir),
                "--topic", "block-2",
                "--lab", "2.1,2.2",
                "--demo-error", "2.1",
            ])
            self.assertEqual(exit_code, 1)

            log_files = list(log_dir.glob("site_audit_*.log"))
            json_files = list(log_dir.glob("site_report_*.json"))
            md_files = list(log_dir.glob("site_report_*.md"))
            self.assertEqual(len(log_files), 1)
            self.assertEqual(len(json_files), 1)
            self.assertEqual(len(md_files), 1)

            log_txt = log_files[0].read_text(encoding="utf-8")
            self.assertIn("site_checker/topics/sql_injection.py:", log_txt)
            self.assertIn("check_query_parameterization()", log_txt)
            self.assertIn(">>", log_txt)

            report_data = json.loads(json_files[0].read_text(encoding="utf-8"))
            self.assertEqual(report_data["counts"]["total"], 2)
            self.assertEqual(report_data["counts"]["errors"], 1)
            self.assertEqual(report_data["counts"]["not_implemented"], 1)

            md_txt = md_files[0].read_text(encoding="utf-8")
            # Table row must escape embedded pipes in error_location cleanly.
            table_rows = [l for l in md_txt.splitlines() if l.startswith("| `2.1`")]
            self.assertEqual(len(table_rows), 1)
            unescaped_pipes = re.findall(r"(?<!\\)\|", table_rows[0])
            self.assertEqual(len(unescaped_pipes), 7)

    def test_dry_run_and_benign_loopback_diff_and_assertions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logger, _ = setup_audit_logger(Path(tmp))
            dry_client = HttpClient("https://example.invalid", logger=logger, dry_run=True)
            dry_resp = dry_client.request("GET", "/never-called")
            self.assertEqual(dry_resp.status, 0)
            self.assertEqual(dry_resp.body_text, "")

            server = ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackHandler)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                live_client = HttpClient(f"http://127.0.0.1:{port}", logger=logger, dry_run=False)
                base = live_client.request("GET", "/item")
                test = live_client.request("GET", build_query_route("/item", safe="1"))
                delta = compare_responses(base, test, expected_marker="SAFE_OK")
                self.assertTrue(delta.marker_present_in_test)
                self.assertFalse(delta.status_changed)

                flags = ResponseAssertions.check_cookie_security_flags(base, "session")
                self.assertEqual(flags, {"found": True, "httponly": True, "secure": False, "samesite": True})
                self.assertEqual(
                    ResponseAssertions.check_cors_headers(base),
                    ("https://trusted.example", ""),
                )

                body, ctype = build_multipart_body("avatar", "sample.txt", b"hello", "text/plain", {"user": "a"})
                self.assertIn(b'filename="sample.txt"', body)
                self.assertIn("multipart/form-data; boundary=", ctype)
            finally:
                server.shutdown()
                server.server_close()
                close_logger_handlers(logger)

    def test_missing_config_causes_skipped_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logger, _ = setup_audit_logger(Path(tmp))
            try:
                cfg = build_default_config(["8.1"])
                ctx = AuditContext(
                    config=cfg,
                    logger=logger,
                    client=HttpClient(cfg.target.base_url, logger=logger, dry_run=True),
                    dry_run=True,
                )
                runner = AuditRunner(include_additional=False)
                selected = runner.select_checks(lab_filters=["8.1"])
                summary = runner.run(ctx, selected)
                self.assertEqual(summary.skipped, 1)
                self.assertEqual(summary.results[0].status, CheckStatus.SKIPPED)
                write_audit_reports(summary, cfg.target.base_url, Path(tmp), "smoke")
            finally:
                close_logger_handlers(logger)


if __name__ == "__main__":
    unittest.main()
