import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from site_audit import main
from audit_web import BODY_LIMIT, read_env


PASSWORD = "fixture-password-9182"
SESSION_VALUE = "private-session-value-9813"
QUERY_VALUE = "private-query-value-1734"
LARGE_BODY = "x" * (BODY_LIMIT + 512) + "Финал ответа"
OPENSSL = shutil.which("openssl")
if OPENSSL is None and os.name == "nt":
    git_openssl = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git/mingw64/bin/openssl.exe"
    if git_openssl.is_file():
        OPENSSL = str(git_openssl)


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def reply(self, status, body="", extra=(), secure_headers=False):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if secure_headers:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("Referrer-Policy", "same-origin")
        for key, value in extra:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.server.requests.append(("GET", self.path))
        route = urlsplit(self.path).path
        if route == "/":
            self.reply(
                200,
                f'<a href="/news">News</a><a href="/delete">Delete</a>'
                f'<a href="/outside">Outside</a><a href="/news?page=2">Page two</a>'
                f'<a href="/secret-link?token={QUERY_VALUE}">Token</a>'
                '<form method="post" action="/never-post"></form>',
                [("Set-Cookie", f"PHPSESSID={SESSION_VALUE}; SameSite=Lax")],
            )
        elif route == "/large":
            self.reply(200, LARGE_BODY, [("Set-Cookie", f"PHPSESSID={SESSION_VALUE}")], secure_headers=True)
        elif route == "/news":
            self.reply(200, f'<a href="/news/second">Second</a> Fatal error: {PASSWORD} on line 21')
        elif route == "/outside":
            self.reply(302, extra=[("Location", self.server.other_origin + "/never-follow")])
        elif route == "/login":
            self.reply(200, '<form method="post" action="/login"><input name="user">'
                       '<input type="password" name="password"><input type="hidden" name="csrf" value="known"></form>')
        elif route in {"/private", "/private/more"}:
            logged_in = (
                self.headers.get("Cookie") == f"PHPSESSID={SESSION_VALUE}"
                or self.headers.get("Authorization") == f"Bearer {SESSION_VALUE}"
            )
            if logged_in:
                self.reply(200, 'Signed-in fixture <a href="/private/more">More</a>', secure_headers=True)
            else:
                self.reply(401)
        else:
            self.reply(200, "Fixture page", secure_headers=True)

    def do_POST(self):
        self.server.requests.append(("POST", self.path))
        fields = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        if self.path == "/login" and fields == {"user": ["fixture"], "password": [PASSWORD], "csrf": ["known"]}:
            self.reply(303, extra=[
                ("Location", "/private"), ("Set-Cookie", f"PHPSESSID={SESSION_VALUE}; Secure; HttpOnly; SameSite=Lax"),
            ])
        else:
            self.reply(403)


@contextlib.contextmanager
def serve(tls=None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    server.requests = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f"{'https' if tls else 'http'}://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.env = self.root / ".env"
        self.env.write_text(f"AUDIT_USERNAME=fixture\nAUDIT_PASSWORD={PASSWORD}\n", encoding="utf-8")
        self.env_before = self.env.read_bytes()

    def profile(self, origin, **kwargs):
        path = self.root / "site.json"
        path.write_text(json.dumps({"origin": origin, "delay_seconds": 0, **kwargs}), encoding="utf-8")
        return path

    def call(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"NO_PROXY": "127.0.0.1"}):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = main(list(map(str, args)))
        for secret in (PASSWORD, SESSION_VALUE, QUERY_VALUE):
            self.assertNotIn(secret, stdout.getvalue() + stderr.getvalue())
        return code, stdout.getvalue(), stderr.getvalue()

    def report(self, folder):
        summaries = [file for file in folder.iterdir() if file.is_file()]
        self.assertEqual({p.name for p in summaries}, {"report.json", "report.md", "burp.md", "findings.env"})
        for file in summaries:
            contents = file.read_text(encoding="utf-8")
            for secret in (PASSWORD, SESSION_VALUE, QUERY_VALUE):
                self.assertNotIn(secret, contents, file.name)
        self.assertEqual(self.env.read_bytes(), self.env_before)
        report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
        captures = [page["response_body"] for page in report["pages"] if "response_body" in page]
        self.assertEqual({folder / item["file"] for item in captures}, set((folder / "responses").glob("*.body")))
        for item in captures:
            self.assertEqual((folder / item["file"]).stat().st_size, item["bytes"])
        return report

    def test_crawl_scope_and_repeat_by_env(self):
        with serve() as (target, url), serve() as (other, other_url):
            target.other_origin = other_url
            profile = self.profile(url, navigation_query_keys=["page"])
            folder = self.root / "crawl"
            status, _, error = self.call("crawl", "--profile", profile, "--env-file", self.env, "--out", folder)
            self.assertEqual(status, 1, error)
            self.assertIn(("GET", "/news/second"), target.requests)
            self.assertIn(("GET", "/news?page=2"), target.requests)
            self.assertFalse(any("delete" in path or "secret-link" in path or method != "GET" for method, path in target.requests))
            self.assertEqual(other.requests, [])
            report = self.report(folder)
            finding = next(f for f in report["findings"] if f["rule"] == "response.debug" and f["replayable"])
            self.assertTrue(finding["labs"][0]["url"].startswith("https://portswigger.net/"))
            self.assertIn(finding["id"], (folder / "burp.md").read_text(encoding="utf-8"))
            again = self.root / "again"
            status, _, error = self.call("check", "--finding", finding["id"], "--findings-env", folder / "findings.env", "--profile", profile, "--out", again)
            self.assertEqual(status, 1, error)
            self.assertEqual(self.report(again)["findings"], [finding])
            status, text, error = self.call("guide", "--report", folder / "report.json", "--finding", finding["id"])
            self.assertEqual(status, 0, error)
            self.assertIn("Proxy → HTTP history", text)
            self.assertIn("--findings-env", text)

    def test_har_import_and_zero_findings(self):
        with serve() as (target, url), serve() as (other, other_url):
            entry = {
                "request": {"method": "POST", "url": url + f"/api?token={QUERY_VALUE}", "postData": {"text": PASSWORD}},
                "response": {
                    "status": 200, "headers": [{"name": "Content-Type", "value": "text/html"},
                                               {"name": "Set-Cookie", "value": f"PHPSESSID={SESSION_VALUE}"}],
                    "content": {"text": f"Fatal error: {PASSWORD} on line 21"},
                },
            }
            har = self.root / "site.har"
            har.write_text(json.dumps({"log": {"entries": [entry, {
                **entry, "request": {"method": "GET", "url": other_url + "/elsewhere"},
            }]}}), encoding="utf-8")
            profile = self.profile(url)
            folder = self.root / "har"
            status, _, error = self.call("crawl", "--profile", profile, "--har", har, "--har-only", "--out", folder)
            self.assertEqual(status, 1, error)
            report = self.report(folder)
            self.assertEqual(report["coverage"]["responses"], 1)
            self.assertEqual(report["coverage"]["skipped"]["запись HAR вне области"], 1)
            self.assertEqual(report["pages"][0]["method"], "POST")
            self.assertEqual(next(c for c in report["pages"][0]["checks"] if c["rule"] == "https.transport")["status"], "SKIPPED")
            finding = next(f for f in report["findings"] if f["rule"] == "response.debug")
            again = self.root / "har-again"
            status, _, error = self.call("check", "--finding", finding["id"], "--findings-env", folder / "findings.env", "--har", har, "--out", again)
            self.assertEqual(status, 1, error)
            self.assertEqual(self.report(again)["findings"], [finding])
            zero = self.root / "zero"
            status, _, error = self.call("check", "--id", "http.status", "--profile", profile, "--har", har, "--har-index", 1, "--out", zero)
            self.assertEqual(status, 0, error)
            self.assertEqual(read_env(zero / "findings.env")["AUDIT_FINDING_COUNT"], "0")
            self.assertEqual(target.requests + other.requests, [])

    @unittest.skipUnless(OPENSSL, "openssl нужен только для тестового HTTPS-сервера")
    def test_https_form_login_and_ready_cookie(self):
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        subprocess.run([
            OPENSSL, "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", str(key),
            "-out", str(cert), "-days", "1", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=IP:127.0.0.1",
        ], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        with serve(tls) as (target, url):
            probe = {"probe_path": "/private", "success_marker": "Signed-in fixture"}
            profile = self.profile(url, ca_file=cert.name, start_urls=["/private"], allow_paths=["/private"],
                                   auth={**probe, "mode": "form", "login_path": "/login", "submit_path": "/login",
                                         "username_field": "user", "password_field": "password"})
            folder = self.root / "form"
            status, _, error = self.call("crawl", "--profile", profile, "--env-file", self.env, "--out", folder)
            self.assertEqual(status, 0, error)
            self.assertIn(("POST", "/login"), target.requests)
            self.assertIn(("GET", "/private/more"), target.requests)
            self.report(folder)
            cookie_env = self.root / "site.credentials.env"
            cookie_env.write_text(f"AUDIT_SESSION_COOKIE=PHPSESSID={SESSION_VALUE}\n", encoding="utf-8")
            profile = self.profile(url, ca_file=cert.name, allow_paths=["/private"],
                                   auth={**probe, "mode": "cookie"})
            folder = self.root / "cookie"
            status, _, error = self.call("check", "--id", "https.transport", "--url", url + "/private",
                                         "--profile", profile, "--env-file", cookie_env, "--out", folder)
            self.assertEqual(status, 0, error)
            self.report(folder)
            self.assertEqual(target.requests.count(("POST", "/login")), 1)
            self.assertIn(SESSION_VALUE, cookie_env.read_text(encoding="utf-8"))
            bearer_env = self.root / "bearer.credentials.env"
            bearer_env.write_text(f"AUDIT_BEARER_TOKEN={SESSION_VALUE}\n", encoding="utf-8")
            profile = self.profile(url, ca_file=cert.name, allow_paths=["/private"],
                                   auth={**probe, "mode": "bearer"})
            folder = self.root / "bearer"
            status, _, error = self.call("check", "--id", "https.transport", "--url", url + "/private",
                                         "--profile", profile, "--env-file", bearer_env, "--out", folder)
            self.assertEqual(status, 0, error)
            self.report(folder)

    def test_response_body_saved_beyond_analysis_limit(self):
        with serve() as (_, url):
            profile = self.profile(url)
            folder = self.root / "large"
            status, _, error = self.call("check", "--id", "http.status", "--url", url + "/large", "--profile", profile, "--out", folder)
            self.assertEqual(status, 0, error)
            page = self.report(folder)["pages"][0]
            self.assertTrue(page["partial"])
            self.assertTrue(page["response_body"]["complete"])
            self.assertEqual((folder / page["response_body"]["file"]).read_bytes(), LARGE_BODY.encode())
            self.assertIn({"name": "Set-Cookie", "value": "[redacted]"}, page["response_headers"])

    def test_request_budget_and_existing_report(self):
        with serve() as (target, url):
            profile = self.profile(url, max_requests=1)
            folder = self.root / "limited"
            status, _, error = self.call("crawl", "--profile", profile, "--out", folder)
            self.assertEqual(status, 1, error)
            self.assertEqual(target.requests, [("GET", "/")])
            report = self.report(folder)
            self.assertGreater(report["coverage"]["skipped"]["предел запросов"], 0)
            snapshot = (folder / "report.json").read_bytes()
            status, _, error = self.call("crawl", "--profile", profile, "--out", folder)
            self.assertEqual(status, 2, error)
            self.assertEqual((folder / "report.json").read_bytes(), snapshot)
            self.assertEqual(target.requests, [("GET", "/")])
