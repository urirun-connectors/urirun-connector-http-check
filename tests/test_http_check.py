# Author: Tom Sapletta · https://tom.sapletta.com
# Part of the ifURI solution.

"""http-check connector: one isolated @handler route. The binding is
registry-portable (runs out-of-process via ``python -m urirun.exec``); it
executes from a serialized -> compiled registry, and ``check_url`` stays a
reusable in-process helper."""
from __future__ import annotations

import json
import hashlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import urirun
from urirun import v2
from urirun_connector_http_check import (
    auth_boundary,
    check_auth_boundary,
    check_url,
    connector_manifest,
    core,
    main,
    map_site,
    site_map,
    status,
    urirun_bindings,
)

ROUTE = "httpcheck://host/http/query/status"
SITE_MAP_ROUTE = "httpcheck://host/http/query/site-map"
AUTH_BOUNDARY_ROUTE = "httpcheck://host/http/query/auth-boundary"


def test_status_calls_check_url(monkeypatch) -> None:
    monkeypatch.setattr(
        core,
        "check_url",
        lambda url, timeout=10.0, expect_status=None, expected_sha256="": {"ok": True, "url": url, "status": expect_status, "expected": expected_sha256},
    )
    out = status(url="https://x", expectStatus=200, timeout=5.0)
    assert out == {"ok": True, "url": "https://x", "status": 200, "expected": ""}


def test_status_requires_exact_full_body_hash() -> None:
    body = b"<h1>expected publication</h1>"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/"
        expected = hashlib.sha256(body).hexdigest()
        matched = status(url=url, expectedSha256=expected)
        mismatched = status(url=url, expectedSha256="0" * 64)
    finally:
        server.shutdown()
        server.server_close()

    assert matched["ok"] is True and matched["contentMatches"] is True
    assert mismatched["ok"] is False and mismatched["contentMatches"] is False
    assert mismatched["error"] == "content_mismatch"


def test_check_url_reports_network_error() -> None:
    r = check_url("http://127.0.0.1:9/never", timeout=0.2)
    assert r["ok"] is False and r["status"] is None and r["error"]


def test_bindings_are_isolated_handler() -> None:
    b = urirun_bindings()["bindings"][ROUTE]
    # registry-portable: runs out-of-process via urirun.exec
    assert b["adapter"] == "local-function-subprocess"
    assert b["python"]["module"] == "urirun_connector_http_check.core"
    assert b["python"]["export"] == "status"
    assert "argv" not in b
    json.dumps(urirun_bindings())  # serializable: no live ref leaks


def test_site_map_is_bounded_same_origin_and_strips_tokens() -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
            if self.path.startswith("/missing"):
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("content-type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(
                b'<a href="/founder/action?token=secret#fragment">action</a>'
                b'<a href="https://example.net/outside">outside</a>'
                b'<form action="/founder/form?access=secret" method="post"></form>'
            )

        def log_message(self, _format: str, *_args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}/"
        result = map_site(base, paths=["/", "/missing?token=never-store"], max_pages=4, max_depth=1)
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()

    assert result["schema"] == "uri-twin.website-service-map/v1"
    assert {page["path"] for page in result["pages"]} == {"/", "/missing", "/founder/action"}
    serialized = json.dumps(result)
    assert "secret" not in serialized and "never-store" not in serialized and "example.net" not in serialized
    root = next(page for page in result["pages"] if page["path"] == "/")
    assert root["forms"] == [{"action": f"{base}founder/form", "method": "post"}]
    assert result["summary"]["failedCount"] == 1


def test_site_map_handler_delegates(monkeypatch) -> None:
    monkeypatch.setattr(core, "map_site", lambda *args, **kwargs: {"ok": True, "args": args, "kwargs": kwargs})
    result = site_map(baseUrl="https://example.test/", paths=["/health"], maxPages=3, maxDepth=0)
    assert result["ok"] is True
    assert result["kwargs"]["paths"] == ["/health"]


def test_auth_boundary_requires_basic_challenge_and_keeps_public_callback_open() -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
            if self.path == "/founder/action":
                self.send_response(204)
            else:
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="must-not-leak"')
            self.send_header("Server", "Caddy/2.8.4")
            self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = check_auth_boundary(
            f"http://127.0.0.1:{server.server_port}/",
            ["/", "/founder/form?token=discard"],
            ["/founder/action"],
        )
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()

    assert result["ok"] is True
    assert result["conformant"] is True
    assert [item["challengeScheme"] for item in result["protected"]] == ["Basic", "Basic"]
    assert result["protected"][0]["serverProduct"] == "basehttp"
    serialized = json.dumps(result)
    assert "must-not-leak" not in serialized and "discard" not in serialized


def test_auth_boundary_rejects_public_200_on_protected_path() -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
            self.send_response(200)
            self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = check_auth_boundary(f"http://127.0.0.1:{server.server_port}/", ["/"])
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()

    assert result["ok"] is True
    assert result["conformant"] is False
    assert result["violations"] == [{"path": "/", "code": "authentication_boundary_missing", "status": 200}]


def test_auth_boundary_handler_delegates(monkeypatch) -> None:
    monkeypatch.setattr(core, "check_auth_boundary", lambda *args, **kwargs: {"ok": True, "args": args, "kwargs": kwargs})
    result = auth_boundary(baseUrl="https://example.test/", protectedPaths=["/private"], publicPaths=["/callback"])
    assert result["ok"] is True
    assert result["kwargs"]["expected_scheme"] == "Basic"


def test_runtime_executes_from_compiled_registry() -> None:
    # the whole point: a serialized->compiled registry still runs the route, with the
    # handler hydrated from python:{module,export} and executed OUT-OF-PROCESS via
    # ``python -m urirun.exec`` — no argv shim, no _exec.py. We target an unroutable
    # host so the subprocess returns a structured network-error result instead of
    # touching the real network; the route itself still ran (env ok, exitCode 0).
    registry = urirun.compile_registry(json.loads(json.dumps(urirun_bindings())))
    env = v2.run(
        ROUTE,
        registry,
        payload={"url": "http://127.0.0.1:9/never", "expectStatus": 200, "timeout": 0.5},
        mode="execute",
        policy=urirun.policy(allow=["httpcheck://*"]),
    )
    assert env["ok"] is True  # route dispatched + ran out-of-process
    assert env["adapter"] == "local-function-subprocess"
    assert env["result"]["isolated"] is True and env["result"]["exitCode"] == 0
    data = urirun.result_data(env)
    # ok:true (or ok:false network-error) — either way it's a structured check_url result
    assert data["ok"] is False and data["status"] is None and data["error"]
    assert data["url"] == "http://127.0.0.1:9/never"


def test_manifest_prose_plus_derived() -> None:
    m = connector_manifest()
    assert m["id"] == "http-check"
    assert {ROUTE, SITE_MAP_ROUTE, AUTH_BOUNDARY_ROUTE}.issubset(set(m["routes"]))
    assert m["uriSchemes"] == ["httpcheck"]
    assert m["summary"]  # prose preserved


def test_cli_bindings_and_manifest(capsys) -> None:
    assert main(["bindings"]) == 0
    assert ROUTE in json.loads(capsys.readouterr().out)["bindings"]
    assert main(["manifest"]) == 0
    assert json.loads(capsys.readouterr().out)["id"] == "http-check"


def test_contract_output_shape() -> None:
    """Live output from a network-error call must satisfy the declared out-schema."""
    from urirun_connectors_toolkit.contract_gate import conform, validate_output
    from urirun_connector_http_check.contracts import CONTRACTS

    conform(CONTRACTS)

    # Use an unreachable address so no real network is required; error path is enough.
    result = check_url("http://127.0.0.1:9/never", timeout=0.2)
    validate_output(CONTRACTS["http/query/status"], result)
