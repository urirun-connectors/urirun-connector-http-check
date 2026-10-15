# Author: Tom Sapletta · https://tom.sapletta.com
# Part of the ifURI solution.

"""http-check route for urirun.

One typed ``@handler`` declares the route, its input schema (from the signature)
and its implementation — no argv template, no ``_exec.py``, no ``run_route``
dispatcher, no ``@command`` stub. ``isolated=True`` runs the route out-of-process
through the shared ``python -m urirun.exec`` runner, so the binding stays
**registry-portable**: it executes from a compiled/served registry
(``urirun run``/``urirun node serve``, examples 12/19) with only the package
importable — no console-script install and no per-connector shim.
"""

from __future__ import annotations

import hashlib
import time
import urllib.error
import urllib.parse
import urllib.request
import re
from html.parser import HTMLParser
from typing import Any

import urirun

from . import _urirun_compat

CONNECTOR_ID = "http-check"
conn = _urirun_compat.connector(CONNECTOR_ID, scheme="httpcheck")


def _challenge_scheme(headers: Any) -> str | None:
    """Project only the authentication scheme; never retain realm parameters."""

    value = str(headers.get("www-authenticate") or "") if headers else ""
    match = re.match(r"\s*([A-Za-z][A-Za-z0-9._~-]*)", value)
    return match.group(1) if match else None


def _server_product(headers: Any) -> str | None:
    """Return a bounded server product token with versions removed."""

    value = str(headers.get("server") or "") if headers else ""
    match = re.match(r"\s*([A-Za-z][A-Za-z0-9._-]*)", value)
    return match.group(1).lower()[:32] if match else None


def _observe_boundary_url(url: str, timeout: float) -> dict[str, Any]:
    started = time.perf_counter()
    request = urllib.request.Request(url, method="GET", headers={"User-Agent": "urirun-http-check/0.3"})
    status: int | None = None
    headers: Any = None
    error: str | None = None
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = int(response.status)
            headers = response.headers
            response.read(1)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        headers = exc.headers
        error = f"http_{status}"
    except Exception as exc:  # noqa: BLE001 - network failures are bounded diagnostic data.
        error = type(exc).__name__
    return {
        "path": urllib.parse.urlsplit(url).path or "/",
        "status": status,
        "challengeScheme": _challenge_scheme(headers),
        "serverProduct": _server_product(headers),
        "elapsedMs": round((time.perf_counter() - started) * 1000, 2),
        "error": error,
    }


def check_auth_boundary(
    base_url: str,
    protected_paths: list[str],
    public_paths: list[str] | None = None,
    expected_scheme: str = "Basic",
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Verify an unauthenticated HTTP boundary without accepting credentials."""

    normalized_base = _public_url(base_url, "/")
    if normalized_base is None:
        return urirun.fail("auth_boundary_base_url_invalid", baseUrl=base_url)
    expected = str(expected_scheme).strip() or "Basic"
    protected: list[dict[str, Any]] = []
    public: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []

    for candidate in list(protected_paths or [])[:20]:
        url = _public_url(normalized_base, str(candidate))
        if url is None:
            violations.append({"path": "/", "code": "protected_path_invalid", "status": None})
            continue
        observation = _observe_boundary_url(url, timeout)
        observation["ok"] = (
            observation["status"] == 401
            and str(observation["challengeScheme"] or "").lower() == expected.lower()
        )
        protected.append(observation)
        if not observation["ok"]:
            code = "authentication_boundary_missing"
            if observation["status"] == 401:
                code = "authentication_challenge_mismatch"
            elif observation["status"] is None:
                code = "protected_route_unreachable"
            violations.append({"path": observation["path"], "code": code, "status": observation["status"]})

    for candidate in list(public_paths or [])[:20]:
        url = _public_url(normalized_base, str(candidate))
        if url is None:
            violations.append({"path": "/", "code": "public_path_invalid", "status": None})
            continue
        observation = _observe_boundary_url(url, timeout)
        observation["ok"] = observation["status"] is not None and 200 <= int(observation["status"]) < 400
        public.append(observation)
        if not observation["ok"]:
            violations.append({
                "path": observation["path"],
                "code": "public_route_unreachable",
                "status": observation["status"],
            })

    if not protected:
        violations.append({"path": "/", "code": "protected_paths_required", "status": None})
    return {
        # A reachable, valid observation is a successful connector execution.
        # Contract compliance is separate so a negative finding can continue
        # through orchestration instead of being rewritten as a handler crash.
        "ok": True,
        "conformant": not violations,
        "schema": "uri-twin.http-auth-boundary/v1",
        "baseUrl": normalized_base,
        "expectedScheme": expected,
        "protected": protected,
        "public": public,
        "violations": violations,
    }


class _RouteParser(HTMLParser):
    """Collect navigation facts without retaining page content."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {str(key).lower(): str(value or "") for key, value in attrs}
        if tag.lower() == "a" and values.get("href"):
            self.links.append(values["href"])
        if tag.lower() == "form":
            self.forms.append({
                "action": values.get("action", ""),
                "method": values.get("method", "get").lower(),
            })


def _public_url(base_url: str, candidate: str) -> str | None:
    """Return a same-origin URL stripped of query and fragment, or ``None``."""

    base = urllib.parse.urlsplit(base_url)
    joined = urllib.parse.urlsplit(urllib.parse.urljoin(base_url, candidate))
    if joined.scheme not in {"http", "https"} or joined.netloc != base.netloc:
        return None
    return urllib.parse.urlunsplit((joined.scheme, joined.netloc, joined.path or "/", "", ""))


def map_site(
    base_url: str,
    paths: list[str] | None = None,
    timeout: float = 10.0,
    max_pages: int = 20,
    max_depth: int = 1,
) -> dict[str, Any]:
    """Build a bounded, content-free service map for one HTTP origin.

    Only status, content type, same-origin links and form routes are retained.
    Query strings and fragments are discarded so one-time tokens cannot enter
    the result, a ticket or an audit log.
    """

    normalized_base = _public_url(base_url, "/")
    if normalized_base is None:
        return urirun.fail("site_map_base_url_invalid", baseUrl=base_url)
    page_limit = min(max(int(max_pages), 1), 50)
    depth_limit = min(max(int(max_depth), 0), 3)
    seed_paths = paths if paths else [urllib.parse.urlsplit(base_url).path or "/"]
    queue: list[tuple[str, int]] = []
    for candidate in seed_paths[:page_limit]:
        url = _public_url(normalized_base, str(candidate))
        if url and all(item[0] != url for item in queue):
            queue.append((url, 0))

    observed: list[dict[str, Any]] = []
    seen: set[str] = set()
    while queue and len(observed) < page_limit:
        url, depth = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        started = time.perf_counter()
        request = urllib.request.Request(url, method="GET", headers={"User-Agent": "urirun-http-check/0.2"})
        status: int | None = None
        content_type: str | None = None
        body = b""
        error: str | None = None
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = int(response.status)
                content_type = response.headers.get("content-type")
                body = response.read(262_144)
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            content_type = exc.headers.get("content-type") if exc.headers else None
            body = exc.read(262_144)
            error = f"http_{status}"
        except Exception as exc:  # noqa: BLE001 - diagnostic result, not an exception channel.
            error = type(exc).__name__

        parser = _RouteParser()
        if body and "html" in str(content_type or "").lower():
            try:
                parser.feed(body.decode("utf-8", errors="replace"))
            except Exception:  # noqa: BLE001 - malformed HTML must not abort the map.
                parser = _RouteParser()
        links = sorted({candidate for raw in parser.links if (candidate := _public_url(normalized_base, raw))})
        forms = []
        for form in parser.forms[:50]:
            action = _public_url(normalized_base, form["action"] or url)
            if action:
                forms.append({"action": action, "method": form["method"]})
        if depth < depth_limit:
            for candidate in links:
                if candidate not in seen and all(item[0] != candidate for item in queue):
                    queue.append((candidate, depth + 1))
        observed.append({
            "url": url,
            "path": urllib.parse.urlsplit(url).path or "/",
            "status": status,
            "contentType": content_type,
            "elapsedMs": round((time.perf_counter() - started) * 1000, 2),
            "links": links[:100],
            "forms": forms,
            "error": error,
        })

    healthy = sum(1 for page in observed if page["status"] is not None and 200 <= int(page["status"]) < 400)
    return {
        "ok": bool(observed) and all(page["status"] is not None for page in observed),
        "schema": "uri-twin.website-service-map/v1",
        "baseUrl": normalized_base,
        "pages": observed,
        "summary": {
            "pageCount": len(observed),
            "healthyCount": healthy,
            "failedCount": len(observed) - healthy,
            "formCount": sum(len(page["forms"]) for page in observed),
        },
    }


def check_url(
    url: str,
    timeout: float = 10.0,
    expect_status: int | None = None,
    expected_sha256: str = "",
    max_body_bytes: int = 1_048_576,
) -> dict[str, Any]:
    expected_hash = str(expected_sha256 or "").strip().lower()
    if expected_hash and not re.fullmatch(r"[a-f0-9]{64}", expected_hash):
        return urirun.fail("expected_sha256_invalid", url=url, expectedSha256=expected_hash)
    started = time.perf_counter()
    request = urllib.request.Request(url, method="GET", headers={"User-Agent": "urirun-http-check/0.1"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = int(response.status)
            final_url = response.geturl()
            content_type = response.headers.get("content-type")
            body = response.read(max_body_bytes + 1)
            error = None
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        final_url = exc.geturl()
        content_type = exc.headers.get("content-type") if exc.headers else None
        body = exc.read(max_body_bytes + 1)
        error = str(exc)
        if expect_status is not None and status == int(expect_status):
            error = None
    except Exception as exc:  # noqa: BLE001 - report network failures as JSON.
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return urirun.fail(str(exc), url=url, status=None, expectedStatus=expect_status, elapsedMs=elapsed_ms)

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    expected_ok = expect_status is None or status == int(expect_status)
    body_overflow = len(body) > max_body_bytes
    content_sha256 = None if body_overflow else hashlib.sha256(body).hexdigest()
    content_matches = None if not expected_hash else bool(content_sha256 and content_sha256 == expected_hash)
    if error is None:
        if content_matches is False:
            error = "content_mismatch"
        elif not expected_ok:
            error = "status_mismatch"
        elif body_overflow:
            error = "body_overflow"
    return {
        "ok": error is None and expected_ok and not body_overflow and content_matches is not False,
        "url": url,
        "finalUrl": final_url,
        "status": status,
        "expectedStatus": expect_status,
        "contentType": content_type,
        "elapsedMs": elapsed_ms,
        "sampleBytes": len(body),
        "sha256": content_sha256,
        "expectedSha256": expected_hash or None,
        "contentMatches": content_matches,
        "bodyOverflow": body_overflow,
        "error": error,
    }


@conn.handler("http/query/status", isolated=True, meta={"label": "Check HTTP status"})
def status(url: str, expectStatus: int = 200, timeout: float = 10.0, expectedSha256: str = "") -> dict[str, Any]:
    """Check status and, when declared, the SHA-256 of the full response body."""
    return check_url(url, timeout=timeout, expect_status=expectStatus, expected_sha256=expectedSha256)


@conn.handler("http/query/site-map", isolated=True, meta={"label": "Build a bounded same-origin website service map"})
def site_map(
    baseUrl: str,
    paths: list[str] | None = None,
    timeout: float = 10.0,
    maxPages: int = 20,
    maxDepth: int = 1,
) -> dict[str, Any]:
    """Observe public routes without retaining bodies, query strings or fragments."""

    return map_site(baseUrl, paths=paths, timeout=timeout, max_pages=maxPages, max_depth=maxDepth)


@conn.handler("http/query/auth-boundary", isolated=True, meta={"label": "Verify an unauthenticated HTTP auth boundary"})
def auth_boundary(
    baseUrl: str,
    protectedPaths: list[str],
    publicPaths: list[str] | None = None,
    expectedScheme: str = "Basic",
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Require a 401 challenge on protected paths and reachability on public paths."""

    return check_auth_boundary(
        baseUrl,
        protected_paths=protectedPaths,
        public_paths=publicPaths,
        expected_scheme=expectedScheme,
        timeout=timeout,
    )


def urirun_bindings() -> dict[str, Any]:
    """Serializable v2 bindings for this connector (entry point: urirun.bindings)."""
    return conn.bindings()

@conn.handler("httpcheck://host/doctor/query/report", isolated=True, meta={"label": "Connector readiness report"})
def doctor() -> dict[str, Any]:
    """Return a safe, read-only connector readiness report for CI smoke tests."""
    return {
        "ok": True,
        "connector": CONNECTOR_ID,
        "version": _connector_version(),
        "status": "ready",
    }


def _connector_version() -> str:
    try:
        from importlib.metadata import version

        return version("urirun-connector-http-check")
    except Exception:
        return "0.1.0"


def connector_manifest() -> dict[str, Any]:
    """Full manifest: prose (connector.manifest.json) + routes/uriSchemes/
    adapterKinds/examples derived from the handler."""
    return conn.manifest(_urirun_compat.load_manifest(__package__))


def main(argv: list[str] | None = None) -> int:
    """Console-script entry point: subcommands + dispatch derived from the handler."""
    return conn.cli(argv, manifest_prose=_urirun_compat.load_manifest(__package__))


if __name__ == "__main__":
    import sys

    raise SystemExit(main())
