"""
test_route_auth.py — route-coverage tests for authentication.

Why this exists: the original suite only checked that state-changing routes
reject anonymous users, so a set of read endpoints (hosts, metrics, logs,
alerts, settings...) shipped without authentication and no test noticed.

These tests walk EVERY route registered on the app, so a newly added route is
open-by-default only if someone adds it to PUBLIC_ROUTES on purpose.

Run (from the server/ directory):
    SYSMON_DB=sysmon_test.db SYSMON_COOKIE_SECURE=0 \
    SYSMON_DEFAULT_ADMIN_PASSWORD=ChangeMe1 \
    pytest ../tests/test_route_auth.py -v
"""
import os
import re
import sqlite3

import pytest

os.environ.setdefault("SYSMON_DB", "sysmon_test.db")
os.environ.setdefault("SYSMON_COOKIE_SECURE", "0")
os.environ.setdefault("SYSMON_DEFAULT_ADMIN_PASSWORD", "ChangeMe1")
os.environ.setdefault("SYSMON_ENV", "development")

import server  # noqa: E402
from fastapi.routing import APIRoute  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

# Routes that are intentionally reachable without a user session.
#   /register, /ingest -> agent auth (shared secret / bearer API key)
#   /api/auth/*        -> FastAPI-Users login/register/reset endpoints
#   /api/csrf-token    -> must be fetchable before login (CSRF bootstrap)
#   /login             -> the login page itself
PUBLIC_ROUTES = {"/register", "/ingest", "/api/csrf-token", "/login"}
PUBLIC_PREFIXES = ("/api/auth/",)
AUTH_CALLABLES = {server.current_active_user, server.require_session, server.verify_agent}


def _walk(dependant):
    yield dependant.call
    for d in dependant.dependencies:
        yield from _walk(d)


def _routes():
    for r in server.app.routes:
        if isinstance(r, APIRoute):
            yield r


def _is_public(path):
    return path in PUBLIC_ROUTES or path.startswith(PUBLIC_PREFIXES)


@pytest.fixture(scope="module")
def anon():
    with TestClient(server.app, base_url="http://testserver",
                    follow_redirects=False) as c:
        yield c


def test_every_non_public_route_declares_an_auth_dependency():
    open_routes = []
    for r in _routes():
        if _is_public(r.path):
            continue
        if not (set(_walk(r.dependant)) & AUTH_CALLABLES):
            open_routes.append(f"{sorted(r.methods)} {r.path}")
    assert not open_routes, (
        "Routes without an authentication dependency (add one, or add the path "
        f"to PUBLIC_ROUTES deliberately):\n  " + "\n  ".join(open_routes))


def test_anonymous_requests_are_rejected_at_runtime(anon):
    """Defence in depth: actually call each route with no credentials."""
    leaked = []
    for r in _routes():
        if _is_public(r.path):
            continue
        path = re.sub(r"\{[^}]*alert_id[^}]*\}|\{[^}]*\}", lambda m: "1" if "id" in m.group(0) else "x", r.path)
        for method in r.methods - {"HEAD", "OPTIONS"}:
            resp = anon.request(method, path, json={})
            # 401/403 = rejected, 307 = redirect to /login, 422/404 = never reached handler logic
            if resp.status_code not in (401, 403, 307, 422):
                leaked.append(f"{method} {path} -> {resp.status_code}")
    assert not leaked, "Anonymous access not rejected:\n  " + "\n  ".join(leaked)


# ── Agent identity ────────────────────────────────────────────────────────────
def _register(c, name):
    return c.post("/register", json={"agent_name": name,
                                     "secret": server.config.REGISTRATION_SECRET})


def _metric(host):
    return {"hostname": host, "cpu_percent": 10.0, "ram_percent": 20.0, "timestamp": 1}


def test_agent_cannot_submit_data_for_another_hostname(anon):
    key = _register(anon, "agent-a").json()["api_key"]
    h = {"Authorization": f"Bearer {key}"}
    assert anon.post("/ingest", json=_metric("agent-a"), headers=h).status_code == 202
    r = anon.post("/ingest", json=_metric("some-other-host"), headers=h)
    assert r.status_code == 403


def test_revoked_agent_cannot_re_register_itself(anon):
    assert _register(anon, "agent-b").status_code == 201
    conn = sqlite3.connect(server.config.DB_PATH)
    conn.execute("UPDATE api_keys SET enabled=0 WHERE agent_name=?", ("agent-b",))
    conn.commit()
    conn.close()
    assert _register(anon, "agent-b").status_code == 403
