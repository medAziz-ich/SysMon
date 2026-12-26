# Security review of SysMon

This is a review of my own project (C agent + FastAPI server). Method: manual
source review, a route-by-route authentication audit, new automated tests, and an
end-to-end run of the agent against a TLS server. Only my own lab was tested.

## Threat model (short)

| Actor | Capability assumed | Assets at risk |
|---|---|---|
| Anonymous network client | Can reach the server's HTTPS port | Metrics, auth-log lines, alert and settings data |
| On-path attacker (agent <-> server) | Can intercept or alter traffic | Registration secret, agent API keys, metrics integrity |
| Compromised or malicious agent | Holds a valid API key | Other hosts' data, server storage, alert integrity |
| Revoked agent / leaked registration secret | Knows the shared secret | Ability to re-enter after revocation |
| Malicious server (to the agent) | Controls responses | Agent memory and availability |

## Findings

| # | Finding | Severity | Status |
|---|---|---|---|
| 1 | 11 read routes had no authentication (`/api/hosts`, `/api/metrics/*`, `/api/logs/*`, `/api/latest/*`, `/api/alerts*`, `/api/thresholds/*`, `/api/host-config/*`, `/api/baseline/*`, `GET /api/settings`). Logs contain auth.log lines (usernames, IPs). | High | **Fixed** |
| 2 | Agent disabled TLS verification when `ca_cert` was missing (only a warning), exposing the registration secret and API key to a man-in-the-middle. | High | **Fixed** |
| 3a | `/ingest` trusted the `hostname` in the body, so any agent could write data under another host's name. | Medium-High | **Fixed** |
| 3b | Re-registering with the shared secret set `enabled=1`, silently reviving a key an admin had revoked. | Medium | **Fixed** |
| 4 | `/api/baseline/{host}` raised `NameError` (`_get_baseline` was never imported), so the endpoint always returned 500. Found by the new route test. | Low (bug) | **Fixed** |
| 5 | C agent: response buffer was `malloc(1)` and never zeroed (uninitialized read on empty responses); response size unbounded; `realloc` unchecked. | Medium | **Fixed** |
| 6 | C agent: config parsing dereferenced `GetObjectItem(...)->valuestring` without type/NULL checks; `regcomp` and `popen` return values unchecked (crash on malformed config). | Low-Medium | **Fixed** |
| 7 | Build had no hardening flags. | Low | **Fixed** (stack protector, FORTIFY, PIE, RELRO/now) |

## How each fix was verified

- **Finding 1, 3a, 3b, 4:** `tests/test_route_auth.py` (4 tests). It walks every
  registered route and fails if one lacks an auth dependency and is not in an explicit
  `PUBLIC_ROUTES` allowlist, then calls each route anonymously. Run against the
  *original* code, all 4 tests fail (listing the 11 open routes and the NameError);
  against the fixed code, all pass.
- **Finding 2:** ran the agent against a local HTTPS server with a self-signed cert:
  - no `ca_cert`, no flag -> registration refused (fails closed);
  - `ca_cert` set -> registers and ingests (HTTP 201 / 202);
  - `"insecure_skip_verify": true` -> works, with a loud warning on every request.
- **Findings 5-7:** builds cleanly with `-Wall -Wextra` and the hardening flags; the agent
  runs end to end. (No fuzzing or ASAN run yet.)
- Existing suites: `test_security.py` unchanged (43 pass; the 2 SSRF "allowed URL"
  tests need DNS access). `test_server.py` went from 39 failing to 18 failing after
  the legacy tests were updated for the auth/CSRF/password-policy changes made earlier
  in the project's history; the 18 remaining failures are pre-existing (user-management
  and login tests) and are not caused by these fixes.

## Open items (not fixed yet)

- Check `templates/*.html` for XSS: log messages come from auth.log and are
  attacker-influenced (e.g. the username in "Failed password for ..."). The CSP allows
  `'unsafe-inline'`, so it would not stop an injected script.
- `limit_payload_size` trusts `Content-Length`; chunked requests bypass it. `raw_json`
  stores the full body per metric. `purge_old_data()` runs on every ingest.
- One shared registration secret for all agents; replace with one-time enrollment tokens.
- `get_service_status` still uses `popen`; the service name is validated, but
  `fork`+`execvp` removes the shell entirely.
- `log_tailer` does not handle log rotation, and the unprivileged agent user may not be
  able to read `/var/log/auth.log` (or the file may not exist on journald-only systems).
- `POST /api/alerts/{id}/acknowledge` and `/api/agent-keys/{name}/enable` do not use
  `_require_csrf` (SameSite=strict mitigates, but be consistent).
- Remove the legacy SHA-256 `dashboard_users` table once migrations are done.
- Fuzz the agent's config and response parsing with an ASAN/UBSAN build.
