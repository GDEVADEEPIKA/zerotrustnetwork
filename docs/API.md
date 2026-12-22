# REST API Reference — ZTNA Framework

Base URL: `http://127.0.0.1:5000` (proxied under `/api` by Vite in development)

All protected endpoints pass through the **Policy Enforcement Point (PEP)** decorator (`@ztna_protect`), requiring:
- `Authorization: Bearer <access_token>`
- Optional context headers for simulation/telemetry: `X-Device-Fingerprint`, `X-Simulated-IP`, `X-Simulated-Country`, `X-Simulated-Lat`, `X-Simulated-Lon`, `X-Simulated-Hour`

---

## 1. Health & Authentication (`/api/auth`)

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | Health check returning DB backend and HTTPS status |
| `POST` | `/api/auth/login` | Public (Rate-limited) | Step 1 password check (bcrypt). Locks account after 5 consecutive failures (`423`). Returns `pre_auth_token` + QR enrollment data if `mfa_enrolled=false`. |
| `POST` | `/api/auth/totp/enroll` | `pre_auth_token` | Returns QR code PNG data URI + Base32 setup key for first-time authenticator enrollment. |
| `POST` | `/api/auth/totp/verify` | `pre_auth_token` (Rate-limited) | Verifies RFC 6238 TOTP (`±1` step) with replay prevention, creates server-side `sessions` row, evaluates initial trust, and issues JWT access token. |
| `POST` | `/api/auth/step-up` | Bearer JWT | Verifies fresh TOTP during a `STEP-UP` challenge and updates `step_up_verified_at`. |
| `POST` | `/api/auth/logout` | Bearer JWT | Instantly revokes the server-side session (`status='TERMINATED'`). |
| `GET` | `/api/auth/me` | Bearer JWT | Returns current user profile, RBAC permissions, and active session status. |

---

## 2. Continuous Authentication (`/api/session`)

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/session/heartbeat` | Bearer JWT | Sent every ~15s by frontend. Re-evaluates trust score, detects IP/device hijacks & impossible travel, and returns `session_status` + `action_required` (`NONE` / `STEP_UP` / `TERMINATED`). |
| `GET` | `/api/session/status` | Bearer JWT | Returns current session state and live trust factor breakdown. |

---

## 3. Protected Resources (`/api/resources`)

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/resources` | Bearer JWT | Lists active resources with sensitivity level, effective trust threshold, RBAC status, user devices, and trust history. |
| `POST` | `/api/resources/<slug>/access` | Bearer JWT | Runs PEP → PDP → Trust Engine → Resource Access Controller. Returns `200` (`ALLOW` + `content_preview`) or `403` (`STEP-UP` or `DENY`) with per-factor breakdown. |

---

## 4. Admin Management & Monitoring (`/api/admin`, requires `admin:manage`)

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/admin/overview` | KPIs, active sessions, unresolved security alerts, and trust score trend series. |
| `POST` | `/api/admin/sessions/<id>/revoke` | Instantly terminates a target user session. |
| `POST` | `/api/admin/alerts/<id>/resolve` | Marks a security alert resolved. |
| `GET` / `POST` | `/api/admin/users` | Lists users or creates a new user. |
| `POST` | `/api/admin/users/<id>/unlock` | Unlocks a locked account and resets failed attempts. |
| `POST` | `/api/admin/users/<id>/reset-mfa` | Resets MFA enrollment so the user sees QR enrollment again. |
| `GET` / `POST` | `/api/admin/devices` | Lists or registers trusted endpoint devices. |
| `PATCH` | `/api/admin/devices/<id>` | Updates `is_trusted` or `is_revoked` posture. |
| `GET` | `/api/admin/roles` | Lists roles and all RBAC permissions. |
| `PUT` | `/api/admin/roles/<id>/permissions` | Updates permission codes assigned to a role. |
| `GET` / `POST` | `/api/admin/policies` | Lists or creates JSON security policies and retrieves current thresholds. |
| `PUT` / `DELETE` | `/api/admin/policies/<id>` | Updates or deletes a JSON security policy. |
| `PUT` | `/api/admin/thresholds` | Updates global adaptive thresholds (`allow_threshold`, `step_up_threshold`, `terminate_threshold`, timeouts). |

---

## 5. Centralized Audit & Simulation (`/api/audit`, `/api/simulation`, requires `admin:manage`)

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/audit/logs` | Queries sanitized audit logs filtered by `username`, `event_type`, `decision`, and `search`. |
| `GET` | `/api/audit/export?format=csv\|json` | Downloads filtered audit logs as CSV or JSON. |
| `POST` | `/api/simulation/run` | Executes selected or all 6 controlled attack scenarios + benign control, comparing **ZTNA ON** vs **Traditional Login-Only**. |

## Registration, approval and trust (new)

| Method and path | Who | What |
|---|---|---|
| GET `/api/auth/client-ip` | anyone | IP address the server sees |
| POST `/api/auth/register` | anyone | `full_name, username, email, password, confirm_password, requested_role` |
| POST `/api/admin/users/<id>/approve` / `reject` / `revoke` | admin | decide or remove access |
| PUT `/api/admin/users/<id>/role` | admin | `{"role": "it_support"}` |
| PUT `/api/admin/users/<id>/active` | admin | `{"is_active": false}` |
| PUT `/api/admin/users/<id>/registered-ip` | admin | `{"registered_ip": "10.0.0.5"}` |
| PUT `/api/admin/users/<id>/trust-score` | admin | `{"score": 100, "reason": "..."}` |
| POST `/api/admin/users/<id>/revoke-sessions` | admin | sign the user out |
| GET `/api/admin/notifications`, `/summary`, `/trust-events?user_id=` | admin | bell, home page, history |

A protected route answers HTTP 403 with `step_up_required: true` when a new code is needed.
Send it to `POST /api/auth/step-up`.
