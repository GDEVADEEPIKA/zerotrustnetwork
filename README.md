# Policy-Driven Zero Trust Network Access (ZTNA) Framework with Continuous Authentication and Authorization

> **"Never Trust, Always Verify."**  
>  B.Tech (CSE – Cyber Security) Project — Full-Stack Continuous ZTNA Platform.

---

## Key Capabilities
- **Two-Stage Authentication + RFC 6238 TOTP MFA**: `bcrypt` password verification, QR code authenticator enrollment (`pyotp` + `qrcode`), Fernet-encrypted MFA secrets at rest, `±1` time-step window with replay prevention, and 5-attempt account lockout with admin unlock.
- **Pluggable Policy Decision Point (PDP)**: Strict RBAC (`roles` → `permissions`) combined with priority-ordered JSON policies (time windows, trusted device requirements, category/sensitivity trust floors) structured behind an OPA-compatible `PolicyEvaluator` interface.
- **Explainable Dynamic Trust Engine (0–100)**: Evaluates device registration (`-25`), new IP/location (`-15`), impossible travel via Haversine geo-velocity (`-40`), off-hours access (`-10`), recent failed auth attempts (`-5` each, max `-20`), behavioral anomalies (`-30` max), and session token reuse/idleness (`-20` max).
- **Adaptive Enforcement & Continuous Authentication**: Per-request PEP decorator (`@ztna_protect`) + 15-second frontend heartbeat. Decisions adaptively return `ALLOW`, `STEP-UP` (modal TOTP prompt), or `DENY`, escalating mid-session hijacks or privilege misuse from `RESTRICTED` to `TERMINATED`.
- **Attack Simulation & Evaluation Harness**: Built-in controlled test suite comparing **ZTNA ON** vs **Traditional Login-Only** across Brute-Force, TOTP Replay, Stolen Session, Privilege Escalation, Request Flood, and Impossible Travel.

---

## Project Structure

```text
├── backend/
│   ├── app.py                   # Flask app factory, CORS whitelist, security headers
│   ├── config.py                # Env settings + exact TRUST_WEIGHTS & thresholds
│   ├── schema.sql               # MySQL 8.0+ DDL for all 13 tables
│   ├── seed.py                  # Idempotent demo seeder
│   ├── auth/                    # Authentication Service & TOTP helpers
│   ├── pep/                     # Policy Enforcement Point (@ztna_protect)
│   ├── pdp/                     # Policy Decision Point + OPA-ready PolicyEvaluator
│   ├── trust_engine/            # Dynamic Trust Engine + factor explainability
│   ├── access_controller/       # Resource Access Controller (sensitivity offsets)
│   ├── session_manager/         # Continuous Monitoring & Session Manager
│   ├── audit/                   # Sanitized Audit & Security Event Logger
│   ├── simulation/              # Controlled 6-attack evaluation harness
│   ├── routes/                  # REST API blueprints
│   └── tests/                   # Pytest suite (Trust Engine, PDP, PEP)
├── frontend/                    # React (Vite) + Tailwind CSS + Recharts + Router
├── docs/
│   ├── API.md                   # Complete REST endpoint reference
│   └── ARCHITECTURE.md          # Component diagram & OPA swap guide
└── README.md
```

---

## Quick Start (SQLite Fallback — Default for Local Demo)

### 1. Backend Setup
```bash
cd backend
cp .env.example .env
# Generate a valid Fernet key for MFA_ENCRYPTION_KEY and set JWT_SECRET_KEY in .env:
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

pip install -r requirements.txt
cd ..
python -m backend.seed
python -m backend.app
```
Backend API runs at `http://127.0.0.1:5000`.

### 2. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser.

---

## MySQL Setup (Production / Viva Database)
1. Start MySQL 8.0+ and import `backend/schema.sql`:
   ```bash
   mysql -u root -p < backend/schema.sql
   ```
2. Update `backend/.env`:
   ```env
   DB_BACKEND=mysql
   MYSQL_HOST=127.0.0.1
   MYSQL_PORT=3306
   MYSQL_USER=ztna_user
   MYSQL_PASSWORD=your_strong_password
   MYSQL_DB=ztna_db
   ```
3. Seed MySQL tables:
   ```bash
   python -m backend.seed
   ```

---

## Demo Accounts
Passwords are not stored in the repository. `python -m backend.seed` generates a random one for each account and prints it once (or set `DEMO_PASSWORD` in `backend/.env` to choose your own). To reset them for the SQLite demo, delete the database file and seed again. Accounts start with `is_enrolled=False` so first login demonstrates **QR Code TOTP Enrollment**:

| Username | Role | Registered Device Fingerprint | Notes |
| :--- | :--- | :--- | :--- |
| `admin` | `admin` | `fp-admin-workstation` | Unlocks Admin Dashboard, Manage ZTNA, Audit Logs, Attack Simulation |
| `alice` | `employee` | `fp-alice-laptop` | General resources only |
| `bob` | `finance` | `fp-bob-laptop` | Finance resources (business hours 08:00–20:00, high/critical trust) |
| `carol` | `hr` | `fp-carol-laptop` | HR Leave & Onboarding Portal |
| `dave` | `engineer` | `fp-dave-laptop` | Engineering Wiki & Production K8s Vault |

---

## Running Automated Tests
```bash
python -m pytest -v backend/tests
```

---

## Short Threat-Model Note
- **Credential Theft / Brute Force**: Mitigated via `bcrypt` (cost 12), sliding-window IP/username rate limiting, 5-attempt account lockout, and mandatory RFC 6238 TOTP MFA.
- **TOTP Interception & Replay**: Mitigated by Fernet encryption of TOTP secrets at rest and tracking `last_used_step` per user (`±1` step window) to reject replayed codes within the 30s window.
- **Session Hijacking / Stolen JWTs**: Mitigated via short-lived JWTs bound to server-side `sessions` rows (`jti`, `ip_address`, `device_fingerprint`), 15s continuous heartbeat re-evaluation, and two-stage restrict-then-terminate escalation on context shifts or impossible travel.
- **Privilege Escalation**: Mitigated by enforcing RBAC inside the PEP/PDP before trust overrides (`RBAC deny` always blocks regardless of trust score) and degrading trust/terminating sessions on repeated unauthorized probes.
- **Log Leakage & Injection**: Parameterized SQLAlchemy queries prevent SQL injection; strict input validators sanitize context headers; `AuditService.sanitize_metadata` redacts passwords, TOTP secrets/codes, and bearer tokens before persistence.
- **Transport & Browser Hardening**: Security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` on auth routes, optional `HSTS` via `HTTPS_ENABLED=true`) and explicit `CORS_ORIGINS` whitelisting.
