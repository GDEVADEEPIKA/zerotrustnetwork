# Policy-Driven Zero Trust Network Access (ZTNA) Framework with Continuous Authentication and Authorization

> **"Never Trust, Always Verify."**  
>  B.Tech (CSE – Cyber Security) Project — Full-Stack Continuous ZTNA Platform.

---

**New here? Read [HOW_IT_WORKS.md](HOW_IT_WORKS.md) first. It explains the project in simple words.**

---

## Key Capabilities
- **Two-Stage Authentication + RFC 6238 TOTP MFA**: `bcrypt` password verification, QR code authenticator enrollment (`pyotp` + `qrcode`), Fernet-encrypted MFA secrets at rest, `±1` time-step window with replay prevention, and 5-attempt account lockout with admin unlock.
- **Department access**: IT, Financial and Technical Support each open only their own 3 resources; new users need admin approval.
- **Lasting trust score**: -10 for an unregistered IP, -10 for another department; only the admin can restore it.
- **Continuous authentication**: a new 6-digit code every 30 minutes, enforced on the server.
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
Password for all: **`Demo@1234`**. First sign-in shows the QR code.

| Username | Role |
| :--- | :--- |
| `admin` | Admin |
| `alice`, `dave` | IT Support |
| `bob` | Financial Support |
| `carol` | Technical Support |

Upgrading from the older version? Delete `backend/ztna_dev.db` and run `python -m backend.seed` again.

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
