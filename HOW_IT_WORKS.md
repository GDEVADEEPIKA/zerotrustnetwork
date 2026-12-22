# How this project works (simple version)

**Idea:** never trust anyone just because they signed in. Check again every time.

## The people
| Role | Can open |
|---|---|
| IT Support | the 3 IT resources |
| Financial Support | the 3 Financial resources |
| Technical Support | the 3 Technical resources |
| Admin | all 9, plus user management and logs |

## The story
1. A new person clicks **New User** and asks for a department.
2. The **admin** approves or rejects.
3. The person signs in with **password + 6-digit code**.
4. Every time they open a resource, these checks run:

| Check | If it fails |
|---|---|
| Account approved and on? | blocked |
| Code entered in the last 30 minutes? | asked for a new code |
| Same IP address as registered? | blocked, **-10 trust** |
| Their own department? | blocked, **-10 trust** |
| Trust score high enough (70 / 75 / 80)? | blocked |

Trust starts at 100. It never goes up by itself. Only the admin can change it.

## What the admin sees
- A **bell** with a number: new requests, and users whose trust fell below a resource minimum.
- A red **✔ Low trust** mark next to those users (below 80).

## Where to look in the code
| I want to understand... | Open this file |
|---|---|
| All the access rules and the 9 resources | `backend/access_rules.py` |
| What happens when someone opens a resource | `backend/access_controller/controller.py` |
| Trust score changes and admin notifications | `backend/trust_engine/user_score.py` |
| The checks on every request (30-minute code) | `backend/pep/middleware.py` |
| Registration and sign in | `backend/routes/auth_routes.py` |
| Admin actions | `backend/routes/admin_routes.py` |
| Screens | `frontend/src/pages/` |

The older "trust engine" (device, location, working hours) is still there to spot stolen
sessions, but it **no longer decides who can open a resource**. Only the score above does.

## Run it
The database changed, so delete the old one first:

```bash
rm -f backend/ztna_dev.db      # Windows: del backend\ztna_dev.db
python -m backend.seed
python -m backend.app
# second terminal
cd frontend
npm install
npm run dev
```
If your `backend/.env` has `JWT_ACCESS_EXPIRES_MINUTES=15`, change it to `480`.

Demo logins (password `Demo@1234`): `admin`, `alice` (IT), `bob` (Financial),
`carol` (Technical), `dave` (IT).

## Show it in a demo
1. New User → Financial Support. Try to sign in: "Account pending approval".
2. Sign in as `admin`, approve. The new user can now sign in; trust is 100.
3. Open a Financial resource: allowed.
4. Under **Demo tests**, open `it-network-inventory` by ID: blocked, trust 90.
5. Tick **different IP**, open a Financial resource: blocked, trust 80.
6. Do one more: trust 70. Admin now gets a notification and the red mark.
7. To demo the code re-check, put `TOTP_REVALIDATION_MINUTES=1` in `backend/.env`, restart.

Note: on your own computer every user appears as `127.0.0.1`, and the local web server
(Vite) passes requests on from the same address. That is why the demo tick box exists.
Set `FLASK_ENV=production` to turn it off.
