"""ALL THE ACCESS RULES IN ONE PLACE.

Read this file to understand who can open what. It uses plain Python only
(no database, no web framework), so it is easy to read and to test.

When someone opens a resource, these checks run in order:

  1. Is the account approved and active?        no -> DENY
  2. Was a 6-digit code entered recently?       no -> STEP_UP (enter a new code)
  3. Is the request from the registered IP?     no -> DENY, trust -10
  4. Is the resource in the user's department?  no -> DENY, trust -10
  5. Is the trust score high enough?            no -> DENY

Checks 3 and 4 are both applied, so breaking both costs 20 points.
The admin can open every department (check 4 never blocks the admin).
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import List, Optional

ADMIN_ROLE = "admin"

# role code -> name shown on screen
DEPARTMENTS = {
    "it_support": "IT Support",
    "financial_support": "Financial Support",
    "technical_support": "Technical Support",
}
ALL_ROLES = [*DEPARTMENTS, ADMIN_ROLE]

# account states
PENDING, APPROVED, REJECTED, REVOKED = "PENDING", "APPROVED", "REJECTED", "REVOKED"

PENALTY = 10
UNREGISTERED_IP = "UNREGISTERED_IP"
UNAUTHORIZED_ROLE_ACCESS = "UNAUTHORIZED_ROLE_ACCESS"

# (name, id, department, minimum trust score, preview text)
RESOURCES = [
    ("Network Device Inventory", "it-network-inventory", "it_support", 70,
     "Routers: 12, switches: 48, firewalls: 4. Two switches are due for firmware updates."),
    ("Helpdesk Ticket Console", "it-helpdesk-console", "it_support", 75,
     "Open tickets: 17 (3 high priority). Oldest: VPN access problem, 2 days."),
    ("Server Admin Credentials Vault", "it-server-vault", "it_support", 80,
     "Demo vault: admin accounts for 6 servers. Passwords rotate every 30 days."),
    ("Invoice and Billing Records", "fin-invoices", "financial_support", 70,
     "This month: 214 invoices, 9 awaiting payment, 2 disputed."),
    ("Payroll Ledger", "fin-payroll", "financial_support", 75,
     "Demo payroll batch: 420 employees, status verified."),
    ("Treasury and Bank Reconciliation", "fin-treasury", "financial_support", 80,
     "Demo reconciliation: 3 bank accounts, 2 entries still unmatched."),
    ("Product Knowledge Base", "tech-knowledge-base", "technical_support", 70,
     "128 articles. Most read: resetting the authenticator app."),
    ("Customer Diagnostics Logs", "tech-diagnostics", "technical_support", 75,
     "Demo logs: 5 customers reported timeouts in the last 24 hours."),
    ("Production Config and Deployment Console", "tech-deploy-console", "technical_support", 80,
     "Demo console: version 2.4.1 is live, 1 rollout waiting for approval."),
]

# Falling below the highest minimum means the user has lost access to something.
ALERT_BELOW = max(r[3] for r in RESOURCES)


@dataclass
class Decision:
    decision: str                      # ALLOW, DENY or STEP_UP
    reason_code: str
    message: str
    penalties: List[str] = field(default_factory=list)
    new_score: int = 100


def totp_expired(last_verified: Optional[datetime], now: datetime, minutes: float) -> bool:
    """True when the user must type a fresh 6-digit code."""
    return last_verified is None or now - last_verified >= timedelta(minutes=minutes)


def is_low_trust(score: int) -> bool:
    return score < ALERT_BELOW


def crossed_minimums(old_score: int, new_score: int) -> List[int]:
    """Which resource minimum scores did this drop go below?"""
    return sorted({r[3] for r in RESOURCES if new_score < r[3] <= old_score})


def decide(
    *,
    role: str,
    status: str,
    is_active: bool,
    totp_is_expired: bool,
    registered_ip: str,
    request_ip: str,
    department: str,
    required_score: int,
    trust_score: int,
) -> Decision:
    """Run the checks described at the top of this file."""
    if status != APPROVED or not is_active:
        return Decision("DENY", "ACCOUNT_NOT_APPROVED",
                        "Your account is not approved or is switched off.", new_score=trust_score)
    if totp_is_expired:
        return Decision("STEP_UP", "CODE_EXPIRED",
                        "Enter a new 6-digit code to continue.", new_score=trust_score)

    penalties, problems = [], []
    if request_ip != registered_ip:
        penalties.append(UNREGISTERED_IP)
        problems.append(f"you are on an unregistered IP address ({request_ip})")
    if role != ADMIN_ROLE and role != department:
        penalties.append(UNAUTHORIZED_ROLE_ACCESS)
        problems.append("this resource belongs to another department")

    if penalties:
        new_score = max(0, trust_score - PENALTY * len(penalties))
        return Decision(
            "DENY", penalties[0],
            f"Blocked because {' and '.join(problems)}. "
            f"Trust score went from {trust_score} to {new_score}.",
            penalties, new_score)

    if trust_score < required_score:
        return Decision("DENY", "TRUST_TOO_LOW",
                        f"Blocked: your trust score is {trust_score}, "
                        f"this needs {required_score}.", new_score=trust_score)

    return Decision("ALLOW", "OK", "Access allowed.", new_score=trust_score)
