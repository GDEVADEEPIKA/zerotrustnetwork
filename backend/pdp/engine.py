"""Pluggable Policy Engine abstraction (Local JSON evaluator + OPA-ready adapter)."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import json
from typing import Any, Dict, List, Optional
import urllib.request
import urllib.error


@dataclass
class PolicyDecision:
    allowed: bool
    rbac_passed: bool
    reason: str
    required_min_trust: Optional[int] = None
    matched_policies: List[str] = field(default_factory=list)
    denied_by: Optional[str] = None


class PolicyEvaluator(ABC):
    """Abstract interface so Open Policy Agent (OPA) can drop-in replace the Python engine."""

    @abstractmethod
    def evaluate(
        self,
        subject: Dict[str, Any],
        resource: Dict[str, Any],
        action: str,
        context: Dict[str, Any],
        policies: List[Dict[str, Any]],
    ) -> PolicyDecision:
        raise NotImplementedError


def _hour_in_window(hour: int, start_hour: int, end_hour: int) -> bool:
    if start_hour <= end_hour:
        return start_hour <= hour <= end_hour
    return hour >= start_hour or hour <= end_hour


class LocalJsonPolicyEvaluator(PolicyEvaluator):
    """Evaluates RBAC permissions and structured JSON policies stored in the database."""

    def evaluate(
        self,
        subject: Dict[str, Any],
        resource: Dict[str, Any],
        action: str,
        context: Dict[str, Any],
        policies: List[Dict[str, Any]],
    ) -> PolicyDecision:
        permissions = set(subject.get("permissions") or [])
        required_perm = resource.get("required_permission") or ""
        role = subject.get("role", "")

        # 1. RBAC Enforcement (strict: RBAC denial cannot be overridden by high trust)
        if required_perm and required_perm not in permissions:
            return PolicyDecision(
                allowed=False,
                rbac_passed=False,
                reason=(
                    f"RBAC denied: role '{role}' lacks required permission '{required_perm}'."
                ),
                denied_by="RBAC",
            )

        # 2. Evaluate active JSON policies ordered by priority
        ordered = sorted(
            [
                p
                for p in policies
                if p.get("is_active")
                and p.get("name") not in ("__trust_thresholds__", "__role_policies__")
            ],
            key=lambda p: p.get("priority", 100),
        )
        matched_names: List[str] = []
        strictest_min_trust: Optional[int] = None

        for pol in ordered:
            rules = pol.get("rules_json") or {}
            if not self._policy_applies(rules, resource):
                continue

            name = pol.get("name", "unnamed-policy")
            effect = (pol.get("effect") or "ALLOW").upper()
            matched_names.append(name)

            if effect == "DENY":
                deny_roles = rules.get("denied_roles") or []
                deny_countries = rules.get("denied_countries") or []
                if (deny_roles and role in deny_roles) or (
                    deny_countries and context.get("geo_country") in deny_countries
                ) or (not deny_roles and not deny_countries):
                    return PolicyDecision(
                        allowed=False,
                        rbac_passed=True,
                        reason=f"Explicit DENY policy '{name}' blocked this request.",
                        matched_policies=matched_names,
                        denied_by=name,
                    )
                continue

            # ALLOW policy constraints
            allowed_roles = rules.get("allowed_roles")
            if allowed_roles and role not in allowed_roles:
                return PolicyDecision(
                    allowed=False,
                    rbac_passed=True,
                    reason=(
                        f"Policy '{name}' restricts '{resource.get('slug')}' to roles: "
                        f"{', '.join(allowed_roles)}."
                    ),
                    matched_policies=matched_names,
                    denied_by=name,
                )

            allowed_hours = rules.get("allowed_hours")
            if isinstance(allowed_hours, list) and len(allowed_hours) == 2:
                current_hour = int(context.get("hour", 12))
                if not _hour_in_window(current_hour, int(allowed_hours[0]), int(allowed_hours[1])):
                    return PolicyDecision(
                        allowed=False,
                        rbac_passed=True,
                        reason=(
                            f"Policy '{name}' restricts access to hours "
                            f"{int(allowed_hours[0]):02d}:00-{int(allowed_hours[1]):02d}:00 "
                            f"(current hour: {current_hour:02d}:00)."
                        ),
                        matched_policies=matched_names,
                        denied_by=name,
                    )

            if rules.get("require_registered_device") and not context.get("device_trusted", False):
                return PolicyDecision(
                    allowed=False,
                    rbac_passed=True,
                    reason=(
                        f"Policy '{name}' requires a registered, trusted device for "
                        f"'{resource.get('slug')}'."
                    ),
                    matched_policies=matched_names,
                    denied_by=name,
                )

            pol_min_trust = rules.get("min_trust")
            if isinstance(pol_min_trust, (int, float)):
                val = int(pol_min_trust)
                strictest_min_trust = (
                    val if strictest_min_trust is None else max(strictest_min_trust, val)
                )

        return PolicyDecision(
            allowed=True,
            rbac_passed=True,
            reason="RBAC and active security policies satisfied.",
            required_min_trust=strictest_min_trust,
            matched_policies=matched_names,
        )

    @staticmethod
    def _policy_applies(rules: Dict[str, Any], resource: Dict[str, Any]) -> bool:
        categories = rules.get("categories")
        slugs = rules.get("resource_slugs")
        sensitivities = rules.get("sensitivities")

        if not categories and not slugs and not sensitivities:
            return True
        if categories and resource.get("category") in categories:
            return True
        if slugs and resource.get("slug") in slugs:
            return True
        if sensitivities and resource.get("sensitivity_level") in sensitivities:
            return True
        return False


class OpaPolicyEvaluator(PolicyEvaluator):
    """Open Policy Agent (OPA) REST adapter for drop-in external policy evaluation."""

    def __init__(self, opa_url: str = "http://127.0.0.1:8181/v1/data/ztna/decision"):
        self.opa_url = opa_url

    def evaluate(
        self,
        subject: Dict[str, Any],
        resource: Dict[str, Any],
        action: str,
        context: Dict[str, Any],
        policies: List[Dict[str, Any]],
    ) -> PolicyDecision:
        payload = json.dumps(
            {
                "input": {
                    "subject": subject,
                    "resource": resource,
                    "action": action,
                    "context": context,
                }
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self.opa_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                result = data.get("result") or {}
                return PolicyDecision(
                    allowed=bool(result.get("allow", False)),
                    rbac_passed=bool(result.get("rbac_passed", False)),
                    reason=str(result.get("reason", "Evaluated by OPA")),
                    required_min_trust=result.get("required_min_trust"),
                    matched_policies=result.get("matched_policies", ["opa"]),
                )
        except urllib.error.URLError as exc:
            return PolicyDecision(
                allowed=False,
                rbac_passed=False,
                reason=f"OPA engine unreachable ({exc}); failing closed.",
                denied_by="OPA_FAIL_CLOSED",
            )
