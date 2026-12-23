"""Policy Decision Point (PDP) service coordinating RBAC, policy CRUD, and threshold config."""

from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.config import DEFAULT_THRESHOLDS, ROLE_POLICIES, TRUST_WEIGHTS
from backend.models.identity import Permission, Role, RolePermission, User
from backend.models.policy import Policy, Resource
from backend.pdp.engine import LocalJsonPolicyEvaluator, PolicyDecision, PolicyEvaluator


class PolicyDecisionPoint:
    """PDP facade delegating policy evaluation to a pluggable PolicyEvaluator."""

    def __init__(self, evaluator: Optional[PolicyEvaluator] = None):
        self.evaluator: PolicyEvaluator = evaluator or LocalJsonPolicyEvaluator()

    @staticmethod
    def get_thresholds(db: Session) -> Dict[str, int]:
        cfg = (
            db.query(Policy)
            .filter(Policy.name == "__trust_thresholds__", Policy.is_active.is_(True))
            .first()
        )
        merged = dict(DEFAULT_THRESHOLDS)
        if cfg and isinstance(cfg.rules_json, dict):
            for k, v in cfg.rules_json.items():
                if k in merged and isinstance(v, (int, float)):
                    merged[k] = int(v)
        return merged

    @staticmethod
    def update_thresholds(db: Session, updates: Dict[str, Any]) -> Dict[str, int]:
        cfg = db.query(Policy).filter(Policy.name == "__trust_thresholds__").first()
        current = PolicyDecisionPoint.get_thresholds(db)
        for key in DEFAULT_THRESHOLDS:
            if key in updates and isinstance(updates[key], (int, float)):
                current[key] = max(0, min(10000, int(updates[key])))

        # Ensure allow_threshold >= step_up_threshold
        if current["step_up_threshold"] > current["allow_threshold"]:
            current["step_up_threshold"] = current["allow_threshold"]

        if cfg:
            cfg.rules_json = current
        else:
            db.add(
                Policy(
                    name="__trust_thresholds__",
                    description="Global adaptive trust decision thresholds",
                    effect="ALLOW",
                    priority=0,
                    rules_json=current,
                    is_active=True,
                )
            )
        db.flush()
        return current

    @staticmethod
    def get_role_policies(db: Session) -> Dict[str, Dict[str, Any]]:
        """Return merged per-role trust & stop policies (defaults + admin overrides)."""
        merged: Dict[str, Dict[str, Any]] = {
            k: dict(v) for k, v in ROLE_POLICIES.items()
        }
        cfg = (
            db.query(Policy)
            .filter(Policy.name == "__role_policies__", Policy.is_active.is_(True))
            .first()
        )
        if cfg and isinstance(cfg.rules_json, dict):
            for role_name, data in cfg.rules_json.items():
                if not isinstance(data, dict):
                    continue
                base = dict(merged.get(role_name, ROLE_POLICIES["employee"]))
                for field in ("label", "description"):
                    if field in data and isinstance(data[field], str):
                        base[field] = data[field]
                for field in ("allow_threshold", "step_up_threshold", "stop_threshold", "max_failed_attempts"):
                    if field in data and isinstance(data[field], (int, float)):
                        base[field] = max(0, min(100, int(data[field])))
                if "require_trusted_device" in data:
                    base["require_trusted_device"] = bool(data["require_trusted_device"])
                if (
                    "allowed_hours" in data
                    and isinstance(data["allowed_hours"], list)
                    and len(data["allowed_hours"]) == 2
                ):
                    base["allowed_hours"] = [
                        max(0, min(23, int(data["allowed_hours"][0]))),
                        max(0, min(23, int(data["allowed_hours"][1]))),
                    ]
                # Enforce allow >= step_up >= stop
                if base["step_up_threshold"] > base["allow_threshold"]:
                    base["step_up_threshold"] = base["allow_threshold"]
                if base["stop_threshold"] > base["step_up_threshold"]:
                    base["stop_threshold"] = base["step_up_threshold"]
                merged[role_name] = base
        return merged

    @staticmethod
    def get_role_policy(db: Session, role_name: str) -> Dict[str, Any]:
        policies = PolicyDecisionPoint.get_role_policies(db)
        return dict(policies.get(role_name, policies.get("employee", ROLE_POLICIES["employee"])))

    @staticmethod
    def update_role_policy(
        db: Session, role_name: str, updates: Dict[str, Any]
    ) -> Dict[str, Any]:
        all_policies = PolicyDecisionPoint.get_role_policies(db)
        base = dict(all_policies.get(role_name, ROLE_POLICIES["employee"]))
        for field in ("allow_threshold", "step_up_threshold", "stop_threshold", "max_failed_attempts"):
            if field in updates and isinstance(updates[field], (int, float)):
                base[field] = max(0, min(100, int(updates[field])))
        if "description" in updates and isinstance(updates["description"], str):
            base["description"] = updates["description"].strip()[:255]
        if "require_trusted_device" in updates:
            base["require_trusted_device"] = bool(updates["require_trusted_device"])
        if (
            "allowed_hours" in updates
            and isinstance(updates["allowed_hours"], list)
            and len(updates["allowed_hours"]) == 2
        ):
            base["allowed_hours"] = [
                max(0, min(23, int(updates["allowed_hours"][0]))),
                max(0, min(23, int(updates["allowed_hours"][1]))),
            ]
        if base["step_up_threshold"] > base["allow_threshold"]:
            base["step_up_threshold"] = base["allow_threshold"]
        if base["stop_threshold"] > base["step_up_threshold"]:
            base["stop_threshold"] = base["step_up_threshold"]

        all_policies[role_name] = base
        cfg = db.query(Policy).filter(Policy.name == "__role_policies__").first()
        if cfg:
            cfg.rules_json = all_policies
        else:
            db.add(
                Policy(
                    name="__role_policies__",
                    description="Per-role trust score thresholds and automatic stop limits",
                    effect="ALLOW",
                    priority=1,
                    rules_json=all_policies,
                    is_active=True,
                )
            )
        db.flush()
        return base

    @staticmethod
    def get_trust_formula_spec() -> Dict[str, Any]:
        """Return human-readable trust score formula & factor penalties for UI display."""
        return {
            "formula": "Trust Score = clamp(100 - Σ Active Penalties, 0, 100)",
            "base_score": TRUST_WEIGHTS["base_score"],
            "factors": [
                {
                    "key": "unregistered_device",
                    "label": "Unregistered / Unknown Device",
                    "penalty": -TRUST_WEIGHTS["unregistered_device"],
                    "cap": -TRUST_WEIGHTS["unregistered_device"],
                    "trigger": "Device fingerprint is missing, untrusted, or revoked.",
                },
                {
                    "key": "new_ip_location",
                    "label": "New IP / Location vs Baseline",
                    "penalty": -TRUST_WEIGHTS["new_ip_location"],
                    "cap": -TRUST_WEIGHTS["new_ip_location"],
                    "trigger": "Current IP or country differs from registered baseline.",
                },
                {
                    "key": "impossible_travel",
                    "label": "Impossible Travel Detected",
                    "penalty": -TRUST_WEIGHTS["impossible_travel"],
                    "cap": -TRUST_WEIGHTS["impossible_travel"],
                    "trigger": f"Distance > 250 km and speed > {int(TRUST_WEIGHTS['impossible_travel_speed_kmh'])} km/h (replaces New IP).",
                },
                {
                    "key": "outside_allowed_hours",
                    "label": "Outside Allowed Working Hours",
                    "penalty": -TRUST_WEIGHTS["outside_allowed_hours"],
                    "cap": -TRUST_WEIGHTS["outside_allowed_hours"],
                    "trigger": "Request hour is outside user/role allowed hours.",
                },
                {
                    "key": "failed_attempts",
                    "label": "Failed Login / TOTP Attempts",
                    "penalty": -TRUST_WEIGHTS["failed_attempt_each"],
                    "cap": -TRUST_WEIGHTS["failed_attempt_max"],
                    "trigger": f"Each failed attempt within {TRUST_WEIGHTS['failed_attempt_window_minutes']}m (capped at -{TRUST_WEIGHTS['failed_attempt_max']}).",
                },
                {
                    "key": "behaviour_anomaly",
                    "label": "Behaviour Anomaly Analysis",
                    "penalty": -TRUST_WEIGHTS["behaviour_rate_spike"],
                    "cap": -TRUST_WEIGHTS["behaviour_max"],
                    "trigger": f"Rate spike (>={TRUST_WEIGHTS['behaviour_rate_limit_per_min']}/min), repeated denials (>={TRUST_WEIGHTS['behaviour_denials_threshold']}/10m), or privilege misuse.",
                },
                {
                    "key": "session_activity",
                    "label": "Token Reuse / Idle Session",
                    "penalty": -TRUST_WEIGHTS["session_token_reuse"],
                    "cap": -TRUST_WEIGHTS["session_activity_max"],
                    "trigger": "Token used from another IP/device or idle > 5 min.",
                },
            ],
        }

    def evaluate_access(
        self,
        db: Session,
        *,
        user: User,
        resource: Resource,
        context: Dict[str, Any],
        action: str = "read",
    ) -> PolicyDecision:
        role_name = user.role.name if user.role else "employee"
        perms = [p.code for p in (user.role.permissions if user.role else [])]

        subject = {
            "id": user.id,
            "username": user.username,
            "role": role_name,
            "permissions": perms,
        }
        res_dict = {
            "id": resource.id,
            "slug": resource.slug,
            "name": resource.name,
            "category": resource.category,
            "required_permission": resource.required_permission,
            "sensitivity_level": resource.sensitivity_level,
            "min_trust_offset": resource.min_trust_offset,
        }
        policies = [
            {
                "id": p.id,
                "name": p.name,
                "effect": p.effect,
                "priority": p.priority,
                "rules_json": p.rules_json,
                "is_active": p.is_active,
            }
            for p in db.query(Policy).filter(Policy.is_active.is_(True)).all()
        ]
        return self.evaluator.evaluate(subject, res_dict, action, context, policies)

    @staticmethod
    def list_policies(db: Session, include_system: bool = False) -> List[Dict[str, Any]]:
        q = db.query(Policy).order_by(Policy.priority.asc(), Policy.id.asc())
        if not include_system:
            q = q.filter(~Policy.name.in_(["__trust_thresholds__", "__role_policies__"]))
        return [PolicyDecisionPoint.serialize_policy(p) for p in q.all()]

    @staticmethod
    def serialize_policy(p: Policy) -> Dict[str, Any]:
        return {
            "id": p.id,
            "name": p.name,
            "description": p.description,
            "effect": p.effect,
            "priority": p.priority,
            "rules_json": p.rules_json,
            "is_active": p.is_active,
            "updated_at": p.updated_at.isoformat() + "Z" if p.updated_at else None,
        }

    @staticmethod
    def list_roles(db: Session) -> List[Dict[str, Any]]:
        roles = db.query(Role).order_by(Role.id.asc()).all()
        return [
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "permissions": sorted([p.code for p in r.permissions]),
            }
            for r in roles
        ]

    @staticmethod
    def set_role_permissions(
        db: Session, role_id: int, permission_codes: List[str]
    ) -> Optional[Dict[str, Any]]:
        role = db.query(Role).filter(Role.id == role_id).first()
        if not role:
            return None
        db.query(RolePermission).filter(RolePermission.role_id == role_id).delete()
        perms = db.query(Permission).filter(Permission.code.in_(permission_codes)).all()
        for perm in perms:
            db.add(RolePermission(role_id=role.id, permission_id=perm.id))
        db.flush()
        db.refresh(role)
        return {
            "id": role.id,
            "name": role.name,
            "description": role.description,
            "permissions": sorted([p.code for p in role.permissions]),
        }


default_pdp = PolicyDecisionPoint()
