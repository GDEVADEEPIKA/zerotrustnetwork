"""Policy Decision Point (PDP) service coordinating RBAC, policy CRUD, and threshold config."""

from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.config import DEFAULT_THRESHOLDS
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
            "department": resource.department,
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
            q = q.filter(Policy.name != "__trust_thresholds__")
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
