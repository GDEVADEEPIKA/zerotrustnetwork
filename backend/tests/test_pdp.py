"""Unit tests for RBAC, Policy Decision Point (PDP), and pluggable OPA adapter."""

from backend.extensions import db_session
from backend.models.identity import User
from backend.models.policy import Policy, Resource
from backend.pdp.engine import OpaPolicyEvaluator
from backend.pdp.service import default_pdp


def _evaluate(db, username, slug, **context):
    user = db.query(User).filter(User.username == username).first()
    resource = db.query(Resource).filter(Resource.slug == slug).first()
    base = {"hour": 12, "device_trusted": True, "geo_country": "IN"}
    return default_pdp.evaluate_access(db, user=user, resource=resource, context={**base, **context})


def test_rbac_denies_other_department(app_ctx):
    with db_session() as db:
        decision = _evaluate(db, "alice", "fin-payroll")
        assert decision.allowed is False
        assert decision.denied_by == "RBAC"


def test_admin_added_policy_can_block(app_ctx):
    with db_session() as db:
        db.add(Policy(name="office-hours", description="", effect="ALLOW", priority=10,
                      rules_json={"categories": ["financial_support"], "allowed_hours": [8, 20]},
                      is_active=True))
        db.flush()
        assert _evaluate(db, "bob", "fin-payroll", hour=14).allowed is True
        assert _evaluate(db, "bob", "fin-payroll", hour=23).denied_by == "office-hours"


def test_explicit_deny_policy_and_threshold_update(app_ctx):
    with db_session() as db:
        db.add(Policy(name="block-embargoed-country", description="", effect="DENY", priority=5,
                      rules_json={"denied_countries": ["KP"]}, is_active=True))
        db.flush()
        dec = _evaluate(db, "alice", "it-network-inventory", geo_country="KP")
        assert dec.denied_by == "block-embargoed-country"

        updated = default_pdp.update_thresholds(db, {"allow_threshold": 75, "step_up_threshold": 45})
        assert updated["allow_threshold"] == 75
        assert updated["step_up_threshold"] == 45


def test_opa_evaluator_fails_closed_when_unreachable():
    opa = OpaPolicyEvaluator(opa_url="http://127.0.0.1:59999/v1/data/ztna/decision")
    dec = opa.evaluate(
        subject={"username": "alice"},
        resource={"slug": "it-network-inventory"},
        action="read",
        context={},
        policies=[],
    )
    assert dec.allowed is False
    assert dec.denied_by == "OPA_FAIL_CLOSED"
