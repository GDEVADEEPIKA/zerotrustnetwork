"""Unit tests for RBAC, Policy Decision Point (PDP), and pluggable OPA adapter."""

from backend.extensions import db_session
from backend.models.identity import User
from backend.models.policy import Policy, Resource
from backend.pdp.engine import OpaPolicyEvaluator
from backend.pdp.service import default_pdp


def test_rbac_denial_overrides_high_trust(app_ctx):
    with db_session() as db:
        alice = db.query(User).filter(User.username == "alice").first()
        finance_res = db.query(Resource).filter(Resource.slug == "q4-revenue-forecast").first()
        decision = default_pdp.evaluate_access(
            db,
            user=alice,
            resource=finance_res,
            context={"hour": 12, "device_trusted": True, "geo_country": "IN"},
        )
        assert decision.allowed is False
        assert decision.rbac_passed is False
        assert decision.denied_by == "RBAC"


def test_finance_business_hours_policy(app_ctx):
    with db_session() as db:
        bob = db.query(User).filter(User.username == "bob").first()
        finance_res = db.query(Resource).filter(Resource.slug == "q4-revenue-forecast").first()

        ok_dec = default_pdp.evaluate_access(
            db,
            user=bob,
            resource=finance_res,
            context={"hour": 14, "device_trusted": True, "geo_country": "IN"},
        )
        assert ok_dec.allowed is True
        assert ok_dec.required_min_trust == 70

        off_dec = default_pdp.evaluate_access(
            db,
            user=bob,
            resource=finance_res,
            context={"hour": 23, "device_trusted": True, "geo_country": "IN"},
        )
        assert off_dec.allowed is False
        assert off_dec.denied_by == "finance-business-hours"


def test_critical_resource_requires_registered_device(app_ctx):
    with db_session() as db:
        bob = db.query(User).filter(User.username == "bob").first()
        payroll = db.query(Resource).filter(Resource.slug == "payroll-ledger").first()

        dec_untrusted = default_pdp.evaluate_access(
            db,
            user=bob,
            resource=payroll,
            context={"hour": 12, "device_trusted": False, "geo_country": "IN"},
        )
        assert dec_untrusted.allowed is False
        assert dec_untrusted.denied_by == "critical-registered-device"

        dec_trusted = default_pdp.evaluate_access(
            db,
            user=bob,
            resource=payroll,
            context={"hour": 12, "device_trusted": True, "geo_country": "IN"},
        )
        assert dec_trusted.allowed is True
        assert dec_trusted.required_min_trust == 85


def test_explicit_deny_policy_and_threshold_update(app_ctx):
    with db_session() as db:
        alice = db.query(User).filter(User.username == "alice").first()
        handbook = db.query(Resource).filter(Resource.slug == "company-handbook").first()
        db.add(
            Policy(
                name="block-embargoed-country",
                description="Explicit deny from KP",
                effect="DENY",
                priority=5,
                rules_json={"denied_countries": ["KP"]},
                is_active=True,
            )
        )
        db.flush()

        dec = default_pdp.evaluate_access(
            db,
            user=alice,
            resource=handbook,
            context={"hour": 12, "device_trusted": True, "geo_country": "KP"},
        )
        assert dec.allowed is False
        assert dec.denied_by == "block-embargoed-country"

        updated = default_pdp.update_thresholds(db, {"allow_threshold": 75, "step_up_threshold": 45})
        assert updated["allow_threshold"] == 75
        assert updated["step_up_threshold"] == 45


def test_opa_evaluator_fails_closed_when_unreachable():
    opa = OpaPolicyEvaluator(opa_url="http://127.0.0.1:59999/v1/data/ztna/decision")
    dec = opa.evaluate(
        subject={"username": "alice"},
        resource={"slug": "company-handbook"},
        action="read",
        context={},
        policies=[],
    )
    assert dec.allowed is False
    assert dec.denied_by == "OPA_FAIL_CLOSED"
