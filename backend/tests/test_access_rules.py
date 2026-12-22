"""Tests for the plain rules in access_rules.py (no database needed)."""

from datetime import datetime, timedelta

from backend.access_rules import (
    APPROVED, DEPARTMENTS, PENDING, RESOURCES, crossed_minimums, decide,
    is_low_trust, totp_expired,
)


def ask(**changes):
    args = dict(role="it_support", status=APPROVED, is_active=True, totp_is_expired=False,
                registered_ip="10.0.0.1", request_ip="10.0.0.1", department="it_support",
                required_score=70, trust_score=100)
    args.update(changes)
    return decide(**args)


def test_three_departments_with_three_resources_each():
    for dept in DEPARTMENTS:
        assert sorted(r[3] for r in RESOURCES if r[2] == dept) == [70, 75, 80]


def test_each_role_opens_its_own_resources_and_admin_opens_all():
    for _name, _slug, dept, need, _preview in RESOURCES:
        assert ask(role=dept, department=dept, required_score=need).decision == "ALLOW"
        assert ask(role="admin", department=dept, required_score=need).decision == "ALLOW"


def test_score_75_opens_70_and_75_but_not_80():
    results = [ask(trust_score=75, required_score=n).decision for n in (70, 75, 80)]
    assert results == ["ALLOW", "ALLOW", "DENY"]


def test_penalties():
    other_dept = ask(department="financial_support")
    assert (other_dept.decision, other_dept.new_score) == ("DENY", 90)
    other_ip = ask(request_ip="9.9.9.9")
    assert (other_ip.decision, other_ip.new_score) == ("DENY", 90)
    both = ask(department="financial_support", request_ip="9.9.9.9")
    assert both.new_score == 80 and len(both.penalties) == 2
    assert ask(department="financial_support", trust_score=5).new_score == 0


def test_success_never_raises_score():
    assert ask(trust_score=80).new_score == 80


def test_blocked_accounts_and_expired_code_cost_nothing():
    assert ask(status=PENDING).decision == "DENY"
    expired = ask(totp_is_expired=True, request_ip="9.9.9.9")
    assert (expired.decision, expired.new_score) == ("STEP_UP", 100)


def test_code_expires_at_30_minutes():
    now = datetime(2026, 1, 1, 12, 0)
    assert not totp_expired(now - timedelta(minutes=29), now, 30)
    assert totp_expired(now - timedelta(minutes=30), now, 30)
    assert totp_expired(None, now, 30)


def test_admin_alert_thresholds():
    assert not is_low_trust(80) and is_low_trust(70)
    assert crossed_minimums(80, 70) == [75, 80]
    assert crossed_minimums(70, 60) == [70]
    assert crossed_minimums(100, 90) == []
