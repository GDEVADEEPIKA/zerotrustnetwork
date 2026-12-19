"""Unit and API tests for Network Telemetry, IP/CIDR Analysis, Firewall Rules, and Flow Simulation."""

from backend.extensions import db_session
from backend.models.network import NetworkFlow
from backend.network.telemetry import (
    analyze_ip_or_cidr,
    emit_flow_burst,
    get_host_interfaces,
    get_live_processes_and_sockets,
    match_firewall_rules,
)
from backend.tests.conftest import login_demo_user


def test_host_interfaces_and_processes():
    info = get_host_interfaces()
    assert "hostname" in info
    assert "primary_ip" in info
    assert isinstance(info["interfaces"], list) and len(info["interfaces"]) >= 1

    sockets = get_live_processes_and_sockets(force=True, limit=50)
    assert isinstance(sockets, list)


def test_cidr_firewall_matching_and_ip_analysis(app_ctx):
    with db_session() as db:
        matched = match_firewall_rules(db, "185.220.101.4", protocol="HTTPS", port=443)
        assert any(r.name == "DENY-Tor-Exit-Subnet" for r in matched)

        res = analyze_ip_or_cidr(db, "185.220.101.4")
        assert res["version"] == "IPv4"
        assert res["reputation"] == "MALICIOUS"
        assert res["is_blocked"] is True
        assert res["risk_score"] == 94

        cidr_res = analyze_ip_or_cidr(db, "10.20.4.0/24")
        assert cidr_res["is_cidr"] is True
        assert cidr_res["network_address"] == "10.20.4.0"
        assert cidr_res["broadcast_address"] == "10.20.4.255"
        assert cidr_res["usable_hosts"] == "254"


def test_emit_flow_burst(app_ctx):
    with db_session() as db:
        before = db.query(NetworkFlow).count()
        created = emit_flow_burst(db, mode="port_scan", count=5, username="tester")
        assert len(created) == 5
        assert db.query(NetworkFlow).count() == before + 5
        assert all(f.action == "BLOCK" for f in created)


def test_network_api_endpoints(app_ctx):
    _, client = app_ctx
    token, _ = login_demo_user(client, "admin", "fp-admin-workstation", hour=12)
    headers = {"Authorization": f"Bearer {token}", "X-Device-Fingerprint": "fp-admin-workstation"}

    t = client.get("/api/network/telemetry", headers=headers)
    assert t.status_code == 200, t.get_json()
    assert t.get_json()["kpis"]["active_rules"] >= 10

    sim = client.post("/api/network/flows/simulate", json={"mode": "c2_beacon", "count": 4}, headers=headers)
    assert sim.status_code == 201, sim.get_json()
    assert sim.get_json()["created"] == 4

    ip_res = client.post("/api/network/ip/analyze", json={"target": "10.20.4.0/24"}, headers=headers)
    assert ip_res.status_code == 200
    assert ip_res.get_json()["usable_hosts"] == "254"

    topo = client.get("/api/network/topology", headers=headers)
    assert topo.status_code == 200
    assert len(topo.get_json()["nodes"]) >= 9

    geo = client.get("/api/network/geo-map", headers=headers)
    assert geo.status_code == 200
    assert len(geo.get_json()["points"]) >= 1
