"""Network Intelligence, Live Flows, Host Processes, IP Threat Intel, Firewall CIDR, and Topology API."""

from collections import Counter, defaultdict
import csv
from datetime import timedelta
import io
import ipaddress

from flask import Blueprint, Response, g, jsonify, request
from sqlalchemy import desc, or_

from backend.audit.logger import AuditService
from backend.models.identity import utcnow
from backend.models.network import IpThreatEntry, NetworkFlow, NetworkNode, NetworkRule
from backend.models.telemetry import SecurityEvent, UserSession
from backend.network.telemetry import (
    GLOBAL_SOURCES,
    analyze_ip_or_cidr,
    emit_flow_burst,
    get_host_interfaces,
    get_live_processes_and_sockets,
)
from backend.pep.middleware import ztna_protect

network_bp = Blueprint("network", __name__, url_prefix="/api/network")


def _serialize_flow(f: NetworkFlow) -> dict:
    return {
        "id": f.id,
        "timestamp": f.timestamp.isoformat() + "Z",
        "src_ip": f.src_ip,
        "src_port": f.src_port,
        "dst_ip": f.dst_ip,
        "dst_port": f.dst_port,
        "protocol": f.protocol,
        "bytes_sent": f.bytes_sent,
        "bytes_recv": f.bytes_recv,
        "bytes_total": f.bytes_sent + f.bytes_recv,
        "packets": f.packets,
        "latency_ms": round(f.latency_ms, 2),
        "process_name": f.process_name,
        "pid": f.pid,
        "username": f.username,
        "action": f.action,
        "zone": f.zone,
        "country": f.country,
        "risk_level": f.risk_level,
        "rule_matched": f.rule_matched,
        "tls_version": f.tls_version,
        "ja3_fingerprint": f.ja3_fingerprint,
        "notes": f.notes,
    }


def _serialize_rule(r: NetworkRule) -> dict:
    return {
        "id": r.id,
        "name": r.name,
        "cidr": r.cidr,
        "direction": r.direction,
        "protocol": r.protocol,
        "port_range": r.port_range,
        "action": r.action,
        "zone": r.zone,
        "priority": r.priority,
        "hit_count": r.hit_count,
        "is_active": r.is_active,
        "description": r.description,
        "updated_at": r.updated_at.isoformat() + "Z" if r.updated_at else None,
    }


def _serialize_threat(t: IpThreatEntry) -> dict:
    return {
        "id": t.id,
        "ip_address": t.ip_address,
        "classification": t.classification,
        "asn": t.asn,
        "org_name": t.org_name,
        "country": t.country,
        "city": t.city,
        "lat": t.lat,
        "lon": t.lon,
        "risk_score": t.risk_score,
        "is_blocked": t.is_blocked,
        "source": t.source,
        "hit_count": t.hit_count,
        "notes": t.notes,
        "last_seen_at": t.last_seen_at.isoformat() + "Z" if t.last_seen_at else None,
    }


def _serialize_node(n: NetworkNode) -> dict:
    return {
        "id": n.id,
        "node_id": n.node_id,
        "hostname": n.hostname,
        "ip_address": n.ip_address,
        "subnet": n.subnet,
        "zone": n.zone,
        "node_type": n.node_type,
        "status": n.status,
        "cpu_pct": round(n.cpu_pct, 1),
        "mem_pct": round(n.mem_pct, 1),
        "latency_ms": round(n.latency_ms, 1),
        "active_conns": n.active_conns,
        "open_ports": n.open_ports_json or [],
        "description": n.description,
        "last_heartbeat_at": n.last_heartbeat_at.isoformat() + "Z" if n.last_heartbeat_at else None,
    }


@network_bp.get("/telemetry")
@ztna_protect(required_permission="admin:manage")
def telemetry_overview():
    db = g.db
    flows = (
        db.query(NetworkFlow)
        .order_by(desc(NetworkFlow.timestamp), desc(NetworkFlow.id))
        .limit(240)
        .all()
    )
    total_flows = len(flows)
    blocked_flows = sum(1 for f in flows if f.action in ("BLOCK", "DROP"))
    inspected_flows = sum(1 for f in flows if f.action == "INSPECT")
    high_risk_flows = sum(1 for f in flows if f.risk_level in ("HIGH", "CRITICAL"))
    total_bytes = sum((f.bytes_sent + f.bytes_recv) for f in flows)
    total_packets = sum(f.packets for f in flows)
    avg_latency = round(sum(f.latency_ms for f in flows) / total_flows, 1) if total_flows else 0.0
    tls_flows = [f for f in flows if f.tls_version and f.tls_version != "NONE"]
    tls13_ratio = (
        round((sum(1 for f in tls_flows if f.tls_version == "TLS 1.3") / len(tls_flows)) * 100, 1)
        if tls_flows
        else 100.0
    )

    # Throughput time-series bucketed chronologically into 12 windows
    buckets = defaultdict(lambda: {"bytes": 0, "blocked": 0, "allowed": 0, "packets": 0})
    for f in reversed(flows):
        key = f.timestamp.strftime("%H:%M")
        buckets[key]["bytes"] += f.bytes_sent + f.bytes_recv
        buckets[key]["packets"] += f.packets
        if f.action in ("BLOCK", "DROP"):
            buckets[key]["blocked"] += 1
        else:
            buckets[key]["allowed"] += 1

    timeseries = [
        {
            "time": k,
            "mbps": round((v["bytes"] * 8) / (1_000_000 * 60) * 10, 2),
            "packets": v["packets"],
            "blocked": v["blocked"],
            "allowed": v["allowed"],
        }
        for k, v in list(buckets.items())[-14:]
    ]

    proto_counts = Counter(f.protocol for f in flows)
    zone_counts = Counter(f.zone for f in flows)
    top_talker_bytes = Counter()
    top_ports = Counter()
    for f in flows:
        top_talker_bytes[f.src_ip] += f.bytes_sent + f.bytes_recv
        top_ports[f"{f.dst_port}/{f.protocol}"] += 1

    processes = get_live_processes_and_sockets(limit=250)
    unique_pids = {p["pid"] for p in processes if p["pid"] > 0}
    listening_count = sum(1 for p in processes if p["state"] == "LISTENING")

    active_rules = db.query(NetworkRule).filter(NetworkRule.is_active.is_(True)).count()
    blocked_ips = db.query(IpThreatEntry).filter(IpThreatEntry.is_blocked.is_(True)).count()
    isolated_nodes = db.query(NetworkNode).filter(NetworkNode.status == "ISOLATED").count()
    host = get_host_interfaces()

    return jsonify(
        {
            "kpis": {
                "total_flows": total_flows,
                "blocked_flows": blocked_flows,
                "inspected_flows": inspected_flows,
                "high_risk_flows": high_risk_flows,
                "throughput_mbps": round((total_bytes * 8) / (1_000_000 * 60), 2),
                "total_packets": total_packets,
                "avg_latency_ms": avg_latency,
                "tls13_coverage_pct": tls13_ratio,
                "active_processes": len(unique_pids),
                "listening_sockets": listening_count,
                "active_rules": active_rules,
                "blocked_ips": blocked_ips,
                "isolated_nodes": isolated_nodes,
            },
            "host": {
                "hostname": host["hostname"],
                "primary_ip": host["primary_ip"],
                "os": host["os"],
            },
            "timeseries": timeseries,
            "protocols": [
                {"name": name, "count": cnt}
                for name, cnt in proto_counts.most_common(7)
            ],
            "zones": [
                {"name": name, "count": cnt}
                for name, cnt in zone_counts.most_common(6)
            ],
            "top_talkers": [
                {"ip": ip, "mb": round(b / 1_048_576, 3), "bytes": b}
                for ip, b in top_talker_bytes.most_common(6)
            ],
            "top_ports": [
                {"port": p, "hits": c}
                for p, c in top_ports.most_common(6)
            ],
            "recent_alerts": [
                _serialize_flow(f)
                for f in flows
                if f.risk_level in ("HIGH", "CRITICAL")
            ][:8],
        }
    ), 200


@network_bp.get("/flows")
@ztna_protect(required_permission="admin:manage")
def list_flows():
    db = g.db
    q = db.query(NetworkFlow)

    protocol = (request.args.get("protocol") or "").strip().upper()
    action = (request.args.get("action") or "").strip().upper()
    risk = (request.args.get("risk_level") or "").strip().upper()
    search = (request.args.get("search") or "").strip()
    limit = min(max(int(request.args.get("limit", "100")), 1), 250)

    if protocol and protocol != "ALL":
        q = q.filter(NetworkFlow.protocol == protocol)
    if action and action != "ALL":
        q = q.filter(NetworkFlow.action == action)
    if risk and risk != "ALL":
        q = q.filter(NetworkFlow.risk_level == risk)
    if search:
        like = f"%{search}%"
        q = q.filter(
            or_(
                NetworkFlow.src_ip.ilike(like),
                NetworkFlow.dst_ip.ilike(like),
                NetworkFlow.process_name.ilike(like),
                NetworkFlow.rule_matched.ilike(like),
                NetworkFlow.ja3_fingerprint.ilike(like),
                NetworkFlow.username.ilike(like),
            )
        )

    rows = (
        q.order_by(desc(NetworkFlow.timestamp), desc(NetworkFlow.id))
        .limit(limit)
        .all()
    )
    return jsonify(
        {
            "count": len(rows),
            "flows": [_serialize_flow(r) for r in rows],
        }
    ), 200


@network_bp.post("/flows/simulate")
@ztna_protect(required_permission="admin:manage")
def simulate_flows():
    db = g.db
    body = request.get_json(silent=True) or {}
    mode = str(body.get("mode", "normal")).lower()
    allowed_modes = {"normal", "port_scan", "c2_beacon", "ddos_spike", "data_exfil"}
    if mode not in allowed_modes:
        return jsonify({"error": f"Invalid mode. Choose one of: {sorted(allowed_modes)}"}), 400
    count = int(body.get("count", 12))
    created = emit_flow_burst(db, mode=mode, count=count, username=g.current_user.username)
    AuditService.log_event(
        db,
        event_type="NETWORK_TRAFFIC_SIMULATION",
        decision="ALLOW",
        user_id=g.current_user.id,
        username=g.current_user.username,
        session_id=g.current_session.id,
        ip_address=g.request_context["ip_address"],
        reason=f"Triggered '{mode}' flow telemetry burst ({len(created)} flows).",
    )
    return jsonify(
        {
            "mode": mode,
            "created": len(created),
            "flows": [_serialize_flow(f) for f in created],
        }
    ), 201


@network_bp.get("/export-flows")
@ztna_protect(required_permission="admin:manage")
def export_flows_csv():
    db = g.db
    rows = (
        db.query(NetworkFlow)
        .order_by(desc(NetworkFlow.timestamp), desc(NetworkFlow.id))
        .limit(500)
        .all()
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "timestamp",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "protocol",
            "bytes_sent",
            "bytes_recv",
            "packets",
            "latency_ms",
            "process_name",
            "pid",
            "username",
            "action",
            "zone",
            "country",
            "risk_level",
            "rule_matched",
            "tls_version",
            "ja3_fingerprint",
        ]
    )
    for f in rows:
        writer.writerow(
            [
                f.timestamp.isoformat() + "Z",
                f.src_ip,
                f.src_port,
                f.dst_ip,
                f.dst_port,
                f.protocol,
                f.bytes_sent,
                f.bytes_recv,
                f.packets,
                f.latency_ms,
                f.process_name,
                f.pid,
                f.username,
                f.action,
                f.zone,
                f.country,
                f.risk_level,
                f.rule_matched,
                f.tls_version,
                f.ja3_fingerprint,
            ]
        )
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=ztna_network_flows.csv"},
    )


@network_bp.get("/interfaces")
@ztna_protect(required_permission="admin:manage")
def host_interfaces():
    return jsonify(get_host_interfaces()), 200


@network_bp.get("/processes")
@ztna_protect(required_permission="admin:manage")
def host_processes():
    force = request.args.get("refresh", "false").lower() == "true"
    protocol = (request.args.get("protocol") or "ALL").upper()
    state = (request.args.get("state") or "ALL").upper()
    search = (request.args.get("search") or "").strip().lower()
    risk_only = request.args.get("risk_only", "false").lower() == "true"

    all_rows = get_live_processes_and_sockets(force=force, limit=300)
    filtered = []
    for row in all_rows:
        if protocol != "ALL" and row["protocol"] != protocol:
            continue
        if state != "ALL" and row["state"] != state:
            continue
        if risk_only and row["risk"] not in ("HIGH", "CRITICAL"):
            continue
        if search:
            blob = f"{row['process_name']} {row['pid']} {row['local_ip']}:{row['local_port']} {row['remote_ip']}:{row['remote_port']} {row['service']}".lower()
            if search not in blob:
                continue
        filtered.append(row)

    summary = {
        "total_sockets": len(all_rows),
        "listening": sum(1 for r in all_rows if r["state"] == "LISTENING"),
        "established": sum(1 for r in all_rows if r["state"] == "ESTABLISHED"),
        "unique_processes": len({r["pid"] for r in all_rows if r["pid"] > 0}),
        "exposed_high_risk": sum(1 for r in all_rows if r["risk"] in ("HIGH", "CRITICAL") and r["exposure"] == "EXPOSED"),
    }
    return jsonify(
        {
            "summary": summary,
            "count": len(filtered),
            "sockets": filtered[:180],
            "collected_at": utcnow().isoformat() + "Z",
        }
    ), 200


@network_bp.post("/ip/analyze")
@ztna_protect(required_permission="admin:manage")
def analyze_ip():
    body = request.get_json(silent=True) or {}
    target = str(body.get("target", "")).strip()
    try:
        result = analyze_ip_or_cidr(g.db, target)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result), 200


@network_bp.get("/threats")
@ztna_protect(required_permission="admin:manage")
def list_threats():
    db = g.db
    rows = db.query(IpThreatEntry).order_by(desc(IpThreatEntry.risk_score)).all()
    return jsonify({"threats": [_serialize_threat(t) for t in rows]}), 200


@network_bp.post("/threats")
@ztna_protect(required_permission="admin:manage")
def add_threat():
    db = g.db
    body = request.get_json(silent=True) or {}
    ip_addr = str(body.get("ip_address", "")).strip()
    try:
        ipaddress.ip_address(ip_addr)
    except ValueError:
        return jsonify({"error": f"Invalid IP address: '{ip_addr}'"}), 400

    existing = db.query(IpThreatEntry).filter(IpThreatEntry.ip_address == ip_addr).first()
    if existing:
        return jsonify({"error": f"IP {ip_addr} is already in threat intelligence."}), 409

    geo = next((s for s in GLOBAL_SOURCES if s["ip"] == ip_addr), None)
    entry = IpThreatEntry(
        ip_address=ip_addr,
        classification=str(body.get("classification", "SCANNER")).upper()[:40],
        asn=str(body.get("asn") or (geo["asn"] if geo else "AS0"))[:32],
        org_name=str(body.get("org_name") or (geo["org"] if geo else "Manual Entry"))[:140],
        country=str(body.get("country") or (geo["country"] if geo else "XX")).upper()[:8],
        city=str(body.get("city") or (geo["city"] if geo else "Unknown"))[:80],
        lat=float(body.get("lat") if body.get("lat") is not None else (geo["lat"] if geo else 20.0)),
        lon=float(body.get("lon") if body.get("lon") is not None else (geo["lon"] if geo else 0.0)),
        risk_score=max(0, min(100, int(body.get("risk_score", 75)))),
        is_blocked=bool(body.get("is_blocked", True)),
        source="Admin-Manual",
        hit_count=0,
        notes=str(body.get("notes", "")).strip()[:400],
    )
    db.add(entry)
    db.flush()
    AuditService.log_event(
        db,
        event_type="THREAT_IP_ADDED",
        decision="DENY" if entry.is_blocked else "ALLOW",
        user_id=g.current_user.id,
        username=g.current_user.username,
        session_id=g.current_session.id,
        ip_address=ip_addr,
        reason=f"Added {ip_addr} ({entry.classification}, risk={entry.risk_score}, blocked={entry.is_blocked}).",
    )
    return jsonify(_serialize_threat(entry)), 201


@network_bp.post("/threats/<int:entry_id>/toggle-block")
@ztna_protect(required_permission="admin:manage")
def toggle_threat_block(entry_id: int):
    db = g.db
    entry = db.query(IpThreatEntry).filter(IpThreatEntry.id == entry_id).first()
    if not entry:
        return jsonify({"error": "Threat entry not found."}), 404
    entry.is_blocked = not entry.is_blocked
    entry.last_seen_at = utcnow()
    AuditService.log_event(
        db,
        event_type="THREAT_IP_TOGGLED",
        decision="DENY" if entry.is_blocked else "ALLOW",
        user_id=g.current_user.id,
        username=g.current_user.username,
        session_id=g.current_session.id,
        ip_address=entry.ip_address,
        reason=f"{'Blocked' if entry.is_blocked else 'Unblocked'} IP {entry.ip_address} ({entry.classification}).",
    )
    return jsonify(_serialize_threat(entry)), 200


@network_bp.delete("/threats/<int:entry_id>")
@ztna_protect(required_permission="admin:manage")
def delete_threat(entry_id: int):
    db = g.db
    entry = db.query(IpThreatEntry).filter(IpThreatEntry.id == entry_id).first()
    if not entry:
        return jsonify({"error": "Threat entry not found."}), 404
    db.delete(entry)
    return jsonify({"deleted": entry_id}), 200


@network_bp.get("/rules")
@ztna_protect(required_permission="admin:manage")
def list_rules():
    db = g.db
    rules = (
        db.query(NetworkRule)
        .order_by(NetworkRule.priority.asc(), NetworkRule.id.asc())
        .all()
    )
    return jsonify({"rules": [_serialize_rule(r) for r in rules]}), 200


@network_bp.post("/rules")
@ztna_protect(required_permission="admin:manage")
def create_rule():
    db = g.db
    body = request.get_json(silent=True) or {}
    name = str(body.get("name", "")).strip()
    cidr = str(body.get("cidr", "")).strip()
    if not name or not cidr:
        return jsonify({"error": "Rule name and CIDR are required."}), 400
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        cidr_norm = str(net)
    except ValueError as exc:
        return jsonify({"error": f"Invalid CIDR '{cidr}': {exc}"}), 400

    if db.query(NetworkRule).filter(NetworkRule.name == name).first():
        return jsonify({"error": f"Rule named '{name}' already exists."}), 409

    rule = NetworkRule(
        name=name[:120],
        cidr=cidr_norm,
        direction=str(body.get("direction", "INBOUND")).upper(),
        protocol=str(body.get("protocol", "ANY")).upper(),
        port_range=str(body.get("port_range", "ANY")).strip()[:32],
        action=str(body.get("action", "ALLOW")).upper(),
        zone=str(body.get("zone", "CORP")).upper(),
        priority=int(body.get("priority", 100)),
        is_active=bool(body.get("is_active", True)),
        description=str(body.get("description", "")).strip()[:255],
    )
    db.add(rule)
    db.flush()
    AuditService.log_event(
        db,
        event_type="FIREWALL_RULE_CREATED",
        decision="ALLOW",
        user_id=g.current_user.id,
        username=g.current_user.username,
        session_id=g.current_session.id,
        ip_address=g.request_context["ip_address"],
        reason=f"Created firewall rule '{rule.name}' ({rule.action} {rule.cidr} {rule.protocol}:{rule.port_range}).",
    )
    return jsonify(_serialize_rule(rule)), 201


@network_bp.patch("/rules/<int:rule_id>")
@ztna_protect(required_permission="admin:manage")
def update_rule(rule_id: int):
    db = g.db
    rule = db.query(NetworkRule).filter(NetworkRule.id == rule_id).first()
    if not rule:
        return jsonify({"error": "Firewall rule not found."}), 404
    body = request.get_json(silent=True) or {}
    if "is_active" in body:
        rule.is_active = bool(body["is_active"])
    if "action" in body and str(body["action"]).upper() in ("ALLOW", "DENY", "INSPECT", "QUARANTINE"):
        rule.action = str(body["action"]).upper()
    if "priority" in body:
        rule.priority = int(body["priority"])
    return jsonify(_serialize_rule(rule)), 200


@network_bp.delete("/rules/<int:rule_id>")
@ztna_protect(required_permission="admin:manage")
def delete_rule(rule_id: int):
    db = g.db
    rule = db.query(NetworkRule).filter(NetworkRule.id == rule_id).first()
    if not rule:
        return jsonify({"error": "Firewall rule not found."}), 404
    db.delete(rule)
    return jsonify({"deleted": rule_id}), 200


@network_bp.get("/topology")
@ztna_protect(required_permission="admin:manage")
def network_topology():
    db = g.db
    nodes = db.query(NetworkNode).order_by(NetworkNode.id.asc()).all()
    node_map = {n.node_id: n for n in nodes}

    edge_defs = [
        ("endpoint-mesh", "edge-gw", "HTTPS/TLS 1.3", 14.2),
        ("edge-gw", "pep-proxy", "mTLS/443", 1.8),
        ("pep-proxy", "pdp-engine", "gRPC/50051", 1.2),
        ("pdp-engine", "trust-engine", "gRPC/50052", 0.9),
        ("pep-proxy", "iam-core", "HTTPS/8443", 2.1),
        ("pep-proxy", "app-cluster", "mTLS/443", 3.4),
        ("app-cluster", "k8s-vault", "TLS/6443", 2.9),
        ("app-cluster", "db-primary", "TLS/3306", 1.6),
        ("pdp-engine", "siem-collector", "Syslog/6514", 4.1),
        ("pep-proxy", "siem-collector", "OTLP/4317", 3.7),
    ]
    edges = []
    for src, dst, proto, latency in edge_defs:
        s_node = node_map.get(src)
        d_node = node_map.get(dst)
        if not s_node or not d_node:
            continue
        status = (
            "BLOCKED"
            if (s_node.status == "ISOLATED" or d_node.status == "ISOLATED")
            else "DEGRADED"
            if (s_node.status == "DEGRADED" or d_node.status == "DEGRADED")
            else "ACTIVE"
        )
        edges.append(
            {
                "source": src,
                "target": dst,
                "protocol": proto,
                "latency_ms": latency,
                "status": status,
            }
        )

    return jsonify(
        {
            "nodes": [_serialize_node(n) for n in nodes],
            "edges": edges,
        }
    ), 200


@network_bp.post("/topology/<node_id>/isolate")
@ztna_protect(required_permission="admin:manage")
def isolate_node(node_id: str):
    db = g.db
    node = db.query(NetworkNode).filter(NetworkNode.node_id == node_id).first()
    if not node:
        return jsonify({"error": "Topology node not found."}), 404
    if node.node_id in ("edge-gw", "pep-proxy") and node.status != "ISOLATED":
        return jsonify({"error": "Core gateway nodes cannot be self-isolated via UI to preserve control plane."}), 400

    node.status = "HEALTHY" if node.status == "ISOLATED" else "ISOLATED"
    node.last_heartbeat_at = utcnow()
    if node.status == "ISOLATED":
        node.active_conns = 0
        db.add(
            SecurityEvent(
                severity="HIGH",
                event_type="NODE_ISOLATED",
                user_id=g.current_user.id,
                session_id=g.current_session.id,
                ip_address=node.ip_address,
                description=f"Zero Trust micro-segmentation isolated node '{node.hostname}' ({node.ip_address}).",
                resolved=False,
            )
        )
    else:
        node.active_conns = 18

    AuditService.log_event(
        db,
        event_type="TOPOLOGY_NODE_ISOLATION_TOGGLED",
        decision="DENY" if node.status == "ISOLATED" else "ALLOW",
        user_id=g.current_user.id,
        username=g.current_user.username,
        session_id=g.current_session.id,
        ip_address=node.ip_address,
        reason=f"Node '{node.hostname}' status changed to {node.status}.",
    )
    return jsonify(_serialize_node(node)), 200


@network_bp.get("/geo-map")
@ztna_protect(required_permission="admin:manage")
def geo_map():
    db = g.db
    threats = db.query(IpThreatEntry).all()
    sessions = (
        db.query(UserSession)
        .filter(UserSession.status != "TERMINATED")
        .all()
    )
    hq = {"label": "OpenQuest HQ Core (Bengaluru)", "lat": 12.9716, "lon": 77.5946}

    nodes = []
    for t in threats:
        if t.lat == 0.0 and t.lon == 0.0:
            continue
        nodes.append(
            {
                "id": f"threat-{t.id}",
                "ip": t.ip_address,
                "label": f"{t.city}, {t.country}",
                "country": t.country,
                "asn": t.asn,
                "org": t.org_name,
                "lat": t.lat,
                "lon": t.lon,
                "kind": "BLOCKED" if t.is_blocked else ("TRUSTED" if t.risk_score < 35 else "THREAT"),
                "classification": t.classification,
                "risk_score": t.risk_score,
                "hits": t.hit_count,
            }
        )
    for s in sessions:
        if s.geo_lat and s.geo_lon:
            nodes.append(
                {
                    "id": f"sess-{s.id}",
                    "ip": s.ip_address,
                    "label": f"{s.user.username if s.user else 'user'} ({s.geo_country})",
                    "country": s.geo_country,
                    "asn": "Active Session",
                    "org": s.device_fingerprint,
                    "lat": s.geo_lat,
                    "lon": s.geo_lon,
                    "kind": "SESSION",
                    "classification": s.status,
                    "risk_score": max(0, 100 - s.current_trust_score),
                    "hits": 1,
                }
            )
    return jsonify({"hq": hq, "points": nodes}), 200
