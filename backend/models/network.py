"""Network Security, Firewall CIDR Rules, IP Threat Intel, Flow Telemetry, and Topology ORM models."""

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Float,
    Integer,
    JSON,
    String,
    Text,
)

from backend.extensions import Base
from backend.models.identity import utcnow

AutoBigInt = BigInteger().with_variant(Integer, "sqlite")


class NetworkRule(Base):
    __tablename__ = "network_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False, unique=True)
    cidr = Column(String(64), nullable=False, index=True)
    direction = Column(String(16), nullable=False, default="INBOUND")
    protocol = Column(String(16), nullable=False, default="ANY")
    port_range = Column(String(32), nullable=False, default="ANY")
    action = Column(String(20), nullable=False, default="ALLOW")
    zone = Column(String(32), nullable=False, default="CORP")
    priority = Column(Integer, nullable=False, default=100)
    hit_count = Column(Integer, nullable=False, default=0)
    is_active = Column(Boolean, nullable=False, default=True)
    description = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class IpThreatEntry(Base):
    __tablename__ = "ip_threat_entries"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ip_address = Column(String(64), nullable=False, unique=True, index=True)
    classification = Column(String(40), nullable=False, default="SCANNER")
    asn = Column(String(32), nullable=False, default="AS0")
    org_name = Column(String(140), nullable=False, default="Unknown ASN")
    country = Column(String(8), nullable=False, default="XX")
    city = Column(String(80), nullable=False, default="Unknown")
    lat = Column(Float, nullable=False, default=0.0)
    lon = Column(Float, nullable=False, default=0.0)
    risk_score = Column(Integer, nullable=False, default=50)
    is_blocked = Column(Boolean, nullable=False, default=False)
    source = Column(String(60), nullable=False, default="ZTNA-Intel")
    hit_count = Column(Integer, nullable=False, default=0)
    notes = Column(Text, nullable=False, default="")
    last_seen_at = Column(DateTime, nullable=False, default=utcnow)
    created_at = Column(DateTime, nullable=False, default=utcnow)


class NetworkFlow(Base):
    __tablename__ = "network_flows"

    id = Column(AutoBigInt, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, nullable=False, default=utcnow, index=True)
    src_ip = Column(String(64), nullable=False, index=True)
    src_port = Column(Integer, nullable=False, default=0)
    dst_ip = Column(String(64), nullable=False, index=True)
    dst_port = Column(Integer, nullable=False, default=0)
    protocol = Column(String(16), nullable=False, default="HTTPS", index=True)
    bytes_sent = Column(Integer, nullable=False, default=0)
    bytes_recv = Column(Integer, nullable=False, default=0)
    packets = Column(Integer, nullable=False, default=1)
    latency_ms = Column(Float, nullable=False, default=1.0)
    process_name = Column(String(80), nullable=False, default="ztna-proxy")
    pid = Column(Integer, nullable=False, default=0)
    username = Column(String(80), nullable=False, default="system")
    action = Column(String(20), nullable=False, default="ALLOW", index=True)
    zone = Column(String(32), nullable=False, default="DMZ")
    country = Column(String(8), nullable=False, default="IN")
    risk_level = Column(String(16), nullable=False, default="LOW", index=True)
    rule_matched = Column(String(120), nullable=False, default="Default-ZeroTrust")
    tls_version = Column(String(16), nullable=False, default="TLS 1.3")
    ja3_fingerprint = Column(String(48), nullable=False, default="")
    notes = Column(String(255), nullable=False, default="")


class NetworkNode(Base):
    __tablename__ = "network_nodes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    node_id = Column(String(48), nullable=False, unique=True, index=True)
    hostname = Column(String(120), nullable=False)
    ip_address = Column(String(64), nullable=False)
    subnet = Column(String(64), nullable=False)
    zone = Column(String(32), nullable=False, default="CORP")
    node_type = Column(String(32), nullable=False, default="WORKLOAD")
    status = Column(String(24), nullable=False, default="HEALTHY")
    cpu_pct = Column(Float, nullable=False, default=18.0)
    mem_pct = Column(Float, nullable=False, default=42.0)
    latency_ms = Column(Float, nullable=False, default=2.4)
    active_conns = Column(Integer, nullable=False, default=12)
    open_ports_json = Column(JSON, nullable=False, default=list)
    description = Column(String(255), nullable=False, default="")
    last_heartbeat_at = Column(DateTime, nullable=False, default=utcnow)
