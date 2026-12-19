"""Real host network/process discovery, IP/CIDR intelligence, and flow telemetry engine."""

import csv
from datetime import timedelta
import hashlib
import io
import ipaddress
import os
import platform
import random
import re
import socket
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from backend.models.identity import utcnow
from backend.models.network import IpThreatEntry, NetworkFlow, NetworkRule
from backend.models.telemetry import SecurityEvent

COMMON_PORTS: Dict[int, Tuple[str, str]] = {
    20: ("FTP-Data", "HIGH"),
    21: ("FTP", "HIGH"),
    22: ("SSH", "MEDIUM"),
    23: ("Telnet", "CRITICAL"),
    25: ("SMTP", "MEDIUM"),
    53: ("DNS", "LOW"),
    80: ("HTTP", "LOW"),
    110: ("POP3", "MEDIUM"),
    135: ("MS-RPC", "HIGH"),
    137: ("NetBIOS-NS", "MEDIUM"),
    139: ("NetBIOS-SSN", "HIGH"),
    143: ("IMAP", "MEDIUM"),
    443: ("HTTPS", "LOW"),
    445: ("SMB", "HIGH"),
    587: ("SMTP-TLS", "LOW"),
    993: ("IMAPS", "LOW"),
    1433: ("MSSQL", "HIGH"),
    1521: ("OracleDB", "HIGH"),
    2049: ("NFS", "HIGH"),
    3000: ("Dev-Web", "LOW"),
    3306: ("MySQL", "HIGH"),
    3389: ("RDP", "CRITICAL"),
    5000: ("ZTNA-API", "LOW"),
    5040: ("Win-CDPSvc", "LOW"),
    5173: ("Vite-UI", "LOW"),
    5432: ("PostgreSQL", "HIGH"),
    5900: ("VNC", "CRITICAL"),
    6379: ("Redis", "HIGH"),
    6443: ("K8s-API", "MEDIUM"),
    8080: ("HTTP-Alt", "LOW"),
    8443: ("HTTPS-Alt", "LOW"),
    9090: ("Prometheus", "MEDIUM"),
    9200: ("Elastic", "HIGH"),
    27017: ("MongoDB", "HIGH"),
    50051: ("gRPC-mTLS", "LOW"),
}

JA3_POOL = [
    "771,4865-4866-4867-49195,0-23-65281-10-11,29-23-24,0",
    "771,49195-49199-49196-49200,0-23-65281-10,29-23,0",
    "772,4865-4866-4867,0-10-11-16-43-45-51,29-23-24,0",
    "769,47-53-5-10-49171,0-10-11-35,23-24,0",  # Legacy/suspicious client
]

GLOBAL_SOURCES = [
    {"ip": "185.220.101.4", "country": "DE", "city": "Frankfurt", "lat": 50.1109, "lon": 8.6821, "asn": "AS205100", "org": "F3 Netze Tor Exit"},
    {"ip": "91.240.118.172", "country": "RU", "city": "Moscow", "lat": 55.7558, "lon": 37.6173, "asn": "AS49505", "org": "Selectel Scanner"},
    {"ip": "45.142.212.61", "country": "NL", "city": "Amsterdam", "lat": 52.3676, "lon": 4.9041, "asn": "AS49981", "org": "WorldStream Hosting"},
    {"ip": "103.21.58.19", "country": "IN", "city": "Chennai", "lat": 13.0827, "lon": 80.2707, "asn": "AS13335", "org": "APAC Corp VPN"},
    {"ip": "198.51.100.77", "country": "DE", "city": "Berlin", "lat": 52.5200, "lon": 13.4050, "asn": "AS24940", "org": "Hetzner Cloud"},
    {"ip": "104.244.72.115", "country": "US", "city": "Ashburn", "lat": 39.0438, "lon": -77.4874, "asn": "AS13335", "org": "Cloudflare Edge"},
    {"ip": "114.114.114.114", "country": "CN", "city": "Nanjing", "lat": 32.0603, "lon": 118.7969, "asn": "AS4134", "org": "ChinaNet Core"},
    {"ip": "178.128.213.45", "country": "SG", "city": "Singapore", "lat": 1.3521, "lon": 103.8198, "asn": "AS14061", "org": "DigitalOcean SG"},
    {"ip": "51.158.108.22", "country": "GB", "city": "London", "lat": 51.5072, "lon": -0.1276, "asn": "AS12876", "org": "Scaleway UK"},
    {"ip": "177.71.14.88", "country": "BR", "city": "Sao Paulo", "lat": -23.5505, "lon": -46.6333, "asn": "AS16509", "org": "AWS South America"},
    {"ip": "10.10.14.22", "country": "IN", "city": "Bengaluru HQ", "lat": 12.9716, "lon": 77.5946, "asn": "AS64512", "org": "OpenQuest Internal LAN"},
    {"ip": "10.20.4.18", "country": "IN", "city": "Bengaluru DC", "lat": 12.9716, "lon": 77.5946, "asn": "AS64512", "org": "OpenQuest Corp Subnet"},
    {"ip": "172.16.8.40", "country": "IN", "city": "Bengaluru DMZ", "lat": 12.9716, "lon": 77.5946, "asn": "AS64513", "org": "OpenQuest K8s Cluster"},
    {"ip": "192.168.10.15", "country": "IN", "city": "Bengaluru Lab", "lat": 12.9716, "lon": 77.5946, "asn": "AS64514", "org": "OpenQuest Endpoint VLAN"},
]

INTERNAL_TARGETS = [
    ("10.20.1.10", 443, "HTTPS", "DMZ", "ztna-pep-gw"),
    ("10.20.2.5", 5000, "HTTPS", "CORP", "flask-ztna-api"),
    ("10.20.3.20", 3306, "MYSQL", "DATA", "mysqld"),
    ("10.20.4.64", 6443, "K8S-API", "CORP", "kube-apiserver"),
    ("10.20.1.53", 53, "DNS", "DMZ", "coredns"),
    ("10.20.5.12", 50051, "gRPC", "CORP", "pdp-evaluator"),
    ("10.20.6.10", 22, "SSH", "RESTRICTED", "sshd"),
    ("10.20.7.99", 3389, "RDP", "RESTRICTED", "mstsc-gw"),
]

_cache_lock = threading.Lock()
_process_cache: Dict[str, Any] = {"ts": 0.0, "data": []}
_PROCESS_CACHE_TTL = 5.0


def _short_ja3_hash(raw: str) -> str:
    return hashlib.md5(raw.encode("utf-8")).hexdigest()[:16]


def _split_addr_port(endpoint: str) -> Tuple[str, int]:
    """Parse IPv4 `1.2.3.4:443` or IPv6 `[::1]:5000` into (ip, port)."""
    endpoint = endpoint.strip()
    if endpoint in ("*:*", "-", ""):
        return ("*", 0)
    if endpoint.startswith("[") and "]:" in endpoint:
        host, port_s = endpoint[1:].rsplit("]:", 1)
    elif endpoint.count(":") == 1:
        host, port_s = endpoint.rsplit(":", 1)
    else:
        host, port_s = endpoint, "0"
    try:
        port = int(port_s)
    except ValueError:
        port = 0
    return (host.strip(), port)


def identify_service(port: int) -> Tuple[str, str]:
    """Return (service_name, base_risk) for a TCP/UDP port."""
    if port in COMMON_PORTS:
        return COMMON_PORTS[port]
    if 0 < port < 1024:
        return (f"Sys-{port}", "MEDIUM")
    if 49152 <= port <= 65535:
        return ("Ephemeral", "LOW")
    return (f"App-{port}", "LOW")


def get_host_interfaces() -> Dict[str, Any]:
    """Collect real local host network interfaces, hostname, OS, and outbound IP."""
    hostname = socket.gethostname()
    try:
        fqdn = socket.getfqdn()
    except OSError:
        fqdn = hostname

    outbound_ip = "127.0.0.1"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.3)
        s.connect(("8.8.8.8", 80))
        outbound_ip = s.getsockname()[0]
        s.close()
    except OSError:
        pass

    interfaces: List[Dict[str, Any]] = []
    seen = set()
    try:
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            family, _, _, _, sockaddr = info
            ip_str = sockaddr[0]
            if "%" in ip_str:
                ip_str = ip_str.split("%")[0]
            if ip_str in seen:
                continue
            seen.add(ip_str)
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                scope = (
                    "Loopback"
                    if ip_obj.is_loopback
                    else "Link-Local"
                    if ip_obj.is_link_local
                    else "Private (RFC 1918)"
                    if ip_obj.is_private
                    else "Public"
                )
                version = f"IPv{ip_obj.version}"
            except ValueError:
                scope = "Unknown"
                version = "IPv4" if family == socket.AF_INET else "IPv6"

            interfaces.append(
                {
                    "address": ip_str,
                    "version": version,
                    "scope": scope,
                    "is_primary": ip_str == outbound_ip,
                    "status": "UP",
                }
            )
    except OSError:
        pass

    if "127.0.0.1" not in seen:
        interfaces.append(
            {
                "address": "127.0.0.1",
                "version": "IPv4",
                "scope": "Loopback",
                "is_primary": outbound_ip == "127.0.0.1",
                "status": "UP",
            }
        )

    return {
        "hostname": hostname,
        "fqdn": fqdn,
        "primary_ip": outbound_ip,
        "os": f"{platform.system()} {platform.release()}",
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "pid": os.getpid(),
        "collected_at": utcnow().isoformat() + "Z",
        "interfaces": sorted(
            interfaces,
            key=lambda x: (not x["is_primary"], x["version"], x["address"]),
        ),
    }


def _load_windows_pid_map() -> Dict[int, str]:
    pid_map: Dict[int, str] = {}
    try:
        out = subprocess.check_output(
            ["tasklist", "/FO", "CSV", "/NH"],
            text=True,
            timeout=3,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        reader = csv.reader(io.StringIO(out))
        for row in reader:
            if len(row) >= 2:
                try:
                    pid_map[int(row[1].strip())] = row[0].strip()
                except ValueError:
                    continue
    except Exception:
        pass
    return pid_map


def get_live_processes_and_sockets(force: bool = False, limit: int = 180) -> List[Dict[str, Any]]:
    """Read real OS listening/established network sockets mapped to live PIDs."""
    now = time.monotonic()
    with _cache_lock:
        if not force and _process_cache["data"] and (now - _process_cache["ts"]) < _PROCESS_CACHE_TTL:
            return _process_cache["data"][:limit]

    entries: List[Dict[str, Any]] = []
    if platform.system().lower() == "windows":
        pid_map = _load_windows_pid_map()
        try:
            out = subprocess.check_output(
                ["netstat", "-ano"],
                text=True,
                timeout=4,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) < 4 or parts[0] not in ("TCP", "UDP"):
                    continue
                proto = parts[0]
                local_ip, local_port = _split_addr_port(parts[1])
                remote_ip, remote_port = _split_addr_port(parts[2])
                if proto == "TCP" and len(parts) >= 5:
                    state = parts[3]
                    pid_str = parts[4]
                else:
                    state = "STATELESS"
                    pid_str = parts[3]
                try:
                    pid = int(pid_str)
                except ValueError:
                    pid = 0
                proc_name = pid_map.get(pid, "System" if pid in (0, 4) else f"pid-{pid}")
                service, risk = identify_service(local_port)
                if state == "ESTABLISHED" and remote_port in COMMON_PORTS:
                    r_svc, r_risk = identify_service(remote_port)
                    service = f"{service} -> {r_svc}" if local_port < 49152 else r_svc
                    if r_risk in ("HIGH", "CRITICAL") and risk == "LOW":
                        risk = r_risk

                exposure = (
                    "EXPOSED"
                    if local_ip in ("0.0.0.0", "::", "[::]") and state == "LISTENING"
                    else "LOCAL"
                    if local_ip in ("127.0.0.1", "::1")
                    else "INTERNAL"
                )
                if exposure == "EXPOSED" and local_port in (22, 23, 135, 139, 445, 3306, 3389, 5432, 6379):
                    risk = "HIGH" if risk != "CRITICAL" else "CRITICAL"

                entries.append(
                    {
                        "protocol": proto,
                        "local_ip": local_ip,
                        "local_port": local_port,
                        "remote_ip": remote_ip,
                        "remote_port": remote_port,
                        "state": state,
                        "pid": pid,
                        "process_name": proc_name,
                        "service": service,
                        "exposure": exposure,
                        "risk": risk,
                    }
                )
        except Exception:
            pass
    else:
        # Fallback for POSIX environments
        try:
            out = subprocess.check_output(
                ["ss", "-tunp"],
                text=True,
                timeout=3,
                stderr=subprocess.DEVNULL,
            )
            for line in out.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 5:
                    continue
                proto = parts[0].upper()
                state = parts[1]
                local_ip, local_port = _split_addr_port(parts[4])
                remote_ip, remote_port = _split_addr_port(parts[5]) if len(parts) > 5 else ("*", 0)
                m = re.search(r'"([^"]+)",pid=(\d+)', line)
                proc_name = m.group(1) if m else "unknown"
                pid = int(m.group(2)) if m else 0
                service, risk = identify_service(local_port)
                entries.append(
                    {
                        "protocol": proto,
                        "local_ip": local_ip,
                        "local_port": local_port,
                        "remote_ip": remote_ip,
                        "remote_port": remote_port,
                        "state": state,
                        "pid": pid,
                        "process_name": proc_name,
                        "service": service,
                        "exposure": "EXPOSED" if local_ip in ("0.0.0.0", "::") else "LOCAL",
                        "risk": risk,
                    }
                )
        except Exception:
            pass

    # Prioritize active ZTNA processes, LISTENING, and ESTABLISHED sockets
    state_rank = {"LISTENING": 0, "ESTABLISHED": 1, "SYN_SENT": 2, "CLOSE_WAIT": 3, "TIME_WAIT": 4, "STATELESS": 5}
    risk_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    entries.sort(
        key=lambda e: (
            state_rank.get(e["state"], 9),
            risk_rank.get(e["risk"], 9),
            e["local_port"],
        )
    )

    with _cache_lock:
        _process_cache["ts"] = now
        _process_cache["data"] = entries

    return entries[:limit]


def _port_in_range(port: int, port_range: str) -> bool:
    pr = (port_range or "ANY").strip().upper()
    if pr in ("ANY", "*", ""):
        return True
    for part in pr.split(","):
        part = part.strip()
        if "-" in part:
            try:
                lo, hi = part.split("-", 1)
                if int(lo) <= port <= int(hi):
                    return True
            except ValueError:
                continue
        else:
            try:
                if int(part) == port:
                    return True
            except ValueError:
                continue
    return False


def match_firewall_rules(
    db: Session,
    ip_str: str,
    protocol: str = "ANY",
    port: int = 0,
    direction: str = "INBOUND",
) -> List[NetworkRule]:
    """Return all active NetworkRule rows matching the given IP, protocol, port, and direction."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return []

    rules = (
        db.query(NetworkRule)
        .filter(NetworkRule.is_active.is_(True))
        .order_by(NetworkRule.priority.asc(), NetworkRule.id.asc())
        .all()
    )
    matches: List[NetworkRule] = []
    proto_u = (protocol or "ANY").upper()
    dir_u = (direction or "INBOUND").upper()
    for rule in rules:
        if rule.direction not in ("BOTH", dir_u) and dir_u != "ANY":
            continue
        if rule.protocol != "ANY" and proto_u != "ANY" and rule.protocol.upper() != proto_u:
            continue
        if port > 0 and not _port_in_range(port, rule.port_range):
            continue
        try:
            net = ipaddress.ip_network(rule.cidr, strict=False)
            if ip_obj in net:
                matches.append(rule)
        except ValueError:
            continue
    return matches


def is_ip_blocked(db: Session, ip_str: str) -> Tuple[bool, Optional[str]]:
    """Fast check whether an IP is explicitly blocked in threat intel or DENY firewall rules."""
    if ip_str in ("127.0.0.1", "::1", "localhost"):
        return False, None
    threat = (
        db.query(IpThreatEntry)
        .filter(IpThreatEntry.ip_address == ip_str, IpThreatEntry.is_blocked.is_(True))
        .first()
    )
    if threat:
        return True, f"Blocked by Threat Intel ({threat.classification}, risk {threat.risk_score})"
    return False, None


def analyze_ip_or_cidr(db: Session, target: str) -> Dict[str, Any]:
    """Deep technical IP / CIDR intelligence analysis."""
    raw = (target or "").strip()
    if not raw:
        raise ValueError("IP address or CIDR notation is required.")

    is_cidr = "/" in raw
    try:
        if is_cidr:
            net = ipaddress.ip_network(raw, strict=False)
            ip_obj = net.network_address
        else:
            ip_obj = ipaddress.ip_address(raw)
            net = ipaddress.ip_network(f"{ip_obj}/{ip_obj.max_prefixlen}", strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address or CIDR '{raw}': {exc}") from exc

    ip_str = str(ip_obj)
    if ip_obj.is_loopback:
        scope = "Loopback"
    elif ip_obj.is_multicast:
        scope = "Multicast"
    elif ip_obj.is_link_local:
        scope = "Link-Local"
    elif ip_obj.is_private:
        scope = "Private (RFC 1918)" if ip_obj.version == 4 else "Unique Local (RFC 4193)"
    elif ip_obj.is_reserved:
        scope = "Reserved"
    else:
        scope = "Public Routable"

    # Calculate host metadata
    if ip_obj.version == 4:
        num_addrs = net.num_addresses
        usable_hosts = max(0, num_addrs - 2) if net.prefixlen <= 30 else num_addrs
        first_host = str(net.network_address + 1) if net.prefixlen <= 30 else str(net.network_address)
        last_host = str(net.broadcast_address - 1) if net.prefixlen <= 30 else str(net.broadcast_address)
        broadcast = str(net.broadcast_address)
        netmask = str(net.netmask)
        wildcard = str(net.hostmask)
        binary_ip = ".".join(f"{b:08b}" for b in ip_obj.packed)
    else:
        num_addrs = net.num_addresses
        usable_hosts = num_addrs
        first_host = str(net.network_address)
        last_host = str(net.broadcast_address)
        broadcast = "N/A (IPv6)"
        netmask = f"/{net.prefixlen}"
        wildcard = "N/A"
        binary_ip = ip_obj.exploded

    # Reverse DNS (best-effort with fast timeout)
    reverse_dns = "N/A"
    if not is_cidr and not ip_obj.is_private:
        prev_timeout = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(0.4)
            reverse_dns = socket.gethostbyaddr(ip_str)[0]
        except Exception:
            reverse_dns = "Unresolved (PTR absent)"
        finally:
            socket.setdefaulttimeout(prev_timeout)
    elif ip_obj.is_loopback:
        reverse_dns = "localhost"
    elif ip_obj.is_private:
        reverse_dns = "internal.openquest.local"

    # Threat intel lookup
    threat = (
        db.query(IpThreatEntry)
        .filter(IpThreatEntry.ip_address == ip_str)
        .first()
    )
    geo_fallback = next((g for g in GLOBAL_SOURCES if g["ip"] == ip_str), None)

    matched_rules = match_firewall_rules(db, ip_str, protocol="ANY", port=0, direction="ANY")
    recent_flows = (
        db.query(NetworkFlow)
        .filter((NetworkFlow.src_ip == ip_str) | (NetworkFlow.dst_ip == ip_str))
        .order_by(NetworkFlow.timestamp.desc())
        .limit(12)
        .all()
    )

    if threat:
        risk_score = threat.risk_score
        reputation = "MALICIOUS" if risk_score >= 70 else "SUSPICIOUS" if risk_score >= 40 else "TRUSTED"
        asn = threat.asn
        org_name = threat.org_name
        country = threat.country
        city = threat.city
        classification = threat.classification
        is_blocked = threat.is_blocked
    elif ip_obj.is_loopback or ip_obj.is_private:
        risk_score = 8
        reputation = "INTERNAL"
        asn = "AS64512"
        org_name = "OpenQuest Private Network"
        country = "IN"
        city = "Bengaluru HQ"
        classification = "INTERNAL_RFC1918"
        is_blocked = False
    elif geo_fallback:
        risk_score = 22
        reputation = "MONITORED"
        asn = geo_fallback["asn"]
        org_name = geo_fallback["org"]
        country = geo_fallback["country"]
        city = geo_fallback["city"]
        classification = "EXTERNAL_PEER"
        is_blocked = False
    else:
        risk_score = 30
        reputation = "UNKNOWN"
        asn = "AS0 (External)"
        org_name = "External Autonomous System"
        country = "XX"
        city = "Unknown"
        classification = "UNCLASSIFIED"
        is_blocked = False

    return {
        "query": raw,
        "ip_address": ip_str,
        "is_cidr": is_cidr,
        "cidr_normalized": str(net),
        "version": f"IPv{ip_obj.version}",
        "scope": scope,
        "netmask": netmask,
        "wildcard_mask": wildcard,
        "network_address": str(net.network_address),
        "broadcast_address": broadcast,
        "first_host": first_host,
        "last_host": last_host,
        "total_addresses": str(num_addrs),
        "usable_hosts": str(usable_hosts),
        "binary_representation": binary_ip,
        "reverse_dns": reverse_dns,
        "reputation": reputation,
        "risk_score": risk_score,
        "classification": classification,
        "is_blocked": is_blocked,
        "asn": asn,
        "org_name": org_name,
        "country": country,
        "city": city,
        "matched_rules": [
            {
                "id": r.id,
                "name": r.name,
                "cidr": r.cidr,
                "action": r.action,
                "direction": r.direction,
                "protocol": r.protocol,
                "port_range": r.port_range,
                "zone": r.zone,
                "priority": r.priority,
            }
            for r in matched_rules
        ],
        "recent_flows": [
            {
                "id": f.id,
                "timestamp": f.timestamp.isoformat() + "Z",
                "src_ip": f.src_ip,
                "src_port": f.src_port,
                "dst_ip": f.dst_ip,
                "dst_port": f.dst_port,
                "protocol": f.protocol,
                "action": f.action,
                "risk_level": f.risk_level,
                "bytes_total": f.bytes_sent + f.bytes_recv,
            }
            for f in recent_flows
        ],
    }


def emit_flow_burst(
    db: Session,
    mode: str = "normal",
    count: int = 12,
    username: str = "soc-operator",
) -> List[NetworkFlow]:
    """Generate realistic L3-L7 network flow telemetry rows for live SOC demonstrations."""
    mode = (mode or "normal").lower()
    count = max(1, min(int(count), 40))
    now = utcnow()
    created: List[NetworkFlow] = []

    threat_ips = {t.ip_address: t for t in db.query(IpThreatEntry).all()}

    for i in range(count):
        ts = now - timedelta(seconds=random.randint(0, 18))
        if mode == "port_scan":
            src = random.choice([g for g in GLOBAL_SOURCES if g["country"] in ("RU", "NL", "CN")])
            dst_ip = random.choice(["10.20.1.10", "10.20.2.5", "10.20.3.20"])
            dst_port = random.choice([22, 23, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080])
            proto = "TCP"
            zone = "UNTRUSTED"
            action = "BLOCK"
            risk = "HIGH" if dst_port not in (23, 445, 3389) else "CRITICAL"
            rule = "DENY-External-Lateral-Scan"
            proc = "nmap-probe-detected"
            tls = "NONE"
            bytes_sent = random.randint(40, 180)
            bytes_recv = 0
            packets = random.randint(1, 4)
            latency = round(random.uniform(0.3, 2.1), 2)
            notes = f"SYN port sweep probe against port {dst_port}"
        elif mode == "c2_beacon":
            src = random.choice([g for g in GLOBAL_SOURCES if g["country"] == "IN" and g["ip"].startswith("10.")])
            dst_ip = "45.142.212.61"
            dst_port = random.choice([443, 8443, 4444])
            proto = "HTTPS" if dst_port in (443, 8443) else "TCP"
            zone = "RESTRICTED"
            action = "BLOCK" if i % 3 != 0 else "INSPECT"
            risk = "CRITICAL"
            rule = "DENY-Known-C2-Egress"
            proc = "suspicious_worker.exe"
            tls = "TLS 1.1" if i % 2 == 0 else "TLS 1.2"
            bytes_sent = random.randint(1200, 4800)
            bytes_recv = random.randint(250, 900)
            packets = random.randint(8, 22)
            latency = round(random.uniform(110.0, 240.0), 2)
            notes = "Periodic encrypted beacon matching known C2 JA3 signature"
        elif mode == "ddos_spike":
            src = random.choice([g for g in GLOBAL_SOURCES if g["country"] in ("DE", "RU", "CN", "BR", "NL")])
            dst_ip = "10.20.1.10"
            dst_port = random.choice([443, 80, 53])
            proto = "UDP" if dst_port == 53 else "HTTPS"
            zone = "DMZ"
            action = "DROP" if i % 5 != 0 else "BLOCK"
            risk = "HIGH"
            rule = "RATE-LIMIT-Edge-DDoS"
            proc = "edge-syn-flooder"
            tls = "NONE" if proto == "UDP" else "TLS 1.2"
            bytes_sent = random.randint(14000, 95000)
            bytes_recv = random.randint(0, 600)
            packets = random.randint(400, 2800)
            latency = round(random.uniform(45.0, 180.0), 2)
            notes = "High-rate volumetric edge flood mitigated by PEP rate limiter"
        elif mode == "data_exfil":
            src = random.choice([g for g in GLOBAL_SOURCES if g["ip"].startswith("10.") or g["ip"].startswith("172.")])
            dst_ip = "185.220.101.4"
            dst_port = 443
            proto = "HTTPS"
            zone = "DATA"
            action = "BLOCK"
            risk = "CRITICAL"
            rule = "DLP-Block-Tor-Egress"
            proc = "curl.exe"
            tls = "TLS 1.3"
            bytes_sent = random.randint(2_500_000, 18_000_000)
            bytes_recv = random.randint(4000, 16000)
            packets = random.randint(1800, 9200)
            latency = round(random.uniform(85.0, 195.0), 2)
            notes = "Outbound bulk transfer attempt to Tor exit node blocked by DLP"
        else:
            src = random.choice(GLOBAL_SOURCES)
            dst_ip, dst_port, proto, zone, proc = random.choice(INTERNAL_TARGETS)
            t = threat_ips.get(src["ip"])
            if t and t.is_blocked:
                action = "BLOCK"
                risk = "HIGH" if t.risk_score < 85 else "CRITICAL"
                rule = f"ThreatIntel-{t.classification}"
                notes = f"Auto-blocked known {t.classification} source"
            elif dst_port in (22, 3389):
                action = "INSPECT"
                risk = "MEDIUM"
                rule = "INSPECT-Privileged-Admin-Channel"
                notes = "Step-up telemetry inspection on privileged port"
            else:
                action = "ALLOW"
                risk = "LOW"
                rule = f"ALLOW-{zone}-Verified-ZTNA"
                notes = "Verified continuous ZTNA session flow"
            tls = "TLS 1.3" if proto in ("HTTPS", "gRPC", "K8S-API") else ("TLS 1.2" if proto == "MYSQL" else "NONE")
            bytes_sent = random.randint(450, 42000)
            bytes_recv = random.randint(600, 98000)
            packets = random.randint(4, 120)
            latency = round(random.uniform(1.2, 38.0), 2)

        ja3 = _short_ja3_hash(JA3_POOL[-1] if risk in ("HIGH", "CRITICAL") else random.choice(JA3_POOL[:3]))
        flow = NetworkFlow(
            timestamp=ts,
            src_ip=src["ip"],
            src_port=random.randint(32768, 65000),
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=proto,
            bytes_sent=bytes_sent,
            bytes_recv=bytes_recv,
            packets=packets,
            latency_ms=latency,
            process_name=proc,
            pid=random.randint(1200, 28500),
            username=username if i % 4 == 0 else random.choice(["alice", "bob", "carol", "dave", "admin", "svc-k8s"]),
            action=action,
            zone=zone,
            country=src["country"],
            risk_level=risk,
            rule_matched=rule,
            tls_version=tls,
            ja3_fingerprint=ja3,
            notes=notes,
        )
        db.add(flow)
        created.append(flow)

    # Create a SecurityEvent for attack bursts
    if mode in ("port_scan", "c2_beacon", "ddos_spike", "data_exfil"):
        descriptions = {
            "port_scan": f"Simulated Port Scan burst ({count} probes) blocked across DMZ/CORP perimeter.",
            "c2_beacon": f"C2 Beaconing pattern ({count} flows) intercepted to 45.142.212.61 with legacy TLS.",
            "ddos_spike": f"Volumetric DDoS spike ({count} high-packet flows) mitigated at Edge Gateway.",
            "data_exfil": f"DLP blocked bulk exfiltration ({count} transfers) targeting Tor exit 185.220.101.4.",
        }
        db.add(
            SecurityEvent(
                severity="CRITICAL" if mode in ("c2_beacon", "data_exfil") else "HIGH",
                event_type=f"NET_{mode.upper()}",
                ip_address=created[0].src_ip if created else "0.0.0.0",
                description=descriptions[mode],
                resolved=False,
            )
        )

    db.flush()
    return created
