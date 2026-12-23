"""Idempotent seed script for roles, permissions, demo users, devices, resources, and policies."""

from backend.auth.service import hash_password
from backend.auth.totp import decrypt_totp_secret, encrypt_totp_secret, generate_totp_secret
from backend.config import Config, DEFAULT_THRESHOLDS, ROLE_POLICIES
from backend.extensions import create_all_tables, db_session, init_engine
from backend.models.identity import (
    Device,
    MfaSecret,
    Permission,
    Role,
    RolePermission,
    User,
    utcnow,
)
from datetime import timedelta
import os
import random

from cryptography.fernet import InvalidToken

from backend.models.network import IpThreatEntry, NetworkFlow, NetworkNode, NetworkRule
from backend.models.policy import Policy, Resource
from backend.network.telemetry import emit_flow_burst

# Deterministic dev-only base32 TOTP seeds (stored encrypted in DB via Fernet).
# Users start with is_enrolled=False so first-time login demonstrates QR enrollment,
# while automated tests can compute valid TOTP codes deterministically if needed.
DEMO_TOTP_SEEDS = {
    "admin": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
    "alice": "KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU",
    "bob": "MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK",
    "carol": "NBSWY3DPEB3W64TMNBSWY3DPEB3W64TM",
    "dave": "OBQXI2LPNZQXI2LPOBQXI2LPNZQXI2LP",
}


# Local demo only. Set DEMO_PASSWORD before hosting this anywhere public.
DEFAULT_DEMO_PASSWORD = "Demo@1234"


def seed_database(
    database_url: str | None = None,
    random_totp: bool = False,
    password: str | None = None,
) -> str:
    """Seed the database. Returns the password set on the demo accounts.

    Re-running also resets the demo accounts' password and clears any lockout, so an
    old database never leaves you unable to sign in.
    """
    password = password or os.getenv("DEMO_PASSWORD") or DEFAULT_DEMO_PASSWORD
    init_engine(database_url or Config.get_database_url())
    create_all_tables()

    with db_session() as db:
        demo_pw_hash = hash_password(password)

        # 1. Permissions
        perm_defs = [
            ("resource:general:read", "Read general company resources"),
            ("resource:directory:read", "View corporate employee directory"),
            ("resource:eng:read", "Read engineering documentation"),
            ("resource:eng:secrets", "Access production engineering credentials"),
            ("resource:hr:read", "Access HR portal and personnel records"),
            ("resource:finance:read", "Read financial forecasts and reports"),
            ("resource:finance:payroll", "Access payroll and tax disbursement ledger"),
            ("admin:manage", "Manage ZTNA policies, users, devices, and audit logs"),
        ]
        perms_by_code = {}
        for code, desc in perm_defs:
            perm = db.query(Permission).filter(Permission.code == code).first()
            if not perm:
                perm = Permission(code=code, description=desc)
                db.add(perm)
                db.flush()
            perms_by_code[code] = perm

        # 2. Roles & Role-Permission mappings
        role_defs = {
            "employee": (
                "Standard corporate employee",
                ["resource:general:read", "resource:directory:read"],
            ),
            "engineer": (
                "Software & infrastructure engineer",
                [
                    "resource:general:read",
                    "resource:directory:read",
                    "resource:eng:read",
                    "resource:eng:secrets",
                ],
            ),
            "hr": (
                "Human Resources specialist",
                ["resource:general:read", "resource:directory:read", "resource:hr:read"],
            ),
            "finance": (
                "Finance & payroll analyst",
                [
                    "resource:general:read",
                    "resource:directory:read",
                    "resource:finance:read",
                    "resource:finance:payroll",
                ],
            ),
            "admin": (
                "Zero Trust security administrator",
                list(perms_by_code.keys()),
            ),
            "it_developer": (
                "IT Developer — internal systems & engineering docs",
                [
                    "resource:general:read",
                    "resource:directory:read",
                    "resource:eng:read",
                ],
            ),
            "technical_support": (
                "Technical Support — directory, handbook & diagnostics",
                [
                    "resource:general:read",
                    "resource:directory:read",
                ],
            ),
            "developer": (
                "Developer — application wiki & engineering access",
                [
                    "resource:general:read",
                    "resource:directory:read",
                    "resource:eng:read",
                ],
            ),
            "test": (
                "Test — sandbox QA read-only access",
                [
                    "resource:general:read",
                ],
            ),
        }
        roles_by_name = {}
        for role_name, (desc, perm_codes) in role_defs.items():
            role = db.query(Role).filter(Role.name == role_name).first()
            if not role:
                role = Role(name=role_name, description=desc)
                db.add(role)
                db.flush()
            for p_code in perm_codes:
                p = perms_by_code[p_code]
                exists = (
                    db.query(RolePermission)
                    .filter(
                        RolePermission.role_id == role.id,
                        RolePermission.permission_id == p.id,
                    )
                    .first()
                )
                if not exists:
                    db.add(RolePermission(role_id=role.id, permission_id=p.id))
            roles_by_name[role_name] = role

        # 3. Demo Users + Encrypted MFA Secrets + Trusted Devices
        demo_users = [
            ("admin", "admin@ztna.local", "System Administrator", "admin", "fp-admin-workstation", "Admin SecOps Workstation", "Windows 11 Enterprise"),
            ("alice", "alice@ztna.local", "Alice Employee", "employee", "fp-alice-laptop", "Alice Corporate Laptop", "macOS 15.1"),
            ("bob", "bob@ztna.local", "Bob Finance", "finance", "fp-bob-laptop", "Bob Finance ThinkPad", "Windows 11 Pro"),
            ("carol", "carol@ztna.local", "Carol HR", "hr", "fp-carol-laptop", "Carol HR MacBook", "macOS 15.0"),
            ("dave", "dave@ztna.local", "Dave Engineer", "engineer", "fp-dave-laptop", "Dave Linux DevBox", "Ubuntu 24.04 LTS"),
        ]
        for username, email, full_name, role_name, fp_hash, dev_name, os_info in demo_users:
            user = db.query(User).filter(User.username == username).first()
            if not user:
                user = User(
                    username=username,
                    email=email,
                    full_name=full_name,
                    password_hash=demo_pw_hash,
                    role_id=roles_by_name[role_name].id,
                    status="APPROVED",
                    is_active=True,
                    is_locked=False,
                    failed_attempts=0,
                    normal_hours_start=8,
                    normal_hours_end=20,
                    baseline_ip="127.0.0.1",
                    baseline_country="IN",
                    baseline_lat=12.9716,
                    baseline_lon=77.5946,
                )
                db.add(user)
                db.flush()
            else:
                user.password_hash = demo_pw_hash
                user.full_name = user.full_name or full_name
                user.status = "APPROVED"
                user.is_active = True
                user.is_locked = False
                user.failed_attempts = 0
                user.locked_until = None

            mfa = db.query(MfaSecret).filter(MfaSecret.user_id == user.id).first()
            if mfa:
                try:
                    decrypt_totp_secret(mfa.encrypted_secret)
                except InvalidToken:
                    # The encryption key changed, so this secret is unusable: enrol again.
                    db.delete(mfa)
                    db.flush()
                    mfa = None
            if not mfa:
                # random_totp=True: every install gets its own secret, so two copies of the
                # project never share an authenticator key. Fixed seeds are for tests only.
                raw_seed = generate_totp_secret() if random_totp else DEMO_TOTP_SEEDS[username]
                db.add(
                    MfaSecret(
                        user_id=user.id,
                        encrypted_secret=encrypt_totp_secret(raw_seed),
                        is_enrolled=False,
                        last_used_step=0,
                    )
                )

            dev = (
                db.query(Device)
                .filter(Device.user_id == user.id, Device.fingerprint_hash == fp_hash)
                .first()
            )
            if not dev:
                db.add(
                    Device(
                        user_id=user.id,
                        fingerprint_hash=fp_hash,
                        device_name=dev_name,
                        os_info=os_info,
                        is_trusted=True,
                        is_revoked=False,
                        last_seen_at=utcnow(),
                    )
                )

        # 4. Protected Resources (8 resources across LOW, MEDIUM, HIGH, CRITICAL)
        resource_defs = [
            (
                "Company Handbook",
                "company-handbook",
                "general",
                "resource:general:read",
                "LOW",
                0,
                "Corporate policies, code of conduct, and security hygiene guidelines.",
                "ZTNA Handbook v2.4: All endpoints verify continuous device posture and session trust.",
            ),
            (
                "Internal Engineering Wiki",
                "engineering-wiki",
                "engineering",
                "resource:eng:read",
                "LOW",
                0,
                "Architecture blueprints, CI/CD runbooks, and service topology.",
                "Service Mesh Runbook: mTLS enforced across internal microservices with OPA policy sidecars.",
            ),
            (
                "Corporate Employee Directory",
                "employee-directory",
                "general",
                "resource:directory:read",
                "MEDIUM",
                5,
                "Internal staff contact directory and organizational chart.",
                "Directory Snapshot: 420 active staff across Engineering, Finance, HR, and SecOps.",
            ),
            (
                "HR Leave & Onboarding Portal",
                "hr-leave-portal",
                "hr",
                "resource:hr:read",
                "MEDIUM",
                5,
                "Employee leave balances, onboarding workflows, and appraisal schedules.",
                "HR Queue: 4 pending onboarding clearances; PII masking enabled for non-HR exports.",
            ),
            (
                "Quarterly Revenue Forecast",
                "q4-revenue-forecast",
                "finance",
                "resource:finance:read",
                "HIGH",
                10,
                "Confidential Q4 ARR projections, operating margins, and board slides.",
                "CONFIDENTIAL [Finance]: Projected Q4 ARR $18.4M (+22% YoY), Gross Margin 78.5%.",
            ),
            (
                "Production Kubernetes Vault",
                "prod-k8s-credentials",
                "engineering",
                "resource:eng:secrets",
                "HIGH",
                10,
                "Ephemeral cluster kubeconfig and production namespace deployment tokens.",
                "K8s Ephemeral Token Lease: cluster=prod-ap-south-1, ttl=15m, audit=strict.",
            ),
            (
                "Executive Payroll & Tax Ledger",
                "payroll-ledger",
                "finance",
                "resource:finance:payroll",
                "CRITICAL",
                15,
                "Direct deposit routing, executive compensation, and statutory tax filings.",
                "RESTRICTED [CRITICAL]: Payroll Batch #2026-12 verified; dual-control audit active.",
            ),
            (
                "ZTNA Root Policy & Key Vault",
                "ztna-policy-vault",
                "admin",
                "admin:manage",
                "CRITICAL",
                15,
                "Master trust thresholds, MFA Fernet key metadata, and enforcement rules.",
                "SECOPS ROOT VAULT: Continuous authentication interval=15s, PEP enforcement=STRICT.",
            ),
        ]
        for name, slug, cat, perm, sens, offset, desc, preview in resource_defs:
            res = db.query(Resource).filter(Resource.slug == slug).first()
            if not res:
                db.add(
                    Resource(
                        name=name,
                        slug=slug,
                        category=cat,
                        required_permission=perm,
                        sensitivity_level=sens,
                        min_trust_offset=offset,
                        description=desc,
                        content_preview=preview,
                        is_active=True,
                    )
                )

        # 5. Policies + Adaptive Threshold Config
        policy_defs = [
            (
                "__trust_thresholds__",
                "Global adaptive trust decision thresholds (admin-configurable)",
                "ALLOW",
                0,
                DEFAULT_THRESHOLDS,
            ),
            (
                "__role_policies__",
                "Per-role trust score thresholds and automatic stop limits",
                "ALLOW",
                1,
                ROLE_POLICIES,
            ),
            (
                "finance-business-hours",
                "Finance resources only for finance/admin roles, trust >= 70, business hours (08:00-20:00)",
                "ALLOW",
                10,
                {
                    "categories": ["finance"],
                    "allowed_roles": ["finance", "admin"],
                    "min_trust": 70,
                    "allowed_hours": [8, 20],
                    "require_registered_device": False,
                },
            ),
            (
                "critical-registered-device",
                "Critical sensitivity resources require registered trusted device and trust >= 85",
                "ALLOW",
                20,
                {
                    "sensitivities": ["CRITICAL"],
                    "min_trust": 85,
                    "require_registered_device": True,
                },
            ),
            (
                "admin-strict-ztna",
                "Admin resources restricted to admin role with registered device and trust >= 85",
                "ALLOW",
                15,
                {
                    "categories": ["admin"],
                    "allowed_roles": ["admin"],
                    "min_trust": 85,
                    "require_registered_device": True,
                },
            ),
            (
                "hr-confidential-access",
                "HR portal restricted to HR and Admin roles with minimum trust 75",
                "ALLOW",
                30,
                {
                    "categories": ["hr"],
                    "allowed_roles": ["hr", "admin"],
                    "min_trust": 75,
                },
            ),
        ]
        for name, desc, effect, priority, rules in policy_defs:
            pol = db.query(Policy).filter(Policy.name == name).first()
            if not pol:
                db.add(
                    Policy(
                        name=name,
                        description=desc,
                        effect=effect,
                        priority=priority,
                        rules_json=rules,
                        is_active=True,
                    )
                )

        # 6. Network Firewall & Micro-Segmentation CIDR Rules
        rule_defs = [
            ("ALLOW-Corp-HTTPS-Gateway", "10.0.0.0/8", "INBOUND", "HTTPS", "443,8443", "ALLOW", "CORP", 10, 14820, "Permit verified RFC 1918 corporate mesh to TLS gateway"),
            ("ALLOW-DMZ-CoreDNS", "10.20.0.0/16", "OUTBOUND", "DNS", "53", "ALLOW", "DMZ", 15, 9310, "Internal DNS resolution inside private cluster"),
            ("ALLOW-PDP-gRPC-ControlPlane", "10.20.0.0/16", "INBOUND", "gRPC", "50051-50052", "ALLOW", "CORP", 20, 6241, "mTLS gRPC policy evaluation between PEP and PDP"),
            ("ALLOW-K8s-Control-API", "172.16.0.0/12", "INBOUND", "K8S-API", "6443", "INSPECT", "CORP", 25, 2814, "Kubernetes API restricted with deep TLS inspection"),
            ("INSPECT-Privileged-SSH-RDP", "0.0.0.0/0", "INBOUND", "TCP", "22,3389", "INSPECT", "RESTRICTED", 30, 892, "Force step-up MFA and packet audit on privileged ports"),
            ("DENY-Tor-Exit-Subnet", "185.220.101.0/24", "BOTH", "ANY", "ANY", "DENY", "UNTRUSTED", 40, 1347, "Block known Tor exit node egress and ingress"),
            ("DENY-Scanner-Botnet-Block", "91.240.118.0/24", "INBOUND", "ANY", "ANY", "DENY", "UNTRUSTED", 45, 2104, "Drop hostile automated port scanners and brute-forcers"),
            ("DENY-Known-C2-Egress", "45.142.212.0/24", "OUTBOUND", "ANY", "ANY", "QUARANTINE", "RESTRICTED", 50, 418, "Quarantine endpoints attempting outbound C2 beaconing"),
            ("DENY-External-DB-Exposure", "0.0.0.0/0", "INBOUND", "TCP", "3306,5432,6379,27017", "DENY", "DATA", 55, 763, "Strict zero-trust isolation: no direct external DB access"),
            ("ALLOW-Loopback-LocalDev", "127.0.0.0/8", "BOTH", "ANY", "ANY", "ALLOW", "TRUSTED", 5, 22410, "Local loopback control plane traffic"),
        ]
        for name, cidr, direction, proto, ports, action, zone, prio, hits, desc in rule_defs:
            if not db.query(NetworkRule).filter(NetworkRule.name == name).first():
                db.add(
                    NetworkRule(
                        name=name,
                        cidr=cidr,
                        direction=direction,
                        protocol=proto,
                        port_range=ports,
                        action=action,
                        zone=zone,
                        priority=prio,
                        hit_count=hits,
                        is_active=True,
                        description=desc,
                    )
                )

        # 7. IP Threat Intelligence Watchlist
        threat_defs = [
            ("185.220.101.4", "TOR_EXIT", "AS205100", "F3 Netze e.V.", "DE", "Frankfurt", 50.1109, 8.6821, 94, True, "TorProject-Feed", 412, "Active Tor exit node observed probing /api/auth/login"),
            ("91.240.118.172", "SCANNER", "AS49505", "Selectel Ltd", "RU", "Moscow", 55.7558, 37.6173, 91, True, "AbuseIPDB", 889, "Automated SYN scanner targeting SSH/SMB/RDP"),
            ("45.142.212.61", "C2_NODE", "AS49981", "WorldStream B.V.", "NL", "Amsterdam", 52.3676, 4.9041, 97, True, "ZTNA-ThreatFeed", 156, "Known Command & Control callback server (legacy TLS JA3)"),
            ("198.51.100.77", "BRUTE_FORCE", "AS24940", "Hetzner Online GmbH", "DE", "Berlin", 52.5200, 13.4050, 79, False, "SOC-Internal", 94, "High-velocity impossible travel simulation origin"),
            ("114.114.114.114", "BOTNET", "AS4134", "ChinaNet Core", "CN", "Nanjing", 32.0603, 118.7969, 82, True, "Spamhaus-DROP", 308, "Volumetric UDP amplification source"),
            ("177.71.14.88", "PROXY", "AS16509", "Amazon AWS SA", "BR", "Sao Paulo", -23.5505, -46.6333, 64, False, "IPQualityScore", 47, "Residential proxy pool relay detected"),
            ("51.158.108.22", "PROXY", "AS12876", "Scaleway UK", "GB", "London", 51.5072, -0.1276, 52, False, "ZTNA-Intel", 33, "Anonymizing VPN exit monitored by PEP"),
            ("178.128.213.45", "SCANNER", "AS14061", "DigitalOcean SG", "SG", "Singapore", 1.3521, 103.8198, 68, False, "SOC-Internal", 61, "Periodic HTTP/API enumeration probe"),
            ("103.21.58.19", "KNOWN_SAFE", "AS13335", "APAC Corp VPN", "IN", "Chennai", 13.0827, 80.2707, 18, False, "Corp-Allowlist", 1120, "Regional branch office VPN egress"),
            ("104.244.72.115", "KNOWN_SAFE", "AS13335", "Cloudflare Edge", "US", "Ashburn", 39.0438, -77.4874, 12, False, "ZTNA-Verified", 3420, "Trusted Anycast edge PoP"),
            ("10.10.14.22", "KNOWN_SAFE", "AS64512", "OpenQuest HQ LAN", "IN", "Bengaluru", 12.9716, 77.5946, 5, False, "Internal-RFC1918", 8920, "Verified corporate workstation subnet"),
            ("10.20.4.18", "KNOWN_SAFE", "AS64512", "OpenQuest DC Core", "IN", "Bengaluru", 12.9716, 77.5946, 4, False, "Internal-RFC1918", 12450, "Verified internal application cluster node"),
        ]
        for ip, cls, asn, org, country, city, lat, lon, risk, blocked, src, hits, notes in threat_defs:
            if not db.query(IpThreatEntry).filter(IpThreatEntry.ip_address == ip).first():
                db.add(
                    IpThreatEntry(
                        ip_address=ip,
                        classification=cls,
                        asn=asn,
                        org_name=org,
                        country=country,
                        city=city,
                        lat=lat,
                        lon=lon,
                        risk_score=risk,
                        is_blocked=blocked,
                        source=src,
                        hit_count=hits,
                        notes=notes,
                    )
                )

        # 8. Zero Trust Micro-Segmentation Topology Nodes
        node_defs = [
            ("endpoint-mesh", "endpoints.corp.local", "10.10.0.0/16", "10.10.0.0/16", "TRUSTED", "ENDPOINT", "HEALTHY", 22.4, 48.2, 14.2, 148, [443], "Managed employee laptops & mobile posture agents"),
            ("edge-gw", "edge-gw-blr-01", "10.20.1.10", "10.20.1.0/24", "DMZ", "GATEWAY", "HEALTHY", 34.8, 56.1, 1.8, 412, [443, 80, 53], "Zero Trust Edge Ingress Gateway with DDoS rate limiter"),
            ("pep-proxy", "pep-proxy-01", "10.20.1.25", "10.20.1.0/24", "DMZ", "PEP", "HEALTHY", 41.2, 62.5, 1.5, 386, [443, 5000, 4317], "Policy Enforcement Point (@ztna_protect) & mTLS terminator"),
            ("pdp-engine", "pdp-eval-01", "10.20.5.12", "10.20.5.0/24", "CORP", "PDP", "HEALTHY", 19.6, 44.0, 1.2, 94, [50051, 50052], "OPA-compatible Policy Decision Point (RBAC + JSON policies)"),
            ("trust-engine", "trust-score-01", "10.20.5.18", "10.20.5.0/24", "CORP", "PDP", "HEALTHY", 28.9, 51.3, 0.9, 88, [50052], "Dynamic Trust Engine (Haversine geo-velocity & behavioral score)"),
            ("iam-core", "iam-totp-01", "10.20.2.30", "10.20.2.0/24", "CORP", "IDENTITY", "HEALTHY", 16.4, 39.8, 2.1, 64, [8443], "bcrypt + Fernet-encrypted RFC 6238 TOTP Identity Core"),
            ("app-cluster", "corp-apps-k8s", "10.20.4.18", "10.20.4.0/24", "CORP", "WORKLOAD", "HEALTHY", 47.5, 68.2, 3.4, 215, [443, 8080], "Protected Finance, HR, and Engineering web services"),
            ("k8s-vault", "prod-k8s-vault", "10.20.4.64", "10.20.4.0/24", "RESTRICTED", "WORKLOAD", "DEGRADED", 63.2, 74.6, 5.8, 41, [6443, 8200], "High-sensitivity production Kubernetes secrets vault"),
            ("db-primary", "ztna-db-01", "10.20.3.20", "10.20.3.0/24", "DATA", "DATABASE", "HEALTHY", 31.7, 71.0, 1.6, 72, [3306], "Isolated primary database tier (no external ingress)"),
            ("siem-collector", "siem-otlp-01", "10.20.8.50", "10.20.8.0/24", "CORP", "SIEM", "HEALTHY", 38.0, 64.9, 3.7, 130, [4317, 6514, 9200], "Centralized sanitized audit & L3-L7 flow telemetry collector"),
        ]
        for nid, host, ip, subnet, zone, ntype, status, cpu, mem, lat, conns, ports, desc in node_defs:
            if not db.query(NetworkNode).filter(NetworkNode.node_id == nid).first():
                db.add(
                    NetworkNode(
                        node_id=nid,
                        hostname=host,
                        ip_address=ip,
                        subnet=subnet,
                        zone=zone,
                        node_type=ntype,
                        status=status,
                        cpu_pct=cpu,
                        mem_pct=mem,
                        latency_ms=lat,
                        active_conns=conns,
                        open_ports_json=ports,
                        description=desc,
                    )
                )

        # 9. Initial Historical Network Flows (only if empty)
        if db.query(NetworkFlow).count() == 0:
            db.flush()
            now = utcnow()
            created_flows = emit_flow_burst(db, mode="normal", count=38, username="system")
            created_flows += emit_flow_burst(db, mode="port_scan", count=10, username="scanner")
            created_flows += emit_flow_burst(db, mode="c2_beacon", count=6, username="dave")
            created_flows += emit_flow_burst(db, mode="normal", count=26, username="admin")
            # Spread timestamps across the last 18 minutes for a rich trend chart
            total = len(created_flows)
            for idx, fl in enumerate(created_flows):
                mins_ago = int(((total - idx) / max(1, total)) * 18)
                fl.timestamp = now - timedelta(minutes=mins_ago, seconds=random.randint(0, 55))

    return password


if __name__ == "__main__":
    demo_password = seed_database(random_totp=True)
    print("Database seeded successfully.")
    print(f"Demo accounts (password: {demo_password}):")
    print("  - admin    (role: admin)")
    print("  - alice    (role: employee)")
    print("  - bob      (role: finance)")
    print("  - carol    (role: hr)")
    print("  - dave     (role: engineer)")
