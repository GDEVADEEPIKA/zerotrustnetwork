# Architecture & Pluggable Policy Design

## 1. End-to-End Request Flow

```text
User / Admin
   │
   ▼
Policy Enforcement Point (PEP)  ──▶ backend/pep/middleware.py (@ztna_protect)
   │   • Validates JWT signature, jti, expiration & DB session status
   │   • Extracts context (IP, geo, device fingerprint, hour)
   │
   ├──▶ Authentication Service  ──▶ backend/auth/ (bcrypt, JWT, TOTP + Fernet)
   ├──▶ Continuous Session Mgr  ──▶ backend/session_manager/manager.py
   │       • 15s heartbeat loop + per-request hijack/misuse detection
   ├──▶ Trust Engine            ──▶ backend/trust_engine/calculator.py
   │       • Computes 0-100 score + per-factor breakdown from config weights
   ├──▶ Policy Decision Point   ──▶ backend/pdp/ (RBAC + LocalJsonPolicyEvaluator)
   │       • Evaluates role permissions + JSON policies
   └──▶ Resource Access Ctrl    ──▶ backend/access_controller/controller.py
           • Combines PDP + Trust + Sensitivity offset -> ALLOW / STEP-UP / DENY
   │
   ▼
Centralized Audit Service       ──▶ backend/audit/logger.py (redacts all secrets)
```

---

## 2. Swapping the Python Policy Engine for Open Policy Agent (OPA)

`backend/pdp/engine.py` defines an abstract `PolicyEvaluator` interface:

```python
class PolicyEvaluator(ABC):
    @abstractmethod
    def evaluate(self, subject, resource, action, context, policies) -> PolicyDecision: ...
```

- **Default**: `LocalJsonPolicyEvaluator` evaluates RBAC and structured JSON rules stored in the `policies` table.
- **OPA Adapter**: `OpaPolicyEvaluator` implements the exact same `evaluate()` contract by posting `{ "input": { subject, resource, action, context } }` to an OPA sidecar (`POST /v1/data/ztna/decision`) and failing closed if OPA is unreachable.
- To enable OPA in production, instantiate `PolicyDecisionPoint(evaluator=OpaPolicyEvaluator(opa_url=...))` in `backend/pdp/service.py`.
