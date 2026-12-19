"""Attack Simulation & Evaluation REST API routes."""

from flask import Blueprint, jsonify, request

from backend.pep.middleware import ztna_protect
from backend.simulation.harness import AttackSimulationHarness

simulation_bp = Blueprint("simulation", __name__, url_prefix="/api/simulation")


@simulation_bp.post("/run")
@ztna_protect(required_permission="admin:manage")
def run_simulation():
    body = request.get_json(silent=True) or {}
    scenarios = body.get("scenarios")
    if scenarios is not None and not isinstance(scenarios, list):
        return jsonify({"error": "'scenarios' must be a list of scenario IDs."}), 400
    report = AttackSimulationHarness.run(scenarios=scenarios)
    return jsonify(report), 200
