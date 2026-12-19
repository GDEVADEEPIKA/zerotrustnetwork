"""Flask Application Factory for the ZTNA Framework."""

import os
from flask import Flask, g, jsonify, request
from flask_cors import CORS

from backend.config import Config
from backend.extensions import create_all_tables, db_session, init_engine
from backend.models.network import NetworkFlow
from backend.routes.admin_routes import admin_bp
from backend.routes.audit_routes import audit_bp
from backend.routes.auth_routes import auth_bp
from backend.routes.network_routes import network_bp
from backend.routes.resource_routes import resource_bp
from backend.routes.session_routes import session_bp
from backend.routes.simulation_routes import simulation_bp
from backend.utils.security_headers import register_security_headers


def create_app(test_config=None) -> Flask:
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False

    if test_config:
        app.config.update(test_config)

    db_url = app.config.get("DATABASE_URL") or Config.get_database_url()
    init_engine(db_url)
    create_all_tables()

    CORS(
        app,
        resources={r"/api/*": {"origins": Config.CORS_ORIGINS}},
        supports_credentials=False,
        allow_headers=[
            "Content-Type",
            "Authorization",
            "X-Device-Fingerprint",
            "X-Simulated-IP",
            "X-Simulated-Country",
            "X-Simulated-Lat",
            "X-Simulated-Lon",
            "X-Simulated-Hour",
        ],
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    )

    register_security_headers(app, https_enabled=Config.HTTPS_ENABLED)

    # Register blueprints (more added across phases)
    app.register_blueprint(auth_bp)
    app.register_blueprint(resource_bp)
    app.register_blueprint(session_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(simulation_bp)
    app.register_blueprint(network_bp)

    @app.after_request
    def record_live_api_flow(response):
        # Capture real ZTNA HTTP requests as live telemetry without slowing tests or polling
        try:
            if (
                not app.config.get("TESTING")
                and request.method != "OPTIONS"
                and request.path.startswith("/api/")
                and not request.path.startswith("/api/network/flows")
                and not request.path.startswith("/api/network/telemetry")
                and not request.path.startswith("/api/network/processes")
                and not request.path.startswith("/api/network/geo-map")
                and request.path != "/api/health"
            ):
                src_ip = request.headers.get("X-Simulated-IP") or request.remote_addr or "127.0.0.1"
                country = request.headers.get("X-Simulated-Country") or "IN"
                user_obj = getattr(g, "current_user", None)
                status = response.status_code
                action = "BLOCK" if status in (401, 403, 429) else "ALLOW"
                risk = "HIGH" if status in (401, 403) else ("MEDIUM" if status >= 400 else "LOW")
                with db_session() as db:
                    db.add(
                        NetworkFlow(
                            src_ip=src_ip[:64],
                            src_port=5173,
                            dst_ip="127.0.0.1",
                            dst_port=int(os.getenv("PORT", "5000")),
                            protocol="HTTPS",
                            bytes_sent=len(request.get_data(cache=True) or b"") + 240,
                            bytes_recv=int(response.content_length or 512),
                            packets=2,
                            latency_ms=3.2,
                            process_name="flask-ztna-api",
                            pid=os.getpid(),
                            username=user_obj.username if user_obj else "anonymous",
                            action=action,
                            zone="CORP",
                            country=country[:8],
                            risk_level=risk,
                            rule_matched=f"PEP-{request.method}-{request.path[:48]}",
                            tls_version="TLS 1.3",
                            ja3_fingerprint="live-api-ztna",
                            notes=f"Live API request {request.method} {request.path} -> HTTP {status}",
                        )
                    )
        except Exception:
            pass
        return response

    @app.get("/api/health")
    def health():
        return jsonify(
            {
                "status": "ok",
                "service": "ztna-framework-backend",
                "db_backend": Config.DB_BACKEND,
                "https_enabled": Config.HTTPS_ENABLED,
            }
        ), 200

    @app.errorhandler(404)
    def not_found(_err):
        return jsonify({"error": "Endpoint not found."}), 404

    @app.errorhandler(405)
    def method_not_allowed(_err):
        return jsonify({"error": "Method not allowed."}), 405

    @app.errorhandler(500)
    def internal_error(_err):
        return jsonify({"error": "Internal server error."}), 500

    return app


if __name__ == "__main__":
    application = create_app()
    port = int(os.getenv("PORT", "5000"))
    application.run(host="127.0.0.1", port=port, debug=(Config.FLASK_ENV == "development"))
