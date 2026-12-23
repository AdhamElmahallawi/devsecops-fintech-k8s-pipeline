"""Cloud-native Payment Validation Microservice with security headers and Vault secret support."""

import os
from pathlib import Path
from flask import Flask, jsonify, request

ALLOWED_CURRENCIES = {"USD", "EUR", "EGP", "GBP", "AED", "SAR"}
VAULT_SECRET_PATH = Path(os.getenv("VAULT_SECRET_PATH", "/vault/secrets/app-config"))


def load_runtime_config() -> dict:
    """Read key=value config injected by HashiCorp Vault Agent (falls back safely for local dev)."""
    config = {"environment": os.getenv("APP_ENV", "dev"), "vault_injected": False}
    if VAULT_SECRET_PATH.is_file():
        for line in VAULT_SECRET_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                key, value = line.split("=", 1)
                config[key.strip()] = value.strip()
        config["vault_injected"] = True
    return config


def create_app() -> Flask:
    app = Flask(__name__)

    @app.after_request
    def apply_security_headers(response):
        """Enforce OWASP ZAP-verified defensive HTTP headers on every response."""
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/health")
    def health():
        cfg = load_runtime_config()
        return jsonify({
            "status": "ok",
            "environment": cfg["environment"],
            "vault_injected": cfg["vault_injected"],
        }), 200

    @app.post("/api/v1/validate-transaction")
    def validate_transaction():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"valid": False, "error": "JSON object payload required"}), 400

        amount = payload.get("amount")
        currency = str(payload.get("currency", "")).upper()
        merchant_id = str(payload.get("merchant_id", "")).strip()

        if not isinstance(amount, (int, float)) or isinstance(amount, bool) or amount <= 0:
            return jsonify({"valid": False, "error": "amount must be a positive number"}), 400
        if currency not in ALLOWED_CURRENCIES:
            return jsonify({"valid": False, "error": f"unsupported currency: {currency}"}), 400
        if not merchant_id or len(merchant_id) > 64:
            return jsonify({"valid": False, "error": "merchant_id must be 1-64 characters"}), 400

        risk_tier = "high" if amount >= 10000 else "standard"
        return jsonify({
            "valid": True,
            "merchant_id": merchant_id,
            "amount": round(float(amount), 2),
            "currency": currency,
            "risk_tier": risk_tier,
        }), 200

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "8080")))
