"""Unit tests for payment validation logic, error handling, and security headers."""

from app.main import create_app


def test_health_endpoint_and_security_headers():
    client = create_app().test_client()
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "ok"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in resp.headers["Content-Security-Policy"]


def test_validate_transaction_standard_tier():
    client = create_app().test_client()
    resp = client.post(
        "/api/v1/validate-transaction",
        json={"merchant_id": "MRC-1001", "amount": 250.5, "currency": "usd"},
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["valid"] is True
    assert body["currency"] == "USD"
    assert body["risk_tier"] == "standard"


def test_validate_transaction_high_risk_tier():
    client = create_app().test_client()
    resp = client.post(
        "/api/v1/validate-transaction",
        json={"merchant_id": "MRC-9001", "amount": 15000, "currency": "EGP"},
    )
    assert resp.status_code == 200
    assert resp.get_json()["risk_tier"] == "high"


def test_validate_transaction_rejects_invalid_inputs():
    client = create_app().test_client()
    assert client.post("/api/v1/validate-transaction", json={"merchant_id": "M1", "amount": -5, "currency": "USD"}).status_code == 400
    assert client.post("/api/v1/validate-transaction", json={"merchant_id": "M1", "amount": 100, "currency": "XYZ"}).status_code == 400
    assert client.post("/api/v1/validate-transaction", json={"merchant_id": "", "amount": 100, "currency": "USD"}).status_code == 400
    assert client.post("/api/v1/validate-transaction", data="not-json", content_type="text/plain").status_code == 400
