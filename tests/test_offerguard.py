from app import create_app
from app.detector import analyze_offer


def test_high_risk_scam_detection():
    text = (
        "Direct selection with no interview! Stipend 1,00,000. "
        "Pay registration fee of Rs 1500 within 24 hours. "
        "Send OTP and bank details to https://bit.ly/fake-offer"
    )
    res = analyze_offer(text, sender_email="hr-amazon@gmail.com", title="Scam Test")
    assert res["risk_score"] >= 60
    assert res["severity"] == "High"
    flag_ids = {f["id"] for f in res["flags"]}
    assert "PAYMENT_DEMAND" in flag_ids
    assert "SENSITIVE_DATA" in flag_ids
    assert "URGENCY_PRESSURE" in flag_ids
    assert "SUSPICIOUS_LINKS" in flag_ids


def test_low_risk_benign_offer():
    text = "Thank you for applying. Please join the technical panel interview on Thursday."
    res = analyze_offer(text, sender_email="hiring@example-corp.com", title="Legit Interview")
    assert res["risk_score"] < 25
    assert res["severity"] == "Low"


def test_api_scan_and_history(tmp_path):
    db_file = tmp_path / "test.db"
    app = create_app({"DATABASE_PATH": str(db_file)})
    client = app.test_client()

    health = client.get("/healthz")
    assert health.status_code == 200

    resp = client.post(
        "/api/scan",
        json={
            "title": "Demo Offer",
            "sender_email": "hr@gmail.com",
            "offer_text": "Pay training kit fee of Rs 999 today.",
        },
    )
    assert resp.status_code == 201
    created = resp.get_json()
    assert created["id"] >= 1

    scans_resp = client.get("/api/scans?severity=Medium")
    assert scans_resp.status_code == 200
    data = scans_resp.get_json()
    assert data["stats"]["total"] == 1
    assert len(data["scans"]) == 1
