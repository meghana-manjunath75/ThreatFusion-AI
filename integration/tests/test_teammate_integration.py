"""Integration tests for features ported from teammate/main onto ThreatFusion AI."""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture()
def isolated_client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_integration.db"
    monkeypatch.setenv("THREATFUSION_DB_PATH", str(db_file))
    monkeypatch.delenv("THREATFUSION_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)

    from integration.storage import db
    from integration.unified_api import create_unified_app

    db.init_db()
    app = create_unified_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_mark_not_legitimate_and_false_positive_loop(isolated_client):
    target_url = "https://suspicious-demo.example/login"

    r1 = isolated_client.post(
        "/api/extension/mark-not-legitimate",
        json={"url": target_url, "notes": "User reported phishing"},
    )
    assert r1.status_code == 201
    assert r1.get_json()["classification"] == "MALICIOUS"

    v1 = isolated_client.post("/api/url/verify", json={"url": target_url})
    assert v1.status_code == 200
    d1 = v1.get_json()
    assert d1["classification"] == "MALICIOUS"
    assert d1["block_source"] == "USER_CONFIGURED_BLOCKLIST"
    assert d1["should_block"] is True

    # Now report false positive on same URL -> allowlist overrides user block
    r2 = isolated_client.post(
        "/api/extension/false-positive",
        json={"url": target_url, "notes": "Verified legitimate", "risk_score": 88.0},
    )
    assert r2.status_code == 201
    assert r2.get_json()["trained"] is True

    v2 = isolated_client.post("/api/url/verify", json={"url": target_url})
    assert v2.status_code == 200
    d2 = v2.get_json()
    assert d2["classification"] == "SAFE"
    assert d2["risk_score"] == 0.0
    assert d2["should_block"] is False


def test_email_telemetry_and_live_soc_summary(isolated_client):
    for payload in [
        {"classification": "GENUINE", "action": "scanned", "sender": "alice@example.com", "subject": "Hello", "body": "SECRET_RAW_BODY_MUST_NOT_PERSIST"},
        {"classification": "ADVERTISEMENT", "action": "scanned", "sender": "promo@shop.example", "subject": "50% off sale"},
        {"classification": "PHISHING", "action": "scanned", "sender": "bad@phish.example", "subject": "Urgent reset", "risk_score": 92},
        {"classification": "PHISHING", "action": "moved_to_trash", "sender": "bad@phish.example", "subject": "Urgent reset"},
    ]:
        r = isolated_client.post("/api/extension/email-telemetry", json=payload)
        assert r.status_code == 201

    s = isolated_client.get("/api/monitoring/email-summary")
    assert s.status_code == 200
    summary = s.get_json()["summary"]
    assert summary["genuine_emails"] == 1
    assert summary["advertisement_emails"] == 1
    assert summary["phishing_emails"] == 1
    assert summary["moved_to_trash"] == 1
    assert "SECRET_RAW_BODY_MUST_NOT_PERSIST" not in s.get_data(as_text=True)


def test_government_restriction_registry_lifecycle(isolated_client):
    p = isolated_client.get("/api/verification/providers")
    assert p.status_code == 200
    names = {x["name"] for x in p.get_json()["providers"]}
    assert {"local_threat_intel_feed", "google_safe_browsing_v5", "government_restriction_registry"} <= names

    loc = isolated_client.get("/api/verification/location?country_code=IN")
    assert loc.status_code == 200
    assert "IN" in loc.get_json()["supported_countries"]

    sub = isolated_client.post(
        "/api/verification/restrictions/submit",
        json={
            "country_code": "IN",
            "authority": "MeitY",
            "legal_basis": "IT Act Section 69A",
            "order_reference": "ORDER-TEST-2026-001",
            "source_url": "https://www.meity.gov.in/orders/test-001",
            "document_sha256": hashlib.sha256(b"official-order-pdf").hexdigest(),
            "scope": "domain",
            "target": "restricted-demo.example",
            "effective_date": "2026-01-01T00:00:00+00:00",
            "expires_at": "2028-01-01T00:00:00+00:00",
        },
        headers={"X-Analyst-Id": "submitter_1"},
    )
    assert sub.status_code == 201, sub.get_data(as_text=True)
    rid = sub.get_json()["restriction"]["restriction_id"]
    assert sub.get_json()["restriction"]["review_status"] == "PENDING_REVIEW"

    # Must NOT block while pending
    v_pending = isolated_client.post("/api/url/verify", json={"url": "https://restricted-demo.example", "country_code": "IN"})
    assert v_pending.status_code == 200
    assert v_pending.get_json()["classification"] != "GOVERNMENT_RESTRICTED"

    # Approve -> now blocks as GOVERNMENT_RESTRICTED
    app_r = isolated_client.post(
        f"/api/verification/restrictions/{rid}/approve",
        json={"reason": "Verified official court order"},
        headers={"X-Analyst-Id": "approver_1"},
    )
    assert app_r.status_code == 200, app_r.get_data(as_text=True)

    v_app = isolated_client.post("/api/url/verify", json={"url": "https://restricted-demo.example", "country_code": "IN"})
    assert v_app.status_code == 200
    assert v_app.get_json()["classification"] == "GOVERNMENT_RESTRICTED"
    assert v_app.get_json()["should_block"] is True

    # Audit log has SUBMIT + APPROVE
    aud = isolated_client.get(f"/api/verification/restrictions/{rid}/audit")
    assert aud.status_code == 200
    assert aud.get_json()["count"] >= 2

    # Revoke
    rev = isolated_client.post(
        f"/api/verification/restrictions/{rid}/revoke",
        json={"reason": "Order lifted"},
        headers={"X-Analyst-Id": "approver_1"},
    )
    assert rev.status_code == 200
    assert rev.get_json()["restriction"]["review_status"] == "REVOKED"


def test_copilot_gemini_fallback_when_unconfigured(isolated_client):
    r = isolated_client.post("/api/copilot/chat", json={"question": "Which module has the most alerts?"})
    assert r.status_code == 200
    assert r.get_json()["mode"] == "fallback_grounded_analyst"


def test_url_v2_default_and_v3_opt_in(monkeypatch):
    mod_dir = str((PROJECT_ROOT / "malicious_url_detection").resolve())
    saved_path = list(sys.path)
    saved_mods = {k: v for k, v in sys.modules.items() if k in ("src", "preprocessing") or k.startswith(("src.", "preprocessing."))}
    for k in list(saved_mods):
        sys.modules.pop(k, None)
    try:
        sys.path.insert(0, mod_dir)
        from src import predict as url_predict

        monkeypatch.delenv("THREATFUSION_URL_MODEL_VERSION", raising=False)
        res_v2 = url_predict.predict_url("https://www.google.com/")
        assert res_v2["model_version"] == "url_v2_lr"

        monkeypatch.setenv("THREATFUSION_URL_MODEL_VERSION", "v3")
        res_v3 = url_predict.predict_url("https://whatsapp-account-verification.example/login")
        assert res_v3["model_version"] == "url_v3_lr"
        assert res_v3["prediction"] == "PHISHING"
    finally:
        sys.path[:] = saved_path
        for k in list(sys.modules.keys()):
            if k in ("src", "preprocessing") or k.startswith(("src.", "preprocessing.")):
                sys.modules.pop(k, None)
        sys.modules.update(saved_mods)
