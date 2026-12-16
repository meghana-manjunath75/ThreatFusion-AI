"""Tests for unified POST /api/url/verify contract, six-state classification, and security rules."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("THREATFUSION_DB_PATH", str(tmp_path / "verify_test.db"))
    from integration.unified_api import create_unified_app

    app = create_unified_app()
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def test_url_verify_endpoint_exists_and_handles_legitimate_and_custom_blocklist(client):
    r_health = client.get("/api/health")
    assert r_health.status_code == 200

    for legit in ("https://www.google.com/", "https://www.youtube.com/", "https://github.com/"):
        r_scan = client.post("/api/url/scan", json={"url": legit})
        assert r_scan.status_code == 200

        r_ver = client.post(
            "/api/url/verify",
            json={"url": legit, "custom_blocklist": ["hitv.app", "castleapp.com"], "strict_mode": True},
        )
        assert r_ver.status_code == 200
        d = r_ver.get_json()
        assert d["verified"] is True
        assert d["prediction"] == "BENIGN"
        assert d["classification"] in {"TRUSTED", "SAFE"}
        assert d["user_blocked"] is False
        assert d["government_restricted"] is False
        assert d["should_block"] is False

    # User-configured blocklist must take priority over ML and block hitv.app / castleapp.com
    for blocked in ("https://hitv.app/", "http://sub.castleapp.com/download"):
        r_blk = client.post(
            "/api/url/verify",
            json={"url": blocked, "custom_blocklist": ["hitv.app", "castleapp.com"], "strict_mode": True},
        )
        assert r_blk.status_code == 200
        d = r_blk.get_json()
        assert d["classification"] == "MALICIOUS"
        assert d["prediction"] == "BLOCKED"
        assert d["user_blocked"] is True
        assert d["block_source"] == "USER_CONFIGURED_BLOCKLIST"
        assert d["should_block"] is True

    # hitv.com must NOT be confused with hitv.app
    r_lookalike = client.post(
        "/api/url/verify",
        json={"url": "https://hitv.com/", "custom_blocklist": ["hitv.app", "castleapp.com"]},
    )
    assert r_lookalike.status_code == 200
    assert r_lookalike.get_json()["user_blocked"] is False


def test_url_verify_government_restriction_and_six_states(client, monkeypatch):
    # No invented restrictions by default
    r_def = client.post("/api/url/verify", json={"url": "https://example.com/"})
    assert r_def.status_code == 200
    assert r_def.get_json()["government_restricted"] is False

    # Explicit configured restriction triggers GOVERNMENT_RESTRICTED
    monkeypatch.setenv("THREATFUSION_GOV_RESTRICTED_DOMAINS", "restricted.example.gov")
    r_gov = client.post("/api/url/verify", json={"url": "https://restricted.example.gov/doc"})
    assert r_gov.status_code == 200
    d_gov = r_gov.get_json()
    assert d_gov["classification"] == "GOVERNMENT_RESTRICTED"
    assert d_gov["government_restricted"] is True
    assert d_gov["should_block"] is True

    # Missing threat-intel must not prove an ambiguous plain HTTP site safe -> UNVERIFIED
    from integration.url_verification import classify_six_state

    res_unverified = classify_six_state(
        normalized_url="http://unknown-portal.example/login",
        prediction="BENIGN",
        risk_score=38.0,
        confidence=0.62,
        reasons=[],
        threat_intel={"available": True, "matched": False, "threat_matches": 0, "status": "NO_THREAT_RECORDS"},
        strict_mode=True,
    )
    assert res_unverified["classification"] == "UNVERIFIED"
    assert res_unverified["should_block"] is False
    assert res_unverified["should_warn"] is True

    res_suspicious = classify_six_state(
        normalized_url="https://login-check.example/auth",
        prediction="PHISHING",
        risk_score=52.0,
        confidence=0.52,
        reasons=[],
        threat_intel={"available": True, "matched": False, "threat_matches": 0, "status": "NO_THREAT_RECORDS"},
        strict_mode=True,
    )
    assert res_suspicious["classification"] == "SUSPICIOUS"
    assert res_suspicious["should_block"] is False
    assert res_suspicious["should_warn"] is True


def test_url_verify_error_responses(client):
    assert client.post("/api/url/verify", data="not json", content_type="text/plain").status_code == 400
    assert client.post("/api/url/verify", json={}).status_code == 400
    assert client.post("/api/url/verify", json={"url": "javascript:alert(1)"}).status_code == 400
