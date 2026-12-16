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
        assert d["risk_score"] is None
        assert d["should_block"] is True

    # Known malicious evaluation dataset URL -> MALICIOUS + valid numeric risk_score 0..100 + block
    r_mal = client.post(
        "/api/url/verify",
        json={"url": "http://192.168.1.20/paypal-login-verify/secure/account.php", "strict_mode": True},
    )
    assert r_mal.status_code == 200
    d_mal = r_mal.get_json()
    assert d_mal["classification"] == "MALICIOUS"
    assert d_mal["prediction"] == "PHISHING"
    assert isinstance(d_mal["risk_score"], (int, float)) and 0 <= d_mal["risk_score"] <= 100
    assert d_mal["should_block"] is True

    # Unknown URL with insufficient threat intelligence and no strong indicators -> UNVERIFIED (not MALICIOUS or SAFE)
    r_unv = client.post(
        "/api/url/verify",
        json={"url": "https://unknown-domain-check.org/", "strict_mode": True},
    )
    assert r_unv.status_code == 200
    d_unv = r_unv.get_json()
    assert d_unv["classification"] == "UNVERIFIED"
    assert d_unv["should_block"] is False
    assert d_unv["should_warn"] is True
    assert d_unv["threat_intelligence"]["matched"] is False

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
        lexical_signals={"indicator_count": 1, "strong_indicator": False},
    )
    assert res_suspicious["classification"] == "SUSPICIOUS"
    assert res_suspicious["should_block"] is False
    assert res_suspicious["should_warn"] is True


def test_url_verify_error_responses(client):
    assert client.post("/api/url/verify", data="not json", content_type="text/plain").status_code == 400
    assert client.post("/api/url/verify", json={}).status_code == 400
    assert client.post("/api/url/verify", json={"url": "javascript:alert(1)"}).status_code == 400


def test_legacy_benign_incident_does_not_mark_google_suspicious_or_matched_threat(client):
    from integration.storage import db

    benign_event = {
        "event_id": "EVT-LEGACYBENIGN1",
        "timestamp": "2026-12-16T09:00:00+00:00",
        "module": "url",
        "prediction": "BENIGN",
        "attack_type": None,
        "risk_score": 37.01,
        "confidence": 0.6299,
        "model_version": "url_v2_lr",
        "is_threat": False,
        "summary": "URL scan (https://www.google.com/) -> BENIGN (risk 37.0/100)",
        "indicators": [
            {"type": "url", "value": "https://www.google.com/"},
            {"type": "domain", "value": "google.com"},
        ],
        "explainability": None,
        "incident_id": "INC-LEGACYBENIGN",
    }
    db.save_scan_event(benign_event)
    db.save_incident(
        {
            "incident_id": "INC-LEGACYBENIGN",
            "title": "URL Threat Detection (BENIGN)",
            "severity": "MEDIUM",
            "risk_score": 37.01,
            "status": "OPEN",
            "created_at": "2026-12-16T09:00:00+00:00",
            "updated_at": "2026-12-16T09:00:00+00:00",
            "summary": "Legacy benign incident with zero threat events.",
            "scoring_methodology": "test",
            "evidence": ["BENIGN scan"],
            "event_ids": ["EVT-LEGACYBENIGN1"],
            "indicators": [
                {"type": "url", "value": "https://www.google.com/"},
                {"type": "domain", "value": "google.com"},
            ],
        }
    )

    resp = client.post("/api/url/verify", json={"url": "https://www.google.com/", "strict_mode": True})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["prediction"] == "BENIGN"
    assert data["classification"] == "SAFE"
    assert data["state"] == "SAFE"
    assert data["should_block"] is False
    assert data["should_warn"] is False
    assert data["threat_intelligence"]["available"] is True
    assert data["threat_intelligence"]["matched"] is False
    assert data["threat_intelligence"]["threat_matches"] == 0
    assert data["threat_intelligence"]["incident_ids"] == []
    assert data["threat_intelligence"]["status"] == "NO_THREAT_RECORDS"

    # Genuine threat event + incident must still produce matched=True, threat_matches >= 1, MATCHED_THREAT
    threat_ev = {
        "event_id": "EVT-REAL_THREAT1",
        "timestamp": "2026-12-16T09:05:00+00:00",
        "module": "url",
        "prediction": "PHISHING",
        "attack_type": "URL_PHISHING",
        "risk_score": 92.5,
        "confidence": 0.925,
        "model_version": "url_v2_lr",
        "is_threat": True,
        "summary": "URL scan (https://evil-ti-domain.test/) -> PHISHING",
        "indicators": [{"type": "domain", "value": "evil-ti-domain.test"}],
        "explainability": None,
        "incident_id": "INC-REAL_THREAT1",
    }
    db.save_scan_event(threat_ev)
    db.save_incident(
        {
            "incident_id": "INC-REAL_THREAT1",
            "title": "URL Threat Detection (PHISHING)",
            "severity": "CRITICAL",
            "risk_score": 92.5,
            "status": "OPEN",
            "created_at": "2026-12-16T09:05:00+00:00",
            "updated_at": "2026-12-16T09:05:00+00:00",
            "summary": "Confirmed phishing event.",
            "scoring_methodology": "test",
            "evidence": ["PHISHING"],
            "event_ids": ["EVT-REAL_THREAT1"],
            "indicators": [{"type": "domain", "value": "evil-ti-domain.test"}],
        }
    )
    t_resp = client.post("/api/url/verify", json={"url": "https://sub.evil-ti-domain.test/"})
    assert t_resp.status_code == 200
    t_data = t_resp.get_json()
    assert t_data["threat_intelligence"]["matched"] is True
    assert t_data["threat_intelligence"]["threat_matches"] >= 1
    assert "INC-REAL_THREAT1" in t_data["threat_intelligence"]["incident_ids"]
    assert t_data["threat_intelligence"]["status"] == "MATCHED_THREAT"


def test_long_search_query_url_and_false_positive_workflow_do_not_poison_google(client):
    from integration.storage import db
    from integration.url_verification import _indicator_matches_target

    # Indicator matching safety checks
    assert _indicator_matches_target({"type": "domain", "value": "google.com"}, "https://www.google.com/", "www.google.com")
    assert not _indicator_matches_target({"type": "domain", "value": "google.com"}, "https://evil-google.com/", "evil-google.com")
    assert not _indicator_matches_target(
        {"type": "url", "value": "https://www.google.com/search?q=castleapp"},
        "https://www.google.com/",
        "www.google.com",
    )

    # Searching a long query on google.com classifies SUSPICIOUS (warn only) and must NOT poison domain google.com in TI
    search_url = (
        "https://www.google.com/search?q=castleapp&rlz=1C1VDKB_enIN1179IN1179"
        "&oq=castleap&gs_lcrp=EgZjaHJvbWUqCggAEAAYsQMYgAQyCggAEAAYsQMYgAQyBggBEEUYOTIJCAIQABgKGIAE"
        "&sourceid=chrome&ie=utf-8"
    )
    r_search = client.post("/api/url/verify", json={"url": search_url, "strict_mode": True})
    assert r_search.status_code == 200
    assert r_search.get_json()["classification"] in {"SUSPICIOUS", "UNVERIFIED", "SAFE"}

    # Subsequent scans of https://www.google.com/ must remain SAFE with zero threat matches
    for _ in range(5):
        r_g = client.post("/api/url/verify", json={"url": "https://www.google.com/", "strict_mode": True})
        assert r_g.status_code == 200
        g_data = r_g.get_json()
        assert g_data["prediction"] == "BENIGN"
        assert g_data["classification"] == "SAFE"
        assert g_data["threat_intelligence"]["matched"] is False
        assert g_data["threat_intelligence"]["threat_matches"] == 0
        assert g_data["threat_intelligence"]["status"] == "NO_THREAT_RECORDS"

    # Also verify submitting FALSE_POSITIVE feedback deactivates an open threat incident cleanly
    db.save_scan_event(
        {
            "event_id": "EVT-FP_CHECK1",
            "timestamp": "2026-12-16T15:55:00+00:00",
            "module": "url",
            "prediction": "PHISHING",
            "attack_type": None,
            "risk_score": 100.0,
            "confidence": 1.0,
            "model_version": "url_v2_lr",
            "is_threat": True,
            "summary": "False positive test event",
            "indicators": [{"type": "domain", "value": "fp-check.test"}],
            "explainability": None,
            "incident_id": "INC-FP_CHECK1",
        }
    )
    db.save_incident(
        {
            "incident_id": "INC-FP_CHECK1",
            "title": "URL Threat Detection (PHISHING)",
            "severity": "CRITICAL",
            "risk_score": 100.0,
            "status": "OPEN",
            "created_at": "2026-12-16T15:55:00+00:00",
            "updated_at": "2026-12-16T15:55:00+00:00",
            "summary": "False positive incident test.",
            "scoring_methodology": "test",
            "evidence": ["PHISHING"],
            "event_ids": ["EVT-FP_CHECK1"],
            "indicators": [{"type": "domain", "value": "fp-check.test"}],
        }
    )
    assert client.post("/api/url/verify", json={"url": "https://fp-check.test/"}).get_json()["threat_intelligence"]["matched"] is True
    fb = client.post(
        "/api/intelligence/incidents/INC-FP_CHECK1/feedback",
        json={"verdict": "FALSE_POSITIVE", "notes": "Benign query false positive"},
    )
    assert fb.status_code == 200
    assert fb.get_json()["incident"]["status"] == "FALSE_POSITIVE"
    after_fp = client.post("/api/url/verify", json={"url": "https://fp-check.test/"}).get_json()
    assert after_fp["threat_intelligence"]["matched"] is False
    assert after_fp["threat_intelligence"]["threat_matches"] == 0
