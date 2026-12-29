"""Regression tests for exact-origin Google/Gmail safeguards and phishing preservation."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture()
def isolated_client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_gmail_safeguards.db"
    monkeypatch.setenv("THREATFUSION_DB_PATH", str(db_file))
    monkeypatch.delenv("THREATFUSION_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_API_KEY", raising=False)
    monkeypatch.delenv("THREATFUSION_URL_MODEL_VERSION", raising=False)

    from integration.storage import db
    from integration.unified_api import create_unified_app

    db.init_db()
    app = create_unified_app()
    app.config["TESTING"] = True
    return app.test_client()


@pytest.mark.parametrize(
    "url",
    [
        "https://mail.google.com/",
        "https://mail.google.com/mail/u/0/",
        "https://mail.google.com/mail/u/2/#inbox",
        "https://accounts.google.com/signin/v2/identifier",
        "https://accounts.google.com/ServiceLogin?service=mail",
        "https://accounts.google.com/o/oauth2/v2/auth?client_id=123",
        "https://gmail.com/",
        "https://workspace.google.com/intl/en-US/gmail/",
        "https://www.google.com/gmail/",
        "https://ssl.gstatic.com/ui/v1/icons/mail/rfr/logo_gmail_lockup_default_1x_r5.png",
        "https://apis.google.com/js/api.js",
        "https://oauth2.googleapis.com/token",
    ],
)
def test_official_google_gmail_https_origins_are_never_blocked(isolated_client, url):
    resp = isolated_client.post("/api/url/verify", json={"url": url, "strict_mode": True})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["model_version"] == "url_v2_lr"
    assert data["should_block"] is False, f"Official origin unexpectedly blocked: {url} -> {data}"
    assert data["should_warn"] is False, f"Official origin unexpectedly warned: {url} -> {data}"
    assert data["classification"] in {"TRUSTED", "SAFE"}


@pytest.mark.parametrize(
    "protected_url",
    [
        "http://localhost:5173/",
        "http://127.0.0.1:5000/",
        "http://[::1]:5173/",
        "https://mail.google.com/mail/u/0/",
        "https://accounts.google.com/ServiceLogin?service=mail",
        "https://gmail.com/",
        "https://www.google.com/",
        "https://ssl.gstatic.com/",
    ],
)
def test_mark_not_legitimate_rejects_loopback_and_protected_google_origins(isolated_client, protected_url):
    resp = isolated_client.post(
        "/api/extension/mark-not-legitimate",
        json={"url": protected_url, "notes": "accidental click"},
    )
    assert resp.status_code == 400, f"Expected 400 for {protected_url}, got {resp.status_code}: {resp.get_data(as_text=True)}"
    body = resp.get_json()
    assert body["protected_origin"] is True


def test_apex_google_indicator_does_not_poison_gmail_or_accounts():
    from integration.url_verification import _indicator_matches_target, is_protected_google_exact_url

    apex_ind = {"type": "domain", "value": "google.com"}
    assert _indicator_matches_target(apex_ind, "https://www.google.com/", "www.google.com") is True
    assert _indicator_matches_target(apex_ind, "https://mail.google.com/mail/u/0/", "mail.google.com") is False
    assert _indicator_matches_target(apex_ind, "https://accounts.google.com/ServiceLogin", "accounts.google.com") is False
    assert _indicator_matches_target(apex_ind, "https://workspace.google.com/", "workspace.google.com") is False
    assert _indicator_matches_target(apex_ind, "https://evil-google.com/", "evil-google.com") is False

    # User-hosted Google subdomains and plain HTTP must NOT be exempted
    assert is_protected_google_exact_url("https://sites.google.com/view/fake-login", "sites.google.com") is False
    assert is_protected_google_exact_url("https://docs.google.com/document/d/fake", "docs.google.com") is False
    assert is_protected_google_exact_url("https://storage.googleapis.com/phish/login.html", "storage.googleapis.com") is False
    assert is_protected_google_exact_url("https://google-verify-login.example/signin", "google-verify-login.example") is False
    assert is_protected_google_exact_url("http://mail.google.com/mail/u/0/", "mail.google.com") is False


def test_non_exempt_phishing_and_impersonation_urls_remain_flagged(isolated_client):
    # Genuine malicious IP-based phishing URL MUST remain blocked
    r_ip = isolated_client.post(
        "/api/url/verify",
        json={"url": "http://192.168.1.20/paypal-login/verify", "strict_mode": True},
    )
    assert r_ip.status_code == 200
    d_ip = r_ip.get_json()
    assert d_ip["model_version"] == "url_v2_lr"
    assert d_ip["classification"] == "MALICIOUS"
    assert d_ip["should_block"] is True

    # Google impersonation domain must NOT receive exact-origin exemption
    r_imp = isolated_client.post(
        "/api/url/verify",
        json={"url": "https://google-verify-login.example/signin", "strict_mode": True},
    )
    assert r_imp.status_code == 200
    d_imp = r_imp.get_json()
    assert d_imp["classification"] in {"SUSPICIOUS", "MALICIOUS"}
    assert d_imp["should_warn"] is True or d_imp["should_block"] is True

    # User-hosted sites.google.com phishing page must NOT be exempted as a protected official origin
    r_sites = isolated_client.post(
        "/api/url/verify",
        json={"url": "https://sites.google.com/view/fake-login", "strict_mode": True},
    )
    assert r_sites.status_code == 200
    d_sites = r_sites.get_json()
    assert not any("Protected official Google/Gmail" in r for r in d_sites.get("reasons", []))


def test_protected_google_origin_still_blocks_on_confirmed_gsb_hit(isolated_client):
    from integration.url_verification import classify_six_state

    verdict = classify_six_state(
        normalized_url="https://mail.google.com/mail/u/0/",
        prediction="PHISHING",
        risk_score=95.0,
        confidence=0.95,
        reasons=["Google Safe Browsing v5 match"],
        threat_intel={
            "available": True,
            "matched": True,
            "source": "google_safe_browsing_v5",
            "status": "MATCHED_THREAT",
        },
        protected_google_origin=True,
    )
    assert verdict["classification"] == "MALICIOUS"
    assert verdict["should_block"] is True
