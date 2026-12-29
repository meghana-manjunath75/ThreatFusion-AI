"""Regression tests for email scan latency optimizations and scan_scope support."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture()
def isolated_client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_email_perf.db"
    monkeypatch.setenv("THREATFUSION_DB_PATH", str(db_file))
    monkeypatch.delenv("THREATFUSION_API_KEY", raising=False)

    from integration.storage import db
    from integration.unified_api import create_unified_app

    db.init_db()
    app = create_unified_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_email_scan_accepts_inbox_preview_scope_and_classifies_unstop_email(isolated_client):
    resp = isolated_client.post(
        "/api/email/scan",
        json={
            "subject": "High-paying roles from brands like Genpact!",
            "body": "Hi from Jia at Unstop! Check out high-paying roles from brands like Genpact.",
            "scan_scope": "inbox_preview",
        },
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["module"] == "email"
    assert data["prediction"] == "LEGITIMATE"
    assert data["model_version"] == "email_tfidf_lr_v1"
    assert 0 <= data["risk_score"] <= 100


def test_init_db_cache_handles_new_database_file_cleanly(tmp_path, monkeypatch):
    from integration.storage import db

    p1 = tmp_path / "db_one.db"
    monkeypatch.setenv("THREATFUSION_DB_PATH", str(p1))
    db.init_db()
    assert p1.exists()

    # Delete and recreate: cached check sees file missing and re-initializes cleanly
    p1.unlink()
    db.init_db()
    assert p1.exists()
