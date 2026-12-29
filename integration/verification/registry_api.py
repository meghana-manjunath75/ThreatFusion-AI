"""Evidence-backed Government Restriction Registry & Intel Provider REST API (/api/verification/*).

Mounted alongside integration.url_verification without modifying the existing /api/url/verify
six-state contract. All endpoints inherit ThreatFusion's global security.py auth, CSRF,
origin, and rate-limiting controls.
"""

from __future__ import annotations

import os
from typing import Any, Dict

from flask import Blueprint, jsonify, request

from integration.storage import db
from integration.verification.government_restrictions import (
    approve_restriction,
    expire_outdated_restrictions,
    list_active_restrictions,
    list_pending_restrictions,
    reject_restriction,
    revoke_restriction,
    submit_restriction,
)
from integration.verification.intel_providers import GoogleSafeBrowsingProvider, LocalThreatFeedProvider
from integration.verification.location_service import SUPPORTED_COUNTRIES, resolve_jurisdiction

registry_bp = Blueprint("verification_registry", __name__)


def _actor_id() -> str:
    return str(request.headers.get("X-Analyst-Id") or "authenticated_analyst").strip()[:80]


@registry_bp.route("/api/verification/providers", methods=["GET"])
def verification_providers_status():
    """Report availability of configured threat-intel providers without leaking keys."""
    gsb = GoogleSafeBrowsingProvider()
    local_feed = LocalThreatFeedProvider()
    return jsonify(
        {
            "providers": [
                {
                    "name": "local_threat_intel_feed",
                    "available": local_feed.is_configured(),
                    "requires_api_key": False,
                },
                {
                    "name": "google_safe_browsing_v5",
                    "available": gsb.is_configured(),
                    "requires_api_key": True,
                    "configured": bool(os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()),
                },
                {
                    "name": "government_restriction_registry",
                    "available": True,
                    "requires_api_key": False,
                    "active_count": len(list_active_restrictions()),
                    "pending_count": len(list_pending_restrictions()),
                },
            ]
        }
    ), 200


@registry_bp.route("/api/verification/location", methods=["GET"])
def verification_location():
    """Return supported jurisdiction codes for government restriction lookup."""
    resolved = resolve_jurisdiction(user_country=request.args.get("country_code"))
    return jsonify(
        {
            **resolved,
            "supported_countries": SUPPORTED_COUNTRIES,
        }
    ), 200


@registry_bp.route("/api/verification/restrictions", methods=["GET"])
def list_restrictions_endpoint():
    """List active APPROVED government restrictions."""
    expire_outdated_restrictions()
    country_code = request.args.get("country_code")
    records = list_active_restrictions(country_code=country_code)
    return jsonify({"restrictions": records, "count": len(records)}), 200


@registry_bp.route("/api/verification/restrictions/pending", methods=["GET"])
def list_pending_restrictions_endpoint():
    """List PENDING_REVIEW restriction submissions."""
    country_code = request.args.get("country_code")
    records = list_pending_restrictions(country_code=country_code)
    return jsonify({"restrictions": records, "count": len(records)}), 200


@registry_bp.route("/api/verification/restrictions/submit", methods=["POST"])
def submit_restriction_endpoint():
    """Submit an evidence-backed restriction into PENDING_REVIEW (never auto-approved)."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "JSON payload required."}), 400
    try:
        record = submit_restriction(payload, submitted_by=_actor_id())
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"status": "submitted", "restriction": record}), 201


@registry_bp.route("/api/verification/restrictions/<restriction_id>/approve", methods=["POST"])
def approve_restriction_endpoint(restriction_id: str):
    payload: Dict[str, Any] = request.get_json(silent=True) or {}
    reason = str(payload.get("reason") or "")[:500]
    try:
        updated = approve_restriction(restriction_id, admin_identity=_actor_id(), reason=reason)
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"status": "approved", "restriction": updated}), 200


@registry_bp.route("/api/verification/restrictions/<restriction_id>/reject", methods=["POST"])
def reject_restriction_endpoint(restriction_id: str):
    payload: Dict[str, Any] = request.get_json(silent=True) or {}
    reason = str(payload.get("reason") or "")[:500]
    try:
        updated = reject_restriction(restriction_id, admin_identity=_actor_id(), reason=reason)
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"status": "rejected", "restriction": updated}), 200


@registry_bp.route("/api/verification/restrictions/<restriction_id>/revoke", methods=["POST"])
def revoke_restriction_endpoint(restriction_id: str):
    payload: Dict[str, Any] = request.get_json(silent=True) or {}
    reason = str(payload.get("reason") or "")[:500]
    try:
        updated = revoke_restriction(restriction_id, admin_identity=_actor_id(), reason=reason)
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"status": "revoked", "restriction": updated}), 200


@registry_bp.route("/api/verification/restrictions/<restriction_id>/audit", methods=["GET"])
def restriction_audit_endpoint(restriction_id: str):
    existing = db.get_restriction(restriction_id)
    if not existing:
        return jsonify({"error": f"Restriction '{restriction_id}' not found."}), 404
    log = db.get_restriction_audit_log(restriction_id)
    return jsonify({"restriction_id": restriction_id, "audit_log": log, "count": len(log)}), 200
