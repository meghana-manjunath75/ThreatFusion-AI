"""Unified URL Verification Blueprint (/api/url/verify) for ThreatFusion AI.

Reuses the existing Malicious URL Detection predictor (`predict_url`) and feature
extractor (`extract_url_features`), response contract adapter, SQLite Threat
Intelligence records, explicit user-configured blocklists, and configured
government restriction entries without duplicating ML classification models or
inventing restricted domains.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from flask import Blueprint, jsonify, request

from integration.monitoring.event_manager import emit_scan_and_incident_updates
from integration.response_formatter import adapt_scan_response
from integration.storage import db
from integration.threat_intelligence.incident_manager import process_scan_for_intelligence

verify_bp = Blueprint("url_verification", __name__)

_URL_PREDICTOR: Optional[Callable[[Any], Dict[str, Any]]] = None
_GOV_REGISTRY_PATH = Path(__file__).resolve().parent / "data" / "government_restrictions.json"
_SENSITIVE_BRANDS = (
    "paypal",
    "apple",
    "amazon",
    "microsoft",
    "google",
    "facebook",
    "netflix",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "instagram",
    "whatsapp",
    "dropbox",
    "icloud",
    "adobe",
)
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

# Exact HTTPS hostnames for official Google/Gmail core & auth services.
# Intentionally excludes broad google.com / *.google.com matching so user-hosted
# content (e.g. sites.google.com, docs.google.com, storage.googleapis.com) and
# impersonation domains remain subject to full phishing detection.
PROTECTED_GOOGLE_EXACT_HOSTS = frozenset(
    {
        "mail.google.com",
        "accounts.google.com",
        "gmail.com",
        "www.gmail.com",
        "www.google.com",
        "ssl.gstatic.com",
        "www.gstatic.com",
        "apis.google.com",
        "oauth2.googleapis.com",
        "workspace.google.com",
    }
)
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


def is_protected_google_exact_url(normalized_url: str, hostname: str) -> bool:
    """Return True only for exact HTTPS matches on official Google/Gmail hosts."""
    host = (hostname or "").strip().lower().rstrip(".")
    return str(normalized_url or "").lower().startswith("https://") and host in PROTECTED_GOOGLE_EXACT_HOSTS


def is_protected_block_target(raw_url: str) -> Tuple[bool, Optional[str], Optional[str]]:
    """Check whether a URL/host must be rejected from manual 'Mark as Not Legitimate' blocking."""
    candidate = str(raw_url or "").strip()
    if not candidate:
        return False, None, None
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return False, None, None
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, None, None
    if host in LOOPBACK_HOSTS:
        return True, host, f"Protected loopback host '{host}' cannot be blocked."
    if host in PROTECTED_GOOGLE_EXACT_HOSTS:
        return True, host, f"Protected official Google/Gmail host '{host}' cannot be blocked."
    return False, host, None

CLASSIFICATION_STATES = (
    "TRUSTED",
    "SAFE",
    "SUSPICIOUS",
    "MALICIOUS",
    "GOVERNMENT_RESTRICTED",
    "UNVERIFIED",
)


def register_url_verifier_predictor(predictor: Optional[Callable[[Any], Dict[str, Any]]]) -> None:
    global _URL_PREDICTOR
    _URL_PREDICTOR = predictor


def normalize_domain_entry(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    s = raw.strip().lower()
    if not s:
        return None
    if "://" in s:
        try:
            s = (urlsplit(s).hostname or "").lower()
        except ValueError:
            return None
    s = s.split("/")[0].split(":")[0].lstrip("*.").rstrip(".")
    if not s or " " in s or "." not in s:
        return None
    return s


def normalize_verification_url(raw: Any) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Validate and normalize an HTTP/HTTPS URL -> (normalized_url, hostname, error)."""
    if not isinstance(raw, str) or not raw.strip():
        return None, None, "Missing or empty 'url' field."
    candidate = raw.strip()
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        return None, None, f"Invalid URL: {exc}"

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return None, None, "Only HTTP and HTTPS URLs can be verified."
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        return None, None, "URL must include a valid hostname."

    normalized = urlunsplit((scheme, parsed.netloc.lower(), parsed.path or "/", parsed.query, ""))
    return normalized, hostname, None


def find_domain_match(hostname: str, entries: Iterable[Any]) -> Optional[str]:
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return None
    best_match = None
    for entry in entries or ():
        dom = normalize_domain_entry(entry)
        if not dom:
            continue
        if host == dom or host.endswith(f".{dom}"):
            if not best_match or len(dom) > len(best_match):
                best_match = dom
    return best_match


def get_configured_government_restrictions(explicit_list: Optional[Iterable[Any]] = None) -> List[str]:
    """Return only explicitly configured government-restricted domains (never invented)."""
    domains: List[str] = []
    seen = set()

    def _add(items: Iterable[Any]) -> None:
        for item in items:
            dom = normalize_domain_entry(item)
            if dom and dom not in seen:
                seen.add(dom)
                domains.append(dom)

    if explicit_list:
        _add(explicit_list)

    env_raw = os.environ.get("THREATFUSION_GOV_RESTRICTED_DOMAINS", "").strip()
    if env_raw:
        _add(env_raw.split(","))

    if _GOV_REGISTRY_PATH.exists():
        try:
            loaded = json.loads(_GOV_REGISTRY_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                _add(loaded)
            elif isinstance(loaded, dict) and isinstance(loaded.get("domains"), list):
                _add(loaded["domains"])
        except Exception:
            pass

    return domains


def _extract_lexical_signals(normalized_url: str, hostname: str) -> Dict[str, Any]:
    """Compute multi-signal phishing indicator counts consistently with the URL module & extension."""
    parsed = urlsplit(normalized_url)
    host_parts = [p for p in hostname.split(".") if p]
    primary_label = host_parts[-2] if len(host_parts) >= 2 else hostname
    non_primary = " ".join(
        [
            ".".join(host_parts[:-2]),
            parsed.path or "",
            parsed.query or "",
        ]
    ).lower()

    lower_url = normalized_url.lower()
    has_ip = bool(_IPV4_RE.match(hostname))
    has_punycode = "xn--" in hostname
    has_at = "@" in lower_url
    is_long = len(normalized_url) > 75
    subdomain_count = max(0, len(host_parts) - 2)
    has_deep_subdomains = subdomain_count >= 3
    is_http = parsed.scheme.lower() == "http"
    external_brand = any(b in non_primary and b not in primary_label for b in _SENSITIVE_BRANDS)

    # Reuse URL module feature extractor when importable cleanly without polluting sys.modules
    feats: Dict[str, float] = {}
    url_mod_dir = str((Path(__file__).resolve().parent.parent / "malicious_url_detection").resolve())
    saved_path = list(sys.path)
    saved_pre = {k: v for k, v in sys.modules.items() if k == "preprocessing" or k.startswith("preprocessing.")}
    for k in list(saved_pre.keys()):
        sys.modules.pop(k, None)
    try:
        sys.path.insert(0, url_mod_dir)
        from preprocessing.feature_engineering import extract_url_features

        feats = extract_url_features(normalized_url)
    except Exception:
        feats = {}
    finally:
        sys.path[:] = saved_path
        for k in list(sys.modules.keys()):
            if k == "preprocessing" or k.startswith("preprocessing."):
                sys.modules.pop(k, None)
        sys.modules.update(saved_pre)

    kw_hits = int(feats.get("suspicious_keyword_count", 0))
    has_suspicious_tld = int(feats.get("has_suspicious_tld", 0)) == 1
    has_shortener = int(feats.get("has_shortener", 0)) == 1

    indicator_count = 0
    if has_ip:
        indicator_count += 2
    if has_punycode:
        indicator_count += 2
    if has_suspicious_tld:
        indicator_count += 1
    if has_shortener:
        indicator_count += 1
    if has_at:
        indicator_count += 2
    if has_deep_subdomains:
        indicator_count += 1
    if is_long:
        indicator_count += 1
    if kw_hits >= 2:
        indicator_count += 2
    elif kw_hits == 1:
        indicator_count += 1
    if external_brand:
        indicator_count += 1
    if is_http and indicator_count >= 1:
        indicator_count += 1

    strong_indicator = (
        has_ip
        or has_punycode
        or has_at
        or (has_suspicious_tld and kw_hits >= 1)
        or (external_brand and kw_hits >= 1)
    )
    return {
        "indicator_count": indicator_count,
        "strong_indicator": strong_indicator,
        "keyword_hits": kw_hits,
    }


def _indicator_matches_target(ind: Dict[str, Any], normalized_url: str, hostname: str) -> bool:
    """Return True only when an indicator specifically matches the URL, hostname, or domain."""
    val = str((ind or {}).get("value", "")).strip().lower().rstrip(".")
    itype = str((ind or {}).get("type", "")).strip().lower()
    if not val:
        return False
    norm_lower = normalized_url.lower()
    if itype == "url":
        return val == norm_lower
    if itype == "domain":
        if any(ch in val for ch in ("/", "?", "#", " ")) or "." not in val:
            return False
        # Prevent apex google.com indicators (e.g., from long search queries) from
        # poisoning distinct protected official service subdomains (mail/accounts/workspace).
        host_lower = (hostname or "").strip().lower().rstrip(".")
        if val == "google.com" and host_lower in PROTECTED_GOOGLE_EXACT_HOSTS and host_lower != "www.google.com":
            return False
        return val == host_lower or host_lower.endswith(f".{val}")
    if itype == "ip":
        return val == hostname
    return val == norm_lower or val == hostname


def _lookup_threat_intelligence(normalized_url: str, hostname: str) -> Dict[str, Any]:
    """Check stored ThreatFusion threat intelligence & incidents (never treats missing TI as safe)."""
    try:
        events = db.list_scan_events(limit=250)
        incidents = db.list_incidents(limit=100)
    except Exception:
        return {
            "available": False,
            "matched": False,
            "threat_matches": 0,
            "incident_ids": [],
            "status": "UNAVAILABLE",
        }

    events_by_id = {ev["event_id"]: ev for ev in events if ev.get("event_id")}
    incidents_by_id = {inc["incident_id"]: inc for inc in incidents if inc.get("incident_id")}
    inactive_statuses = {"RESOLVED", "FALSE_POSITIVE", "CLOSED", "BENIGN"}

    matched_threat_event_ids = set()
    matched_incidents: List[str] = []
    seen_inc = set()

    for ev in events:
        if not ev.get("is_threat"):
            continue
        ev_inc_id = ev.get("incident_id")
        if ev_inc_id:
            ev_inc = incidents_by_id.get(ev_inc_id) or db.get_incident(ev_inc_id)
            if ev_inc and str(ev_inc.get("status", "")).upper() in inactive_statuses:
                continue
        if any(_indicator_matches_target(ind, normalized_url, hostname) for ind in (ev.get("indicators") or [])):
            if ev.get("event_id"):
                matched_threat_event_ids.add(ev["event_id"])
            if ev_inc_id and ev_inc_id not in seen_inc:
                seen_inc.add(ev_inc_id)
                matched_incidents.append(ev_inc_id)

    # Fetch threat status for any incident-linked events outside the top-250 slice
    missing_event_ids: List[str] = []
    for inc in incidents:
        if str(inc.get("status", "")).upper() in inactive_statuses:
            continue
        for eid in inc.get("event_ids") or []:
            if eid not in events_by_id and eid not in missing_event_ids:
                missing_event_ids.append(eid)

    extra_threat_by_id: Dict[str, bool] = {}
    if missing_event_ids:
        try:
            with db.get_connection() as conn:
                placeholders = ",".join("?" for _ in missing_event_ids)
                rows = conn.execute(
                    f"SELECT event_id, is_threat FROM scan_events WHERE event_id IN ({placeholders})",
                    missing_event_ids,
                ).fetchall()
                extra_threat_by_id = {r["event_id"]: bool(r["is_threat"]) for r in rows}
        except Exception:
            extra_threat_by_id = {}

    for inc in incidents:
        inc_id = inc.get("incident_id")
        if not inc_id:
            continue
        if str(inc.get("status", "")).upper() in inactive_statuses:
            continue
        inc_event_ids = inc.get("event_ids") or []
        inc_threat_eids = [
            eid
            for eid in inc_event_ids
            if (events_by_id.get(eid) or {}).get("is_threat") or extra_threat_by_id.get(eid, False)
        ]
        # Ignore legacy incidents created from benign scans with zero confirmed threat events
        if not inc_threat_eids:
            continue
        if any(_indicator_matches_target(ind, normalized_url, hostname) for ind in (inc.get("indicators") or [])):
            matched_threat_event_ids.update(inc_threat_eids)
            if inc_id not in seen_inc:
                seen_inc.add(inc_id)
                matched_incidents.append(inc_id)

    threat_event_matches = len(matched_threat_event_ids)
    has_confirmed_match = threat_event_matches > 0

    return {
        "available": True,
        "matched": has_confirmed_match,
        "threat_matches": threat_event_matches,
        "incident_ids": matched_incidents[:10] if has_confirmed_match else [],
        "status": "MATCHED_THREAT" if has_confirmed_match else "NO_THREAT_RECORDS",
    }


def classify_six_state(
    *,
    normalized_url: str,
    prediction: str,
    risk_score: Optional[float],
    confidence: Optional[float],
    reasons: List[str],
    threat_intel: Dict[str, Any],
    user_blocked_domain: Optional[str] = None,
    gov_restricted_domain: Optional[str] = None,
    strict_mode: bool = False,
    lexical_signals: Optional[Dict[str, Any]] = None,
    protected_google_origin: bool = False,
) -> Dict[str, Any]:
    """Compute the authoritative six-state verification result."""
    if user_blocked_domain:
        return {
            "classification": "MALICIOUS",
            "state": "MALICIOUS",
            "user_blocked": True,
            "government_restricted": False,
            "block_source": "USER_CONFIGURED_BLOCKLIST",
            "matched_domain": user_blocked_domain,
            "should_block": True,
            "should_warn": False,
        }

    if gov_restricted_domain:
        return {
            "classification": "GOVERNMENT_RESTRICTED",
            "state": "GOVERNMENT_RESTRICTED",
            "user_blocked": False,
            "government_restricted": True,
            "block_source": "GOVERNMENT_RESTRICTED",
            "matched_domain": gov_restricted_domain,
            "should_block": True,
            "should_warn": False,
        }

    pred_upper = str(prediction or "").upper()
    is_ml_threat = pred_upper in {"PHISHING", "MALICIOUS", "ATTACK"}
    ti_matched = bool(threat_intel.get("matched"))
    ti_source = str(threat_intel.get("source") or "").lower()
    is_https = normalized_url.lower().startswith("https://")
    score_val = float(risk_score) if isinstance(risk_score, (int, float)) else 0.0
    conf_val = float(confidence) if isinstance(confidence, (int, float)) else 0.0
    signals = lexical_signals or {"indicator_count": 0, "strong_indicator": False}
    ind_count = int(signals.get("indicator_count", 0))
    strong_ind = bool(signals.get("strong_indicator", False))

    # Exact-origin safeguard for official HTTPS Google/Gmail services:
    # prevent ML-only lexical false positives (and legacy poisoned incidents) from blocking
    # Gmail/Google Auth, while still honoring confirmed Google Safe Browsing hits.
    if protected_google_origin and ti_source != "google_safe_browsing_v5":
        return {
            "classification": "TRUSTED" if (is_https and score_val <= 20.0 and conf_val >= 0.8 and not is_ml_threat) else "SAFE",
            "state": "TRUSTED" if (is_https and score_val <= 20.0 and conf_val >= 0.8 and not is_ml_threat) else "SAFE",
            "user_blocked": False,
            "government_restricted": False,
            "block_source": None,
            "matched_domain": None,
            "should_block": False,
            "should_warn": False,
        }

    # Confirmed malicious: strong/multi lexical threat or confirmed TI hit with elevated score
    confirmed_threshold = 50.0 if strict_mode else 65.0
    strong_threshold = 50.0 if strict_mode else 70.0
    has_confirmed_ml_block = is_ml_threat and (
        (strong_ind and score_val >= strong_threshold) or (ind_count >= 2 and score_val >= confirmed_threshold)
    )
    if has_confirmed_ml_block or (ti_matched and score_val >= 50.0):
        return {
            "classification": "MALICIOUS",
            "state": "MALICIOUS",
            "user_blocked": False,
            "government_restricted": False,
            "block_source": "ML_AND_THREAT_INTEL" if ti_matched else "ML_CLASSIFIER",
            "matched_domain": None,
            "should_block": True,
            "should_warn": False,
        }

    # Suspicious: ML-flagged with partial indicators or confirmed threat intel below block threshold
    if (is_ml_threat and ind_count >= 1) or ti_matched:
        return {
            "classification": "SUSPICIOUS",
            "state": "SUSPICIOUS",
            "user_blocked": False,
            "government_restricted": False,
            "block_source": None,
            "matched_domain": None,
            "should_block": False,
            "should_warn": True,
        }

    # Unverified: missing TI records cannot prove safety when ML flagged without phishing indicators
    # OR when URL has elevated ambiguity / non-HTTPS unknown destination
    ti_available = bool(threat_intel.get("available"))
    if (
        (is_ml_threat and ind_count == 0 and not ti_matched)
        or (not ti_available and score_val >= 30.0)
        or score_val >= 45.0
        or (not is_https and score_val >= 30.0)
    ):
        return {
            "classification": "UNVERIFIED",
            "state": "UNVERIFIED",
            "user_blocked": False,
            "government_restricted": False,
            "block_source": None,
            "matched_domain": None,
            "should_block": False,
            "should_warn": bool(strict_mode or is_ml_threat),
        }

    # Trusted vs Safe for clean ML BENIGN HTTPS sites
    if is_https and score_val <= 20.0 and conf_val >= 0.8:
        state_name = "TRUSTED"
    else:
        state_name = "SAFE"

    return {
        "classification": state_name,
        "state": state_name,
        "user_blocked": False,
        "government_restricted": False,
        "block_source": None,
        "matched_domain": None,
        "should_block": False,
        "should_warn": False,
    }


@verify_bp.route("/api/url/verify", methods=["POST"])
def verify_url_endpoint():
    """Verify a URL via custom blocklist, government restrictions, Threat Intel, and ML."""
    if not request.is_json:
        return jsonify(
            {
                "module": "url",
                "error": "Request Content-Type must be application/json with a 'url' field.",
            }
        ), 400

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"module": "url", "error": "Malformed JSON payload."}), 400

    normalized_url, hostname, url_err = normalize_verification_url(payload.get("url"))
    if url_err or not normalized_url or not hostname:
        return jsonify({"module": "url", "error": url_err or "Invalid URL."}), 400

    custom_blocklist = payload.get("custom_blocklist") if isinstance(payload.get("custom_blocklist"), list) else []
    explicit_gov = payload.get("government_restricted") if isinstance(payload.get("government_restricted"), list) else []
    strict_mode = bool(payload.get("strict_mode", False))
    country_code = str(payload.get("country_code") or "").strip().upper()

    # Check explicit custom blocklist first, then persisted user-reported Not Legitimate blocks
    user_matched = find_domain_match(hostname, custom_blocklist)
    db_user_block = None if user_matched else db.is_user_blocked_url(normalized_url, hostname)
    if db_user_block:
        user_matched = db_user_block.get("domain") or hostname

    # Check explicit/JSON gov restrictions and SQLite approved government restrictions
    gov_domains = get_configured_government_restrictions(explicit_gov)
    gov_matched = None if user_matched else find_domain_match(hostname, gov_domains)
    db_gov_match = None
    if not user_matched and not gov_matched and country_code:
        try:
            from integration.verification.government_restrictions import check_government_restriction

            db_gov_match = check_government_restriction(normalized_url, country_code)
            if db_gov_match and not db_gov_match.get("conflict"):
                gov_matched = db_gov_match.get("target") or hostname
        except Exception:
            db_gov_match = None

    # Check persisted false-positive allowlist (only when not blocked by user or gov registry)
    fp_allow = None
    if not user_matched and not gov_matched:
        fp_allow = db.is_false_positive_allowlisted(normalized_url, hostname)

    threat_intel = _lookup_threat_intelligence(normalized_url, hostname)

    # Optional Google Safe Browsing v5 lookup when GOOGLE_SAFE_BROWSING_API_KEY is configured
    gsb_hit = None
    if not user_matched and not gov_matched and not fp_allow and os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip():
        try:
            from integration.verification.intel_providers import GoogleSafeBrowsingProvider

            gsb = GoogleSafeBrowsingProvider()
            if gsb.is_configured():
                res = gsb.lookup(normalized_url)
                if isinstance(res, dict) and res.get("matched"):
                    gsb_hit = res
                    threat_intel = {
                        **threat_intel,
                        "matched": True,
                        "source": "google_safe_browsing_v5",
                        "threat_types": res.get("threat_types", []),
                    }
        except Exception:
            gsb_hit = None

    if user_matched or gov_matched:
        # Blocklist-only enforcement without ML scoring -> risk_score is None (UI displays NOT SCORED)
        prediction = "BLOCKED"
        confidence = None
        risk_score: Optional[float] = None
        model_version = "policy_override_v1"
        reasons = [
            f'Domain "{user_matched}" is explicitly blocked by user blocklist or Not Legitimate report.'
            if user_matched
            else f'Domain "{gov_matched}" is listed in configured government restriction registry.'
        ]
        lexical_signals = None
        adapted = None
    elif fp_allow:
        prediction = "BENIGN"
        confidence = 1.0
        risk_score = 0.0
        model_version = "fp_allowlist_v1"
        reasons = [
            f'Domain "{fp_allow.get("domain") or hostname}" was verified as safe via analyst/user false-positive feedback.'
        ]
        lexical_signals = None
        adapted = None
    elif gsb_hit:
        prediction = "PHISHING"
        confidence = 0.95
        risk_score = 95.0
        model_version = "google_safe_browsing_v5"
        reasons = [
            f"Google Safe Browsing v5 flagged this URL ({', '.join(gsb_hit.get('threat_types') or ['THREAT'])})."
        ]
        lexical_signals = _extract_lexical_signals(normalized_url, hostname)
        adapted = {
            "module": "url",
            "prediction": prediction,
            "risk_score": risk_score,
            "confidence": confidence,
            "reasons": reasons,
            "model_version": model_version,
        }
    else:
        if _URL_PREDICTOR is None:
            return jsonify({"module": "url", "error": "URL classification model is unavailable."}), 503
        try:
            raw_ml = _URL_PREDICTOR(normalized_url)
            adapted = adapt_scan_response(raw_ml, "url")
        except (ValueError, TypeError) as exc:
            return jsonify({"module": "url", "error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"module": "url", "error": f"URL verification error: {exc}"}), 500

        prediction = adapted["prediction"]
        confidence = adapted["confidence"]
        raw_score = adapted.get("risk_score")
        risk_score = round(max(0.0, min(100.0, float(raw_score))), 2) if isinstance(raw_score, (int, float)) else None
        model_version = adapted["model_version"]
        reasons = list(adapted.get("reasons") or [])
        lexical_signals = _extract_lexical_signals(normalized_url, hostname)

    if fp_allow:
        verdict = {
            "classification": "SAFE",
            "state": "SAFE",
            "user_blocked": False,
            "government_restricted": False,
            "block_source": None,
            "matched_domain": None,
            "should_block": False,
            "should_warn": False,
        }
    else:
        verdict = classify_six_state(
            normalized_url=normalized_url,
            prediction=prediction,
            risk_score=risk_score,
            confidence=confidence,
            reasons=reasons,
            threat_intel=threat_intel,
            user_blocked_domain=user_matched,
            gov_restricted_domain=gov_matched,
            strict_mode=strict_mode,
            lexical_signals=lexical_signals,
            protected_google_origin=is_protected_google_exact_url(normalized_url, hostname),
        )
        if (
            is_protected_google_exact_url(normalized_url, hostname)
            and not user_matched
            and not gov_matched
            and not gsb_hit
            and str(prediction or "").upper() in {"PHISHING", "MALICIOUS", "ATTACK"}
        ):
            reasons.append(
                "Protected official Google/Gmail HTTPS origin; ML-only lexical score did not trigger blocking."
            )

    if adapted is not None:
        # Only escalate confirmed threats (MALICIOUS / GOVERNMENT_RESTRICTED) as Threat Intelligence incidents.
        # Unconfirmed SUSPICIOUS / UNVERIFIED warnings must not create threat incidents or poison apex domains.
        intel_payload = dict(adapted)
        if verdict["classification"] not in {"MALICIOUS", "GOVERNMENT_RESTRICTED"}:
            intel_payload["prediction"] = "BENIGN"
        try:
            intel_res = process_scan_for_intelligence(
                module="url",
                raw_input=normalized_url,
                response_payload=intel_payload,
                explainability=None,
                target_summary=normalized_url[:120],
            )
            emit_scan_and_incident_updates(intel_res)
        except Exception:
            pass

    return jsonify(
        {
            "module": "url",
            "verified": True,
            "url": normalized_url,
            "normalized_url": normalized_url,
            "domain": hostname,
            "prediction": prediction,
            "confidence": confidence,
            "risk_score": risk_score,
            "reasons": reasons,
            "model_version": model_version,
            "threat_intelligence": threat_intel,
            **verdict,
        }
    ), 200
