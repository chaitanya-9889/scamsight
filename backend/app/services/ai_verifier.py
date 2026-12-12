"""Resilient Layer 2 semantic scam verifier powered by the Gemini REST API."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any

import httpx
from dotenv import load_dotenv

from ..database import ENV_PATH
from ..schemas.whois import WhoisResponse

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"
AI_TIMEOUT_SECONDS = 6.0

load_dotenv(dotenv_path=ENV_PATH, override=False)

SYSTEM_PROMPT = """You are ScamSight's Layer 2 cybersecurity analyst evaluating SMS, email, and URL submissions strictly from first principles using behavioral intent and technical context.

Rules:
- Never rely on hardcoded company, bank, app, or government allowlists; scammers impersonate real organizations.
- Step 1 — Check for a concrete Attack Vector / Exploitation Mechanism. Look for at least one actionable vector:
  1) A clickable phishing, lookalike, shortened, or unofficial URL, or an .apk / executable download prompt
  2) A personal mobile/cellular number, unofficial callback number, email address, or messaging handle (e.g., WhatsApp) urging the victim to call or contact under threat, fake refund/invoice bait, or prize lure (do NOT confuse standard 1800 toll-free dispute helplines inside passive bank receipts with callback scams)
  3) A request asking the recipient to reply with, enter, or share an OTP, PIN, password, card/KYC details, pay a fee, or install remote-access software
- Step 2 — Apply these universal intent classifications:
  * Benign Outbound OTP / 2FA Delivery (Low Risk, 0-20): Messages that deliver a one-time code or password and warn the user NOT to share it, with NO external link, NO callback phone number, and NO request to reply. Note that a leading '<#>' tag paired with a trailing 11-character alphanumeric hash is standard Android SMS Retriever API autofill syntax—NEVER classify it as obfuscation or malware, and NEVER treat genuine "Do not share / Keep to yourself" warnings as "reverse psychology".
  * Passive Transactional / Informational Alerts (Low Risk, 0-25): Past-tense debit/credit receipts containing masked account IDs (e.g., A/C X1234), transaction reference/UTR numbers, and an optional standard toll-free 1800 dispute helpline ("If not u? call 1800..."), as well as neutral parcel delivery updates, appointment reminders, or official informational notices—with NO external phishing URL, NO APK, and NO demand for OTP, PIN, or payment.
  * True Phishing / Scam / Social Engineering (High Risk, 70-100): Messages combining an actionable attack vector (unofficial link, .apk download, personal/unofficial callback lure, payment/transfer demand, or credential/OTP harvesting prompt) with deception, artificial urgency, threats (account block, suspension, legal/court action, KYC expiry), or unrealistic rewards.
- For URL submissions, factor in provided WHOIS domain age/registrar and Layer 1 lexical context.

Return strictly valid JSON matching this schema:
{
  "risk_score": <integer 0-100>,
  "verdict_summary": "<1 concise plain-English sentence explaining the intent verdict>",
  "signals": [
    {
      "feature_name": "<short snake_case signal identifier>",
      "feature_value": "<concise observed evidence value>",
      "impact_score": <float strictly between -1.0 and +1.0: negative for safe/benign cues, positive for genuine risk drivers>,
      "description": "<1 clear plain-English explanation>"
    }
  ]
}
Include 2 to 4 signals, each with impact_score strictly in [-1.0, +1.0]."""


@dataclass(frozen=True)
class AIVerificationResult:
    """Validated Layer 2 semantic verification verdict and explainable signals."""

    risk_score: int
    verdict_summary: str
    signals: list[dict[str, Any]]


def _get_gemini_config() -> tuple[str, str]:
    """Read Gemini API key and model dynamically without logging or exposing secrets."""
    api_key = (os.getenv("GEMINI_API_KEY") or "").strip()
    model = (os.getenv("GEMINI_MODEL") or DEFAULT_GEMINI_MODEL).strip()
    return api_key, model or DEFAULT_GEMINI_MODEL


def _build_user_prompt(
    channel: str,
    content: str,
    layer1_score: int | None = None,
    layer1_features: list[dict[str, Any]] | None = None,
    whois_resp: WhoisResponse | None = None,
) -> str:
    # Avoid anchoring Gemini to noisy Layer 1 TF-IDF scores on SMS/email channels.
    if channel == "url":
        top_reasons = [
            f"{f.get('feature_name')}={f.get('feature_value')} ({f.get('impact_score')})"
            for f in (layer1_features or [])[:4]
        ]
        whois_summary = "Unavailable"
        if whois_resp is not None:
            whois_summary = (
                f"domain={whois_resp.domain}, status={whois_resp.status}, "
                f"domain_age_days={whois_resp.domain_age_days}, registrar={whois_resp.registrar}"
            )
        score_line = (
            f"Layer 1 URL lexical preliminary score: {layer1_score}/100\n"
            if layer1_score is not None
            else ""
        )
        return (
            f"Channel: url\n"
            f"{score_line}"
            f"Layer 1 URL signals: {', '.join(top_reasons) or 'none'}\n"
            f"WHOIS enrichment: {whois_summary}\n"
            f"Submitted URL:\n\"\"\"\n{content[:4000]}\n\"\"\""
        )

    return (
        f"Channel: {channel}\n"
        f"Evaluate independently from first principles.\n"
        f"Submitted content:\n\"\"\"\n{content[:4000]}\n\"\"\""
    )


def _strip_markdown_fences(raw_text: str) -> str:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    return cleaned


def _parse_gemini_payload(data: dict[str, Any]) -> AIVerificationResult | None:
    candidates = data.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        return None

    parts = ((candidates[0] or {}).get("content") or {}).get("parts")
    if not isinstance(parts, list) or not parts:
        return None

    raw_text = (parts[0] or {}).get("text")
    if not isinstance(raw_text, str) or not raw_text.strip():
        return None

    parsed = json.loads(_strip_markdown_fences(raw_text))
    if not isinstance(parsed, dict):
        return None

    raw_score = parsed.get("risk_score")
    if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
        return None
    risk_score = max(0, min(100, int(round(float(raw_score)))))

    verdict_summary = str(parsed.get("verdict_summary") or "").strip()
    if not verdict_summary:
        return None

    raw_signals = parsed.get("signals")
    if not isinstance(raw_signals, list) or not raw_signals:
        return None

    cleaned_signals: list[dict[str, Any]] = []
    for item in raw_signals[:4]:
        if not isinstance(item, dict):
            continue
        feat_name = str(item.get("feature_name") or "").strip()
        feat_val = str(item.get("feature_value") or "").strip()
        desc = str(item.get("description") or "").strip()
        raw_impact = item.get("impact_score")
        if not feat_name or not feat_val or not desc:
            continue
        if isinstance(raw_impact, bool) or not isinstance(raw_impact, (int, float)):
            continue
        normalized_impact = max(-1.0, min(1.0, round(float(raw_impact), 4)))
        cleaned_signals.append(
            {
                "feature_name": feat_name[:120],
                "feature_value": feat_val[:255],
                "impact_score": normalized_impact,
                "description": desc,
            }
        )

    if len(cleaned_signals) < 2:
        return None

    return AIVerificationResult(
        risk_score=risk_score,
        verdict_summary=verdict_summary,
        signals=cleaned_signals,
    )


def verify_with_gemini(
    channel: str,
    content: str,
    layer1_score: int | None = None,
    layer1_features: list[dict[str, Any]] | None = None,
    whois_resp: WhoisResponse | None = None,
    timeout_seconds: float = AI_TIMEOUT_SECONDS,
) -> AIVerificationResult | None:
    """Call Gemini REST API with a 6s timeout; return None gracefully on any error."""
    api_key, model = _get_gemini_config()
    if not api_key:
        return None

    endpoint = f"{GEMINI_API_BASE}/{model}:generateContent"
    headers = {
        "x-goog-api-key": api_key,
        "Content-Type": "application/json",
    }
    request_body = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [
            {
                "role": "user",
                "parts": [
                    {
                        "text": _build_user_prompt(
                            channel=channel,
                            content=content,
                            layer1_score=layer1_score,
                            layer1_features=layer1_features,
                            whois_resp=whois_resp,
                        )
                    }
                ],
            }
        ],
        "generationConfig": {
            "temperature": 0.0,
            "responseMimeType": "application/json",
            "responseSchema": {
                "type": "OBJECT",
                "properties": {
                    "risk_score": {"type": "INTEGER"},
                    "verdict_summary": {"type": "STRING"},
                    "signals": {
                        "type": "ARRAY",
                        "items": {
                            "type": "OBJECT",
                            "properties": {
                                "feature_name": {"type": "STRING"},
                                "feature_value": {"type": "STRING"},
                                "impact_score": {"type": "NUMBER"},
                                "description": {"type": "STRING"},
                            },
                            "required": [
                                "feature_name",
                                "feature_value",
                                "impact_score",
                                "description",
                            ],
                        },
                    },
                },
                "required": ["risk_score", "verdict_summary", "signals"],
            },
        },
    }

    try:
        with httpx.Client(timeout=timeout_seconds) as client:
            response = client.post(endpoint, headers=headers, json=request_body)
        if response.status_code != 200:
            return None
        result = _parse_gemini_payload(response.json())
        if result is not None:
            print(f"AI Verifier: used {model} -> score={result.risk_score}", flush=True)
        return result
    except (httpx.HTTPError, ValueError, TypeError, KeyError, json.JSONDecodeError, Exception):
        return None
