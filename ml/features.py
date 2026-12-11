"""Reusable lexical and structural URL feature extraction for training and inference."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

PHISHING_KEYWORDS: tuple[str, ...] = (
    "login",
    "verify",
    "bank",
    "secure",
    "update",
    "kyc",
    "upi",
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "club",
        "online",
        "site",
        "website",
        "space",
        "info",
        "biz",
        "click",
        "link",
        "work",
        "live",
        "rest",
        "cyou",
        "cfd",
        "sbs",
        "icu",
        "buzz",
        "cc",
        "pw",
        "ru",
        "su",
        "zip",
        "mov",
    }
)

URL_FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "hostname_length",
    "dot_count",
    "subdomain_count",
    "hyphen_count",
    "has_at_symbol",
    "is_ip_host",
    "is_https",
    "is_suspicious_tld",
    "digit_ratio",
    "phishing_keyword_count",
)


@dataclass(frozen=True)
class ParsedUrlSignals:
    """Extracted lexical feature dictionary and human-readable metadata for a URL."""

    features: dict[str, float]
    matched_keywords: tuple[str, ...]
    tld: str
    hostname: str


def normalize_url(url: str) -> tuple[str, str]:
    """Strip whitespace and ensure a scheme exists before parsing, returning (raw, parseable)."""
    raw = (url or "").strip()
    if not raw:
        return "", ""
    if raw.startswith("//"):
        return raw, f"http:{raw}"
    if "://" not in raw:
        return raw, f"http://{raw}"
    return raw, raw


def _safe_urlsplit(parseable_url: str) -> tuple[str, str]:
    """Return lowercased (scheme, hostname) safely even on malformed URLs."""
    if not parseable_url:
        return "", ""
    try:
        parts = urlsplit(parseable_url)
        scheme = (parts.scheme or "").lower()
        hostname = (parts.hostname or "").lower().rstrip(".")
        return scheme, hostname
    except ValueError:
        without_scheme = parseable_url.split("://", 1)[-1]
        authority = without_scheme.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        host_part = authority.rsplit("@", 1)[-1].split(":", 1)[0].lower().rstrip(".")
        scheme = parseable_url.split("://", 1)[0].lower() if "://" in parseable_url else ""
        return scheme, host_part


def _is_ip_address(hostname: str) -> bool:
    """Return True if hostname is an IPv4 or IPv6 literal."""
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def extract_url_signals(url: str) -> ParsedUrlSignals:
    """Extract lexical and structural URL features strictly from the raw URL string."""
    raw_url, parseable_url = normalize_url(url)
    scheme, hostname = _safe_urlsplit(parseable_url)
    lowered_url = raw_url.lower()

    is_ip = _is_ip_address(hostname)
    host_labels = [part for part in hostname.split(".") if part]
    tld = host_labels[-1] if (host_labels and not is_ip) else ""
    effective_labels = host_labels[1:] if (host_labels and host_labels[0] == "www") else host_labels
    subdomain_count = 0 if (is_ip or len(effective_labels) <= 2) else len(effective_labels) - 2

    digit_count = sum(ch.isdigit() for ch in raw_url)
    digit_ratio = round(digit_count / max(len(raw_url), 1), 6)

    matched_keywords = tuple(kw for kw in PHISHING_KEYWORDS if kw in lowered_url)

    features: dict[str, float] = {
        "url_length": float(len(raw_url)),
        "hostname_length": float(len(hostname)),
        "dot_count": float(raw_url.count(".")),
        "subdomain_count": float(subdomain_count),
        "hyphen_count": float(raw_url.count("-")),
        "has_at_symbol": float(int("@" in raw_url)),
        "is_ip_host": float(int(is_ip)),
        "is_https": float(int(scheme == "https")),
        "is_suspicious_tld": float(int(tld in SUSPICIOUS_TLDS)),
        "digit_ratio": float(digit_ratio),
        "phishing_keyword_count": float(len(matched_keywords)),
    }
    return ParsedUrlSignals(
        features=features,
        matched_keywords=matched_keywords,
        tld=tld,
        hostname=hostname,
    )


def extract_url_features(url: str) -> list[float]:
    """Return ordered feature vector aligned with URL_FEATURE_NAMES."""
    signals = extract_url_signals(url)
    return [signals.features[name] for name in URL_FEATURE_NAMES]


def describe_url_feature(
    feature_name: str,
    value: float,
    impact_score: float,
    signals: ParsedUrlSignals,
) -> tuple[str, str]:
    """Format (display_value, plain_english_description) for an extracted URL signal."""
    risk_up = impact_score > 0

    if feature_name == "url_length":
        display = str(int(value))
        if risk_up and value >= 55:
            return display, f"Long URL ({display} chars) increases phishing suspicion."
        if risk_up:
            return display, f"URL length ({display} chars) contributed slightly to risk alongside other signals."
        return display, f"Short/standard URL length ({display} chars) looks benign."

    if feature_name == "hostname_length":
        display = str(int(value))
        if risk_up and value >= 25:
            return display, f"Long hostname ({display} chars) often indicates spoofed subdomains."
        if risk_up:
            return display, f"Hostname length ({display} chars) had minor positive risk contribution."
        return display, f"Concise hostname length ({display} chars) is typical of legitimate domains."

    if feature_name == "dot_count":
        display = str(int(value))
        if risk_up and value >= 3:
            return display, f"URL contains {display} dots, consistent with nested spoofing structures."
        if risk_up:
            return display, f"URL dot count ({display}) contributed modestly to the risk score."
        return display, f"URL dot count ({display}) is within normal bounds."

    if feature_name == "subdomain_count":
        display = str(int(value))
        if int(value) >= 2 and risk_up:
            return display, f"Multiple subdomains ({display}) can mimic trusted brand prefixes."
        if int(value) == 1 and risk_up:
            return display, "Non-www subdomain present, which is sometimes used to spoof brands."
        if risk_up:
            return display, f"Subdomain structure ({display} subdomains) contributed to elevated risk."
        return display, f"Subdomain depth ({display}) aligns with normal domains."

    if feature_name == "hyphen_count":
        display = str(int(value))
        if int(value) > 0:
            return display, f"Contains {display} hyphen(s), frequently used in lookalike phishing domains."
        return display, "No hyphens detected in the URL."

    if feature_name == "has_at_symbol":
        present = bool(int(value))
        display = "True" if present else "False"
        if present:
            return display, "Contains '@' symbol, which can obscure the true destination host."
        return display, "No '@' credential-masking symbol present."

    if feature_name == "is_ip_host":
        present = bool(int(value))
        display = "True" if present else "False"
        if present:
            return display, "Uses a raw IP address instead of a registered domain name."
        return display, "Uses a standard domain hostname rather than a raw IP address."

    if feature_name == "is_https":
        present = bool(int(value))
        display = "True" if present else "False"
        if not present:
            return display, "Uses unencrypted HTTP instead of HTTPS."
        if risk_up:
            return display, "Uses HTTPS, though other URL signals indicate phishing risk."
        return display, "Uses HTTPS encryption."

    if feature_name == "is_suspicious_tld":
        present = bool(int(value))
        display = f"True (.{signals.tld})" if present and signals.tld else ("True" if present else "False")
        if present:
            return display, f"Top-level domain '.{signals.tld}' is commonly abused in phishing campaigns."
        return display, "Top-level domain is not on the high-abuse TLD list."

    if feature_name == "digit_ratio":
        display = f"{value:.2%}"
        if risk_up and value >= 0.08:
            return display, f"Digit density ({display}) is elevated, common in auto-generated scam URLs."
        if risk_up and value > 0:
            return display, f"Contains numeric characters ({display} of URL), slightly raising suspicion."
        return display, f"Low digit density ({display}) in the URL."

    if feature_name == "phishing_keyword_count":
        count = int(value)
        kw_list = ", ".join(signals.matched_keywords)
        display = f"{count} ({kw_list})" if kw_list else "0"
        if count > 0:
            return display, f"Contains high-risk phishing/scam keyword(s): {kw_list}."
        return display, "No high-risk login, banking, KYC, or UPI lure keywords detected."

    return str(value), f"Feature '{feature_name}' contributed {impact_score:+.3f} to risk log-odds."
