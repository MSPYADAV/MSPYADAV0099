"""Transparent detection and redaction rules used by LogLens."""
from __future__ import annotations

import re

import pandas as pd

_REDACTION_RULES = (
    (re.compile(r"(?i)(password|passwd|pwd)(\s*[=:]\s*)([^\s,;]+)"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)(api[_-]?key|access[_-]?token|auth(?:orization)?)(\s*[=:]\s*)([^\s,;]+)"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]+=*"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[REDACTED_IP]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
)

SUSPICIOUS_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("Authentication failure", re.compile(r"\b(?:failed (?:login|authentication)|invalid (?:password|credentials)|login failed)\b", re.I), "high"),
    ("Privilege escalation", re.compile(r"\b(privilege escalation|sudo\s+|unauthori[sz]ed access)\b", re.I), "high"),
    ("Injection indicator", re.compile(r"(?:\bunion\s+select\b|\bdrop\s+table\b|<script\b|\.\./)", re.I), "high"),
    ("Credential exposure", re.compile(r"\b(password|api[_-]?key|secret|access[_-]?token)\s*[=:]", re.I), "medium"),
)


def redact_text(value: str) -> str:
    """Return a display-safe version of a log message."""
    redacted = value
    for pattern, replacement in _REDACTION_RULES:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def enrich_events(events: pd.DataFrame, auth_failure_threshold: int = 3) -> pd.DataFrame:
    """Add redacted text and rule-based alerts; no opaque scoring is used."""
    result = events.copy()
    result["redacted_message"] = result["message"].astype(str).map(redact_text)
    alerts: list[list[str]] = []
    risk: list[str] = []
    for message in result["message"].astype(str):
        matched = [(name, level) for name, pattern, level in SUSPICIOUS_RULES if pattern.search(message)]
        alerts.append([name for name, _ in matched])
        risk.append("high" if any(level == "high" for _, level in matched) else "medium" if matched else "none")
    result["alerts"] = alerts
    result["risk"] = risk
    failures = result["message"].astype(str).str.contains(SUSPICIOUS_RULES[0][1], na=False)
    if failures.sum() >= auth_failure_threshold:
        result.loc[failures, "alerts"] = result.loc[failures, "alerts"].map(lambda items: sorted(set(items + ["Repeated authentication failures"])))
        result.loc[failures, "risk"] = "high"
    return result


def filter_events(events: pd.DataFrame, severities: list[str], query: str = "") -> pd.DataFrame:
    """Filter by severity and a case-insensitive safe text search."""
    filtered = events[events["severity"].isin(severities)].copy()
    if query.strip():
        filtered = filtered[filtered["redacted_message"].str.contains(query.strip(), case=False, regex=False, na=False)]
    return filtered
