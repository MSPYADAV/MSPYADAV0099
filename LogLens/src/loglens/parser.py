"""Safe, format-tolerant application-log parsing."""
from __future__ import annotations

import re
from io import StringIO

import pandas as pd

SEVERITIES = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
_LINE_PATTERN = re.compile(
    r"^\s*(?P<timestamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s*(?:\[[^\]]+\]\s*)?(?:[-|:]\s*)?"
    r"(?:\[(?P<bracket_level>DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL|FATAL)\]|(?P<level>DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL|FATAL))?"
    r"\s*(?:[-|:]\s*)?(?P<message>.*)$",
    re.IGNORECASE,
)


def _normalise_severity(value: str | None) -> str:
    mapping = {"WARN": "WARNING", "FATAL": "CRITICAL"}
    value = (value or "INFO").upper()
    return mapping.get(value, value if value in SEVERITIES else "INFO")


def parse_log_text(content: str) -> pd.DataFrame:
    """Convert plaintext logs to a predictable DataFrame without discarding lines."""
    rows: list[dict[str, object]] = []
    for line_number, raw_line in enumerate(StringIO(content), start=1):
        raw_line = raw_line.rstrip("\r\n")
        if not raw_line.strip():
            continue
        match = _LINE_PATTERN.match(raw_line)
        if match:
            groups = match.groupdict()
            timestamp = pd.to_datetime(groups["timestamp"], errors="coerce", utc=True)
            message = groups["message"].strip() or raw_line
            severity = _normalise_severity(groups["bracket_level"] or groups["level"])
        else:
            timestamp, severity, message = pd.NaT, "INFO", raw_line
        rows.append(
            {"line_number": line_number, "timestamp": timestamp, "severity": severity, "message": message}
        )
    return pd.DataFrame(rows, columns=["line_number", "timestamp", "severity", "message"])
