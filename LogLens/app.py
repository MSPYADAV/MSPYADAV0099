from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).parent / "src"))
from loglens.parser import SEVERITIES, parse_log_text  # noqa: E402
from loglens.security import filter_events, enrich_events  # noqa: E402

st.set_page_config(page_title="LogLens", page_icon="🔎", layout="wide")
st.title("🔎 LogLens")
st.caption("Local, rule-based application-log analysis. Uploaded data is processed only in this Streamlit session.")

upload = st.file_uploader("Upload a .log or .txt file", type=["log", "txt"])
if not upload:
    st.info("Upload a log file to begin. A sample file is available in `sample_data/`.")
    st.stop()
try:
    text = upload.getvalue().decode("utf-8", errors="replace")
    events = enrich_events(parse_log_text(text))
except Exception as exc:
    st.error(f"Unable to analyse the file: {exc}")
    st.stop()

if events.empty:
    st.warning("The uploaded file contained no non-empty log lines.")
    st.stop()

with st.sidebar:
    st.header("Filters")
    selected = st.multiselect("Severity", SEVERITIES, default=list(SEVERITIES))
    query = st.text_input("Search redacted messages")
filtered = filter_events(events, selected, query)

total_alerts = int(events["alerts"].map(len).sum())
critical_count = int((events["severity"] == "CRITICAL").sum())
error_count = int((events["severity"] == "ERROR").sum())
cols = st.columns(4)
cols[0].metric("Events", len(events))
cols[1].metric("Errors", error_count)
cols[2].metric("Critical", critical_count)
cols[3].metric("Rule alerts", total_alerts)

left, right = st.columns(2)
with left:
    st.subheader("Events by severity")
    st.bar_chart(events["severity"].value_counts().reindex(SEVERITIES, fill_value=0))
with right:
    st.subheader("Rule alerts")
    alert_counts = events.explode("alerts").query("alerts.notna() and alerts != ''")["alerts"].value_counts()
    if alert_counts.empty:
        st.success("No suspicious patterns matched the documented rules.")
    else:
        st.bar_chart(alert_counts)

st.subheader("Filtered events")
display = filtered[["line_number", "timestamp", "severity", "redacted_message", "risk", "alerts"]].copy()
display["alerts"] = display["alerts"].map(", ".join)
st.dataframe(display, use_container_width=True, hide_index=True)
csv = display.to_csv(index=False).encode("utf-8")
st.download_button("Download filtered report (CSV)", csv, "loglens-report.csv", "text/csv")

with st.expander("Detection rules"):
    st.markdown("- Authentication failure: failed login/authentication or invalid credentials\n- Repeated authentication failures: 3+ failures in one uploaded file\n- Privilege escalation: `sudo`, escalation, or unauthorized-access wording\n- Injection indicators: SQL injection, script tags, or path traversal\n- Credential exposure: password, key, secret, or token assignments")
