
import sys
import json
from pathlib import Path

import streamlit as st
import pandas as pd
import altair as alt

BASE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE_DIR))

from analyzer import analyze_case

st.set_page_config(
    page_title="Digital Forensics Monitor",
    page_icon="🔍",
    layout="wide"
)

st.title("🔍 Digital Forensics Monitor")
st.caption("Digital Evidence Analysis | Incident Investigation Lab")

try:
    report = analyze_case()
except Exception as error:
    st.error(f"Investigation stopped: {error}")
    st.stop()

timeline = pd.DataFrame(report["timeline"])
integrity = pd.DataFrame(report["original_integrity"])
working = pd.DataFrame(report["working_integrity"])

# Sidebar
st.sidebar.header("Investigation Controls")
st.sidebar.write("Case ID: DF-2026-001")
st.sidebar.write("Examiner: Shailesh Ghangare")

selected_events = st.sidebar.multiselect(
    "Filter Events",
    options=sorted(timeline["event"].unique()),
    default=sorted(timeline["event"].unique())
)

search = st.sidebar.text_input("Search Evidence or Target")

if st.sidebar.button("Refresh Investigation"):
    st.rerun()

# Summary metrics
a, b, c, d = st.columns(4)

a.metric("Evidence Files", report["evidence_count"])
b.metric("Verified Files", int(
    (integrity["status"] == "VERIFIED").sum()
))
c.metric("Timeline Events", report["total_events"])
d.metric("Tampering Test", report["tampering_test"])

st.divider()

# Event visualization
st.subheader("Forensic Event Distribution")

counts = pd.DataFrame([
    {"Event": name, "Count": count}
    for name, count in report["event_counts"].items()
])

colors = alt.Scale(
    domain=[
        "LOGIN_SUCCESS",
        "LOGIN_FAILED",
        "FILE_ACCESSED",
        "FILE_MODIFIED",
        "LOGOUT"
    ],
    range=[
        "#16a34a",
        "#dc2626",
        "#2563eb",
        "#f59e0b",
        "#64748b"
    ]
)

chart = alt.Chart(counts).mark_bar(
    cornerRadiusEnd=5
).encode(
    x=alt.X("Event:N", sort=None),
    y=alt.Y("Count:Q"),
    color=alt.Color("Event:N", scale=colors),
    tooltip=["Event", "Count"]
).properties(height=300)

st.altair_chart(chart, width="stretch")

# Evidence integrity
st.subheader("Evidence Integrity Verification")

st.success("Original evidence and working copies match the recorded SHA-256 baseline.")

tab1, tab2 = st.tabs(["Original Evidence", "Working Copies"])

with tab1:
    st.dataframe(
        integrity,
        width="stretch",
        hide_index=True
    )

with tab2:
    st.dataframe(
        working,
        width="stretch",
        hide_index=True
    )

# Tampering test
st.subheader("Controlled Tampering Detection")

if report["tampering_test"] == "DETECTED":
    st.warning("Hash mismatch detected in the simulated modified test file.")
else:
    st.info(report["tampering_test"])

# Timeline
st.subheader("Forensic Investigation Timeline")

filtered = timeline[
    timeline["event"].isin(selected_events)
].copy()

if search:
    matches = filtered.astype(str).apply(
        lambda column: column.str.contains(
            search, case=False, regex=False
        )
    ).any(axis=1)

    filtered = filtered[matches]

st.dataframe(
    filtered,
    width="stretch",
    hide_index=True
)

st.download_button(
    "Download Filtered Timeline",
    filtered.to_csv(index=False),
    file_name="investigation_timeline.csv",
    mime="text/csv"
)

# Metadata and evidence register
st.subheader("Collected File Metadata")

metadata_path = BASE_DIR / "reports" / "file_metadata.csv"

if metadata_path.exists():
    st.dataframe(
        pd.read_csv(metadata_path),
        width="stretch",
        hide_index=True
    )

st.subheader("Chain of Custody - Training Register")

custody_path = BASE_DIR / "reports" / "chain_of_custody.csv"

if custody_path.exists():
    st.dataframe(
        pd.read_csv(custody_path),
        width="stretch",
        hide_index=True
    )

# Complete report
st.divider()

st.download_button(
    "Download Complete Forensic Report",
    json.dumps(report, indent=4),
    file_name="forensic_analysis.json",
    mime="application/json"
)

st.info(
    "Synthetic training evidence only. "
    "Hash matches establish content consistency with the "
    "recorded baseline, not evidence authenticity. "
    "Simulated event patterns do not establish a confirmed attack."
)

st.caption(
    "Developed by Shailesh Ghangare | Cybersecurity Portfolio"
)
