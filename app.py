import hashlib
import json
from datetime import datetime

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# ---------------- PAGE CONFIG ----------------
st.set_page_config(
    page_title="TRACE-X | Mobile Forensic Intelligence",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------- THEME & RESPONSIVE CSS ----------------
BG = "#0B1020"
PANEL = "#121A2B"
PANEL_ALT = "#162137"
BORDER = "#24324E"
ACCENT = "#6C7CFF"
DANGER = "#EF4444"
WARN = "#F59E0B"
OK = "#10B981"
TEXT = "#F1F5FF"
MUTED = "#94A3B8"

st.markdown(f"""
<style>
  .stApp {{ background: {BG}; color: {TEXT}; }}
  [data-testid="stHeader"] {{ background: transparent; }}
  [data-testid="stDecoration"] {{ display: none; }}
  [data-testid="stSidebar"] {{
    background: #0E1526;
    border-right: 1px solid {BORDER};
  }}
  .block-container {{
    padding: 1.5rem 2rem 2.5rem 2rem;
    max-width: 1400px;
  }}

  h1, h2, h3, h4 {{ color: {TEXT} !important; letter-spacing: -0.02em; }}
  p, label, span, div {{ color: #CBD5E1; }}

  /* Hero Header */
  .tx-hero {{
    background: linear-gradient(135deg, #121C33 0%, #0E1526 100%);
    border: 1px solid {BORDER};
    border-radius: 14px;
    padding: 1.15rem 1.4rem;
    margin-bottom: 1.1rem;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 0.75rem;
  }}
  .tx-title {{ font-size: 1.45rem; font-weight: 700; color: {TEXT}; margin: 0; }}
  .tx-sub {{ font-size: 0.85rem; color: {MUTED}; margin-top: 0.2rem; }}
  .tx-pill {{
    display: inline-block;
    padding: 0.28rem 0.7rem;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 600;
    background: rgba(16,185,129,0.14);
    color: #34D399;
    border: 1px solid rgba(16,185,129,0.35);
  }}
  .tx-pill-warn {{
    background: rgba(245,158,11,0.14);
    color: #FBBF24;
    border: 1px solid rgba(245,158,11,0.35);
  }}
  .tx-pill-danger {{
    background: rgba(239,68,68,0.15);
    color: #F87171;
    border: 1px solid rgba(239,68,68,0.35);
  }}

  /* Metric Cards */
  div[data-testid="stMetric"] {{
    background: {PANEL};
    border: 1px solid {BORDER};
    border-radius: 12px;
    padding: 1rem 1.1rem;
  }}
  div[data-testid="stMetricLabel"] p {{ color: {MUTED} !important; font-size: 0.82rem; }}
  div[data-testid="stMetricValue"] {{ color: #FFFFFF !important; font-weight: 700; }}

  /* Info Cards */
  .tx-card {{
    background: {PANEL};
    border: 1px solid {BORDER};
    border-radius: 12px;
    padding: 1.1rem 1.25rem;
    margin-bottom: 1rem;
  }}
  .tx-chain {{
    background: rgba(239,68,68,0.08);
    border: 1px solid rgba(239,68,68,0.35);
    border-left: 4px solid {DANGER};
    border-radius: 10px;
    padding: 0.9rem 1.1rem;
    margin-bottom: 1rem;
  }}

  /* Buttons & Alerts */
  .stButton > button, .stDownloadButton > button {{
    background: #1F3256 !important;
    color: #FFFFFF !important;
    border: 1px solid #3E5E96 !important;
    border-radius: 8px !important;
    font-weight: 600 !important;
  }}
  .stButton > button:hover, .stDownloadButton > button:hover {{
    background: #2C4678 !important;
    border-color: {ACCENT} !important;
  }}
  [data-testid="stAlert"] {{
    background: #111C32 !important;
    border: 1px solid #2F4F82 !important;
    border-radius: 10px !important;
    color: {TEXT} !important;
  }}

  /* Responsive tweak for narrow screens */
  @media (max-width: 900px) {{
    .block-container {{ padding: 1rem 1rem 2rem 1rem; }}
    .tx-title {{ font-size: 1.2rem; }}
  }}
</style>
""", unsafe_allow_html=True)

# ---------------- SYNTHETIC DEMO DATA ----------------
events_df = pd.DataFrame([
    ["14:32:05", "Call", "Incoming call from unknown number", "calllog.db", "High", "High", "Chain-01", "Normal"],
    ["14:32:45", "SMS", "SMS with shortened link received", "mmssms.db", "High", "High", "Chain-01", "Suspicious link"],
    ["14:34:10", "Browser", "Visited update-portal.example", "history.sqlite", "High", "Medium", "Chain-01", "External redirect"],
    ["14:35:02", "APK", "Installed com.helper.sync (sideloaded)", "packages.xml", "Critical", "High", "Chain-01", "High-risk install"],
    ["22:18:40", "Network", "Outbound beacon to 198.51.100.24", "netstats.log", "Critical", "High", "Chain-01", "Odd-hour beacon"],
    ["23:05:12", "Location", "GPS ping jump (+18 km in 4 min)", "fused_loc.db", "High", "Medium", "Chain-02", "Impossible jump"],
    ["23:40:00", "Message", "2h 15m log gap detected in SMS DB", "mmssms.db", "Medium", "Low", "Chain-02", "Gap / deletion?"],
], columns=["Time", "Type", "Event", "Source Artefact", "Risk", "Confidence", "Cluster", "Anomaly"])

apks_df = pd.DataFrame([
    ["com.helper.sync", "v2.4.1", 89, "SMS, MIC, ACCESSIBILITY", "Self-signed (7d)", "Possible Stalkerware", "9f3a...c21e"],
    ["com.media.viewer", "v1.0.3", 52, "STORAGE, CAMERA, NET", "Reused cert", "Review", "4b12...a80f"],
    ["com.notes.lite", "v3.1.0", 14, "STORAGE", "Play Store / Valid", "Clean", "7e88...d104"],
], columns=["Package", "Version", "Risk Score", "Dangerous Perms", "Certificate", "Signature Match", "SHA-256"])

iocs_df = pd.DataFrame([
    ["update-portal.example", "Domain", "com.helper.sync", "C2 Suspect", "High"],
    ["198.51.100.24", "IPv4", "com.helper.sync", "Shared Infra", "High"],
    ["tracker-cdn.example", "Domain", "com.media.viewer", "Analytics", "Low"],
    ["https://update-portal.example/api", "URL", "Browser + APK", "Cross-Match", "Critical"],
], columns=["Indicator", "Type", "Linked To", "Category", "Severity"])

custody_log = [
    {"timestamp": "2026-12-18 18:10:02 IST", "actor": "Analyst-01", "action": "CASE_CREATED", "ref": "CASE-2026-014"},
    {"timestamp": "2026-12-18 18:11:40 IST", "actor": "System", "action": "SHA256_VERIFIED", "ref": "extraction_014.zip"},
    {"timestamp": "2026-12-18 18:13:15 IST", "actor": "Androguard-Engine", "action": "APK_STATIC_SCAN", "ref": "com.helper.sync"},
    {"timestamp": "2026-12-18 18:14:00 IST", "actor": "Correlation-Engine", "action": "CHAIN_FLAGGED", "ref": "Chain-01 (5 events)"},
]

# ---------------- SIDEBAR ----------------
with st.sidebar:
    st.markdown("## 🔍 TRACE-X")
    st.caption("MOBILE FORENSIC INTELLIGENCE")
    st.divider()

    case_id = st.selectbox("ACTIVE CASE", ["CASE-2026-014 (Stalkerware)", "CASE-2026-009 (Audit)"])
    page = st.radio(
        "WORKSPACE",
        [
            "Overview",
            "Evidence Timeline",
            "APK Intelligence",
            "Infrastructure Graph",
            "Reports & Integrity",
        ],
    )
    st.divider()
    st.caption("SYSTEM STATUS")
    st.markdown("<span class='tx-pill'>● Offline-First · Local Mode</span>", unsafe_allow_html=True)
    st.caption("HACKDEFEND'26 · PS02 · Demo Data")

# ---------------- HEADER ----------------
st.markdown(f"""
<div class="tx-hero">
  <div>
    <div class="tx-title">TRACE-X <span style="color:{ACCENT};">/</span> Investigator Command Center</div>
    <div class="tx-sub">{case_id} &nbsp;·&nbsp; Unified Timeline, APK Static Analysis &amp; C2 Correlation</div>
  </div>
  <div>
    <span class="tx-pill-danger tx-pill">2 Correlated Chains Flagged</span>
  </div>
</div>
""", unsafe_allow_html=True)

# ---------------- OVERVIEW ----------------
if page == "Overview":
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Evidence Events", "247", "+18 today")
    c2.metric("High-Risk APKs", "01", "Score 89/100")
    c3.metric("Network IOCs", "38", "4 cross-matched")
    c4.metric("Pending Reviews", "07", "2 critical chains")

    st.markdown(f"""
    <div class="tx-chain">
      <strong style="color:#FCA5A5;">⚡ Cross-Artefact Chain Flagged (Chain-01)</strong><br/>
      <span style="font-size:0.9rem;">
        Call (14:32) → SMS Link (14:32:45) → Browser Visit (14:34) → Sideloaded APK <code>com.helper.sync</code> (14:35) → Odd-hour C2 Beacon (22:18).
        <br/><em>Flagged as an investigative lead for verification — not proof of attribution.</em>
      </span>
    </div>
    """, unsafe_allow_html=True)

    left, right = st.columns([1.6, 1])
    with left:
        st.markdown("#### Risk & Activity Heatmap (24h)")
        hours = ["08:00", "10:00", "12:00", "14:00", "16:00", "18:00", "20:00", "22:00", "00:00"]
        risk_scores = [15, 22, 18, 86, 30, 25, 42, 92, 68]
        fig_hm = go.Figure(
            go.Bar(
                x=hours,
                y=risk_scores,
                marker_color=[DANGER if v >= 75 else (WARN if v >= 40 else ACCENT) for v in risk_scores],
            )
        )
        fig_hm.update_layout(
            paper_bgcolor=PANEL, plot_bgcolor=PANEL, font_color=TEXT,
            margin=dict(l=12, r=12, t=16, b=12), height=270,
            yaxis_title="Risk Score", xaxis_title="Time Window",
        )
        st.plotly_chart(fig_hm, use_container_width=True)

    with right:
        st.markdown("#### Artefact Distribution")
        dist = pd.DataFrame({"Source": ["Network", "SMS", "Calls", "APK", "Location"], "Count": [38, 24, 17, 12, 19]})
        fig_pie = px.pie(dist, names="Source", values="Count", hole=0.62,
                         color_discrete_sequence=[ACCENT, "#38BDF8", "#10B981", DANGER, WARN])
        fig_pie.update_layout(
            paper_bgcolor=PANEL, font_color=TEXT,
            margin=dict(l=6, r=6, t=16, b=6), height=270,
            legend=dict(orientation="h", yanchor="bottom", y=-0.18),
        )
        st.plotly_chart(fig_pie, use_container_width=True)

    st.markdown("#### Recent Correlated Events")
    st.dataframe(events_df, use_container_width=True, hide_index=True)

# ---------------- EVIDENCE TIMELINE ----------------
elif page == "Evidence Timeline":
    st.markdown("### Interactive Evidence Timeline")
    f1, f2, f3 = st.columns([2, 1, 1])
    q = f1.text_input("Search events, artefacts, or anomalies", placeholder="e.g. SMS, com.helper.sync, gap...")
    risk_filter = f2.multiselect("Risk Level", ["Critical", "High", "Medium", "Low"], default=["Critical", "High", "Medium", "Low"])
    cluster_filter = f3.selectbox("Story Cluster", ["All", "Chain-01", "Chain-02"])

    df_view = events_df[events_df["Risk"].isin(risk_filter)]
    if cluster_filter != "All":
        df_view = df_view[df_view["Cluster"] == cluster_filter]
    if q:
        df_view = df_view[df_view.astype(str).apply(lambda r: r.str.contains(q, case=False).any(), axis=1)]

    st.dataframe(df_view, use_container_width=True, hide_index=True)
    st.info("Events include source artefact provenance, confidence ratings (A5), and anomaly flags (A6) using synthetic demo data.")

# ---------------- APK INTELLIGENCE ----------------
elif page == "APK Intelligence":
    st.markdown("### APK Static Analysis & Stalkerware Matching")
    uploaded = st.file_uploader("Upload APK for local static analysis (Androguard pipeline)", type=["apk"])
    if uploaded:
        digest = hashlib.sha256(uploaded.getvalue()).hexdigest()
        st.success(f"Queued `{uploaded.name}` ({uploaded.size:,} bytes) · SHA-256: `{digest[:16]}...{digest[-8:]}`")

    st.dataframe(apks_df, use_container_width=True, hide_index=True)

    st.markdown("#### High-Risk Sample Breakdown: `com.helper.sync`")
    c1, c2, c3 = st.columns(3)
    c1.markdown("<div class='tx-card'><strong>Risk Score</strong><br/><span style='font-size:1.8rem;color:#F87171;font-weight:700;'>89 / 100</span><br/><small>Dangerous combo + C2 match</small></div>", unsafe_allow_html=True)
    c2.markdown("<div class='tx-card'><strong>Permission Combo</strong><br/><span class='tx-pill tx-pill-danger'>SMS + MIC + ACCESSIBILITY</span><br/><small>High covert monitoring capability</small></div>", unsafe_allow_html=True)
    c3.markdown("<div class='tx-card'><strong>Certificate Check</strong><br/><span class='tx-pill tx-pill-warn'>Self-Signed · 7-day validity</span><br/><small>Reused across flagged demo IOC</small></div>", unsafe_allow_html=True)

# ---------------- INFRASTRUCTURE GRAPH ----------------
elif page == "Infrastructure Graph":
    st.markdown("### C2 & Infrastructure Correlation Graph")
    G = nx.Graph()
    edges = [
        ("com.helper.sync", "update-portal.example"),
        ("com.helper.sync", "198.51.100.24"),
        ("com.media.viewer", "198.51.100.24"),
        ("Browser History", "update-portal.example"),
        ("com.media.viewer", "tracker-cdn.example"),
    ]
    G.add_edges_from(edges)
    pos = nx.spring_layout(G, seed=42)

    edge_x, edge_y = [], []
    for s, t in G.edges():
        edge_x += [pos[s][0], pos[t][0], None]
        edge_y += [pos[s][1], pos[t][1], None]

    node_colors = []
    for n in G.nodes():
        if "helper" in n or "198.51" in n:
            node_colors.append(DANGER)
        elif "example" in n:
            node_colors.append(WARN)
        else:
            node_colors.append(ACCENT)

    fig_g = go.Figure(
        data=[
            go.Scatter(x=edge_x, y=edge_y, mode="lines", line=dict(width=2, color="#475569"), hoverinfo="none"),
            go.Scatter(
                x=[pos[n][0] for n in G.nodes()],
                y=[pos[n][1] for n in G.nodes()],
                mode="markers+text",
                text=list(G.nodes()),
                textposition="bottom center",
                marker=dict(size=26, color=node_colors, line=dict(width=2, color="#FFFFFF")),
            ),
        ]
    )
    fig_g.update_layout(
        paper_bgcolor=PANEL, plot_bgcolor=PANEL, font_color=TEXT,
        showlegend=False, xaxis=dict(visible=False), yaxis=dict(visible=False),
        margin=dict(l=10, r=10, t=10, b=10), height=420,
    )
    st.plotly_chart(fig_g, use_container_width=True)
    st.markdown("#### Extracted Indicators (IOCs)")
    st.dataframe(iocs_df, use_container_width=True, hide_index=True)

# ---------------- REPORTS & INTEGRITY ----------------
elif page == "Reports & Integrity":
    st.markdown("### Narrative Report & Chain-of-Custody")
    narrative = (
        f"TRACE-X FORENSIC SUMMARY — {case_id}\n"
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} (Offline Local Mode)\n\n"
        "Between 14:32 and 22:18, the device exhibited a correlated sequence of suspicious events "
        "(Chain-01): an incoming call was followed within 40 seconds by an SMS containing a shortened link, "
        "a browser redirect to update-portal.example, sideloading of com.helper.sync (Risk 89/100; "
        "SMS+MIC+ACCESSIBILITY), and an odd-hour beacon to 198.51.100.24.\n\n"
        "NOTE: Findings are synthetic demonstration outputs for HACKDEFEND'26 PS02."
    )
    report_hash = hashlib.sha256(narrative.encode("utf-8")).hexdigest()

    st.text_area("Auto-Generated Investigator Narrative (C2)", narrative, height=180)
    st.caption(f"Report Verification SHA-256: `{report_hash}`")

    d1, d2, d3 = st.columns(3)
    d1.download_button("⬇ Export TXT Report", data=narrative, file_name="TRACE-X_report.txt", mime="text/plain", use_container_width=True)
    d2.download_button("⬇ Export IOCs (CSV)", data=iocs_df.to_csv(index=False), file_name="TRACE-X_iocs.csv", mime="text/csv", use_container_width=True)
    d3.download_button("⬇ Export Case Bundle (JSON)", data=json.dumps({"case": case_id, "sha256": report_hash, "custody": custody_log}, indent=2), file_name="TRACE-X_case.json", mime="application/json", use_container_width=True)

    st.markdown("#### Append-Only Chain of Custody Log (D5)")
    st.dataframe(pd.DataFrame(custody_log), use_container_width=True, hide_index=True)

# ---------------- FOOTER ----------------
st.divider()
st.caption("TRACE-X | HACKDEFEND'26 | PS02 | Offline-First Mobile Forensic Platform | Synthetic Demo Data")
