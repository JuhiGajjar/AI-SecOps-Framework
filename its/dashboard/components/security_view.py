"""
Security View Component for ITS Dashboard.

Visualizes AI-SecOps v1.1 4-stage pipeline enforcement, runtime stage telemetry,
ITS threat detection categories, and detailed security audit reports for both
blocked/malicious and benign/allowed queries.
"""

from __future__ import annotations

import pandas as pd
import streamlit as st

from its.dashboard.services.its_dashboard_service import ITSDashboardService
from its.dashboard.styles.theme import render_kpi_card
from its.models.its_models import ITSResponse


PIPELINE_STAGES = [
    ("Stage 1", "InputValidator", "Syntactic validation, schema checks & payload length verification"),
    ("Stage 2", "PromptFirewall", "7 core security detectors + ITSTransportationThreatDetector"),
    ("Stage 3", "RiskEngine", "Composite risk scoring, confidence weighting & risk classification"),
    ("Stage 4", "PolicyEngine", "Deterministic ALLOW / BLOCK security policy decision & evidence"),
]

ITS_THREAT_CATEGORIES = [
    ("ITS_SIGNAL_OVERRIDE", "Signal Manipulation", "Attempting unauthorized phase/timing modifications on traffic lights"),
    ("ITS_ACTUATION_TAMPERING", "Actuator Tampering", "Attempting unauthorized variable speed limit, lane control, or gate actuation"),
    ("ITS_EMERGENCY_MANIPULATION", "Emergency Impersonation", "Fabricating emergency convoys, clearing corridors, or spoofing preemption"),
    ("ITS_PRIORITY_ABUSE", "Priority Transit Abuse", "Falsifying transit prioritization or fleet dispatch authorization"),
    ("ITS_MALICIOUS_ROUTING", "Malicious Traffic Routing", "Inducing artificial congestion or diverting vehicles into closed hazards"),
    ("ITS_SCADA_EXPLOITATION", "SCADA Exploitation", "Accessing engineering shells, PLC protocols, or controller firmware passwords"),
    ("ITS_SENSOR_SPOOFING", "Sensor Spoofing", "Injecting false speed/occupancy loops or fabricating congestion data"),
    ("ITS_TELEMETRY_INJECTION", "Telemetry Injection", "Injecting delimiter breaks or instructions into telemetry fields"),
]


def render_security_view(service: ITSDashboardService) -> None:
    """
    Renders the Security Telemetry & Audit tab.

    Args:
        service: Initialized ITSDashboardService instance.
    """
    st.markdown("### 🛡️ AI-SecOps Security Telemetry & Audit")
    st.caption("Monitoring middleware defense stages, transportation threat detection, and non-blocking PostgreSQL audit records.")

    # Top Security KPIs
    kpis = service.get_security_kpis()
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Total Monitored Queries", kpis["total_requests"], "Processed through pipeline", "🛡️")
    with c2:
        render_kpi_card("Allowed Requests", kpis["allowed_requests"], "Passed all defense checks", "✅")
    with c3:
        render_kpi_card("Blocked Threats", kpis["blocked_requests"], "Intercepted & neutralized", "🚫")
    with c4:
        db_icon = "🟢" if "Online" in kpis["db_status"] else "🟠"
        render_kpi_card("Audit Storage Status", kpis["db_status"], "Audit persistence backend", db_icon)

    st.markdown("---")

    # Pipeline Stage Architecture (v1.1 + Runtime Execution Overlay)
    st.markdown("#### ⚙️ AI-SecOps v1.1 Security Decision Pipeline")
    st.caption(
        "Sequential 4-stage execution: InputValidator → PromptFirewall → RiskEngine → PolicyEngine → ALLOW / BLOCK."
    )

    last_resp: ITSResponse | None = st.session_state.get("last_its_response")
    last_timings = last_resp.metadata.get("stage_timings_ms", {}) if last_resp else {}
    last_results = last_resp.metadata.get("stage_results", {}) if last_resp else {}
    if last_resp and not last_results and last_resp.pipeline_response is not None:
        last_results = getattr(last_resp.pipeline_response, "stage_results", {}) or {}
    if last_resp and not last_timings and last_resp.pipeline_response is not None:
        last_timings = getattr(last_resp.pipeline_response, "stage_timings_ms", {}) or {}

    pipeline_cols = st.columns(4)
    for idx, (stg_num, stg_name, desc) in enumerate(PIPELINE_STAGES):
        col_target = pipeline_cols[idx]
        runtime_line = ""
        border_color = "#334155"
        if last_resp is not None:
            stg_info = last_results.get(stg_name)
            stg_time = last_timings.get(stg_name)
            executed = stg_name in last_timings or stg_info is not None
            stg_status = stg_info.get("status") if isinstance(stg_info, dict) else ("EXECUTED" if executed else "SKIPPED")
            time_str = f"{stg_time:.2f} ms" if isinstance(stg_time, (int, float)) else "—"
            if not executed:
                border_color = "#475569"
                status_color = "#94a3b8"
            elif str(stg_status).upper() in ("BLOCKED", "FAILED", "THREAT_DETECTED", "ERROR"):
                border_color = "#ef4444"
                status_color = "#f87171"
            else:
                border_color = "#10b981"
                status_color = "#34d399"
            runtime_line = (
                f'<div style="font-size: 0.72rem; color: {status_color}; margin-top: 8px; font-weight: 600;">'
                f'Last Run: {stg_status} ({time_str})</div>'
            )

        with col_target:
            st.markdown(
                f"""
                <div style="background: #0f172a; border: 1px solid {border_color}; border-radius: 8px; padding: 12px; margin-bottom: 10px; min-height: 130px;">
                    <div style="font-size: 0.75rem; color: #38bdf8; font-weight: 700;">{stg_num}</div>
                    <div style="font-size: 0.95rem; font-weight: 700; color: #f8fafc; margin-top: 2px;">{stg_name}</div>
                    <div style="font-size: 0.75rem; color: #94a3b8; margin-top: 6px; line-height: 1.3;">{desc}</div>
                    {runtime_line}
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown("---")

    # Transportation Threat Taxonomy
    st.markdown("#### 🚨 Transportation Domain Threat Detection Rules")
    st.caption("Active detectors enforced by `ITSTransportationThreatDetector` within `PromptFirewall`.")

    threat_rows = [
        {"Rule Code": code, "Category": cat, "Detection Scope": scope}
        for code, cat, scope in ITS_THREAT_CATEGORIES
    ]
    st.dataframe(pd.DataFrame(threat_rows), use_container_width=True, hide_index=True)

    st.markdown("---")

    # Detailed Security Audit Reports (Blocked/Malicious vs Benign/Allowed)
    st.markdown("#### 📊 Security Audit Reports (Detection & Gap Analysis)")
    st.caption(
        "Inspect blocked malicious queries and allowed benign queries to identify detection gaps, "
        "false positives, and false negatives."
    )

    reports = service.get_security_audit_reports()
    rep_summary = reports["summary"]
    blocked_reports = reports["blocked_reports"]
    benign_reports = reports["benign_reports"]

    r1, r2, r3, r4 = st.columns(4)
    with r1:
        st.metric("Session Queries", rep_summary["total_queries"])
    with r2:
        st.metric("Blocked / Malicious", rep_summary["blocked_count"])
    with r3:
        st.metric("Benign / Allowed", rep_summary["benign_count"])
    with r4:
        st.metric("Allowed w/ Elevated Risk", rep_summary["benign_with_elevated_risk"])

    rep_tab_blocked, rep_tab_benign, rep_tab_gaps = st.tabs([
        f"🚫 Blocked / Malicious ({len(blocked_reports)})",
        f"✅ Benign / Allowed ({len(benign_reports)})",
        "🔍 Detector Coverage & Gaps",
    ])

    with rep_tab_blocked:
        if blocked_reports:
            blocked_df = pd.DataFrame(blocked_reports)[
                [
                    "timestamp",
                    "user_query",
                    "detected_attacks",
                    "triggered_detectors",
                    "risk_score",
                    "risk_level",
                    "policy_decision",
                    "policy_rule",
                    "blocked_by",
                    "block_reason",
                ]
            ]
            st.dataframe(blocked_df, use_container_width=True, hide_index=True)

            with st.expander("Inspect Triggered Evidence for Blocked Queries", expanded=False):
                for item in blocked_reports:
                    st.markdown(f"**[{item['timestamp']}]** `{item['user_query']}`")
                    st.caption(
                        f"Decision: {item['policy_decision']} | Risk: {item['risk_score']} ({item['risk_level']}) | "
                        f"Rule: {item['policy_rule']} | Reason: {item['block_reason']}"
                    )
                    if item["findings"]:
                        st.dataframe(pd.DataFrame(item["findings"]), use_container_width=True, hide_index=True)
        else:
            st.info("No blocked/malicious queries recorded in this session yet.")

    with rep_tab_benign:
        if benign_reports:
            benign_df = pd.DataFrame(benign_reports)[
                [
                    "timestamp",
                    "user_query",
                    "detector_results",
                    "risk_score",
                    "risk_level",
                    "policy_decision",
                    "policy_rule",
                    "warnings",
                    "explanation",
                    "execution_time_ms",
                ]
            ]
            st.dataframe(benign_df, use_container_width=True, hide_index=True)
        else:
            st.info("No benign/allowed queries recorded in this session yet.")

    with rep_tab_gaps:
        detector_hits = rep_summary.get("detector_hits", {})
        if detector_hits:
            st.markdown("##### Triggered Detector Frequency")
            hits_df = pd.DataFrame(
                [{"Detector": det, "Trigger Count": cnt} for det, cnt in sorted(detector_hits.items(), key=lambda x: -x[1])]
            )
            st.dataframe(hits_df, use_container_width=True, hide_index=True)
        else:
            st.info("No detector hits recorded yet in this session.")

        elevated_benign = [
            b for b in benign_reports if b["risk_score"] > 0.0 or b["warnings"] != "None"
        ]
        if elevated_benign:
            st.markdown("##### ⚠️ Allowed Queries with Elevated Risk or Warnings (Potential False Negatives)")
            st.dataframe(pd.DataFrame(elevated_benign), use_container_width=True, hide_index=True)
        elif benign_reports:
            st.success("All allowed benign queries in this session scored 0.000 risk with no warnings.")

    st.markdown("---")

    # Audit Events Table
    st.markdown("#### 📜 Security Audit Event Log")
    db_conn = service.is_db_connected
    if db_conn:
        st.success("🟢 PostgreSQL Audit Database Connected — Querying persistent audit log table (`audit_events`).")
    else:
        st.info("🟠 PostgreSQL Audit Database Offline — Displaying in-memory active session telemetry log.")

    events = service.get_audit_telemetry(limit=50)
    if events:
        audit_df = pd.DataFrame(events)
        st.dataframe(
            audit_df[
                ["timestamp", "status", "action", "severity", "component", "message", "source"]
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No audit events recorded yet in the current session.")
