"""Threat Intelligence view — IP reputation, MITRE mapping, timeline, and IP lookup."""
import pandas as pd
import plotly.express as px
import streamlit as st
from ui.api_client import APIClient

_ATTACK_PLAYBOOKS: dict[str, dict] = {
    "DoS": {
        "risk": "HIGH",
        "mitre_id": "T1498",
        "tactic": "Impact",
        "summary": "High-rate single-source flood aimed at exhausting service threads or bandwidth.",
        "actions": ["Apply per-IP rate limiting", "Block offending source IP", "Enable upstream request timeouts"],
    },
    "DDoS": {
        "risk": "CRITICAL",
        "mitre_id": "T1498",
        "tactic": "Impact",
        "summary": "Coordinated multi-source flood overwhelming application or network capacity.",
        "actions": ["Enable traffic scrubbing / CDN mitigation", "Rate-limit or block botnet IP ranges", "Scale backend capacity"],
    },
    "PortScan": {
        "risk": "MEDIUM",
        "mitre_id": "T1046",
        "tactic": "Discovery",
        "summary": "Systematic SYN probing across ports to map exposed services.",
        "actions": ["Close unused ports", "Enable scan-rate firewall rules", "Inspect source IP for follow-up activity"],
    },
    "BruteForce": {
        "risk": "HIGH",
        "mitre_id": "T1110",
        "tactic": "Credential Access",
        "summary": "Repeated authentication attempts targeting SSH/FTP or login endpoints.",
        "actions": ["Enforce account lockout / fail2ban", "Require MFA", "Block repeated offending IPs"],
    },
    "WebAttack": {
        "risk": "CRITICAL",
        "mitre_id": "T1190",
        "tactic": "Initial Access",
        "summary": "SQL injection, XSS, or path traversal payloads targeting web endpoints.",
        "actions": ["Deploy WAF rules (OWASP CRS)", "Use parameterized queries", "Validate and sanitize all user input"],
    },
    "Bot": {
        "risk": "CRITICAL",
        "mitre_id": "T1071",
        "tactic": "Command and Control",
        "summary": "Periodic outbound C2 beaconing patterns indicative of malware.",
        "actions": ["Isolate affected host", "Block C2 destinations", "Run endpoint malware scan"],
    },
}


def render(client: APIClient) -> None:
    """Render persistent threat intelligence analytics."""
    summary, err = client.intel_summary()
    if err:
        st.error(f"Could not load intelligence data: {err}")
        return
    if not summary:
        st.info("No threat intelligence recorded yet. Run live capture to populate `threat_intel.db`.")
        return

    type_counts = summary.get("type_counts", {})
    top_ips = summary.get("top_ips", [])
    total_alerts = sum(type_counts.values())
    highest_risk = max(
        (_ATTACK_PLAYBOOKS.get(t, {}).get("risk", "LOW") for t in type_counts),
        key=lambda x: {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(x, 0),
        default="NONE",
    ) if type_counts else "NONE"

    with st.container(horizontal=True):
        st.metric("Recorded alerts", total_alerts, border=True)
        st.metric("Attack types", len(type_counts), border=True)
        st.metric("Tracked IPs", len(top_ips), border=True)
        st.metric("Highest risk", highest_risk, border=True)

    tab_overview, tab_mitre, tab_lookup = st.tabs(["Overview & IP reputation", "MITRE ATT&CK & playbooks", "IP investigation"])

    with tab_overview:
        col_ips, col_time = st.columns(2)

        with col_ips:
            with st.container(border=True):
                st.subheader("Top source IPs")
                if top_ips:
                    ip_df = pd.DataFrame(top_ips)
                    fig_ip = px.bar(ip_df, x="ip", y="score", color="score", color_continuous_scale="RdYlGn_r")
                    fig_ip.update_layout(showlegend=False, margin=dict(t=16, b=16, l=16, r=16))
                    st.plotly_chart(fig_ip, width="stretch", alt="Source IP reputation scores")
                else:
                    st.caption("No IP reputation records yet.")

        with col_time:
            with st.container(border=True):
                st.subheader("Recent alert timeline")
                recent = summary.get("recent", [])
                if recent:
                    timeline_df = pd.DataFrame(recent)
                    timeline_df["time"] = pd.to_datetime(timeline_df["timestamp"], unit="s")
                    fig_time = px.scatter(
                        timeline_df,
                        x="time",
                        y="attack_type",
                        color="severity",
                        color_discrete_map={"HIGH": "#f85149", "MEDIUM": "#d29922", "LOW": "#3fb950"},
                    )
                    fig_time.update_traces(marker=dict(size=9))
                    fig_time.update_layout(margin=dict(t=16, b=16, l=16, r=16))
                    st.plotly_chart(fig_time, width="stretch", alt="Recent alert timeline")
                else:
                    st.caption("No timeline data yet.")

    with tab_mitre:
        mitre_counts = summary.get("mitre_counts", [])
        if mitre_counts:
            with st.container(border=True):
                st.subheader("Detections by MITRE technique")
                mitre_df = pd.DataFrame(mitre_counts)
                fig_mitre = px.bar(mitre_df, x="mitre_id", y="count", color="attack_type", text="count")
                fig_mitre.update_layout(margin=dict(t=16, b=16, l=16, r=16))
                st.plotly_chart(fig_mitre, width="stretch", alt="MITRE ATT&CK distribution")

        if type_counts:
            st.subheader("Active response playbooks")
            for atype, count in sorted(type_counts.items(), key=lambda x: x[1], reverse=True):
                pb = _ATTACK_PLAYBOOKS.get(atype)
                if not pb:
                    continue
                with st.expander(f"[{pb['risk']}] {atype} — {count} alerts ({pb['mitre_id']} · {pb['tactic']})"):
                    st.write(pb["summary"])
                    for act in pb["actions"]:
                        st.markdown(f"- {act}")
        else:
            st.caption("No active threat profiles recorded yet.")

    with tab_lookup:
        with st.container(border=True):
            ip_input = st.text_input("Source IP address", value="127.0.0.1")
            if st.button("Search IP history", icon=":material/search:", type="primary"):
                history, h_err = client.intel_ip(ip_input)
                if h_err:
                    st.error(f"Lookup error: {h_err}")
                elif not history:
                    st.info(f"No recorded alerts for `{ip_input}`.")
                else:
                    history_df = pd.DataFrame(history)
                    if "timestamp" in history_df.columns:
                        history_df["datetime"] = pd.to_datetime(history_df["timestamp"], unit="s")
                    st.caption(f"Found {len(history)} records for `{ip_input}`")
                    st.dataframe(history_df, hide_index=True, width="stretch", alt="IP alert history")
