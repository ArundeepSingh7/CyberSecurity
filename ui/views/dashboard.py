import pandas as pd
import plotly.express as px
import streamlit as st
from ui.api_client import APIClient


def render(client: APIClient) -> None:
    """Render the main Security Operations Center overview."""
    analysis_res = st.session_state.get("latest_analysis")
    alerts, err = client.get_alerts(limit=500)

    if err and not analysis_res:
        st.error(f"Cannot connect to Threat Intelligence API: {err}")
        return

    active_alerts = analysis_res.get("alerts", []) if analysis_res else (alerts or [])
    total_flows = analysis_res.get("total_flows", len(active_alerts)) if analysis_res else len(active_alerts)
    alert_count = len(active_alerts)
    attack_ratio = (alert_count / total_flows * 100.0) if total_flows > 0 else 0.0
    high_sev_count = sum(1 for a in active_alerts if a.get("severity") == "HIGH")

    with st.container(horizontal=True):
        st.metric("Flows analyzed", f"{total_flows:,}", icon=":material/lan:", border=True)
        st.metric(
            "Threat alerts",
            f"{alert_count:,}",
            delta=f"{attack_ratio:.1f}% rate",
            delta_color="inverse",
            icon=":material/notifications_active:",
            border=True,
        )
        st.metric(
            "High severity",
            f"{high_sev_count:,}",
            icon=":material/warning:",
            border=True,
        )

    if not active_alerts:
        st.info("No alerts recorded yet. Open **Analyze flows** to upload a CSV or run a quick simulation.")
        return

    df_alerts = pd.DataFrame(active_alerts)
    col_left, col_right = st.columns(2)

    with col_left:
        with st.container(border=True):
            st.subheader("Attacks by classification")
            if "attack_type" in df_alerts.columns and not df_alerts.empty:
                type_counts = df_alerts["attack_type"].value_counts().reset_index()
                type_counts.columns = ["Attack type", "Count"]
                fig_pie = px.pie(
                    type_counts,
                    names="Attack type",
                    values="Count",
                    hole=0.45,
                )
                fig_pie.update_layout(margin=dict(t=16, b=16, l=16, r=16))
                st.plotly_chart(fig_pie, width="stretch", alt="Attack classification breakdown")

    with col_right:
        with st.container(border=True):
            st.subheader("Severity distribution")
            if "severity" in df_alerts.columns and not df_alerts.empty:
                sev_counts = df_alerts["severity"].value_counts().reset_index()
                sev_counts.columns = ["Severity", "Count"]
                fig_bar = px.bar(
                    sev_counts,
                    x="Severity",
                    y="Count",
                    color="Severity",
                    color_discrete_map={"HIGH": "#f85149", "MEDIUM": "#d29922", "LOW": "#3fb950"},
                )
                fig_bar.update_layout(showlegend=False, margin=dict(t=16, b=16, l=16, r=16))
                st.plotly_chart(fig_bar, width="stretch", alt="Alert severity distribution")

    with st.container(border=True):
        st.subheader("Recent security events")
        preview_cols = [c for c in ["index", "attack_type", "final_score", "severity"] if c in df_alerts.columns]
        st.dataframe(
            df_alerts[preview_cols].tail(15),
            hide_index=True,
            width="stretch",
            column_config={
                "index": st.column_config.NumberColumn("Flow #", format="%d"),
                "attack_type": "Attack type",
                "final_score": st.column_config.ProgressColumn("Confidence", min_value=0.0, max_value=1.0, format="%.2f"),
                "severity": "Severity",
            },
            alt="Recent security alerts table",
        )
