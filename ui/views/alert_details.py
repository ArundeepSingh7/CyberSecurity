import pandas as pd
import streamlit as st
from ui.api_client import APIClient

_SEV_COLOR = {"HIGH": "red", "MEDIUM": "orange", "LOW": "green"}


def render(client: APIClient) -> None:
    """Render alert investigation view with detector scores and explanations."""
    analysis_res = st.session_state.get("latest_analysis")
    alerts = analysis_res.get("alerts", []) if analysis_res else []

    if not alerts:
        fetched, err = client.get_alerts(limit=100)
        if not err and fetched:
            alerts = fetched

    if not alerts:
        st.info("No alerts available yet. Run an analysis in **Analyze flows** first.")
        return

    alert_options = [
        f"Flow #{a.get('index', i)} — {a.get('attack_type', 'Unknown')} ({a.get('severity', 'LOW')}, {a.get('final_score', 0.0):.2f})"
        for i, a in enumerate(alerts)
    ]
    selected_label = st.selectbox("Select alert to inspect", alert_options, index=0)
    alert = alerts[alert_options.index(selected_label)]

    sev = alert.get("severity", "LOW")
    st.badge(f"{sev} severity", icon=":material/warning:", color=_SEV_COLOR.get(sev, "gray"))

    with st.container(horizontal=True):
        st.metric("Flow index", f"#{alert.get('index', 0)}", border=True)
        st.metric("Classified type", alert.get("attack_type", "Unknown"), border=True)
        st.metric("Threat confidence", f"{alert.get('final_score', 0.0):.1%}", border=True)

    col_left, col_right = st.columns(2)

    with col_left:
        with st.container(border=True):
            st.subheader("Detector score breakdown")
            detector_scores = alert.get("detector_scores", {})
            if detector_scores:
                score_df = pd.DataFrame(
                    [{"Detector": k, "Score": v} for k, v in detector_scores.items()]
                )
                st.dataframe(
                    score_df,
                    hide_index=True,
                    width="stretch",
                    column_config={
                        "Detector": "Detector",
                        "Score": st.column_config.ProgressColumn("Score", min_value=0.0, max_value=1.0, format="%.3f"),
                    },
                    alt="Per-detector score breakdown",
                )
            else:
                st.caption("No per-detector breakdown recorded for this alert.")

    with col_right:
        with st.container(border=True):
            st.subheader("Detection reasoning (SHAP & rules)")
            reasons = alert.get("reasons", [])
            if reasons:
                for r in reasons:
                    st.markdown(f"- `{r}`")
            else:
                st.caption("No specific feature attribution triggered (or capped for batch speed).")

    with st.expander("Raw alert JSON"):
        st.json(alert)
