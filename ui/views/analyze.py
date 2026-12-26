import io
from pathlib import Path
import numpy as np
import pandas as pd
import streamlit as st
from ui.api_client import APIClient


def _generate_demo_csv_bytes() -> bytes:
    """Sample 50 demo flows from disk or synthesize fallback flows."""
    demo_path = Path("data/sample/demo_flows.csv")
    if demo_path.exists():
        demo_df = pd.read_csv(demo_path)
        sample_chunk = demo_df.sample(n=min(50, len(demo_df)))
    else:
        sample_chunk = pd.DataFrame({
            "Destination Port": np.random.choice([21, 22, 80, 443, 8080], 50),
            "Flow Duration": np.random.exponential(10000, 50),
            "Total Fwd Packets": np.random.randint(1, 30, 50),
            "Total Backward Packets": np.random.randint(1, 30, 50),
            "Flow Bytes/s": np.random.exponential(5000, 50),
            "Flow Packets/s": np.random.exponential(500, 50),
            "SYN Flag Count": np.random.choice([0, 1], 50, p=[0.7, 0.3]),
            "ACK Flag Count": np.random.choice([0, 1], 50, p=[0.3, 0.7]),
            "Packet Length Mean": np.random.normal(500, 150, 50),
            "Average Packet Size": np.random.normal(520, 150, 50),
            "Init_Win_bytes_forward": np.random.choice([8192, 14600, 29200], 50),
        })
    buf = io.StringIO()
    sample_chunk.to_csv(buf, index=False)
    return buf.getvalue().encode("utf-8")


def render(client: APIClient) -> None:
    """Render CSV upload and quick batch flow analysis."""
    with st.container(border=True):
        col_strat, col_thresh = st.columns(2)
        with col_strat:
            strategies, _ = client.get_strategies()
            selected_strategy = st.selectbox("Scoring strategy", strategies or ["weighted", "max", "vote"], index=0)
        with col_thresh:
            selected_threshold = st.slider("Alert threshold", min_value=0.0, max_value=1.0, value=0.50, step=0.05)

    col_upload, col_sim = st.columns([2, 1])
    file_to_send: bytes | None = None
    filename = "flows.csv"

    with col_upload:
        with st.container(border=True):
            st.subheader("Upload flow CSV")
            uploaded_file = st.file_uploader("Upload network flow CSV", type=["csv"], label_visibility="collapsed")
            if uploaded_file is not None:
                file_to_send = uploaded_file.getvalue()
                filename = uploaded_file.name

    with col_sim:
        with st.container(border=True):
            st.subheader("Quick sample")
            st.caption("Run 50 flows from the local CICIDS sample dataset through the engine.")
            if st.button("Analyze 50 sample flows", icon=":material/play_arrow:", type="primary", width="stretch"):
                file_to_send = _generate_demo_csv_bytes()
                filename = "simulated_flows.csv"

    if file_to_send is None:
        return

    with st.spinner("Analyzing network flows..."):
        res, err = client.analyze_csv(
            file_bytes=file_to_send,
            filename=filename,
            strategy=selected_strategy,
            threshold=selected_threshold,
        )

    if err:
        st.error(f"Analysis failed: {err}")
        return

    if res:
        st.session_state["latest_analysis"] = res
        with st.container(horizontal=True):
            st.metric("Total flows", f"{res['total_flows']:,}", border=True)
            st.metric("Alerts triggered", f"{res['alert_count']:,}", border=True)
            st.metric("Attack classes", f"{len(res.get('attack_type_counts', {}))}", border=True)

        alerts = res.get("alerts", [])
        if alerts:
            st.toast(
                f"**{res['alert_count']}** security alerts detected across {res['total_flows']} flows.",
                icon=":material/warning:",
            )
            df_res = pd.DataFrame(alerts)
            st.dataframe(
                df_res[["index", "attack_type", "final_score", "severity"]],
                hide_index=True,
                width="stretch",
                column_config={
                    "index": st.column_config.NumberColumn("Flow #", format="%d"),
                    "attack_type": "Attack type",
                    "final_score": st.column_config.ProgressColumn("Confidence", min_value=0.0, max_value=1.0, format="%.2f"),
                    "severity": "Severity",
                },
                alt="Analyzed flow alerts table",
            )
        else:
            st.info("No suspicious flows exceeded the threshold in this batch.")
