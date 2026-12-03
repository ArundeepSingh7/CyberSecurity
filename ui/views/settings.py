import streamlit as st
from ui.api_client import APIClient


def render(client: APIClient) -> None:
    """Render backend diagnostics and runtime engine settings."""
    with st.container(border=True):
        st.subheader("API diagnostics")
        health, err = client.get_health()
        if err:
            st.error(f"Backend API unreachable: {err}")
            st.caption("Start the server: `uvicorn api.main:app --reload`")
        else:
            with st.container(horizontal=True):
                st.metric("API status", health.get("status", "unknown").upper(), border=True)
                st.metric("Models loaded", "Yes" if health.get("model_loaded") else "No", border=True)

    with st.form("settings_form", border=True):
        st.subheader("Engine detection parameters")
        new_strategy = st.selectbox(
            "Scoring strategy",
            ["weighted", "max", "vote"],
            help="Weighted: RF (0.4) + XGB (0.4) + Rules (0.2). Max: highest score. Vote: proportion >= 0.5.",
        )
        new_threshold = st.slider(
            "Alert threshold",
            min_value=0.1,
            max_value=0.9,
            value=0.5,
            step=0.05,
            help="Flows scoring >= threshold generate an Alert.",
        )
        submitted = st.form_submit_button("Save configuration", icon=":material/save:", type="primary", width="stretch")

        if submitted:
            _, update_err = client.update_config(strategy=new_strategy, threshold=new_threshold)
            if update_err:
                st.error(f"Failed to update settings: {update_err}")
            else:
                st.success(f"Updated strategy to `{new_strategy}` and threshold to `{new_threshold:.2f}`.")
