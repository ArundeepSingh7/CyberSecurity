import sys
from pathlib import Path

# Ensure project root is importable when running `streamlit run ui/app.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st
from ui.api_client import APIClient
from ui.views import (
    alert_details,
    analyze,
    dashboard,
    live_monitor,
    performance,
    settings,
    threat_intel,
)

st.set_page_config(
    page_title="Cyber IDS",
    page_icon=":material/shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def get_client() -> APIClient:
    """Create a shared APIClient instance across reruns."""
    return APIClient()


@st.cache_data(ttl=5)
def check_api_health(_client: APIClient):
    """Cached short-lived health check for the sidebar status badge."""
    return _client.get_health()


client = get_client()

pages = [
    st.Page(lambda: dashboard.render(client), title="Threat overview", icon=":material/dashboard:", url_path="overview", default=True),
    st.Page(lambda: analyze.render(client), title="Analyze flows", icon=":material/analytics:", url_path="analyze"),
    st.Page(lambda: alert_details.render(client), title="Alert details", icon=":material/bug_report:", url_path="alerts"),
    st.Page(lambda: performance.render(client), title="Model performance", icon=":material/speed:", url_path="performance"),
    st.Page(lambda: live_monitor.render(client), title="Live monitor", icon=":material/sensors:", url_path="live"),
    st.Page(lambda: threat_intel.render(client), title="Threat intelligence", icon=":material/security:", url_path="intel"),
    st.Page(lambda: settings.render(client), title="Settings", icon=":material/settings:", url_path="settings"),
]

with st.sidebar:
    st.markdown("### :material/shield: Cyber IDS")
    st.caption("Hybrid ML + Rule Intrusion Detection")

page = st.navigation(pages, position="sidebar")

with st.sidebar:
    health, _ = check_api_health(client)
    if health and health.get("status") == "ok":
        st.badge("API connected", icon=":material/check_circle:", color="green")
        if health.get("model_loaded"):
            st.caption("Engine status: models loaded")
        else:
            st.caption("Engine status: models not loaded")
    else:
        st.badge("API offline", icon=":material/error:", color="red")
        st.caption("Start backend: `uvicorn api.main:app --reload`")

st.title(page.title, icon=page.icon)
page.run()
