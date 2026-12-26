"""Live Monitor view — real-time attack launcher and flicker-free alert feed."""
import threading
import time as _time
from typing import Any
import pandas as pd
import streamlit as st
from ui.api_client import APIClient

_ATTACK_SPECS = [
    ("PortScan", "Port scan", "Probes common ports with SYN packets to discover open services.", "portscan", 22, 10),
    ("DoS", "DoS flood", "Floods the `/slow` endpoint to saturate server threads.", "dos", 5000, 50),
    ("DDoS", "DDoS flood", "Distributed flood from simulated source IPs across endpoints.", "ddos", 5000, 50),
    ("BruteForce", "Brute force", "Tries dictionary passwords against `/login` and port 22.", "bruteforce", 22, 15),
    ("WebAttack", "Web attack", "Sends SQLi, XSS, and path traversal payloads.", "webattack", 5000, 10),
    ("Bot", "Bot C2 beacon", "Simulates periodic malware beaconing to unusual ports.", "bot", 8080, 10),
]


def _launch_attack_thread(attack_type: str, duration: int = 6) -> None:
    """Launch a localhost-only attack simulation in a background thread."""
    def _worker() -> None:
        try:
            if attack_type == "portscan":
                from attacks.port_scan_attack import PortScanAttack
                PortScanAttack(target="127.0.0.1", port=5000, duration=duration).run()
            elif attack_type == "dos":
                from attacks.dos_attack import DoSAttack
                DoSAttack(target="127.0.0.1", port=5000, duration=duration).run()
            elif attack_type == "ddos":
                from attacks.ddos_attack import DDoSAttack
                DDoSAttack(target="127.0.0.1", port=5000, duration=duration).run()
            elif attack_type == "bruteforce":
                from attacks.bruteforce_attack import BruteForceAttack
                BruteForceAttack(target="127.0.0.1", port=5000, duration=duration).run()
            elif attack_type == "webattack":
                from attacks.web_attack import WebAttack
                WebAttack(target="127.0.0.1", port=5000, duration=duration).run()
            elif attack_type == "bot":
                from attacks.bot_attack import BotAttack
                BotAttack(target="127.0.0.1", port=5000, duration=duration).run()
        except Exception as exc:
            print(f"[AttackLauncher] Error: {exc}")

    threading.Thread(target=_worker, daemon=True).start()


def _render_alert_feed(client: APIClient, is_running: bool) -> None:
    """Render live capture KPIs, alert table, and optional trace inspector."""
    status_data, _ = client.live_status()
    if status_data:
        pkts = status_data.get("packets_seen", 0)
        win = status_data.get("window_seconds", 2.0)
        mode = (
            "Npcap packet capture"
            if (status_data.get("has_pcap") and status_data.get("capture_mode") == "npcap")
            else "Application telemetry"
        )
        if is_running:
            st.badge(f"Running — {mode}", icon=":material/sensors:", color="green")
            st.caption(f"Packets observed: **{pkts:,}** | Window: **{win}s**")
        else:
            st.badge("Stopped", icon=":material/pause_circle:", color="gray")

    alerts_data, err = client.live_alerts(since_id=0)
    if err:
        st.error(f"Could not fetch live alerts: {err}")
        return

    if not alerts_data:
        st.info("No live alerts yet. Start capture and launch an attack to see detections.")
        return

    sorted_alerts: list[dict[str, Any]] = sorted(alerts_data, key=lambda a: a.get("id", 0), reverse=True)

    # Show toast notifications only for newly arrived alerts
    max_id = max((a.get("id", 0) for a in sorted_alerts), default=0)
    if "_last_toast_alert_id" not in st.session_state:
        st.session_state["_last_toast_alert_id"] = max_id
    else:
        last_id = st.session_state["_last_toast_alert_id"]
        new_alerts = [a for a in sorted_alerts if a.get("id", 0) > last_id]
        if new_alerts:
            for a in new_alerts[:3]:
                sev = a.get("severity", "LOW")
                atype = a.get("attack_type", "Unknown")
                score = a.get("final_score", 0.0)
                src_ip = a.get("source_ip", "127.0.0.1")
                st.toast(
                    f"**{sev} alert:** {atype} (score `{score:.2f}`) from `{src_ip}`",
                    icon=":material/warning:",
                )
            if len(new_alerts) > 3:
                st.toast(
                    f"+{len(new_alerts) - 3} more new security alerts detected",
                    icon=":material/notifications_active:",
                )
            st.session_state["_last_toast_alert_id"] = max_id

    high_count = sum(1 for a in sorted_alerts if a.get("severity") == "HIGH")
    attack_types_seen = sorted({a.get("attack_type", "Unknown") for a in sorted_alerts})

    with st.container(horizontal=True):
        st.metric("Total alerts", len(sorted_alerts), border=True)
        st.metric("High severity", high_count, border=True)
        st.metric("Classes detected", len(attack_types_seen), border=True)

    rows = []
    for alert in sorted_alerts[:50]:
        ts_val = alert.get("timestamp")
        src_ip = alert.get("source_ip", "127.0.0.1")
        src_port = alert.get("source_port")
        dst_port = alert.get("destination_port")
        endpoint = f"{src_ip}:{src_port}" if src_port else src_ip
        if dst_port:
            endpoint += f" → :{dst_port}"
        fired = [f"{d}: {s:.2f}" for d, s in alert.get("detector_scores", {}).items() if s >= 0.45]
        rows.append({
            "ID": alert.get("id", 0),
            "Time": _time.strftime("%H:%M:%S", _time.localtime(ts_val)) if ts_val else "",
            "Severity": alert.get("severity", "LOW"),
            "Attack type": alert.get("attack_type", "Unknown"),
            "Score": float(alert.get("final_score", 0.0)),
            "MITRE": alert.get("mitre_id", "") or "-",
            "Flow": endpoint,
            "Detectors": ", ".join(fired) if fired else "Ensemble",
        })

    st.dataframe(
        pd.DataFrame(rows),
        hide_index=True,
        width="stretch",
        column_config={
            "ID": st.column_config.NumberColumn("#", format="%d"),
            "Score": st.column_config.ProgressColumn("Confidence", min_value=0.0, max_value=1.0, format="%.2f"),
        },
        alt="Live security alerts feed",
    )

    options = [
        f"#{a.get('id', '?')} — {a.get('attack_type', 'Unknown')} ({a.get('severity', 'LOW')}, {a.get('final_score', 0.0):.2f})"
        for a in sorted_alerts[:25]
    ]
    selected = st.selectbox("Inspect alert trace", options, index=0, key="live_trace_select")
    chosen = sorted_alerts[options.index(selected)]

    with st.expander("Pipeline trace & explainability", expanded=False):
        trace = chosen.get("trace", [])
        reasons = chosen.get("reasons", [])
        if trace:
            st.code("\n".join(trace), language="text")
        if reasons:
            for r in reasons:
                st.markdown(f"- `{r}`")
        if not trace and not reasons:
            st.caption("No trace details recorded for this alert.")


@st.fragment(run_every=3)
def _live_feed_polling(client: APIClient) -> None:
    """Auto-refreshing live feed fragment (runs every 3s while enabled)."""
    _render_alert_feed(client, is_running=True)


def render(client: APIClient) -> None:
    """Render live traffic controls, attack launcher, and streaming feed."""
    # Suppress Streamlit's stale-element fade/dimming and status spinner flash during live polls
    st.html(
        """
        <style>
        [data-stale="true"],
        [data-testid="stAppViewContainer"],
        [data-testid="stAppViewBlockContainer"],
        .stElementContainer {
            opacity: 1 !important;
            filter: none !important;
            transition: none !important;
        }
        div[data-testid="stStatusWidget"] {
            display: none !important;
        }
        </style>
        """
    )

    with st.container(border=True):
        col_ctrl, col_win, col_strat, col_thresh = st.columns([1.2, 1, 1, 1], vertical_alignment="bottom")
        with col_win:
            window_s = st.number_input("Window (s)", min_value=1.0, max_value=30.0, value=2.0, step=1.0)
        with col_strat:
            strat_choice = st.selectbox("Strategy", ["max", "weighted", "vote"], index=0)
        with col_thresh:
            threshold = st.slider("Threshold", 0.0, 1.0, 0.45, 0.05)

        status_data, _ = client.live_status()
        is_running = bool(status_data and status_data.get("running"))

        ctrl_key = f"{strat_choice}_{threshold}_{window_s}"
        if is_running and st.session_state.get("_live_ctrl_key") != ctrl_key:
            client.live_start(window_seconds=window_s, strategy=strat_choice, threshold=threshold)
            st.session_state["_live_ctrl_key"] = ctrl_key

        with col_ctrl:
            if not is_running:
                if st.button("Start capture", icon=":material/play_arrow:", type="primary", width="stretch"):
                    _, err = client.live_start(window_seconds=window_s, strategy=strat_choice, threshold=threshold)
                    if err:
                        st.error(f"Could not start: {err}")
                    else:
                        st.session_state["_live_ctrl_key"] = ctrl_key
                        st.rerun()
            else:
                if st.button("Stop capture", icon=":material/stop:", type="secondary", width="stretch"):
                    client.live_stop()
                    st.rerun()

    st.subheader("Attack simulator (localhost only)")
    if not is_running:
        st.caption("Start capture above to enable the simulator.")

    attack_cols = st.columns(3)
    for idx, (class_name, title, desc, cmd_key, default_port, fwd_pkts) in enumerate(_ATTACK_SPECS):
        with attack_cols[idx % 3]:
            with st.container(border=True):
                st.markdown(f"**{title}**")
                st.caption(desc)
                if st.button(
                    f"Run {title}",
                    key=f"atk_{idx}",
                    disabled=not is_running,
                    type="primary" if is_running else "secondary",
                    width="stretch",
                ):
                    client.live_ingest({
                        "dst_port": default_port,
                        "attack_type": class_name,
                        "src_ip": "10.0.5.99" if class_name == "DDoS" else "127.0.0.1",
                        "fwd_pkts": fwd_pkts,
                    })
                    _launch_attack_thread(cmd_key, duration=6)

    h_col1, h_col2, h_col3 = st.columns([2.5, 1.2, 0.8], vertical_alignment="center")
    h_col1.subheader("Live alert feed")
    auto_refresh = h_col2.toggle("Auto-refresh (3s)", value=True, disabled=not is_running)
    if h_col3.button("Refresh", icon=":material/refresh:", width="stretch"):
        st.rerun()

    if is_running and auto_refresh:
        _live_feed_polling(client)
    else:
        _render_alert_feed(client, is_running=is_running)
