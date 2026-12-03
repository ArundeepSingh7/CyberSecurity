"""Live Monitor view — real-time attack launcher and streaming alert feed."""
import threading
import time as _time
from typing import Any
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

_SEV_COLOR = {"HIGH": "red", "MEDIUM": "orange", "LOW": "green"}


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
    """Render live capture KPIs and newest alerts."""
    status_data, _ = client.live_status()
    if status_data:
        pkts = status_data.get("packets_seen", 0)
        win = status_data.get("window_seconds", 2.0)
        mode = "Npcap packet capture" if (status_data.get("has_pcap") and status_data.get("capture_mode") == "npcap") else "Application telemetry"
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
    high_count = sum(1 for a in sorted_alerts if a.get("severity") == "HIGH")
    attack_types_seen = sorted({a.get("attack_type", "Unknown") for a in sorted_alerts})

    with st.container(horizontal=True):
        st.metric("Total alerts", len(sorted_alerts), border=True)
        st.metric("High severity", high_count, border=True)
        st.metric("Classes detected", len(attack_types_seen), border=True)

    for alert in sorted_alerts[:20]:
        sev = alert.get("severity", "LOW")
        score = alert.get("final_score", 0.0)
        atype = alert.get("attack_type", "Unknown")
        mitre = alert.get("mitre_id", "")
        mitre_name = alert.get("mitre_name", "")
        src_ip = alert.get("source_ip", "127.0.0.1")
        src_port = alert.get("source_port")
        dst_port = alert.get("destination_port")
        ts_val = alert.get("timestamp")
        ts_str = _time.strftime("%H:%M:%S", _time.localtime(ts_val)) if ts_val else ""
        endpoint_str = f"{src_ip}:{src_port}" if src_port else src_ip
        if dst_port:
            endpoint_str += f" → :{dst_port}"

        with st.container(border=True):
            c1, c2, c3 = st.columns([1.4, 2.2, 2.4])
            with c1:
                st.badge(f"#{alert.get('id', '?')} {sev}", color=_SEV_COLOR.get(sev, "gray"))
                if ts_str:
                    st.caption(ts_str)
            with c2:
                st.markdown(f"**{atype}** — score `{score:.3f}`")
                if mitre:
                    st.caption(f"MITRE {mitre}: {mitre_name}")
            with c3:
                st.markdown(f"`{endpoint_str}`")
                fired = [f"{d}: {s:.2f}" for d, s in alert.get("detector_scores", {}).items() if s >= 0.45]
                if fired:
                    st.caption(", ".join(fired))

            trace = alert.get("trace", [])
            reasons = alert.get("reasons", [])
            if trace or reasons:
                with st.expander("Pipeline trace & explainability"):
                    if trace:
                        st.code("\n".join(trace), language="text")
                    for r in reasons:
                        st.markdown(f"- `{r}`")


@st.fragment(run_every=3)
def _live_feed_polling(client: APIClient) -> None:
    """Auto-refreshing live feed fragment (runs every 3s while capture is active)."""
    _render_alert_feed(client, is_running=True)


def render(client: APIClient) -> None:
    """Render live traffic controls, attack launcher, and streaming feed."""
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
                    st.toast(f"{title} launched against 127.0.0.1:{default_port}")

    h_col1, h_col2 = st.columns([3, 1], vertical_alignment="center")
    h_col1.subheader("Live alert feed")
    if h_col2.button("Refresh", icon=":material/refresh:", width="stretch"):
        st.rerun()

    if is_running:
        _live_feed_polling(client)
    else:
        _render_alert_feed(client, is_running=False)
