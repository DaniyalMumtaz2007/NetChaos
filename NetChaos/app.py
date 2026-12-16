import json
import os
import tempfile
from typing import Optional

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

from packet_analyzer import analyze, inspect_packets, summary
from traffic_generator import PRESETS, SERVER_ACTION_LABELS, SERVER_ACTIONS, run_simulation
from ui_components import (
    ACCENT,
    AMBER,
    GREEN,
    INK,
    LINE,
    MUTED,
    PAPER,
    RED,
    apply_theme,
    render_interactive_charts,
    render_wan_map_simulator,
)
from wan_game import render_incident_tab, render_prevent_tab, render_replay_tab


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CAPTURES_DIR = os.path.join(BASE_DIR, "captures")


# ---------------------------------------------------------------------------
# Capture helpers
# ---------------------------------------------------------------------------
def list_captures() -> list:
    if not os.path.isdir(CAPTURES_DIR):
        return []
    files = [
        f
        for f in os.listdir(CAPTURES_DIR)
        if f.lower().endswith((".pcap", ".pcapng")) and not f.startswith("test_")
    ]
    files.sort(key=lambda name: (name != "netchaos_capture.pcap", name != "dummy_outage.pcap", name))
    return files


def load_timeline(pcap_path: str) -> Optional[dict]:
    json_path = os.path.splitext(pcap_path)[0] + ".json"
    if not os.path.exists(json_path):
        return None
    try:
        with open(json_path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


@st.cache_data(show_spinner=False)
def load_capture(pcap_path: str, file_mtime: float, bucket_size: int = 1) -> pd.DataFrame:
    _ = file_mtime
    return analyze(pcap_path, bucket_size=bucket_size)


@st.cache_data(show_spinner=False)
def load_packet_rows(pcap_path: str, file_mtime: float, limit: int = 200, display_filter: Optional[str] = None):
    _ = file_mtime
    return inspect_packets(pcap_path, limit=limit, display_filter=display_filter)


# ---------------------------------------------------------------------------
# Custom simulation state
# ---------------------------------------------------------------------------
def _load_preset_into_state(preset_key: str) -> None:
    p = PRESETS[preset_key]
    st.session_state["sim_duration"] = int(p["duration_sec"])
    st.session_state["sim_drop_pct"] = int(round(float(p["drop_rate"]) * 100))
    st.session_state["sim_delay_ms"] = int(p["delay_ms"])
    st.session_state["sim_jitter_ms"] = int(p["jitter_ms"])
    st.session_state["sim_icmp_pct"] = int(round(float(p["icmp_rate"]) * 100))
    st.session_state["sim_fault_window"] = (
        int(round(float(p["fault_start_ratio"]) * 100)),
        int(round(float(p["fault_end_ratio"]) * 100)),
    )
    st.session_state["sim_pps"] = int(p["pps_rate"])
    st.session_state["sim_nodes"] = int(p["num_nodes"])
    st.session_state["sim_server_action"] = str(p["server_action"])


def _init_sim_state() -> None:
    if "preset_name" not in st.session_state:
        default_preset = "Custom Fault Injection"
        st.session_state["preset_name"] = default_preset
        _load_preset_into_state(default_preset)

    if "active_pcap" not in st.session_state:
        existing = list_captures()
        default_name = "sample_ms_wan_2023.pcap" if "sample_ms_wan_2023.pcap" in existing else (
            "dummy_outage.pcap" if "dummy_outage.pcap" in existing else (existing[0] if existing else None)
        )
        st.session_state["active_pcap"] = os.path.join(CAPTURES_DIR, default_name) if default_name else None
        st.session_state["last_sim_stats"] = None


def _apply_preset() -> None:
    _load_preset_into_state(st.session_state.get("preset_name", "Custom Fault Injection"))


def _run_and_activate(
    mode: str,
    duration_sec: int,
    drop_pct: int,
    delay_ms: int,
    jitter_ms: int,
    icmp_pct: int,
    fault_window: tuple,
    pps_rate: int,
    num_nodes: int,
    server_action: str,
    payload_size: int = 1200,
    live_mode: bool = False,
    seed_val: int = 42,
) -> None:
    out_path = os.path.join(CAPTURES_DIR, f"sim_{mode}.pcap")
    stats = run_simulation(
        duration_sec=duration_sec,
        drop_rate=drop_pct / 100.0,
        delay_ms=float(delay_ms),
        jitter_ms=float(jitter_ms),
        icmp_storm_rate=icmp_pct / 100.0,
        pps_rate=pps_rate,
        mode=mode,
        fault_start_ratio=fault_window[0] / 100.0,
        fault_end_ratio=fault_window[1] / 100.0,
        num_nodes=num_nodes,
        server_action=server_action,
        payload_size=payload_size,
        output_pcap=out_path,
        live_mode=live_mode,
        seed=None if seed_val == 0 else int(seed_val),
    )
    st.session_state["active_pcap"] = out_path
    st.session_state["last_sim_stats"] = stats


def _plain_english_verdict(bucket_df: pd.DataFrame, server_action: str) -> str:
    avg_tput = bucket_df["throughput_kbps"].mean()
    total_retx = int(bucket_df["retransmissions"].sum())
    total_icmp = int(bucket_df["icmp_errors"].sum())
    max_rtt = bucket_df["rtt_ms"].max()

    if server_action == "offline":
        return (
            f"The central server is offline. Traffic hit a forwarding blackhole during the fault window "
            f"({total_retx} TCP retries, {total_icmp} ICMP unreachable errors)."
        )
    if total_retx == 0 and total_icmp == 0 and (pd.isna(max_rtt) or max_rtt < 60):
        return f"The path is healthy: steady delivery at {avg_tput:.1f} kbps, no retransmissions, low latency."
    if total_retx > 0 and total_icmp > 0:
        if pd.notna(max_rtt):
            return (
                f"Routing and transport are degraded: {total_icmp} ICMP type 3 errors, "
                f"{total_retx} TCP retransmissions, and RTT peaking at {max_rtt:.0f} ms."
            )
        return f"Routing blackhole: {total_icmp} ICMP type 3 errors and {total_retx} TCP retransmissions."
    if pd.notna(max_rtt) and max_rtt >= 80:
        return f"Queueing delay: RTT reached {max_rtt:.0f} ms without widespread drops."
    return f"Mixed activity: {avg_tput:.1f} kbps average with {total_retx} retransmissions."


def _timeline_bar(duration_sec: int, fault_window: tuple, no_fault: bool) -> None:
    """Show what the run will look like before it is run."""
    if no_fault:
        st.caption("No fault in this scenario. Traffic stays normal for the whole run.")
        return
    a, b = fault_window
    t1 = duration_sec * a / 100.0
    t2 = duration_sec * b / 100.0
    st.markdown(
        f"""
        <div style="display:flex;height:10px;border-radius:2px;overflow:hidden;margin:6px 0 4px 0;">
          <div style="width:{a}%;background:{GREEN};"></div>
          <div style="width:{b - a}%;background:{RED};"></div>
          <div style="width:{100 - b}%;background:{AMBER};"></div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.caption(
        f"Normal until {t1:.0f} s, then the fault runs until {t2:.0f} s, then the network recovers until {duration_sec} s."
    )


# ---------------------------------------------------------------------------
# Explore: custom simulation
# ---------------------------------------------------------------------------
def render_custom_simulation() -> None:
    st.caption(
        "Build your own network fault and see what it does. This is separate from the Microsoft replay. "
        "Every run goes: normal traffic, then the fault, then recovery."
    )

    preset_key = st.selectbox("Scenario", list(PRESETS.keys()), key="preset_name", on_change=_apply_preset)
    preset_cfg = PRESETS[preset_key]
    mode = str(preset_cfg["mode"])
    st.caption(str(preset_cfg["description"]))

    no_fault = mode == "baseline" and st.session_state["sim_server_action"] == "healthy"
    _timeline_bar(int(st.session_state["sim_duration"]), tuple(st.session_state["sim_fault_window"]), no_fault)

    run_clicked = st.button("Run simulation", type="primary")

    with st.expander("Customize"):
        c1, c2 = st.columns(2)
        with c1:
            num_nodes = st.slider("Nodes", min_value=3, max_value=10, step=1, key="sim_nodes")
            duration_sec = st.slider("Duration (s)", min_value=10, max_value=60, step=5, key="sim_duration")
            fault_window = st.slider(
                "Fault window (% of run)", min_value=5, max_value=95, step=5, key="sim_fault_window", disabled=no_fault
            )
            server_action = st.selectbox(
                "Central server during the fault",
                list(SERVER_ACTIONS),
                format_func=lambda k: SERVER_ACTION_LABELS[k],
                key="sim_server_action",
            )
        with c2:
            drop_pct = st.slider(
                "Packet drop (%)", min_value=0, max_value=100, step=5, key="sim_drop_pct",
                disabled=(mode in ("baseline", "latency")),
            )
            delay_ms = st.slider("Added delay (ms)", min_value=0, max_value=500, step=10, key="sim_delay_ms", disabled=no_fault)
            jitter_ms = st.slider("Jitter (ms)", min_value=0, max_value=200, step=5, key="sim_jitter_ms", disabled=no_fault)
            icmp_pct = st.slider(
                "ICMP unreachable (%)", min_value=0, max_value=100, step=5, key="sim_icmp_pct",
                disabled=(mode in ("baseline", "latency")),
            )
        st.markdown("**More options**")
        a1, a2, a3 = st.columns(3)
        with a1:
            pps_rate = st.slider("Packets per second", min_value=10, max_value=80, step=5, key="sim_pps")
            payload_size = st.selectbox("TCP payload (bytes)", [512, 1000, 1200, 1400], index=2)
        with a2:
            bucket_size = st.selectbox("Chart bucket (s)", [1, 2, 5], index=0)
            seed_val = st.number_input("Random seed (0 = random)", min_value=0, max_value=99999, value=42, step=1)
        with a3:
            live_mode = st.checkbox("Replay live on the network (sendp)", value=False)

    if run_clicked:
        try:
            with st.spinner(f"Running '{preset_key}' ({num_nodes} nodes)..."):
                _run_and_activate(
                    mode=mode,
                    duration_sec=duration_sec,
                    drop_pct=drop_pct,
                    delay_ms=delay_ms,
                    jitter_ms=jitter_ms,
                    icmp_pct=icmp_pct,
                    fault_window=fault_window,
                    pps_rate=pps_rate,
                    num_nodes=num_nodes,
                    server_action=server_action,
                    payload_size=payload_size,
                    live_mode=live_mode,
                    seed_val=int(seed_val),
                )
        except Exception as exc:
            st.error(f"Simulation failed: {exc}")

    active_pcap = st.session_state.get("active_pcap")
    st.divider()
    if not active_pcap or not os.path.exists(active_pcap):
        st.info("No capture loaded yet. Press Run simulation.")
    else:
        st.caption(f"Showing {os.path.basename(active_pcap)}")
        render_results(active_pcap, bucket_size, num_nodes, server_action)

    with st.expander("Load a different capture"):
        captures = list_captures()
        if captures:
            selected_capture = st.selectbox("Saved capture", captures, index=0)
            if st.button("Load capture"):
                st.session_state["active_pcap"] = os.path.join(CAPTURES_DIR, selected_capture)
                st.session_state["last_sim_stats"] = None
                st.rerun()
        uploaded_pcap = st.file_uploader("Or upload a .pcap / .pcapng file", type=["pcap", "pcapng"])
        if uploaded_pcap is not None:
            tmp_path = os.path.join(tempfile.gettempdir(), f"netchaos_{uploaded_pcap.name}")
            with open(tmp_path, "wb") as f:
                f.write(uploaded_pcap.getbuffer())
            if st.session_state.get("active_pcap") != tmp_path:
                st.session_state["active_pcap"] = tmp_path
                st.session_state["last_sim_stats"] = None
                st.rerun()


def render_results(active_pcap: str, bucket_size: int, num_nodes: int, server_action: str) -> None:
    file_mtime = os.path.getmtime(active_pcap)
    bucket_df = load_capture(active_pcap, file_mtime, bucket_size=bucket_size)

    if bucket_df.empty:
        st.warning(f"{os.path.basename(active_pcap)} has no TCP or ICMP traffic to analyze.")
        return

    timeline = load_timeline(active_pcap)
    eff_nodes = int(timeline.get("num_nodes", num_nodes)) if timeline else num_nodes
    eff_srv = str(timeline.get("server_action", server_action)) if timeline else server_action

    st.markdown(f"**{_plain_english_verdict(bucket_df, eff_srv)}**")

    avg_tput = bucket_df["throughput_kbps"].mean()
    med_rtt = bucket_df["rtt_ms"].median()
    max_rtt = bucket_df["rtt_ms"].max()
    avg_jit = bucket_df["jitter_ms"].mean() if "jitter_ms" in bucket_df.columns else None
    total_retx = int(bucket_df["retransmissions"].sum())
    total_dupack = int(bucket_df["dup_acks"].sum())
    total_icmp = int(bucket_df["icmp_errors"].sum())

    tput_delta = None
    if "phase" in bucket_df.columns and (bucket_df["phase"] == "baseline").any() and (bucket_df["phase"] == "failure").any():
        base_tput = bucket_df.loc[bucket_df["phase"] == "baseline", "throughput_kbps"].mean()
        fail_tput = bucket_df.loc[bucket_df["phase"] == "failure", "throughput_kbps"].mean()
        if base_tput > 0:
            tput_delta = f"{((fail_tput - base_tput) / base_tput) * 100.0:+.1f}% during fault"

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Goodput", f"{avg_tput:.1f} kbps", delta=tput_delta)
    k2.metric(
        "Median RTT",
        f"{med_rtt:.1f} ms" if pd.notna(med_rtt) else "n/a",
        delta=f"Peak {max_rtt:.1f} ms" if pd.notna(max_rtt) else None,
        delta_color="off",
    )
    k3.metric("Jitter", f"{avg_jit:.1f} ms" if pd.notna(avg_jit) else "n/a")
    k4.metric("Retx / dup ACK / ICMP", f"{total_retx} / {total_dupack} / {total_icmp}")

    st.subheader(f"Topology, {eff_nodes} nodes")
    st.caption("Blue: data. Green: ACK. Amber: delayed. Red: dropped. Click a node for details.")
    render_wan_map_simulator(bucket_df, timeline, num_nodes=eff_nodes, server_action=eff_srv)

    st.subheader("Telemetry")
    render_interactive_charts(bucket_df, timeline)

    with st.expander("Data and downloads"):
        phase_summary = summary(bucket_df)
        if phase_summary is not None:
            st.markdown("**Average by phase**")
            st.dataframe(phase_summary, width="stretch")
        st.markdown("**Per-bucket telemetry**")
        st.dataframe(bucket_df, width="stretch", hide_index=True)
        dl1, dl2 = st.columns(2)
        with dl1:
            st.download_button(
                "Download CSV",
                data=bucket_df.to_csv(index=False).encode("utf-8"),
                file_name=f"{os.path.splitext(os.path.basename(active_pcap))[0]}_metrics.csv",
                mime="text/csv",
                width="stretch",
            )
        with dl2:
            with open(active_pcap, "rb") as f:
                st.download_button(
                    "Download PCAP",
                    data=f.read(),
                    file_name=os.path.basename(active_pcap),
                    mime="application/vnd.tcpdump.pcap",
                    width="stretch",
                )


# ---------------------------------------------------------------------------
# Explore: compare and inspect
# ---------------------------------------------------------------------------
def _style_axes(ax, title: str, ylabel: str) -> None:
    ax.set_facecolor(PAPER)
    ax.set_title(title, loc="left", fontsize=11, color=INK)
    ax.set_xlabel("Time (s)", fontsize=9, color=MUTED)
    ax.set_ylabel(ylabel, fontsize=9, color=MUTED)
    ax.tick_params(colors=MUTED, labelsize=9, length=0)
    ax.grid(True, axis="y", color="#ECEEF0", linewidth=1)
    ax.set_axisbelow(True)
    ax.set_ylim(bottom=0)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(LINE)
    ax.legend(frameon=False, fontsize=9, labelcolor=MUTED)


def render_comparison_section(active_pcap: Optional[str]) -> None:
    st.caption("Compare a healthy baseline against a fault capture, for example the 2023 outage replay.")
    captures = list_captures()
    if not captures:
        st.info("No captures found. Run a simulation or add .pcap files to the captures folder.")
        return

    c_left, c_right = st.columns(2)
    ref_default = captures.index("sample_baseline.pcap") if "sample_baseline.pcap" in captures else 0
    active_name = os.path.basename(active_pcap) if active_pcap else captures[0]
    tgt_default = captures.index(active_name) if active_name in captures else 0

    with c_left:
        ref_name = st.selectbox("Baseline capture", captures, index=ref_default, key="cmp_ref")
    with c_right:
        tgt_name = st.selectbox("Fault capture", captures, index=tgt_default, key="cmp_tgt")

    ref_path = os.path.join(CAPTURES_DIR, ref_name)
    tgt_path = os.path.join(CAPTURES_DIR, tgt_name)
    ref_df = load_capture(ref_path, os.path.getmtime(ref_path), bucket_size=1)
    tgt_df = load_capture(tgt_path, os.path.getmtime(tgt_path), bucket_size=1)

    if ref_df.empty or tgt_df.empty:
        st.warning("One of the selected captures has no TCP or ICMP traffic to analyze.")
        return

    ref_tput = ref_df["throughput_kbps"].mean()
    tgt_tput = tgt_df["throughput_kbps"].mean()
    tput_pct = ((tgt_tput - ref_tput) / ref_tput * 100.0) if ref_tput > 0 else 0.0

    ref_rtt = ref_df["rtt_ms"].median()
    tgt_rtt = tgt_df["rtt_ms"].median()
    rtt_ratio = (tgt_rtt / ref_rtt) if (pd.notna(ref_rtt) and pd.notna(tgt_rtt) and ref_rtt > 0) else None

    ref_jit = ref_df["jitter_ms"].mean()
    tgt_jit = tgt_df["jitter_ms"].mean()
    jit_delta = (tgt_jit - ref_jit) if (pd.notna(ref_jit) and pd.notna(tgt_jit)) else None

    tgt_retx = int(tgt_df["retransmissions"].sum())
    ref_retx = int(ref_df["retransmissions"].sum())
    tgt_icmp = int(tgt_df["icmp_errors"].sum())

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Goodput", f"{tgt_tput:.1f} kbps", delta=f"{tput_pct:+.1f}% vs baseline")
    m2.metric(
        "Median RTT",
        f"{tgt_rtt:.1f} ms" if pd.notna(tgt_rtt) else "n/a",
        delta=f"{rtt_ratio:.1f}x baseline" if rtt_ratio is not None else None,
        delta_color="inverse",
    )
    m3.metric(
        "Jitter",
        f"{tgt_jit:.1f} ms" if pd.notna(tgt_jit) else "n/a",
        delta=f"{jit_delta:+.1f} ms vs baseline" if jit_delta is not None else None,
        delta_color="inverse",
    )
    m4.metric("Retx / ICMP", f"{tgt_retx} / {tgt_icmp}", delta=f"{tgt_retx - ref_retx:+d} retx vs baseline", delta_color="inverse")

    p1, p2 = st.columns(2)
    with p1:
        fig, ax = plt.subplots(figsize=(6.4, 3.4), facecolor=PAPER)
        ax.plot(ref_df["time"], ref_df["throughput_kbps"], color="#9AA0A6", linewidth=1.8, linestyle="--", label="Baseline")
        ax.plot(tgt_df["time"], tgt_df["throughput_kbps"], color=ACCENT, linewidth=2, label="Fault")
        _style_axes(ax, "Goodput", "kbps")
        fig.tight_layout()
        st.pyplot(fig, width="stretch")
        plt.close(fig)

    with p2:
        fig, ax = plt.subplots(figsize=(6.4, 3.4), facecolor=PAPER)
        ref_v = ref_df.dropna(subset=["rtt_ms"])
        tgt_v = tgt_df.dropna(subset=["rtt_ms"])
        if not ref_v.empty:
            ax.plot(ref_v["time"], ref_v["rtt_ms"], color="#9AA0A6", linewidth=1.8, linestyle="--", label="Baseline")
        if not tgt_v.empty:
            ax.plot(tgt_v["time"], tgt_v["rtt_ms"], color=ACCENT, linewidth=2, label="Fault")
        _style_axes(ax, "Round-trip time", "ms")
        fig.tight_layout()
        st.pyplot(fig, width="stretch")
        plt.close(fig)


def render_inspector_section(pcap_path: Optional[str]) -> None:
    st.caption("Look at individual packets: sequence numbers, duplicate ACKs and ICMP errors.")
    if not pcap_path or not os.path.exists(pcap_path):
        st.info("Run a simulation or load a capture to inspect its packets.")
        return

    display_filters = {
        "All packets (first 200)": None,
        "Fault signals (ICMP, retransmissions, dup ACKs)": "icmp || tcp.analysis.retransmission || tcp.analysis.duplicate_ack",
        "ICMP unreachable": "icmp.type == 3",
        "TCP retransmissions": "tcp.analysis.retransmission",
        "UDP / DNS probes": "udp",
    }

    f0, f1, f2 = st.columns([1.6, 1.0, 1.6])
    with f0:
        filter_label = st.selectbox("Filter", list(display_filters.keys()))
    active_filter = display_filters[filter_label]

    mtime = os.path.getmtime(pcap_path)
    pkt_df, engine = load_packet_rows(pcap_path, mtime, limit=200, display_filter=active_filter)
    if pkt_df.empty:
        st.info(f"No packets in {os.path.basename(pcap_path)} match this filter.")
        return

    engine_label = "PyShark (tshark)" if engine == "pyshark" else "Scapy"
    st.caption(f"{os.path.basename(pcap_path)}: {len(pkt_df)} packets, parsed with {engine_label}.")

    with f1:
        protos = ["All"] + sorted(pkt_df["Protocol"].dropna().unique().tolist())
        proto_choice = st.selectbox("Protocol", protos)
    with f2:
        search_txt = st.text_input("Search", placeholder="IP, flag or text, e.g. 10.10.1.1")

    filtered = pkt_df
    if proto_choice != "All":
        filtered = filtered[filtered["Protocol"] == proto_choice]
    if search_txt.strip():
        q = search_txt.strip().lower()
        mask = (
            filtered["Source"].astype(str).str.lower().str.contains(q)
            | filtered["Destination"].astype(str).str.lower().str.contains(q)
            | filtered["Info"].astype(str).str.lower().str.contains(q)
            | filtered["Protocol"].astype(str).str.lower().str.contains(q)
        )
        filtered = filtered[mask]

    st.dataframe(filtered, width="stretch", hide_index=True, height=420)


# ---------------------------------------------------------------------------
# Page
# ---------------------------------------------------------------------------
def main() -> None:
    st.set_page_config(page_title="NetChaos", layout="wide", initial_sidebar_state="collapsed")
    apply_theme()
    _init_sim_state()

    st.title("NetChaos")
    st.caption("Case study: Microsoft's global WAN outage, January 25, 2023.")

    tab_case, tab_replay, tab_prevent, tab_explore = st.tabs(["The incident", "Replay it", "Prevent it", "Explore"])

    with tab_case:
        render_incident_tab()

    with tab_replay:
        render_replay_tab()

    with tab_prevent:
        render_prevent_tab()

    with tab_explore:
        sub_sim, sub_cmp, sub_pkt = st.tabs(["Custom simulation", "Compare captures", "Packet inspector"])
        with sub_sim:
            render_custom_simulation()
        with sub_cmp:
            render_comparison_section(st.session_state.get("active_pcap"))
        with sub_pkt:
            render_inspector_section(st.session_state.get("active_pcap"))


if __name__ == "__main__":
    main()
