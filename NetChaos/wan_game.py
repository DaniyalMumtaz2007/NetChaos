import os

import pandas as pd
import streamlit as st

from packet_analyzer import CAPTURES_DIR, analyze, load_timeline
from traffic_generator import ensure_sample_captures, evaluate_wan_hardening, run_simulation
from ui_components import render_wan_map_simulator


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WIRESHARK_IMG = os.path.join(BASE_DIR, "wireshark_notes", "image.png")

# baseline -> outage -> step1_rolled_back -> resolved
STAGES = [
    ("baseline", "Normal"),
    ("outage", "Outage"),
    ("step1_rolled_back", "Rolled back"),
    ("resolved", "Recovered"),
]

HINTS = {
    "baseline": (
        "All 8 WAN nodes are healthy (about 20 ms RTT, no loss). "
        "Choose \"Push the global WAN config update\" and press Apply to cause the outage."
    ),
    "outage": (
        "The bad command is live and every router is recomputing its routes. "
        "Try a few responses. Rebooting servers won't help, because packets are lost inside the WAN."
    ),
    "step1_rolled_back": (
        "The bad command is stopped, but routers still need to reconverge. "
        "Restore IGP and re-advertise BGP to bring traffic back."
    ),
    "resolved": (
        "Service is back. Open the \"Prevent it\" tab to test whether safeguards "
        "would have stopped this in the first place."
    ),
}

ACTIONS = {
    "push": "Push the global WAN config update",
    "reboot": "Reboot application servers",
    "rollback": "Halt and roll back the bad config",
    "retx": "Disable TCP retransmissions",
    "restore": "Restore IGP and re-advertise BGP",
}


# ---------------------------------------------------------------------------
# Tab 1: the case study itself
# ---------------------------------------------------------------------------
def render_incident_tab() -> None:
    st.subheader("What happened")
    st.markdown(
        "On January 25, 2023, Microsoft engineers made a planned change to one router in their global network "
        "(the WAN). A command in that change made **every other router in the WAN recompute its adjacency and "
        "forwarding tables**. While they did, routers could not forward packets correctly. "
        "Teams, Outlook, SharePoint, OneDrive and Azure services were slow or unreachable worldwide for about "
        "five and a half hours."
    )

    st.markdown("**Timeline (UTC)**")
    st.table(
        pd.DataFrame(
            [
                ("07:08", "Impact begins."),
                ("07:31", "Microsoft 365 status account says it is investigating."),
                ("08:15", "A networking issue is identified as the likely cause."),
                ("09:26", "Microsoft announces the suspected change was rolled back."),
                ("12:43", "Impact ends, per Microsoft's post-incident report."),
            ],
            columns=["Time", "Event"],
        ).set_index("Time")
    )
    st.caption(
        "Microsoft's report says the network had already started recovering on its own when the change was identified. "
        "Public analyses describe the impact arriving in waves roughly every 30 minutes."
    )

    st.subheader("Why one command reached everywhere")
    st.markdown(
        """
        1. Engineers update the IP address of one WAN router. This is a routine, planned job.
        2. The command they run makes that router send messages to all the other routers in the WAN.
        3. Every router recomputes its adjacencies and forwarding tables at the same time.
        4. While recomputing, routers can't forward packets properly, so traffic to Azure and Microsoft 365 stalls or times out.
        5. The change is rolled back and the routers reconverge. Service returns.
        """
    )

    st.subheader("What went wrong in the process")
    st.markdown(
        """
        - The command had not gone through Microsoft's full qualification process on that router.
        - The same command behaves differently on different network devices.
        - Nothing limited how far one change could spread.
        - Microsoft said it would block highly impactful commands and require all command execution to follow safe-change guidelines.
        """
    )

    st.subheader("How this tool uses it")
    st.markdown(
        "**Replay it** lets you cause the outage and fix it in the right order. "
        "**Prevent it** lets you add safeguards (smaller rollouts, limits, auto-rollback) and replay the same change. "
        "**Explore** has a free-form simulator and packet-level views."
    )
    st.caption(
        "The simulation is a simplified model. Microsoft hasn't published packet captures, so the graphs are illustrative. "
        "The mechanism matches Microsoft's report: routers recompute, then drop traffic. "
        "ThousandEyes saw a burst of BGP route updates; Kentik argues the BGP instability was a symptom rather than the cause."
    )

    with st.expander("Key terms"):
        st.markdown(
            """
            - **WAN:** the long-distance network that links an organization's data centers and regions.
            - **IGP:** the routing protocol routers use inside one network to learn its layout.
            - **BGP:** the protocol used to exchange routes between networks and between regions.
            - **Adjacency:** a working link between two neighboring routers.
            - **Forwarding table (FIB):** the table a router uses to decide where each packet goes. If it is empty or being rebuilt, packets are dropped.
            - **Canary rollout:** applying a change to a small share of devices first.
            - **Blast radius:** how much of the network a single failure affects.
            - **Auto-rollback:** automatically undoing a change when health checks fail.
            - **Graceful restart:** peers keep forwarding on old routes while a router restarts.
            """
        )

    with st.expander("Sources"):
        st.markdown(
            """
            - Microsoft 365 post-incident report, incident MO502273 (Feb 6, 2023): https://www.msxfaq.de/cloud/marketing/mo502273_postincidentreport.pdf
            - BleepingComputer, summary of Microsoft's preliminary report: https://www.bleepingcomputer.com/news/microsoft/massive-microsoft-365-outage-caused-by-wan-router-ip-change/amp/
            - ThousandEyes, outage analysis: https://www.thousandeyes.com/blog/internet-report-episode-50
            - Kentik, "Digging into the recent Azure outage": https://www.kentik.com/blog/digging-into-the-recent-azure-outage
            - Network World, BGP analysis: https://www.networkworld.com/article/3686531/global-microsoft-cloud-service-outage-traced-to-rapid-bgp-router-updates.html
            """
        )


# ---------------------------------------------------------------------------
# State helpers
# ---------------------------------------------------------------------------
def _init_game_state() -> None:
    ensure_sample_captures()
    defaults = {
        "wan_game_stage": "baseline",
        "wan_game_feedback": "",
        "wan_game_level": "info",
        "wan_game_pcap": os.path.join(CAPTURES_DIR, "sample_baseline.pcap"),
        "wan_hardening_result": None,
        "wan_hardening_pcap": None,
        "h_nodes": 8,
        "h_canary": 100,
        "h_purge": 100,
        "h_gr": 0,
        "h_headroom": 15,
        "h_rollback": False,
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v


def _set_vulnerable_defaults() -> None:
    st.session_state["h_nodes"] = 8
    st.session_state["h_canary"] = 100
    st.session_state["h_purge"] = 100
    st.session_state["h_gr"] = 0
    st.session_state["h_headroom"] = 15
    st.session_state["h_rollback"] = False


def _set_hardened_defaults() -> None:
    st.session_state["h_nodes"] = 8
    st.session_state["h_canary"] = 15
    st.session_state["h_purge"] = 20
    st.session_state["h_gr"] = 120
    st.session_state["h_headroom"] = 50
    st.session_state["h_rollback"] = True


def _say(level: str, message: str) -> None:
    st.session_state["wan_game_level"] = level
    st.session_state["wan_game_feedback"] = message


def _trigger_outage() -> None:
    out_path = os.path.join(CAPTURES_DIR, "game_ms_outage.pcap")
    with st.spinner("Pushing the bad command to 8 WAN nodes..."):
        run_simulation(
            duration_sec=20,
            drop_rate=0.45,
            delay_ms=170.0,
            jitter_ms=65.0,
            icmp_storm_rate=0.40,
            pps_rate=40,
            mode="ms_wan_2023",
            num_nodes=8,
            server_action="overload",
            output_pcap=out_path,
            seed=2023,
        )
    st.session_state["wan_game_stage"] = "outage"
    st.session_state["wan_game_pcap"] = out_path
    _say(
        "error",
        "Outage. Every router is recomputing its adjacency and forwarding tables. "
        "Routes disappear, packets are dropped (ICMP type 3), and backup paths fill with queued traffic.",
    )


def _recover() -> None:
    out_path = os.path.join(CAPTURES_DIR, "game_ms_recovered.pcap")
    with st.spinner("Reconverging IGP and BGP, then ramping TCP back up..."):
        run_simulation(
            duration_sec=20,
            drop_rate=0.05,
            delay_ms=30.0,
            jitter_ms=10.0,
            icmp_storm_rate=0.0,
            pps_rate=40,
            mode="custom",
            fault_start_ratio=0.15,
            fault_end_ratio=0.35,
            num_nodes=8,
            server_action="healthy",
            output_pcap=out_path,
            seed=2024,
        )
    st.session_state["wan_game_stage"] = "resolved"
    st.session_state["wan_game_pcap"] = out_path
    _say(
        "success",
        "Recovered. Adjacencies stabilized, routes reconverged, and TCP windows ramped back up. "
        "This mirrors how Microsoft's service returned after the rollback.",
    )


def _apply_action(action: str, stage: str) -> None:
    """Run the chosen response against the current stage. Reruns the page when the stage changes."""
    broken = stage in ("outage", "step1_rolled_back")

    if action == "push":
        if broken:
            _say("info", "The faulty update is already live. Respond to the outage instead.")
            return
        _trigger_outage()
        st.rerun()

    if action == "reboot":
        if broken:
            _say(
                "error",
                "No effect. The servers aren't the cause. Packets are dropped inside the WAN "
                "because routers can't forward while their tables are being rebuilt.",
            )
        else:
            _say("info", "Nothing is broken, so there's nothing to reboot.")
        return

    if action == "retx":
        if broken:
            _say(
                "error",
                "Wrong layer. Disabling retransmissions hides packet loss, but the real problem is missing routes.",
            )
        else:
            _say("info", "Nothing is broken, so there's nothing to change.")
        return

    if action == "rollback":
        if stage == "outage":
            st.session_state["wan_game_stage"] = "step1_rolled_back"
            _say(
                "warning",
                "Rollback done. No new recomputations will be triggered, but routers still need to reconverge. "
                "Restore IGP adjacencies and BGP peering next.",
            )
            st.rerun()
        elif stage == "step1_rolled_back":
            _say("info", "Already rolled back. Restore IGP and BGP next.")
        else:
            _say("info", "There's no bad config to roll back.")
        return

    if action == "restore":
        if stage == "step1_rolled_back":
            _recover()
            st.rerun()
        elif stage == "outage":
            _say("warning", "Too early. The bad command is still live and would disrupt the routes again. Roll it back first.")
        else:
            _say("info", "There's nothing to restore.")
        return


# ---------------------------------------------------------------------------
# Tab 2: replay it
# ---------------------------------------------------------------------------
def render_replay_tab() -> None:
    _init_game_state()

    head, hint_toggle = st.columns([4, 1])
    with head:
        st.subheader("Cause the outage, then fix it")
        st.caption("Pick an action and press Apply. The map shows what the network does in response.")
    with hint_toggle:
        show_hints = st.checkbox("Show hints", value=True, key="wan_tutorial_on")

    stage = st.session_state["wan_game_stage"]
    stage_ids = [s for s, _ in STAGES]
    current = stage_ids.index(stage) if stage in stage_ids else 0
    st.markdown(
        "  →  ".join(
            f"**{label}**" if i == current else f":gray[{label}]" for i, (_, label) in enumerate(STAGES)
        )
    )
    if show_hints:
        st.caption(HINTS.get(stage, ""))

    action = st.radio("Response", list(ACTIONS), format_func=ACTIONS.get, key="wan_action")
    b_apply, b_reset, _ = st.columns([1, 1, 4])
    with b_apply:
        apply_clicked = st.button("Apply", type="primary", width="stretch")
    with b_reset:
        reset_clicked = st.button("Reset", width="stretch")

    if reset_clicked:
        st.session_state["wan_game_stage"] = "baseline"
        st.session_state["wan_game_pcap"] = os.path.join(CAPTURES_DIR, "sample_baseline.pcap")
        _say("info", "Reset. All 8 WAN nodes are operating normally.")
        st.rerun()
    if apply_clicked:
        _apply_action(action, stage)

    msg = st.session_state["wan_game_feedback"]
    if msg:
        getattr(st, st.session_state["wan_game_level"])(msg)

    game_pcap = st.session_state.get("wan_game_pcap")
    if game_pcap and os.path.exists(game_pcap):
        gdf = analyze(game_pcap, bucket_size=1)
        if not gdf.empty:
            st.caption("Blue: data. Green: ACK. Amber: delayed. Red: dropped. Click a node for details.")
            broken = stage in ("outage", "step1_rolled_back")
            srv_state = "overload" if broken else "healthy"
            # Fault window comes from the capture's own timeline, so the map matches the packets shown
            timeline = dict(load_timeline(game_pcap) or {})
            timeline["num_nodes"] = 8
            timeline["server_action"] = srv_state
            render_wan_map_simulator(
                gdf,
                timeline=timeline,
                num_nodes=8,
                server_action=srv_state,
                affected_nodes=8 if broken else 0,
            )

    if os.path.exists(WIRESHARK_IMG):
        with st.expander("Wireshark evidence"):
            st.image(
                WIRESHARK_IMG,
                caption="ICMP destination unreachable packets captured during the simulated route failure.",
                width="stretch",
            )


# ---------------------------------------------------------------------------
# Tab 3: prevent it
# ---------------------------------------------------------------------------
def render_prevent_tab() -> None:
    _init_game_state()

    st.subheader("Could safeguards have stopped it?")
    st.caption(
        "Choose safeguards, then replay the same bad change. Start with the 2023 settings, replay, "
        "then switch to the hardened settings and replay again to compare."
    )

    p1, p2, _ = st.columns([1, 1, 2])
    with p1:
        st.button("Use 2023 settings", on_click=_set_vulnerable_defaults, width="stretch")
    with p2:
        st.button("Use hardened settings", on_click=_set_hardened_defaults, width="stretch")

    left, right = st.columns(2)
    with left:
        h_nodes = st.slider("PoP nodes", 3, 10, key="h_nodes", help="Number of points of presence in the WAN.")
        h_canary = st.slider(
            "Canary rollout scope (%)", 5, 100, step=5, key="h_canary",
            help="Share of routers that get the change first. Lower means a smaller blast radius.",
        )
        h_purge = st.slider(
            "Routing reset limit (%)", 5, 100, step=5, key="h_purge",
            help="Most of the routing state a single change is allowed to reset at once (IGP).",
        )
    with right:
        h_gr = st.slider(
            "BGP graceful restart (s)", 0, 180, step=15, key="h_gr",
            help="How long peers keep forwarding on stale routes while a session restarts.",
        )
        h_headroom = st.slider(
            "Backup path headroom (%)", 10, 80, step=5, key="h_headroom",
            help="Spare capacity on backup paths, together with active queue management.",
        )
        h_rollback = st.checkbox(
            "Auto-rollback on adjacency loss", key="h_rollback",
            help="Reverts the change automatically when IGP adjacencies drop.",
        )

    if st.button("Replay the 2023 change", type="primary"):
        res = evaluate_wan_hardening(
            num_nodes=h_nodes,
            canary_scope_pct=h_canary,
            igp_purge_limit_pct=h_purge,
            bgp_graceful_restart_sec=h_gr,
            backup_headroom_pct=h_headroom,
            auto_rollback_enabled=h_rollback,
        )
        hard_pcap = os.path.join(CAPTURES_DIR, "game_hardening_test.pcap")
        with st.spinner("Simulating with your safeguards..."):
            run_simulation(
                duration_sec=25,
                drop_rate=float(res["drop_rate"]),
                delay_ms=float(res["delay_ms"]),
                jitter_ms=float(res["jitter_ms"]),
                icmp_storm_rate=float(res["icmp_rate"]),
                pps_rate=40,
                mode="custom",
                fault_start_ratio=float(res["fault_start_ratio"]),
                fault_end_ratio=float(res["fault_end_ratio"]),
                num_nodes=h_nodes,
                server_action="healthy" if res["outage_prevented"] else "overload",
                output_pcap=hard_pcap,
                seed=77,
            )
        st.session_state["wan_hardening_result"] = res
        st.session_state["wan_hardening_pcap"] = hard_pcap

    h_res = st.session_state.get("wan_hardening_result")
    h_pcap = st.session_state.get("wan_hardening_pcap")
    if h_res and h_pcap and os.path.exists(h_pcap):
        if h_res["outage_prevented"]:
            color = "green"
        elif h_res["blast_radius_pct"] <= 50.0:
            color = "orange"
        else:
            color = "red"
        st.markdown(
            f":{color}[**{h_res['verdict']}**] "
            f"{h_res['affected_nodes']} of {h_res['total_nodes']} nodes affected ({h_res['blast_radius_pct']}%)."
        )
        for note in h_res["notes"]:
            st.markdown(f"- {note}")

        hdf = analyze(h_pcap, bucket_size=1)
        if not hdf.empty:
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Goodput", f"{hdf['throughput_kbps'].mean():.1f} kbps")
            med_r = hdf["rtt_ms"].median()
            m2.metric("Median RTT", f"{med_r:.1f} ms" if pd.notna(med_r) else "n/a")
            m3.metric("Retransmissions", f"{int(hdf['retransmissions'].sum())}")
            m4.metric("ICMP errors", f"{int(hdf['icmp_errors'].sum())}")

            if st.button("Open this run in Explore"):
                st.session_state["active_pcap"] = h_pcap
                st.session_state["last_sim_stats"] = None
                st.success("Loaded. Open Explore, then Custom simulation, to see the charts and map.")
