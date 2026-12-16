# NetChaos

**EE-347 Computer Networks Project.** A network fault-injection simulator built with **Scapy**, **PyShark**, **Pandas**, **Matplotlib** and **Streamlit**.

NetChaos generates TCP, UDP/DNS and ICMP traffic across a **3 to 10 node WAN topology**, injects controlled faults (route blackholes, bufferbloat delay and jitter, ICMP Type 3 storms, a misbehaving central server), and analyzes the resulting `.pcap` files into telemetry. Its main scenario is a **replay of the January 25, 2023 Microsoft global WAN outage**: cause it, fix it in the right order, then test whether safeguards would have prevented it.

## Repository Layout

```text
NetChaos/
├── .streamlit/config.toml            # Light, high-contrast theme for projectors
├── app.py                            # Streamlit app: 4 tabs (incident, replay, prevent, explore)
├── wan_game.py                       # "The incident", "Replay it" and "Prevent it" tab content
├── ui_components.py                  # Offline HTML5 Canvas WAN map and synchronized charts
├── traffic_generator.py              # Scapy packet generator, presets, sample captures, hardening evaluator
├── packet_analyzer.py                # PCAP analyzer (goodput, RTT, jitter, diagnosis) and packet inspector
├── make_dummy_capture.py             # Standalone synthetic outage capture (for testing the analyzer)
├── requirements.txt                  # Python dependencies
├── captures/                         # Generated .pcap files and their .json timelines
├── wireshark_notes/image.png         # Wireshark screenshot shown in the Replay tab (optional)
└── docs/
    ├── guide_for_students.md         # Plain-English codebase guide and demo script
    └── microsoft_wan_2023_notes.md   # 2023 case study, safeguards and Wireshark filters
```

## Quick Start

```bash
cd NetChaos
pip install -r requirements.txt
streamlit run app.py
```

Requires Streamlit 1.50 or newer. On first launch the app creates two reference captures in `captures/` (`sample_baseline.pcap` and `sample_ms_wan_2023.pcap`), so no setup step is needed.

**Optional:** install [Wireshark](https://www.wireshark.org/) so that `tshark` is on your PATH. The Packet inspector then uses PyShark for full Wireshark dissection. Without it, the inspector falls back to Scapy and supports the same filters.

## What Each Tab Does

1. **The incident.** What happened on January 25, 2023, the timeline, why one command reached every router, what went wrong in the process, key terms, and sources.
2. **Replay it.** A guided game. Pick a response and press **Apply**:
   - *Push the global WAN config update* causes the outage.
   - *Reboot application servers* and *Disable TCP retransmissions* do nothing useful, because the problem is inside the WAN.
   - *Halt and roll back the bad config*, then *Restore IGP and re-advertise BGP*, fixes it in the right order.

   Tick **Show hints** for step-by-step guidance. The animated map shows packets flowing between the PoP nodes and the central server; click any node to inspect it.
3. **Prevent it.** Set five safeguards (canary rollout scope, routing reset limit, BGP graceful restart, backup path headroom, auto-rollback) and press **Replay the 2023 change**. **Use 2023 settings** and **Use hardened settings** load the vulnerable and hardened presets. The result is a verdict plus metrics from a generated PCAP.
4. **Explore.** Three sub-tabs:
   - **Custom simulation:** pick a scenario (`Custom Fault Injection`, `Baseline`, `2023 Microsoft Global WAN Outage`, `Route Blackhole`, `Bufferbloat`, `ICMP Unreachable Storm`), press **Run simulation**, and open **Customize** to change node count (3 to 10), the central server's behavior during the fault (`Healthy`, `Overload`, `Throttle`, `Offline`), drop rate, delay, jitter and fault window. Results include the WAN map and three synchronized charts (goodput, latency, loss and control signals).
   - **Compare captures:** put a baseline capture next to any fault capture.
   - **Packet inspector:** view individual packets with Wireshark-style filters (`icmp.type == 3`, `tcp.analysis.retransmission`, and so on).

## Command-Line Usage

Generate the sample captures and a default capture (`captures/netchaos_capture.pcap`):
```bash
python traffic_generator.py
```

Analyze any capture in the terminal (also writes `<name>_metrics.csv`):
```bash
python packet_analyzer.py captures/sample_ms_wan_2023.pcap
```

Build the small synthetic capture used for testing the analyzer (`captures/dummy_outage.pcap`):
```bash
python make_dummy_capture.py
```

## Notes

- The simulation is a simplified model. Microsoft has not published packet captures, so the graphs are illustrative. The mechanism follows Microsoft's post-incident report: routers recompute their adjacency and forwarding tables, and drop traffic while they do.
- The generator is offline by default. Its optional *Replay live on the network* switch calls Scapy's `sendp`, which needs administrator rights and should only be used on a network you own.
