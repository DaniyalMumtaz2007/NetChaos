# NetChaos

**EE-347 Computer Networks Project** — General-purpose automated network chaos & fault-injection simulator built in Python with **Scapy**, **PyShark**, **Pandas**, and **Streamlit**.

NetChaos generates realistic TCP and UDP/DNS traffic across an interactive **3–10 node WAN topology**, lets you manipulate the **Central Server** directly (`healthy`, `overload`, `throttle`, `offline`), injects controlled faults (route blackholes, bufferbloat delay/jitter, ICMP Type 3 storms), analyzes `.pcap` captures into telemetry metrics, and features an interactive **Break, Fix & Harden** mission based on the **January 25, 2023 Microsoft Global WAN Outage**.

## Repository Layout

```text
NetChaos/
├── .streamlit/config.toml            # Forces light high-contrast projector theme
├── app.py                            # 3-tab Streamlit workbench (Map, MS WAN Game, Compare/Inspect)
├── ui_components.py                  # Offline HTML5 Canvas/JS N-node WAN map & synchronized charts
├── wan_game.py                       # Guided tutorial + Break/Fix/Harden 2023 MS WAN game
├── traffic_generator.py              # Scapy TCP/UDP/ICMP generator, presets & hardening evaluator
├── packet_analyzer.py                # Scapy + PyShark PCAP analyzer (goodput, RTT, jitter, diagnosis)
├── make_dummy_capture.py             # Standalone synthetic outage capture script
├── requirements.txt                  # Python dependencies
├── captures/                         # Generated .pcap captures and .json timelines
├── wireshark_notes/                  # Wireshark verification screenshot (image.png)
└── docs/
    ├── guide_for_students.md         # Plain-English codebase guide & 2-minute demo script
    └── microsoft_wan_2023_notes.md   # Jan 2023 MS WAN case study, safeguards & Wireshark filters
```

## Quick Start

```bash
cd NetChaos
pip install -r requirements.txt
streamlit run app.py
```

## What Each Tab Does

1. **WAN Simulator & Map**
   - Pick any preset (`Custom Fault Injection`, `Baseline`, `Preset: 2023 Microsoft Global WAN Outage`, `Route Blackhole`, `Bufferbloat`, `ICMP Storm`), choose **3–10 WAN PoP Nodes**, and apply **Central Server Actions** (`Healthy`, `Overload`, `Throttle`, `Offline`).
   - Watch animated packet flow on the schematic world WAN map (click any node or the Central Server to inspect it) and hover across synchronized charts (`Goodput`, `RTT & Jitter`, `Retransmissions / DupACK / ICMP`).
2. **MS WAN 2023: Break, Fix & Harden**
   - Toggle **Enable Guided Tutorial** for a step-by-step walkthrough.
   - Trigger the Jan 25, 2023 outage, learn why rebooting app servers fails while rolling back the router command + restoring IGP/BGP succeeds, and stress-test whether safeguards (Canary Scope, IGP Purge Cap, BGP Graceful Restart, Backup Headroom, Auto-Rollback) would have prevented the global outage using real generated PCAP metrics.
3. **Compare & Deep Inspect**
   - Compare any two captures side-by-side (`sample_baseline.pcap` vs. any fault run).
   - Inspect individual packets via **PyShark (`tshark`)** with built-in Wireshark display filters (`icmp.type == 3`, `tcp.analysis.retransmission`, etc.).

## CLI Usage

Generate the default capture:
```bash
cd NetChaos
python traffic_generator.py
```

Analyze any capture in the terminal:
```bash
cd NetChaos
python packet_analyzer.py captures/dummy_outage.pcap
```
