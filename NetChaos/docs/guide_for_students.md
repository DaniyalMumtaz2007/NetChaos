# NetChaos — Student & Presenter Guide (How Everything Works)

This guide explains NetChaos in plain English so anyone in the group can understand the code, explain the networking concepts, and run the live demo smoothly.

---

## 1. The Big Picture (How the 4 Main Files Connect)

Think of NetChaos as a 4-stage pipeline:

1. **`traffic_generator.py` (The Traffic & Chaos Maker)**
   - Builds synthetic network traffic using **Scapy** (TCP handshake, TCP data packets, TCP ACKs, UDP/DNS health probes, and ICMP Destination Unreachable packets).
   - Lets you choose **how many WAN nodes (3–10)** are on the path, **what the Central Server is doing** (`healthy`, `overload`, `throttle`, or `offline`), and **which fault happens** during the fault window.
   - Saves two files in `captures/`:
     - `<name>.pcap` — the real packet capture you can open in Wireshark.
     - `<name>.json` — a small timeline note (`fault_start`, `fault_end`, `num_nodes`, `server_action`) so the analyzer knows when the outage began and ended.

2. **`packet_analyzer.py` (The Telemetry Calculator)**
   - Reads any `.pcap` file with Scapy (`rdpcap`) and groups packets into **1-second buckets**.
   - Calculates 6 core health numbers for each second:
     - **`throughput_kbps` (Goodput):** Only counts *new, acknowledged* bytes delivered to the server (not wasted retransmissions!).
     - **`rtt_ms` (Round-Trip Time):** Time from sending a packet to receiving its ACK (follows **Karn's Rule**, meaning retransmitted packets are excluded because we wouldn't know which copy got ACKed).
     - **`jitter_ms` (RTT Variation):** How wildly RTT jumps from packet to packet (`|RTT_now - RTT_prev|`).
     - **`retransmissions`:** Client packets sent again with the same TCP sequence number.
     - **`dup_acks`:** Server repeating the same ACK number when a packet in the middle got lost.
     - **`icmp_errors`:** Router `ICMP Type 3 (Destination Unreachable)` messages sent back to the client.
   - Labels each second in plain words (`healthy`, `packet loss`, `high delay`, `routing failure (ICMP unreachable)`, `blackhole`, `recovering`).
   - Also provides `inspect_packets()` using **PyShark (`tshark`)** (with automatic Scapy fallback) so you can view individual packets inside the app just like Wireshark.

3. **`ui_components.py` (The Interactive Map & Charts)**
   - Uses HTML5 Canvas + JavaScript (offline, no internet required) to draw:
     - The **N-Node Global WAN Schematic Map** where you can click any node or the Central Server and watch packets animate in sync with the `.pcap`.
     - **3 Synchronized Telemetry Charts** with a shared hover crosshair.

4. **`app.py` + `wan_game.py` (The Streamlit Web Dashboard & 2023 MS WAN Game)**
   - **`app.py`** ties everything together in 3 uncluttered tabs:
     - **Tab 1 — WAN Simulator & Map:** General chaos sandbox + quick Central Server controls.
     - **Tab 2 — MS WAN 2023: Break, Fix & Harden:** Optional guided tutorial + interactive mission where you trigger the Jan 25, 2023 Microsoft WAN outage, practice fixing it in the right order, and test whether realistic network safeguards would have prevented it.
     - **Tab 3 — Compare & Deep Inspect:** Compare a healthy baseline vs. any fault run, or inspect individual packets via PyShark.

---

## 2. Quick 2-Minute Live Demo Script

1. **Start on Tab 1 (`WAN Simulator & Map`):**
   - Show the **8-node WAN map** and point out how the Central Server and regional PoPs pass blue TCP packets and green ACKs.
   - Click **"Take Server Offline"** (or **"Overload Server"**) right above the map to show live goodput collapsing and red `ICMP Type 3` packets / amber delays appearing immediately.
   - Change the **WAN PoP Nodes** slider in the sidebar (e.g. from 4 to 9) and click **Run Simulation** to show how the topology updates.
2. **Switch to Tab 2 (`MS WAN 2023: Break, Fix & Harden`):**
   - Keep **"Enable Guided Tutorial"** checked.
   - Click **"Push Global WAN Config Update"** to trigger the Jan 25, 2023 IGP/BGP collapse.
   - Try clicking **"Reboot Application Servers"** first to show why fixing the wrong layer doesn't work!
   - Then run **Step 1 (Halt & Roll Back)** followed by **Step 2 (Restore IGP & BGP)** to resolve the outage.
   - Scroll to **Part 2 (Strengthen the WAN)**, click **"Load Recommended Hardened Architecture"**, and click **"Replay Jan 2023 Trigger Against Hardened WAN"** to prove how Canary Rollouts + IGP Purge Caps + BGP Graceful Restart + Backup Headroom stop the global meltdown.
3. **Finish on Tab 3 (`Compare & Deep Inspect`):**
   - Show **Compare Baseline vs Chaos** (`sample_baseline.pcap` vs `sample_ms_wan_2023.pcap`).
   - Switch to **PyShark Packet Inspector** and pick `Fault Signals (ICMP / Retx / DupACK)` to display the exact wire packets (matching the Wireshark screenshot!).
