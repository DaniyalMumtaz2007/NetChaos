# NetChaos: Student & Presenter Guide (How Everything Works)

This guide explains NetChaos in plain English so anyone in the group can understand the code, explain the networking concepts, and run the live demo smoothly.

---

## 1. The Big Picture (How the Files Connect)

NetChaos is a pipeline: **generate packets, analyze them, draw them.**

1. **`traffic_generator.py` (the traffic and chaos maker)**
   - Builds synthetic traffic with **Scapy**: a TCP handshake, TCP data packets, TCP ACKs, UDP/DNS health probes, and ICMP Destination Unreachable packets from a router.
   - You choose **how many WAN nodes (3 to 10)**, **what the central server is doing** (`healthy`, `overload`, `throttle` or `offline`), and **which fault** happens during the fault window.
   - Saves two files per run in `captures/`:
     - `<name>.pcap`, a real packet capture you can open in Wireshark.
     - `<name>.json`, a small timeline note (`fault_start`, `fault_end`, `num_nodes`, `server_action`, drop rate, delay and so on) so the analyzer knows when the outage began and ended.
   - `ensure_sample_captures()` creates `sample_baseline.pcap` and `sample_ms_wan_2023.pcap` the first time the app starts.
   - `evaluate_wan_hardening()` is the scoring logic for the "Prevent it" tab: given five safeguard settings, it decides how many nodes are hit and how bad the loss and delay are.

2. **`packet_analyzer.py` (the telemetry calculator)**
   - Reads any `.pcap` with Scapy and groups packets into **time buckets** (1 second by default).
   - Calculates these numbers for each bucket:
     - **`throughput_kbps` (goodput):** only counts *new, acknowledged* bytes delivered to the server, not wasted retransmissions.
     - **`rtt_ms` (round-trip time):** time from sending a packet to receiving its ACK. It follows **Karn's rule**: retransmitted packets are excluded, because we can't tell which copy was ACKed.
     - **`jitter_ms`:** how much RTT jumps between consecutive packets (`|RTT_now - RTT_prev|`).
     - **`retransmissions`:** client packets sent again with the same TCP sequence number.
     - **`dup_acks`:** the server repeating the same ACK number because a packet in the middle was lost.
     - **`icmp_errors`:** router `ICMP Type 3 (Destination Unreachable)` messages.
     - **`udp_packets`:** DNS probe packets seen.
   - Adds a **`phase`** (`baseline`, `failure`, `recovery`) from the `.json` timeline, and a plain-words **`diagnosis`** per second (`healthy`, `packet loss`, `high delay`, `routing failure (ICMP unreachable)`, `blackhole`, `recovering`).
   - `inspect_packets()` lists individual packets using **PyShark (`tshark`)**, with an automatic Scapy fallback that supports the same filters.
   - `load_timeline()` reads the `.json` file next to a capture. The app and the game both use it.

3. **`ui_components.py` (the map and charts)**
   - HTML5 Canvas and JavaScript, fully offline:
     - The **WAN map**: PoP nodes around a central server. Click any node or the server to inspect it. Packets animate in sync with the capture's per-second numbers.
     - **Three synchronized charts** (goodput, latency, loss and control signals) with a shared hover crosshair.

4. **`app.py` and `wan_game.py` (the Streamlit dashboard)**
   - `app.py` is the entry point and builds the four tabs. It also holds the **Explore** tab (custom simulation, capture comparison, packet inspector).
   - `wan_game.py` holds the content for **The incident**, **Replay it** and **Prevent it**.

5. **`make_dummy_capture.py`** is a standalone script that fakes a simple outage capture (`captures/dummy_outage.pcap`). It was used to test the analyzer before the real generator was ready, and it is still useful as a known-good test file.

---

## 2. The App's Four Tabs

| Tab | What you do there |
|---|---|
| **The incident** | Read the case study: timeline, root cause, why it spread, key terms, sources. |
| **Replay it** | Press **Apply** on a response. Cause the outage, then fix it in the right order. |
| **Prevent it** | Set five safeguards and replay the same bad change to see if the outage is prevented. |
| **Explore** | Sandbox with three sub-tabs: **Custom simulation**, **Compare captures**, **Packet inspector**. |

---

## 3. Quick 2-Minute Live Demo Script

1. **Tab "The incident" (15 s):** one sentence: *"A planned IP address change on one WAN router made every router recompute its routing tables, and while they did, they couldn't forward packets."*

2. **Tab "Replay it" (60 s):** keep **Show hints** ticked.
   - Select **Push the global WAN config update**, press **Apply**. The map turns red; ICMP Type 3 errors appear.
   - Select **Reboot application servers**, press **Apply**. Nothing improves, because the servers aren't the problem, the WAN is.
   - Select **Halt and roll back the bad config**, press **Apply**. Then select **Restore IGP and re-advertise BGP**, press **Apply**. Goodput ramps back up as TCP recovers.

3. **Tab "Prevent it" (30 s):**
   - Press **Use 2023 settings**, then **Replay the 2023 change**: *Global WAN Outage Triggered*.
   - Press **Use hardened settings**, then **Replay the 2023 change**: *Global Outage Prevented*. Explain the five safeguards from the notes below the verdict.

4. **Tab "Explore" (15 s):** open **Packet inspector**, choose **Fault signals (ICMP, retransmissions, dup ACKs)** to show the exact packets (this matches the Wireshark screenshot). Optionally, under **Custom simulation**, open **Customize**, set **Central server during the fault** to `Offline` and press **Run simulation** to show goodput collapse.

---

## 4. Likely Questions

- **Why does rebooting the servers fail?** The servers are healthy. Packets are lost *inside the WAN* because routers can't forward while rebuilding their tables.
- **Why roll back before restoring routes?** While the bad command is live, it would trigger new recomputations and undo any repair.
- **Why does throughput drop but come back slowly?** TCP cuts its sending rate when it sees loss, then ramps back up gradually.
- **What is goodput vs throughput?** Goodput counts only new data that was delivered, not retransmitted copies.
- **Is this a real capture of the outage?** No. Microsoft did not publish packet captures. The simulation is an illustrative model of the mechanism in Microsoft's report.
