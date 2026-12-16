# January 25, 2023 Microsoft Global WAN Outage — Case Study & Game Notes

## 1. What Happened (In Plain Language)
- **When:** January 25, 2023, roughly **07:05 UTC to 12:43 UTC**.
- **Impact:** Azure cloud services, Microsoft 365, Teams, Outlook, and Xbox Live went unreachable across multiple regions worldwide.
- **Trigger:** During planned router maintenance, a command sent to Wide Area Network (WAN) routers caused them to send **link-state purge** messages to neighboring routers instead of a routine update.

## 2. The Domino Effect (Control Plane -> Data Plane -> Transport Plane)
1. **IGP Link-State Purge (Control Plane):** Core routers deleted valid routing adjacencies and flooded Shortest Path First (SPF) recalculations across the global WAN.
2. **BGP Route Withdrawals (Control Plane):** Because BGP depends on the underlying IGP to reach next-hop routers, BGP withdrew thousands of routes simultaneously.
3. **Blackholes & Bufferbloat (Data Plane):**
   - Packets arriving at routers with empty Forwarding Information Bases (FIB) were dropped — often generating **ICMP Type 3 (Destination Unreachable)** messages back to senders.
   - Traffic detoured onto surviving backup paths overwhelmed buffers (**bufferbloat**), driving RTT and jitter sharply upward.
4. **TCP Retransmission Collapse (Transport Plane):** Client TCP stacks detected missing segments via **3 Duplicate ACKs** (fast retransmit) or **RTO timeouts**, slashing congestion windows (`cwnd`) and collapsing delivered goodput.

## 3. How Microsoft Resolved It (And What Our Game Teaches)
In Tab 2 (`MS WAN 2023: Break, Fix & Harden`), you replay the real recovery logic:
- **Why rebooting app servers fails:** The servers themselves are healthy — Layer-3 routing paths between clients and servers are broken.
- **Step 1 — Halt rollout & roll back the bad router command:** Stops fresh IGP link-state purges from spreading further.
- **Step 2 — Restore IGP adjacencies & re-advertise BGP routes:** Repopulates router forwarding tables so TCP congestion control can slowly ramp throughput back up.

## 4. Strengthening the WAN (Part 2 Stress-Test Safeguards)
Our hardening simulator asks for five realistic engineering parameters and tests whether the Jan 2023 trigger would still cause a global outage:

| Parameter | Vulnerable 2023 Behavior | Hardened Target | Why It Prevents a Global Outage |
|---|---|---|---|
| **Canary Rollout Scope (%)** | `100%` (pushed everywhere at once) | `<= 20%` (small canary ring first) | Limits initial failure to 1–2 PoPs instead of the whole globe. |
| **IGP Purge Cap (%)** | `100%` (unlimited route flush) | `<= 25%` (quarantine large purges) | Stops abnormal link-state purges from wiping out healthy regions. |
| **BGP Graceful Restart (s)** | `0s` (instant route withdrawal) | `>= 60s` (stale-route hold timer) | Keeps existing data-plane FIB forwarding alive while control plane recovers. |
| **Backup Headroom + AQM (%)** | `15%` spare capacity | `>= 45%` + FQ-CoDel / RED | Absorbs detoured traffic without severe bufferbloat latency spikes. |
| **Auto-Rollback Guard** | Off (manual intervention) | Enabled on adjacency drop | Cuts outage duration short automatically before widespread customer impact. |

## 5. Wireshark Verification Filters
Open `captures/dummy_outage.pcap` or `captures/sample_ms_wan_2023.pcap` in Wireshark (or use **Tab 3 -> PyShark Packet Inspector**) with:
- `icmp.type == 3` — Router Destination Unreachable packets carrying the original IP+TCP header.
- `tcp.analysis.retransmission` — Client retransmissions during packet loss.
- `tcp.analysis.duplicate_ack` — Server cumulative duplicate ACKs caused by dropped sequence gaps.
- `tcp.analysis.ack_rtt` — Baseline ~20 ms RTT vs. fault-window queueing spikes.
