# January 25, 2023 Microsoft Global WAN Outage: Case Study & Game Notes

## 1. What Happened (In Plain Language)
- **When:** January 25, 2023. Microsoft's Microsoft 365 report gives **07:08 UTC to 12:43 UTC**. Azure's report gives a start of 07:05 UTC. Both end at 12:43 UTC.
- **Impact:** Azure, Microsoft 365, Teams, Outlook, SharePoint, OneDrive and other services were slow or unreachable across many regions.
- **Trigger:** During a planned change to update the IP address of a WAN router, a command given to that router caused it to send messages to **all the other routers in the WAN**. Every router then **recomputed its adjacency and forwarding tables**. While they did, the routers could not forward packets correctly.
- **Process failure:** The command had not gone through Microsoft's full qualification process, it behaves differently on different network devices, and nothing limited how far one change could spread.

## 2. The Domino Effect (How the Simulation Models It)
This is a simplified teaching model of Microsoft's root cause, not a packet-accurate reconstruction.

1. **Control plane:** routers recompute their adjacencies (IGP) and forwarding tables at the same moment, and routes disappear or flap. External analysts also saw bursts of BGP route updates. Whether BGP instability was a cause or only a symptom is debated (ThousandEyes and Kentik disagree).
2. **Data plane:** packets reaching a router with an empty or half-built forwarding table (FIB) are dropped, often producing **ICMP Type 3 (Destination Unreachable)** messages back to the sender. Traffic detoured onto surviving backup paths fills their buffers (**bufferbloat**), so RTT and jitter climb.
3. **Transport plane:** client TCP stacks notice missing segments through **3 duplicate ACKs** (fast retransmit) or **RTO timeouts**, shrink their congestion windows, and goodput collapses.

## 3. How Microsoft Resolved It (And What Tab "Replay it" Teaches)
- **Why rebooting application servers fails:** the servers are healthy. The Layer-3 paths between clients and servers are what is broken.
- **Why disabling TCP retransmissions fails:** it hides the symptom (loss) but not the cause (missing routes).
- **Step 1: Halt and roll back the bad config.** Stops new recomputations from being triggered. (Microsoft rolled back the change at about 09:26 UTC.)
- **Step 2: Restore IGP and re-advertise BGP.** Routers reconverge and rebuild forwarding tables, and TCP slowly ramps throughput back up.

Microsoft's report also notes that the network had begun recovering on its own before the change was identified.

## 4. Strengthening the WAN (Tab "Prevent it")
The Prevent tab lets you set five safeguards, replays the same bad change, and returns a verdict. The thresholds below are the ones used in `evaluate_wan_hardening()` in `traffic_generator.py`.

| Setting (slider label) | 2023 settings | Hardened preset | What the code checks | Why it helps |
|---|---|---|---|---|
| **Canary rollout scope (%)** | 100 | 15 | Combined with auto-rollback: at or below 25% halts the update early (fault ends at 42% of the run instead of 75%). | A small first ring limits the first failure to 1 or 2 PoPs. |
| **Routing reset limit (%)** | 100 | 20 | At or below 25% contains the purge to the canary nodes; above that, every node is affected. | Stops one bad change from wiping routing state everywhere. |
| **BGP graceful restart (s)** | 0 | 120 | 60 s or more keeps forwarding alive (loss factor 0.12 instead of 0.55). | Peers keep using stale routes while the control plane heals, avoiding blackholes. |
| **Backup path headroom (%)** | 15 | 50 | Must exceed the detour load (65% of the blast radius) plus 10 points to avoid bufferbloat. | Spare capacity absorbs detoured traffic without large latency spikes. |
| **Auto-rollback on adjacency loss** | Off | On | On shortens the fault window; off leaves recovery to manual work. | Cuts the outage short before widespread impact. |

**Verdicts:** *Global Outage Prevented* needs a small blast radius, low loss (12% or less) and delay (90 ms or less). *Partial Regional Degradation* means half the nodes or fewer are hit with moderate loss. Anything worse is *Global WAN Outage Triggered*.

## 5. Wireshark Verification Filters
Open any capture in `captures/` (for example `sample_ms_wan_2023.pcap`) in Wireshark, or use **Explore, then Packet inspector** in the app, with:
- `icmp.type == 3`: router Destination Unreachable packets carrying the original IP and transport header.
- `tcp.analysis.retransmission`: client retransmissions during packet loss.
- `tcp.analysis.duplicate_ack`: server duplicate ACKs caused by a gap in sequence numbers.
- `tcp.analysis.ack_rtt`: baseline RTT of about 20 ms versus queueing spikes inside the fault window.
- `udp`: the DNS health probes (`wan-health.internal.cloud`).

## 6. Sources
- Microsoft 365 Post Incident Report, incident MO502273 (February 6, 2023).
- BleepingComputer, summary of Microsoft's preliminary report.
- ThousandEyes, outage analysis (January 2023).
- Kentik, "Digging into the recent Azure outage".
- Network World, BGP analysis of the outage.
