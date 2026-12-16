from dataclasses import dataclass
import json
import math
import os
import random
import time
from typing import Dict, List, Optional, Tuple

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw
from scapy.sendrecv import sendp
from scapy.utils import PcapWriter


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CAPTURES_DIR = os.path.join(BASE_DIR, "captures")
DEFAULT_PCAP = os.path.join(CAPTURES_DIR, "netchaos_capture.pcap")

CHAOS_MODES = (
    "custom",
    "baseline",
    "ms_wan_2023",
    "blackhole",
    "latency",
    "icmp_storm",
    "outage",
)

SERVER_ACTIONS = (
    "healthy",
    "overload",
    "throttle",
    "offline",
)

SERVER_ACTION_LABELS: Dict[str, str] = {
    "healthy": "Healthy (Normal Operation)",
    "overload": "Overload (CPU & Queue Exhaustion)",
    "throttle": "Throttle (Ingress Rate-Limit)",
    "offline": "Offline (Server Down / Unreachable)",
}

# Regional WAN PoP names used when building 3..10 node topologies
WAN_NODE_NAMES = [
    "US-West (Seattle)",
    "US-Central (Chicago)",
    "US-East (Virginia)",
    "Europe-West (Dublin)",
    "Europe-Central (Frankfurt)",
    "Middle-East (Dubai)",
    "South-Asia (Mumbai)",
    "Asia-East (Tokyo)",
    "APAC-South (Singapore)",
    "LatAm (Sao Paulo)",
]

# Named scenarios shown in the simulator UI and CLI
PRESETS: Dict[str, Dict[str, object]] = {
    "Custom Fault Injection": {
        "mode": "custom",
        "description": "General-purpose chaos run using your exact node count, server action, drop, delay, jitter, and fault window.",
        "duration_sec": 30,
        "drop_rate": 0.35,
        "delay_ms": 120.0,
        "jitter_ms": 40.0,
        "icmp_rate": 0.25,
        "fault_start_ratio": 0.30,
        "fault_end_ratio": 0.75,
        "pps_rate": 40,
        "num_nodes": 6,
        "server_action": "healthy",
    },
    "Baseline (Healthy Network)": {
        "mode": "baseline",
        "description": "Clean control traffic with steady RTT, 0% packet loss, and no router ICMP errors.",
        "duration_sec": 30,
        "drop_rate": 0.0,
        "delay_ms": 0.0,
        "jitter_ms": 2.0,
        "icmp_rate": 0.0,
        "fault_start_ratio": 0.30,
        "fault_end_ratio": 0.75,
        "pps_rate": 40,
        "num_nodes": 6,
        "server_action": "healthy",
    },
    "Preset: 2023 Microsoft Global WAN Outage": {
        "mode": "ms_wan_2023",
        "description": "Models the Jan 25, 2023 IGP link-state purge & BGP withdrawal cascade: route drops, ICMP Type 3 errors, queueing bufferbloat, and TCP recovery.",
        "duration_sec": 30,
        "drop_rate": 0.40,
        "delay_ms": 160.0,
        "jitter_ms": 65.0,
        "icmp_rate": 0.35,
        "fault_start_ratio": 0.30,
        "fault_end_ratio": 0.75,
        "pps_rate": 45,
        "num_nodes": 8,
        "server_action": "overload",
    },
    "Preset: Route Blackhole (Total FIB Purge)": {
        "mode": "blackhole",
        "description": "Near-total forwarding drop inside the fault window, driving TCP goodput to 0 kbps and triggering RTO retries.",
        "duration_sec": 30,
        "drop_rate": 0.95,
        "delay_ms": 80.0,
        "jitter_ms": 25.0,
        "icmp_rate": 0.45,
        "fault_start_ratio": 0.30,
        "fault_end_ratio": 0.70,
        "pps_rate": 40,
        "num_nodes": 6,
        "server_action": "healthy",
    },
    "Preset: Bufferbloat & Congested Detour": {
        "mode": "latency",
        "description": "0% packet loss with heavy router queueing delay and jitter spikes along congested alternate links.",
        "duration_sec": 30,
        "drop_rate": 0.0,
        "delay_ms": 240.0,
        "jitter_ms": 80.0,
        "icmp_rate": 0.0,
        "fault_start_ratio": 0.25,
        "fault_end_ratio": 0.75,
        "pps_rate": 40,
        "num_nodes": 6,
        "server_action": "overload",
    },
    "Preset: ICMP Unreachable Storm": {
        "mode": "icmp_storm",
        "description": "Partial route flapping paired with aggressive router ICMP Type 3 Destination Unreachable replies.",
        "duration_sec": 30,
        "drop_rate": 0.30,
        "delay_ms": 70.0,
        "jitter_ms": 25.0,
        "icmp_rate": 0.85,
        "fault_start_ratio": 0.30,
        "fault_end_ratio": 0.75,
        "pps_rate": 40,
        "num_nodes": 5,
        "server_action": "healthy",
    },
}


@dataclass
class SimConfig:
    mode: str = "custom"
    duration_sec: int = 30
    pps_rate: int = 40
    drop_rate: float = 0.35
    base_rtt_ms: float = 20.0
    delay_ms: float = 120.0
    jitter_ms: float = 40.0
    icmp_rate: float = 0.25
    fault_start_ratio: float = 0.30
    fault_end_ratio: float = 0.75
    num_nodes: int = 6
    server_action: str = "healthy"
    client_ip: str = "10.10.1.15"
    server_ip: str = "172.217.14.206"
    router_ip: str = "10.10.1.1"
    client_port: int = 51422
    server_port: int = 443
    payload_size: int = 1200
    output_pcap: str = DEFAULT_PCAP
    live_mode: bool = False
    iface: Optional[str] = None
    seed: Optional[int] = None


class NetChaosGenerator:
    """Generates baseline and fault-injected TCP/UDP/ICMP packet captures."""

    def __init__(self, cfg: SimConfig):
        self.cfg = cfg
        self.rng = random.Random(cfg.seed)
        self.packets: List[Tuple[float, Packet]] = []
        self.live_warning: Optional[str] = None
        self.stats: Dict[str, int] = {
            "total_packets_written": 0,
            "tcp_data_sent": 0,
            "udp_packets_sent": 0,
            "packets_dropped": 0,
            "tcp_retransmissions": 0,
            "dup_acks_generated": 0,
            "icmp_unreachable_forged": 0,
            "live_packets_sent": 0,
        }

        self.client_mac = "02:42:ac:11:00:02"
        self.server_mac = "02:42:ac:11:00:01"
        self.client_seq = 10000
        self.server_seq = 50000

    def _effective_params(self) -> Tuple[Optional[float], Optional[float], float, float, float, float]:
        """Resolve fault window and effective fault rates from mode, node count, and server action."""
        mode = self.cfg.mode.lower().strip()
        if mode not in CHAOS_MODES:
            raise ValueError(f"Unsupported mode '{self.cfg.mode}'. Choose from: {', '.join(CHAOS_MODES)}")

        srv_action = self.cfg.server_action.lower().strip()
        if srv_action not in SERVER_ACTIONS:
            raise ValueError(f"Unsupported server_action '{self.cfg.server_action}'.")

        dur = float(max(1, self.cfg.duration_sec))
        start_ratio = min(max(0.05, self.cfg.fault_start_ratio), 0.90)
        end_ratio = min(max(start_ratio + 0.05, self.cfg.fault_end_ratio), 0.95)
        fault_start: Optional[float] = float(round(dur * start_ratio))
        fault_end: Optional[float] = float(max(fault_start + 1.0, round(dur * end_ratio)))

        if mode == "baseline":
            eff_drop, eff_delay, eff_jitter, eff_icmp = 0.0, 0.0, 0.0, 0.0
            if srv_action == "healthy":
                fault_start, fault_end = None, None
        elif mode == "blackhole":
            eff_drop = max(self.cfg.drop_rate, 0.90) if self.cfg.drop_rate > 0 else 1.0
            eff_delay, eff_jitter, eff_icmp = self.cfg.delay_ms, self.cfg.jitter_ms, max(self.cfg.icmp_rate, 0.35)
        elif mode == "latency":
            eff_drop, eff_delay, eff_jitter, eff_icmp = 0.0, max(self.cfg.delay_ms, 80.0), max(self.cfg.jitter_ms, 25.0), 0.0
        elif mode == "icmp_storm":
            eff_drop = max(self.cfg.drop_rate, 0.25)
            eff_delay, eff_jitter, eff_icmp = self.cfg.delay_ms, self.cfg.jitter_ms, max(self.cfg.icmp_rate, 0.75)
        elif mode == "ms_wan_2023":
            eff_drop = max(self.cfg.drop_rate, 0.25)
            eff_delay = max(self.cfg.delay_ms, 100.0)
            eff_jitter = max(self.cfg.jitter_ms, 40.0)
            eff_icmp = max(self.cfg.icmp_rate, 0.25)
        else:
            eff_drop, eff_delay, eff_jitter, eff_icmp = self.cfg.drop_rate, self.cfg.delay_ms, self.cfg.jitter_ms, self.cfg.icmp_rate

        # Larger multi-hop topologies gently absorb single-link drops in custom/partial modes unless it's a global purge
        nodes = max(3, min(10, int(self.cfg.num_nodes)))
        if mode in ("custom", "outage") and nodes >= 7 and eff_drop > 0:
            eff_drop = max(0.05, eff_drop * 0.88)

        # Apply direct Central Server action on top of network fault behavior
        if srv_action == "overload":
            eff_delay = max(eff_delay, 140.0) + 40.0
            eff_jitter = max(eff_jitter, 55.0)
            eff_drop = min(0.95, max(eff_drop, 0.20))
        elif srv_action == "throttle":
            eff_drop = min(0.90, max(eff_drop, 0.15))
            eff_delay = max(eff_delay, 60.0)
        elif srv_action == "offline":
            eff_drop = 1.0
            eff_icmp = max(eff_icmp, 0.60)

        return fault_start, fault_end, eff_drop, eff_delay, eff_jitter, eff_icmp

    def _base_rtt_sec(self) -> float:
        # More WAN hops slightly increase baseline propagation latency
        nodes = max(3, min(10, int(self.cfg.num_nodes)))
        eff_base_ms = max(10.0, self.cfg.base_rtt_ms + (nodes - 6) * 1.5)
        return eff_base_ms / 1000.0

    def _ether_ip(self, src_ip: str, dst_ip: str, ttl: int = 64) -> Packet:
        is_client = src_ip == self.cfg.client_ip
        src_mac = self.client_mac if is_client else self.server_mac
        dst_mac = self.server_mac if is_client else self.client_mac
        return Ether(src=src_mac, dst=dst_mac) / IP(src=src_ip, dst=dst_ip, ttl=ttl)

    def _c2s_tcp(self, flags: str, seq: int, ack: int, payload: bytes = b"") -> Packet:
        pkt = (
            self._ether_ip(self.cfg.client_ip, self.cfg.server_ip)
            / TCP(sport=self.cfg.client_port, dport=self.cfg.server_port, flags=flags, seq=seq, ack=ack, window=65535)
        )
        return pkt / Raw(load=payload) if payload else pkt

    def _s2c_tcp(self, flags: str, seq: int, ack: int) -> Packet:
        return (
            self._ether_ip(self.cfg.server_ip, self.cfg.client_ip)
            / TCP(sport=self.cfg.server_port, dport=self.cfg.client_port, flags=flags, seq=seq, ack=ack, window=65535)
        )

    def _one_way_delay(self, t: float, fault_start: Optional[float], fault_end: Optional[float], delay_ms: float, jitter_ms: float) -> float:
        base_owd = self._base_rtt_sec() / 2.0
        if fault_start is not None and fault_end is not None:
            if fault_start <= t < fault_end:
                extra = (delay_ms / 1000.0) / 2.0
                jit = self.rng.uniform(0.0, jitter_ms / 1000.0) / 2.0
                return max(0.001, base_owd + extra + jit)
            if t >= fault_end:
                tail = self.rng.uniform(0.0, min(jitter_ms, 20.0) / 1000.0) / 2.0
                return max(0.001, base_owd + tail)
        return max(0.001, base_owd + self.rng.uniform(-0.001, 0.001))

    def _send_rate(self, t: float, fault_start: Optional[float], fault_end: Optional[float], drop_rate: float, delay_ms: float) -> float:
        base_pps = float(max(2, self.cfg.pps_rate))
        if fault_start is None or fault_end is None:
            return base_pps
        if t < fault_start:
            return base_pps
        if t < fault_end:
            if self.cfg.server_action == "throttle":
                return max(4.0, base_pps * 0.35)
            if drop_rate > 0:
                return max(4.0, base_pps * max(0.20, 1.0 - drop_rate * 0.75))
            if delay_ms > 50:
                return max(6.0, base_pps * max(0.45, 1.0 - delay_ms / 800.0))
            return base_pps
        rec_window = max(1.0, float(self.cfg.duration_sec) - fault_end)
        progress = min(1.0, (t - fault_end) / rec_window)
        low_pps = max(6.0, base_pps * 0.40)
        return low_pps + (base_pps - low_pps) * progress

    def _forge_icmp_unreachable(self, orig_pkt: Packet, ts: float, icmp_rate: float) -> None:
        if icmp_rate <= 0 or self.rng.random() > icmp_rate:
            return
        inner = bytes(orig_pkt[IP])[:28]
        icmp_pkt = self._ether_ip(self.cfg.router_ip, self.cfg.client_ip, ttl=255) / ICMP(type=3, code=0) / Raw(load=inner)
        self.packets.append((ts, icmp_pkt))
        self.stats["icmp_unreachable_forged"] += 1

    def run(self) -> Dict[str, int]:
        self.packets.clear()
        self.live_warning = None
        for k in self.stats:
            self.stats[k] = 0

        fault_start, fault_end, eff_drop, eff_delay, eff_jitter, eff_icmp = self._effective_params()
        dur = float(max(1, self.cfg.duration_sec))
        seg_size = self.cfg.payload_size
        payload = b"X" * seg_size

        half_rtt = self._base_rtt_sec() / 2.0
        self.packets.append((0.0, self._c2s_tcp("S", self.client_seq, 0)))
        self.packets.append((half_rtt, self._s2c_tcp("SA", self.server_seq, self.client_seq + 1)))
        self.client_seq += 1
        self.server_seq += 1
        self.packets.append((half_rtt * 2.0, self._c2s_tcp("A", self.client_seq, self.server_seq)))

        t = max(0.03, half_rtt * 2.0 + 0.01)
        seq = self.client_seq
        step_idx = 0
        sends: List[Dict[str, object]] = []

        while t < dur - 0.15:
            if step_idx % 10 == 0:
                dns_pkt = (
                    self._ether_ip(self.cfg.client_ip, self.cfg.server_ip)
                    / UDP(sport=self.rng.randint(40000, 60000), dport=53)
                    / DNS(rd=1, qd=DNSQR(qname="wan-health.internal.cloud"))
                )
                in_fault = fault_start is not None and fault_end is not None and fault_start <= t < fault_end
                if in_fault and self.rng.random() < eff_drop:
                    self.stats["packets_dropped"] += 1
                    self._forge_icmp_unreachable(dns_pkt, t + 0.003, eff_icmp)
                else:
                    self.packets.append((t, dns_pkt))
                    self.stats["udp_packets_sent"] += 1

            sends.append({"time": t, "seq": seq})
            seq += seg_size
            rate = self._send_rate(t, fault_start, fault_end, eff_drop, eff_delay)
            t += 1.0 / max(1.0, rate)
            step_idx += 1

        arrivals: List[Tuple[float, int]] = []
        rto_base = max(0.25, (self._base_rtt_sec() * 1000.0 + eff_delay) / 1000.0 * 1.5)
        last_fifo_arr = 0.0

        for seg in sends:
            send_t = float(seg["time"])
            seg_seq = int(seg["seq"])
            attempt = 0
            cur_t = send_t

            while cur_t < dur - 0.05:
                is_retx = attempt > 0
                pkt = self._c2s_tcp("PA", seg_seq, self.server_seq, payload)
                self.packets.append((cur_t, pkt))
                self.stats["tcp_data_sent"] += 1
                if is_retx:
                    self.stats["tcp_retransmissions"] += 1

                in_fault = fault_start is not None and fault_end is not None and fault_start <= cur_t < fault_end
                dropped = in_fault and (self.rng.random() < eff_drop)

                if not dropped:
                    owd = self._one_way_delay(cur_t, fault_start, fault_end, eff_delay, eff_jitter)
                    arr_t = cur_t + owd
                    if not is_retx and eff_drop == 0.0 and arr_t <= last_fifo_arr:
                        arr_t = last_fifo_arr + 0.001
                    if not is_retx:
                        last_fifo_arr = arr_t
                    arrivals.append((arr_t, seg_seq))
                    break

                self.stats["packets_dropped"] += 1
                self._forge_icmp_unreachable(pkt, cur_t + 0.004, eff_icmp)

                attempt += 1
                if attempt <= 3:
                    cur_t = cur_t + rto_base * (1.5 ** (attempt - 1))
                elif fault_end is not None and cur_t < fault_end < dur - 0.15:
                    cur_t = fault_end + self.rng.uniform(0.02, 0.25)
                else:
                    break

        arrivals.sort(key=lambda item: item[0])
        expected_seq = self.client_seq
        buffered_seqs = set()
        last_ack_sent = None

        for arr_t, arr_seq in arrivals:
            if arr_seq == expected_seq:
                expected_seq += seg_size
                while expected_seq in buffered_seqs:
                    buffered_seqs.remove(expected_seq)
                    expected_seq += seg_size
            elif arr_seq > expected_seq:
                buffered_seqs.add(arr_seq)

            if last_ack_sent == expected_seq:
                self.stats["dup_acks_generated"] += 1
            last_ack_sent = expected_seq

            return_owd = self._one_way_delay(arr_t, fault_start, fault_end, eff_delay, eff_jitter)
            ack_t = arr_t + return_owd
            if ack_t <= dur + 0.5:
                self.packets.append((ack_t, self._s2c_tcp("A", self.server_seq, expected_seq)))

        end_t = max((ts for ts, _ in self.packets), default=dur) + 0.02
        self.packets.append((end_t, self._c2s_tcp("FA", seq, self.server_seq)))
        self.packets.append((end_t + half_rtt, self._s2c_tcp("FA", self.server_seq, seq + 1)))

        base_epoch = time.time()
        self.packets.sort(key=lambda item: item[0])

        out_dir = os.path.dirname(self.cfg.output_pcap)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)

        written_pkts: List[Packet] = []
        with PcapWriter(self.cfg.output_pcap, append=False, sync=True) as writer:
            for offset_t, pkt in self.packets:
                pkt.time = base_epoch + offset_t
                writer.write(pkt)
                written_pkts.append(pkt)
                self.stats["total_packets_written"] += 1

        meta_path = os.path.splitext(self.cfg.output_pcap)[0] + ".json"
        timeline = {
            "mode": self.cfg.mode,
            "duration_sec": self.cfg.duration_sec,
            "fault_start": fault_start,
            "fault_end": fault_end,
            "drop_rate": round(eff_drop, 3),
            "delay_ms": round(eff_delay, 1),
            "jitter_ms": round(eff_jitter, 1),
            "icmp_rate": round(eff_icmp, 3),
            "pps_rate": self.cfg.pps_rate,
            "num_nodes": max(3, min(10, int(self.cfg.num_nodes))),
            "server_action": self.cfg.server_action,
        }
        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump(timeline, f, indent=2)

        if self.cfg.live_mode and written_pkts:
            try:
                sendp(written_pkts, iface=self.cfg.iface, verbose=False)
                self.stats["live_packets_sent"] = len(written_pkts)
            except Exception as exc:
                self.live_warning = f"Live replay skipped ({exc}); offline PCAP saved."

        return self.stats


def evaluate_wan_hardening(
    num_nodes: int = 8,
    canary_scope_pct: int = 100,
    igp_purge_limit_pct: int = 100,
    bgp_graceful_restart_sec: int = 0,
    backup_headroom_pct: int = 15,
    auto_rollback_enabled: bool = False,
) -> Dict[str, object]:
    """Evaluate whether realistic WAN safeguards contain the Jan 2023 config-purge trigger."""
    nodes = max(3, min(10, int(num_nodes)))
    initial_touched = max(1, math.ceil(nodes * (canary_scope_pct / 100.0)))
    notes: List[str] = []

    # Step 1: Can the faulty link-state purge escape the initial rollout wave?
    purge_contained = igp_purge_limit_pct <= 25
    if purge_contained:
        notes.append(
            f"IGP Purge Cap ({igp_purge_limit_pct}%) quarantined abnormal link-state flushes before crossing all {nodes} WAN PoPs."
        )
        affected_nodes = initial_touched
    else:
        notes.append(
            f"IGP Purge Cap ({igp_purge_limit_pct}%) was too permissive — link-state flushes flooded across all {nodes} WAN PoPs."
        )
        affected_nodes = nodes

    # Step 2: Does canary blast-radius + auto-rollback halt global impact early?
    blast_ratio = affected_nodes / float(nodes)
    if auto_rollback_enabled and canary_scope_pct <= 25:
        notes.append(
            f"Canary rollout ({canary_scope_pct}%) + auto-rollback halted the bad update after touching only {affected_nodes}/{nodes} node(s)."
        )
        fault_end_ratio = 0.42
    elif auto_rollback_enabled:
        notes.append(
            f"Auto-rollback triggered, but a {canary_scope_pct}% rollout wave still disrupted {affected_nodes}/{nodes} nodes before recovery."
        )
        fault_end_ratio = 0.55
    else:
        notes.append("No automatic rollback guard — engineers must revert the config manually across affected routers.")
        fault_end_ratio = 0.75

    # Step 3: Does BGP Graceful Restart preserve data-plane forwarding while control plane heals?
    if bgp_graceful_restart_sec >= 60:
        notes.append(
            f"BGP Graceful Restart ({bgp_graceful_restart_sec}s hold) kept FIB entries intact while routes reconverged, avoiding total blackholes."
        )
        fib_drop_factor = 0.12
    else:
        notes.append(
            f"BGP hold timer ({bgp_graceful_restart_sec}s) withdrew routes immediately, creating forwarding blackholes and ICMP Type 3 storms."
        )
        fib_drop_factor = 0.55

    # Step 4: Can backup paths carry detoured traffic without bufferbloat?
    reroute_demand_pct = blast_ratio * 65.0
    if backup_headroom_pct >= reroute_demand_pct + 10.0:
        notes.append(
            f"Backup WAN headroom ({backup_headroom_pct}%) absorbed rerouted traffic cleanly without severe queue buildup."
        )
        eff_delay = 25.0 + blast_ratio * 35.0
        eff_jitter = 8.0 + blast_ratio * 15.0
    else:
        notes.append(
            f"Backup headroom ({backup_headroom_pct}%) saturated under {reroute_demand_pct:.0f}% detour load, causing bufferbloat latency spikes."
        )
        eff_delay = 140.0 + (1.0 - backup_headroom_pct / 100.0) * 140.0
        eff_jitter = 55.0 + blast_ratio * 35.0

    eff_drop = round(min(0.85, max(0.02, blast_ratio * fib_drop_factor)), 3)
    eff_icmp = round(min(0.75, max(0.0, eff_drop * 0.80)), 3)

    # Outage prevented only if blast radius stayed localized AND packet loss stayed low
    outage_prevented = (affected_nodes <= max(2, math.floor(nodes * 0.35))) and (eff_drop <= 0.12) and (eff_delay <= 90.0)
    if outage_prevented:
        verdict = "Global Outage Prevented (Localized Minor Blip)"
    elif blast_ratio <= 0.5 and eff_drop <= 0.25:
        verdict = "Partial Regional Degradation (Global Meltdown Avoided)"
    else:
        verdict = "Global WAN Outage Triggered (Safeguards Insufficient)"

    return {
        "outage_prevented": outage_prevented,
        "verdict": verdict,
        "affected_nodes": affected_nodes,
        "total_nodes": nodes,
        "blast_radius_pct": round(blast_ratio * 100.0, 1),
        "drop_rate": eff_drop,
        "delay_ms": round(eff_delay, 1),
        "jitter_ms": round(eff_jitter, 1),
        "icmp_rate": eff_icmp,
        "fault_start_ratio": 0.30,
        "fault_end_ratio": fault_end_ratio,
        "notes": notes,
    }


def run_simulation(
    duration_sec: int = 30,
    drop_rate: float = 0.35,
    delay_ms: float = 120.0,
    jitter_ms: float = 40.0,
    icmp_storm_rate: float = 0.25,
    pps_rate: int = 40,
    mode: str = "custom",
    fault_start_ratio: float = 0.30,
    fault_end_ratio: float = 0.75,
    num_nodes: int = 6,
    server_action: str = "healthy",
    payload_size: int = 1200,
    output_pcap: str = DEFAULT_PCAP,
    live_mode: bool = False,
    iface: Optional[str] = None,
    seed: Optional[int] = None,
) -> Dict[str, int]:
    """Run a NetChaos simulation and write both the .pcap capture and .json timeline."""
    cfg = SimConfig(
        mode=mode,
        duration_sec=duration_sec,
        pps_rate=pps_rate,
        drop_rate=drop_rate,
        delay_ms=delay_ms,
        jitter_ms=jitter_ms,
        icmp_rate=icmp_storm_rate,
        fault_start_ratio=fault_start_ratio,
        fault_end_ratio=fault_end_ratio,
        num_nodes=num_nodes,
        server_action=server_action,
        payload_size=payload_size,
        output_pcap=output_pcap,
        live_mode=live_mode,
        iface=iface,
        seed=seed,
    )
    gen = NetChaosGenerator(cfg)
    stats = gen.run()
    if gen.live_warning:
        print(f"[NetChaos] Warning: {gen.live_warning}")
    return stats


# Reference captures the app, the Replay tab and the Compare tab expect to find.
SAMPLE_CAPTURES = {
    "sample_baseline.pcap": {"preset": "Baseline (Healthy Network)", "num_nodes": 8, "seed": 1},
    "sample_ms_wan_2023.pcap": {"preset": "Preset: 2023 Microsoft Global WAN Outage", "num_nodes": 8, "seed": 2023},
}


def ensure_sample_captures(captures_dir: str = CAPTURES_DIR, force: bool = False) -> List[str]:
    """Create sample_baseline.pcap and sample_ms_wan_2023.pcap if missing. Returns the files it wrote."""
    written: List[str] = []
    for fname, spec in SAMPLE_CAPTURES.items():
        path = os.path.join(captures_dir, fname)
        json_path = os.path.splitext(path)[0] + ".json"
        if not force and os.path.exists(path) and os.path.getsize(path) > 0 and os.path.exists(json_path):
            continue
        p = PRESETS[str(spec["preset"])]
        run_simulation(
            duration_sec=int(p["duration_sec"]),
            drop_rate=float(p["drop_rate"]),
            delay_ms=float(p["delay_ms"]),
            jitter_ms=float(p["jitter_ms"]),
            icmp_storm_rate=float(p["icmp_rate"]),
            pps_rate=int(p["pps_rate"]),
            mode=str(p["mode"]),
            fault_start_ratio=float(p["fault_start_ratio"]),
            fault_end_ratio=float(p["fault_end_ratio"]),
            num_nodes=int(spec["num_nodes"]),
            server_action=str(p["server_action"]),
            output_pcap=path,
            seed=int(spec["seed"]),
        )
        written.append(fname)
    return written


if __name__ == "__main__":
    wrote = ensure_sample_captures()
    if wrote:
        print(f"[NetChaos] Wrote sample captures: {', '.join(wrote)}")
    print("[NetChaos] Running 2023 Microsoft WAN outage preset simulation...")
    results = run_simulation(
        duration_sec=30,
        drop_rate=0.40,
        delay_ms=160.0,
        jitter_ms=65.0,
        icmp_storm_rate=0.35,
        mode="ms_wan_2023",
        num_nodes=8,
        server_action="overload",
        output_pcap=DEFAULT_PCAP,
        seed=42,
    )
    print(f"[NetChaos] Capture saved to '{DEFAULT_PCAP}'. Summary:")
    for metric, value in results.items():
        print(f"  - {metric}: {value}")
