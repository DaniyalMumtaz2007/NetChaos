# packet_analyzer.py
# Ahmad Dayoub (Abo Qais) - CMS 578049 - Section C
# NetChaos - Member 2: Packet Telemetry & Protocol Analysis
#
# Reads a .pcap file (made by traffic_generator.py) and calculates
# network health metrics for every time bucket (default 1 second):
#   throughput_kbps  -> how much data actually got delivered (acknowledged)
#   rtt_ms           -> average round trip time of packets in that second
#   jitter_ms        -> average consecutive RTT variation (|rtt_i - rtt_{i-1}|)
#   retransmissions  -> data packets sent again (same seq number seen before)
#   dup_acks         -> receiver repeating the same ACK number (something is missing)
#   icmp_errors      -> ICMP Destination Unreachable messages
#   udp_packets      -> UDP probe packets observed in that second
#   diagnosis        -> what went wrong in that second, in words
#   phase            -> baseline / failure / recovery (only if the .json timeline exists)
#
# Main functions for app.py:
#   analyze(pcap_path, bucket_size=1) -> pandas DataFrame
#   inspect_packets(pcap_path, limit=150) -> list of packet summaries (PyShark with Scapy fallback)

import asyncio
import json
import os
import shutil
import sys

import pandas as pd
from scapy.all import ICMP, IP, TCP, UDP, rdpcap


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CAPTURES_DIR = os.path.join(BASE_DIR, "captures")


def load_timeline(pcap_path):
    """Read the .json timeline saved next to a capture (fault window, node count, server action)."""
    if not pcap_path:
        return None
    json_path = os.path.splitext(pcap_path)[0] + ".json"
    if not os.path.exists(json_path):
        return None
    try:
        with open(json_path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def find_client(packets):
    # the client is whoever sent the first SYN (without ACK)
    for p in packets:
        if p.haslayer(TCP) and not p.haslayer(ICMP):
            flags = p[TCP].flags
            if "S" in flags and "A" not in flags:
                return p[IP].src
    # no handshake in the capture -> take whoever sends data first
    for p in packets:
        if p.haslayer(TCP) and not p.haslayer(ICMP) and len(p[TCP].payload) > 0:
            return p[IP].src
    return None


def analyze(pcap_path, bucket_size=1):
    # fallback to empty df if capture is missing, empty, or unreadable
    if not pcap_path or not os.path.exists(pcap_path) or os.path.getsize(pcap_path) == 0:
        return pd.DataFrame()
    try:
        packets = rdpcap(pcap_path)
    except Exception:
        return pd.DataFrame()
    if len(packets) == 0:
        return pd.DataFrame()

    bucket_size = max(1, int(bucket_size))
    start = float(packets[0].time)
    client = find_client(packets)

    events = []          # one row per interesting thing that happened
    seen_seqs = set()    # data seq numbers already sent once
    retx_seqs = set()    # seq numbers that got retransmitted
    send_time = {}       # end of segment (seq+len) -> time it was sent
    last_ack = None      # last ACK number from the receiver
    highest_ack = None   # highest ACK number so far (to measure delivered bytes)
    prev_rtt = None      # previous RTT sample for consecutive jitter delta

    for p in packets:
        t = float(p.time) - start

        # ICMP first! ICMP errors carry a copy of the old IP/TCP header inside,
        # so haslayer(TCP) would also be true for them
        if p.haslayer(ICMP):
            if p[ICMP].type == 3:   # destination unreachable
                events.append({"t": t, "kind": "icmp"})
            continue

        if p.haslayer(UDP) and p.haslayer(IP):
            events.append({"t": t, "kind": "udp"})
            continue

        if not p.haslayer(TCP) or not p.haslayer(IP):
            continue

        tcp = p[TCP]
        data_len = len(tcp.payload)
        flags = tcp.flags

        if p[IP].src == client:
            # client -> server
            if data_len > 0:
                if tcp.seq in seen_seqs:
                    events.append({"t": t, "kind": "retx"})
                    retx_seqs.add(tcp.seq)
                else:
                    seen_seqs.add(tcp.seq)
                    send_time[tcp.seq + data_len] = (t, tcp.seq)
        else:
            # seed baseline ack from SYN-ACK so the very first data segment counts toward throughput
            if "S" in flags and "A" in flags and highest_ack is None:
                highest_ack = tcp.ack
                continue
            # server -> client, we only care about ACKs
            if "A" not in flags or "S" in flags or "F" in flags:
                continue
            ack = tcp.ack

            # duplicate ACK = same ack number again and no data in it
            if data_len == 0 and ack == last_ack:
                events.append({"t": t, "kind": "dupack"})
            last_ack = ack

            if highest_ack is None:
                highest_ack = ack
            elif ack > highest_ack:
                # new bytes were delivered
                events.append({"t": t, "kind": "bytes", "value": ack - highest_ack})
                highest_ack = ack

                # RTT: only from packets that were NOT retransmitted
                # (Karn's rule, otherwise we don't know which copy got acked)
                if ack in send_time:
                    sent_t, seg_seq = send_time.pop(ack)
                    if seg_seq not in retx_seqs:
                        rtt_val = (t - sent_t) * 1000.0
                        events.append({"t": t, "kind": "rtt", "value": rtt_val})
                        if prev_rtt is not None:
                            events.append({"t": t, "kind": "jitter", "value": abs(rtt_val - prev_rtt)})
                        prev_rtt = rtt_val

    df = pd.DataFrame(events)
    if df.empty:
        return pd.DataFrame()
    if "value" not in df.columns:
        df["value"] = 0.0

    df["bucket"] = (df["t"] // bucket_size).astype(int)
    n_buckets = int(df["bucket"].max()) + 1

    rows = []
    for b in range(n_buckets):
        part = df[df["bucket"] == b]
        bytes_done = part[part["kind"] == "bytes"]["value"].sum()
        rtts = part[part["kind"] == "rtt"]["value"]
        jits = part[part["kind"] == "jitter"]["value"]
        if len(jits) > 0:
            jitter_val = float(jits.mean())
        elif len(rtts) > 0:
            jitter_val = 0.0
        else:
            jitter_val = None
        rows.append({
            "time": b * bucket_size,
            "throughput_kbps": bytes_done * 8 / 1000 / bucket_size,
            "rtt_ms": rtts.mean() if len(rtts) > 0 else None,
            "jitter_ms": jitter_val,
            "retransmissions": int((part["kind"] == "retx").sum()),
            "dup_acks": int((part["kind"] == "dupack").sum()),
            "icmp_errors": int((part["kind"] == "icmp").sum()),
            "udp_packets": int((part["kind"] == "udp").sum()),
        })

    # the last bucket is usually cut in the middle (capture stopped),
    # if less than half of it was recorded it gives fake low numbers, so drop it
    last_t = float(packets[-1].time) - start
    if len(rows) > 1 and last_t - rows[-1]["time"] < bucket_size / 2:
        rows.pop()

    result = pd.DataFrame(rows)
    result["throughput_kbps"] = result["throughput_kbps"].round(1)
    result["rtt_ms"] = pd.to_numeric(result["rtt_ms"]).round(1)
    result["jitter_ms"] = pd.to_numeric(result["jitter_ms"]).round(1)

    # if the generator saved a timeline json next to the pcap, add the phase
    info = load_timeline(pcap_path)
    if info is not None:
        f_start = info.get("fault_start")
        f_end = info.get("fault_end")
        phases = []
        for t in result["time"]:
            if f_start is None or f_end is None or t < f_start:
                phases.append("baseline")
            elif t < f_end:
                phases.append("failure")
            else:
                phases.append("recovery")
        result["phase"] = phases

    result["diagnosis"] = diagnose(result)
    return result


def diagnose(df):
    if df.empty:
        return []
    # Looks at the numbers of every second and says in words what went wrong.
    # First we need to know what "normal" looks like for this network:
    # if we know the baseline phase we use it, otherwise the first quarter of the capture
    if "phase" in df.columns and (df["phase"] == "baseline").any():
        normal = df[df["phase"] == "baseline"]
    else:
        normal = df.head(max(1, len(df) // 4))

    normal_tput = normal["throughput_kbps"].median()
    normal_rtt = normal["rtt_ms"].median()

    labels = []
    for _, row in df.iterrows():
        problems = []

        # nothing delivered at all -> packets are going into a black hole
        if row["throughput_kbps"] == 0:
            problems.append("blackhole (no data delivered)")

        # router says it has no route -> routing failure, like the Microsoft outage
        if row["icmp_errors"] > 0:
            problems.append("routing failure (ICMP unreachable)")

        # retransmissions / dup acks only happen when packets get lost
        if row["retransmissions"] > 0 or row["dup_acks"] > 0:
            problems.append("packet loss")

        # RTT more than double the normal -> packets waiting in queues (buffer bloat)
        if pd.notna(row["rtt_ms"]) and pd.notna(normal_rtt) and row["rtt_ms"] > 2 * normal_rtt:
            problems.append("high delay")

        if problems:
            labels.append(" + ".join(problems))
        elif row["throughput_kbps"] < 0.8 * normal_tput:
            # no errors anymore but speed still low -> TCP is speeding back up
            labels.append("recovering")
        else:
            labels.append("healthy")

    return labels


def summary(df):
    # average of each metric per phase, nice for comparison tables
    if "phase" not in df.columns or df.empty:
        return None
    cols = [
        c
        for c in ("throughput_kbps", "rtt_ms", "jitter_ms", "retransmissions", "dup_acks", "icmp_errors")
        if c in df.columns
    ]
    return df.groupby("phase", sort=False)[cols].mean().round(1)


def _find_tshark():
    path = shutil.which("tshark")
    if path:
        return path
    win_default = r"C:\Program Files\Wireshark\tshark.exe"
    return win_default if os.path.exists(win_default) else None


def inspect_packets(pcap_path, limit=150, display_filter=None):
    """Return dissected packet rows using PyShark (tshark) when available, else Scapy."""
    if not pcap_path or not os.path.exists(pcap_path) or os.path.getsize(pcap_path) == 0:
        return pd.DataFrame(), "none"

    tshark_path = _find_tshark()
    if tshark_path:
        try:
            import pyshark

            # Streamlit runs callbacks on worker threads without a default asyncio event loop
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            kwargs = {
                "tshark_path": tshark_path,
                "only_summaries": False,
                "keep_packets": False,
                "eventloop": loop,
            }
            if display_filter:
                kwargs["display_filter"] = display_filter
            else:
                kwargs["custom_parameters"] = ["-c", str(limit)]

            cap = pyshark.FileCapture(pcap_path, **kwargs)
            rows = []
            start_ts = None
            try:
                for idx, pkt in enumerate(cap):
                    if idx >= limit:
                        break
                    ts_val = float(getattr(pkt, "sniff_timestamp", 0.0) or 0.0)
                    if start_ts is None:
                        start_ts = ts_val
                    rel_t = float(getattr(pkt.frame_info, "time_relative", ts_val - start_ts)) if hasattr(pkt, "frame_info") else (ts_val - start_ts)

                    src = pkt.ip.src if hasattr(pkt, "ip") else "-"
                    dst = pkt.ip.dst if hasattr(pkt, "ip") else "-"
                    proto = getattr(pkt, "highest_layer", "FRAME")

                    if hasattr(pkt, "icmp"):
                        proto = "ICMP"
                        icmp_type = getattr(pkt.icmp, "type", "?")
                        icmp_code = getattr(pkt.icmp, "code", "?")
                        info = f"Type {icmp_type} Code {icmp_code} (Destination Unreachable)" if str(icmp_type) == "3" else f"ICMP Type {icmp_type} Code {icmp_code}"
                    elif hasattr(pkt, "dns"):
                        proto = "DNS"
                        qname = getattr(pkt.dns, "qry_name", "")
                        info = f"Query {qname}" if qname else "DNS packet"
                    elif hasattr(pkt, "tcp"):
                        proto = "TCP"
                        sport = getattr(pkt.tcp, "srcport", "?")
                        dport = getattr(pkt.tcp, "dstport", "?")
                        seq = getattr(pkt.tcp, "seq", "?")
                        ack = getattr(pkt.tcp, "ack", "?")
                        tlen = getattr(pkt.tcp, "len", "0")
                        tags = []
                        if hasattr(pkt.tcp, "analysis_retransmission"):
                            tags.append("Retransmission")
                        if hasattr(pkt.tcp, "analysis_duplicate_ack"):
                            tags.append("Dup ACK")
                        tag_str = f" [{', '.join(tags)}]" if tags else ""
                        info = f"{sport} -> {dport} Seq={seq} Ack={ack} Len={tlen}{tag_str}"
                    elif hasattr(pkt, "udp"):
                        proto = "UDP"
                        sport = getattr(pkt.udp, "srcport", "?")
                        dport = getattr(pkt.udp, "dstport", "?")
                        info = f"{sport} -> {dport}"
                    else:
                        info = proto

                    rows.append({
                        "No": str(getattr(pkt, "number", idx + 1)),
                        "Time (s)": f"{rel_t:.4f}",
                        "Source": src,
                        "Destination": dst,
                        "Protocol": proto,
                        "Length": str(getattr(pkt, "length", "")),
                        "Info": info,
                    })
            finally:
                cap.close()
                loop.close()
            if rows or display_filter:
                return pd.DataFrame(rows), "pyshark"
        except Exception:
            pass

    # Fallback when tshark/pyshark is missing: Scapy parsing, with the same filters applied in Python
    try:
        packets = rdpcap(pcap_path)
    except Exception:
        return pd.DataFrame(), "none"
    if not packets:
        return pd.DataFrame(), "none"

    wanted = _parse_display_filter(display_filter)
    client = find_client(packets)
    start = float(packets[0].time)
    seen_seqs = set()
    last_ack = None
    rows = []
    for idx, p in enumerate(packets, start=1):
        src = p[IP].src if p.haslayer(IP) else "-"
        dst = p[IP].dst if p.haslayer(IP) else "-"
        tags = set()
        if p.haslayer(ICMP):
            proto = "ICMP"
            info = f"Type {p[ICMP].type} Code {p[ICMP].code}"
            tags.add("icmp")
            if p[ICMP].type == 3:
                tags.add("icmp3")
                info += " (Destination Unreachable)"
        elif p.haslayer(TCP):
            proto = "TCP"
            tcp = p[TCP]
            plen = len(tcp.payload)
            if src == client and plen > 0:
                if tcp.seq in seen_seqs:
                    tags.add("retx")
                seen_seqs.add(tcp.seq)
            elif src != client and "A" in tcp.flags and not ({"S", "F"} & set(str(tcp.flags))):
                if plen == 0 and tcp.ack == last_ack:
                    tags.add("dupack")
                last_ack = tcp.ack
            label = {"retx": "Retransmission", "dupack": "Dup ACK"}
            tag_str = f" [{', '.join(label[t] for t in sorted(tags))}]" if tags else ""
            info = f"{tcp.sport} -> {tcp.dport} [{tcp.flags}] Seq={tcp.seq} Ack={tcp.ack} Len={plen}{tag_str}"
        elif p.haslayer(UDP):
            proto = "UDP"
            tags.add("udp")
            info = f"{p[UDP].sport} -> {p[UDP].dport} Len={len(p[UDP].payload)}"
        else:
            proto = p.lastlayer().name
            info = p.summary()

        if wanted is not None and not (wanted & tags):
            continue
        rows.append({
            "No": str(idx),
            "Time (s)": f"{float(p.time) - start:.4f}",
            "Source": src,
            "Destination": dst,
            "Protocol": proto,
            "Length": str(len(p)),
            "Info": info,
        })
        if len(rows) >= limit:
            break
    return pd.DataFrame(rows), "scapy"


# Wireshark display-filter terms the app uses, mapped to the tags the Scapy fallback computes
_FILTER_TAGS = {
    "icmp": "icmp",
    "icmp.type == 3": "icmp3",
    "tcp.analysis.retransmission": "retx",
    "tcp.analysis.duplicate_ack": "dupack",
    "udp": "udp",
}


def _parse_display_filter(display_filter):
    """Turn 'a || b || c' into a set of tags, or None for 'no filter'."""
    if not display_filter:
        return None
    tags = {_FILTER_TAGS[t.strip()] for t in display_filter.split("||") if t.strip() in _FILTER_TAGS}
    return tags or None


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(CAPTURES_DIR, "dummy_outage.pcap")
    df = analyze(path)
    pd.set_option("display.width", 140)
    print(df.to_string(index=False))
    s = summary(df)
    if s is not None:
        print("\nAverage per phase:")
        print(s)
    out_csv = os.path.splitext(path)[0] + "_metrics.csv"
    df.to_csv(out_csv, index=False)
    print("\nsaved", out_csv)
