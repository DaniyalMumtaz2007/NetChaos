# packet_analyzer.py
# Ahmad Dayoub (Abo Qais) - CMS 578049 - Section C
# NetChaos - Member 2: Packet Telemetry & Protocol Analysis
#
# Reads a .pcap file (made by traffic_generator.py) and calculates
# network health metrics for every time bucket (default 1 second):
#   throughput_kbps  -> how much data actually got delivered (acknowledged)
#   rtt_ms           -> average round trip time of packets in that second
#   retransmissions  -> data packets sent again (same seq number seen before)
#   dup_acks         -> receiver repeating the same ACK number (something is missing)
#   icmp_errors      -> ICMP Destination Unreachable messages
#   diagnosis        -> what went wrong in that second, in words
#   phase            -> baseline / failure / recovery (only if the .json timeline exists)
#
# Main function for app.py:
#   analyze(pcap_path, bucket_size=1) -> pandas DataFrame

import sys
import os
import json
import pandas as pd
from scapy.all import rdpcap, IP, TCP, ICMP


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
    packets = rdpcap(pcap_path)
    if len(packets) == 0:
        return pd.DataFrame()

    start = float(packets[0].time)
    client = find_client(packets)

    events = []          # one row per interesting thing that happened
    seen_seqs = set()    # data seq numbers already sent once
    retx_seqs = set()    # seq numbers that got retransmitted
    send_time = {}       # end of segment (seq+len) -> time it was sent
    last_ack = None      # last ACK number from the receiver
    highest_ack = None   # highest ACK number so far (to measure delivered bytes)

    for p in packets:
        t = float(p.time) - start

        # ICMP first! ICMP errors carry a copy of the old IP/TCP header inside,
        # so haslayer(TCP) would also be true for them
        if p.haslayer(ICMP):
            if p[ICMP].type == 3:   # destination unreachable
                events.append({"t": t, "kind": "icmp"})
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
                        events.append({"t": t, "kind": "rtt", "value": (t - sent_t) * 1000})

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
        rows.append({
            "time": b * bucket_size,
            "throughput_kbps": bytes_done * 8 / 1000 / bucket_size,
            "rtt_ms": rtts.mean() if len(rtts) > 0 else None,
            "retransmissions": int((part["kind"] == "retx").sum()),
            "dup_acks": int((part["kind"] == "dupack").sum()),
            "icmp_errors": int((part["kind"] == "icmp").sum()),
        })

    # the last bucket is usually cut in the middle (capture stopped),
    # if less than half of it was recorded it gives fake low numbers, so drop it
    last_t = float(packets[-1].time) - start
    if len(rows) > 1 and last_t - rows[-1]["time"] < bucket_size / 2:
        rows.pop()

    result = pd.DataFrame(rows)
    result["throughput_kbps"] = result["throughput_kbps"].round(1)
    result["rtt_ms"] = pd.to_numeric(result["rtt_ms"]).round(1)

    # if the generator saved a timeline json next to the pcap, add the phase
    json_path = os.path.splitext(pcap_path)[0] + ".json"
    if os.path.exists(json_path):
        with open(json_path) as f:
            info = json.load(f)
        phases = []
        for t in result["time"]:
            if t < info["fault_start"]:
                phases.append("baseline")
            elif t < info["fault_end"]:
                phases.append("failure")
            else:
                phases.append("recovery")
        result["phase"] = phases

    result["diagnosis"] = diagnose(result)
    return result


def diagnose(df):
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
    # average of each metric per phase, nice for the slides
    if "phase" not in df.columns:
        return None
    return df.groupby("phase", sort=False)[["throughput_kbps", "rtt_ms", "retransmissions", "dup_acks", "icmp_errors"]].mean().round(1)


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "captures/dummy_outage.pcap"
    df = analyze(path)
    pd.set_option("display.width", 120)
    print(df.to_string(index=False))
    s = summary(df)
    if s is not None:
        print("\nAverage per phase:")
        print(s)
    out_csv = os.path.splitext(path)[0] + "_metrics.csv"
    df.to_csv(out_csv, index=False)
    print("\nsaved", out_csv)
