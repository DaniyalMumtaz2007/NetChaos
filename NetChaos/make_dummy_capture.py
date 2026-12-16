# make_dummy_capture.py
# Ahmad Dayoub (Abo Qais) - CMS 578049 - Section C
# NetChaos - Member 2
#
# This makes a FAKE capture file so I can test packet_analyzer.py
# before Shaheer's real traffic_generator.py is ready.
# It doesn't send anything on the network, it just builds the packets
# with Scapy and gives them timestamps, like Wireshark would record them
# on the client side.
#
# Timeline:
#   0  - 10 s  -> normal traffic (baseline)
#   10 - 20 s  -> outage: packets dropped, extra delay + jitter, ICMP unreachable
#   20 - 30 s  -> recovery: sending rate slowly goes back to normal

import random
import json
import os
from scapy.all import Ether, IP, TCP, ICMP, Raw, wrpcap

random.seed(7)

CLIENT = "10.0.0.1"
SERVER = "10.0.0.2"
ROUTER = "10.0.0.254"   # the "router" that sends ICMP unreachable
CPORT = 50000
SPORT = 8080

SEG_SIZE = 1000         # bytes of data in each packet
BASE_RTT = 0.020        # 20 ms normal round trip time

FAULT_START = 10.0
FAULT_END = 20.0
END_TIME = 30.0
DROP_RATE = 0.20        # 20% of packets lost during the outage
EXTRA_DELAY = 0.100     # +100 ms during the outage
JITTER = 0.030          # +- 30 ms random
ICMP_CHANCE = 0.3       # 30% of dropped packets get an ICMP error back

MAC_C = "02:00:00:00:00:01"
MAC_S = "02:00:00:00:00:02"
MAC_R = "02:00:00:00:00:fe"   # router


def send_rate(t):
    # packets per second the client sends at time t
    if t < FAULT_START:
        return 50
    elif t < FAULT_END:
        return 20      # TCP slows down when it sees losses
    else:
        # recovery: go from 20 back up to 50 over 10 seconds
        return 20 + 30 * min(1.0, (t - FAULT_END) / 10.0)


def one_way_delay(t):
    d = BASE_RTT / 2
    if FAULT_START <= t < FAULT_END:
        d += EXTRA_DELAY / 2 + random.uniform(-JITTER, JITTER) / 2
    return max(d, 0.001)


def in_fault(t):
    return FAULT_START <= t < FAULT_END


def c2s(flags, seq, ack, data=b""):
    p = Ether(src=MAC_C, dst=MAC_S) / IP(src=CLIENT, dst=SERVER) / TCP(sport=CPORT, dport=SPORT, flags=flags, seq=seq, ack=ack)
    if data:
        p = p / Raw(load=data)
    return p


def s2c(flags, seq, ack):
    return Ether(src=MAC_S, dst=MAC_C) / IP(src=SERVER, dst=CLIENT) / TCP(sport=SPORT, dport=CPORT, flags=flags, seq=seq, ack=ack)


def main():
    out = []   # list of (time, packet)

    # 3 way handshake
    out.append((0.000, c2s("S", 0, 0)))
    out.append((0.020, s2c("SA", 0, 1)))
    out.append((0.021, c2s("A", 1, 1)))

    # 1) decide when every data segment is sent and if it gets lost
    sends = []   # dicts: time, seq, retx
    t = 0.05
    seq = 1
    while t < END_TIME:
        sends.append({"time": t, "seq": seq, "retx": False})
        seq += SEG_SIZE
        t += 1.0 / send_rate(t)

    lost = set()
    retx_sends = []
    icmp_list = []
    for s in sends:
        if in_fault(s["time"]) and random.random() < DROP_RATE:
            lost.add(s["seq"])
            # client notices after ~3 dup acks / timeout and sends it again
            retx_sends.append({"time": s["time"] + 0.25, "seq": s["seq"], "retx": True})
            if random.random() < ICMP_CHANCE:
                icmp_list.append(s)

    all_sends = sends + retx_sends
    all_sends.sort(key=lambda x: x["time"])

    # 2) work out when each packet reaches the server
    arrivals = []
    for s in all_sends:
        out.append((s["time"], c2s("PA", s["seq"], 1, b"x" * SEG_SIZE)))
        if s["seq"] in lost and not s["retx"]:
            continue   # this copy never arrives
        arrivals.append((s["time"] + one_way_delay(s["time"]), s["seq"]))
    arrivals.sort()

    # 3) server side: send cumulative ACKs (dup ACK if a hole is missing)
    expected = 1
    buffered = set()
    for arr_time, seq in arrivals:
        if seq == expected:
            expected += SEG_SIZE
            while expected in buffered:
                buffered.remove(expected)
                expected += SEG_SIZE
        elif seq > expected:
            buffered.add(seq)   # out of order -> this will be a dup ACK
        back = arr_time + one_way_delay(arr_time)
        out.append((back, s2c("A", 1, expected)))

    # 4) ICMP destination unreachable from the router
    for s in icmp_list:
        inner = IP(src=CLIENT, dst=SERVER) / TCP(sport=CPORT, dport=SPORT, flags="PA", seq=s["seq"], ack=1)
        p = Ether(src=MAC_R, dst=MAC_C) / IP(src=ROUTER, dst=CLIENT) / ICMP(type=3, code=1) / inner
        out.append((s["time"] + 0.005, p))

    # FIN at the end
    last = max(x[0] for x in out)
    out.append((last + 0.01, c2s("FA", seq, expected)))
    out.append((last + 0.03, s2c("FA", 1, seq + 1)))

    out.sort(key=lambda x: x[0])
    pkts = []
    for tm, p in out:
        p.time = 1765600000.0 + tm   # just some fixed start time
        pkts.append(p)

    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "captures")
    os.makedirs(out_dir, exist_ok=True)
    wrpcap(os.path.join(out_dir, "dummy_outage.pcap"), pkts)

    # timeline file so the analyzer knows when the outage was
    info = {
        "fault_start": FAULT_START,
        "fault_end": FAULT_END,
        "drop_rate": DROP_RATE,
        "delay_ms": EXTRA_DELAY * 1000,
        "jitter_ms": JITTER * 1000,
    }
    with open(os.path.join(out_dir, "dummy_outage.json"), "w") as f:
        json.dump(info, f, indent=2)

    print("wrote", os.path.join(out_dir, "dummy_outage.pcap"), "with", len(pkts), "packets")
    print("lost packets:", len(lost), " icmp errors:", len(icmp_list))


if __name__ == "__main__":
    main()
