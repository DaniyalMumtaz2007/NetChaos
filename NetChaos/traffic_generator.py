from dataclasses import dataclass, field
import random, time
from typing import Dict, List, Optional, Tuple
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw
from scapy.sendrecv import sendp
from scapy.utils import PcapWriter
@dataclass
class SimCfg: #simulation configuration
    dur: int = 30 #duration in seconds
    pps: int = 40 #packets per second
    drp: float = 0.35 #drop rate
    rtt: float = 18.0 #base round trip time in miliseconds
    jit: float = 180.0 #jitter in milliseconds
    icm: float = 0.25 #icmp storm rate
    cst: float = 0.30 #chaos start ratio
    cen: float = 0.75 #chaos end ratio
    cip: str = "10.10.1.15" #client internet protcol address
    sip: str = "172.217.14.206" #server internet protocol address
    rip: str = "10.10.1.1" #router internet protocol address
    cpt: int = 51422 #client port
    spt: int = 443 #server port
    psz: int = 1200 #payload size in byts
    out: str = "netchaos_capture.pcap" #output packet capture filename
    liv: bool = False #live mode flag
    ifc: Optional[str] = None #network interface
    sed: Optional[int] = None #random seed
@dataclass
class FlwSt: #flow state
    csq: int = 10000 #client seqence number
    ssq: int = 50000 #server sequence number
    las: int = 10000 #last acknowledged sequence number
    uab: List[Tuple[int, bytes]] = field(default_factory=list) #unacknowledged buffer
    dac: int = 0 #duplicate acknowledgment counter
class NetChaosGen: #netchaos traffic generator
    def __init__(self, cfg: SimCfg): #cfg: simulation configuraton
        self.cfg, self.rng, self.flw, self.pkt = cfg, random.Random(cfg.sed), FlwSt(), [] #config, random gen, flow state, packet list
        self.sts = {k: 0 for k in ["total_packets_written", "tcp_data_sent", "udp_packets_sent", "packets_dropped", "tcp_retransmissions", "dup_acks_generated", "icmp_unreachable_forged"]} #statistics dictonary
    def _bld_ip(self, sip: str, dip: str, ttl: int = 64) -> Packet: #sip: source ip, dip: destination ip, ttl: time to live
        c = sip == self.cfg.cip #is client
        return Ether(src="02:42:ac:11:00:02" if c else "02:42:ac:11:00:01", dst="02:42:ac:11:00:01" if c else "02:42:ac:11:00:02") / IP(src=sip, dst=dip, ttl=ttl)
    def _stm_rec(self, p: Packet, ts: float) -> None: #p: packet, ts: timestamp
        p.time = ts; self.pkt.append(p); self.sts["total_packets_written"] += 1
    def _tcp_hsk(self, sts: float) -> float: #sts: start timestamp
        rsc = self.cfg.rtt / 1000.0 #round trip time in seconds
        self._stm_rec(self._bld_ip(self.cfg.cip, self.cfg.sip) / TCP(sport=self.cfg.cpt, dport=self.cfg.spt, flags="S", seq=self.flw.csq, window=65535), sts) #syncronize packet
        self._stm_rec(self._bld_ip(self.cfg.sip, self.cfg.cip) / TCP(sport=self.cfg.spt, dport=self.cfg.cpt, flags="SA", seq=self.flw.ssq, ack=self.flw.csq + 1, window=65535), sts + rsc / 2.0) #syn ack packet
        self.flw.csq += 1; self.flw.ssq += 1; self.flw.las = self.flw.csq
        self._stm_rec(self._bld_ip(self.cfg.cip, self.cfg.sip) / TCP(sport=self.cfg.cpt, dport=self.cfg.spt, flags="A", seq=self.flw.csq, ack=self.flw.ssq, window=65535), sts + rsc) #acknowledgment packet
        return sts + rsc
    def inj_dly(self, phs: str) -> float: #phs: phase
        bsc = self.cfg.rtt / 1000.0 #base round trip time in seconds
        if phs == "BASELINE": return max(0.004, bsc + self.rng.uniform(-0.002, 0.003))
        if phs == "CHAOS": return bsc + min(self.rng.expovariate(1.0 / (self.cfg.jit / 1000.0)), (self.cfg.jit * 3.0) / 1000.0) #latency spke
        return bsc + self.rng.uniform(0.005, (self.cfg.jit * 0.25) / 1000.0) #recovery jitter
    def frg_icm(self, opk: Packet, ts: float) -> None: #opk: original packet, ts: timestamp
        if self.rng.random() <= self.cfg.icm:
            self._stm_rec(self._bld_ip(self.cfg.rip, self.cfg.cip, ttl=255) / ICMP(type=3, code=0) / Raw(load=bytes(opk[IP])[:28]), ts) #icmp error packet
            self.sts["icmp_unreachable_forged"] += 1
    def run(self) -> Dict[str, int]:
        self.pkt.clear(); bep = time.time(); self._tcp_hsk(bep) #base epoch timestmp
        itv, tst, dpl = 1.0 / max(1, self.cfg.pps), int(self.cfg.dur * self.cfg.pps), b"X" * self.cfg.psz #interval, total steps, dummy payload
        for stp in range(tst): #stp: step index
            elp = stp * itv; cts = bep + elp #elapsed time, current timestamp
            phs = "BASELINE" if elp < self.cfg.dur * self.cfg.cst else ("CHAOS" if elp <= self.cfg.dur * self.cfg.cen else "RECOVERY") #current phase
            if stp % 10 == 0:
                upk = self._bld_ip(self.cfg.cip, self.cfg.sip) / UDP(sport=self.rng.randint(40000, 60000), dport=53) / DNS(rd=1, qd=DNSQR(qname="wan-health.internal.cloud")) #udp packt
                if phs == "CHAOS" and self.rng.random() < self.cfg.drp:
                    self.sts["packets_dropped"] += 1; self.frg_icm(upk, cts + 0.002)
                else:
                    self._stm_rec(upk, cts); self.sts["udp_packets_sent"] += 1
                continue
            ret = bool(self.flw.uab and (self.flw.dac >= 3 or phs == "RECOVERY")) #retransmision flag
            if ret:
                sqn, pby = self.flw.uab[0]; self.sts["tcp_retransmissions"] += 1; self.flw.dac = 0 #sqn: sequence number, pby: payload bytes
            else:
                sqn, pby = self.flw.csq, dpl; self.flw.uab.append((sqn, pby)); self.flw.csq += len(pby)
            tdt = self._bld_ip(self.cfg.cip, self.cfg.sip) / TCP(sport=self.cfg.cpt, dport=self.cfg.spt, flags="PA", seq=sqn, ack=self.flw.ssq, window=65535) / Raw(load=pby) #tcp data packet
            if not ret and phs == "CHAOS" and self.rng.random() < self.cfg.drp:
                self.sts["packets_dropped"] += 1; self.frg_icm(tdt, cts + 0.003)
                if self.flw.uab:
                    self._stm_rec(self._bld_ip(self.cfg.sip, self.cfg.cip) / TCP(sport=self.cfg.spt, dport=self.cfg.cpt, flags="A", seq=self.flw.ssq, ack=self.flw.las, window=65535), cts + 0.015) #duplicate acknowledgmnt packet
                    self.flw.dac += 1; self.sts["dup_acks_generated"] += 1
                continue
            self._stm_rec(tdt, cts); self.sts["tcp_data_sent"] += 1
            if self.flw.uab:
                asq, adt = self.flw.uab.pop(0); self.flw.las = asq + len(adt) #asq: acknowledged sequence, adt: acknowledged data
            self._stm_rec(self._bld_ip(self.cfg.sip, self.cfg.cip) / TCP(sport=self.cfg.spt, dport=self.cfg.cpt, flags="A", seq=self.flw.ssq, ack=self.flw.las, window=65535), cts + self.inj_dly(phs)) #server acknowledgment packet
        self.pkt.sort(key=lambda p: float(p.time))
        with PcapWriter(self.cfg.out, append=False, sync=True) as wrt: #wrt: pcap writr
            for p in self.pkt: wrt.write(p)
        if self.cfg.liv: sendp(self.pkt, iface=self.cfg.ifc, verbose=False)
        return self.sts
def run_simulation(duration_sec: int = 30, drop_rate: float = 0.35, jitter_ms: float = 180.0, icmp_storm_rate: float = 0.25, pps_rate: int = 40, output_pcap: str = "netchaos_capture.pcap", live_mode: bool = False, iface: Optional[str] = None, seed: Optional[int] = None) -> Dict[str, int]:
    return NetChaosGen(SimCfg(dur=duration_sec, drp=drop_rate, jit=jitter_ms, icm=icmp_storm_rate, pps=pps_rate, out=output_pcap, liv=live_mode, ifc=iface, sed=seed)).run()
if __name__ == "__main__":
    print("[NetChaos Role 1] Starting WAN fault-injection simulation...")
    sum_res = run_simulation(30, 0.40, 220.0, 0.30, output_pcap="netchaos_capture.pcap") #summary reslts
    print("[NetChaos Role 1] Capture saved to 'netchaos_capture.pcap'. Telemetry:")
    for met, val in sum_res.items(): print(f"  - {met}: {val}") #met: metric name, val: metric value