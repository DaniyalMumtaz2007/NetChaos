import json
from typing import Optional

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from traffic_generator import WAN_NODE_NAMES


# ---------------------------------------------------------------------------
# Palette: flat, light, one accent. Red / amber / green are used only to
# show network state, never for decoration.
# ---------------------------------------------------------------------------
PAPER = "#FFFFFF"
SIDEBAR = "#F6F7F8"
INK = "#1F2328"
MUTED = "#656D76"
LINE = "#D8DCE0"
ACCENT = "#2B5C8A"
RED = "#B03A2E"
AMBER = "#A86A0F"
GREEN = "#2F7A52"

_COLORS = {
    "PAPER": PAPER,
    "INK": INK,
    "MUTED": MUTED,
    "LINE": LINE,
    "ACCENT": ACCENT,
    "RED": RED,
    "AMBER": AMBER,
    "GREEN": GREEN,
}


def apply_theme() -> None:
    """Small CSS layer on top of .streamlit/config.toml. No cards, no gradients."""
    st.markdown(
        f"""
        <style>
        div.block-container {{ padding-top: 2.5rem; max-width: 1200px; }}
        h1 {{ font-size: 1.8rem; font-weight: 600; padding-bottom: 0; }}
        h2, h3 {{ font-weight: 600; }}
        section[data-testid="stSidebar"] {{ border-right: 1px solid {LINE}; }}
        .stButton > button, .stDownloadButton > button {{
            border-radius: 4px;
            box-shadow: none;
            font-weight: 500;
        }}
        div[data-testid="stMetricLabel"] {{ color: {MUTED}; }}
        div[data-testid="stMetricValue"] {{ font-size: 1.6rem; font-weight: 600; }}
        div[data-testid="stExpander"] {{ border: 1px solid {LINE}; border-radius: 4px; }}
        </style>
        """,
        unsafe_allow_html=True,
    )


# Schematic world coordinates (x, y in 0..1 normalized space) for up to 10 WAN PoPs
NODE_COORDS = [
    (0.14, 0.42),  # US-West
    (0.24, 0.40),  # US-Central
    (0.32, 0.43),  # US-East
    (0.47, 0.31),  # Europe-West
    (0.55, 0.34),  # Europe-Central
    (0.62, 0.50),  # Middle-East
    (0.71, 0.56),  # South-Asia
    (0.84, 0.40),  # Asia-East
    (0.80, 0.66),  # APAC-South
    (0.33, 0.72),  # LatAm
]


def _embed_html(html: str, height: int) -> None:
    """Embed a self-contained HTML page. st.iframe on new Streamlit, components.html on older ones."""
    if hasattr(st, "iframe"):
        st.iframe(html, height=height)
    else:
        components.html(html, height=height)


def _clean_records(df: pd.DataFrame) -> list:
    """Convert DataFrame rows into JSON-safe dicts (NaN -> None)."""
    rows = []
    for row in df.to_dict(orient="records"):
        clean = {}
        for k, v in row.items():
            clean[k] = None if pd.isna(v) else v
        rows.append(clean)
    return rows


def _fill(template: str, payload_json: str) -> str:
    out = template
    for key, value in _COLORS.items():
        out = out.replace(f"%%{key}%%", value)
    return out.replace("%%PAYLOAD%%", payload_json)


# ---------------------------------------------------------------------------
# Topology map
# ---------------------------------------------------------------------------
_MAP_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8" />
<style>
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 0; background: %%PAPER%%; color: %%INK%%;
    font: 14px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  }
  .bar { display: flex; align-items: center; gap: 12px; padding: 2px 0 10px; }
  button {
    font: inherit; background: %%PAPER%%; color: %%INK%%;
    border: 1px solid %%LINE%%; border-radius: 4px; padding: 5px 12px; cursor: pointer;
  }
  button:hover { background: #F3F4F6; }
  button:focus-visible, input:focus-visible { outline: 2px solid %%ACCENT%%; outline-offset: 2px; }
  .scrub { flex: 1; min-width: 120px; accent-color: %%ACCENT%%; cursor: pointer; }
  .time { color: %%MUTED%%; min-width: 104px; text-align: right; font-variant-numeric: tabular-nums; }
  .phase { display: inline-flex; align-items: center; gap: 6px; min-width: 88px; }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: %%GREEN%%; }
  canvas {
    width: 100%; height: 340px; display: block; cursor: pointer;
    border-top: 1px solid %%LINE%%; border-bottom: 1px solid %%LINE%%;
  }
  .note { color: %%MUTED%%; padding: 8px 0; min-height: 38px; }
  .stats { display: grid; grid-template-columns: 1fr 1fr 1fr 1.6fr; gap: 16px; padding-top: 2px; }
  .label { color: %%MUTED%%; font-size: 12px; }
  .val { font-size: 15px; font-weight: 600; font-variant-numeric: tabular-nums; }
  .val.small { font-size: 13px; font-weight: 500; }
</style>
</head>
<body>
  <div class="bar">
    <button id="playBtn">Pause</button>
    <button id="speedBtn">Speed 1x</button>
    <input class="scrub" id="timeSlider" type="range" min="0" max="0" value="0" step="1" aria-label="Time" />
    <div class="time" id="timeReadout">0 s</div>
    <div class="phase"><span class="dot" id="phaseDot"></span><span id="phaseText">Baseline</span></div>
  </div>
  <canvas id="mapCanvas"></canvas>
  <div class="note" id="selNote">Select a node or the central server to see its state.</div>
  <div class="stats">
    <div><div class="label">Goodput</div><div class="val" id="statTput">-</div></div>
    <div><div class="label">RTT / jitter</div><div class="val" id="statRtt">-</div></div>
    <div><div class="label">Retx / dup ACK / ICMP</div><div class="val" id="statEvents">-</div></div>
    <div><div class="label">Diagnosis</div><div class="val small" id="statDiag">-</div></div>
  </div>

<script>
(function () {
  const data = %%PAYLOAD%%;
  const rows = data.rows || [];
  const nodes = data.nodes || [];
  if (!rows.length || !nodes.length) return;

  const C = { ink: "%%INK%%", muted: "%%MUTED%%", line: "%%LINE%%", accent: "%%ACCENT%%",
              red: "%%RED%%", amber: "%%AMBER%%", green: "%%GREEN%%", link: "#B9BFC7" };
  const FONT = '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif';
  const CH = 340;

  const canvas = document.getElementById("mapCanvas");
  const ctx = canvas.getContext("2d");
  const playBtn = document.getElementById("playBtn");
  const speedBtn = document.getElementById("speedBtn");
  const slider = document.getElementById("timeSlider");
  const timeReadout = document.getElementById("timeReadout");
  const phaseDot = document.getElementById("phaseDot");
  const phaseText = document.getElementById("phaseText");
  const selNote = document.getElementById("selNote");

  slider.max = String(rows.length - 1);
  let idx = 0;
  let playing = true;
  let speedMult = 1;
  let lastBucketTick = performance.now();
  let lastSpawn = performance.now();
  let selected = null;  // "server" or node index
  const packets = [];
  const flashes = [];

  // Fit the schematic coordinates to the canvas so the map always fills the space.
  const SERVER_RAW = { x: 0.50, y: 0.56 };
  const raw = nodes.map(n => ({ x: n.x, y: n.y })).concat([SERVER_RAW]);
  const xs = raw.map(p => p.x), ys = raw.map(p => p.y);
  const minX = Math.min(...xs), maxX = Math.max(...xs);
  const minY = Math.min(...ys), maxY = Math.max(...ys);
  const fit = (p) => ({
    x: 0.10 + 0.80 * (p.x - minX) / ((maxX - minX) || 1),
    y: 0.20 + 0.60 * (p.y - minY) / ((maxY - minY) || 1),
  });
  nodes.forEach(n => { const f = fit(n); n.px = f.x; n.py = f.y; });
  const serverPos = fit(SERVER_RAW);

  function box(x, y, w, h, r) {
    ctx.beginPath();
    if (ctx.roundRect) ctx.roundRect(x, y, w, h, r); else ctx.rect(x, y, w, h);
  }

  function getPhase(row) {
    if (row.phase) return String(row.phase).toLowerCase();
    if (data.fault_start !== null && data.fault_end !== null) {
      if (row.time < data.fault_start) return "baseline";
      if (row.time < data.fault_end) return "failure";
      return "recovery";
    }
    return (row.retransmissions > 0 || row.icmp_errors > 0 || row.throughput_kbps === 0) ? "failure" : "baseline";
  }

  function phaseColor(ph) {
    return ph === "failure" ? C.red : (ph === "recovery" ? C.amber : C.green);
  }

  function isNodeImpaired(i, row) {
    if (getPhase(row) !== "failure") return false;
    if (data.affected_nodes !== null && data.affected_nodes !== undefined) return i < data.affected_nodes;
    return (row.retransmissions > 0 || row.icmp_errors > 0 || row.throughput_kbps === 0 ||
            (row.rtt_ms !== null && row.rtt_ms > 70));
  }

  function cap(s) { return s.charAt(0).toUpperCase() + s.slice(1); }

  function updateNote() {
    const r = rows[idx];
    const ph = getPhase(r);
    if (selected === "server") {
      selNote.textContent = "Central server (172.217.14.206). Configured state: " + cap(data.server_action) +
        ". Phase: " + cap(ph) + ". Goodput: " + (r.throughput_kbps ?? 0).toFixed(1) + " kbps.";
    } else if (typeof selected === "number" && nodes[selected]) {
      const n = nodes[selected];
      selNote.textContent = n.name + " (PoP " + (n.id + 1) + " of " + nodes.length + "). " +
        (isNodeImpaired(selected, r) ? "Degraded: routes purged or link congested." : "Healthy.");
    }
  }

  function updatePanel() {
    const r = rows[idx];
    slider.value = String(idx);
    timeReadout.textContent = r.time + " / " + rows[rows.length - 1].time + " s";
    const ph = getPhase(r);
    phaseText.textContent = cap(ph);
    phaseDot.style.background = phaseColor(ph);
    document.getElementById("statTput").textContent = (r.throughput_kbps ?? 0).toFixed(1) + " kbps";
    const rtt = r.rtt_ms !== null ? r.rtt_ms.toFixed(1) : "n/a";
    const jit = r.jitter_ms !== null ? r.jitter_ms.toFixed(1) : "n/a";
    document.getElementById("statRtt").textContent = rtt + " / " + jit + " ms";
    document.getElementById("statEvents").textContent = r.retransmissions + " / " + r.dup_acks + " / " + r.icmp_errors;
    document.getElementById("statDiag").textContent = r.diagnosis || "-";
    updateNote();
  }

  playBtn.addEventListener("click", () => {
    playing = !playing;
    playBtn.textContent = playing ? "Pause" : "Play";
  });
  speedBtn.addEventListener("click", () => {
    speedMult = speedMult === 1 ? 2 : (speedMult === 2 ? 0.5 : 1);
    speedBtn.textContent = "Speed " + speedMult + "x";
  });
  slider.addEventListener("input", (e) => { idx = Number(e.target.value); updatePanel(); });

  canvas.addEventListener("click", (e) => {
    const rect = canvas.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    if (Math.abs(mx - serverPos.x * rect.width) < 66 && Math.abs(my - serverPos.y * CH) < 26) {
      selected = "server"; updateNote(); return;
    }
    for (const n of nodes) {
      if (Math.hypot(mx - n.px * rect.width, my - n.py * CH) < 20) {
        selected = n.id; updateNote(); return;
      }
    }
  });

  function spawnPackets(r) {
    const hasLoss = r.retransmissions > 0 || r.icmp_errors > 0 || r.throughput_kbps === 0;
    const highDelay = r.rtt_ms !== null && r.rtt_ms > 70;
    const step = highDelay ? 0.016 : 0.028;
    for (let k = 0; k < Math.min(2, nodes.length); k++) {
      const n = nodes[Math.floor(Math.random() * nodes.length)];
      const impaired = isNodeImpaired(n.id, r);
      const willDrop = impaired && (r.throughput_kbps === 0 || (hasLoss && Math.random() < 0.60));
      packets.push({
        sx: n.px, sy: n.py, tx: serverPos.x, ty: serverPos.y, prog: 0, v: step,
        color: willDrop ? C.red : (highDelay && impaired ? C.amber : C.accent),
        dropMid: willDrop, sendIcmp: willDrop && r.icmp_errors > 0,
      });
      if (!willDrop && r.throughput_kbps > 0 && Math.random() < 0.65) {
        packets.push({
          sx: serverPos.x, sy: serverPos.y, tx: n.px, ty: n.py, prog: 0, v: step,
          color: r.dup_acks > 0 && Math.random() < 0.35 ? C.amber : C.green,
          dropMid: false, sendIcmp: false,
        });
      }
    }
  }

  function frame(now) {
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    if (canvas.width !== Math.round(rect.width * dpr)) {
      canvas.width = Math.round(rect.width * dpr);
      canvas.height = Math.round(CH * dpr);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const W = rect.width;
    const H = CH;

    if (playing && now - lastBucketTick >= 1000 / speedMult) {
      idx = (idx + 1) % rows.length;
      lastBucketTick = now;
      updatePanel();
    }
    const r = rows[idx];
    if (playing && now - lastSpawn >= 260 / speedMult) {
      spawnPackets(r);
      lastSpawn = now;
    }

    ctx.fillStyle = "%%PAPER%%";
    ctx.fillRect(0, 0, W, H);
    const ph = getPhase(r);

    // Backbone ring between neighbouring PoPs
    if (nodes.length > 2) {
      ctx.lineWidth = 1;
      ctx.strokeStyle = C.line;
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i], b = nodes[(i + 1) % nodes.length];
        ctx.beginPath();
        ctx.moveTo(a.px * W, a.py * H);
        ctx.lineTo(b.px * W, b.py * H);
        ctx.stroke();
      }
    }

    // Uplinks to the central server
    for (const n of nodes) {
      const impaired = isNodeImpaired(n.id, r);
      const sel = selected === n.id;
      ctx.lineWidth = sel ? 2.5 : 1.5;
      if (impaired && (r.throughput_kbps === 0 || r.icmp_errors > 0 || r.retransmissions > 0)) ctx.strokeStyle = C.red;
      else if (impaired && r.rtt_ms !== null && r.rtt_ms > 70) ctx.strokeStyle = C.amber;
      else ctx.strokeStyle = C.link;
      ctx.beginPath();
      ctx.moveTo(n.px * W, n.py * H);
      ctx.lineTo(serverPos.x * W, serverPos.y * H);
      ctx.stroke();
    }

    // Packets
    for (let i = packets.length - 1; i >= 0; i--) {
      const p = packets[i];
      p.prog += p.v * speedMult;
      const px = (p.sx + (p.tx - p.sx) * p.prog) * W;
      const py = (p.sy + (p.ty - p.sy) * p.prog) * H;
      if (p.dropMid && p.prog >= 0.52) {
        flashes.push({ x: px, y: py, life: 18 });
        if (p.sendIcmp) {
          packets.push({ sx: px / W, sy: py / H, tx: p.sx, ty: p.sy, prog: 0, v: 0.025,
                         color: C.red, dropMid: false, sendIcmp: false });
        }
        packets.splice(i, 1);
        continue;
      }
      if (p.prog >= 1.0) { packets.splice(i, 1); continue; }
      ctx.fillStyle = p.color;
      ctx.beginPath();
      ctx.arc(px, py, 4, 0, Math.PI * 2);
      ctx.fill();
    }

    // Drop markers
    ctx.strokeStyle = C.red;
    ctx.lineWidth = 2;
    for (let i = flashes.length - 1; i >= 0; i--) {
      const f = flashes[i];
      ctx.beginPath();
      ctx.moveTo(f.x - 6, f.y - 6); ctx.lineTo(f.x + 6, f.y + 6);
      ctx.moveTo(f.x + 6, f.y - 6); ctx.lineTo(f.x - 6, f.y + 6);
      ctx.stroke();
      if (--f.life <= 0) flashes.splice(i, 1);
    }

    // Central server
    const sx = serverPos.x * W, sy = serverPos.y * H;
    let srvCol = C.accent, srvText = "Healthy";
    if (ph === "failure" && (data.server_action === "offline" || r.throughput_kbps === 0)) { srvCol = C.red; srvText = "Offline"; }
    else if (ph === "failure" && data.server_action === "overload") { srvCol = C.amber; srvText = "Overloaded"; }
    else if (ph === "failure" && data.server_action === "throttle") { srvCol = C.amber; srvText = "Throttled"; }
    else if (ph === "failure") { srvCol = C.red; srvText = "WAN degraded"; }
    else if (ph === "recovery") { srvCol = C.amber; srvText = "Recovering"; }

    ctx.fillStyle = "%%PAPER%%";
    ctx.strokeStyle = selected === "server" ? C.ink : srvCol;
    ctx.lineWidth = selected === "server" ? 2.5 : 1.5;
    box(sx - 64, sy - 22, 128, 44, 4);
    ctx.fill();
    ctx.stroke();
    ctx.textAlign = "center";
    ctx.fillStyle = C.ink;
    ctx.font = "600 13px " + FONT;
    ctx.fillText("Central server", sx, sy - 3);
    ctx.fillStyle = srvCol;
    ctx.font = "12px " + FONT;
    ctx.fillText(srvText, sx, sy + 14);

    // PoP nodes
    for (const n of nodes) {
      const nx = n.px * W, ny = n.py * H;
      const col = isNodeImpaired(n.id, r) ? C.red : C.accent;
      ctx.fillStyle = "%%PAPER%%";
      ctx.strokeStyle = selected === n.id ? C.ink : col;
      ctx.lineWidth = selected === n.id ? 2.5 : 1.5;
      ctx.beginPath();
      ctx.arc(nx, ny, 12, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = col;
      ctx.font = "600 11px " + FONT;
      ctx.fillText(String(n.id + 1), nx, ny + 4);
      ctx.fillStyle = C.ink;
      ctx.font = "12px " + FONT;
      ctx.fillText(n.name.split(" ")[0], nx, ny - 19);
    }

    requestAnimationFrame(frame);
  }

  updatePanel();
  requestAnimationFrame(frame);
})();
</script>
</body>
</html>
"""


def render_wan_map_simulator(
    bucket_df: pd.DataFrame,
    timeline: Optional[dict],
    num_nodes: int = 6,
    server_action: str = "healthy",
    affected_nodes: Optional[int] = None,
) -> None:
    """Interactive N-node WAN schematic map + central server packet-flow simulator."""
    records = _clean_records(bucket_df)
    f_start = timeline.get("fault_start") if timeline else None
    f_end = timeline.get("fault_end") if timeline else None
    eff_nodes = max(3, min(10, int(timeline.get("num_nodes", num_nodes) if timeline else num_nodes)))
    eff_srv = str(timeline.get("server_action", server_action) if timeline else server_action)

    nodes = []
    for i in range(eff_nodes):
        nx, ny = NODE_COORDS[i]
        nodes.append({"id": i, "name": WAN_NODE_NAMES[i], "x": nx, "y": ny})

    payload_json = json.dumps(
        {
            "rows": records,
            "fault_start": f_start,
            "fault_end": f_end,
            "nodes": nodes,
            "server_action": eff_srv,
            "affected_nodes": affected_nodes,
        }
    )
    _embed_html(_fill(_MAP_TEMPLATE, payload_json), height=510)


# ---------------------------------------------------------------------------
# Telemetry charts
# ---------------------------------------------------------------------------
_CHARTS_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8" />
<style>
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 0; background: %%PAPER%%; color: %%INK%%;
    font: 14px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  }
  .hover { min-height: 28px; padding: 2px 0 8px; color: %%MUTED%%; font-variant-numeric: tabular-nums; }
  .hover.active { color: %%INK%%; }
  canvas { width: 100%; height: 610px; display: block; cursor: crosshair; }
</style>
</head>
<body>
  <div class="hover" id="hoverText">Hover over a chart to read exact values for that second.</div>
  <canvas id="chartsCanvas"></canvas>

<script>
(function () {
  const data = %%PAYLOAD%%;
  const rows = data.rows || [];
  if (!rows.length) return;

  const C = { ink: "%%INK%%", muted: "%%MUTED%%", line: "%%LINE%%", accent: "%%ACCENT%%",
              red: "%%RED%%", amber: "%%AMBER%%", green: "%%GREEN%%", grid: "#ECEEF0", band: "#F1F2F4" };
  const FONT = '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif';
  const IDLE = "Hover over a chart to read exact values for that second.";
  const PAD_L = 56, PAD_R = 12, CH = 610;

  const canvas = document.getElementById("chartsCanvas");
  const ctx = canvas.getContext("2d");
  const hoverText = document.getElementById("hoverText");
  let hoverIdx = null;

  const minT = rows[0].time;
  const lastT = rows[rows.length - 1].time;
  const maxT = lastT === minT ? minT + 1 : lastT;

  function niceMax(arr, fallback, floor) {
    const vals = arr.filter(v => v !== null && v !== undefined && !Number.isNaN(v));
    let m = vals.length ? Math.max(...vals) : fallback;
    if (m <= 0) m = fallback;
    const mag = Math.pow(10, Math.floor(Math.log10(m)));
    let out = 10 * mag;
    for (const s of [1, 2, 5, 10]) { if (s * mag >= m) { out = s * mag; break; } }
    return Math.max(out, floor || 0);
  }

  const maxTput = niceMax(rows.map(r => r.throughput_kbps), 100);
  const maxRtt = niceMax(rows.flatMap(r => [r.rtt_ms, r.jitter_ms]), 50);
  const maxEv = niceMax(rows.flatMap(r => [r.retransmissions, r.dup_acks, r.icmp_errors]), 5, 5);

  function panel(pY, pH, W, o) {
    const padT = 30, padB = 26;
    const plotW = W - PAD_L - PAD_R;
    const plotH = pH - padT - padB;
    const top = pY + padT;
    const xOf = (t) => PAD_L + ((t - minT) / (maxT - minT)) * plotW;
    const yOf = (v) => top + plotH - (v / o.max) * plotH;

    // Fault window band
    if (data.fault_start !== null && data.fault_end !== null) {
      const x1 = Math.max(PAD_L, xOf(data.fault_start));
      const x2 = Math.min(PAD_L + plotW, xOf(data.fault_end));
      if (x2 > x1) {
        ctx.fillStyle = C.band;
        ctx.fillRect(x1, top, x2 - x1, plotH);
        if (o.labelBand) {
          ctx.fillStyle = C.muted;
          ctx.font = "11px " + FONT;
          ctx.textAlign = "left";
          ctx.fillText("Fault window", x1 + 6, top + 14);
        }
      }
    }

    // Horizontal grid and y labels
    ctx.font = "11px " + FONT;
    ctx.textAlign = "right";
    for (let i = 0; i <= 5; i++) {
      const val = (o.max * i) / 5;
      const y = yOf(val);
      ctx.strokeStyle = i === 0 ? C.line : C.grid;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(PAD_L, y);
      ctx.lineTo(PAD_L + plotW, y);
      ctx.stroke();
      ctx.fillStyle = C.muted;
      ctx.fillText(Number.isInteger(val) ? String(val) : val.toFixed(1), PAD_L - 8, y + 4);
    }

    // X labels
    ctx.textAlign = "center";
    const step = Math.max(1, Math.ceil(rows.length / 10));
    for (let i = 0; i < rows.length; i += step) {
      ctx.fillText(rows[i].time + " s", xOf(rows[i].time), top + plotH + 17);
    }

    // Title, unit and legend
    ctx.textAlign = "left";
    ctx.fillStyle = C.ink;
    ctx.font = "600 13px " + FONT;
    ctx.fillText(o.title, PAD_L, pY + 16);
    const tw = ctx.measureText(o.title + " ").width;
    ctx.fillStyle = C.muted;
    ctx.font = "12px " + FONT;
    ctx.fillText("(" + o.unit + ")", PAD_L + tw, pY + 16);

    let lx = PAD_L + plotW;
    ctx.font = "12px " + FONT;
    for (let i = o.legend.length - 1; i >= 0; i--) {
      const lab = o.legend[i][0], col = o.legend[i][1];
      lx -= ctx.measureText(lab).width;
      ctx.fillStyle = C.muted;
      ctx.fillText(lab, lx, pY + 16);
      lx -= 14;
      ctx.fillStyle = col;
      ctx.fillRect(lx, pY + 8, 8, 8);
      lx -= 14;
    }

    o.draw(xOf, yOf, plotW, plotH, top);

    if (hoverIdx !== null && rows[hoverIdx]) {
      const hx = xOf(rows[hoverIdx].time);
      ctx.strokeStyle = "#9AA0A6";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(hx, top);
      ctx.lineTo(hx, top + plotH);
      ctx.stroke();
    }
  }

  function line(field, color, xOf, yOf) {
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.beginPath();
    let started = false;
    for (const r of rows) {
      const v = r[field];
      if (v === null || v === undefined || Number.isNaN(v)) { started = false; continue; }
      const x = xOf(r.time), y = yOf(v);
      if (!started) { ctx.moveTo(x, y); started = true; } else ctx.lineTo(x, y);
    }
    ctx.stroke();
    if (hoverIdx !== null) {
      const v = rows[hoverIdx][field];
      if (v !== null && v !== undefined && !Number.isNaN(v)) {
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.arc(xOf(rows[hoverIdx].time), yOf(v), 4, 0, Math.PI * 2);
        ctx.fill();
      }
    }
  }

  function render() {
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    if (canvas.width !== Math.round(rect.width * dpr)) {
      canvas.width = Math.round(rect.width * dpr);
      canvas.height = Math.round(CH * dpr);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const W = rect.width;
    ctx.clearRect(0, 0, W, CH);

    panel(0, 198, W, {
      title: "Goodput", unit: "kbps", max: maxTput, legend: [], labelBand: true,
      draw: (xOf, yOf) => line("throughput_kbps", C.accent, xOf, yOf),
    });

    panel(205, 198, W, {
      title: "Latency", unit: "ms", max: maxRtt,
      legend: [["RTT", C.amber], ["Jitter", C.green]],
      draw: (xOf, yOf) => { line("rtt_ms", C.amber, xOf, yOf); line("jitter_ms", C.green, xOf, yOf); },
    });

    panel(410, 198, W, {
      title: "Loss and control signals", unit: "events per bucket", max: maxEv,
      legend: [["Retx", C.red], ["Dup ACK", C.amber], ["ICMP", C.accent]],
      draw: (xOf, yOf, plotW, plotH, top) => {
        const slotW = Math.max(6, Math.min(24, plotW / Math.max(rows.length, 4)));
        const bw = Math.max(2, slotW / 3.4);
        const base = top + plotH;
        for (const r of rows) {
          const cx = xOf(r.time);
          const bars = [[r.retransmissions || 0, C.red, -bw], [r.dup_acks || 0, C.amber, 0], [r.icmp_errors || 0, C.accent, bw]];
          for (const [val, col, dx] of bars) {
            if (val <= 0) continue;
            const y = yOf(val);
            ctx.fillStyle = col;
            ctx.fillRect(cx + dx - bw / 2, y, bw, base - y);
          }
        }
      },
    });
  }

  canvas.addEventListener("mousemove", (e) => {
    const rect = canvas.getBoundingClientRect();
    const plotW = rect.width - PAD_L - PAD_R;
    const ratio = Math.min(1, Math.max(0, (e.clientX - rect.left - PAD_L) / plotW));
    const targetT = minT + ratio * (maxT - minT);
    let best = 0, bestDist = Infinity;
    for (let i = 0; i < rows.length; i++) {
      const d = Math.abs(rows[i].time - targetT);
      if (d < bestDist) { bestDist = d; best = i; }
    }
    hoverIdx = best;
    const r = rows[best];
    const f1 = (v) => (v === null || v === undefined ? "n/a" : v.toFixed(1));
    hoverText.className = "hover active";
    hoverText.textContent =
      "t = " + r.time + " s    Goodput " + f1(r.throughput_kbps ?? 0) + " kbps    RTT " + f1(r.rtt_ms) +
      " ms    Jitter " + f1(r.jitter_ms) + " ms    Retx " + r.retransmissions +
      "    Dup ACK " + r.dup_acks + "    ICMP " + r.icmp_errors + (r.diagnosis ? "    " + r.diagnosis : "");
    render();
  });

  canvas.addEventListener("mouseleave", () => {
    hoverIdx = null;
    hoverText.className = "hover";
    hoverText.textContent = IDLE;
    render();
  });

  window.addEventListener("resize", render);
  render();
})();
</script>
</body>
</html>
"""


def render_interactive_charts(bucket_df: pd.DataFrame, timeline: Optional[dict]) -> None:
    """Three aligned canvas charts with a hover crosshair."""
    records = _clean_records(bucket_df)
    f_start = timeline.get("fault_start") if timeline else None
    f_end = timeline.get("fault_end") if timeline else None
    payload_json = json.dumps({"rows": records, "fault_start": f_start, "fault_end": f_end})
    _embed_html(_fill(_CHARTS_TEMPLATE, payload_json), height=655)
