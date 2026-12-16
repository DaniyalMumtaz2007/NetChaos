# Antigravity Instructions — NetChaos Project

## 1. Project Overview & Goal
You are helping build **NetChaos**, a Computer Networks (EE-347) group project built on a tight 1-week sprint. The project is an automated network traffic generator, fault-injection/chaos simulator, PCAP telemetry analyzer, and interactive Streamlit dashboard paired with a case study on the **January 2023 Microsoft global WAN routing outage** (where an accidental IGP command triggered link-state purges, BGP route withdrawals, control-plane vs. data-plane breakdown, and packet loss).

Your job is to:
1. Understand the project layout and module responsibilities.
2. Audit existing code against the requirements and fix/refactor anything that falls short or breaks integration.
3. Write clean, readable, human-style code and a natural, non-"AI-slop" Streamlit UI.

---

## 2. Repository Structure & Where Things Live
Keep code clean and flat at the root so imports work reliably during demos:

- `app.py` — Streamlit dashboard, user controls, metric charts, simulation runner, and the 2023 Microsoft WAN outage case study tab/section.
- `traffic_generator.py` — Generates baseline client-server TCP/UDP traffic and injects chaos modes (packet drops for purged routes, latency/jitter for buffer/queuing delay, and ICMP Destination Unreachable packets), saving captures to `captures/`.
- `packet_analyzer.py` — Reads `.pcap` files (`scapy` / `pyshark`) and computes time-bucketed metrics (`time`, `throughput_kbps`, `retransmissions`, `rtt_ms`, `icmp_errors`) into a `pandas.DataFrame`.
- `requirements.txt` — Python dependencies (`scapy`, `pyshark`, `pandas`, `matplotlib`, `streamlit`).
- `README.md` — Setup instructions, run commands, and project summary.
- `captures/` — Generated `.pcap` files and optional sample captures (`sample_baseline.pcap`).
- `wireshark_notes/` — Wireshark observation notes and packet capture screenshots used to verify real wire behavior.
- `docs/` — Case study notes, report drafts, and presentation material.

---

## 3. Requirement Audit & Fix Rules (Do This First)
Before adding new features, inspect the existing codebase and check it against these core requirements:

1. **End-to-End Pipeline:** `traffic_generator.py` produces a valid `.pcap` file -> `packet_analyzer.py` parses it into a `pandas.DataFrame` -> `app.py` renders metrics and charts cleanly without crashing on empty/short captures.
2. **Real Chaos Modes:** Actually supports baseline traffic vs. disruption modes (packet drop / blackhole, added latency/jitter, ICMP unreachable) rather than faking numbers with hardcoded arrays.
3. **Meaningful Transport & Network Telemetry:** Tracks throughput over time, TCP retransmissions/duplicate ACKs, RTT/latency behavior, and ICMP errors.
4. **Resilient Fallbacks & Demo Readiness:** Handles missing files, permission/capture hiccups, or zero-packet edge cases gracefully so a live demo never blows up on stage.
5. **Case Study Connection:** Clearly ties the simulated packet degradation (dropped paths, delays, retransmissions) back to the 2023 Microsoft WAN routing collapse without overclaiming that a local script is a full hyperscale BGP/IGP backbone.

If any existing file misses a requirement, has mismatched function signatures/column names, or contains stub/broken logic, **fix it directly** and note what was changed and why.

---

## 4. Code Style: Human Variable Names & Natural Comments

### Variable & Function Names
- Use plain, direct, developer-style names that describe what the thing actually holds or does.
- Good: `pcap_path`, `drop_rate`, `delay_ms`, `retrans_count`, `rtt_samples`, `bucket_df`, `run_sim`, `load_capture`.
- Avoid overly robotic, corporate, or over-engineered names like `telemetryOrchestrationEngine`, `faultInjectionMatrixPayload`, or `enterpriseNetworkDiagnosticProcessor`.

### Comments — What Human Comments Look Like
Write brief, practical comments like a real student/engineer leaving notes for teammates or future self—explaining *why* something is done, edge cases, or gotchas, not narrating obvious syntax.

- **Good human comments:**
  - `# 1s buckets keep noisy per-packet spikes readable on the chart`
  - `# fallback to empty df so streamlit doesn't crash on a 0-packet capture`
  - `# rough rtt from syn -> syn-ack delta; good enough for lab comparison`
  - `# TODO: tighten drop window if local loopback runs too fast`
- **Bad "AI" comments to avoid:**
  - `# Initialize the main application entry point and configure layout parameters`
  - `# Iterate through each packet in the capture file and extract relevant telemetry metrics`
  - `# This function handles the graceful degradation of network traffic during simulated outages`
  - Over-formatted section banners (`# ==================== MODULE INITIALIZATION ====================`) everywhere.

Keep docstrings short and plain (1–2 sentences max) only on key functions.

---

## 5. GUI & Design Direction (Natural, Non-"AI" Look)

Avoid generic "AI dashboard" tropes: no neon gradients, glassmorphism blur cards, pulsing status dots, sci-fi/cyberpunk themes, giant hero banners, or walls of emojis in every heading.

### Recommended Visual Style
- **Style:** Clean **engineering lab / technical workbench** aesthetic—crisp, understated, utilitarian, and easy to read on a projector during a live demo.
- **Layout:** Simple top header with title + one-line description, a clean left sidebar for simulation controls (`mode`, `duration`, `drop_rate`, `delay_ms`, and a primary `Run Simulation` button), and a main area split cleanly between **Live / Run Metrics & Charts** and a **2023 Microsoft WAN Case Study & Wireshark Notes** section/tab.
- **Charts:** Standard, legible line/bar charts with clear axis labels, units (`kbps`, `ms`, `count`, `s`), and restrained colors—no cluttered multi-color rainbow palettes.

### Recommended Color Palette (Light Lab Theme)
- **Background (Canvas):** `#F7F8FA` (soft cool off-white, easier on eyes than pure `#FFFFFF`)
- **Surface / Cards:** `#FFFFFF` with a subtle `1px solid #DCE1E7` border (flat, minimal shadow)
- **Primary Text:** `#18202A` (deep slate/charcoal)
- **Secondary / Muted Text:** `#5A6577` (cool gray for captions, axis labels, helper notes)
- **Primary Accent (Normal / Action):** `#1D5B96` (calm technical steel-blue for buttons and healthy baseline lines)
- **Alert / Outage Accent:** `#B83A2D` (muted brick-red for outage windows, drops, and retransmission spikes)
- **Warning / Delay Accent:** `#B57614` (warm amber for latency/jitter or ICMP warnings)