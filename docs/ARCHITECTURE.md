# Architecture

One Python file (`inetgateway.py`, standard library only, GUI with Tk). It is organised in layers inside the file; tests import it directly.

```mermaid
flowchart LR
  subgraph capture [Capture thread]
    B[Backend: Windows raw socket / Npcap / Linux AF_PACKET / demo] --> P[Pipeline: decode, attribute, truncate]
  end
  P -->|bounded queue, drops counted| G[GUI thread: tick every 100 ms]
  A[Table refresher thread: OS connection tables + service names] -->|snapshot| P
  G --> S[PacketStore: bounded ring]
  G --> ST[Stats: bounded aggregates]
  G --> UI[Packets / Dashboard / Threat Intel tabs]
  UI --> IS[IntelService: one worker per enabled provider]
  PD[(Provider definitions: built-in + providers/*.json)] --> IS
  IS --> C[(intel_cache.json)]
  IS --> NET[(only the hosts the enabled providers name)]
  IS --> FV[Findings: per-provider results -> worst severity -> dashboard]
```

## Layers

| Layer | What it does |
|---|---|
| Decoders (`decode`, `_ipv4`, `_ipv6`, `_l4`, `_dns`, ...) | Pure functions over bytes. Never raise on hostile input (fuzz-tested). Strings are sanitised (`safe_text`). |
| Filters (`compile_filter`) | Small term language compiled to predicates. |
| Storage (`PacketStore`, config, pcap, CSV) | Bounded ring buffer; atomic file writes (temp file + `os.replace`); CSV formula-injection escaping. |
| Attribution (`Attributor`, `ProcessNames`) | Maps a packet to a process via a snapshot of the OS connection tables. Unknown stays blank. |
| Backends | `RawSocketBackend`, `NpcapBackend` (ctypes to `wpcap.dll`), `LinuxPacketBackend`, `DemoBackend`; all with `open()`, `run(feed, stop)`, `close()`. |
| `Stats` | Cumulative per-software, per-flow, per-protocol and per-second counters, with hard size caps. |
| Providers (`Provider`, `validate_provider`, `build_request`, `parse_provider_response`) | A vendor is data, not code: a validated JSON definition says which host, headers, indicator types and how to read the answer (`score`, `classification` or `engine_counts` modes). VirusTotal, AbuseIPDB and GreyNoise are built-in definitions; users add their own. |
| Intel service (`IntelService`, `IntelCache`, `KeyStore`) | Optional lookups: one worker per provider with its own bounded priority queue, rate limit, daily cap and back-off; a shared file-hash thread; local cache; per-provider keys; no redirects. |
| Findings (`aggregate_findings`, `intel_summary`) | Pure functions that group per-provider answers per indicator (worst severity wins) and compute the dashboard numbers. |
| Rounded widgets (`Card`, `RButton`) | Straight rectangles plus four pre-rendered anti-aliased corner images per colour set (Tk's canvas cannot anti-alias shapes). Resizing moves canvas items; it never rebuilds them. Hidden tabs are removed from layout, and chart redraws are merged and skipped while a tab is not visible. |
| GUI (`App`, `DashboardView`, `ThreatIntelView` (one scrolling page of sections inside a `ScrollPage`), `Card`, `RButton`, `TabView`, `SideArt`) | Tk/ttk with custom rounded widgets drawn on canvases. The window is a sidebar (`TabView(side=...)` navigation rail plus Reports / Exports, Settings, About) and a main area with a top bar. "Glass" is simulated, since Tk has no alpha: a lighter highlight line on `Card`s and a reflective upper half on `RButton`s. Palettes live in `THEMES` and are checked for WCAG AA contrast by a test. |

## Threads

1. **GUI thread** (Tk main loop): all widgets, `PacketStore`, `Stats`. Drains up to 300 packets per 100 ms tick, so it never blocks on capture.
2. **Capture thread**: reads from the backend, decodes, looks up the process, and enqueues. The queue is bounded (20,000); overflow is dropped and counted.
3. **Table refresher** (once per second; service names every 10 s): replaces the connection-table snapshot atomically.
4. **Intel workers** (one per provider, and one for file hashing; started only while the master switch is on): the only threads that can use the network, and only to the host their provider names.

## Data flow for a packet

backend bytes → `Pipeline.feed` (decode, `Attributor.lookup`, truncate to the snap length) → queue → GUI tick → `PacketStore` + `Stats` (+ packet list row if it matches the filter) → Dashboard refresh once per second while that tab is visible.

## Boundaries and limits

- No database; JSON/pcap/CSV only; settings in the user's config directory.
- Nothing runs elevated unless you start it elevated: there is no service, no IPC and no installer component.
- Every queue, table and cache has a hard cap (packets 50,000 by default, display rows 10,000, apps 500, flows 5,000, series 600 s, intel cache 5,000, pending lookups 200 per provider, findings kept in the view 2,000).
