# Changelog

All notable changes are listed here. Format loosely follows [Keep a Changelog](https://keepachangelog.com/); versions follow [SemVer](https://semver.org/).

## [Unreleased]

### Changed
- **Threat Intelligence is now ONE dashboard.** The separate Overview, Findings and Providers sub-tabs are gone: lookup controls and status, headline numbers, charts, the check box, every finding, the software and services involved, and the provider settings are sections of a single scrolling page (jump buttons at the top go to each section).
- **Much more detail per indicator.** Select a finding to see a verdict badge (Malicious / Suspicious / Needs review / Clean / Unknown), why that verdict, one row per provider (result, severity, engine counts or score, owner/country, last checked, host asked), the software and services on this PC that contacted it (protocol, port, bytes each way, first/last seen), and a copyable report. The software table lists which indicators were flagged for each program or service, and clicking one selects them. Findings can be filtered by type and searched.
- **Frutiger Aero redesign.** Aquatic blue-green palettes (light "sky/aqua" and dark "deep ocean"), glossy buttons, glass-highlighted panels, a sidebar (Live Packets, Network Dashboard, Threat Intelligence, Reports / Exports, Settings, About) and a top bar with live-monitoring status, interface, packet filter, theme switcher and settings. Colours are checked against WCAG AA contrast by a test.
- The Network Dashboard starts with eight statistic cards: total packets, incoming and outgoing traffic, upload and download speed (with a trend arrow once there is 20 s of real history), active applications, unique remote IPs and threat-intel alerts.
- Window opens at 1280x780 (minimum 900x560).

## [0.2.1] - 2026-11-05

Bug-fix and hardening release. No new features.

### Fixed
- **Jagged ("pixelated") rounded corners.** Rounded panels and buttons are now built from straight edges plus pre-rendered anti-aliased corner images instead of polygons, which Tk draws without smoothing. Corners now blend through about 14 shades instead of 3.
- **Lag and glitches when resizing, maximising or restoring the window.** Resizing no longer rebuilds every shape (the pieces just move), chart redraws are merged into one shortly after resizing stops, charts on tabs you are not looking at are not redrawn at all, and hidden tabs are removed from layout. Measured on the Linux test machine (virtual display, 60 resize steps): 46-50 ms per step before, 11-13 ms after; chart redraws about 360 before, 0-11 after; hidden-tab chart redraws 0.
- **Panels staying light after switching to the dark theme until the window was resized.** Every widget is now told to repaint when the theme changes. Checked on screen pixels: after one switch, 1.6-4.2% of pixels are light on every tab (text and accents), including tabs never shown before.
- Program hashing skipped Windows-style paths on Linux in demo mode (introduced and fixed during this release).

### Hardened
- Files the program reads (settings, keys, lookup cache, provider definitions, provider answers) are size-capped and protected against absurdly nested JSON; bad files are set aside instead of crashing.
- On Linux the settings folder is created private (0700); settings, keys, cache and exported files are private (0600).
- Saving settings and exporting CSV/pcap use random temporary file names and never follow a pre-planted link; a failed export leaves no temporary file.
- Opening a pcap file refuses more than 256 MB of packet data.
- Network lookups require TLS 1.2 or newer on every Python version, and an API key is removed from any error text however a URL library echoes it.
- Lookup results waiting for the window are bounded; only full file paths reported by the operating system are hashed; "Open source page" opens only https:// links.
- An unexpected error in the window now shows one short message (at most once a minute per kind) and the program keeps updating, instead of failing silently. Nothing is written or sent.

### Changed
- Hidden tabs no longer take part in layout.

## [0.2.0] - 2026-11-04

### Changed
- **Threat Intel is no longer tied to one vendor.** A provider is now a validated JSON definition (hosts, headers, indicator types, how to read the answer). VirusTotal, AbuseIPDB and GreyNoise Community are built in; you can add your own (including self-hosted tools with a private CA) from the Providers tab. See `docs/THREAT_INTEL_PROVIDERS.md`.
- **New Threat Intel dashboard**: Overview (KPI cards, severity pie, checks-per-hour graph, most serious indicators, recent detections, software involved), Findings (every indicator with each source's verdict) and Providers (configure sources; shows which host receives data).
- Each provider has its own queue, rate limit, daily cap, back-off and key; an indicator's severity is the worst among the sources that answered. The Dashboard's Threat intel column shows it as `severity (flagging/answering)`.
- Settings: `vt_*` options became `ti_*` plus per-provider settings (old settings are carried over). API keys are stored per provider in `keys.json` (replaces `vt_key.json`; save keys again). The lookup cache layout changed (an old `intel_cache.json` is ignored).

### Added
- Custom provider editor with validation ("will be sent to: <host>"), *Copy definition (JSON)*, optional `ca_file`, POST providers, `score`/`classification`/`engine_counts` answer modes.
- Tests that run the real fetch code against a local HTTPS server (certificate verification, headers, POST, redirect refusal, size cap).

### Fixed
- POST provider definitions no longer require `{value}` in the URL; typos in `${...}` tokens are reported instead of silently ignored.

## [0.1.0] - 2026-11-01

First public pre-release. Treat it as beta: the Windows capture paths have not been exercised on real Windows hardware by the author.

### Added
- Wireshark-style packet list, decoded details and hex view; display filters; pcap save/open; CSV export.
- Decoders for Ethernet/VLAN, IPv4, IPv6, ARP, TCP, UDP, ICMP/ICMPv6, IGMP, DNS/mDNS (queries and A/AAAA answers).
- Capture backends: Windows raw socket (no driver), optional Npcap, Linux `AF_PACKET`.
- Process attribution from OS connection tables (Windows) or `/proc` (Linux), with Windows service names (`tasklist /svc`) and systemd unit names.
- Dashboard: per-software and per-service activity, From/To with DNS names, throughput graph, pie and bar charts.
- Threat Intel tab: optional, off-by-default VirusTotal lookups (own API key, rate limits, local cache, DPAPI-encrypted key on Windows).
- Rounded light and true-black dark themes; keyboard-accessible controls.
- Packages: single-file Windows `.exe` and Debian/Ubuntu `.deb`, built by GitHub Actions.
