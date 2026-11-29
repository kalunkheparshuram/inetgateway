# Threat intelligence

An optional, **off-by-default** feature (the *Threat Intelligence* screen) that checks the public addresses, domain names and programs your computer uses against reputation sources **you choose**, and shows what it finds next to the software involved.
InetGateway is not tied to any one vendor: **VirusTotal, AbuseIPDB and GreyNoise Community are built in, and you can add your own tool** (a threat-intel platform, an internal service, a vendor not listed) with a small JSON definition: see [THREAT_INTEL_PROVIDERS.md](THREAT_INTEL_PROVIDERS.md).

It is a detection aid, not an EDR: it only reports. It never blocks, kills, quarantines or changes anything.

## One dashboard, top to bottom

The *Threat Intelligence* screen is a single page that scrolls; the buttons at its top (Overview, Findings, Software, Providers) jump to a section.

**Lookup controls.** The first card says whether lookups are on (*Lookups ON* / *Lookups OFF - nothing is sent*), repeats what is and is never sent, and holds the master switch and the three automatic-check options. Lookups are optional and entirely under your control.

**Overview**
- *Cards*: indicators checked, malicious (High), suspicious / review (Low and Review), clean, unknown, and software flagged.
- *Indicators by severity* (pie): the worst answer among your sources decides an indicator's severity.
- *Checks per hour* (line graph, last 24 h): checked vs flagged.
- *Most serious indicators* (bar chart): severity and how many sources flagged it out of how many answered.

**Findings** lists every checked indicator with each source's verdict. Filter by type (IP, domain, file hash), search by indicator or software, or show detections only. You can also check an IP, domain or MD5/SHA-1/SHA-256 by hand. Selecting a finding fills the detail panel:
- a badge with the verdict: **Malicious** (High), **Suspicious** (Low), **Needs review** (Review), **Clean** (None) or **Unknown**, and a plain-language explanation of what that verdict means;
- *What each source said*: one row per provider with its result, severity, engine counts (malicious / suspicious / harmless / undetected) or score, owner and country, when it was checked and which host was asked;
- *Software / services that contacted it*: from this PC's own traffic: the program or service, protocol and port, bytes each way, first and last seen (for a domain, via the addresses its DNS answers named);
- *Seen as*: the software or service the indicator was first seen with, and the caution that detections are evidence, not proof;
- **Copy report** puts the text on the clipboard; **Open source page** opens the selected source's own page (https only).

**Software and services** shows, per program or service, how many of its indicators were flagged, the worst severity and *which* indicators; click a row to select them in Findings. *Recent detections* lists the newest flagged indicators; click one to open it.

**Providers and settings** is where you configure the sources: a table of every provider (types it handles, enabled, key saved, status, requests used today, **the exact host that receives data**), and a form for the selected provider (API key, enable, requests per minute, daily limit). *Add provider...* creates your own; *Copy definition (JSON)* copies a built-in's definition so you can adapt it.

## Turning it on

1. In *Providers and settings* (bottom of the page), select a provider. Paste its API key and **Save key** (GreyNoise Community works without one, with lower limits).
2. Tick **Use this provider** for each source you want. Adjust requests/minute and the daily limit to your plan.
3. Tick **Turn on threat-intel lookups** (the master switch). Nothing is sent before this.
4. Optionally tick the automatic sources: new public remote IPs, domains learned from DNS answers, program files (SHA-256). Each is off by default. Without them, only the indicators you type are checked.

## Built-in providers

| Provider | Handles | Key | Default limits (adjust to your plan) | What the severity means |
|---|---|---|---|---|
| **VirusTotal** (`www.virustotal.com`) | IP, domain, file hash | required | 4/min, 500/day (VirusTotal's documented free tier; free use is non-commercial) | High: 3+ engines say malicious. Low: 1-2. Review: only "suspicious" |
| **AbuseIPDB** (`api.abuseipdb.com`) | IP | required | 10/min, 500/day | Confidence score (0-100): High 75+, Low 25-74, Review 1-24, None 0 |
| **GreyNoise Community** (`api.greynoise.io`) | IP | optional | 4/min, 10/day without a key | malicious = High; suspicious/unknown (internet-wide scanner) = Review; benign = None; not observed = no data |

The thresholds are defaults, not facts about the world. To use different ones, copy the definition, change `high_min`/`low_min`, give it a new id and add it as your own provider. Check each service's current terms, plans and limits.

## What is sent, and what is not

| Sent (HTTPS, only to a provider you enabled, with that provider's key) | Never sent |
|---|---|
| Public IP addresses seen in your traffic | File contents or file paths |
| Public domain names from DNS answers | Packet contents |
| SHA-256 of program files | Private/loopback/link-local/multicast addresses |
| | Process names, your hostname, other settings, other providers' keys |

An indicator goes only to providers that handle its type (for example AbuseIPDB never receives a domain or a hash). Program hashes are computed locally; the file is read and hashed, never uploaded. Files over 512 MB and network-share paths are skipped.
Each provider's own privacy terms apply to what it receives, and it may associate lookups with your account.

## Limits and politeness (per provider)

- Each provider has its own queue, its own rate limit and its own daily counter (which survives restarts), so a slow source never delays another.
- On HTTP 429 the provider waits 60 seconds and retries up to twice, then gives up on that item. If a provider rejects its key (401/403) it is switched off until you save a new key. Other providers carry on.
- Answers are cached locally (default 24 hours for IPs and domains, 7 days for files; a custom provider can set `ttl_hours`). Repeat sightings cost no requests.
- At most 200 automatic lookups wait per provider; manual checks jump the queue.

## Reading results

| Severity | Meaning |
|---|---|
| **High** | The source's strongest rating |
| **Low** | A weaker positive (for example 1-2 engines, or a middling score) that could be a false positive |
| **Review** | A hint worth a look (for example only "suspicious"), not a verdict |
| **None** | The source analysed it and found nothing |
| Unknown / no data | The source has never seen it (HTTP 404 means *no verdict*, not "clean"), or the lookup failed |

An indicator's severity is the **worst** among the sources that answered. Detections are evidence, not proof: intelligence sources disagree and false positives happen. No detections does not mean safe. An unfamiliar address or file is not malicious by itself.
The Dashboard's *Threat intel* column shows `severity (sources flagging/answering)` for the remote IP of each activity row, for example `High (2/3)`.

## Your keys and your data

Keys are stored per provider in `keys.json` in the settings folder, never in `config.json`, never shown, logged or exported. On Windows they are encrypted with DPAPI for your Windows user (other users and other machines cannot decrypt them; malware running as you can). On Linux they are only base64 with `0600` permissions, which is **not encryption**; the Providers tab says so. *Remove key* deletes one; removing a required key switches that provider off.
Your own providers live in `providers/<id>.json` in the same folder. The answer cache is `intel_cache.json` (*Clear results* empties it).

## Security notes

- Requests go only to the host written in the provider's definition, over HTTPS with normal certificate checks (a custom CA bundle can be named with `ca_file` for a server with a private certificate authority). Redirects are never followed, so a key can only ever reach the host the definition names.
- Definitions are validated before use: https only, fixed host (no placeholders or `user@`), the indicator is inserted only as a percent-encoded value, header names/values are checked against header injection, response fields are read by simple path lookups (no code is ever evaluated), answers are capped at 1 MB and sanitised before display. Invalid files are ignored and listed on the Providers tab.
- A custom definition decides where your indicators and key go: only add definitions you understand, and read the "will be sent to" line the editor shows when you validate.
- Your system proxy settings apply (standard Python behaviour).
- `--demo` mode uses canned answers shaped like the built-in providers and never touches the network, your keys or your providers folder.
