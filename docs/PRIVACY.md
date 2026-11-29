# Privacy

## Summary

- **Offline by default.** With the optional threat-intel lookups off (the default) InetGateway starts no network connection at all: no telemetry, no update checks, no accounts, no remote fonts or scripts, no crash reporting.
- Captured packets stay **in memory** and are discarded when you clear or close. Nothing is written unless you save it.
- It never decrypts traffic, never collects credentials, cookies or message contents, and stores only the first 128 bytes of each packet by default (headers).

## What is stored on disk

| File | Where | Contents | When |
|---|---|---|---|
| `config.json` | `%APPDATA%\InetGateway\` or `~/.config/InetGateway/` | Theme, capture size limits, last interface, threat-intel on/off, per-provider enabled flag and limits | Always (settings) |
| `keys.json` | same folder | Your API keys, one per provider: DPAPI-encrypted for your Windows user; on Linux only base64 with owner-only permissions (not encryption) | Only if you save a key |
| `providers/<id>.json` | same folder | Provider definitions you added (host, headers, field paths; never keys) | Only if you add a provider |
| `intel_cache.json` | same folder | Indicators you looked up (IP/domain/file hash), each provider's answer, times, the software it was seen with, daily request counters | Only if lookups were enabled |
| `.pcap` / `.csv` files | where you choose | Packets / the packet list | Only when you click save/export |

On Linux the settings folder is created private (mode 0700) and the files in it, and any CSV/pcap you export, are readable only by you (0600). Remove everything by deleting the settings folder, or use *Threat Intelligence > Clear results* and *Remove key*.

## What the optional threat-intel feature sends

Only if you save any needed key, enable a provider **and** turn on the master switch: public IP addresses seen in your traffic, public domain names from DNS answers, and SHA-256 hashes of program files, to the host(s) of the providers you enabled, over HTTPS, with that provider's key.
An indicator goes only to providers that handle its type. The Providers section of the Threat Intelligence screen shows, for every provider, the exact host that receives data.
**Never sent:** file contents, file paths, packet contents, your private/local/multicast addresses, process names, one provider's key to another. Each provider's own terms and privacy policy apply to what you send them, and they may associate lookups with your account.
A provider you add yourself decides where data goes: the editor shows "will be sent to: <host>" when you validate it. Details and controls: [THREAT_INTEL.md](THREAT_INTEL.md), [THREAT_INTEL_PROVIDERS.md](THREAT_INTEL_PROVIDERS.md).

## Things to be aware of

- Packet bytes you view or save can contain sensitive data: unencrypted traffic is readable in the hex view and in saved `.pcap` files. Treat those files like any sensitive file.
- Running a capture tool on a network you do not own or administer may be restricted by policy or law. Use it on your own machine and networks.
- "Offline" is verified by the test suite for the decoding, filtering and storage code and by reading the source (the only web addresses in it are the built-in providers' and a documentation template's, and a test enforces that). It is not a guarantee about your OS or other software.
