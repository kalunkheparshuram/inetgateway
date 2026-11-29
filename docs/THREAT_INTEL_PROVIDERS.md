# Adding your own threat-intel provider

A provider is a small JSON file. In the app: *Threat Intelligence > Providers and settings > Add provider...* shows a template, **Validate** checks it and tells you which host will receive data, **Save** stores it as `providers/<id>.json` in the settings folder (`%APPDATA%\InetGateway\` on Windows, `~/.config/InetGateway/` on Linux). You can also drop the file there yourself. Files that fail validation are ignored and listed in the Providers tab.
After saving: select the provider, save its API key if it needs one, tick *Use this provider*, and make sure the master switch is on.

## Fields

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | 2-32 characters: lowercase letters, digits, `-`, `_`. Must not equal a built-in id (`virustotal`, `abuseipdb`, `greynoise`). Saving the same id again replaces (edits) the provider. |
| `name` | yes | Display name, up to 40 characters. |
| `description` | no | Up to 200 characters, shown in the form. |
| `types` + `url` | one of these two forms | `types`: list from `ip`, `domain`, `file`. `url`: one URL template used for all of them. |
| `urls` | (alternative) | `{"ip": "https://...", "domain": "https://...", "file": "https://..."}` when each type has its own endpoint. |
| `method` | no | `GET` (default) or `POST`. |
| `body` | POST only | JSON text containing `{value}`; it must be valid JSON once `{value}` is replaced. For a POST the URL itself does not need `{value}`. |
| `headers` | no | Up to 10 request headers. Values may contain `{key}`. A header that uses `{key}` is left out when no key is saved (for optional keys). |
| `key_required` | no (default `true`) | If `true`, some header or the URL query must use `{key}`, and the provider cannot be enabled without a saved key. |
| `rate` | no | `{"rpm": 1-60, "daily": 1-100000}`. Defaults 4 and 500. Users can change them per provider in the app. |
| `ttl_hours` | no | Cache lifetime: a number, or `{"ip": 24, "domain": 24, "file": 168}`. |
| `not_found` | no | HTTP status codes (400-499) meaning "no data about this indicator". Default `[404]`. |
| `ref_url` / `ref_urls` | no | A web page for an indicator (`https://.../{value}`), used by *Open source page*. |
| `ca_file` | no | Path to a CA bundle, for a server whose certificate is signed by your own CA. |
| `parse` | yes | How to read the answer. See below. |

**Placeholders.** `{value}` is the indicator (always percent-encoded in URLs, JSON-escaped in the body). `{key}` is the API key (headers, or the URL *query string* only; never the path or the body). Nothing else in braces is allowed.

**Rules enforced** (violations are reported in plain language): URLs must be `https://` with a fixed host (no `{...}` in the host, no `user:pass@`), no spaces or control characters, header names must be plain tokens and cannot be `Host`, `Content-Length`, `Transfer-Encoding`, `Connection` or `Upgrade`, and the definition must be under 20 KB.

## `parse`: reading the answer

Answers must be JSON. Fields are addressed with simple paths: `data.score`, `items[0].name`, `response.Attribute`. Nothing is ever evaluated as code.

Common optional entries in every mode:

| Entry | Meaning |
|---|---|
| `owner` | A path, or a list of up to 6 paths (first non-empty text wins). Shown as "owner / name". |
| `country` | A path to a short country code. |
| `detail` | Text with `${path}` tokens, shown as the verdict, for example `"risk ${risk.score}, ${risk.reports} reports"`. Every `${...}` must hold a path. |
| `extras` | Up to 5 `"label": "path"` pairs shown in the details. |

### Mode `score`

A number (or the length of a list) compared with thresholds.

```json
"parse": {"mode": "score", "score": "risk.score", "high_min": 80, "low_min": 40, "review_min": 1}
```
`score` is a path to a number; or use `"count_of": "response.Attribute"` to count the items of a list instead (exactly one of the two). Severity: at or above `high_min` is **High**, then `low_min` **Low**, then `review_min` **Review**, otherwise **None**. Thresholds must descend; `low_min` and `review_min` are optional.

### Mode `classification`

A word mapped to a severity.

```json
"parse": {"mode": "classification", "value": "verdict",
          "map": {"malicious": "High", "suspicious": "Review", "clean": "None"}}
```
Matching ignores case; a word not in the map becomes **Unknown**. Severities are `High`, `Low`, `Review`, `None`, `Unknown`.

### Mode `engine_counts`

For multi-engine services (VirusTotal style).

```json
"parse": {"mode": "engine_counts",
          "malicious": "stats.malicious", "suspicious": "stats.suspicious",
          "harmless": "stats.harmless", "undetected": "stats.undetected",
          "high_min": 3, "low_min": 1}
```
`malicious` is required; the others are optional counts. `high_min` malicious engines or more is **High**, `low_min` or more is **Low**, any `suspicious` is **Review**, otherwise **None**.

## Examples

Always confirm the endpoint, header names and field names against the provider's own documentation, and check your plan's limits.

**The built-in definitions** are the best working references: select a built-in provider and click *Copy definition (JSON)*.

**Generic score API with a Bearer token**

```json
{
  "id": "acme-tip",
  "name": "ACME TIP",
  "types": ["ip", "domain"],
  "url": "https://tip.acme.example/api/v1/lookup?indicator={value}",
  "headers": {"Authorization": "Bearer {key}", "Accept": "application/json"},
  "rate": {"rpm": 10, "daily": 2000},
  "ref_url": "https://tip.acme.example/ui/{value}",
  "parse": {"mode": "score", "score": "risk.score", "high_min": 80, "low_min": 40, "review_min": 1,
            "detail": "risk ${risk.score}, ${risk.reports} reports", "owner": ["asn.name"], "country": "geo.country"}
}
```

**AlienVault OTX (IPv4 only; pulse count as a score)**: shape to verify against OTX's documentation:

```json
{
  "id": "otx-ipv4",
  "name": "AlienVault OTX (IPv4)",
  "types": ["ip"],
  "url": "https://otx.alienvault.com/api/v1/indicators/IPv4/{value}/general",
  "headers": {"X-OTX-API-KEY": "{key}"},
  "parse": {"mode": "score", "score": "pulse_info.count", "high_min": 10, "low_min": 3, "review_min": 1,
            "detail": "${pulse_info.count} community pulses"}
}
```
Pulse counts are community references, not verdicts; choose thresholds you are comfortable with. IPv6 uses a different endpoint, so it is not covered by this single definition.

**Self-hosted MISP-style search (POST, count the matches, private CA)**: shape to verify against your server's documentation:

```json
{
  "id": "my-misp",
  "name": "My MISP",
  "types": ["ip", "domain"],
  "method": "POST",
  "url": "https://misp.internal.example:8443/attributes/restSearch",
  "body": "{\"returnFormat\": \"json\", \"value\": \"{value}\"}",
  "headers": {"Authorization": "{key}", "Accept": "application/json"},
  "ca_file": "/etc/ssl/my-ca.pem",
  "parse": {"mode": "score", "count_of": "response.Attribute", "high_min": 3, "low_min": 1}
}
```

## Troubleshooting a definition

- **"... must start with https://"**: plain HTTP is never allowed. Put the service behind TLS, and use `ca_file` if its certificate comes from a private CA.
- **"only {value} and {key} placeholders are allowed"**: remove other `{...}`; in a JSON `body`, braces that belong to the JSON are fine, only `{value}`/`{key}`-style placeholders are interpreted (and `{key}` is not allowed in the body).
- **"key_required is true but no header or URL uses {key}"**: add `"Authorization": "Bearer {key}"` (or whatever the service wants), or set `"key_required": false`.
- **The provider shows "Lookup failed: The score field is missing in the answer"**: the path does not match the real answer; look at the service's documentation or example response.
- **"API key rejected"**: the service answered 401/403. Save a new key.
- **Nothing happens**: check the master switch, *Use this provider*, that the provider handles the indicator's type, and that the key is saved.
