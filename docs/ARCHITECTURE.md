# ExpertXSS — Architecture & Internals

This document explains how ExpertXSS works under the hood: the scan pipeline, the detection
heuristics, the severity model, and the DOM scan. It's aimed at contributors and curious users.

---

## High-level pipeline

```
Inputs (payloads, UA pool, session/proxy)
        │
        ▼
┌───────────────────┐
│ Target discovery  │  single URL  OR  crawler (URLs + forms)
└─────────┬─────────┘
          ▼
┌───────────────────┐  inject one unique marker per parameter
│ Phase 1: reflect  │  → record which params reflect, in what style/context
│  (+ DOM scan)     │  → DOM-sink scan on fetched pages
└─────────┬─────────┘
          ▼
┌───────────────────┐  only reflecting params (unless --full)
│ Phase 2: payloads │  send  marker + payload + marker
│                   │  → check whether breakout chars survived UNescaped
│                   │  → assign severity + confidence
└─────────┬─────────┘
          ▼
┌───────────────────┐
│ Reporter          │  dedupe → sort by severity → JSON/CSV/MD/HTML/CLI
└───────────────────┘
```

---

## Key components

| Component | Responsibility |
|-----------|----------------|
| `SessionManager` | One `requests.Session` with thread-safe per-request UA rotation, rate limiting (lock-guarded), retries with backoff, proxy/cookies/headers. |
| `Crawler` | BFS crawl with depth/page caps, `robots.txt` support, scope control, form discovery, and per-page DOM scanning. |
| `Scanner` | The two-phase engine: `discover()` (Phase 1), `test_payload()` (Phase 2), and `header_injection()`. |
| `Finding` | A dataclass capturing one result (severity, confidence, context, reflection style, evidence, security headers, note). |
| `Reporter` | De-duplication, severity sorting, and the JSON/CSV/Markdown/HTML/CLI renderers. |

---

## Phase 1 — Reflection discovery

For each target, ExpertXSS injects a **unique random marker** (e.g. `XSSX_a1b2c3d4`) into **each
parameter individually**, leaving the others at their baseline values. It then asks two questions:

1. **Did the marker come back?** `reflection_style()` searches the response for the marker in four
   forms and reports the first match:

   | Style | Meaning |
   |-------|---------|
   | `raw` | The marker appears verbatim — special characters are likely *not* filtered here. |
   | `html` | The marker appears HTML-escaped. |
   | `url` | The marker appears percent-encoded. |
   | `double-url` | The marker appears double percent-encoded. |

2. **Where did it land?** `detect_context()` looks at the characters preceding the reflection point
   to classify the context as `JS` (inside a `<script>`), `Attr` (inside an attribute value), or
   `HTML` (element body).

Parameters that reflect are recorded on the target (`reflecting_params`) and drive Phase 2.

> 🐞 **Why per-parameter, and why strip the query?** GET requests build the query string from the
> injected `params` dict. If the original query were left on the URL, `requests` would *append*
> duplicates (`?q=test&q=MARKER`) and many servers read the first value — so the marker would never
> reflect. ExpertXSS strips the existing query on GET so the injected parameters are authoritative.

---

## Phase 2 — Targeted payload testing

Only **reflecting** parameters are tested (use `--full` to test all). Each payload is wrapped:

```
sent value = MARKER + payload + MARKER
```

After the request, ExpertXSS evaluates the response with `classify_payload()`:

- If the **entire wrapped string** (`MARKER + payload + MARKER`) appears **verbatim**, the payload's
  characters were **not** neutralised. If any breakout character (`< > " ' \``) is present in an
  injectable context (`HTML`/`Attr`/`JS`), the finding is **High / Firm**.
- If the wrapped payload appears verbatim but without meaningful breakout potential → **Medium / Firm**.
- If only the bare marker comes back (payload altered/filtered) but raw → **Low / Tentative**.
- If the marker only appears encoded → **Info / Tentative**.

Wrapping with the marker on both sides makes the reflection easy to locate precisely and avoids
false hits from unrelated page text.

### `--stop-on-first`

When set, once a parameter yields a High/Medium finding, remaining payloads for that
`(url, param)` pair are skipped — useful to prove existence quickly without enumerating everything.

---

## Severity & confidence model

| Severity | Trigger |
|----------|---------|
| **High** | Wrapped payload verbatim **and** breakout chars survive in HTML/Attr/JS context. |
| **Medium** | Wrapped payload verbatim with limited breakout potential, or a **raw header** reflection. |
| **Low** | Marker raw but payload modified/filtered, or a **DOM-sink** candidate. |
| **Info** | Marker only reflected after encoding (HTML/URL). |

| Confidence | Meaning |
|------------|---------|
| **Firm** | The exact wrapped payload (or the reflecting input) was located in the response. |
| **Tentative** | Heuristic match that needs manual confirmation. |

All findings are heuristic — **manual verification is required** before reporting.

---

## DOM-sink scan

`dom_scan()` parses each fetched page and inspects inline `<script>` blocks for a **source → sink**
flow:

- **Sources** (attacker-influenced): `location.hash`, `location.search`, `location.href`,
  `document.URL`, `document.referrer`, `document.cookie`, `window.name`, `localStorage`,
  `URLSearchParams`, …
- **Sinks** (dangerous): `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`,
  `setTimeout`, `setInterval`, `Function`, `.src=`, jQuery `.html()/.append()`, `location.assign/replace`, …

When a single script block contains both, ExpertXSS emits a **Low** finding naming the matched
source(s) and sink(s). This is a *lead to investigate*, not proof — confirm the data flow manually
(ideally in a browser/devtools).

During a crawl the crawler performs the DOM scan once per page; in single-target mode the scanner
performs it on the first response. This avoids duplicate work and extra requests.

---

## Networking details

- **UA rotation** is applied per request via the request headers (not by mutating shared session
  state), making it safe under concurrency.
- **Rate limiting** (`--rate`) is guarded by a lock so the global pace is honored across threads.
- **Retries** use linear backoff (`backoff * attempt`).
- **Payload/UA lists** are fetched with conditional GETs (ETag/Last-Modified) and cached locally;
  offline runs fall back to local files, then to a built-in payload set.

---

## Extending ExpertXSS

Good places to plug in new capabilities:

- **New reflection styles / encoders** → `reflection_style()` and `encode_payload()`.
- **Smarter context detection** → `detect_context()`.
- **New finding types** → add a `location` value and emit `Finding`s from a new method on `Scanner`.
- **New report formats** → add a `to_*()` method on `Reporter` and a flag in `build_parser()`.
- **New sources/sinks** → extend `DOM_SOURCES` / `DOM_SINKS`.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for setup and PR guidelines.
