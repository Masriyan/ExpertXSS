# Changelog

All notable changes to **ExpertXSS** are documented here.
This project adheres to [Semantic Versioning](https://semver.org/) and the
[Keep a Changelog](https://keepachangelog.com/) format.

## [4.0] — 2026-05-30

A major upgrade focused on **accuracy**, **usability**, and **reporting**.

### Added
- 🧙 **Interactive wizard** (`--wizard`) — guided, defaulted prompts. Also auto-launches when no
  `-u/--url` is given on an interactive terminal.
- 🏷️ **Severity scoring** (`High` / `Medium` / `Low` / `Info`) and **confidence** (`Firm` / `Tentative`)
  on every finding, with an explanatory `note`.
- 🎯 **Confirmed-XSS heuristic** — verifies the payload's breakout characters (`< > " ' \``) survive
  **unescaped** before flagging High, sharply reducing false positives.
- 🧬 **DOM-XSS sink scan** — flags `<script>` blocks where a tainted source (`location.hash`,
  `document.referrer`, `window.name`, …) flows into a dangerous sink (`innerHTML`, `document.write`,
  `eval`, …). Toggle with `--no-dom-scan`.
- 📄 **Markdown report** (`--md`) and a **richer self-contained HTML report** with severity badges,
  summary cards, and a live client-side filter.
- 🧾 **JSON report** now includes `meta` (scan metadata) and a `summary` (severity counts) alongside
  `findings`.
- 🎚️ **Verbosity controls**: `-v`/`-vv` (verbose), `-q` (quiet — summary only), `--debug`, and `--no-color`.
- 🧰 New flags: `--full`, `--stop-on-first`, `--marker-prefix`, `--no-dom-scan`, `-V/--version`.
- 🧯 **Graceful interrupt** — `Ctrl-C` now saves partial results to the chosen report files.
- 🎨 New ASCII banner and a colored, severity-sorted CLI summary table.
- Expanded the built-in fallback payload set from 4 to 14 high-signal payloads.

### Changed
- ♻️ **Real two-phase scanning** — Phase 2 now tests **only the parameters that reflected** in
  Phase 1 (use `--full` to force-test everything). Previously every payload was sent to every
  parameter regardless of reflection.
- Phase 1 now probes **each parameter individually** so the engine knows *which* parameter reflects.
- Findings are **de-duplicated** and sorted by severity in all outputs.
- CSV columns reordered to lead with `severity`/`confidence`; `security_headers` serialized as JSON.

### Fixed
- 🐞 **Duplicate-parameter bug (critical):** GET requests appended injected params to the original
  query string (`?q=test&q=<marker>`), so the server read the original value and the marker never
  reflected — Phase 1 effectively found nothing. The request layer now strips the existing query so
  injected parameters are authoritative.
- 🐞 **`--no-waf-check` was documented but never defined** (only read via `getattr`). It is now a real flag.
- 🐞 Removed dead/incorrect code (`reflect_candidates` always referenced `targets[0]`; the unused
  `url_param_map`).
- 🐞 **Thread-unsafe User-Agent rotation** on a shared `requests.Session` is now per-request, and
  rate limiting is guarded by a lock.
- GET forms whose `action` carried query parameters no longer lose them.

### Notes
- ExpertXSS still fetches a fresh payload list and User-Agent pool with ETag/Last-Modified caching,
  falling back to local files and then to a built-in set when offline.

---

## [3.5] — 2025-08

### Added
- Two-phase strategy (reflection discovery → payload testing).
- Crawler with `robots.txt` support, form & parameter fuzzing, header-injection trials.
- Reflection-style detection (raw/html/url/double-url) and basic context inference.
- Security-headers audit.
- JSON, CSV, and HTML reports.
- Proxy/SOCKS support, retries with backoff, rate limiting, concurrency, UA rotation.

---

[4.0]: https://github.com/Masriyan/ExpertXSS/releases/tag/v4.0
[3.5]: https://github.com/Masriyan/ExpertXSS/releases/tag/v3.5
