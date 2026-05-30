<div align="center">

<img src="assets/banner.png" alt="ExpertXSS — Enhanced XSS &amp; Reflection Scanner" width="100%">

# 🛡️ ExpertXSS — Enhanced XSS & Reflection Scanner

[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](#requirements)
[![Version](https://img.shields.io/badge/Version-4.0-orange.svg)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Maintained](https://img.shields.io/badge/Maintained-yes-green.svg)](#)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](#)

**A fast, context-aware Cross-Site Scripting (XSS) & reflection scanner for _authorized_ security testing.**

</div>

ExpertXSS uses a **two-phase** approach — rapid per-parameter **reflection discovery** followed by **targeted, context-aware payload testing** — then scores every finding by **severity** and **confidence**. It can **crawl** a target, **fuzz forms and parameters**, test **header-based reflections**, scan for **DOM-XSS sinks**, and produce **JSON / CSV / Markdown / HTML** reports.

> ⚠️ **Legal & Ethical Use**
> ExpertXSS is for **authorized testing only**. Use it solely on systems you **own** or have **explicit, written permission** to test. Unauthorized scanning may be illegal. See the [Disclaimer](#-disclaimer).

---

## 📑 Table of Contents

- [What's New in v4.0](#-whats-new-in-v40)
- [Features](#-features)
- [How It Works](#-how-it-works)
- [Requirements](#-requirements)
- [Installation](#-installation)
- [Usage](#-usage)
  - [Quick Start](#quick-start)
  - [Interactive Wizard](#interactive-wizard)
  - [Command-Line Arguments](#command-line-arguments)
  - [Examples](#examples)
- [Severity & Confidence](#-severity--confidence)
- [Output Formats](#-output-formats)
- [Documentation](#-documentation)
- [Demo](#-demo)
- [Roadmap](#-roadmap)
- [Contributing](#-contributing)
- [Security Policy](#-security-policy)
- [Disclaimer](#-disclaimer)
- [License](#-license)

---

## ✨ What's New in v4.0

| Area | Improvement |
|------|-------------|
| 🧙 **Wizard** | Interactive, guided configuration (`--wizard`, or just run with no URL on a terminal). |
| 🎯 **Confirmed XSS** | Verifies the payload's breakout characters (`< > " ' \``) survive **unescaped** before flagging. |
| 🏷️ **Scoring** | Every finding gets a **severity** (High/Medium/Low/Info) and **confidence** (Firm/Tentative). |
| 🔁 **Real two-phase** | Phase 2 only tests parameters that actually reflected in phase 1 (`--full` to override). |
| 🧬 **DOM scan** | Flags `source → sink` flows inside `<script>` blocks (`location.hash → innerHTML`, etc.). |
| 📄 **Reports** | New Markdown report + a richer self-contained HTML report (badges, summary cards, live filter). |
| 🎨 **UX** | Colored severity-sorted summary table, `-v` / `-q` / `--debug`, `--no-color`. |
| 🧯 **Resilience** | Graceful `Ctrl-C` saves partial results; thread-safe User-Agent rotation. |

Full details in the [Changelog](CHANGELOG.md).

---

## 🚀 Features

- **Interactive wizard** — guided prompts with sensible defaults; great for first runs.
- **Two-phase engine** — per-parameter reflection discovery → targeted, context-aware payload tests.
- **Confirmed-XSS heuristics** — distinguishes a *raw, exploitable* reflection from a *safely-escaped* one.
- **Severity & confidence scoring** — triage findings instantly.
- **Crawler** — discovers URLs & forms; respects `robots.txt` by default (`--ignore-robots` to override).
- **Form & parameter fuzzing** — submits forms, preserves hidden fields, injects values.
- **Header injection trials** — `Referer`, `X-Forwarded-For`, `X-Api-Version`, and more.
- **DOM-XSS sink scan** — heuristic source→sink detection in inline scripts.
- **Context detection** — infers **HTML / Attribute / JavaScript** contexts at the reflection point.
- **Reflection styles** — detects `raw`, `html`, `url`, and `double-url` encodings.
- **Security headers audit** — CSP, X-Content-Type-Options, Referrer-Policy, X-Frame-Options, and more.
- **Dynamic payloads** — pulls a fresh [PayloadBox XSS list](https://github.com/payloadbox/xss-payload-list) with ETag/Last-Modified caching; ships a built-in fallback set.
- **User-Agent rotation** — thread-safe rotation across a large UA pool.
- **Robust networking** — proxy/SOCKS, retries with backoff, rate limiting, concurrency, custom headers/cookies.
- **Multiple reports** — JSON, CSV, Markdown, and self-contained HTML.
- **Quality-of-life** — verbosity levels, `--no-color`, partial-result saving on interrupt.
- **Cross-platform** — color output via `colorama`; no POSIX-only calls.

---

## ⚙️ How It Works

```
            ┌──────────────┐
  Seed URL  │  Discovery   │  crawl (URLs + forms) OR parse the single target
 ──────────▶│  (targets)   │
            └──────┬───────┘
                   │ targets (query / body / form params)
                   ▼
        ┌────────────────────────┐   one unique marker per parameter
        │  Phase 1 — Reflection  │   → which params echo input back? in what context?
        │  discovery (+ DOM scan)│   → records reflecting params & reflection style
        └───────────┬────────────┘
                    │ reflecting params only (unless --full)
                    ▼
        ┌────────────────────────┐   wraps payloads as  marker + payload + marker
        │  Phase 2 — Targeted     │   → did breakout chars survive UNescaped?
        │  payload testing        │   → assign severity + confidence
        └───────────┬────────────┘
                    ▼
        JSON · CSV · Markdown · HTML · colored CLI summary
```

A finding is **High** only when the wrapped payload is found **verbatim** in the response (its `< > " '` characters were *not* neutralised) in an injectable context. A response that HTML-encodes the payload is downgraded to **Low/Info**, dramatically cutting false positives. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full model.

---

## 📦 Requirements

- **Python 3.8+** (tested through 3.14)
- Packages: `requests`, `beautifulsoup4`, `colorama`, `tqdm`, `lxml`, `html5lib`
- Optional: `requests[socks]` for SOCKS proxy support

```bash
pip install -r requirements.txt
# or, manually:
pip install requests beautifulsoup4 colorama tqdm lxml html5lib
# optional (SOCKS proxies):
pip install 'requests[socks]'
```

---

## 🔧 Installation

```bash
# 1. Clone
git clone https://github.com/Masriyan/ExpertXSS.git
cd ExpertXSS

# 2. (Optional) virtual environment
python -m venv venv
source venv/bin/activate          # Linux/macOS
# venv\Scripts\activate           # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Verify
python ExpertXSS.py --version
python ExpertXSS.py -h
```

---

## 🧪 Usage

### Quick Start

```bash
# Interactive wizard (recommended for a first run)
python ExpertXSS.py --wizard

# Single target (GET)
python ExpertXSS.py -u "https://example.com/search?q=test" --html report.html

# Crawl and fuzz a whole site
python ExpertXSS.py --crawl -u https://example.com --max-pages 200 --max-depth 2 --concurrency 10 --html report.html

# Authenticated POST with custom headers, cookies, and a proxy
python ExpertXSS.py -u https://example.com/login -m POST \
  --data "user=demo&pass=demo" \
  --header "X-Client: audit" --cookie "sid=abc123" \
  --proxy http://127.0.0.1:8080 --test-headers \
  --max-payloads 150 --html report.html
```

### Interactive Wizard

Run `python ExpertXSS.py --wizard` (or just run with no `-u` on a terminal) and answer the prompts — press **Enter** to accept the `[default]` shown in brackets:

```
  ── Interactive Wizard ──────────────────────────────────
  ? Target URL (e.g. https://site.tld/search?q=1): https://example.com/search?q=1
  ? Crawl the site to discover URLs & forms? (y/N): n
  ? HTTP method (get/post) [get]:
  ? Test header-based reflection (Referer/XFF/…)? (y/N): n
  ? Encode payloads (none/url/base64/double-url/html) [none]:
  ? Max payloads per param (blank = all): 50
  ? Save reports? (Y/n): y
  ? Report base name [expertxss_report]: acme_scan
```

It then runs the scan and writes the reports you chose.

### Command-Line Arguments

| Flag / Option        | Description                                                                 | Default |
|----------------------|-----------------------------------------------------------------------------|---------|
| `-u`, `--url`        | Target URL (seed for crawl or single target).                               | —       |
| `--wizard`           | Launch the interactive configuration wizard.                                | off     |
| `-m`, `--method`     | HTTP method for direct mode: `GET` or `POST`.                               | `GET`   |
| `-p`, `--param`      | Param name for single-target mode if the URL has none.                      | `q`     |
| `--data`             | POST body template, e.g. `a=b&c=d`.                                         | —       |
| `--crawl`            | Enable the crawler to discover URLs & forms.                                | off     |
| `--max-pages`        | Maximum pages to crawl.                                                      | `150`   |
| `--max-depth`        | Maximum crawl depth.                                                         | `2`     |
| `--allow-external`   | Follow external domains (default: same host only).                          | off     |
| `--ignore-robots`    | Ignore `robots.txt` (default: respect it).                                  | off     |
| `--timeout`          | HTTP timeout (seconds).                                                      | `12`    |
| `--rate`             | Requests-per-second cap (`0` = unlimited).                                  | `0`     |
| `--retries`          | Retry attempts on network errors.                                           | `2`     |
| `--backoff`          | Backoff factor between retries.                                             | `0.7`   |
| `--proxy`            | Proxy URL, e.g. `http://127.0.0.1:8080` or `socks5h://127.0.0.1:9050`.       | —       |
| `--proxy-list`       | File with proxies (one per line); a random one is chosen.                   | —       |
| `--header`           | Custom header `Name: value` (repeatable).                                   | —       |
| `--cookie`           | Cookie string, e.g. `sid=abc123; theme=dark`.                              | —       |
| `--encode`           | Encode injected values: `url`, `base64`, `double-url`, `html`.              | —       |
| `--delay`            | Delay between requests (seconds).                                           | `0.0`   |
| `--concurrency`      | Concurrent workers.                                                         | `6`     |
| `--max-payloads`     | Limit payloads per parameter (speeds up scans).                            | all     |
| `--test-headers`     | Try header-based reflection (`Referer`, `X-Forwarded-For`, …).             | off     |
| `--full`             | Test every parameter even if it didn't reflect in phase 1.                  | off     |
| `--stop-on-first`    | Stop testing a parameter after its first High/Medium hit.                   | off     |
| `--marker-prefix`    | Prefix for the random reflection marker token.                              | `XSSX_` |
| `--no-dom-scan`      | Disable the DOM-sink heuristic scan.                                        | off     |
| `--no-waf-check`     | Skip the lightweight WAF check.                                            | off     |
| `--payload-file`     | Custom payload file path (one payload per line).                            | —       |
| `--log`              | Plain-text log file path.                                                   | —       |
| `--output`           | Save findings to JSON (`{meta, summary, findings}`).                        | —       |
| `--csv`              | Save findings to CSV.                                                       | —       |
| `--md`               | Save a Markdown report.                                                     | —       |
| `--html`             | Save a self-contained HTML report.                                          | —       |
| `-v`, `--verbose`    | Verbose output (`-vv` for more).                                            | off     |
| `-q`, `--quiet`      | Only show errors and the final summary.                                     | off     |
| `--debug`            | Debug-level output.                                                         | off     |
| `--no-color`         | Disable colored output.                                                     | off     |
| `-V`, `--version`    | Print version and exit.                                                     | —       |

> 📖 A deeper, scenario-driven reference lives in [docs/USAGE.md](docs/USAGE.md), and a recipe cookbook in [docs/EXAMPLES.md](docs/EXAMPLES.md).

### Examples

```bash
# Force-test every param, stop on the first strong hit, write every report
python ExpertXSS.py -u "https://example.com/p?id=1" --full --stop-on-first \
  --max-payloads 50 --output r.json --csv r.csv --md r.md --html r.html

# Stealthier: rate-limit, delay, single worker, rotate proxies
python ExpertXSS.py -u "https://example.com/?s=1" --rate 2 --delay 0.5 --concurrency 1 --proxy-list proxies.txt

# WAF bypass attempt with double-URL encoding and a custom payload file
python ExpertXSS.py -u "https://example.com/?q=1" --encode double-url --payload-file my_payloads.txt
```

---

## 🏷️ Severity & Confidence

Each payload finding is scored so you can triage fast:

| Severity   | Meaning                                                                                              |
|------------|------------------------------------------------------------------------------------------------------|
| 🔴 **High**   | Payload reflected **verbatim/unescaped** with breakout chars surviving in an HTML/Attr/JS context. |
| 🟠 **Medium** | Payload reflected verbatim but with limited breakout potential, or a raw header reflection.        |
| 🔵 **Low**    | Marker reflected raw but the payload was modified/filtered, or a DOM-sink candidate.               |
| ⚪ **Info**   | Marker reflected only after encoding (HTML/URL) — likely safely escaped.                           |

**Confidence** is **Firm** when the exact wrapped payload was located in the response, otherwise **Tentative**.

> ⚠️ All results are **heuristic**. Always **manually confirm** a finding (e.g. open the URL in a browser) before reporting it.

---

## 📤 Output Formats

| Format | Flag | Best for |
|--------|------|----------|
| **JSON** | `--output results.json` | Pipelines & automation — `{ meta, summary, findings[] }`. |
| **CSV** | `--csv results.csv` | Spreadsheets and quick diffing (severity-sorted). |
| **Markdown** | `--md report.md` | Tickets, pull requests, and chat. |
| **HTML** | `--html report.html` | Sharing — self-contained, with severity badges, summary cards & a live filter. |

> Each finding includes: severity, confidence, URL, method, location (`query`/`body`/`form`/`header`/`dom`), parameter, reflection style, inferred context, status code, an explanatory note, response security headers, and an evidence snippet.

---

## 📚 Documentation

| Doc | Contents |
|-----|----------|
| [docs/USAGE.md](docs/USAGE.md) | Full options reference with scenarios and tips. |
| [docs/EXAMPLES.md](docs/EXAMPLES.md) | Copy-paste recipe cookbook for common tasks. |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How the engine, scoring, and DOM scan work internally. |
| [docs/FAQ.md](docs/FAQ.md) | Troubleshooting and frequently asked questions. |
| [CHANGELOG.md](CHANGELOG.md) | Version history. |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute. |
| [SECURITY.md](SECURITY.md) | Security & responsible-disclosure policy. |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Community standards. |

---

## 🎬 Demo

![ExpertXSS Demo](XSS%20EXPERT.gif)

---

## 🗺️ Roadmap

- [ ] Stored/blind XSS detection via out-of-band (OOB) callbacks
- [ ] Authenticated crawling with login sequences
- [ ] Headless-browser verification for DOM findings
- [ ] SARIF output for CI/code-scanning integration
- [ ] Pluggable payload mutation / WAF-evasion profiles

Have an idea? Open an [issue](https://github.com/Masriyan/ExpertXSS/issues) or see [Contributing](#-contributing).

---

## 🤝 Contributing

Contributions are welcome! Please read **[CONTRIBUTING.md](CONTRIBUTING.md)** and our **[Code of Conduct](CODE_OF_CONDUCT.md)** first. In short:

1. Fork the repo and create a feature branch.
2. Keep changes focused; match the existing code style.
3. Test against the throwaway local server described in `CONTRIBUTING.md` (never test others' sites without permission).
4. Open a pull request describing the change and why.

---

## 🔐 Security Policy

Found a vulnerability **in ExpertXSS itself**? Please **do not** open a public issue — follow the responsible-disclosure process in **[SECURITY.md](SECURITY.md)**.

---

## ⚠️ Disclaimer

ExpertXSS is provided **for educational purposes and authorized security testing only**. You are responsible for complying with all applicable laws and for obtaining proper authorization before testing any system. The authors and contributors accept **no liability** for misuse or for any damage caused by this tool. By using ExpertXSS you agree that you are solely responsible for your actions.

---

## 📄 License

Released under the **MIT License**. See [LICENSE](LICENSE) for the full text.

---

<div align="center">

**Maintainer:** [Sudo3rs](https://github.com/Masriyan) · Made with ❤️ for the security community

_If ExpertXSS helps you, consider giving the repo a ⭐!_

</div>
