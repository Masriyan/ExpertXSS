<div align="center">

<img src="assets/banner.png" alt="ExpertXSS — Enhanced XSS & Reflection Scanner" width="100%">

# 🛡️ ExpertXSS — Enhanced XSS & Reflection Scanner

[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](#requirements)
[![Version](https://img.shields.io/badge/Version-4.3-orange.svg)](https://github.com/Masriyan/ExpertXSS/blob/main/CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](#requirements)

**A context-aware XSS reflection scanner with optional PoC generation, browser verification, persistence checks, and evidence collection for authorized security testing.**

</div>

ExpertXSS uses a staged workflow to discover reflected input, test reflected parameters with payloads, and optionally build context-aware proof-of-concept artifacts. Version 4.3 adds an optional auto-exploit pipeline, stored-XSS rechecks, a local out-of-band callback listener, resumable scan state, session persistence, and periodic watch mode.

> ⚠️ **Legal & Ethical Use**
> ExpertXSS is intended for systems you own or are explicitly authorized to assess. The optional auto-exploit, callback, persistence, and data-dossier features can generate security-sensitive traffic and collect sensitive response data. Use them only within an approved scope.

---

## 📑 Table of Contents

- [What's New in v4.3](#-whats-new-in-v43)
- [Features](#-features)
- [How It Works](#-how-it-works)
- [Requirements](#-requirements)
- [Installation](#-installation)
- [Usage](#-usage)
  - [Quick Start](#quick-start)
  - [Interactive Wizard](#interactive-wizard)
  - [Command-Line Reference](#command-line-reference)
  - [Examples](#examples)
- [Understanding Results](#-understanding-results)
- [Output Files](#-output-files)
- [Operational Notes](#-operational-notes)
- [Documentation](#-documentation)
- [Demo](#-demo)
- [Roadmap](#-roadmap)
- [Contributing](#-contributing)
- [Security Policy](#-security-policy)
- [Disclaimer](#-disclaimer)
- [License](#-license)

---

## ✨ What's New in v4.3

| Area | Changes |
|------|---------|
| **Auto-exploit pipeline** | Optional context fingerprinting, context-specific payload attempts, and PoC generation through `--autoexploit` (alias: `--exploit`). |
| **PoC artifacts** | Generates reproducible PoC output, including URL-based PoCs for GET and HTML form PoCs for POST, plus curl reproduction details where applicable. |
| **Browser verification** | Optional headless Chromium verification with `--verify-browser` (requires Playwright and Chromium). |
| **Persistence checks** | `--persist-check` performs clean re-requests to check whether an injection remains stored. |
| **Auto-dump** | `--autodump` creates a read-only dossier for confirmed PoCs, including page inventory and regex-based matches. |
| **OOB listener** | `--listen` starts a local HTTP callback listener and records incoming requests. |
| **Resumable scans** | `--state-file` and `--resume` preserve scan progress and findings between runs. |
| **Session persistence** | `--session-file`, `--save-session`, and `--load-session` save or restore cookies and custom headers. |
| **Watch mode** | `--watch SECONDS` repeats scans and reports newly observed findings and PoCs. |
| **Crawler concurrency** | The crawler uses depth-batched concurrent fetching. |
| **Dependency cleanup** | `html5lib` is no longer required. |

The current script reports version **4.3**. See the [source](https://github.com/Masriyan/ExpertXSS/blob/main/ExpertXSS.py) and [changelog](CHANGELOG.md).

---

## 🚀 Features

### Discovery and scanning
- **Interactive wizard**: guided configuration with defaults.
- **Direct URL scanning**: supports GET and POST targets.
- **Concurrent crawler**: discovers same-host URLs and HTML forms, with configurable depth and page limits.
- **Robots handling**: respects `robots.txt` by default; `--ignore-robots` disables that behavior.
- **Reflection discovery**: uses a unique marker per parameter to identify reflected input.
- **Two-phase testing**: payload testing is normally limited to parameters observed reflecting during discovery; `--full` overrides this filter.
- **Form and parameter testing**: handles discovered form fields and URL/body parameters.
- **Header reflection tests**: optional tests for headers such as `Referer` and `X-Forwarded-For`.
- **DOM sink heuristic**: looks for source-to-sink patterns inside script blocks.
- **Security header audit**: records selected response headers, including CSP, X-Content-Type-Options, Referrer-Policy, X-Frame-Options, Permissions-Policy, COOP, and CORP.
- **Lightweight WAF check**: can be disabled with `--no-waf-check`.

### Analysis and PoC workflow
- **Context-aware classification**: identifies HTML, attribute, JavaScript, comment, raw-element, and unknown contexts for exploit attempts.
- **Response-anchored scoring**: evaluates what was actually reflected in the response, rather than assuming the submitted payload survived unchanged.
- **Auto-exploit mode**: optionally fingerprints a reflected parameter's context, tries a context-specific payload sequence, and creates PoC artifacts.
- **Stored-XSS recheck**: optionally re-requests a clean target to check whether the result persists.
- **Browser verification**: optionally opens generated PoCs in headless Chromium.
- **OOB callback listener**: optionally records inbound HTTP callback requests.
- **Auto-dump dossier**: optionally inventories page structure and extracts matches for built-in or user-supplied regular expressions.

### Networking and workflow
- Custom headers and cookies.
- HTTP and SOCKS proxy support, including proxy lists.
- Request timeout, retry, backoff, rate limit, delay, and concurrency controls.
- User-Agent rotation using a remotely fetched list with local caching and fallback.
- Remote XSS payload list with conditional caching, local fallback, and a built-in fallback payload set.
- Scan-state checkpointing and resume.
- Session save/load for cookies and custom headers.
- Continuous watch mode.
- Colored CLI output, verbosity controls, plain-text logging, and partial-result saving on Ctrl-C.

### Reporting
- JSON, CSV, Markdown, and self-contained HTML reports.
- Separate PoC/exploit information in the CLI summary and JSON report.
- Severity-sorted findings and evidence snippets.

---

## ⚙️ How It Works

```text
                         ┌──────────────────────┐
                         │       Seed URL       │
                         └──────────┬───────────┘
                                    │
                    ┌───────────────▼────────────────┐
                    │ Target discovery               │
                    │ Direct target or concurrent    │
                    │ crawl of URLs and forms        │
                    └───────────────┬────────────────┘
                                    │
                    ┌───────────────▼────────────────┐
                    │ Phase 1: Reflection discovery  │
                    │ Unique marker per parameter    │
                    │ Context and reflection style   │
                    │ DOM source/sink heuristics     │
                    └───────────────┬────────────────┘
                                    │
                      Reflecting parameters by default
                                    │
                    ┌───────────────▼────────────────┐
                    │ Phase 2: Payload testing       │
                    │ Response-anchored analysis     │
                    │ Severity and confidence        │
                    └───────────────┬────────────────┘
                                    │
                           --autoexploit enabled?
                                    │
                    ┌───────────────▼────────────────┐
                    │ Optional exploit phase         │
                    │ Context fingerprinting          │
                    │ Context-specific payloads       │
                    │ PoC generation                  │
                    └───────────────┬────────────────┘
                                    │
             ┌──────────────────────┼─────────────────────┐
             │                      │                     │
       --verify-browser       --persist-check         --autodump
       Browser check          Clean re-requests       Evidence dossier
             │                      │                     │
             └──────────────────────┼─────────────────────┘
                                    │
                    ┌───────────────▼────────────────┐
                    │ JSON / CSV / Markdown / HTML   │
                    │ CLI summary and PoC artifacts  │
                    └────────────────────────────────┘
```

### Phase 1: Reflection discovery

ExpertXSS sends a unique marker for each candidate parameter and checks whether it appears in the response. The scanner records the reflection location and style, such as raw, HTML-escaped, URL-encoded, or double-URL-encoded.

### Phase 2: Payload testing

By default, only parameters that reflected during Phase 1 are selected for payload testing. Use `--full` to test all discovered parameters even when the marker was not observed.

The verdict is based on the response content. A submitted payload is not treated as successful merely because it was sent. The scanner checks whether the payload appears in the response and whether relevant characters were escaped.

### Optional exploit phase

When `--autoexploit` is enabled, ExpertXSS re-probes candidate parameters, fingerprints the injection context, and attempts context-specific payloads. It can write PoC artifacts and optionally perform browser verification, persistence checks, and dossier collection.

**Important:** scanner severity and browser verification are different signals. A heuristic or response-based result is not equivalent to a confirmed execution in a real application workflow. Review the evidence and validate findings manually.

---

## 📦 Requirements

- **Python 3.8 or newer**
- Required Python packages:
  - `requests`
  - `beautifulsoup4`
  - `colorama`
  - `tqdm`
  - `lxml`

Optional:
- `requests[socks]` for SOCKS proxy support.
- `playwright` plus its Chromium browser installation for `--verify-browser`.

Install the dependencies:

```bash
pip install -r requirements.txt
```

If you are installing manually:

```bash
pip install requests beautifulsoup4 colorama tqdm lxml

# Optional: SOCKS proxy support
pip install "requests[socks]"

# Optional: headless browser verification
pip install playwright
playwright install chromium
```

`html5lib` is not required by the current script.

---

## 🔧 Installation

```bash
# Clone the repository
git clone https://github.com/Masriyan/ExpertXSS.git
cd ExpertXSS

# Optional: create a virtual environment
python -m venv .venv

# Linux / macOS
source .venv/bin/activate

# Windows PowerShell
# .venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Check version and available options
python ExpertXSS.py --version
python ExpertXSS.py --help
```

---

## 🧪 Usage

### Quick Start

```bash
# Launch the interactive wizard
python ExpertXSS.py --wizard

# Scan a single GET URL
python ExpertXSS.py -u "https://authorized-target.example/search?q=test"

# Scan a POST endpoint
python ExpertXSS.py -u "https://authorized-target.example/search" \
  -m POST --data "q=test"

# Crawl a site and save an HTML report
python ExpertXSS.py --crawl -u "https://authorized-target.example" \
  --max-pages 150 --max-depth 2 --concurrency 6 --html report.html

# Run the optional context-aware PoC workflow
python ExpertXSS.py -u "https://authorized-target.example/search?q=test" \
  --autoexploit --html report.html

# Run with browser verification (Playwright + Chromium required)
python ExpertXSS.py -u "https://authorized-target.example/search?q=test" \
  --autoexploit --verify-browser --output results.json

# Save findings in all supported report formats
python ExpertXSS.py -u "https://authorized-target.example/search?q=test" \
  --output results.json --csv results.csv --md results.md --html results.html
```

### Interactive Wizard

Run:

```bash
python ExpertXSS.py --wizard
```

You can also run `python ExpertXSS.py` without a URL in an interactive terminal to launch the wizard automatically.

The wizard asks for the target, crawl settings or HTTP method, authentication cookies and headers, header-reflection testing, payload encoding, full parameter testing, auto-exploit options, concurrency, rate limit, proxy, state persistence, and report output.

Press **Enter** to accept a displayed default. Use **Ctrl-C** or **Ctrl-D** to abort.

### Command-Line Reference

The following options are defined by the current `ExpertXSS.py` v4.3 argument parser.

#### Target

| Option | Description | Default |
|---|---|---|
| `-u`, `--url` | Target URL; required unless the wizard is used. | — |
| `-m`, `--method` | Direct-mode HTTP method: `GET` or `POST`. | `GET` |
| `-p`, `--param` | Parameter name to use when the URL has no parameters. | `q` |
| `--data` | Body/parameter template, e.g. `a=b&c=d`. With GET, values are sent as query parameters. | — |
| `--wizard` | Launch the interactive configuration wizard. | Off |
| `-V`, `--version` | Print the version and exit. | — |

#### Crawl

| Option | Description | Default |
|---|---|---|
| `--crawl` | Discover URLs and forms from the seed URL. | Off |
| `--max-pages` | Maximum number of pages to crawl. | `150` |
| `--max-depth` | Maximum crawl depth. | `2` |
| `--allow-external` | Allow crawling external domains. | Off |
| `--ignore-robots` | Ignore `robots.txt`. | Off |

#### Network and authentication

| Option | Description | Default |
|---|---|---|
| `--timeout` | HTTP request timeout in seconds. | `12.0` |
| `--rate` | Maximum request rate per second; `0` means unlimited. | `0.0` |
| `--retries` | Retry attempts after network errors. | `2` |
| `--backoff` | Backoff factor between retry attempts. | `0.7` |
| `--proxy` | Proxy URL, e.g. `http://127.0.0.1:8080` or `socks5h://127.0.0.1:9050`. | — |
| `--proxy-list` | File containing proxy URLs, one per line. | — |
| `--header` | Custom HTTP header in `Name: value` format; repeatable. | — |
| `--cookie` | Cookie string, e.g. `sid=value; theme=dark`. | — |

#### Testing

| Option | Description | Default |
|---|---|---|
| `--encode` | Encode injected values: `url`, `base64`, `double-url`, or `html`. | None |
| `--delay` | Delay between requests in seconds. | `0.0` |
| `--concurrency` | Concurrent workers used by scanning and crawling. | `6` |
| `--max-payloads` | Maximum payloads tested per parameter. | All |
| `--test-headers` | Test header-based reflection. | Off |
| `--full` | Test every parameter, even if Phase 1 did not detect reflection. | Off |
| `--stop-on-first` | Stop testing a parameter after its first High or Medium hit. | Off |
| `--marker-prefix` | Prefix used for generated reflection markers. | `XSSX_` |
| `--no-dom-scan` | Disable the DOM source/sink heuristic scan. | Off |
| `--no-waf-check` | Skip the lightweight WAF check. | Off |
| `--payload-file` | Load custom payloads from a file, one payload per line. | — |

#### Auto-exploit and PoC generation

| Option | Description | Default |
|---|---|---|
| `--autoexploit`, `--exploit` | Enable context-aware exploit attempts and PoC generation. | Off |
| `--callback` | Callback URL used when generating callback-oriented PoCs. | — |
| `--exploit-dir` | Output directory for PoC files and manifest. | `expertxss_exploits` |
| `--max-exploits` | Maximum exploit payload attempts per parameter. | `6` |
| `--verify-browser` | Verify generated PoCs in headless Chromium; requires Playwright. | Off |
| `--exploit-only` | Skip Phase 2 payload fuzzing and run the exploit phase against candidate reflections. | Off |
| `--no-poc-files` | Do not write PoC files to disk. | Off |

#### Persistence and OOB listener

| Option | Description | Default |
|---|---|---|
| `--persist-check` | Re-request the target without the injection to check for stored/persistent behavior. Enables auto-exploit if needed. | Off |
| `--persist-rounds` | Number of clean re-request rounds per hit. | `3` |
| `--persist-delay` | Delay between persistence-check rounds in seconds. | `1.5` |
| `--listen` | Start a local HTTP listener for out-of-band callbacks. | Off |
| `--listen-host` | Local listener bind address. | `127.0.0.1` |
| `--listen-port` | Local listener port. | `8899` |
| `--listen-log` | JSON Lines file for callback records. | `expertxss_oob.jsonl` |

#### State and session

| Option | Description | Default |
|---|---|---|
| `--state-file` | Save scan state and findings to a JSON file. | — |
| `--resume` | Resume from the configured state file and/or load session data from the session file. | Off |
| `--session-file` | File used to save or load cookies and custom headers. | — |
| `--save-session` | Save the current cookies and custom headers to `--session-file`. | Off |
| `--load-session` | Load cookies and custom headers from `--session-file`. | Off |
| `--watch SECONDS` | Repeat the scan every N seconds and report newly observed results. | `0` (disabled) |

#### Auto-dump

| Option | Description | Default |
|---|---|---|
| `--autodump` | Collect a dossier for each generated PoC. Enables auto-exploit if needed. | Off |
| `--dump-dir` | Dossier output directory. | `expertxss_dumps` |
| `--dump-cookies` | Include cookie values in dossiers. Treat output as sensitive. | Off |
| `--dump-match` | Additional regular expression to match in responses; repeatable. | — |

The dossier includes a page inventory such as title, metadata, forms, hidden inputs, script sources, links, and selected response information. Built-in patterns look for items such as email addresses, URLs, JWT-like strings, CSRF tokens, cloud/API tokens, private-key markers, and private IP addresses. This is sensitive data collection: only enable it when explicitly permitted and protect the output.

#### Output and logging

| Option | Description | Default |
|---|---|---|
| `--output` | Write findings and exploit information to JSON. | — |
| `--csv` | Write findings to CSV. | — |
| `--html` | Write a self-contained HTML report. | — |
| `--md` | Write a Markdown report. | — |
| `--log` | Append plain-text application logs to a file. | — |
| `-v`, `--verbose` | Increase verbosity; use `-vv` for more detail. | Off |
| `-q`, `--quiet` | Show errors and final summary only. | Off |
| `--debug` | Enable debug-level output. | Off |
| `--no-color` | Disable colored terminal output. | Off |

---

## Examples

### Authenticated POST assessment

```bash
python ExpertXSS.py \
  -u "https://authorized-target.example/search" \
  -m POST \
  --data "query=test" \
  --header "X-Assessment: approved" \
  --cookie "session=REDACTED" \
  --output post-results.json \
  --html post-results.html
```

### Controlled crawl with request pacing

```bash
python ExpertXSS.py \
  --crawl \
  -u "https://authorized-target.example" \
  --max-pages 100 \
  --max-depth 2 \
  --concurrency 3 \
  --rate 2 \
  --delay 0.2 \
  --html crawl-report.html
```

### Resume a crawl

```bash
# Initial run
python ExpertXSS.py --crawl \
  -u "https://authorized-target.example" \
  --state-file assessment-state.json \
  --html first-run.html

# Resume using the same state file
python ExpertXSS.py --crawl \
  -u "https://authorized-target.example" \
  --state-file assessment-state.json \
  --resume \
  --html resumed-run.html
```

### Save and load an authenticated session

```bash
# Save cookies and custom headers at the end of a run
python ExpertXSS.py -u "https://authorized-target.example" \
  --session-file assessment-session.json \
  --save-session

# Load the saved session on a later run
python ExpertXSS.py -u "https://authorized-target.example" \
  --session-file assessment-session.json \
  --load-session
```

### Periodic monitoring

```bash
# Repeat the scan every 300 seconds. Stop with Ctrl-C.
python ExpertXSS.py -u "https://authorized-target.example/search?q=test" \
  --watch 300 \
  --html watch-report.html
```

### Local OOB listener

```bash
python ExpertXSS.py \
  -u "https://authorized-target.example/search?q=test" \
  --autoexploit \
  --listen \
  --listen-host 127.0.0.1 \
  --listen-port 8899
```

The listener binds to the configured local interface. A loopback-only listener is not automatically reachable from an external browser or host. Configure a reachable callback endpoint only when your assessment environment explicitly permits it.

### Custom payload file

```bash
python ExpertXSS.py \
  -u "https://authorized-target.example/search?q=test" \
  --payload-file custom-payloads.txt \
  --max-payloads 40 \
  --output custom-results.json
```

A custom payload file must be readable and contain at least one non-empty line. If the supplied file cannot be read or contains no usable payloads, the current script reports an error rather than silently substituting the built-in list.

---

## 🏷️ Understanding Results

### Finding severity

| Severity | Meaning |
|---|---|
| **High** | The payload was found unescaped in a recognized executable context, with breakout characters preserved. |
| **Medium** | The payload was reflected unescaped but the context was not recognized, or the payload did not contain a breakout character. |
| **Low** | The marker or payload was reflected but modified/HTML-escaped, or a potential DOM-XSS source-to-sink pattern was identified. |
| **Info** | The payload was not present or the marker was only observed in an encoded form. |

### Confidence

- **Firm**: the complete payload was located unescaped in the response and classified in a recognized context.
- **Tentative**: the result is based on weaker reflection evidence, escaped content, an unknown context, or a heuristic candidate.

### Browser verification status

When `--verify-browser` is enabled, exploit records can include a browser verification status such as:

- `browser-confirmed`
- `browser-failed`
- `browser-unavailable`

This is separate from the finding's severity and confidence. Browser verification requires Playwright and Chromium to be installed and available.

### Important interpretation notes

- A reflection is not automatically an exploitable XSS vulnerability.
- DOM source-to-sink matches are heuristic candidates, not proof of taint propagation or execution.
- A persistence check is a re-request-based check. Validate stored behavior in the application's real user flow.
- Review the generated PoC safely and manually validate every result before reporting it.

---

## 📤 Output Files

| Output | Option | Contents |
|---|---|---|
| JSON report | `--output results.json` | Metadata, summary, findings, and exploit/PoC records. |
| CSV report | `--csv results.csv` | Tabular finding data for spreadsheet review. |
| Markdown report | `--md results.md` | Human-readable assessment report. |
| HTML report | `--html results.html` | Self-contained report for browser viewing. |
| PoC directory | `--exploit-dir DIR` | Generated PoC files and manifest when auto-exploit is enabled. |
| Dossier directory | `--dump-dir DIR` | Per-PoC evidence dossiers when auto-dump is enabled. |
| OOB log | `--listen-log FILE` | JSON Lines records received by the local callback listener. |
| State file | `--state-file FILE` | Scan checkpoint and accumulated state. |
| Session file | `--session-file FILE` | Base64-encoded cookie/header values for session reuse. |
| Application log | `--log FILE` | Plain-text application log. |

**Protect generated artifacts.** Reports, session files, PoCs, callback logs, and dossiers may contain target URLs, authentication material, tokens, or other sensitive information. Store them securely and remove them according to your engagement's data-handling requirements.

---

## ⚠️ Operational Notes

1. **Authorization and scope:** scan only explicitly approved hosts, paths, and accounts.
2. **Crawler scope:** external domains are excluded by default. `--allow-external` broadens the crawl scope and should be used only when those domains are in scope.
3. **Request volume:** concurrency, payload count, retries, and watch mode can substantially increase traffic. Coordinate scan settings with the system owner.
4. **Auto-exploit:** `--autoexploit` is optional and disabled by default. It generates PoC artifacts from candidate reflections; it should be enabled only when permitted by the test plan.
5. **Auto-dump:** dossiers may contain secrets and personal or internal data. Do not enable `--autodump` unless collection is explicitly authorized.
6. **Cookies and sessions:** session files contain reusable authentication material, even though values are base64-encoded. Base64 is not encryption.
7. **OOB listener:** the listener records incoming request metadata and limited request body content. Bind and expose it only as required by the authorized test environment.
8. **Watch mode:** `--watch` runs indefinitely until interrupted. It is not a background service manager.
9. **Browser verification:** install Playwright and Chromium separately. If the browser is unavailable, the scanner cannot provide browser-confirmed status.

---

## 📚 Documentation

| Document | Description |
|---|---|
| [Usage Guide](docs/USAGE.md) | Extended usage guidance and option scenarios. |
| [Examples](docs/EXAMPLES.md) | Command examples and common workflows. |
| [Architecture](docs/ARCHITECTURE.md) | Scanner architecture and analysis workflow. |
| [FAQ](docs/FAQ.md) | Troubleshooting and frequently asked questions. |
| [Changelog](CHANGELOG.md) | Version history. |
| [Contributing](CONTRIBUTING.md) | Contribution guidelines. |
| [Security Policy](SECURITY.md) | Responsible vulnerability disclosure. |
| [Code of Conduct](CODE_OF_CONDUCT.md) | Community standards. |

Check the repository before relying on a document's availability or assuming that its contents have already been updated for v4.3.

---

## 🎬 Demo

![ExpertXSS Demo](XSS%20EXPERT.gif)

---

## 🗺️ Roadmap

The roadmap should reflect the project's current development priorities. Please check the repository's Issues and Discussions for the latest plans.

Have an idea or feature request? Open an [issue](https://github.com/Masriyan/ExpertXSS/issues).

---

## 🤝 Contributing

Contributions are welcome.

1. Fork the repository and create a feature branch.
2. Keep changes focused and follow the existing code style.
3. Test against systems you own or a deliberately vulnerable local test application.
4. Include clear reproduction steps and expected behavior.
5. Open a pull request describing the change.

Please read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) before contributing.

---

## 🔐 Security Policy

If you discover a vulnerability in ExpertXSS itself, please avoid publishing exploit details in a public issue. Follow the responsible-disclosure instructions in [SECURITY.md](SECURITY.md).

---

## ⚠️ Disclaimer

ExpertXSS is provided for authorized security assessment and educational use. You are responsible for obtaining permission, defining the assessment scope, complying with applicable laws, and handling collected data securely. The maintainers and contributors are not responsible for misuse, unauthorized testing, or damage resulting from use of this software.

---

## 📄 License

Released under the **MIT License**. See [LICENSE](LICENSE) for the full license text.

---

<div align="center">

**Maintainer:** [Sudo3rs](https://github.com/Masriyan) · Made for the security community

If ExpertXSS is useful to you, consider giving the repository a ⭐.

</div>
