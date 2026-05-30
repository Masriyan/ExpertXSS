# ExpertXSS — Usage Guide

A scenario-driven reference. For a one-line summary of every flag, see the table in the
[README](../README.md#command-line-arguments). For copy-paste recipes, see
[EXAMPLES.md](EXAMPLES.md).

> ⚠️ Authorized testing only. Run against systems you own or have written permission to test.

---

## Table of Contents

- [Two ways to run](#two-ways-to-run)
- [Choosing a mode: single vs. crawl](#choosing-a-mode-single-vs-crawl)
- [Targeting parameters](#targeting-parameters)
- [Authentication: cookies & headers](#authentication-cookies--headers)
- [Tuning the payload phase](#tuning-the-payload-phase)
- [Encoding & WAF evasion](#encoding--waf-evasion)
- [Networking, proxies & rate limiting](#networking-proxies--rate-limiting)
- [Header & DOM testing](#header--dom-testing)
- [Output & verbosity](#output--verbosity)
- [Reading the results](#reading-the-results)
- [Performance tips](#performance-tips)

---

## Two ways to run

**1. Wizard (interactive).** Best for first runs or one-off scans:

```bash
python ExpertXSS.py --wizard
```

The wizard also launches automatically if you run with no `-u/--url` on an interactive terminal.

**2. Flags (scriptable).** Best for automation and repeatable scans:

```bash
python ExpertXSS.py -u "https://example.com/search?q=test" --html report.html
```

---

## Choosing a mode: single vs. crawl

| Mode | When to use | Command |
|------|-------------|---------|
| **Single target** | You already know the exact URL/parameter. | `-u "https://site/search?q=1"` |
| **Crawl** | You want ExpertXSS to discover URLs & forms itself. | `--crawl -u https://site` |

Crawl options:

```bash
python ExpertXSS.py --crawl -u https://example.com \
  --max-pages 200 \      # cap total pages
  --max-depth 3 \        # how deep to follow links
  --ignore-robots \      # (default: robots.txt is respected)
  --allow-external       # (default: stay on the seed host)
```

The crawler discovers:
- **Query targets** — any URL containing `?a=b` parameters.
- **Forms** — `<form>` elements (GET/POST), preserving hidden fields like CSRF tokens.

---

## Targeting parameters

ExpertXSS injects into the parameters it finds. If a URL has a query string, those names are used:

```bash
python ExpertXSS.py -u "https://example.com/p?id=1&ref=home"   # tests id and ref
```

If the URL has **no** parameters, use `-p` to name one (handy for path-style or unknown params):

```bash
python ExpertXSS.py -u "https://example.com/search" -p q
```

For **POST**, supply a body template with `--data`:

```bash
python ExpertXSS.py -u "https://example.com/contact" -m POST --data "name=a&msg=b&csrf=xyz"
```

Hidden/unrelated fields (like `csrf`) are kept at their baseline value while each target field is
fuzzed in turn.

---

## Authentication: cookies & headers

Reach authenticated areas by passing a session cookie and/or custom headers:

```bash
python ExpertXSS.py -u "https://example.com/account?tab=1" \
  --cookie "sid=abc123; theme=dark" \
  --header "Authorization: Bearer eyJ..." \
  --header "X-Client: audit"          # --header is repeatable
```

---

## Tuning the payload phase

By default, **Phase 2 only tests parameters that reflected in Phase 1**. This is fast and accurate.

| Goal | Flag |
|------|------|
| Test **every** parameter, even non-reflecting ones | `--full` |
| Stop a parameter after its first strong (High/Medium) hit | `--stop-on-first` |
| Cap payloads per parameter (faster) | `--max-payloads 50` |
| Use your own payloads | `--payload-file my_payloads.txt` |

```bash
python ExpertXSS.py -u "https://example.com/?q=1" --full --stop-on-first --max-payloads 80
```

---

## Encoding & WAF evasion

Encode injected values to get past naive filters:

```bash
python ExpertXSS.py -u "https://example.com/?q=1" --encode url          # percent-encode
python ExpertXSS.py -u "https://example.com/?q=1" --encode double-url   # double percent-encode
python ExpertXSS.py -u "https://example.com/?q=1" --encode base64
python ExpertXSS.py -u "https://example.com/?q=1" --encode html
```

ExpertXSS runs a lightweight WAF check at startup. Disable it with `--no-waf-check`.
A custom marker prefix can help with log correlation or to dodge naive marker blocklists:

```bash
python ExpertXSS.py -u "https://example.com/?q=1" --marker-prefix "AUDIT_"
```

---

## Networking, proxies & rate limiting

```bash
# Route through Burp/ZAP
python ExpertXSS.py -u "https://example.com/?q=1" --proxy http://127.0.0.1:8080

# SOCKS (requires:  pip install 'requests[socks]')
python ExpertXSS.py -u "https://example.com/?q=1" --proxy socks5h://127.0.0.1:9050

# Random proxy from a pool
python ExpertXSS.py -u "https://example.com/?q=1" --proxy-list proxies.txt

# Be gentle on the target
python ExpertXSS.py -u "https://example.com/?q=1" --rate 2 --delay 0.5 --concurrency 1
```

| Flag | Effect |
|------|--------|
| `--rate N` | Cap at N requests/second (`0` = unlimited). |
| `--delay S` | Sleep S seconds before each test request. |
| `--concurrency N` | Number of worker threads. |
| `--timeout S` | Per-request timeout. |
| `--retries N` / `--backoff F` | Retry transient network errors with linear backoff. |

---

## Header & DOM testing

```bash
# Try reflections via request headers (Referer, X-Forwarded-For, X-Api-Version, …)
python ExpertXSS.py -u "https://example.com/?q=1" --test-headers

# Disable the DOM-sink heuristic scan (on by default)
python ExpertXSS.py --crawl -u https://example.com --no-dom-scan
```

The DOM scan inspects inline `<script>` blocks for a tainted **source** (e.g. `location.hash`)
flowing into a dangerous **sink** (e.g. `innerHTML`) and reports it as a **Low** candidate to
investigate manually.

---

## Output & verbosity

```bash
# Write all four formats
python ExpertXSS.py -u "https://example.com/?q=1" \
  --output r.json --csv r.csv --md r.md --html r.html

# Verbosity
python ExpertXSS.py -u "https://example.com/?q=1" -v        # verbose
python ExpertXSS.py -u "https://example.com/?q=1" -vv       # more verbose
python ExpertXSS.py -u "https://example.com/?q=1" -q        # quiet: summary only
python ExpertXSS.py -u "https://example.com/?q=1" --debug   # debug output
python ExpertXSS.py -u "https://example.com/?q=1" --no-color
python ExpertXSS.py -u "https://example.com/?q=1" --log scan.log
```

Press **Ctrl-C** at any time — ExpertXSS will stop and still write whatever reports you requested.

---

## Reading the results

The CLI prints a severity-sorted table:

```
   #  SEV    CONF      METHOD LOC     PARAM          CTX   REF        URL
   1  High   Firm      GET    query   q              HTML  raw        https://example.com/search?q=...
```

- **SEV / CONF** — severity and confidence (see [Severity & Confidence](../README.md#-severity--confidence)).
- **LOC** — `query`, `body`, `form`, `header`, or `dom`.
- **CTX** — inferred context: `HTML`, `Attr`, or `JS`.
- **REF** — reflection style: `raw`, `html`, `url`, `double-url`.

Always confirm a **High** finding in a browser before reporting it.

---

## Performance tips

- Start with `--max-payloads 30` to triage quickly, then re-run unrestricted on interesting params.
- Keep the default two-phase behavior (avoid `--full`) so payloads only hit reflecting params.
- Raise `--concurrency` for fast targets; lower it (and set `--rate`) for fragile ones.
- Use `--stop-on-first` when you only need to prove existence, not enumerate every payload.
