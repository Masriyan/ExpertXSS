# ExpertXSS — FAQ & Troubleshooting

---

## General

### Is ExpertXSS legal to use?
Only against systems you **own** or are **explicitly authorized** to test (e.g. a signed engagement
or an in-scope bug-bounty target). Unauthorized scanning may be illegal. See the
[Disclaimer](../README.md#-disclaimer) and [SECURITY.md](../SECURITY.md).

### Does it actually pop `alert()` boxes?
No. ExpertXSS does **static reflection analysis** — it sends payloads and checks whether their
dangerous characters survive **unescaped** in the response. It does not execute JavaScript. Always
confirm a **High** finding by loading it in a real browser.

### What's the difference between a "reflection" and an "XSS finding"?
A *reflection* (Phase 1) just means your input is echoed back. An *XSS finding* (Phase 2, High)
means a payload with breakout characters came back **unescaped** in an injectable context — a much
stronger signal.

---

## Setup

### `ModuleNotFoundError: No module named 'requests'` (or `bs4`, `colorama`, …)
Install the dependencies:
```bash
pip install -r requirements.txt
# or
pip install requests beautifulsoup4 colorama tqdm lxml html5lib
```

### SOCKS proxy fails with an `InvalidSchema`/missing-dependency error
Install the SOCKS extra:
```bash
pip install 'requests[socks]'
```
Then use a `socks5h://` URL (the `h` makes DNS resolve through the proxy):
```bash
python ExpertXSS.py -u "https://example.com/?q=1" --proxy socks5h://127.0.0.1:9050
```

### Which Python versions are supported?
Python **3.8+**. It has been run on versions through **3.14**.

---

## Scanning behavior

### Phase 1 reports "0 targets showed reflections" — why no Phase 2?
By design, Phase 2 only tests parameters that reflected in Phase 1. If nothing reflected, there's
nothing to deeply test. To force-test every parameter anyway:
```bash
python ExpertXSS.py -u "https://example.com/?q=1" --full
```

### It says it's using the "built-in payload set" / "Remote unavailable"
ExpertXSS tries to fetch a fresh payload list online. If your network blocks that host (or you're
offline), it falls back to a cached local file, then to a small built-in set. To control payloads
explicitly:
```bash
python ExpertXSS.py -u "https://example.com/?q=1" --payload-file my_payloads.txt
```

### The crawler isn't finding pages I expected
- Increase scope: `--max-pages`, `--max-depth`.
- `robots.txt` may be blocking paths — add `--ignore-robots` (only when authorized).
- Links on other hosts are skipped unless you pass `--allow-external`.
- JavaScript-rendered links aren't followed (no headless browser yet — see the roadmap).

### A `<form>` wasn't tested
Forms without any **named** inputs are skipped. Hidden fields (e.g. CSRF tokens) are preserved at
their baseline value while other fields are fuzzed.

### Header reflections aren't tested
They're opt-in. Add `--test-headers` to probe `Referer`, `X-Forwarded-For`, `X-Api-Version`, etc.

### Scans are too slow / too aggressive
- Faster: raise `--concurrency`, lower `--max-payloads`, add `--stop-on-first`.
- Gentler: set `--rate`, add `--delay`, lower `--concurrency` to `1`.

---

## Results & reporting

### I got a High finding — is it definitely exploitable?
Treat it as a strong lead. Open the reported URL in a browser and confirm the script executes.
Filtering, CSP, or framework auto-escaping downstream can still block real execution.

### How do I see only the important findings?
Use the JSON output with `jq`:
```bash
jq '.findings[] | select(.severity=="High")' scan.json
```

### Can I get a summary without all the noise?
Yes — quiet mode shows just the final table:
```bash
python ExpertXSS.py -u "https://example.com/?q=1" -q
```

### The colors look garbled in my terminal/log
Disable color:
```bash
python ExpertXSS.py -u "https://example.com/?q=1" --no-color
```
(Color is also auto-disabled when output isn't a terminal.)

---

## Misc

### What are the `xss_payloads.txt`, `user_agents.txt`, and `*.cache` files?
Local caches of the remotely-fetched payload and User-Agent lists (with ETag/Last-Modified headers).
Safe to delete; they'll be re-created on the next run.

### Can I change the marker prefix?
Yes: `--marker-prefix "AUDIT_"`. Useful for log correlation or avoiding naive marker blocklists.

### Where do I report a bug in ExpertXSS itself?
Open an [issue](https://github.com/Masriyan/ExpertXSS/issues) for ordinary bugs, or follow
[SECURITY.md](../SECURITY.md) for security-sensitive reports.
