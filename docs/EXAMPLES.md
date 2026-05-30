# ExpertXSS — Recipe Cookbook

Copy-paste commands for common tasks. Replace `example.com` with **your authorized target**.

> ⚠️ Authorized testing only.

---

## Getting started

```bash
# Interactive — answer the prompts
python ExpertXSS.py --wizard

# Smallest possible scan of one parameter
python ExpertXSS.py -u "https://example.com/search?q=test"

# Same, but quick (cap payloads) and save an HTML report
python ExpertXSS.py -u "https://example.com/search?q=test" --max-payloads 30 --html report.html
```

---

## Crawling

```bash
# Discover and test the whole site (respects robots.txt)
python ExpertXSS.py --crawl -u https://example.com --html report.html

# Deeper, wider crawl with more workers
python ExpertXSS.py --crawl -u https://example.com \
  --max-pages 300 --max-depth 3 --concurrency 12 --html report.html

# Ignore robots.txt and allow following external links (use with care)
python ExpertXSS.py --crawl -u https://example.com --ignore-robots --allow-external
```

---

## POST & forms

```bash
# Single POST endpoint
python ExpertXSS.py -u "https://example.com/contact" -m POST \
  --data "name=demo&msg=hello&csrf=KEEPME"

# Let the crawler find and fuzz forms automatically
python ExpertXSS.py --crawl -u https://example.com --html report.html
```

---

## Authenticated scans

```bash
# Session cookie
python ExpertXSS.py -u "https://example.com/dashboard?view=1" --cookie "sid=abc123"

# Bearer token + extra headers (repeat --header as needed)
python ExpertXSS.py -u "https://example.com/api/search?q=1" \
  --header "Authorization: Bearer eyJhbGciOi..." \
  --header "X-Requested-With: XMLHttpRequest"
```

---

## Through a proxy (Burp / ZAP / Tor)

```bash
# HTTP proxy (e.g. Burp Suite on 8080)
python ExpertXSS.py -u "https://example.com/?q=1" --proxy http://127.0.0.1:8080

# SOCKS5 (Tor) — needs:  pip install 'requests[socks]'
python ExpertXSS.py -u "https://example.com/?q=1" --proxy socks5h://127.0.0.1:9050

# Rotate through a proxy pool
python ExpertXSS.py -u "https://example.com/?q=1" --proxy-list proxies.txt
```

---

## Evasion & encoding

```bash
# URL-encode injected values
python ExpertXSS.py -u "https://example.com/?q=1" --encode url

# Double URL-encode (defeats some single-decode filters)
python ExpertXSS.py -u "https://example.com/?q=1" --encode double-url

# Bring your own payloads + a custom marker prefix
python ExpertXSS.py -u "https://example.com/?q=1" \
  --payload-file payloads/waf-bypass.txt --marker-prefix "AUD_"
```

---

## Stealthy / low-impact

```bash
# 2 req/sec, half-second delay, single worker
python ExpertXSS.py -u "https://example.com/?q=1" --rate 2 --delay 0.5 --concurrency 1

# Skip the WAF probe entirely
python ExpertXSS.py -u "https://example.com/?q=1" --no-waf-check
```

---

## Thorough / aggressive

```bash
# Test every parameter (even non-reflecting ones), header reflections too
python ExpertXSS.py --crawl -u https://example.com --full --test-headers --concurrency 16

# Prove existence fast: stop each param at its first strong hit
python ExpertXSS.py -u "https://example.com/?q=1&p=2&r=3" --stop-on-first
```

---

## Reporting

```bash
# All four formats at once
python ExpertXSS.py -u "https://example.com/?q=1" \
  --output scan.json --csv scan.csv --md scan.md --html scan.html

# Machine-readable only (for pipelines)
python ExpertXSS.py -u "https://example.com/?q=1" -q --output scan.json
```

### Post-process JSON with `jq`

```bash
# List only High-severity findings
jq '.findings[] | select(.severity=="High") | {url, param, payload, note}' scan.json

# Count findings by severity
jq '.summary' scan.json

# Extract just the vulnerable URLs
jq -r '.findings[] | select(.severity=="High") | .url' scan.json | sort -u
```

---

## CI / automation sketch

```bash
#!/usr/bin/env bash
set -euo pipefail
TARGET="https://staging.example.com"   # an environment you own
python ExpertXSS.py --crawl -u "$TARGET" -q --max-payloads 40 --output scan.json
HIGH=$(jq '[.findings[] | select(.severity=="High")] | length' scan.json)
echo "High-severity findings: $HIGH"
test "$HIGH" -eq 0   # fail the build if any High findings appear
```
