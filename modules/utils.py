"""
modules/utils.py
================
Shared helper functions used across all ModuScan modules.

Covers:
  - Input validation & normalization
  - HTTP session factory
  - Async HTTP helpers
  - DNS resolution
  - IP/CIDR utilities
  - CVSS severity helpers
  - Timing & rate-limit decorators
  - Rich console / logging setup
  - Report data structures
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from functools import wraps
from typing import Any, Generator, Optional
from urllib.parse import urlparse

import httpx
import requests
import validators
from loguru import logger
from requests.adapters import HTTPAdapter
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from tenacity import retry, stop_after_attempt, wait_exponential
from urllib3.util.retry import Retry

from config import Config, default_config

# ── Shared Rich console ───────────────────────────────────────────────────────
console = Console(highlight=True)


# =============================================================================
# Logging setup
# =============================================================================

def configure_logging(cfg: Config = default_config) -> None:
    """
    Initialise Loguru with settings from *cfg*.
    Call once at startup (main.py handles this).
    """
    logger.remove()  # Remove default handler

    level = cfg.logging.log_level
    fmt = (
        "<green>{time:YYYY-MM-DD HH:mm:ss}</green> | "
        "<level>{level: <8}</level> | "
        "<cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - "
        "<level>{message}</level>"
    )

    # Stderr handler (colorized)
    logger.add(
        sink=lambda msg: console.print(msg, end=""),
        format=fmt,
        level=level,
        colorize=cfg.logging.colorize,
    )

    # File handler (if enabled)
    if cfg.logging.log_to_file:
        cfg.logging.log_dir.mkdir(parents=True, exist_ok=True)
        log_path = cfg.logging.log_dir / "moduscan_{time:YYYY-MM-DD}.log"
        logger.add(
            sink=str(log_path),
            format=fmt,
            level=level,
            rotation=cfg.logging.rotation,
            retention=cfg.logging.retention,
            compression="zip",
        )


# =============================================================================
# Severity
# =============================================================================

class Severity(str, Enum):
    """CVSS-aligned severity buckets."""
    CRITICAL   = "CRITICAL"   # 9.0 – 10.0
    HIGH       = "HIGH"       # 7.0 – 8.9
    MEDIUM     = "MEDIUM"     # 4.0 – 6.9
    LOW        = "LOW"        # 0.1 – 3.9
    INFO       = "INFO"       # 0.0

    @classmethod
    def from_score(cls, score: float) -> "Severity":
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO

    @property
    def color(self) -> str:
        return {
            "CRITICAL": "bold red",
            "HIGH":     "red",
            "MEDIUM":   "yellow",
            "LOW":      "cyan",
            "INFO":     "dim white",
        }[self.value]

    @property
    def emoji(self) -> str:
        return {
            "CRITICAL": "🔴",
            "HIGH":     "🟠",
            "MEDIUM":   "🟡",
            "LOW":      "🔵",
            "INFO":     "⚪",
        }[self.value]


# =============================================================================
# Finding data structure
# =============================================================================

@dataclass
class Finding:
    """
    Standardised vulnerability / information finding.
    All scanner modules emit Finding objects for unified reporting.
    """
    title:        str
    severity:     Severity
    description:  str
    target:       str                        # host / URL that was scanned
    module:       str                        # which scanner module found it
    evidence:     str              = ""      # raw snippet / response excerpt
    remediation:  str              = ""      # fix guidance
    cvss_score:   float            = 0.0
    cve_ids:      list[str]        = field(default_factory=list)
    references:   list[str]        = field(default_factory=list)
    tags:         list[str]        = field(default_factory=list)
    timestamp:    datetime         = field(default_factory=datetime.utcnow)
    raw:          dict[str, Any]   = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "title":       self.title,
            "severity":    self.severity.value,
            "cvss_score":  self.cvss_score,
            "description": self.description,
            "target":      self.target,
            "module":      self.module,
            "evidence":    self.evidence,
            "remediation": self.remediation,
            "cve_ids":     self.cve_ids,
            "references":  self.references,
            "tags":        self.tags,
            "timestamp":   self.timestamp.isoformat(),
        }

    def display(self) -> None:
        """Pretty-print a finding to the terminal via Rich."""
        header = Text(f"{self.severity.emoji}  {self.title}", style=self.severity.color)
        body = (
            f"[bold]Module:[/bold] {self.module}\n"
            f"[bold]Target:[/bold] {self.target}\n"
            f"[bold]CVSS:[/bold]   {self.cvss_score}\n"
            f"[bold]Detail:[/bold] {self.description}"
        )
        if self.evidence:
            body += f"\n[bold]Evidence:[/bold] {self.evidence[:200]}"
        if self.remediation:
            body += f"\n[bold]Fix:[/bold] {self.remediation}"
        console.print(Panel(body, title=header, border_style=self.severity.color))


# =============================================================================
# Input validation & normalisation
# =============================================================================

def normalize_target(target: str) -> str:
    """
    Accept a raw user target string and return a cleaned version.

    Examples
    --------
    "example.com"         → "example.com"
    "http://example.com/" → "example.com"
    "192.168.1.1"         → "192.168.1.1"
    """
    target = target.strip().rstrip("/")
    parsed = urlparse(target)
    # If a scheme was included, extract hostname
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return parsed.netloc
    return target


def is_ip_address(value: str) -> bool:
    """Return True if *value* is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_cidr(value: str) -> bool:
    """Return True if *value* is a valid CIDR network."""
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def is_valid_domain(value: str) -> bool:
    """Return True if *value* looks like a valid domain name."""
    return bool(validators.domain(value))


def is_valid_url(value: str) -> bool:
    """Return True if *value* is a valid HTTP/HTTPS URL."""
    return bool(validators.url(value))


def expand_cidr(cidr: str) -> list[str]:
    """Expand a CIDR block into individual IP address strings."""
    network = ipaddress.ip_network(cidr, strict=False)
    return [str(ip) for ip in network.hosts()]


def classify_target(target: str) -> str:
    """
    Classify a target string.

    Returns one of: "ip", "cidr", "domain", "url", "unknown"
    """
    if is_ip_address(target):
        return "ip"
    if is_cidr(target):
        return "cidr"
    if is_valid_url(target):
        return "url"
    if is_valid_domain(target):
        return "domain"
    return "unknown"


# =============================================================================
# DNS helpers
# =============================================================================

def resolve_hostname(hostname: str, timeout: float = 5.0) -> list[str]:
    """
    Resolve a hostname to IP addresses.

    Returns a list of IP strings; empty list if resolution fails.
    """
    try:
        socket.setdefaulttimeout(timeout)
        infos = socket.getaddrinfo(hostname, None)
        return list({info[4][0] for info in infos})
    except socket.gaierror as exc:
        logger.debug(f"DNS resolution failed for {hostname!r}: {exc}")
        return []


def reverse_dns(ip: str, timeout: float = 5.0) -> Optional[str]:
    """Reverse-resolve an IP to hostname. Returns None on failure."""
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


# =============================================================================
# HTTP session factory
# =============================================================================

def build_session(cfg: Config = default_config) -> requests.Session:
    """
    Build a requests.Session pre-configured with:
      - retry / backoff policy
      - default headers
      - proxy settings
      - timeout (attach via session.get(..., timeout=cfg.network.http_timeout))
    """
    session = requests.Session()

    retry_strategy = Retry(
        total=cfg.network.max_retries,
        backoff_factor=cfg.network.retry_backoff_factor,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["HEAD", "GET", "POST"],
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    session.headers.update({
        "User-Agent": cfg.network.default_user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
    })

    if cfg.network.proxies:
        session.proxies.update(cfg.network.proxies)

    return session


def build_async_client(cfg: Config = default_config) -> httpx.AsyncClient:
    """Return a configured httpx.AsyncClient for async scanning modules."""
    limits = httpx.Limits(
        max_connections=cfg.network.max_async_tasks,
        max_keepalive_connections=20,
    )
    return httpx.AsyncClient(
        timeout=httpx.Timeout(
            connect=cfg.network.connect_timeout,
            read=cfg.network.read_timeout,
            write=10.0,
            pool=5.0,
        ),
        limits=limits,
        headers={"User-Agent": cfg.network.default_user_agent},
        follow_redirects=True,
    )


# =============================================================================
# Async helpers
# =============================================================================

async def fetch_url(
    client: httpx.AsyncClient,
    url: str,
    method: str = "GET",
    **kwargs,
) -> Optional[httpx.Response]:
    """
    Safe async URL fetch; returns None on any transport error.
    Logs failures at DEBUG level.
    """
    try:
        response = await client.request(method, url, **kwargs)
        return response
    except (httpx.RequestError, httpx.HTTPStatusError) as exc:
        logger.debug(f"fetch_url failed [{url}]: {exc}")
        return None


async def run_tasks_with_semaphore(
    coroutines,
    limit: int = 50,
) -> list[Any]:
    """
    Run a collection of coroutines with a bounded semaphore.

    Parameters
    ----------
    coroutines : iterable of coroutines
    limit      : max concurrent tasks

    Returns
    -------
    List of results (None for failed tasks)
    """
    sem = asyncio.Semaphore(limit)

    async def guarded(coro):
        async with sem:
            try:
                return await coro
            except Exception as exc:
                logger.debug(f"Task error: {exc}")
                return None

    return await asyncio.gather(*(guarded(c) for c in coroutines))


# =============================================================================
# Retry decorator
# =============================================================================

def with_retry(max_attempts: int = 3, wait_min: float = 1, wait_max: float = 10):
    """
    Decorator — retry on any exception with exponential backoff.

    Usage
    -----
    @with_retry(max_attempts=5)
    def flaky_request(url):
        ...
    """
    def decorator(fn):
        retrying_fn = retry(
            stop=stop_after_attempt(max_attempts),
            wait=wait_exponential(multiplier=1, min=wait_min, max=wait_max),
            reraise=True,
        )(fn)

        @wraps(fn)
        def wrapper(*args, **kwargs):
            return retrying_fn(*args, **kwargs)
        return wrapper
    return decorator


# =============================================================================
# Timing helpers
# =============================================================================

@contextmanager
def timer(label: str = "operation") -> Generator[None, None, None]:
    """
    Context manager that logs elapsed time for a block.

    Usage
    -----
    with timer("port scan"):
        do_port_scan()
    """
    start = time.perf_counter()
    try:
        yield
    finally:
        elapsed = time.perf_counter() - start
        logger.debug(f"{label} completed in {elapsed:.2f}s")


def rate_limited(rps: float):
    """
    Simple per-function rate limiter.

    Usage
    -----
    @rate_limited(rps=5)
    def query_api(url):
        ...
    """
    min_interval = 1.0 / rps
    last_called: list[float] = [0.0]

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            elapsed = time.perf_counter() - last_called[0]
            sleep_for = min_interval - elapsed
            if sleep_for > 0:
                time.sleep(sleep_for)
            result = fn(*args, **kwargs)
            last_called[0] = time.perf_counter()
            return result
        return wrapper
    return decorator


# =============================================================================
# Formatting / display helpers
# =============================================================================

def severity_summary(findings: list[Finding]) -> dict[str, int]:
    """Return a {severity_label: count} summary dict."""
    summary: dict[str, int] = {s.value: 0 for s in Severity}
    for f in findings:
        summary[f.severity.value] += 1
    return summary


def print_banner(version: str = "1.0.0") -> None:
    """Print the ModuScan ASCII banner to the terminal."""
    banner = rf"""
[bold red]
  __  __           _       _____
 |  \/  |         | |     / ____|
 | \  / | ___   __| |_   | (___   ___ __ _ _ __
 | |\/| |/ _ \ / _` | | | |\___ \ / __/ _` | '_ \\
 | |  | | (_) | (_| | |_| |____) | (_| (_| | | | |
 |_|  |_|\___/ \__,_|\__,_|_____/ \___\__,_|_| |_|
[/bold red]
[dim]  Modular Vulnerability Scanner  ·  v{version}  ·  by Silence[/dim]
    """
    console.print(banner)


def truncate(text: str, max_len: int = 80) -> str:
    """Truncate *text* to *max_len* characters with an ellipsis."""
    return text if len(text) <= max_len else text[:max_len - 3] + "..."


def sanitize_filename(name: str) -> str:
    """Replace characters unsafe in filenames with underscores."""
    return re.sub(r'[\\/:*?"<>|]', "_", name)


def utcnow_iso() -> str:
    """Return current UTC time as ISO-8601 string."""
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
