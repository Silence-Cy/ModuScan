"""
modules/web_scanner.py
======================
Modular web application vulnerability scanner for ModuScan.

Built-in checks (each is a self-contained CheckPlugin subclass)
----------------------------------------------------------------
  SQLi          — Error-based & time-based blind SQL injection detection
  XSS           — Reflected XSS via GET/POST parameter injection
  DirTraversal  — Path traversal / LFI via URL path and parameters
  OpenRedirect  — Open redirect via common redirect parameters
  SensitiveFiles— Probes for exposed admin panels, backups, config files,
                  git repos, env files, and hundreds of other paths
  SecurityHeaders — Audits HTTP response headers against best-practice policy
  CORS          — Misconfigured CORS (wildcard, arbitrary origin reflection)

Optional / Advanced
-------------------
  ZAP           — OWASP ZAP API integration (active + passive scan);
                  auto-enabled when ZAP_API_URL env var is set

Plugin system
-------------
All checks inherit from CheckPlugin and expose one method:
    run(ctx: ScanContext) -> list[Finding]

Adding a new check requires:
  1. Subclass CheckPlugin
  2. Implement run()
  3. Register in REGISTRY at the bottom of this file

Author : Silence
"""

from __future__ import annotations

import abc
import asyncio
import os
import re
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, Iterator, Optional
from urllib.parse import urlencode, urljoin, urlparse, urlunparse, parse_qs, urlencode

import requests
from bs4 import BeautifulSoup
from loguru import logger
from requests.adapters import HTTPAdapter
from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
)
from urllib3.util.retry import Retry

from config import Config, default_config
from modules.utils import (
    Finding,
    Severity,
    build_session,
    timer,
    truncate,
)

console    = Console()
MODULE_NAME = "web_scanner"

# ── ZAP optional import ───────────────────────────────────────────────────────
try:
    from zapv2 import ZAPv2  # type: ignore
    _ZAP_AVAILABLE = True
except ImportError:
    _ZAP_AVAILABLE = False


# =============================================================================
# Scan context — passed to every plugin
# =============================================================================

@dataclass
class ScanContext:
    """
    Shared state injected into every CheckPlugin.run() call.

    Holds the normalised base URL, a pre-configured requests.Session,
    discovered links/forms from the crawler, and the full Config object.
    """
    base_url:   str
    target:     str                            # raw user-supplied target
    session:    requests.Session
    cfg:        Config

    # Populated by the crawler before checks run
    links:      list[str]                      = field(default_factory=list)
    forms:      list[dict]                     = field(default_factory=list)
    # Populated incrementally — all checks can read previous findings
    findings:   list[Finding]                  = field(default_factory=list)

    # Convenience
    @property
    def timeout(self) -> float:
        return self.cfg.network.http_timeout

    def get(self, url: str, **kw) -> Optional[requests.Response]:
        """Safe GET — returns None on any transport error."""
        try:
            return self.session.get(url, timeout=self.timeout, **kw)
        except requests.RequestException as exc:
            logger.debug(f"GET {url} failed: {exc}")
            return None

    def post(self, url: str, **kw) -> Optional[requests.Response]:
        """Safe POST — returns None on any transport error."""
        try:
            return self.session.post(url, timeout=self.timeout, **kw)
        except requests.RequestException as exc:
            logger.debug(f"POST {url} failed: {exc}")
            return None


# =============================================================================
# Plugin base class
# =============================================================================

class CheckPlugin(abc.ABC):
    """
    Base class for all web vulnerability checks.

    Every subclass must implement run() and set the class-level
    name / description / enabled_by attributes.
    """

    #: Short machine-readable name (used in tags and logs)
    name:        str = "base"
    #: Human label shown in progress output
    description: str = "Base check"
    #: Config attribute that gates this check (e.g. "check_sqli")
    enabled_by:  str = ""

    def is_enabled(self, cfg: Config) -> bool:
        """Return True if this check should run per current config."""
        if not self.enabled_by:
            return True
        return bool(getattr(cfg.web, self.enabled_by, True))

    @abc.abstractmethod
    def run(self, ctx: ScanContext) -> list[Finding]:
        """Execute the check and return zero or more Findings."""

    # ── Helpers shared by all plugins ─────────────────────────────────────────

    @staticmethod
    def _finding(
        title:       str,
        severity:    Severity,
        description: str,
        url:         str,
        evidence:    str   = "",
        remediation: str   = "",
        cvss_score:  float = 0.0,
        cve_ids:     list[str] | None = None,
        references:  list[str] | None = None,
        tags:        list[str] | None = None,
        raw:         dict  | None = None,
    ) -> Finding:
        return Finding(
            title       = title,
            severity    = severity,
            description = description,
            target      = url,
            module      = MODULE_NAME,
            evidence    = evidence,
            remediation = remediation,
            cvss_score  = cvss_score,
            cve_ids     = cve_ids  or [],
            references  = references or [],
            tags        = (tags or []) + [MODULE_NAME, "web"],
            raw         = raw or {},
        )

    @staticmethod
    def _inject_param(url: str, param: str, payload: str) -> str:
        """Return a copy of *url* with *param* set to *payload*."""
        parsed = urlparse(url)
        qs     = parse_qs(parsed.query, keep_blank_values=True)
        qs[param] = [payload]
        new_query = urlencode(qs, doseq=True)
        return urlunparse(parsed._replace(query=new_query))

    @staticmethod
    def _inject_all_params(url: str, payload: str) -> list[tuple[str, str]]:
        """
        Yield (modified_url, param_name) for every query parameter in *url*,
        each with that param replaced by *payload*.
        """
        parsed = urlparse(url)
        qs     = parse_qs(parsed.query, keep_blank_values=True)
        results = []
        for param in qs:
            results.append((
                CheckPlugin._inject_param(url, param, payload),
                param,
            ))
        return results


# =============================================================================
# Payload libraries
# =============================================================================

SQLI_ERROR_PAYLOADS: list[str] = [
    "'",
    "''",
    "`",
    "' OR '1'='1",
    "' OR 1=1--",
    "\" OR \"1\"=\"1",
    "' OR 1=1#",
    "1' ORDER BY 1--",
    "1' ORDER BY 999--",
    "' AND SLEEP(0)--",
    "1; SELECT 1",
    "') OR ('1'='1",
    "' UNION SELECT NULL--",
    "' UNION SELECT NULL,NULL--",
    "admin'--",
    "1' AND '1'='1",
]

SQLI_TIME_PAYLOADS: list[tuple[str, float]] = [
    # (payload, expected_delay_seconds)
    ("' AND SLEEP(5)-- -",        5.0),
    ("1; WAITFOR DELAY '0:0:5'",  5.0),   # MSSQL
    ("' OR SLEEP(5)-- -",         5.0),
    ("1' AND SLEEP(5) AND '1'='1", 5.0),
    ("'; SELECT pg_sleep(5)--",   5.0),   # PostgreSQL
]

SQLI_ERROR_SIGNATURES: list[str] = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "syntax error",
    "pg_query()",
    "supplied argument is not a valid mysql",
    "microsoft ole db provider for sql server",
    "ora-01756",                   # Oracle
    "odbc sql server driver",
    "sqlite_exception",
    "unterminated string literal",
    "column count doesn't match",
    "divided by zero",
    "invalid query",
    "sql syntax.*mysql",
]

XSS_PAYLOADS: list[str] = [
    '<script>alert("xss")</script>',
    '<img src=x onerror=alert(1)>',
    '"><script>alert(1)</script>',
    "'><script>alert(1)</script>",
    '<svg onload=alert(1)>',
    '<body onload=alert(1)>',
    'javascript:alert(1)',
    '<iframe src="javascript:alert(1)">',
    '"><img src=x onerror=alert(document.cookie)>',
    "';alert(1)//",
    '"><svg/onload=alert(1)>',
    '<details/open/ontoggle=alert(1)>',
    '<<SCRIPT>alert("xss");//<</SCRIPT>',
    '<scr<script>ipt>alert(1)</scr</script>ipt>',  # filter bypass
]

DIR_TRAVERSAL_PAYLOADS: list[str] = [
    "../etc/passwd",
    "../../etc/passwd",
    "../../../etc/passwd",
    "../../../../etc/passwd",
    "../../../../../etc/passwd",
    "..%2Fetc%2Fpasswd",
    "..%252Fetc%252Fpasswd",
    "....//etc/passwd",
    "....\\\\etc\\\\passwd",
    "%2e%2e%2fetc%2fpasswd",
    "%2e%2e/%2e%2e/%2e%2e/etc/passwd",
    "..%c0%afetc%c0%afpasswd",             # UTF-8 overlong
    "/etc/passwd",
    "C:\\Windows\\System32\\drivers\\etc\\hosts",
    "..\\..\\..\\Windows\\System32\\drivers\\etc\\hosts",
]

DIR_TRAVERSAL_SIGNATURES: list[str] = [
    "root:x:",                 # /etc/passwd
    "root:!:",
    "[boot loader]",           # boot.ini
    "localhost",               # hosts file
    "<BODY>",                  # Windows system files
    "microsoft windows",
    "operating system",
    "127.0.0.1",
]

OPEN_REDIRECT_PARAMS: list[str] = [
    "redirect", "redirect_url", "redirect_uri", "redirectUrl", "redirectUri",
    "return",   "return_url",   "returnUrl",    "returnTo",
    "next",     "next_url",     "nextUrl",
    "url",      "goto",         "go",
    "link",     "target",       "destination",  "dest",
    "continue", "ref",          "referrer",
    "forward",  "location",     "out",
    "view",     "from",         "to",
]

OPEN_REDIRECT_PAYLOADS: list[str] = [
    "https://evil.com",
    "//evil.com",
    "////evil.com",
    "https:evil.com",
    "/\\evil.com",
    "///evil.com/%2F..",
    "\x00https://evil.com",
    "https://evil%E3%80%82com",  # Unicode dot bypass
    "https://[::ffff:7f00:1]",   # IPv6 localhost bypass attempt
]

SENSITIVE_PATHS: list[tuple[str, str, Severity, float]] = [
    # (path, description, severity, cvss)
    # ── Admin panels ──────────────────────────────────────────────────────────
    ("/admin",             "Admin panel",                  Severity.HIGH,     7.5),
    ("/admin/",            "Admin panel",                  Severity.HIGH,     7.5),
    ("/administrator",     "Administrator panel",          Severity.HIGH,     7.5),
    ("/wp-admin/",         "WordPress admin panel",        Severity.HIGH,     7.5),
    ("/wp-login.php",      "WordPress login",              Severity.MEDIUM,   5.3),
    ("/admin/login",       "Admin login page",             Severity.MEDIUM,   5.3),
    ("/phpmyadmin/",       "phpMyAdmin interface",         Severity.CRITICAL, 9.8),
    ("/pma/",              "phpMyAdmin (short path)",      Severity.CRITICAL, 9.8),
    ("/myadmin/",          "MySQL admin",                  Severity.CRITICAL, 9.8),
    ("/cpanel",            "cPanel",                       Severity.HIGH,     7.5),
    ("/webmail",           "Webmail interface",            Severity.MEDIUM,   5.3),
    ("/panel",             "Generic panel",                Severity.MEDIUM,   4.3),
    ("/controlpanel",      "Control panel",                Severity.HIGH,     7.5),
    # ── Config / credentials ──────────────────────────────────────────────────
    ("/.env",              ".env file (credentials)",      Severity.CRITICAL, 9.8),
    ("/.env.local",        ".env.local file",              Severity.CRITICAL, 9.8),
    ("/.env.production",   ".env.production file",         Severity.CRITICAL, 9.8),
    ("/.env.backup",       ".env.backup file",             Severity.CRITICAL, 9.8),
    ("/config.php",        "PHP config file",              Severity.HIGH,     8.1),
    ("/config.json",       "JSON config file",             Severity.HIGH,     8.1),
    ("/config.yml",        "YAML config file",             Severity.HIGH,     8.1),
    ("/config.yaml",       "YAML config file",             Severity.HIGH,     8.1),
    ("/settings.py",       "Django settings",              Severity.HIGH,     8.1),
    ("/application.properties", "Spring app properties",  Severity.HIGH,     8.1),
    ("/web.config",        "ASP.NET web.config",           Severity.HIGH,     8.1),
    ("/database.yml",      "Rails database config",        Severity.HIGH,     8.1),
    ("/wp-config.php",     "WordPress config",             Severity.CRITICAL, 9.8),
    ("/LocalSettings.php", "MediaWiki config",             Severity.HIGH,     8.1),
    # ── Version control ───────────────────────────────────────────────────────
    ("/.git/HEAD",         "Git repository exposed",       Severity.HIGH,     7.5),
    ("/.git/config",       "Git config exposed",           Severity.HIGH,     7.5),
    ("/.svn/entries",      "SVN repository exposed",       Severity.HIGH,     7.5),
    ("/.hg/",              "Mercurial repository",         Severity.HIGH,     7.5),
    ("/.bzr/",             "Bazaar repository",            Severity.HIGH,     7.5),
    # ── Backups ───────────────────────────────────────────────────────────────
    ("/backup/",           "Backup directory",             Severity.HIGH,     7.5),
    ("/backup.zip",        "Backup archive (zip)",         Severity.CRITICAL, 9.8),
    ("/backup.tar.gz",     "Backup archive (tar.gz)",      Severity.CRITICAL, 9.8),
    ("/backup.sql",        "Database backup (sql)",        Severity.CRITICAL, 9.8),
    ("/db.sql",            "Database dump",                Severity.CRITICAL, 9.8),
    ("/dump.sql",          "Database dump",                Severity.CRITICAL, 9.8),
    ("/site.tar.gz",       "Site archive",                 Severity.CRITICAL, 9.8),
    ("/www.zip",           "Site archive (www.zip)",       Severity.CRITICAL, 9.8),
    # ── Logs ─────────────────────────────────────────────────────────────────
    ("/logs/",             "Log directory",                Severity.MEDIUM,   5.3),
    ("/log/",              "Log directory",                Severity.MEDIUM,   5.3),
    ("/error.log",         "Error log",                    Severity.MEDIUM,   5.3),
    ("/access.log",        "Access log",                   Severity.MEDIUM,   5.3),
    ("/debug.log",         "Debug log",                    Severity.MEDIUM,   5.3),
    ("/app.log",           "Application log",              Severity.MEDIUM,   5.3),
    # ── API / docs ────────────────────────────────────────────────────────────
    ("/api/",              "API endpoint exposed",         Severity.LOW,      3.1),
    ("/api/v1/",           "API v1 endpoint",              Severity.LOW,      3.1),
    ("/swagger/",          "Swagger UI (API docs)",        Severity.MEDIUM,   5.3),
    ("/swagger-ui.html",   "Swagger UI",                   Severity.MEDIUM,   5.3),
    ("/openapi.json",      "OpenAPI spec",                 Severity.LOW,      3.1),
    ("/api/swagger.json",  "API Swagger spec",             Severity.LOW,      3.1),
    ("/graphql",           "GraphQL endpoint",             Severity.MEDIUM,   5.3),
    ("/graphiql",          "GraphiQL IDE exposed",         Severity.HIGH,     7.5),
    # ── Server info ───────────────────────────────────────────────────────────
    ("/server-status",     "Apache server-status",         Severity.MEDIUM,   5.3),
    ("/server-info",       "Apache server-info",           Severity.MEDIUM,   5.3),
    ("/nginx_status",      "nginx status page",            Severity.LOW,      3.7),
    ("/info.php",          "PHP info page",                Severity.HIGH,     7.5),
    ("/phpinfo.php",       "PHP info page",                Severity.HIGH,     7.5),
    ("/test.php",          "Test PHP file",                Severity.MEDIUM,   5.3),
    ("/_profiler/",        "Symfony profiler",             Severity.HIGH,     7.5),
    ("/actuator",          "Spring Boot actuator",         Severity.HIGH,     7.5),
    ("/actuator/health",   "Spring Boot health endpoint",  Severity.MEDIUM,   5.3),
    ("/actuator/env",      "Spring Boot env (secrets!)",   Severity.CRITICAL, 9.8),
    ("/actuator/dump",     "Spring Boot thread dump",      Severity.HIGH,     7.5),
    ("/metrics",           "Metrics endpoint",             Severity.LOW,      3.7),
    ("/health",            "Health check endpoint",        Severity.INFO,     0.0),
    # ── Common CMS / framework ────────────────────────────────────────────────
    ("/xmlrpc.php",        "WordPress XML-RPC",            Severity.MEDIUM,   5.3),
    ("/wp-json/",          "WordPress REST API",           Severity.LOW,      3.1),
    ("/wp-content/uploads/","WP uploads directory",        Severity.LOW,      3.7),
    ("/joomla/",           "Joomla CMS",                   Severity.LOW,      3.1),
    ("/Magento/",          "Magento admin",                Severity.HIGH,     7.5),
    ("/index.php/admin",   "Generic PHP admin",            Severity.HIGH,     7.5),
    # ── Sensitive files ───────────────────────────────────────────────────────
    ("/robots.txt",        "Robots.txt (path disclosure)", Severity.INFO,     0.0),
    ("/sitemap.xml",       "Sitemap (path disclosure)",    Severity.INFO,     0.0),
    ("/.htaccess",         ".htaccess exposed",            Severity.MEDIUM,   5.3),
    ("/.htpasswd",         ".htpasswd (credentials)",      Severity.CRITICAL, 9.8),
    ("/composer.json",     "Composer manifest",            Severity.LOW,      3.1),
    ("/package.json",      "Node package manifest",        Severity.LOW,      3.1),
    ("/Gemfile",           "Ruby Gemfile",                 Severity.LOW,      3.1),
    ("/requirements.txt",  "Python requirements",          Severity.INFO,     0.0),
    ("/.DS_Store",         "macOS DS_Store metadata",      Severity.LOW,      3.7),
    ("/Thumbs.db",         "Windows Thumbs.db",            Severity.LOW,      3.7),
    ("/crossdomain.xml",   "Flash crossdomain policy",     Severity.LOW,      3.7),
    ("/clientaccesspolicy.xml", "Silverlight access policy", Severity.LOW,   3.7),
    # ── SSH / keys ────────────────────────────────────────────────────────────
    ("/.ssh/id_rsa",       "Private SSH key exposed",      Severity.CRITICAL, 10.0),
    ("/.ssh/id_dsa",       "Private SSH key exposed",      Severity.CRITICAL, 10.0),
    ("/id_rsa",            "Private SSH key exposed",      Severity.CRITICAL, 10.0),
    ("/server.key",        "TLS private key exposed",      Severity.CRITICAL, 10.0),
    ("/private.key",       "Private key exposed",          Severity.CRITICAL, 10.0),
]

# Security response headers — (header_name, expected_value_re, severity, description)
SECURITY_HEADERS: list[tuple[str, Optional[str], Severity, str]] = [
    (
        "Strict-Transport-Security",
        r"max-age=\d+",
        Severity.HIGH,
        "HTTP Strict Transport Security (HSTS) missing — allows SSL stripping attacks.",
    ),
    (
        "Content-Security-Policy",
        None,
        Severity.MEDIUM,
        "Content-Security-Policy missing — increases XSS risk.",
    ),
    (
        "X-Content-Type-Options",
        r"nosniff",
        Severity.MEDIUM,
        "X-Content-Type-Options missing — allows MIME-type sniffing.",
    ),
    (
        "X-Frame-Options",
        r"DENY|SAMEORIGIN",
        Severity.MEDIUM,
        "X-Frame-Options missing — page may be embedded in iframes (clickjacking).",
    ),
    (
        "Referrer-Policy",
        None,
        Severity.LOW,
        "Referrer-Policy missing — referrer header may leak sensitive URLs.",
    ),
    (
        "Permissions-Policy",
        None,
        Severity.LOW,
        "Permissions-Policy missing — browser features not restricted.",
    ),
    (
        "X-XSS-Protection",
        r"1; mode=block",
        Severity.LOW,
        "X-XSS-Protection missing or not set to block mode (legacy browsers).",
    ),
    (
        "Cache-Control",
        r"no-store|private",
        Severity.LOW,
        "Cache-Control may allow caching of sensitive content.",
    ),
]


# =============================================================================
# Crawler — discovers links and forms before checks run
# =============================================================================

def crawl(ctx: ScanContext, max_depth: int = 2) -> None:
    """
    Lightweight BFS crawler.  Stays within the same origin as ctx.base_url.
    Populates ctx.links and ctx.forms in-place.
    """
    origin  = "{0.scheme}://{0.netloc}".format(urlparse(ctx.base_url))
    visited: set[str] = set()
    queue:   list[tuple[str, int]] = [(ctx.base_url, 0)]

    while queue:
        url, depth = queue.pop(0)
        if url in visited or depth > max_depth:
            continue
        visited.add(url)

        resp = ctx.get(url, allow_redirects=True)
        if not resp or "text/html" not in resp.headers.get("Content-Type", ""):
            continue

        soup = BeautifulSoup(resp.text, "html.parser")

        # Collect anchor links
        for tag in soup.find_all("a", href=True):
            href = urljoin(url, tag["href"])
            if href.startswith(origin) and href not in visited:
                queue.append((href, depth + 1))
                ctx.links.append(href)

        # Collect forms
        for form in soup.find_all("form"):
            action = urljoin(url, form.get("action", url))
            method = (form.get("method", "GET")).upper()
            inputs = {}
            for inp in form.find_all(["input", "textarea", "select"]):
                name  = inp.get("name")
                value = inp.get("value", "test")
                if name:
                    inputs[name] = value
            ctx.forms.append({
                "action": action,
                "method": method,
                "inputs": inputs,
                "source_url": url,
            })

    logger.debug(
        f"[{MODULE_NAME}] Crawler: {len(visited)} pages, "
        f"{len(ctx.links)} links, {len(ctx.forms)} forms"
    )


# =============================================================================
# Check plugins
# =============================================================================

class SqlInjectionCheck(CheckPlugin):
    """
    SQL injection check — error-based and time-based blind.

    Strategy
    --------
    1. For every URL with query parameters, inject each SQLI_ERROR_PAYLOAD
       into each parameter and look for database error strings in the response.
    2. For time-based, inject sleep payloads and measure elapsed time.
    3. Also submits discovered HTML forms with SQLi payloads.
    """

    name        = "sqli"
    description = "SQL Injection"
    enabled_by  = "check_sqli"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        tested:   set[str]      = set()

        urls_to_test = self._collect_urls(ctx)

        for url in urls_to_test:
            findings.extend(self._test_error_based(ctx, url, tested))
            findings.extend(self._test_time_based(ctx, url, tested))

        findings.extend(self._test_forms(ctx))
        return findings

    def _collect_urls(self, ctx: ScanContext) -> list[str]:
        """Gather URLs that have at least one query parameter."""
        candidates = [ctx.base_url] + ctx.links
        return [u for u in candidates if "?" in u and "=" in u]

    def _test_error_based(
        self,
        ctx:    ScanContext,
        url:    str,
        tested: set[str],
    ) -> list[Finding]:
        findings: list[Finding] = []
        for payload in SQLI_ERROR_PAYLOADS:
            for injected_url, param in self._inject_all_params(url, payload):
                key = f"sqli_err:{injected_url}"
                if key in tested:
                    continue
                tested.add(key)

                resp = ctx.get(injected_url, allow_redirects=False)
                if resp is None:
                    continue

                body_lower = resp.text.lower()
                for sig in SQLI_ERROR_SIGNATURES:
                    if sig in body_lower:
                        findings.append(self._finding(
                            title       = "SQL Injection — Error-Based",
                            severity    = Severity.CRITICAL,
                            description = (
                                f"Parameter '{param}' is vulnerable to error-based SQL "
                                "injection. A database error was returned in the response."
                            ),
                            url         = injected_url,
                            evidence    = (
                                f"Payload: {payload!r}\n"
                                f"Signature matched: {sig!r}\n"
                                f"Response snippet: {truncate(resp.text, 200)}"
                            ),
                            remediation = (
                                "Use parameterised queries / prepared statements. "
                                "Never concatenate user input into SQL strings. "
                                "Enable strict error handling to suppress DB errors."
                            ),
                            cvss_score  = 9.8,
                            references  = [
                                "https://owasp.org/www-community/attacks/SQL_Injection",
                                "https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html",
                            ],
                            tags        = ["sqli", "error-based", f"param:{param}"],
                            raw         = {"param": param, "payload": payload, "signature": sig},
                        ))
                        return findings  # One confirmed finding per URL is enough
        return findings

    def _test_time_based(
        self,
        ctx:    ScanContext,
        url:    str,
        tested: set[str],
    ) -> list[Finding]:
        findings: list[Finding] = []
        for payload, expected_delay in SQLI_TIME_PAYLOADS:
            for injected_url, param in self._inject_all_params(url, payload):
                key = f"sqli_time:{injected_url}"
                if key in tested:
                    continue
                tested.add(key)

                start = time.monotonic()
                resp  = ctx.get(injected_url, allow_redirects=False)
                elapsed = time.monotonic() - start

                if resp is None:
                    continue
                if elapsed >= expected_delay * 0.85:  # 15% tolerance
                    findings.append(self._finding(
                        title       = "SQL Injection — Time-Based Blind",
                        severity    = Severity.CRITICAL,
                        description = (
                            f"Parameter '{param}' appears vulnerable to time-based "
                            f"blind SQL injection. Response delayed {elapsed:.2f}s "
                            f"(expected ≥ {expected_delay}s)."
                        ),
                        url         = injected_url,
                        evidence    = (
                            f"Payload: {payload!r}\n"
                            f"Elapsed: {elapsed:.2f}s (threshold: {expected_delay}s)"
                        ),
                        remediation = (
                            "Use parameterised queries. "
                            "Disable stacked queries where the DB allows it."
                        ),
                        cvss_score  = 9.8,
                        tags        = ["sqli", "time-based", f"param:{param}"],
                        raw         = {"param": param, "payload": payload, "elapsed": elapsed},
                    ))
                    return findings
        return findings

    def _test_forms(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for form in ctx.forms:
            for payload in SQLI_ERROR_PAYLOADS[:5]:   # shorter set for forms
                data = {k: payload for k in form["inputs"]}
                if form["method"] == "POST":
                    resp = ctx.post(form["action"], data=data, allow_redirects=False)
                else:
                    resp = ctx.get(form["action"], params=data, allow_redirects=False)

                if resp is None:
                    continue
                body_lower = resp.text.lower()
                for sig in SQLI_ERROR_SIGNATURES:
                    if sig in body_lower:
                        findings.append(self._finding(
                            title       = "SQL Injection — Form (Error-Based)",
                            severity    = Severity.CRITICAL,
                            description = (
                                f"Form at {form['action']} is vulnerable to error-based "
                                "SQL injection via the submitted parameters."
                            ),
                            url         = form["action"],
                            evidence    = (
                                f"Payload: {payload!r}\nSignature: {sig!r}\n"
                                f"Snippet: {truncate(resp.text, 200)}"
                            ),
                            remediation = "Use parameterised queries for all form submissions.",
                            cvss_score  = 9.8,
                            tags        = ["sqli", "form"],
                            raw         = {"form": form, "payload": payload},
                        ))
                        return findings
        return findings


# ─────────────────────────────────────────────────────────────────────────────

class XssCheck(CheckPlugin):
    """
    Reflected XSS check.

    Injects payloads into every GET parameter and form field,
    then searches the response body for the unencoded payload.
    """

    name        = "xss"
    description = "Cross-Site Scripting (XSS)"
    enabled_by  = "check_xss"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        tested:   set[str]      = set()

        # Test URL parameters
        for url in [ctx.base_url] + ctx.links:
            if "?" not in url:
                continue
            for payload in XSS_PAYLOADS:
                for injected, param in self._inject_all_params(url, payload):
                    key = f"xss:{injected}"
                    if key in tested:
                        continue
                    tested.add(key)

                    resp = ctx.get(injected, allow_redirects=True)
                    if resp is None:
                        continue

                    # Check unencoded reflection in body
                    if payload.lower() in resp.text.lower():
                        findings.append(self._finding(
                            title       = "Reflected XSS Detected",
                            severity    = Severity.HIGH,
                            description = (
                                f"Parameter '{param}' reflects XSS payloads unencoded "
                                "in the HTML response. An attacker can craft a URL that "
                                "executes arbitrary JavaScript in the victim's browser."
                            ),
                            url         = injected,
                            evidence    = (
                                f"Payload: {payload!r} reflected in response\n"
                                f"Parameter: {param}"
                            ),
                            remediation = (
                                "HTML-encode all user-controlled output. "
                                "Implement a strict Content-Security-Policy. "
                                "Use a framework that auto-escapes template output."
                            ),
                            cvss_score  = 6.1,
                            references  = ["https://owasp.org/www-community/attacks/xss/"],
                            tags        = ["xss", "reflected", f"param:{param}"],
                            raw         = {"param": param, "payload": payload},
                        ))
                        return findings   # One confirmed XSS is enough per URL

        # Test forms
        for form in ctx.forms:
            for payload in XSS_PAYLOADS[:6]:
                data = {k: payload for k in form["inputs"]}
                if form["method"] == "POST":
                    resp = ctx.post(form["action"], data=data)
                else:
                    resp = ctx.get(form["action"], params=data)

                if resp and payload.lower() in resp.text.lower():
                    findings.append(self._finding(
                        title       = "Reflected XSS in Form",
                        severity    = Severity.HIGH,
                        description = (
                            f"Form at {form['action']} reflects XSS payloads unencoded."
                        ),
                        url         = form["action"],
                        evidence    = f"Payload: {payload!r}",
                        remediation = "HTML-encode all user-controlled output.",
                        cvss_score  = 6.1,
                        tags        = ["xss", "form"],
                        raw         = {"form": form, "payload": payload},
                    ))
                    break

        return findings


# ─────────────────────────────────────────────────────────────────────────────

class DirectoryTraversalCheck(CheckPlugin):
    """
    Path traversal / Local File Inclusion (LFI) check.

    Tests both URL path segments and query parameters.
    """

    name        = "lfi"
    description = "Directory Traversal / LFI"
    enabled_by  = "check_lfi"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        tested:   set[str]      = set()

        # Test file-like params (e.g. ?page=, ?file=, ?include=)
        file_params = re.compile(
            r"^(file|page|include|path|doc|document|load|read|template|"
            r"view|content|folder|dir|route)$",
            re.IGNORECASE,
        )

        for url in [ctx.base_url] + ctx.links:
            parsed = urlparse(url)
            qs     = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            target_params = [p for p in qs if file_params.match(p)] or list(qs.keys())

            for param in target_params:
                for payload in DIR_TRAVERSAL_PAYLOADS:
                    injected = self._inject_param(url, param, payload)
                    key = f"lfi:{injected}"
                    if key in tested:
                        continue
                    tested.add(key)

                    resp = ctx.get(injected, allow_redirects=False)
                    if resp is None:
                        continue

                    for sig in DIR_TRAVERSAL_SIGNATURES:
                        if sig.lower() in resp.text.lower():
                            findings.append(self._finding(
                                title       = "Directory Traversal / LFI",
                                severity    = Severity.HIGH,
                                description = (
                                    f"Parameter '{param}' is vulnerable to path traversal. "
                                    "Sensitive server files may be readable."
                                ),
                                url         = injected,
                                evidence    = (
                                    f"Payload: {payload!r}\n"
                                    f"Signature: {sig!r}\n"
                                    f"Snippet: {truncate(resp.text, 200)}"
                                ),
                                remediation = (
                                    "Validate and sanitise file paths. "
                                    "Use allow-lists for permitted files. "
                                    "Resolve canonical paths and reject anything "
                                    "outside the webroot."
                                ),
                                cvss_score  = 7.5,
                                references  = [
                                    "https://owasp.org/www-community/attacks/Path_Traversal"
                                ],
                                tags        = ["lfi", "traversal", f"param:{param}"],
                                raw         = {"param": param, "payload": payload, "sig": sig},
                            ))
                            return findings
        return findings


# ─────────────────────────────────────────────────────────────────────────────

class OpenRedirectCheck(CheckPlugin):
    """
    Open redirect check.

    Probes common redirect parameters at the base URL and all discovered
    links with external redirect payloads, checking for 3xx responses
    pointing to the evil domain.
    """

    name        = "open_redirect"
    description = "Open Redirect"
    enabled_by  = "check_open_redirect"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        tested:   set[str]      = set()

        urls = [ctx.base_url] + ctx.links

        for url in urls:
            # Inject known redirect param names that aren't in the URL
            for rp in OPEN_REDIRECT_PARAMS:
                for payload in OPEN_REDIRECT_PAYLOADS:
                    injected = self._inject_param(url + (
                        "&" if "?" in url else "?"), rp, payload)
                    key = f"redir:{rp}:{payload}:{url}"
                    if key in tested:
                        continue
                    tested.add(key)

                    resp = ctx.get(injected, allow_redirects=False)
                    if resp is None:
                        continue

                    if resp.status_code in (301, 302, 303, 307, 308):
                        location = resp.headers.get("Location", "")
                        if "evil.com" in location or location.startswith("//evil"):
                            findings.append(self._finding(
                                title       = "Open Redirect",
                                severity    = Severity.MEDIUM,
                                description = (
                                    f"Parameter '{rp}' at {url} allows open redirect "
                                    "to an attacker-controlled domain. Can be used in "
                                    "phishing attacks."
                                ),
                                url         = injected,
                                evidence    = (
                                    f"Payload: {payload!r}\n"
                                    f"Redirect Location: {location}"
                                ),
                                remediation = (
                                    "Validate redirect targets against an allow-list. "
                                    "Reject URLs with external hosts. "
                                    "Use relative paths for internal redirects."
                                ),
                                cvss_score  = 6.1,
                                references  = [
                                    "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"
                                ],
                                tags        = ["open-redirect", f"param:{rp}"],
                                raw         = {"param": rp, "payload": payload, "location": location},
                            ))
                            return findings
        return findings


# ─────────────────────────────────────────────────────────────────────────────

class SensitiveFilesCheck(CheckPlugin):
    """
    Probes for exposed sensitive files, directories, and admin panels.

    Sends HEAD requests first (lightweight); only falls back to GET when
    HEAD returns a non-2xx or when body content is needed for confirmation.
    """

    name        = "sensitive_files"
    description = "Sensitive File / Path Exposure"
    enabled_by  = ""   # always enabled

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        base = ctx.base_url.rstrip("/")

        def _probe(path_info: tuple) -> Optional[Finding]:
            path, desc, severity, cvss = path_info
            url = base + path
            try:
                # Prefer HEAD — fewer bytes, no body needed
                resp = ctx.session.head(
                    url,
                    timeout=ctx.timeout,
                    allow_redirects=False,
                )
                # Some servers return 405 for HEAD — fall back to GET
                if resp.status_code == 405:
                    resp = ctx.get(url, allow_redirects=False)
            except requests.RequestException:
                return None

            if resp is None or resp.status_code not in (200, 403):
                return None

            status_note = (
                "accessible (200)" if resp.status_code == 200
                else "exists but access is restricted (403 — may still be exploitable)"
            )
            return self._finding(
                title       = f"Exposed: {desc} [{path}]",
                severity    = severity if resp.status_code == 200 else Severity.LOW,
                description = f"{desc} found at {url} — {status_note}.",
                url         = url,
                evidence    = f"HTTP {resp.status_code} for {url}",
                remediation = (
                    f"Remove or restrict access to {path}. "
                    "Configure the web server to return 404 for sensitive paths."
                ),
                cvss_score  = cvss if resp.status_code == 200 else 3.1,
                tags        = ["exposure", "sensitive-file", path.split("/")[1]],
                raw         = {"path": path, "status": resp.status_code},
            )

        # Run probes concurrently
        max_w = min(ctx.cfg.network.max_threads, len(SENSITIVE_PATHS))
        with ThreadPoolExecutor(max_workers=max_w) as pool:
            futures = {pool.submit(_probe, p): p for p in SENSITIVE_PATHS}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    findings.append(result)

        return sorted(findings, key=lambda f: f.cvss_score, reverse=True)


# ─────────────────────────────────────────────────────────────────────────────

class SecurityHeadersCheck(CheckPlugin):
    """
    HTTP security-header audit.

    Sends a single GET to the base URL and checks response headers
    against the SECURITY_HEADERS policy table.
    """

    name        = "security_headers"
    description = "Security Header Audit"
    enabled_by  = "check_security_headers"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        resp = ctx.get(ctx.base_url, allow_redirects=True)
        if resp is None:
            return findings

        headers = {k.lower(): v for k, v in resp.headers.items()}

        for header, expected_re, severity, description in SECURITY_HEADERS:
            value = headers.get(header.lower())

            if value is None:
                findings.append(self._finding(
                    title       = f"Missing Header: {header}",
                    severity    = severity,
                    description = description,
                    url         = ctx.base_url,
                    evidence    = f"Header '{header}' is absent from the response.",
                    remediation = self._remediation(header),
                    cvss_score  = self._header_cvss(severity),
                    references  = ["https://securityheaders.com/"],
                    tags        = ["security-headers", header.lower()],
                ))
            elif expected_re and not re.search(expected_re, value, re.IGNORECASE):
                findings.append(self._finding(
                    title       = f"Weak Header: {header}",
                    severity    = Severity.LOW,
                    description = (
                        f"Header '{header}' is present but has a weak or "
                        f"non-recommended value: {value!r}."
                    ),
                    url         = ctx.base_url,
                    evidence    = f"{header}: {value}",
                    remediation = self._remediation(header),
                    cvss_score  = 3.1,
                    tags        = ["security-headers", header.lower(), "weak"],
                ))

        # Check for information-leaking headers
        for leaky in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
            val = headers.get(leaky.lower())
            if val:
                findings.append(self._finding(
                    title       = f"Information Disclosure: {leaky} Header",
                    severity    = Severity.LOW,
                    description = (
                        f"The '{leaky}' header exposes server technology details "
                        f"({val!r}), aiding attacker fingerprinting."
                    ),
                    url         = ctx.base_url,
                    evidence    = f"{leaky}: {val}",
                    remediation = f"Remove or anonymise the '{leaky}' response header.",
                    cvss_score  = 3.7,
                    tags        = ["info-disclosure", "headers", leaky.lower()],
                ))

        return findings

    @staticmethod
    def _remediation(header: str) -> str:
        remap = {
            "Strict-Transport-Security":
                "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            "Content-Security-Policy":
                "Define a strict CSP. Start with: Content-Security-Policy: default-src 'self'",
            "X-Content-Type-Options":
                "Add: X-Content-Type-Options: nosniff",
            "X-Frame-Options":
                "Add: X-Frame-Options: DENY  (or use CSP frame-ancestors)",
            "Referrer-Policy":
                "Add: Referrer-Policy: strict-origin-when-cross-origin",
            "Permissions-Policy":
                "Add: Permissions-Policy: geolocation=(), microphone=(), camera=()",
        }
        return remap.get(header, f"Configure the '{header}' response header per OWASP guidance.")

    @staticmethod
    def _header_cvss(severity: Severity) -> float:
        return {
            Severity.CRITICAL: 9.0,
            Severity.HIGH:     7.0,
            Severity.MEDIUM:   5.0,
            Severity.LOW:      3.1,
            Severity.INFO:     0.0,
        }[severity]


# ─────────────────────────────────────────────────────────────────────────────

class CorsCheck(CheckPlugin):
    """
    CORS misconfiguration check.

    Tests for:
      1. Wildcard Access-Control-Allow-Origin (*)
      2. Arbitrary origin reflection with credentials
    """

    name        = "cors"
    description = "CORS Misconfiguration"
    enabled_by  = ""   # always enabled

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        evil_origin = "https://evil-attacker.com"

        resp = ctx.get(
            ctx.base_url,
            headers={"Origin": evil_origin},
        )
        if resp is None:
            return findings

        acao  = resp.headers.get("Access-Control-Allow-Origin", "")
        acac  = resp.headers.get("Access-Control-Allow-Credentials", "").lower()

        if acao == "*":
            findings.append(self._finding(
                title       = "CORS: Wildcard Access-Control-Allow-Origin",
                severity    = Severity.MEDIUM,
                description = (
                    "The server responds with 'Access-Control-Allow-Origin: *', "
                    "allowing any origin to read the response. Sensitive APIs "
                    "should restrict origins explicitly."
                ),
                url         = ctx.base_url,
                evidence    = f"Access-Control-Allow-Origin: {acao}",
                remediation = (
                    "Replace the wildcard with an explicit allow-list of trusted origins. "
                    "Never use wildcard with Access-Control-Allow-Credentials: true."
                ),
                cvss_score  = 5.3,
                tags        = ["cors", "misconfiguration"],
            ))

        elif acao == evil_origin:
            sev   = Severity.HIGH   if acac == "true" else Severity.MEDIUM
            cvss  = 8.1             if acac == "true" else 5.3
            findings.append(self._finding(
                title       = "CORS: Arbitrary Origin Reflected"
                              + (" with Credentials" if acac == "true" else ""),
                severity    = sev,
                description = (
                    "The server reflects the attacker-controlled Origin back in "
                    "Access-Control-Allow-Origin"
                    + (" and also sends Access-Control-Allow-Credentials: true, "
                       "enabling cookie/session theft across origins."
                       if acac == "true" else ".")
                ),
                url         = ctx.base_url,
                evidence    = (
                    f"Request Origin: {evil_origin}\n"
                    f"Response ACAO: {acao}\n"
                    f"Response ACAC: {resp.headers.get('Access-Control-Allow-Credentials', 'absent')}"
                ),
                remediation = (
                    "Validate Origin against a strict allow-list before reflecting it. "
                    "Never combine a dynamic/reflected ACAO with ACAC: true."
                ),
                cvss_score  = cvss,
                references  = [
                    "https://portswigger.net/web-security/cors"
                ],
                tags        = ["cors", "origin-reflection"] + (["credentials"] if acac == "true" else []),
            ))

        return findings


# =============================================================================
# OWASP ZAP integration (optional, advanced)
# =============================================================================

class ZapCheck(CheckPlugin):
    """
    Optional OWASP ZAP integration.

    Requires:
      - ZAP running and accessible (default: http://localhost:8080)
      - python-owasp-zap-v2.4 installed  (pip install python-owasp-zap-v2.4)
      - ZAP_API_URL  env var set to ZAP's proxy address
      - ZAP_API_KEY  env var set (if ZAP API key auth is enabled)

    Workflow
    --------
    1. Open the target URL in ZAP's spider
    2. Run a passive scan (always)
    3. Optionally run an active scan (ZAP_ACTIVE_SCAN=true)
    4. Retrieve all alerts and convert them to Findings
    """

    name        = "zap"
    description = "OWASP ZAP Active/Passive Scan"
    enabled_by  = ""   # gated by _is_available() at runtime

    ZAP_URL_ENV = "ZAP_API_URL"
    ZAP_KEY_ENV = "ZAP_API_KEY"
    ZAP_ACTIVE_ENV = "ZAP_ACTIVE_SCAN"   # set to "true" to enable active scan

    # ZAP risk → ModuScan Severity
    _RISK_MAP: dict[str, tuple[Severity, float]] = {
        "High":          (Severity.HIGH,     7.5),
        "Medium":        (Severity.MEDIUM,   5.0),
        "Low":           (Severity.LOW,      3.1),
        "Informational": (Severity.INFO,     0.0),
    }

    def is_enabled(self, cfg: Config) -> bool:
        return _ZAP_AVAILABLE and bool(os.getenv(self.ZAP_URL_ENV))

    def run(self, ctx: ScanContext) -> list[Finding]:
        if not _ZAP_AVAILABLE:
            logger.warning(
                f"[{MODULE_NAME}] ZAP check skipped: "
                "install 'python-owasp-zap-v2.4' and set ZAP_API_URL."
            )
            return []

        zap_url = os.getenv(self.ZAP_URL_ENV, "http://localhost:8080")
        api_key = os.getenv(self.ZAP_KEY_ENV, "")
        active  = os.getenv(self.ZAP_ACTIVE_ENV, "false").lower() == "true"

        try:
            zap = ZAPv2(apikey=api_key, proxies={
                "http":  zap_url,
                "https": zap_url,
            })
        except Exception as exc:
            logger.error(f"[{MODULE_NAME}] Could not connect to ZAP at {zap_url}: {exc}")
            return []

        logger.info(f"[{MODULE_NAME}] ZAP connected at {zap_url}")
        target = ctx.base_url

        # ── 1. Spider ────────────────────────────────────────────────────────
        logger.info(f"[{MODULE_NAME}] ZAP spider starting on {target}")
        try:
            scan_id = zap.spider.scan(target, apikey=api_key)
            self._wait_for_zap_scan(zap.spider, scan_id, label="spider")
        except Exception as exc:
            logger.warning(f"[{MODULE_NAME}] ZAP spider error: {exc}")

        # ── 2. Passive scan (automatic after spider) ─────────────────────────
        logger.info(f"[{MODULE_NAME}] ZAP passive scan in progress…")
        try:
            self._wait_for_zap_scan(zap.pscan, label="passive")
        except Exception as exc:
            logger.warning(f"[{MODULE_NAME}] ZAP passive scan error: {exc}")

        # ── 3. Active scan (optional) ────────────────────────────────────────
        if active:
            logger.info(f"[{MODULE_NAME}] ZAP active scan starting (this may take a while)…")
            try:
                scan_id = zap.ascan.scan(target, apikey=api_key)
                self._wait_for_zap_scan(zap.ascan, scan_id, label="active")
            except Exception as exc:
                logger.warning(f"[{MODULE_NAME}] ZAP active scan error: {exc}")

        # ── 4. Retrieve alerts ───────────────────────────────────────────────
        try:
            alerts = zap.core.alerts(baseurl=target)
        except Exception as exc:
            logger.error(f"[{MODULE_NAME}] ZAP alert retrieval failed: {exc}")
            return []

        logger.info(f"[{MODULE_NAME}] ZAP returned {len(alerts)} alert(s).")
        return [self._alert_to_finding(a, target) for a in alerts]

    @staticmethod
    def _wait_for_zap_scan(scanner, scan_id=None, label: str = "scan", poll_s: float = 2.0) -> None:
        """Poll a ZAP scan until 100% complete."""
        while True:
            try:
                if label == "passive":
                    progress = int(zap_progress := scanner.records_to_scan)
                    if int(zap_progress) == 0:
                        break
                else:
                    progress = int(scanner.status(scan_id))
                    if progress >= 100:
                        break
            except Exception:
                break
            logger.debug(f"[{MODULE_NAME}] ZAP {label}: {progress}%")
            time.sleep(poll_s)

    def _alert_to_finding(self, alert: dict, target: str) -> Finding:
        risk = alert.get("risk", "Informational")
        sev, cvss = self._RISK_MAP.get(risk, (Severity.INFO, 0.0))
        return self._finding(
            title       = f"[ZAP] {alert.get('name', 'Unknown Alert')}",
            severity    = sev,
            description = alert.get("description", ""),
            url         = alert.get("url", target),
            evidence    = truncate(alert.get("evidence", ""), 300),
            remediation = alert.get("solution", ""),
            cvss_score  = cvss,
            references  = [alert.get("reference", "")],
            tags        = ["zap", risk.lower()],
            raw         = alert,
        )


# =============================================================================
# Plugin registry — ORDER MATTERS (checks run top-to-bottom)
# =============================================================================

REGISTRY: list[type[CheckPlugin]] = [
    SensitiveFilesCheck,    # Fast HEAD probes — no injection needed; run first
    SecurityHeadersCheck,   # Single request to base URL
    CorsCheck,              # Single request with spoofed Origin
    SqlInjectionCheck,      # Injection into params/forms
    XssCheck,               # Injection into params/forms
    DirectoryTraversalCheck,# Injection into file-like params
    OpenRedirectCheck,      # Append redirect params to every URL
    ZapCheck,               # Optional — only activates when ZAP_API_URL is set
]


# =============================================================================
# URL normaliser
# =============================================================================

def _ensure_scheme(target: str) -> str:
    """Ensure target has an http(s):// scheme."""
    if target.startswith(("http://", "https://")):
        return target
    return f"http://{target}"


def _build_web_session(cfg: Config) -> requests.Session:
    """Build an HTTP session tuned for web scanning (follows redirects, no SSL verify)."""
    session = build_session(cfg)
    session.verify = False          # many targets use self-signed certs
    session.max_redirects = 5
    # Silence urllib3 InsecureRequestWarning in output
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    return session


# =============================================================================
# Orchestrator
# =============================================================================

def run_checks(
    base_url: str,
    cfg:      Config = default_config,
) -> list[Finding]:
    """
    Synchronous scan entry point.

    1. Normalises URL
    2. Builds ScanContext
    3. Crawls the target (BFS, bounded by cfg.web.crawl_depth)
    4. Runs each enabled CheckPlugin in order
    5. Returns flat list of de-duplicated Findings
    """
    base_url = _ensure_scheme(base_url)
    session  = _build_web_session(cfg)
    ctx      = ScanContext(
        base_url = base_url,
        target   = base_url,
        session  = session,
        cfg      = cfg,
    )

    logger.info(f"[{MODULE_NAME}] Crawling {base_url} (depth={cfg.web.crawl_depth})…")
    with timer("web_scanner:crawl"):
        crawl(ctx, max_depth=cfg.web.crawl_depth)

    plugins  = [P() for P in REGISTRY if P().is_enabled(cfg)]
    all_findings: list[Finding] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task(
            f"[web_scanner] {len(plugins)} checks against {base_url}",
            total=len(plugins),
        )

        for plugin in plugins:
            logger.info(f"[{MODULE_NAME}] Running check: {plugin.description}")
            try:
                with timer(f"web_scanner:{plugin.name}"):
                    results = plugin.run(ctx)
                ctx.findings.extend(results)
                all_findings.extend(results)
                logger.info(
                    f"[{MODULE_NAME}] {plugin.description} → {len(results)} finding(s)"
                )
            except Exception as exc:
                logger.error(
                    f"[{MODULE_NAME}] Check '{plugin.name}' raised unexpectedly: {exc}",
                    exc_info=True,
                )
            finally:
                progress.advance(task)

    # Deduplicate by (title, target) pair
    seen:    set[tuple[str, str]] = set()
    deduped: list[Finding]        = []
    for f in all_findings:
        key = (f.title, f.target)
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    return deduped


# =============================================================================
# ModuScan orchestrator async interface
# =============================================================================

async def scan(
    target: str,
    cfg:    Config = default_config,
) -> list[Finding]:
    """
    Async entry point called by the ModuScan orchestrator.

    Runs the synchronous run_checks() in a thread pool so the event loop
    is never blocked during I/O-heavy scanning.
    """
    loop     = asyncio.get_event_loop()
    base_url = _ensure_scheme(target)

    logger.info(f"[{MODULE_NAME}] Starting web scan: {base_url}")

    with timer(f"web_scanner:{target}"):
        findings = await loop.run_in_executor(
            None, lambda: run_checks(base_url, cfg)
        )

    logger.info(
        f"[{MODULE_NAME}] Complete: {len(findings)} finding(s) for {target}"
    )
    return findings
