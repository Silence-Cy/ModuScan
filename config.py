"""
ModuScan Configuration
======================
Central configuration hub for all scanner settings, API keys,
thread pools, timeouts, and module toggles.

Loads from environment variables (.env) with sane defaults.
Override any value by setting the corresponding env var or
passing a custom config dict to Config().
"""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from dotenv import load_dotenv

# ── Load .env from project root ──────────────────────────────────────────────
load_dotenv(dotenv_path=Path(__file__).parent / ".env")


# ─────────────────────────────────────────────────────────────────────────────
# Network & Concurrency
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class NetworkConfig:
    """HTTP, DNS, and concurrency settings."""

    # Thread / async worker pools
    max_threads: int            = int(os.getenv("MODUSCAN_THREADS",        "50"))
    max_async_tasks: int        = int(os.getenv("MODUSCAN_ASYNC_TASKS",    "100"))

    # Timeouts (seconds)
    http_timeout: float         = float(os.getenv("MODUSCAN_HTTP_TIMEOUT", "10"))
    dns_timeout: float          = float(os.getenv("MODUSCAN_DNS_TIMEOUT",  "5"))
    connect_timeout: float      = float(os.getenv("MODUSCAN_CONN_TIMEOUT", "5"))
    read_timeout: float         = float(os.getenv("MODUSCAN_READ_TIMEOUT", "15"))

    # Retry policy
    max_retries: int            = int(os.getenv("MODUSCAN_MAX_RETRIES",    "3"))
    retry_backoff_factor: float = float(os.getenv("MODUSCAN_BACKOFF",      "0.5"))

    # Rate limiting (requests per second per host)
    rate_limit_rps: float       = float(os.getenv("MODUSCAN_RATE_LIMIT",   "10"))

    # Proxy (optional)
    http_proxy: Optional[str]   = os.getenv("MODUSCAN_HTTP_PROXY")
    https_proxy: Optional[str]  = os.getenv("MODUSCAN_HTTPS_PROXY")

    # User-Agent rotation
    rotate_user_agents: bool    = os.getenv("MODUSCAN_ROTATE_UA", "true").lower() == "true"
    default_user_agent: str     = (
        "ModuScan/1.0 (+https://github.com/Silence/moduscan)"
    )

    @property
    def proxies(self) -> dict:
        return {k: v for k, v in {
            "http": self.http_proxy,
            "https": self.https_proxy,
        }.items() if v}


# ─────────────────────────────────────────────────────────────────────────────
# Port Scanner
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class PortScanConfig:
    """Port scanning parameters."""

    # Common ports scanned by default (can override via CLI)
    default_ports: list[int] = field(default_factory=lambda: [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
        443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443,
    ])

    # Full port range flags
    scan_all_ports: bool = False
    top_ports: int       = int(os.getenv("MODUSCAN_TOP_PORTS", "1000"))

    # nmap arguments
    nmap_args: str       = os.getenv("MODUSCAN_NMAP_ARGS", "-sV -O --script=banner")

    # UDP scanning (requires root)
    udp_scan: bool       = os.getenv("MODUSCAN_UDP", "false").lower() == "true"


# ─────────────────────────────────────────────────────────────────────────────
# Web Scanner
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class WebScanConfig:
    """Web application vulnerability scanner settings."""

    # Directory/path brute-force wordlists
    wordlist_dir: Path = Path(os.getenv(
        "MODUSCAN_WORDLIST_DIR",
        str(Path(__file__).parent / "wordlists")
    ))

    # Crawl depth
    crawl_depth: int   = int(os.getenv("MODUSCAN_CRAWL_DEPTH", "3"))

    # Which checks to run
    check_sqli: bool   = True
    check_xss: bool    = True
    check_lfi: bool    = True
    check_ssrf: bool   = True
    check_csrf: bool   = True
    check_open_redirect: bool = True

    # Header security checks
    check_security_headers: bool = True

    # TLS/SSL analysis
    check_ssl: bool    = True
    ssl_min_version: str = "TLSv1.2"   # flag anything below this


# ─────────────────────────────────────────────────────────────────────────────
# API Keys
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class APIConfig:
    """Third-party API credentials (loaded from env / .env)."""

    # Shodan — host intelligence
    shodan_api_key: Optional[str]    = os.getenv("SHODAN_API_KEY")

    # NVD (NIST) — CVE lookups; unauthenticated works but rate-limited
    nvd_api_key: Optional[str]       = os.getenv("NVD_API_KEY")

    # VirusTotal — URL / IP reputation
    virustotal_api_key: Optional[str] = os.getenv("VIRUSTOTAL_API_KEY")

    # SecurityTrails — DNS history
    securitytrails_key: Optional[str] = os.getenv("SECURITYTRAILS_API_KEY")

    def has_shodan(self) -> bool:
        return bool(self.shodan_api_key)

    def has_virustotal(self) -> bool:
        return bool(self.virustotal_api_key)


# ─────────────────────────────────────────────────────────────────────────────
# Output & Reporting
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class OutputConfig:
    """Report formats and output paths."""

    # Output directory
    output_dir: Path = Path(os.getenv("MODUSCAN_OUTPUT_DIR", "./reports"))

    # Supported: json | html | pdf | csv | all
    formats: list[str] = field(default_factory=lambda:
        os.getenv("MODUSCAN_FORMATS", "json,html").split(",")
    )

    # Verbosity: 0=quiet 1=normal 2=verbose 3=debug
    verbosity: int = int(os.getenv("MODUSCAN_VERBOSITY", "1"))

    # Timestamps in filenames
    timestamp_reports: bool = True

    # CVSS severity threshold — suppress findings below this
    # LOW=0 MEDIUM=4 HIGH=7 CRITICAL=9
    min_severity_score: float = float(os.getenv("MODUSCAN_MIN_SEVERITY", "0.0"))

    def ensure_output_dir(self) -> Path:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        return self.output_dir


# ─────────────────────────────────────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class LoggingConfig:
    """Loguru-based logging configuration."""

    log_level: str    = os.getenv("MODUSCAN_LOG_LEVEL", "INFO")
    log_to_file: bool = os.getenv("MODUSCAN_LOG_FILE", "true").lower() == "true"
    log_dir: Path     = Path(os.getenv("MODUSCAN_LOG_DIR", "./logs"))
    rotation: str     = "10 MB"
    retention: str    = "7 days"
    colorize: bool    = True


# ─────────────────────────────────────────────────────────────────────────────
# Module toggles
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class ModuleConfig:
    """Enable / disable individual scanner modules."""

    port_scan: bool     = True
    web_scan: bool      = True
    dns_enum: bool      = True
    ssl_audit: bool     = True
    cve_lookup: bool    = True
    whois: bool         = True
    subdomain_enum: bool = True
    header_audit: bool  = True
    shodan_lookup: bool = True   # disabled automatically if no API key


# ─────────────────────────────────────────────────────────────────────────────
# Master Config
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class Config:
    """
    Top-level configuration object.

    Usage
    -----
    from config import Config
    cfg = Config()
    cfg.network.max_threads = 100   # runtime override
    """

    network:  NetworkConfig  = field(default_factory=NetworkConfig)
    ports:    PortScanConfig = field(default_factory=PortScanConfig)
    web:      WebScanConfig  = field(default_factory=WebScanConfig)
    api:      APIConfig      = field(default_factory=APIConfig)
    output:   OutputConfig   = field(default_factory=OutputConfig)
    logging:  LoggingConfig  = field(default_factory=LoggingConfig)
    modules:  ModuleConfig   = field(default_factory=ModuleConfig)

    # Scanner metadata
    version: str = "1.0.0"
    author:  str = "Silence"

    def __post_init__(self):
        # Auto-disable Shodan module if no key provided
        if not self.api.has_shodan():
            self.modules.shodan_lookup = False

    def to_dict(self) -> dict:
        """Serialize config to a plain dict (useful for report headers)."""
        import dataclasses
        return dataclasses.asdict(self)


# ── Singleton-style default instance ─────────────────────────────────────────
default_config = Config()
