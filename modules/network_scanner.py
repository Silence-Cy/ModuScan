"""
modules/network_scanner.py
==========================
Network scanner module for ModuScan.

Capabilities
------------
  • TCP port scanning via python-nmap (single IP, CIDR range, custom port list)
  • Service & version detection (-sV)
  • OS fingerprinting (-O, best-effort)
  • Banner grabbing with raw socket fallback
  • Vulnerability checks against known-bad service versions:
      - SSH   (OpenSSH, Dropbear)
      - HTTP  (Apache, nginx, IIS)
      - FTP   (vsftpd, ProFTPD, Pure-FTPd, FileZilla Server)
      - SMTP  (Exim, Postfix, Sendmail)
      - SMB   (EternalBlue exposure indicator)
      - RDP   (BlueKeep indicator)
      - Telnet (always flagged — plaintext)
      - MySQL / MSSQL / PostgreSQL
      - VNC   (unauthenticated exposure)
  • Structured output: list[PortResult] + list[Finding]
  • Async-compatible wrapper `scan()` for the ModuScan orchestrator

Author : Silence
"""

from __future__ import annotations

import asyncio
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Optional

import nmap
from loguru import logger
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

from config import Config, default_config
from modules.utils import (
    Finding,
    Severity,
    expand_cidr,
    is_cidr,
    is_ip_address,
    resolve_hostname,
    timer,
    truncate,
)

console = Console()

MODULE_NAME = "network_scanner"


# =============================================================================
# Structured result types
# =============================================================================

@dataclass
class ServiceInfo:
    """Detected service metadata for a single open port."""
    name:       str   = "unknown"
    product:    str   = ""
    version:    str   = ""
    extra_info: str   = ""
    cpe:        str   = ""
    banner:     str   = ""

    @property
    def version_string(self) -> str:
        parts = [p for p in (self.product, self.version, self.extra_info) if p]
        return " ".join(parts) or self.name

    def to_dict(self) -> dict:
        return {
            "name":        self.name,
            "product":     self.product,
            "version":     self.version,
            "extra_info":  self.extra_info,
            "cpe":         self.cpe,
            "banner":      self.banner,
        }


@dataclass
class PortResult:
    """
    Scan result for a single port on a single host.
    This is the primary structured data object returned by the scanner.
    """
    host:       str
    port:       int
    protocol:   str          # "tcp" | "udp"
    state:      str          # "open" | "filtered" | "closed"
    service:    ServiceInfo  = field(default_factory=ServiceInfo)
    reason:     str          = ""   # nmap reason (syn-ack, reset, etc.)
    scan_time:  float        = 0.0  # seconds elapsed for this port

    @property
    def is_open(self) -> bool:
        return self.state == "open"

    def to_dict(self) -> dict:
        return {
            "host":      self.host,
            "port":      self.port,
            "protocol":  self.protocol,
            "state":     self.state,
            "reason":    self.reason,
            "service":   self.service.to_dict(),
            "scan_time": round(self.scan_time, 3),
        }

    def __str__(self) -> str:
        state_color = "green" if self.is_open else "red"
        return (
            f"[{state_color}]{self.state:10}[/{state_color}] "
            f"[bold]{self.port:5}/{self.protocol}[/bold]  "
            f"[cyan]{self.service.version_string or self.service.name}[/cyan]"
        )


@dataclass
class ScanResult:
    """
    Aggregated result for a complete host scan.
    Contains all PortResult objects plus host-level metadata.
    """
    host:        str
    hostnames:   list[str]         = field(default_factory=list)
    os_matches:  list[str]         = field(default_factory=list)
    state:       str               = "unknown"   # up | down | unknown
    ports:       list[PortResult]  = field(default_factory=list)
    findings:    list[Finding]     = field(default_factory=list)
    scan_start:  float             = field(default_factory=time.time)
    scan_end:    float             = 0.0
    raw_nmap:    dict              = field(default_factory=dict)

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.is_open]

    @property
    def elapsed(self) -> float:
        return round((self.scan_end or time.time()) - self.scan_start, 2)

    def to_dict(self) -> dict:
        return {
            "host":       self.host,
            "hostnames":  self.hostnames,
            "os_matches": self.os_matches,
            "state":      self.state,
            "elapsed_s":  self.elapsed,
            "open_ports": len(self.open_ports),
            "ports":      [p.to_dict() for p in self.ports],
            "findings":   [f.to_dict() for f in self.findings],
        }


# =============================================================================
# Vulnerability signature database
# =============================================================================

@dataclass
class VulnSignature:
    """A version-pattern-based vulnerability rule."""
    service_re:  str            # regex matched against service name/product
    version_re:  str            # regex matched against full version string
    title:       str
    description: str
    severity:    Severity
    cvss_score:  float
    cve_ids:     list[str]      = field(default_factory=list)
    remediation: str            = ""
    references:  list[str]      = field(default_factory=list)
    tags:        list[str]      = field(default_factory=list)


# Ordered: most severe first so we can short-circuit on first match per port
VULN_SIGNATURES: list[VulnSignature] = [

    # ── Telnet ────────────────────────────────────────────────────────────────
    VulnSignature(
        service_re  = r"telnet",
        version_re  = r".*",
        title       = "Telnet Service Exposed",
        description = (
            "Telnet transmits all data — including credentials — in cleartext. "
            "Any network observer can capture usernames and passwords trivially."
        ),
        severity    = Severity.HIGH,
        cvss_score  = 7.4,
        remediation = "Disable Telnet immediately. Use SSH for remote access.",
        tags        = ["cleartext", "authentication", "remote-access"],
        references  = ["https://cwe.mitre.org/data/definitions/319.html"],
    ),

    # ── SSH — vsftpd backdoor ─────────────────────────────────────────────────
    VulnSignature(
        service_re  = r"ftp",
        version_re  = r"vsftpd\s*2\.3\.4",
        title       = "vsftpd 2.3.4 Backdoor (CVE-2011-2523)",
        description = (
            "vsftpd 2.3.4 contains a deliberately planted backdoor. "
            "Sending a smiley face ':)' as the username triggers a bind shell "
            "on port 6200, granting unauthenticated root access."
        ),
        severity    = Severity.CRITICAL,
        cvss_score  = 10.0,
        cve_ids     = ["CVE-2011-2523"],
        remediation = "Upgrade to vsftpd 2.3.5 or later immediately.",
        tags        = ["backdoor", "rce", "unauthenticated", "ftp"],
        references  = ["https://nvd.nist.gov/vuln/detail/CVE-2011-2523"],
    ),

    # ── ProFTPD — SQL injection ───────────────────────────────────────────────
    VulnSignature(
        service_re  = r"ftp",
        version_re  = r"ProFTPD\s*1\.3\.[0-3]",
        title       = "ProFTPD mod_sql SQL Injection (CVE-2009-0542)",
        description = (
            "ProFTPD 1.3.0–1.3.3 with mod_sql is vulnerable to SQL injection "
            "via the username parameter, allowing authentication bypass."
        ),
        severity    = Severity.HIGH,
        cvss_score  = 7.5,
        cve_ids     = ["CVE-2009-0542"],
        remediation = "Upgrade ProFTPD to 1.3.4 or later.",
        tags        = ["sqli", "authentication-bypass", "ftp"],
        references  = ["https://nvd.nist.gov/vuln/detail/CVE-2009-0542"],
    ),

    # ── OpenSSH < 7.2 ────────────────────────────────────────────────────────
    VulnSignature(
        service_re  = r"ssh",
        version_re  = r"OpenSSH[_\s]([1-6]\.|7\.[01])",
        title       = "OpenSSH < 7.2 — Username Enumeration (CVE-2016-6210)",
        description = (
            "OpenSSH versions prior to 7.2p2 are vulnerable to username "
            "enumeration via timing differences in authentication responses."
        ),
        severity    = Severity.MEDIUM,
        cvss_score  = 5.3,
        cve_ids     = ["CVE-2016-6210"],
        remediation = "Upgrade OpenSSH to 7.2p2 or later.",
        tags        = ["enumeration", "ssh", "information-disclosure"],
        references  = ["https://nvd.nist.gov/vuln/detail/CVE-2016-6210"],
    ),

    # ── OpenSSH < 6.6 — SFTP path traversal ──────────────────────────────────
    VulnSignature(
        service_re  = r"ssh",
        version_re  = r"OpenSSH[_\s]([1-5]\.|6\.[0-5])",
        title       = "OpenSSH < 6.6 — SFTP Path Traversal (CVE-2014-4653)",
        description = (
            "OpenSSH SFTP server prior to 6.6 allows remote authenticated "
            "users to cause a denial of service or bypass intended restrictions."
        ),
        severity    = Severity.MEDIUM,
        cvss_score  = 4.0,
        cve_ids     = ["CVE-2014-4653"],
        remediation = "Upgrade OpenSSH to 6.6 or later.",
        tags        = ["path-traversal", "sftp", "ssh"],
        references  = ["https://nvd.nist.gov/vuln/detail/CVE-2014-4653"],
    ),

    # ── Apache — EOS versions ─────────────────────────────────────────────────
    VulnSignature(
        service_re  = r"http",
        version_re  = r"Apache[/ ](1\.[0-9]|2\.[0-3])\.",
        title       = "Apache HTTPD — End-of-Life Version Detected",
        description = (
            "The detected Apache version is no longer supported and receives "
            "no security updates. Multiple critical CVEs affect these branches."
        ),
        severity    = Severity.HIGH,
        cvss_score  = 7.5,
        remediation = "Upgrade to Apache 2.4.x (current stable branch).",
        tags        = ["eol", "http", "web-server"],
        references  = ["https://httpd.apache.org/security/vulnerabilities_24.html"],
    ),

    # ── Apache 2.4.49/50 — Path Traversal / RCE ──────────────────────────────
    VulnSignature(
        service_re  = r"http",
        version_re  = r"Apache[/ ]2\.4\.(49|50)",
        title       = "Apache 2.4.49/50 Path Traversal & RCE (CVE-2021-41773 / CVE-2021-42013)",
        description = (
            "Apache 2.4.49 and 2.4.50 contain a path traversal flaw that, "
            "when mod_cgi is enabled, escalates to remote code execution. "
            "Actively exploited in the wild."
        ),
        severity    = Severity.CRITICAL,
        cvss_score  = 9.8,
        cve_ids     = ["CVE-2021-41773", "CVE-2021-42013"],
        remediation = "Upgrade to Apache 2.4.51 or later immediately.",
        tags        = ["rce", "path-traversal", "critical", "http"],
        references  = [
            "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
            "https://nvd.nist.gov/vuln/detail/CVE-2021-42013",
        ],
    ),

    # ── nginx — old branches ──────────────────────────────────────────────────
    VulnSignature(
        service_re  = r"http",
        version_re  = r"nginx/(0\.|1\.[0-9]\.|1\.1[0-5]\.)",
        title       = "nginx — Outdated/Unsupported Version Detected",
        description = (
            "The detected nginx version is outdated. Older nginx releases "
            "contain known vulnerabilities including memory corruption and "
            "information-disclosure issues."
        ),
        severity    = Severity.MEDIUM,
        cvss_score  = 5.3,
        remediation = "Upgrade to the current nginx stable or mainline release.",
        tags        = ["eol", "http", "web-server"],
        references  = ["https://nginx.org/en/security_advisories.html"],
    ),

    # ── Microsoft IIS ─────────────────────────────────────────────────────────
    VulnSignature(
        service_re  = r"http",
        version_re  = r"Microsoft-IIS/(5\.|6\.|7\.|8\.)",
        title       = "IIS — Outdated Version Exposed",
        description = (
            "IIS versions prior to 10.0 are end-of-life and contain multiple "
            "unpatched vulnerabilities. IIS 6.0 (Windows 2003) has an actively "
            "exploited buffer overflow (CVE-2017-7269)."
        ),
        severity    = Severity.HIGH,
        cvss_score  = 8.1,
        cve_ids     = ["CVE-2017-7269"],
        remediation = "Upgrade to IIS 10.0 on Windows Server 2016/2019/2022.",
        tags        = ["eol", "http", "iis", "windows"],
        references  = ["https://nvd.nist.gov/vuln/detail/CVE-2017-7269"],
    ),

    # ── SMB — EternalBlue indicator ───────────────────────────────────────────
    VulnSignature(
        service_re  = r"microsoft-ds|netbios-ssn|smb",
        version_re  = r".*",
        title       = "SMB Service Exposed — Possible EternalBlue Risk (CVE-2017-0144)",
        description = (
            "SMB is exposed on this host. Unpatched Windows SMB (MS17-010) is "
            "vulnerable to EternalBlue, which enables unauthenticated remote "
            "code execution and was used by WannaCry and NotPetya ransomware."
        ),
        severity    = Severity.HIGH,
        cvss_score  = 8.1,
        cve_ids     = ["CVE-2017-0144", "MS17-010"],
        remediation = (
            "Apply MS17-010 patch. Block ports 445/139 at the perimeter. "
            "Disable SMBv1 via PowerShell: Set-SmbServerConfiguration -EnableSMB1Protocol $false"
        ),
        tags        = ["smb", "eternalblue", "ransomware", "rce"],
        references  = ["https://nvd.nist.gov/vuln/detail/CVE-2017-0144"],
    ),

    # ── RDP — BlueKeep indicator ──────────────────────────────────────────────
    VulnSignature(
        service_re  = r"ms-wbt-server|rdp",
        version_re  = r".*",
        title       = "RDP Service Exposed — BlueKeep Risk (CVE-2019-0708)",
        description = (
            "RDP is accessible externally. Unpatched Windows RDP is vulnerable "
            "to BlueKeep (CVE-2019-0708), a pre-authentication RCE flaw. "
            "Brute-force and credential-stuffing attacks are also highly prevalent."
        ),
        severity    = Severity.HIGH,
        cvss_score  = 9.8,
        cve_ids     = ["CVE-2019-0708"],
        remediation = (
            "Apply KB4499175. Enable NLA. Restrict RDP access via VPN or firewall. "
            "Use account lockout policies."
        ),
        tags        = ["rdp", "bluekeep", "rce", "brute-force"],
        references  = ["https://nvd.nist.gov/vuln/detail/CVE-2019-0708"],
    ),

    # ── Exim — critical RCE ───────────────────────────────────────────────────
    VulnSignature(
        service_re  = r"smtp",
        version_re  = r"Exim\s*(4\.[89][0-2]|4\.7[0-9]|4\.[0-6])",
        title       = "Exim MTA — Remote Code Execution (CVE-2019-10149)",
        description = (
            "Exim versions 4.87–4.91 contain a critical flaw in the "
            "deliver_message() function allowing local or remote RCE as root."
        ),
        severity    = Severity.CRITICAL,
        cvss_score  = 9.8,
        cve_ids     = ["CVE-2019-10149"],
        remediation = "Upgrade Exim to 4.92 or later.",
        tags        = ["smtp", "rce", "mail-server", "critical"],
        references  = ["https://nvd.nist.gov/vuln/detail/CVE-2019-10149"],
    ),

    # ── MySQL — anonymous auth ────────────────────────────────────────────────
    VulnSignature(
        service_re  = r"mysql",
        version_re  = r".*",
        title       = "MySQL Service Exposed",
        description = (
            "MySQL is accessible. Exposed database ports risk unauthorised "
            "access if anonymous login is enabled or weak credentials are used."
        ),
        severity    = Severity.MEDIUM,
        cvss_score  = 5.9,
        remediation = (
            "Bind MySQL to 127.0.0.1. Use firewall rules to restrict access. "
            "Disable anonymous accounts: DROP USER ''@'%';"
        ),
        tags        = ["database", "mysql", "exposure"],
    ),

    # ── MSSQL ─────────────────────────────────────────────────────────────────
    VulnSignature(
        service_re  = r"ms-sql|mssql",
        version_re  = r".*",
        title       = "MSSQL Service Exposed",
        description = (
            "Microsoft SQL Server is reachable. Exposed MSSQL is a high-value "
            "target for brute-force and xp_cmdshell exploitation."
        ),
        severity    = Severity.HIGH,
        cvss_score  = 7.2,
        remediation = (
            "Restrict port 1433 to authorised hosts only. "
            "Disable xp_cmdshell. Use Windows Authentication."
        ),
        tags        = ["database", "mssql", "exposure"],
    ),

    # ── VNC — unauthenticated ─────────────────────────────────────────────────
    VulnSignature(
        service_re  = r"vnc",
        version_re  = r".*",
        title       = "VNC Service Exposed",
        description = (
            "VNC provides graphical desktop access. If authentication is "
            "not enforced, attackers gain full GUI control of the system."
        ),
        severity    = Severity.HIGH,
        cvss_score  = 7.5,
        remediation = (
            "Enable VNC authentication. Restrict access via firewall. "
            "Tunnel VNC over SSH."
        ),
        tags        = ["vnc", "remote-desktop", "exposure"],
    ),

    # ── Generic: anonymous FTP ────────────────────────────────────────────────
    VulnSignature(
        service_re  = r"ftp",
        version_re  = r".*",
        title       = "FTP Service Exposed — Cleartext Protocol",
        description = (
            "FTP transmits credentials and data in cleartext. "
            "Even if patched, FTP is inherently insecure over untrusted networks."
        ),
        severity    = Severity.MEDIUM,
        cvss_score  = 5.3,
        remediation = "Replace FTP with SFTP (SSH) or FTPS. Disable anonymous login.",
        tags        = ["ftp", "cleartext", "authentication"],
    ),
]


# =============================================================================
# Banner grabber
# =============================================================================

def grab_banner(host: str, port: int, timeout: float = 3.0) -> str:
    """
    Attempt a raw TCP connection and read the service banner.

    Sends a generic probe after connect to coax servers that don't
    volunteer a banner immediately (HTTP, some SMTP).

    Returns empty string on any failure.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # For HTTP-like services, send a minimal request
            if port in (80, 8080, 8443, 443):
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
            else:
                # Generic newline probe — elicits banners from many services
                sock.sendall(b"\r\n")
            banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
            return banner
    except (OSError, socket.timeout):
        return ""


# =============================================================================
# Vulnerability checker
# =============================================================================

def check_vulnerabilities(port_result: PortResult) -> list[Finding]:
    """
    Run all VULN_SIGNATURES against a single PortResult.
    Returns one Finding per matched signature.
    Matches are deduplicated so a port only triggers each rule once.
    """
    findings: list[Finding] = []
    svc      = port_result.service
    search_text = " ".join([
        svc.name, svc.product, svc.version, svc.extra_info, svc.banner
    ]).lower()

    for sig in VULN_SIGNATURES:
        if not re.search(sig.service_re, search_text, re.IGNORECASE):
            continue
        if not re.search(sig.version_re, search_text, re.IGNORECASE):
            continue

        evidence = (
            f"Port {port_result.port}/{port_result.protocol} · "
            f"Service: {svc.version_string or svc.name}"
        )
        if svc.banner:
            evidence += f" · Banner: {truncate(svc.banner, 120)}"

        findings.append(Finding(
            title        = sig.title,
            severity     = sig.severity,
            description  = sig.description,
            target       = f"{port_result.host}:{port_result.port}",
            module       = MODULE_NAME,
            evidence     = evidence,
            remediation  = sig.remediation,
            cvss_score   = sig.cvss_score,
            cve_ids      = sig.cve_ids,
            references   = sig.references,
            tags         = sig.tags + [f"port:{port_result.port}"],
            raw          = port_result.to_dict(),
        ))

    return findings


# =============================================================================
# Port spec parser
# =============================================================================

def parse_port_spec(spec: Optional[str], cfg: Config) -> str:
    """
    Convert a user-supplied port specification into an nmap-compatible
    port argument string.

    Examples
    --------
    None             → "21,22,23,..." (cfg.ports.default_ports)
    "top1000"        → "--top-ports 1000" (signalled via return value)
    "all"            → "1-65535"
    "80,443"         → "80,443"
    "1-1024"         → "1-1024"
    "80,443,8000-8100" → "80,443,8000-8100"
    """
    if spec is None:
        return ",".join(str(p) for p in cfg.ports.default_ports)

    spec = spec.strip().lower()

    if spec == "all":
        return "1-65535"

    if spec.startswith("top"):
        try:
            n = int(spec[3:])
        except ValueError:
            n = cfg.ports.top_ports
        return f"--top-ports-{n}"  # sentinel; handled in _build_nmap_args

    # Validate: only digits, commas, hyphens
    if re.fullmatch(r"[\d,\-]+", spec):
        return spec

    logger.warning(f"Unrecognised port spec {spec!r}; using default ports.")
    return ",".join(str(p) for p in cfg.ports.default_ports)


def _build_nmap_args(port_str: str, cfg: Config, udp: bool = False) -> tuple[str, str]:
    """
    Return (nmap_flags, port_arg) suitable for nm.scan().

    Separates the --top-ports sentinel from a real port string.
    """
    base_flags = "-sV --version-intensity 5"
    if udp:
        base_flags += " -sU"

    # OS detection (requires root; skip gracefully if it fails)
    base_flags += " -O --osscan-guess"

    if port_str.startswith("--top-ports-"):
        n = port_str.split("-")[-1]
        return f"{base_flags} --top-ports {n}", ""
    else:
        return base_flags, port_str


# =============================================================================
# Core scanner
# =============================================================================

def _scan_host(
    host: str,
    port_arg: str,
    nmap_flags: str,
    cfg: Config,
    grab_banners: bool = True,
) -> ScanResult:
    """
    Run an nmap scan against a single host and return a ScanResult.

    This is the blocking workhorse; called from a thread pool.
    """
    result = ScanResult(host=host, scan_start=time.time())
    nm     = nmap.PortScanner()

    logger.debug(f"[{MODULE_NAME}] nmap {nmap_flags} -p {port_arg} {host}")

    try:
        kwargs: dict = {"arguments": nmap_flags}
        if port_arg:
            kwargs["ports"] = port_arg
        nm.scan(hosts=host, **kwargs)
    except nmap.PortScannerError as exc:
        logger.error(f"nmap error on {host}: {exc}")
        result.scan_end = time.time()
        return result

    if host not in nm.all_hosts():
        # Try resolved IPs
        resolved = resolve_hostname(host)
        actual_host = next((h for h in resolved if h in nm.all_hosts()), None)
        if not actual_host:
            logger.warning(f"Host {host} not found in nmap results.")
            result.scan_end = time.time()
            return result
        host = actual_host

    host_data = nm[host]
    result.state     = host_data.state()
    result.hostnames = [h["name"] for h in host_data.hostnames() if h.get("name")]
    result.raw_nmap  = dict(host_data)

    # OS detection
    if "osmatch" in host_data:
        result.os_matches = [
            f"{m['name']} ({m['accuracy']}%)"
            for m in host_data["osmatch"][:3]
        ]

    # Parse ports
    for proto in host_data.all_protocols():
        for port, port_data in sorted(host_data[proto].items()):
            svc = ServiceInfo(
                name       = port_data.get("name",       ""),
                product    = port_data.get("product",    ""),
                version    = port_data.get("version",    ""),
                extra_info = port_data.get("extrainfo",  ""),
                cpe        = port_data.get("cpe",        ""),
            )

            # Banner grab (TCP open ports only)
            if grab_banners and proto == "tcp" and port_data.get("state") == "open":
                banner = grab_banner(host, port, timeout=cfg.network.connect_timeout)
                if banner and not svc.product:
                    # Enrich service info from banner if nmap missed it
                    svc.banner = banner
                    _enrich_from_banner(svc, banner)
                elif banner:
                    svc.banner = banner

            pr = PortResult(
                host      = host,
                port      = port,
                protocol  = proto,
                state     = port_data.get("state",  "unknown"),
                service   = svc,
                reason    = port_data.get("reason", ""),
            )
            result.ports.append(pr)

            # Vuln check for every open port
            if pr.is_open:
                result.findings.extend(check_vulnerabilities(pr))

    result.scan_end = time.time()
    return result


def _enrich_from_banner(svc: ServiceInfo, banner: str) -> None:
    """
    Best-effort extraction of product/version from a raw banner string.
    Populates svc.product / svc.version in-place.
    """
    patterns = [
        # SSH:   SSH-2.0-OpenSSH_8.4p1
        (r"SSH-[\d.]+-(\S+)", "SSH"),
        # HTTP:  Server: Apache/2.4.51 (Unix)
        (r"Server:\s*([^\r\n]+)", "HTTP"),
        # FTP:   220 (vsFTPd 3.0.3)
        (r"220[- ][^\r\n]*?(\w+(?:FTPd?|ftpd?|Serv-U)[\s/][\S]+)", "FTP"),
        # SMTP:  220 mail.example.com ESMTP Exim 4.92
        (r"220[^\r\n]*(Exim|Postfix|Sendmail|qmail)[\s/]([\S]+)", "SMTP"),
        # MySQL: version greeting
        (r"(\d+\.\d+\.\d+-MySQL\S*)", "MySQL"),
    ]
    for pattern, proto in patterns:
        m = re.search(pattern, banner, re.IGNORECASE)
        if m:
            if not svc.product:
                svc.product = m.group(1).split("/")[0].strip()
            if not svc.version and len(m.groups()) > 1:
                svc.version = m.group(2).strip()
            break


# =============================================================================
# Public API
# =============================================================================

def scan_hosts(
    targets: list[str],
    port_spec: Optional[str] = None,
    cfg: Config              = default_config,
    grab_banners: bool       = True,
    udp: bool                = False,
) -> list[ScanResult]:
    """
    Synchronous multi-host scanner.

    Parameters
    ----------
    targets      : list of IP strings (CIDR should be expanded beforehand)
    port_spec    : port spec string ("80,443", "all", "top1000", None)
    cfg          : ModuScan Config object
    grab_banners : attempt raw socket banner grabs in addition to nmap
    udp          : enable UDP scanning (requires root/sudo)

    Returns
    -------
    list[ScanResult] — one per host
    """
    port_str    = parse_port_spec(port_spec, cfg)
    nmap_flags, port_arg = _build_nmap_args(port_str, cfg, udp=udp)
    results: list[ScanResult] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task(
            f"[network_scanner] scanning {len(targets)} host(s)…",
            total=len(targets),
        )

        # nmap itself is not thread-safe with multiple PortScanner instances
        # but each instance is independent, so ThreadPoolExecutor is safe here
        max_workers = min(cfg.network.max_threads, len(targets))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {
                pool.submit(
                    _scan_host, host, port_arg, nmap_flags, cfg, grab_banners
                ): host
                for host in targets
            }
            for future in as_completed(futures):
                host = futures[future]
                try:
                    result = future.result()
                    results.append(result)
                    open_count = len(result.open_ports)
                    finding_count = len(result.findings)
                    logger.info(
                        f"[{MODULE_NAME}] {host} → "
                        f"{open_count} open port(s), "
                        f"{finding_count} finding(s) [{result.elapsed}s]"
                    )
                except Exception as exc:
                    logger.error(f"[{MODULE_NAME}] Scan of {host} raised: {exc}")
                finally:
                    progress.advance(task)

    return results


# =============================================================================
# ModuScan orchestrator interface
# =============================================================================

async def scan(
    target: str,
    cfg: Config              = default_config,
    port_spec: Optional[str] = None,
    grab_banners: bool       = True,
    udp: bool                = False,
) -> list[Finding]:
    """
    Async entry point called by the ModuScan orchestrator.

    Expands CIDR targets, runs scan_hosts() in a thread (non-blocking),
    and returns a flat list[Finding] for the report engine.

    Parameters
    ----------
    target       : single IP, hostname, or CIDR range
    cfg          : ModuScan Config object
    port_spec    : override port selection (None → use cfg defaults)
    grab_banners : raw socket banner grabs
    udp          : enable UDP scanning
    """
    # Resolve target list
    if is_cidr(target):
        hosts = expand_cidr(target)
    elif not is_ip_address(target):
        hosts = resolve_hostname(target, timeout=cfg.network.dns_timeout)
        if not hosts:
            logger.warning(f"[{MODULE_NAME}] Could not resolve {target!r}")
            return []
    else:
        hosts = [target]

    logger.info(
        f"[{MODULE_NAME}] Scanning {len(hosts)} host(s) "
        f"from target {target!r}"
    )

    with timer(f"network_scanner:{target}"):
        loop = asyncio.get_event_loop()
        results: list[ScanResult] = await loop.run_in_executor(
            None,
            lambda: scan_hosts(
                hosts,
                port_spec    = port_spec,
                cfg          = cfg,
                grab_banners = grab_banners,
                udp          = udp,
            ),
        )

    # Flatten findings from all hosts
    all_findings: list[Finding] = []
    for result in results:
        all_findings.extend(result.findings)

        # Emit an INFO finding summarising open ports even if no vulns found
        if result.open_ports:
            port_list = ", ".join(
                f"{p.port}/{p.protocol} ({p.service.name})"
                for p in result.open_ports
            )
            all_findings.append(Finding(
                title       = f"Open Ports Detected on {result.host}",
                severity    = Severity.INFO,
                description = (
                    f"{len(result.open_ports)} open port(s) found. "
                    f"OS: {result.os_matches[0] if result.os_matches else 'Unknown'}."
                ),
                target      = result.host,
                module      = MODULE_NAME,
                evidence    = port_list,
                cvss_score  = 0.0,
                tags        = ["port-scan", "enumeration"],
                raw         = result.to_dict(),
            ))

    logger.info(
        f"[{MODULE_NAME}] Completed: {len(results)} host(s), "
        f"{len(all_findings)} total finding(s)"
    )
    return all_findings
