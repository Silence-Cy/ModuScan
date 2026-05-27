#!/usr/bin/env python3
"""
ModuScan — Modular Vulnerability Scanner
=========================================
Author  : Silence
Version : 1.0.0

Quick start
-----------
  moduscan scan 192.168.1.100
  moduscan scan 192.168.1.100 --full --web --report pdf,html
  moduscan scan 10.0.0.0/24 --top-ports 1000 --threads 100
  moduscan scan https://example.com --web --no-ports --report html
  moduscan report view ./reports/moduscan_example.com_*.json
  moduscan report diff reports/scan_v1.json reports/scan_v2.json
  moduscan modules
  moduscan config
"""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import platform
import signal
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Optional

import typer
from loguru import logger
from rich import box
from rich.align import Align
from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TimeElapsedColumn,
    TimeRemainingColumn,
    TextColumn,
)
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

# ── Internal ──────────────────────────────────────────────────────────────────
from config import Config, default_config
from modules.utils import (
    Finding,
    Severity,
    classify_target,
    configure_logging,
    expand_cidr,
    is_cidr,
    normalize_target,
    resolve_hostname,
    sanitize_filename,
)
from modules.report_generator import ReportGenerator

# =============================================================================
# App + console
# =============================================================================
app = typer.Typer(
    name             = "moduscan",
    help             = "🔴  ModuScan — Modular Vulnerability Scanner  by Silence",
    add_completion   = True,
    rich_markup_mode = "rich",
    no_args_is_help  = True,
    pretty_exceptions_enable = False,
)
report_app = typer.Typer(help="Work with saved scan reports.", rich_markup_mode="rich")
app.add_typer(report_app, name="report")

console = Console(highlight=True)
err     = Console(stderr=True, style="bold red")

_INTERRUPT = False


# =============================================================================
# Module registry
# =============================================================================
MODULE_REGISTRY: dict[str, dict] = {
    "network": {
        "label":  "Network / Port Scanner",
        "desc":   "TCP/UDP port scanning, service fingerprinting, banner vuln checks (nmap)",
        "import": "modules.network_scanner",
        "icon":   "🔌",
    },
    "web": {
        "label":  "Web Application Scanner",
        "desc":   "SQLi, XSS, LFI, open-redirect, sensitive files, headers, CORS, ZAP",
        "import": "modules.web_scanner",
        "icon":   "🌐",
    },
    "cve": {
        "label":  "CVE Lookup",
        "desc":   "NVD API CVE enrichment by product/version with local fallback DB",
        "import": "modules.cve_lookup",
        "icon":   "🛡",
    },
    "dns": {
        "label":  "DNS Enumerator",
        "desc":   "DNS record dump, zone-transfer probe, subdomain brute-force",
        "import": "modules.dns_enum",
        "icon":   "🔍",
    },
    "ssl": {
        "label":  "SSL/TLS Auditor",
        "desc":   "Certificate validity, weak ciphers, protocol version audit",
        "import": "modules.ssl_auditor",
        "icon":   "🔒",
    },
    "whois": {
        "label":  "WHOIS / ASN",
        "desc":   "Domain registration data, ASN, IP ownership lookup",
        "import": "modules.whois_lookup",
        "icon":   "📋",
    },
    "shodan": {
        "label":  "Shodan Intelligence",
        "desc":   "Shodan host data (requires SHODAN_API_KEY)",
        "import": "modules.shodan_lookup",
        "icon":   "👁",
    },
}

ALL_MODULES     = list(MODULE_REGISTRY.keys())
DEFAULT_MODULES = ["network", "web", "cve"]

# =============================================================================
# Severity helpers
# =============================================================================
_SEV_STYLE: dict[str, str] = {
    "CRITICAL": "bold red",
    "HIGH":     "bold orange1",
    "MEDIUM":   "bold blue",
    "LOW":      "bold cyan",
    "INFO":     "dim white",
}
_SEV_EMOJI: dict[str, str] = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
    "INFO":     "⚪",
}
_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


# =============================================================================
# Banner
# =============================================================================
_BANNER_ART = r"""
  __  __           _       _____
 |  \/  |         | |     / ____|
 | \  / | ___   __| |_   | (___   ___ __ _ _ __
 | |\/| |/ _ \ / _` | | | |\___ \ / __/ _` | '_ \
 | |  | | (_) | (_| | |_| |____) | (_| (_| | | | |
 |_|  |_|\___/ \__,_|\__,_|_____/ \___\__,_|_| |_|"""


def print_banner(version: str = "1.0.0", author: str = "Silence") -> None:
    console.print(f"[bold red]{_BANNER_ART}[/bold red]")
    console.print(
        f"[dim]  Modular Vulnerability Scanner  ·  "
        f"[bold]v{version}[/bold]  ·  by [bold]{author}[/bold][/dim]\n"
    )


# =============================================================================
# Config builder
# =============================================================================
def build_config(
    *,
    threads:    Optional[int]   = None,
    timeout:    Optional[float] = None,
    rate_limit: Optional[float] = None,
    proxy:      Optional[str]   = None,
    output_dir: Optional[Path]  = None,
    formats:    Optional[str]   = None,
    verbose:    int             = 0,
    severity:   str             = "INFO",
) -> Config:
    cfg = Config()
    if threads:    cfg.network.max_threads    = threads
    if timeout:    cfg.network.http_timeout   = timeout
    if rate_limit: cfg.network.rate_limit_rps = rate_limit
    if proxy:
        cfg.network.http_proxy  = proxy
        cfg.network.https_proxy = proxy
    if output_dir: cfg.output.output_dir = output_dir
    if formats:
        cfg.output.formats = [f.strip().lower() for f in formats.split(",")]
    cfg.output.verbosity  = min(3, verbose + 1)
    cfg.logging.log_level = ["WARNING", "INFO", "DEBUG", "DEBUG"][cfg.output.verbosity]
    score_map = {"INFO": 0.0, "LOW": 0.1, "MEDIUM": 4.0, "HIGH": 7.0, "CRITICAL": 9.0}
    cfg.output.min_severity_score = score_map.get(severity.upper(), 0.0)
    return cfg


# =============================================================================
# Module resolution
# =============================================================================
def resolve_modules(
    modules:  list[str],
    cfg:      Config,
    full:     bool = False,
    web_only: bool = False,
    no_ports: bool = False,
) -> list[str]:
    selected = list(ALL_MODULES) if full else (
        ["web", "ssl", "dns", "cve"] if web_only else (modules or DEFAULT_MODULES)
    )
    unknown = [m for m in selected if m not in MODULE_REGISTRY]
    if unknown:
        err.print(f"Unknown module(s): {', '.join(unknown)}")
        err.print(f"Available: {', '.join(ALL_MODULES)}")
        raise typer.Exit(1)
    if no_ports and "network" in selected:
        selected.remove("network")
    if "shodan" in selected and not cfg.api.has_shodan():
        console.print("[yellow]⚠  SHODAN_API_KEY not set — skipping shodan module.[/yellow]")
        selected.remove("shodan")
    return selected


# =============================================================================
# Target resolver
# =============================================================================
def resolve_targets(target: str, cfg: Config) -> tuple[list[str], str]:
    kind = classify_target(target)
    if kind == "unknown":
        err.print(f"Cannot parse target: [bold]{target}[/bold]")
        raise typer.Exit(1)
    if kind == "cidr":
        hosts = expand_cidr(target)
        console.print(f"[dim]CIDR expanded →[/dim] [cyan]{len(hosts)} host(s)[/cyan]")
        return hosts, kind
    if kind in ("domain", "url"):
        resolved = resolve_hostname(normalize_target(target), timeout=cfg.network.dns_timeout)
        if not resolved:
            err.print(f"DNS resolution failed for [bold]{target}[/bold]")
            raise typer.Exit(1)
        return [target], kind
    return [target], kind


# =============================================================================
# Scan plan display
# =============================================================================
def display_scan_plan(
    target: str, kind: str, hosts: list[str],
    modules: list[str], cfg: Config,
    port_spec: Optional[str], dry_run: bool,
) -> None:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim",  justify="right")
    grid.add_column(style="white")

    mod_str = "  ".join(
        f"[green]{MODULE_REGISTRY[m]['icon']} {m}[/green]" for m in modules
    )
    rows = [
        ("Target",   f"[bold cyan]{target}[/bold cyan]  [dim]({kind})[/dim]"),
        ("Hosts",    f"[cyan]{len(hosts)}[/cyan]"),
        ("Modules",  mod_str),
        ("Ports",    port_spec or "[dim]common ports[/dim]"),
        ("Threads",  str(cfg.network.max_threads)),
        ("Timeout",  f"{cfg.network.http_timeout}s"),
        ("Output",   str(cfg.output.output_dir)),
        ("Formats",  ", ".join(cfg.output.formats)),
    ]
    if cfg.network.http_proxy:
        rows.append(("Proxy", cfg.network.http_proxy))
    for k, v in rows:
        grid.add_row(k, v)

    title  = "[bold red]DRY RUN — [/bold red][bold]Scan Plan[/bold]" if dry_run else "[bold]Scan Plan[/bold]"
    border = "red" if dry_run else "dim"
    console.print(Panel(grid, title=title, border_style=border, padding=(1, 2)))


# =============================================================================
# Module runner
# =============================================================================
async def _run_single_module(
    name: str, host: str, cfg: Config, port_spec: Optional[str] = None
) -> list[Finding]:
    try:
        mod = importlib.import_module(MODULE_REGISTRY[name]["import"])
    except ImportError as exc:
        logger.warning(f"Module '{name}' unavailable: {exc}")
        return []
    try:
        if name == "network" and port_spec:
            return await mod.scan(host, cfg, port_spec=port_spec)
        return await mod.scan(host, cfg)
    except Exception as exc:
        logger.error(f"Module '{name}' raised on {host}: {exc}", exc_info=True)
        return []


async def orchestrate(
    hosts: list[str], modules: list[str], cfg: Config,
    port_spec: Optional[str], progress: Progress, overall: TaskID,
) -> list[Finding]:
    all_findings: list[Finding] = []
    done = 0
    for host in hosts:
        if _INTERRUPT:
            break
        for mod_name in modules:
            if _INTERRUPT:
                break
            icon  = MODULE_REGISTRY[mod_name]["icon"]
            progress.update(
                overall,
                description=(
                    f"[cyan]{icon} {mod_name:<12}[/cyan]  [dim]{host[:36]}[/dim]"
                ),
            )
            t0       = time.perf_counter()
            findings = await _run_single_module(mod_name, host, cfg, port_spec)
            elapsed  = time.perf_counter() - t0
            all_findings.extend(findings)
            done += 1
            progress.update(overall, completed=done)
            # Per-module result line
            count_str = _findings_count_str(findings)
            console.print(
                f"  {icon} [cyan]{mod_name:<14}[/cyan]"
                f"[dim]{host:<36}[/dim]"
                f"  {count_str}"
                f"  [dim]{elapsed:.1f}s[/dim]"
            )
    return all_findings


def _findings_count_str(findings: list[Finding]) -> str:
    from collections import Counter
    counts = Counter(f.severity.value for f in findings)
    if not counts:
        return "[dim]no findings[/dim]"
    return "  ".join(
        f"[{_SEV_STYLE[s]}]{_SEV_EMOJI[s]} {counts[s]}[/{_SEV_STYLE[s]}]"
        for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        if counts.get(s)
    )


# =============================================================================
# Post-scan display helpers
# =============================================================================
def display_findings_table(findings: list[Finding], min_score: float = 0.0) -> None:
    filtered = [f for f in findings if f.cvss_score >= min_score]
    if not filtered:
        console.print(Panel(
            "[green]✓  No findings above the severity threshold.[/green]",
            border_style="green",
        ))
        return

    table = Table(
        title        = f"[bold]Findings[/bold]  [dim]({len(filtered)} shown)[/dim]",
        box          = box.SIMPLE_HEAD,
        header_style = "bold white on grey15",
        show_lines   = True,
        expand       = True,
        border_style = "grey30",
    )
    table.add_column("",        width=2,  no_wrap=True)
    table.add_column("Sev",     width=10, no_wrap=True)
    table.add_column("CVSS",    width=5,  no_wrap=True, justify="right")
    table.add_column("Module",  width=14, style="cyan",  no_wrap=True)
    table.add_column("Target",  width=28, no_wrap=True)
    table.add_column("Title")
    table.add_column("CVEs",    width=16, no_wrap=True)

    for f in sorted(filtered, key=lambda x: (_SEV_ORDER[x.severity.value], -x.cvss_score)):
        sev   = f.severity.value
        style = _SEV_STYLE[sev]
        cves  = (
            ", ".join(f.cve_ids[:2]) + ("…" if len(f.cve_ids) > 2 else "")
            if f.cve_ids else "—"
        )
        table.add_row(
            _SEV_EMOJI[sev],
            Text(sev, style=style),
            f"[{style}]{f.cvss_score}[/{style}]" if f.cvss_score else "[dim]—[/dim]",
            f.module,
            f.target[:28],
            f.title,
            f"[dim]{cves}[/dim]",
        )
    console.print()
    console.print(table)


def display_severity_summary(findings: list[Finding]) -> None:
    from modules.report_generator import SeverityStats
    stats  = SeverityStats.from_findings(findings)
    rlabel = stats.risk_label
    rstyle = {
        "CRITICAL RISK": "bold red",
        "HIGH RISK":     "bold orange1",
        "MEDIUM RISK":   "bold blue",
        "LOW RISK":      "bold cyan",
        "CLEAN":         "bold green",
    }[rlabel]
    parts = [
        f"[{_SEV_STYLE[s]}]{_SEV_EMOJI[s]} {s} {c}[/{_SEV_STYLE[s]}]"
        for s, c in [
            ("CRITICAL", stats.critical), ("HIGH", stats.high),
            ("MEDIUM",   stats.medium),   ("LOW",  stats.low),
            ("INFO",     stats.info),
        ] if c
    ]
    line = "  ".join(parts) if parts else "[green]No findings[/green]"
    border = "red" if stats.critical else "orange1" if stats.high else "blue" if stats.medium else "green"
    console.print(Panel(
        Align.center(
            f"{line}\n\n"
            f"[{rstyle}]Risk Score  {stats.risk_score} / 100  —  {rlabel}[/{rstyle}]"
        ),
        title="[bold]Scan Summary[/bold]",
        border_style=border,
        padding=(1, 4),
    ))


def display_reports_written(paths: dict[str, Path]) -> None:
    if not paths:
        return
    console.print()
    console.print(Rule("[bold]Reports[/bold]", style="dim"))
    icons = {"html": "🌐", "pdf": "📄", "json": "📋", "csv": "📊"}
    for fmt, path in paths.items():
        size = path.stat().st_size if path.exists() else 0
        size_str = f"{size/1024:.1f} KB" if size < 1_048_576 else f"{size/1_048_576:.1f} MB"
        console.print(
            f"  {icons.get(fmt,'📁')}  [bold green]{fmt.upper()}[/bold green]"
            f"  [dim]{size_str}[/dim]  [cyan]{path}[/cyan]"
        )


def _print_finding_detail(f: Finding) -> None:
    sev   = f.severity.value
    style = _SEV_STYLE[sev]
    body  = Text()
    body.append(f"{f.description}\n\n", style="white")
    if f.evidence:
        body.append("Evidence\n", style="bold dim")
        body.append(f"{f.evidence[:600]}\n\n", style="dim")
    if f.remediation:
        body.append("Remediation\n", style="bold green")
        body.append(f"{f.remediation}\n\n", style="green")
    if f.cve_ids:
        body.append("CVEs: ", style="bold dim")
        body.append(", ".join(f.cve_ids) + "\n", style="red")
    if f.references:
        body.append("References:\n", style="bold dim")
        for ref in f.references[:3]:
            body.append(f"  {ref}\n", style="blue underline")
    console.print(Panel(
        body,
        title   = f"[{style}]{_SEV_EMOJI[sev]}  {f.title}[/{style}]",
        subtitle= f"[dim]{f.module}  ·  CVSS {f.cvss_score}  ·  {f.target}[/dim]",
        border_style = style.replace("bold ", ""),
        padding = (1, 2),
    ))


# =============================================================================
#   S C A N   C O M M A N D
# =============================================================================
@app.command("scan", help="🔴  Run a vulnerability scan against a target.")
def cmd_scan(
    # ── positional ────────────────────────────────────────────────────────────
    target: Annotated[str, typer.Argument(
        help="Target: IP, CIDR range, domain, or URL."
    )],

    # ── scope ─────────────────────────────────────────────────────────────────
    full: Annotated[bool, typer.Option(
        "--full", help="Run ALL available scanner modules.",
    )] = False,

    web: Annotated[bool, typer.Option(
        "--web", help="Include web-application scanner (SQLi, XSS, LFI, headers …).",
    )] = False,

    no_ports: Annotated[bool, typer.Option(
        "--no-ports", help="Skip network / port scanning.",
    )] = False,

    modules: Annotated[Optional[str], typer.Option(
        "--modules", "-m",
        help=f"Comma-separated modules: {', '.join(ALL_MODULES)}",
        metavar="MODULES",
    )] = None,

    # ── port options ──────────────────────────────────────────────────────────
    top_ports: Annotated[Optional[int], typer.Option(
        "--top-ports",
        help="Scan the N most common TCP ports (e.g. --top-ports 1000).",
        metavar="N",
    )] = None,

    ports: Annotated[Optional[str], typer.Option(
        "--ports", "-p",
        help="Explicit port list / range (e.g. '80,443' or '1-1024').",
        metavar="PORTS",
    )] = None,

    port_all: Annotated[bool, typer.Option(
        "--all-ports", help="Scan all 65 535 ports (slow).",
    )] = False,

    udp: Annotated[bool, typer.Option(
        "--udp", help="Enable UDP scanning (requires root/sudo).",
    )] = False,

    # ── output ────────────────────────────────────────────────────────────────
    report: Annotated[Optional[str], typer.Option(
        "--report", "-r",
        help="Report format(s): html, pdf, json, csv — comma-separated.",
        metavar="FORMATS",
    )] = None,

    output_dir: Annotated[Optional[Path], typer.Option(
        "--output", "-o",
        help="Report output directory.  Default: ./reports",
        metavar="DIR",
    )] = None,

    severity: Annotated[str, typer.Option(
        "--severity", "-s",
        help="Minimum severity to display: INFO LOW MEDIUM HIGH CRITICAL",
        metavar="LEVEL",
    )] = "INFO",

    # ── performance ───────────────────────────────────────────────────────────
    threads: Annotated[Optional[int], typer.Option(
        "--threads", "-t",
        help=f"Thread pool size (default {default_config.network.max_threads}).",
        metavar="N",
    )] = None,

    timeout: Annotated[Optional[float], typer.Option(
        "--timeout",
        help=f"HTTP/connect timeout in seconds (default {default_config.network.http_timeout}).",
        metavar="SECS",
    )] = None,

    rate_limit: Annotated[Optional[float], typer.Option(
        "--rate-limit",
        help="Max requests per second per host (default 10).",
        metavar="RPS",
    )] = None,

    proxy: Annotated[Optional[str], typer.Option(
        "--proxy",
        help="HTTP/HTTPS proxy URL — e.g. http://127.0.0.1:8080",
        metavar="URL",
    )] = None,

    # ── behaviour ─────────────────────────────────────────────────────────────
    dry_run: Annotated[bool, typer.Option(
        "--dry-run", help="Print scan plan and exit without scanning.",
    )] = False,

    no_banner: Annotated[bool, typer.Option(
        "--no-banner", help="Suppress the ASCII banner.",
    )] = False,

    verbose: Annotated[int, typer.Option(
        "--verbose", "-v",
        help="Increase verbosity (-v INFO, -vv DEBUG).",
        count=True,
    )] = 0,
) -> None:
    """
    Scan one or more hosts for vulnerabilities.

    [bold]Examples[/bold]

      moduscan scan 192.168.1.100
      moduscan scan 192.168.1.100 [green]--full --report pdf,html[/green]
      moduscan scan 10.0.0.0/24  [green]--top-ports 1000 --threads 100[/green]
      moduscan scan https://example.com [green]--web --no-ports --severity HIGH[/green]
      moduscan scan example.com  [green]--modules web,cve --report html -o ./out[/green]
    """
    global _INTERRUPT

    # ── Banner ────────────────────────────────────────────────────────────────
    if not no_banner:
        print_banner()

    # ── Config ────────────────────────────────────────────────────────────────
    cfg = build_config(
        threads    = threads,
        timeout    = timeout,
        rate_limit = rate_limit,
        proxy      = proxy,
        output_dir = output_dir,
        formats    = report or "json,html",
        verbose    = verbose,
        severity   = severity,
    )
    configure_logging(cfg)
    if udp:
        cfg.ports.udp_scan = True

    # ── Target resolution ─────────────────────────────────────────────────────
    target_clean  = normalize_target(target)
    hosts, kind   = resolve_targets(target_clean, cfg)

    # ── Module selection ──────────────────────────────────────────────────────
    mod_list_raw = (
        [m.strip() for m in modules.split(",")]
        if modules else list(DEFAULT_MODULES)
    )
    if web and "web" not in mod_list_raw:
        mod_list_raw.append("web")
    selected = resolve_modules(mod_list_raw, cfg, full=full, web_only=web, no_ports=no_ports)

    # ── Port spec ─────────────────────────────────────────────────────────────
    if port_all:
        port_spec: Optional[str] = "all"
    elif top_ports:
        port_spec = f"top{top_ports}"
    elif ports:
        port_spec = ports
    else:
        port_spec = None

    # ── Plan display ──────────────────────────────────────────────────────────
    display_scan_plan(target_clean, kind, hosts, selected, cfg, port_spec, dry_run)

    if dry_run:
        console.print("\n[yellow]Dry-run mode — exiting without scanning.[/yellow]")
        raise typer.Exit(0)

    # ── SIGINT ────────────────────────────────────────────────────────────────
    def _sigint(sig, frame):
        global _INTERRUPT
        _INTERRUPT = True
        console.print("\n[yellow]⚠  Interrupt — finishing current task…[/yellow]")
    signal.signal(signal.SIGINT, _sigint)

    # ── Progress bar ──────────────────────────────────────────────────────────
    total_steps = len(hosts) * len(selected)
    progress    = Progress(
        SpinnerColumn(spinner_name="dots", style="bold red"),
        TextColumn("[progress.description]{task.description}", justify="left"),
        BarColumn(bar_width=30, style="red", complete_style="bold red"),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        TimeRemainingColumn(),
        console   = console,
        transient = False,
        expand    = True,
    )

    console.print()
    console.print(Rule("[bold red]  Scanning  [/bold red]", style="red"))
    console.print()

    scan_start   = datetime.now(timezone.utc)
    all_findings : list[Finding] = []

    with progress:
        overall = progress.add_task("[cyan]Starting…[/cyan]", total=total_steps)
        all_findings = asyncio.run(
            orchestrate(hosts, selected, cfg, port_spec, progress, overall)
        )

    scan_end = datetime.now(timezone.utc)
    elapsed  = (scan_end - scan_start).total_seconds()

    # ── Results ───────────────────────────────────────────────────────────────
    console.print()
    console.print(Rule(f"[bold]Results[/bold]  [dim]{elapsed:.1f}s[/dim]", style="dim"))
    display_severity_summary(all_findings)
    display_findings_table(all_findings, cfg.output.min_severity_score)

    # ── Reports ───────────────────────────────────────────────────────────────
    console.print()
    console.print(Rule("[bold]Generating Reports…[/bold]", style="dim"))
    rg    = ReportGenerator(cfg)
    paths = rg.generate(
        findings   = all_findings,
        target     = target_clean,
        modules    = selected,
        formats    = cfg.output.formats,
        scan_start = scan_start,
        scan_end   = scan_end,
    )
    display_reports_written(paths)

    # ── Exit code ─────────────────────────────────────────────────────────────
    console.print()
    crits  = sum(1 for f in all_findings if f.severity.value == "CRITICAL")
    highs  = sum(1 for f in all_findings if f.severity.value == "HIGH")

    if _INTERRUPT:
        console.print("[yellow]Scan was interrupted.[/yellow]")
        raise typer.Exit(130)
    if crits:
        console.print(f"[bold red]⛔  {crits} CRITICAL finding(s) — immediate action required.[/bold red]")
        raise typer.Exit(2)
    if highs:
        console.print(f"[bold orange1]⚠   {highs} HIGH finding(s) — review recommended.[/bold orange1]")
        raise typer.Exit(1)
    console.print("[bold green]✔  Scan complete — no critical/high findings.[/bold green]")


# =============================================================================
#   R E P O R T   C O M M A N D S
# =============================================================================
@report_app.command("view", help="📋  Pretty-print a JSON report in the terminal.")
def cmd_report_view(
    file: Annotated[Path, typer.Argument(help="Path to a ModuScan JSON report.")],
    severity: Annotated[str, typer.Option(
        "--severity", "-s",
        help="Minimum severity: INFO LOW MEDIUM HIGH CRITICAL",
    )] = "INFO",
    full: Annotated[bool, typer.Option(
        "--full", help="Show evidence & remediation for each finding.",
    )] = False,
) -> None:
    if not file.exists():
        err.print(f"File not found: {file}")
        raise typer.Exit(1)
    try:
        data = json.loads(file.read_text())
    except json.JSONDecodeError as exc:
        err.print(f"Invalid JSON: {exc}")
        raise typer.Exit(1)

    findings: list[Finding] = []
    for raw in data.get("findings", []):
        try:
            findings.append(Finding(
                title       = raw["title"],
                severity    = Severity(raw["severity"]),
                description = raw.get("description", ""),
                target      = raw.get("target", ""),
                module      = raw.get("module", ""),
                evidence    = raw.get("evidence", ""),
                remediation = raw.get("remediation", ""),
                cvss_score  = float(raw.get("cvss_score", 0.0)),
                cve_ids     = raw.get("cve_ids", []),
                references  = raw.get("references", []),
                tags        = raw.get("tags", []),
            ))
        except (KeyError, ValueError):
            continue

    score_map = {"INFO": 0.0, "LOW": 0.1, "MEDIUM": 4.0, "HIGH": 7.0, "CRITICAL": 9.0}
    min_score = score_map.get(severity.upper(), 0.0)
    meta      = data.get("meta", {})

    console.print()
    console.print(Panel(
        f"[bold cyan]Target:[/bold cyan]  {meta.get('target', '?')}\n"
        f"[bold cyan]Scanned:[/bold cyan] {meta.get('scan_start', '?')}\n"
        f"[bold cyan]Tool:[/bold cyan]    ModuScan v{meta.get('version', '?')}\n"
        f"[bold cyan]Modules:[/bold cyan] {', '.join(meta.get('modules', []))}",
        title=f"[bold]{file.name}[/bold]",
        border_style="cyan",
    ))

    display_severity_summary(findings)
    display_findings_table(findings, min_score)

    if full:
        console.print()
        console.print(Rule("[bold]Detail[/bold]", style="dim"))
        for f in sorted(
            [x for x in findings if x.cvss_score >= min_score],
            key=lambda x: (_SEV_ORDER[x.severity.value], -x.cvss_score),
        ):
            _print_finding_detail(f)


@report_app.command("diff", help="🔄  Show new and resolved findings between two scans.")
def cmd_report_diff(
    before: Annotated[Path, typer.Argument(help="Older JSON report.")],
    after:  Annotated[Path, typer.Argument(help="Newer JSON report.")],
) -> None:
    for p in (before, after):
        if not p.exists():
            err.print(f"File not found: {p}")
            raise typer.Exit(1)

    b_data    = json.loads(before.read_text())
    a_data    = json.loads(after.read_text())
    b_titles  = {f["title"]: f for f in b_data.get("findings", [])}
    a_titles  = {f["title"]: f for f in a_data.get("findings", [])}
    new_keys  = set(a_titles) - set(b_titles)
    fixed_keys= set(b_titles) - set(a_titles)
    unchanged = set(a_titles) & set(b_titles)

    console.print()
    console.print(Panel(
        f"[bold]Before:[/bold] {before.name}   [bold]After:[/bold] {after.name}\n"
        f"New: [red]{len(new_keys)}[/red]   "
        f"Resolved: [green]{len(fixed_keys)}[/green]   "
        f"Unchanged: [dim]{len(unchanged)}[/dim]",
        title="[bold]Report Diff[/bold]",
        border_style="dim",
    ))

    if new_keys:
        console.print(f"\n[bold red]▲  New findings ({len(new_keys)})[/bold red]")
        for t in sorted(new_keys):
            sev = a_titles[t].get("severity", "INFO")
            console.print(
                f"  [{_SEV_STYLE.get(sev,'white')}]{_SEV_EMOJI.get(sev,'')} {t}[/{_SEV_STYLE.get(sev,'white')}]"
            )

    if fixed_keys:
        console.print(f"\n[bold green]▼  Resolved ({len(fixed_keys)})[/bold green]")
        for t in sorted(fixed_keys):
            console.print(f"  [green]✓[/green] [dim]{t}[/dim]")

    if not new_keys and not fixed_keys:
        console.print("\n[green]No changes between reports.[/green]")

    raise typer.Exit(1 if new_keys else 0)


@report_app.command("convert", help="🔄  Re-render a JSON report to HTML / PDF / CSV.")
def cmd_report_convert(
    file:    Annotated[Path, typer.Argument(help="Source JSON report.")],
    formats: Annotated[str, typer.Option("--format", "-f", help="html, pdf, csv")] = "html",
    output_dir: Annotated[Optional[Path], typer.Option("--output", "-o")] = None,
) -> None:
    if not file.exists():
        err.print(f"File not found: {file}")
        raise typer.Exit(1)
    data = json.loads(file.read_text())
    meta = data.get("meta", {})
    findings: list[Finding] = []
    for raw in data.get("findings", []):
        try:
            findings.append(Finding(
                title       = raw["title"],
                severity    = Severity(raw["severity"]),
                description = raw.get("description", ""),
                target      = raw.get("target", ""),
                module      = raw.get("module", ""),
                evidence    = raw.get("evidence", ""),
                remediation = raw.get("remediation", ""),
                cvss_score  = float(raw.get("cvss_score", 0.0)),
                cve_ids     = raw.get("cve_ids", []),
                references  = raw.get("references", []),
                tags        = raw.get("tags", []),
            ))
        except (KeyError, ValueError):
            continue
    cfg   = build_config(formats=formats, output_dir=output_dir)
    rg    = ReportGenerator(cfg)
    paths = rg.generate(
        findings  = findings,
        target    = meta.get("target", "unknown"),
        modules   = meta.get("modules", []),
        formats   = [f.strip() for f in formats.split(",")],
        output_dir= output_dir,
    )
    display_reports_written(paths)


# =============================================================================
#   M O D U L E S   C O M M A N D
# =============================================================================
@app.command("modules", help="🧩  List available scanner modules.")
def cmd_modules(
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Show import paths.")] = False,
) -> None:
    table = Table(
        title        = "[bold]ModuScan — Available Modules[/bold]",
        box          = box.ROUNDED,
        show_lines   = True,
        header_style = "bold white on grey15",
        border_style = "red",
        expand       = True,
    )
    table.add_column("",       width=3, no_wrap=True)
    table.add_column("Module", style="bold cyan", width=10, no_wrap=True)
    table.add_column("Label",  style="white",     width=24, no_wrap=True)
    table.add_column("Description")
    if verbose:
        table.add_column("Import", style="dim", width=28)

    for name, meta in MODULE_REGISTRY.items():
        row = [meta["icon"], name, meta["label"], meta["desc"]]
        if verbose:
            row.append(meta["import"])
        table.add_row(*row)

    console.print()
    console.print(table)
    console.print(
        f"\n[dim]Example: [bold]moduscan scan <target> --modules web,cve[/bold][/dim]"
    )


# =============================================================================
#   C O N F I G   C O M M A N D
# =============================================================================
@app.command("config", help="⚙️   Show current configuration and environment.")
def cmd_config(
    show_keys: Annotated[bool, typer.Option(
        "--show-keys", help="Reveal API key values (masked by default).",
    )] = False,
) -> None:
    cfg = default_config

    def _mask(val: Optional[str]) -> str:
        if not val:       return "[dim]not set[/dim]"
        if not show_keys: return f"[green]● set[/green] [dim]({val[:4]}…)[/dim]"
        return f"[yellow]{val}[/yellow]"

    def _bool(val: bool) -> str:
        return "[green]✔[/green]" if val else "[red]✗[/red]"

    grid = Table.grid(padding=(0, 3))
    grid.add_column(style="dim", justify="right")
    grid.add_column()

    sections: list[tuple[str, list[tuple[str, str]]]] = [
        ("🌐 Network", [
            ("Threads",      str(cfg.network.max_threads)),
            ("HTTP Timeout", f"{cfg.network.http_timeout}s"),
            ("DNS Timeout",  f"{cfg.network.dns_timeout}s"),
            ("Rate Limit",   f"{cfg.network.rate_limit_rps} req/s"),
            ("Max Retries",  str(cfg.network.max_retries)),
            ("Proxy",        cfg.network.http_proxy or "[dim]none[/dim]"),
        ]),
        ("🔌 Port Scanner", [
            ("Default Ports", ", ".join(str(p) for p in cfg.ports.default_ports[:8]) + " …"),
            ("UDP Scan",      _bool(cfg.ports.udp_scan)),
            ("Top Ports",     str(cfg.ports.top_ports)),
        ]),
        ("🌐 Web Scanner", [
            ("Crawl Depth",  str(cfg.web.crawl_depth)),
            ("Check SQLi",   _bool(cfg.web.check_sqli)),
            ("Check XSS",    _bool(cfg.web.check_xss)),
            ("Check LFI",    _bool(cfg.web.check_lfi)),
            ("Check SSRF",   _bool(cfg.web.check_ssrf)),
            ("Check CORS",   _bool(cfg.web.check_open_redirect)),
        ]),
        ("📁 Output", [
            ("Output Dir",   str(cfg.output.output_dir)),
            ("Formats",      ", ".join(cfg.output.formats)),
            ("Min Severity", str(cfg.output.min_severity_score)),
            ("Log Level",    cfg.logging.log_level),
            ("Log to File",  _bool(cfg.logging.log_to_file)),
        ]),
        ("🔑 API Keys", [
            ("NVD",            _mask(cfg.api.nvd_api_key)),
            ("Shodan",         _mask(cfg.api.shodan_api_key)),
            ("VirusTotal",     _mask(cfg.api.virustotal_api_key)),
            ("SecurityTrails", _mask(cfg.api.securitytrails_key)),
        ]),
        ("💻 Environment", [
            ("Hostname",  socket.gethostname()),
            ("Platform",  f"{platform.system()} {platform.release()}"),
            ("Python",    platform.python_version()),
            ("Scanner",   f"ModuScan v{cfg.version}"),
            ("Author",    cfg.author),
        ]),
    ]

    console.print()
    for section_title, rows in sections:
        console.print(f"  [bold red]{section_title}[/bold red]")
        for k, v in rows:
            grid.add_row(k, v)
        grid.add_row("", "")

    console.print(Panel(grid, border_style="dim", padding=(1, 2)))
    console.print("[dim]Override any setting via env vars — see [bold].env.example[/bold].[/dim]\n")


# =============================================================================
#   V E R S I O N   C A L L B A C K
# =============================================================================
def _version_cb(value: bool) -> None:
    if value:
        console.print("[bold]ModuScan[/bold]  [red]v1.0.0[/red]  by [bold]Silence[/bold]")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def _main_cb(
    ctx: typer.Context,
    version: Annotated[Optional[bool], typer.Option(
        "--version", "-V",
        callback = _version_cb,
        is_eager = True,
        help     = "Show version and exit.",
    )] = None,
) -> None:
    """🔴  ModuScan — Modular Vulnerability Scanner by Silence"""
    if ctx.invoked_subcommand is None:
        print_banner()
        console.print(ctx.get_help())


# =============================================================================
#   E N T R Y   P O I N T
# =============================================================================
def main() -> None:
    app()


if __name__ == "__main__":
    main()
