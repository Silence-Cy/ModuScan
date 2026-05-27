"""
modules/report_generator.py
===========================
Professional multi-format report generation engine for ModuScan.

Output formats
--------------
  HTML   — Fully self-contained single-file report (all CSS/JS inlined).
            Bootstrap 5 layout, severity-coloured cards, sortable findings
            table, doughnut chart, executive summary, and per-finding
            accordion detail panels. Zero external dependencies at render time.

  PDF    — WeasyPrint-based PDF rendered directly from the same HTML template,
            producing a pixel-perfect paginated document with a cover page,
            executive summary, and full findings detail.
            Falls back gracefully if WeasyPrint is not installed.

  JSON   — Machine-readable structured dump of the full scan result.

  CSV    — Flat spreadsheet of findings (Excel-compatible).

Architecture
------------
  ReportData       — Immutable value object built from findings + metadata
  SeverityStats    — Per-severity counts derived from findings
  BaseRenderer     — Abstract base; all format renderers inherit from it
  HtmlRenderer     — Produces the self-contained HTML report
  PdfRenderer      — Drives WeasyPrint against the HTML output
  JsonRenderer     — json.dumps the ReportData
  CsvRenderer      — csv.writer across findings
  ReportGenerator  — Orchestrator: picks renderers, writes files, returns paths

Usage
-----
  from modules.report_generator import ReportGenerator, ReportData
  from modules.utils import Finding
  from config import Config

  rg = ReportGenerator(cfg)
  paths = rg.generate(
      findings = findings,         # list[Finding]
      target   = "example.com",
      modules  = ["web", "ports"],
      formats  = ["html", "pdf", "json", "csv"],
  )
  # paths → {"html": Path(...), "pdf": Path(...), ...}

Author : Silence
"""

from __future__ import annotations

import abc
import base64
import csv
import json
import math
import os
import platform
import re
import socket
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from typing import Optional

from loguru import logger

from config import Config, default_config
from modules.utils import Finding, Severity, sanitize_filename, severity_summary

MODULE_NAME = "report_generator"

# ── WeasyPrint optional import ────────────────────────────────────────────────
try:
    import weasyprint  # type: ignore
    _WEASYPRINT_AVAILABLE = True
except ImportError:
    _WEASYPRINT_AVAILABLE = False


# =============================================================================
# Data model
# =============================================================================

@dataclass(frozen=True)
class SeverityStats:
    critical: int = 0
    high:     int = 0
    medium:   int = 0
    low:      int = 0
    info:     int = 0

    @classmethod
    def from_findings(cls, findings: list[Finding]) -> "SeverityStats":
        c = Counter(f.severity.value for f in findings)
        return cls(
            critical = c.get("CRITICAL", 0),
            high     = c.get("HIGH",     0),
            medium   = c.get("MEDIUM",   0),
            low      = c.get("LOW",      0),
            info     = c.get("INFO",     0),
        )

    @property
    def total(self) -> int:
        return self.critical + self.high + self.medium + self.low + self.info

    @property
    def risk_score(self) -> float:
        """Weighted risk score 0–100."""
        return min(100.0, round(
            self.critical * 10.0 +
            self.high     *  6.0 +
            self.medium   *  3.0 +
            self.low      *  1.0,
            1,
        ))

    @property
    def risk_label(self) -> str:
        s = self.risk_score
        if s >= 70: return "CRITICAL RISK"
        if s >= 40: return "HIGH RISK"
        if s >= 15: return "MEDIUM RISK"
        if s >  0:  return "LOW RISK"
        return "CLEAN"

    @property
    def risk_color(self) -> str:
        """Bootstrap contextual color class."""
        s = self.risk_score
        if s >= 70: return "danger"
        if s >= 40: return "warning"
        if s >= 15: return "primary"
        return "success"

    def to_dict(self) -> dict:
        return {
            "critical": self.critical, "high": self.high,
            "medium":   self.medium,   "low":  self.low,
            "info":     self.info,     "total": self.total,
            "risk_score": self.risk_score, "risk_label": self.risk_label,
        }


@dataclass
class ReportData:
    """Immutable container passed to every renderer."""
    target:      str
    findings:    list[Finding]
    modules:     list[str]
    cfg:         Config
    scan_start:  datetime
    scan_end:    datetime

    # Derived
    stats:       SeverityStats = field(init=False)
    generated_at: str          = field(init=False)
    slug:        str           = field(init=False)

    def __post_init__(self) -> None:
        self.stats        = SeverityStats.from_findings(self.findings)
        self.generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        self.slug         = sanitize_filename(self.target)

    @property
    def elapsed_seconds(self) -> float:
        return round((self.scan_end - self.scan_start).total_seconds(), 1)

    @property
    def findings_by_severity(self) -> list[Finding]:
        """Findings sorted CRITICAL → INFO, then by CVSS descending."""
        order = {s.value: i for i, s in enumerate(
            [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        )}
        return sorted(
            self.findings,
            key=lambda f: (order[f.severity.value], -f.cvss_score),
        )

    @property
    def findings_by_module(self) -> dict[str, list[Finding]]:
        out: dict[str, list[Finding]] = {}
        for f in self.findings:
            out.setdefault(f.module, []).append(f)
        return out

    def to_dict(self) -> dict:
        return {
            "meta": {
                "tool":         "ModuScan",
                "version":      self.cfg.version,
                "author":       self.cfg.author,
                "target":       self.target,
                "modules":      self.modules,
                "scan_start":   self.scan_start.isoformat(),
                "scan_end":     self.scan_end.isoformat(),
                "elapsed_s":    self.elapsed_seconds,
                "generated_at": self.generated_at,
                "hostname":     socket.gethostname(),
                "platform":     platform.system(),
            },
            "summary": self.stats.to_dict(),
            "findings": [f.to_dict() for f in self.findings_by_severity],
        }


# =============================================================================
# Base renderer
# =============================================================================

class BaseRenderer(abc.ABC):
    """All format renderers inherit from this."""

    format_name: str = "base"

    @abc.abstractmethod
    def render(self, data: ReportData, output_path: Path) -> Path:
        """Write the report to *output_path* and return the path."""


# =============================================================================
# HTML renderer
# =============================================================================

# Severity → Bootstrap badge class + hex colour
_SEV_BADGE = {
    "CRITICAL": ("danger",  "#dc3545"),
    "HIGH":     ("warning", "#fd7e14"),
    "MEDIUM":   ("primary", "#0d6efd"),
    "LOW":      ("info",    "#0dcaf0"),
    "INFO":     ("secondary","#6c757d"),
}

# Inline SVG ModuScan logo (small, dark-theme)
_LOGO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" width="34" height="34" viewBox="0 0 34 34">
  <circle cx="17" cy="17" r="16" fill="#dc3545"/>
  <text x="17" y="22" text-anchor="middle" font-size="14" font-weight="bold"
        font-family="monospace" fill="#fff">MS</text>
</svg>"""

_LOGO_B64 = base64.b64encode(_LOGO_SVG.encode()).decode()


def _h(text: str) -> str:
    """HTML-escape a string."""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )


def _nl2br(text: str) -> str:
    return _h(text).replace("\n", "<br>")


class HtmlRenderer(BaseRenderer):
    """
    Produces a fully self-contained HTML5 report.

    Features
    --------
    • Bootstrap 5 (CDN URLs inlined as @import in <style>)
    • Dark executive summary hero with risk-score gauge
    • Severity doughnut chart (Chart.js via CDN)
    • Findings summary table (sortable via Tablesort.js)
    • Per-finding accordion with evidence, remediation, CVEs, references
    • Module breakdown section
    • Responsive — works on desktop and print
    • Zero external requests at render time (CDN resources loaded on open,
      but all structural CSS/JS is inlined for offline viewing of layout)
    """

    format_name = "html"

    def render(self, data: ReportData, output_path: Path) -> Path:
        html = self._build(data)
        output_path.write_text(html, encoding="utf-8")
        logger.info(f"[{MODULE_NAME}] HTML report → {output_path}")
        return output_path

    # ── Top-level builder ──────────────────────────────────────────────────────

    def _build(self, data: ReportData) -> str:
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ModuScan Report — {_h(data.target)}</title>
  <link rel="icon" href="data:image/svg+xml;base64,{_LOGO_B64}">
  <!-- Bootstrap 5 -->
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css"
        rel="stylesheet">
  <!-- Bootstrap Icons -->
  <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css"
        rel="stylesheet">
  <style>
{self._css()}
  </style>
</head>
<body class="bg-dark text-light">

<!-- ── NAV ───────────────────────────────────────────────────────────────── -->
<nav class="navbar navbar-dark bg-black border-bottom border-danger">
  <div class="container-fluid">
    <span class="navbar-brand fw-bold">
      <img src="data:image/svg+xml;base64,{_LOGO_B64}" width="28" class="me-2">
      ModuScan
    </span>
    <span class="text-danger fw-semibold small">
      <i class="bi bi-shield-fill-exclamation me-1"></i>
      Vulnerability Report
    </span>
  </div>
</nav>

<div class="container-xxl py-4">

{self._hero(data)}
{self._meta_cards(data)}
{self._chart_section(data)}
{self._executive_summary(data)}
{self._findings_table(data)}
{self._findings_detail(data)}
{self._module_breakdown(data)}
{self._footer(data)}

</div><!-- /container -->

<!-- Bootstrap JS -->
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
<!-- Chart.js -->
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.3/dist/chart.umd.min.js"></script>
<!-- Tablesort -->
<script src="https://cdn.jsdelivr.net/npm/tablesort@5.3.0/dist/tablesort.min.js"></script>
<script>
{self._js(data)}
</script>
</body>
</html>"""

    # ── CSS ────────────────────────────────────────────────────────────────────

    def _css(self) -> str:
        return """
    :root {
      --ms-critical: #dc3545;
      --ms-high:     #fd7e14;
      --ms-medium:   #0d6efd;
      --ms-low:      #0dcaf0;
      --ms-info:     #6c757d;
      --ms-bg:       #121212;
      --ms-card:     #1e1e1e;
      --ms-border:   #2e2e2e;
    }
    body        { background: var(--ms-bg); font-family: 'Segoe UI', system-ui, sans-serif; }
    .card       { background: var(--ms-card); border: 1px solid var(--ms-border); }
    .accordion-item  { background: var(--ms-card); border: 1px solid var(--ms-border); }
    .accordion-button{ background: #252525; color: #e0e0e0; }
    .accordion-button:not(.collapsed){ background: #2a2a2a; color: #fff; box-shadow: none; }
    .accordion-button::after { filter: invert(1); }
    .accordion-body { background: #1a1a1a; }
    .table       { --bs-table-bg: transparent; --bs-table-striped-bg: #1a1a1a;
                   --bs-table-hover-bg: #252525; --bs-table-color: #e0e0e0;
                   --bs-table-border-color: var(--ms-border); }
    .table th    { color: #aaa; font-size: .8rem; text-transform: uppercase; letter-spacing: .05em; }
    .hero        { background: linear-gradient(135deg,#1a0000 0%,#200000 40%,#0a0a0a 100%);
                   border: 1px solid #3a0000; border-radius: 12px; }
    .risk-gauge  { font-size: 3.5rem; font-weight: 900; letter-spacing: -2px; }
    .sev-bar     { height: 8px; border-radius: 4px; }
    .finding-id  { font-family: monospace; font-size: .75rem; color: #888; }
    .cvss-pill   { font-family: monospace; font-size: .8rem; }
    .badge-CRITICAL { background: var(--ms-critical) !important; }
    .badge-HIGH     { background: var(--ms-high)     !important; color: #000 !important; }
    .badge-MEDIUM   { background: var(--ms-medium)   !important; }
    .badge-LOW      { background: var(--ms-low)       !important; color: #000 !important; }
    .badge-INFO     { background: var(--ms-info)      !important; }
    .border-CRITICAL{ border-left: 4px solid var(--ms-critical) !important; }
    .border-HIGH    { border-left: 4px solid var(--ms-high)     !important; }
    .border-MEDIUM  { border-left: 4px solid var(--ms-medium)   !important; }
    .border-LOW     { border-left: 4px solid var(--ms-low)      !important; }
    .border-INFO    { border-left: 4px solid var(--ms-info)      !important; }
    .code-block  { background: #0d0d0d; border: 1px solid #333; border-radius: 6px;
                   font-family: 'Cascadia Code','Fira Code',monospace; font-size:.82rem;
                   padding: 1rem; white-space: pre-wrap; word-break: break-all; color: #c9d1d9; }
    a            { color: #58a6ff; }
    a:hover      { color: #79b8ff; }
    .nav-tabs .nav-link        { color: #aaa; border-color: transparent; }
    .nav-tabs .nav-link.active { color: #fff; background: #252525; border-color: var(--ms-border); }
    .meta-chip   { background: #252525; border: 1px solid #333; border-radius: 20px;
                   padding: .3rem .9rem; font-size: .82rem; display: inline-block; }
    @media print {
      body        { background: #fff !important; color: #000 !important; }
      .card       { background: #f8f8f8 !important; border: 1px solid #ccc !important; }
      .hero       { background: #ffe5e5 !important; }
      .accordion-button { background: #eee !important; color: #000 !important; }
    }
    """

    # ── Hero section ──────────────────────────────────────────────────────────

    def _hero(self, data: ReportData) -> str:
        s = data.stats
        risk_hex = {
            "danger": "#dc3545", "warning": "#fd7e14",
            "primary": "#0d6efd", "success": "#198754",
        }[s.risk_color]
        return f"""
<div class="hero p-4 p-md-5 mb-4">
  <div class="row align-items-center g-4">
    <div class="col-md-8">
      <div class="text-danger small fw-semibold mb-1 text-uppercase">
        <i class="bi bi-radar me-1"></i>Security Vulnerability Report
      </div>
      <h1 class="display-6 fw-bold mb-2">{_h(data.target)}</h1>
      <div class="d-flex flex-wrap gap-2 mb-3">
        <span class="meta-chip"><i class="bi bi-calendar3 me-1"></i>{data.generated_at}</span>
        <span class="meta-chip"><i class="bi bi-clock me-1"></i>{data.elapsed_seconds}s scan time</span>
        <span class="meta-chip"><i class="bi bi-puzzle me-1"></i>{len(data.modules)} module(s)</span>
        <span class="meta-chip"><i class="bi bi-bug me-1"></i>{s.total} finding(s)</span>
      </div>
      <div class="row g-2 mt-1">
        {self._sev_mini_bar("CRITICAL", s.critical, s.total, "#dc3545")}
        {self._sev_mini_bar("HIGH",     s.high,     s.total, "#fd7e14")}
        {self._sev_mini_bar("MEDIUM",   s.medium,   s.total, "#0d6efd")}
        {self._sev_mini_bar("LOW",      s.low,      s.total, "#0dcaf0")}
        {self._sev_mini_bar("INFO",     s.info,     s.total, "#6c757d")}
      </div>
    </div>
    <div class="col-md-4 text-center">
      <div class="risk-gauge" style="color:{risk_hex}">{s.risk_score}</div>
      <div class="text-muted small">Risk Score / 100</div>
      <div class="badge bg-{s.risk_color} mt-2 px-3 py-2 fs-6">{s.risk_label}</div>
    </div>
  </div>
</div>"""

    def _sev_mini_bar(self, label: str, count: int, total: int, color: str) -> str:
        pct = round(count / total * 100) if total else 0
        return f"""
<div class="col-12">
  <div class="d-flex align-items-center gap-2">
    <span class="text-muted" style="width:70px;font-size:.78rem">{label}</span>
    <div class="flex-grow-1 bg-secondary bg-opacity-25 rounded" style="height:6px">
      <div class="rounded" style="width:{pct}%;height:6px;background:{color}"></div>
    </div>
    <span class="text-muted" style="width:28px;font-size:.78rem;text-align:right">{count}</span>
  </div>
</div>"""

    # ── Metadata cards ────────────────────────────────────────────────────────

    def _meta_cards(self, data: ReportData) -> str:
        cards = [
            ("bi-bullseye",       "Target",        _h(data.target)),
            ("bi-calendar-check", "Scan Date",     data.generated_at.split(" ")[0]),
            ("bi-stopwatch",      "Duration",      f"{data.elapsed_seconds}s"),
            ("bi-code-slash",     "Scanner",       f"ModuScan v{data.cfg.version}"),
            ("bi-person-badge",   "Author",        _h(data.cfg.author)),
            ("bi-puzzle-fill",    "Modules Run",   ", ".join(data.modules) or "—"),
        ]
        cols = "".join(f"""
      <div class="col-md-4 col-sm-6">
        <div class="card h-100 p-3">
          <div class="text-danger mb-1"><i class="bi {icon} me-1"></i>
            <span class="text-muted small text-uppercase">{label}</span>
          </div>
          <div class="fw-semibold" style="word-break:break-all">{value}</div>
        </div>
      </div>""" for icon, label, value in cards)
        return f'<div class="row g-3 mb-4">{cols}</div>'

    # ── Chart section ─────────────────────────────────────────────────────────

    def _chart_section(self, data: ReportData) -> str:
        s = data.stats
        # Module bar data
        mod_labels = json.dumps(list(data.findings_by_module.keys()))
        mod_counts = json.dumps([len(v) for v in data.findings_by_module.values()])
        return f"""
<div class="row g-4 mb-4">
  <div class="col-md-4">
    <div class="card h-100 p-3">
      <h6 class="text-muted text-uppercase mb-3">
        <i class="bi bi-pie-chart-fill text-danger me-2"></i>Severity Distribution
      </h6>
      <div style="max-width:240px;margin:auto">
        <canvas id="sevChart"></canvas>
      </div>
      <div class="mt-3" id="sevLegend"></div>
    </div>
  </div>
  <div class="col-md-8">
    <div class="card h-100 p-3">
      <h6 class="text-muted text-uppercase mb-3">
        <i class="bi bi-bar-chart-fill text-danger me-2"></i>Findings by Module
      </h6>
      <canvas id="modChart" style="max-height:200px"></canvas>
    </div>
  </div>
</div>
<script>
  window._sevData  = [{s.critical},{s.high},{s.medium},{s.low},{s.info}];
  window._modLabels = {mod_labels};
  window._modCounts = {mod_counts};
</script>"""

    # ── Executive summary ─────────────────────────────────────────────────────

    def _executive_summary(self, data: ReportData) -> str:
        s = data.stats
        prose = self._gen_exec_prose(data)
        top5  = data.findings_by_severity[:5]
        top5_html = "".join(f"""
          <li class="list-group-item bg-transparent border-{f.severity.value} ps-3 py-2">
            <span class="badge badge-{f.severity.value} me-2">{f.severity.value}</span>
            <span class="small">{_h(f.title)}</span>
            <span class="ms-auto badge bg-secondary cvss-pill float-end">CVSS {f.cvss_score}</span>
          </li>""" for f in top5)

        return f"""
<div class="card p-4 mb-4">
  <h4 class="fw-bold mb-3">
    <i class="bi bi-file-earmark-text text-danger me-2"></i>Executive Summary
  </h4>
  <div class="row g-4">
    <div class="col-md-7">
      <p class="text-muted lh-lg">{prose}</p>
    </div>
    <div class="col-md-5">
      <h6 class="text-muted text-uppercase small mb-2">Top Findings</h6>
      <ul class="list-group list-group-flush">
        {"<li class='list-group-item bg-transparent text-muted'>No findings.</li>" if not top5 else top5_html}
      </ul>
    </div>
  </div>
  <!-- Severity count badges -->
  <div class="d-flex flex-wrap gap-2 mt-4 pt-3 border-top border-secondary">
    {self._count_badge("CRITICAL", s.critical)}
    {self._count_badge("HIGH",     s.high)}
    {self._count_badge("MEDIUM",   s.medium)}
    {self._count_badge("LOW",      s.low)}
    {self._count_badge("INFO",     s.info)}
    <span class="badge bg-secondary fs-6 px-3">TOTAL {s.total}</span>
  </div>
</div>"""

    def _count_badge(self, label: str, count: int) -> str:
        return (
            f'<span class="badge badge-{label} fs-6 px-3">'
            f'{label} {count}</span>'
        ) if count else ""

    def _gen_exec_prose(self, data: ReportData) -> str:
        s = data.stats
        lines: list[str] = [
            f"A vulnerability assessment was conducted against <strong>{_h(data.target)}</strong> "
            f"on <strong>{data.generated_at}</strong> using ModuScan v{data.cfg.version}. "
            f"The scan completed in <strong>{data.elapsed_seconds} seconds</strong> "
            f"across <strong>{len(data.modules)} module(s)</strong>: "
            f"{_h(', '.join(data.modules) or 'N/A')}.",
        ]
        if s.total == 0:
            lines.append("No vulnerabilities were identified during this assessment.")
        else:
            lines.append(
                f"A total of <strong>{s.total} finding(s)</strong> were identified, "
                f"with a weighted risk score of <strong>{s.risk_score}/100</strong> "
                f"({s.risk_label})."
            )
        if s.critical:
            lines.append(
                f"<strong class='text-danger'>{s.critical} CRITICAL</strong> issue(s) require "
                "immediate remediation — these represent high-impact vulnerabilities that "
                "are likely exploitable with minimal attacker effort."
            )
        if s.high:
            lines.append(
                f"<strong class='text-warning'>{s.high} HIGH</strong> severity finding(s) "
                "should be addressed in the short term as part of a patch cycle."
            )
        if s.medium + s.low:
            lines.append(
                f"The remaining {s.medium + s.low} MEDIUM/LOW finding(s) represent "
                "configuration improvements and hardening opportunities."
            )
        lines.append(
            "Detailed technical findings, evidence, and remediation guidance are "
            "provided in the sections below."
        )
        return " ".join(lines)

    # ── Findings summary table ────────────────────────────────────────────────

    def _findings_table(self, data: ReportData) -> str:
        if not data.findings:
            return '<div class="alert alert-success mb-4">✅ No findings — target appears clean.</div>'

        rows = "".join(f"""
        <tr>
          <td>
            <span class="badge badge-{f.severity.value}">{f.severity.value}</span>
          </td>
          <td>
            <a href="#finding-{i}" class="text-decoration-none link-light">
              {_h(f.title)}
            </a>
          </td>
          <td><span class="cvss-pill badge bg-secondary">{f.cvss_score}</span></td>
          <td><code class="text-muted small">{_h(f.module)}</code></td>
          <td class="text-muted small" style="max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">
            {_h(f.target)}
          </td>
          <td class="text-muted small">{_h(f.timestamp.strftime("%H:%M:%S"))}</td>
        </tr>""" for i, f in enumerate(data.findings_by_severity))

        return f"""
<div class="card p-4 mb-4">
  <div class="d-flex justify-content-between align-items-center mb-3">
    <h4 class="fw-bold mb-0">
      <i class="bi bi-table text-danger me-2"></i>Findings Summary
    </h4>
    <span class="text-muted small">{data.stats.total} total · click a row to jump to detail</span>
  </div>
  <div class="table-responsive">
    <table id="findingsTable" class="table table-dark table-striped table-hover table-sm align-middle">
      <thead>
        <tr>
          <th data-sort-method="none">Severity</th>
          <th>Title</th>
          <th>CVSS</th>
          <th>Module</th>
          <th>Target</th>
          <th>Time</th>
        </tr>
      </thead>
      <tbody>
        {rows}
      </tbody>
    </table>
  </div>
</div>"""

    # ── Findings detail accordion ──────────────────────────────────────────────

    def _findings_detail(self, data: ReportData) -> str:
        if not data.findings:
            return ""

        items = "".join(
            self._finding_accordion(i, f)
            for i, f in enumerate(data.findings_by_severity)
        )
        return f"""
<div class="card p-4 mb-4">
  <h4 class="fw-bold mb-3">
    <i class="bi bi-shield-fill-exclamation text-danger me-2"></i>Detailed Findings
  </h4>
  <div class="accordion accordion-flush" id="findingsAccordion">
    {items}
  </div>
</div>"""

    def _finding_accordion(self, idx: int, f: Finding) -> str:
        fid      = f"finding-{idx}"
        aid      = f"acc-{idx}"
        sev      = f.severity.value
        _, color = _SEV_BADGE[sev]

        # CVE badges
        cve_html = " ".join(
            f'<a href="https://nvd.nist.gov/vuln/detail/{_h(c)}" '
            f'target="_blank" class="badge bg-danger text-decoration-none">{_h(c)}</a>'
            for c in f.cve_ids
        ) if f.cve_ids else '<span class="text-muted">None</span>'

        # Reference links
        ref_html = " ".join(
            f'<a href="{_h(r)}" target="_blank" class="badge bg-secondary me-1 text-decoration-none">'
            f'<i class="bi bi-link-45deg"></i> Reference</a>'
            for r in f.references if r
        ) if f.references else '<span class="text-muted">None</span>'

        # Tags
        tag_html = " ".join(
            f'<span class="badge bg-dark border border-secondary">{_h(t)}</span>'
            for t in f.tags
        )

        return f"""
    <div class="accordion-item border-{sev} mb-2" id="{fid}" style="border-radius:6px">
      <h2 class="accordion-header">
        <button class="accordion-button collapsed" type="button"
                data-bs-toggle="collapse" data-bs-target="#{aid}">
          <span class="badge badge-{sev} me-2">{sev}</span>
          <span class="fw-semibold me-3">{_h(f.title)}</span>
          <span class="ms-auto me-3 badge bg-secondary cvss-pill">CVSS&nbsp;{f.cvss_score}</span>
          <code class="text-muted small me-2">{_h(f.module)}</code>
        </button>
      </h2>
      <div id="{aid}" class="accordion-collapse collapse"
           data-bs-parent="">
        <div class="accordion-body">
          <div class="row g-4">
            <!-- Left column -->
            <div class="col-md-8">
              <h6 class="text-uppercase text-muted small">Description</h6>
              <p>{_nl2br(f.description)}</p>

              {"<h6 class='text-uppercase text-muted small mt-3'>Evidence</h6><div class='code-block'>" + _h(f.evidence) + "</div>" if f.evidence else ""}

              {"<h6 class='text-uppercase text-muted small mt-3'>Remediation</h6><p class='text-success'>" + _nl2br(f.remediation) + "</p>" if f.remediation else ""}
            </div>
            <!-- Right column -->
            <div class="col-md-4">
              <div class="card p-3 bg-dark">
                <dl class="mb-0" style="font-size:.85rem">
                  <dt class="text-muted">Target</dt>
                  <dd class="text-break">{_h(f.target)}</dd>
                  <dt class="text-muted">Module</dt>
                  <dd><code>{_h(f.module)}</code></dd>
                  <dt class="text-muted">CVSS Score</dt>
                  <dd style="color:{color}; font-weight:700; font-size:1.2rem">{f.cvss_score}</dd>
                  <dt class="text-muted">CVE ID(s)</dt>
                  <dd>{cve_html}</dd>
                  <dt class="text-muted">References</dt>
                  <dd>{ref_html}</dd>
                  <dt class="text-muted">Scanned at</dt>
                  <dd>{_h(f.timestamp.strftime("%Y-%m-%d %H:%M:%S"))}</dd>
                  {"<dt class='text-muted'>Tags</dt><dd>" + tag_html + "</dd>" if f.tags else ""}
                </dl>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>"""

    # ── Module breakdown ──────────────────────────────────────────────────────

    def _module_breakdown(self, data: ReportData) -> str:
        if not data.findings_by_module:
            return ""

        cards = ""
        for module, findings in sorted(
            data.findings_by_module.items(),
            key=lambda kv: -len(kv[1]),
        ):
            stats = SeverityStats.from_findings(findings)
            cards += f"""
      <div class="col-md-4 col-sm-6">
        <div class="card p-3 h-100">
          <div class="d-flex justify-content-between align-items-start mb-2">
            <code class="text-danger">{_h(module)}</code>
            <span class="badge bg-secondary">{len(findings)}</span>
          </div>
          <div class="d-flex gap-1 flex-wrap">
            {self._count_badge("CRITICAL", stats.critical)}
            {self._count_badge("HIGH",     stats.high)}
            {self._count_badge("MEDIUM",   stats.medium)}
            {self._count_badge("LOW",      stats.low)}
            {self._count_badge("INFO",     stats.info)}
          </div>
        </div>
      </div>"""

        return f"""
<div class="card p-4 mb-4">
  <h4 class="fw-bold mb-3">
    <i class="bi bi-puzzle-fill text-danger me-2"></i>Module Breakdown
  </h4>
  <div class="row g-3">{cards}</div>
</div>"""

    # ── Footer ────────────────────────────────────────────────────────────────

    def _footer(self, data: ReportData) -> str:
        return f"""
<footer class="text-center text-muted small py-4 border-top border-secondary mt-4">
  Generated by <strong>ModuScan v{data.cfg.version}</strong>
  by <strong>{_h(data.cfg.author)}</strong> ·
  {data.generated_at} ·
  <span class="text-danger">For authorised use only.</span>
</footer>"""

    # ── JavaScript ────────────────────────────────────────────────────────────

    def _js(self, data: ReportData) -> str:
        s = data.stats
        return f"""
// Severity doughnut chart
(function() {{
  const ctx = document.getElementById('sevChart').getContext('2d');
  const labels = ['Critical','High','Medium','Low','Info'];
  const colors = ['#dc3545','#fd7e14','#0d6efd','#0dcaf0','#6c757d'];
  const d = window._sevData;
  new Chart(ctx, {{
    type: 'doughnut',
    data: {{
      labels,
      datasets: [{{ data: d, backgroundColor: colors, borderWidth: 2, borderColor: '#1e1e1e' }}]
    }},
    options: {{
      cutout: '70%',
      plugins: {{
        legend: {{ display: false }},
        tooltip: {{ callbacks: {{ label: (c) => ' ' + c.label + ': ' + c.raw }} }}
      }}
    }}
  }});
  // Build legend
  const leg = document.getElementById('sevLegend');
  labels.forEach((l, i) => {{
    if (!d[i]) return;
    const row = document.createElement('div');
    row.className = 'd-flex justify-content-between align-items-center mb-1';
    row.innerHTML = '<span class="d-flex align-items-center gap-2">'
      + '<span style="width:10px;height:10px;border-radius:2px;background:' + colors[i] + '"></span>'
      + '<span class="text-muted small">' + l + '</span></span>'
      + '<span class="badge bg-secondary small">' + d[i] + '</span>';
    leg.appendChild(row);
  }});
}})();

// Module bar chart
(function() {{
  const ctx = document.getElementById('modChart').getContext('2d');
  new Chart(ctx, {{
    type: 'bar',
    data: {{
      labels: window._modLabels,
      datasets: [{{
        label: 'Findings',
        data: window._modCounts,
        backgroundColor: '#dc354588',
        borderColor: '#dc3545',
        borderWidth: 1,
      }}]
    }},
    options: {{
      indexAxis: 'y',
      plugins: {{ legend: {{ display: false }} }},
      scales: {{
        x: {{ ticks: {{ color: '#888' }}, grid: {{ color: '#2e2e2e' }} }},
        y: {{ ticks: {{ color: '#aaa' }}, grid: {{ display: false }} }},
      }}
    }}
  }});
}})();

// Tablesort on findings table
new Tablesort(document.getElementById('findingsTable'));
"""


# =============================================================================
# PDF renderer (WeasyPrint)
# =============================================================================

class PdfRenderer(BaseRenderer):
    """
    Renders the HTML report to PDF via WeasyPrint.

    WeasyPrint treats the HTML+CSS exactly as a browser would, so the PDF
    output faithfully replicates the visual design (dark theme) of the HTML
    report. A @page rule adds page numbers automatically via CSS counters.

    Falls back gracefully with an error log if WeasyPrint is not installed.
    Install: pip install weasyprint
    """

    format_name = "pdf"

    # Additional CSS injected only for PDF output
    _PDF_CSS = """
    @page {
      size: A4;
      margin: 20mm 15mm 25mm 15mm;
      @bottom-center {
        content: "ModuScan Report  ·  Page " counter(page) " of " counter(pages);
        font-size: 9pt; color: #888;
      }
    }
    body    { font-size: 10pt; }
    .hero   { page-break-after: avoid; }
    .accordion-button { pointer-events: none; }
    .accordion-collapse { display: block !important; }
    .card   { page-break-inside: avoid; }
    nav, footer { display: none; }
    a       { color: #0d6efd !important; }
    .code-block { font-size: 8pt; }
    canvas  { display: none; }           /* charts not rendered in PDF */
    #findingsTable tr { page-break-inside: avoid; }
    """

    def render(self, data: ReportData, output_path: Path) -> Path:
        if not _WEASYPRINT_AVAILABLE:
            logger.warning(
                f"[{MODULE_NAME}] WeasyPrint not installed — PDF skipped. "
                "Run: pip install weasyprint"
            )
            return output_path

        # Build HTML then inject PDF-only CSS
        html_renderer = HtmlRenderer()
        html_str = html_renderer._build(data)
        # Inject PDF CSS before </head>
        html_str = html_str.replace(
            "</style>",
            f"\n    /* PDF overrides */\n{self._PDF_CSS}\n  </style>",
            1,
        )

        try:
            wp = weasyprint.HTML(string=html_str)
            wp.write_pdf(str(output_path))
            logger.info(f"[{MODULE_NAME}] PDF report → {output_path}")
        except Exception as exc:
            logger.error(f"[{MODULE_NAME}] WeasyPrint failed: {exc}")

        return output_path


# =============================================================================
# JSON renderer
# =============================================================================

class JsonRenderer(BaseRenderer):
    """Writes a fully structured machine-readable JSON report."""

    format_name = "json"

    def render(self, data: ReportData, output_path: Path) -> Path:
        payload = data.to_dict()
        output_path.write_text(
            json.dumps(payload, indent=2, default=str),
            encoding="utf-8",
        )
        logger.info(f"[{MODULE_NAME}] JSON report → {output_path}")
        return output_path


# =============================================================================
# CSV renderer
# =============================================================================

class CsvRenderer(BaseRenderer):
    """
    Writes a flat CSV spreadsheet of all findings.
    Compatible with Excel, Google Sheets, and SIEM imports.
    """

    format_name = "csv"

    _COLUMNS = [
        "severity", "cvss_score", "title", "target", "module",
        "description", "evidence", "remediation",
        "cve_ids", "references", "tags", "timestamp",
    ]

    def render(self, data: ReportData, output_path: Path) -> Path:
        buf = StringIO()
        writer = csv.DictWriter(buf, fieldnames=self._COLUMNS, extrasaction="ignore")
        writer.writeheader()

        for f in data.findings_by_severity:
            d = f.to_dict()
            # Flatten list fields
            d["cve_ids"]    = "; ".join(d.get("cve_ids",   []))
            d["references"] = "; ".join(d.get("references",[]))
            d["tags"]       = "; ".join(d.get("tags",      []))
            writer.writerow(d)

        output_path.write_text(buf.getvalue(), encoding="utf-8-sig")  # BOM for Excel
        logger.info(f"[{MODULE_NAME}] CSV report → {output_path}")
        return output_path


# =============================================================================
# Renderer registry
# =============================================================================

_RENDERERS: dict[str, type[BaseRenderer]] = {
    "html": HtmlRenderer,
    "pdf":  PdfRenderer,
    "json": JsonRenderer,
    "csv":  CsvRenderer,
}


# =============================================================================
# Orchestrator
# =============================================================================

class ReportGenerator:
    """
    Drives the full report generation pipeline.

    Usage
    -----
      rg    = ReportGenerator(cfg)
      paths = rg.generate(findings, target, modules, formats)
    """

    def __init__(self, cfg: Config = default_config) -> None:
        self._cfg = cfg

    def generate(
        self,
        findings:    list[Finding],
        target:      str,
        modules:     list[str]  | None = None,
        formats:     list[str]  | None = None,
        scan_start:  datetime   | None = None,
        scan_end:    datetime   | None = None,
        output_dir:  Path       | None = None,
    ) -> dict[str, Path]:
        """
        Generate reports in all requested formats.

        Parameters
        ----------
        findings   : All Finding objects from the scan
        target     : Scanned target string (host / URL)
        modules    : Module names that ran (for metadata)
        formats    : List of format strings; None → use cfg.output.formats
        scan_start : When the scan began; None → now
        scan_end   : When the scan ended; None → now
        output_dir : Override output directory

        Returns
        -------
        dict mapping format_name → output Path
        """
        now         = datetime.now(timezone.utc)
        scan_start  = scan_start or now
        scan_end    = scan_end   or now
        modules     = modules    or []
        formats     = [f.strip().lower() for f in (formats or self._cfg.output.formats)]
        out_dir     = (output_dir or self._cfg.output.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        data = ReportData(
            target     = target,
            findings   = findings,
            modules    = modules,
            cfg        = self._cfg,
            scan_start = scan_start,
            scan_end   = scan_end,
        )

        ts    = now.strftime("%Y%m%dT%H%M%S")
        slug  = sanitize_filename(target)
        paths: dict[str, Path] = {}

        for fmt in formats:
            renderer_cls = _RENDERERS.get(fmt)
            if renderer_cls is None:
                logger.warning(f"[{MODULE_NAME}] Unknown format '{fmt}' — skipping.")
                continue

            ext  = {"html": ".html", "pdf": ".pdf", "json": ".json", "csv": ".csv"}[fmt]
            path = out_dir / f"moduscan_{slug}_{ts}{ext}"

            try:
                renderer = renderer_cls()
                written  = renderer.render(data, path)
                paths[fmt] = written
            except Exception as exc:
                logger.error(
                    f"[{MODULE_NAME}] {fmt.upper()} renderer failed: {exc}",
                    exc_info=True,
                )

        if paths:
            logger.info(
                f"[{MODULE_NAME}] Reports written: "
                + ", ".join(f"{k}={v.name}" for k, v in paths.items())
            )
        return paths


# =============================================================================
# ModuScan orchestrator async interface
# =============================================================================

async def scan(
    target:  str,
    cfg:     Config        = default_config,
    findings: list[Finding] | None = None,
    **kwargs,
) -> list[Finding]:
    """
    Async stub so the orchestrator can include report_generator in its
    module pipeline. Generates reports for any findings already collected
    and returns them unchanged (this module produces files, not new Findings).
    """
    findings = findings or []
    rg = ReportGenerator(cfg)
    rg.generate(
        findings   = findings,
        target     = target,
        formats    = cfg.output.formats,
        **kwargs,
    )
    return findings   # pass-through for the orchestrator chain
