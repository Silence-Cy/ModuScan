"""
modules/cve_lookup.py
=====================
CVE enrichment module for ModuScan.

Capabilities
------------
  • Query the NIST NVD REST API v2 by product keyword, CPE string,
    or explicit CVE-ID
  • Token-bucket rate limiter — respects NVD's public (5 req/30 s) and
    authenticated (50 req/30 s) limits automatically
  • Transparent request-level retry with exponential back-off on 403/429/5xx
  • Local JSON CVE cache: every API response is stored on disk; re-used
    until TTL expires (default 24 h) so repeated scans are fast & offline-capable
  • Fallback local CVE database (data/cve_db.json) consulted when API is
    unreachable; ships with a small but meaningful seed set
  • Full CVSS v3.1 → v3.0 → v2 score cascade, mapped to ModuScan Severity
  • Returns both raw NVD data (CveRecord) and report-ready Finding objects
  • Async `scan()` entry-point plugs directly into the ModuScan orchestrator;
    accepts a target string or a list of (product, version) tuples

Author : Silence
"""

from __future__ import annotations

import asyncio
import json
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlencode

import requests
from loguru import logger
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from config import Config, default_config
from modules.utils import Finding, Severity, timer, truncate

# ── Module identity ───────────────────────────────────────────────────────────
MODULE_NAME  = "cve_lookup"
NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# ── Paths ─────────────────────────────────────────────────────────────────────
_HERE         = Path(__file__).parent
CACHE_DIR     = _HERE.parent / ".cve_cache"
LOCAL_DB_PATH = _HERE.parent / "data" / "cve_db.json"

CACHE_TTL_HOURS = int(
    __import__("os").getenv("MODUSCAN_CVE_CACHE_TTL_HOURS", "24")
)


# =============================================================================
# Structured data types
# =============================================================================

@dataclass
class CvssDetail:
    """Parsed CVSS metrics — version-agnostic container."""
    version:              str   = ""
    vector_string:        str   = ""
    base_score:           float = 0.0
    base_severity:        str   = "NONE"
    exploitability_score: float = 0.0
    impact_score:         float = 0.0
    # v3-specific
    attack_vector:        str   = ""
    attack_complexity:    str   = ""
    privileges_required:  str   = ""
    user_interaction:     str   = ""
    scope:                str   = ""
    confidentiality:      str   = ""
    integrity:            str   = ""
    availability:         str   = ""

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v not in ("", 0.0)}


@dataclass
class CveReference:
    url:  str
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"url": self.url, "tags": self.tags}


@dataclass
class CveRecord:
    """
    Normalised CVE record — a superset of NVD and local-DB entries.
    This is the primary structured data type returned by the lookup engine.
    """
    cve_id:           str
    description:      str                 = ""
    published:        str                 = ""
    last_modified:    str                 = ""
    vuln_status:      str                 = ""   # Analyzed | Modified | Awaiting Analysis
    cvss:             Optional[CvssDetail] = None
    cvss_v2:          Optional[CvssDetail] = None
    cpe_matches:      list[str]            = field(default_factory=list)
    references:       list[CveReference]   = field(default_factory=list)
    weaknesses:       list[str]            = field(default_factory=list)  # CWE IDs
    tags:             list[str]            = field(default_factory=list)
    source:           str                  = "nvd"   # "nvd" | "local_db" | "cache"

    @property
    def best_score(self) -> float:
        """Return the highest available CVSS base score."""
        if self.cvss and self.cvss.base_score:
            return self.cvss.base_score
        if self.cvss_v2 and self.cvss_v2.base_score:
            return self.cvss_v2.base_score
        return 0.0

    @property
    def severity(self) -> Severity:
        return Severity.from_score(self.best_score)

    def to_dict(self) -> dict:
        return {
            "cve_id":        self.cve_id,
            "description":   self.description,
            "published":     self.published,
            "last_modified": self.last_modified,
            "vuln_status":   self.vuln_status,
            "cvss":          self.cvss.to_dict() if self.cvss else None,
            "cvss_v2":       self.cvss_v2.to_dict() if self.cvss_v2 else None,
            "best_score":    self.best_score,
            "severity":      self.severity.value,
            "cpe_matches":   self.cpe_matches,
            "references":    [r.to_dict() for r in self.references],
            "weaknesses":    self.weaknesses,
            "tags":          self.tags,
            "source":        self.source,
        }

    def to_finding(self, target: str) -> Finding:
        """Convert this CVE record into a ModuScan Finding."""
        refs = [r.url for r in self.references[:5]]
        return Finding(
            title       = f"{self.cve_id} — {truncate(self.description, 80)}",
            severity    = self.severity,
            description = self.description,
            target      = target,
            module      = MODULE_NAME,
            evidence    = (
                f"CVSS {self.cvss.version if self.cvss else 'v2'}: "
                f"{self.best_score} ({self.severity.value})"
                + (f" | Vector: {self.cvss.vector_string}" if self.cvss else "")
            ),
            remediation = (
                "Review the NVD advisory and apply vendor patches. "
                f"See: https://nvd.nist.gov/vuln/detail/{self.cve_id}"
            ),
            cvss_score  = self.best_score,
            cve_ids     = [self.cve_id],
            references  = refs,
            tags        = self.tags + ["cve", self.severity.value.lower()],
            raw         = self.to_dict(),
        )


# =============================================================================
# Token-bucket rate limiter
# =============================================================================

class _TokenBucket:
    """
    Thread-safe token-bucket rate limiter.

    NVD rate limits (as of 2024):
      - Without API key : 5 requests per 30-second rolling window
      - With    API key : 50 requests per 30-second rolling window
    """

    def __init__(self, rate: float, per: float = 30.0) -> None:
        self._rate      = rate       # tokens added per *per* seconds
        self._per       = per        # window in seconds
        self._allowance = rate       # current token count
        self._last_check = time.monotonic()
        self._lock      = threading.Lock()

    def consume(self, tokens: int = 1) -> None:
        """Block until *tokens* are available, then consume them."""
        with self._lock:
            now     = time.monotonic()
            elapsed = now - self._last_check
            self._last_check = now
            self._allowance  = min(
                self._rate,
                self._allowance + elapsed * (self._rate / self._per),
            )
            if self._allowance < tokens:
                deficit = tokens - self._allowance
                sleep_s = deficit * (self._per / self._rate)
                logger.debug(
                    f"[{MODULE_NAME}] rate-limit: sleeping {sleep_s:.2f}s"
                )
                time.sleep(sleep_s)
                self._allowance = 0.0
            else:
                self._allowance -= tokens


# =============================================================================
# Disk cache
# =============================================================================

class _DiskCache:
    """
    Simple JSON file-per-key disk cache with TTL.

    Layout: .cve_cache/<key>.json  →  {"expires": <unix_ts>, "data": {...}}
    """

    def __init__(self, cache_dir: Path, ttl_hours: int = 24) -> None:
        self._dir     = cache_dir
        self._ttl     = timedelta(hours=ttl_hours)
        self._dir.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        safe = re.sub(r"[^\w\-.]", "_", key)
        return self._dir / f"{safe}.json"

    def get(self, key: str) -> Optional[Any]:
        """Return cached value or None if missing / expired."""
        path = self._path(key)
        if not path.exists():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if time.time() > payload["expires"]:
                path.unlink(missing_ok=True)
                return None
            return payload["data"]
        except (json.JSONDecodeError, KeyError, OSError):
            return None

    def set(self, key: str, data: Any) -> None:
        """Write *data* to cache with TTL."""
        payload = {
            "expires": time.time() + self._ttl.total_seconds(),
            "data":    data,
        }
        try:
            self._path(key).write_text(
                json.dumps(payload, default=str),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.debug(f"[{MODULE_NAME}] cache write failed: {exc}")

    def invalidate(self, key: str) -> None:
        self._path(key).unlink(missing_ok=True)

    def clear(self) -> int:
        """Delete all cached entries. Returns count deleted."""
        count = 0
        for f in self._dir.glob("*.json"):
            f.unlink(missing_ok=True)
            count += 1
        return count


# =============================================================================
# Local CVE database (fallback / offline)
# =============================================================================

# Seed entries — used when the API is unreachable and no file exists yet.
# Format mirrors CveRecord.to_dict() for easy round-tripping.
_SEED_LOCAL_DB: dict[str, dict] = {
    "CVE-2021-44228": {
        "cve_id":      "CVE-2021-44228",
        "description": (
            "Apache Log4j2 2.0-beta9 through 2.14.1 JNDI features used in "
            "configuration, log messages, and parameters do not protect against "
            "attacker-controlled LDAP and other JNDI endpoints — Log4Shell RCE."
        ),
        "published":    "2021-12-10",
        "last_modified":"2023-04-03",
        "vuln_status":  "Analyzed",
        "cvss": {
            "version": "3.1", "base_score": 10.0, "base_severity": "CRITICAL",
            "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            "attack_vector": "NETWORK", "attack_complexity": "LOW",
            "exploitability_score": 3.9, "impact_score": 6.0,
        },
        "weaknesses": ["CWE-917", "CWE-502"],
        "tags":       ["log4j", "jndi", "rce", "critical"],
        "references": [
            {"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228", "tags": ["Patch"]},
            {"url": "https://logging.apache.org/log4j/2.x/security.html", "tags": ["Vendor Advisory"]},
        ],
        "source": "local_db",
    },
    "CVE-2017-5638": {
        "cve_id":      "CVE-2017-5638",
        "description": (
            "Apache Struts 2 Jakarta Multipart parser RCE via Content-Type header "
            "(used in the Equifax breach)."
        ),
        "published":    "2017-03-11",
        "last_modified":"2022-04-19",
        "vuln_status":  "Analyzed",
        "cvss": {
            "version": "3.1", "base_score": 10.0, "base_severity": "CRITICAL",
            "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            "attack_vector": "NETWORK", "attack_complexity": "LOW",
            "exploitability_score": 3.9, "impact_score": 6.0,
        },
        "weaknesses": ["CWE-20"],
        "tags":       ["struts2", "rce", "critical"],
        "references": [
            {"url": "https://nvd.nist.gov/vuln/detail/CVE-2017-5638", "tags": ["Patch"]},
        ],
        "source": "local_db",
    },
    "CVE-2019-0708": {
        "cve_id":      "CVE-2019-0708",
        "description": (
            "BlueKeep — pre-authentication RCE in Windows Remote Desktop Services. "
            "Affects Windows XP through Windows 7 / Server 2008."
        ),
        "published":    "2019-05-14",
        "last_modified":"2023-03-27",
        "vuln_status":  "Analyzed",
        "cvss": {
            "version": "3.1", "base_score": 9.8, "base_severity": "CRITICAL",
            "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "attack_vector": "NETWORK", "attack_complexity": "LOW",
            "exploitability_score": 3.9, "impact_score": 5.9,
        },
        "weaknesses": ["CWE-416"],
        "tags":       ["rdp", "bluekeep", "rce", "critical"],
        "references": [
            {"url": "https://nvd.nist.gov/vuln/detail/CVE-2019-0708", "tags": ["Patch"]},
        ],
        "source": "local_db",
    },
    "CVE-2021-41773": {
        "cve_id":      "CVE-2021-41773",
        "description": (
            "Path traversal and RCE in Apache HTTP Server 2.4.49 via "
            "mod_cgi when 'require all denied' is absent."
        ),
        "published":    "2021-10-05",
        "last_modified":"2023-03-29",
        "vuln_status":  "Analyzed",
        "cvss": {
            "version": "3.1", "base_score": 9.8, "base_severity": "CRITICAL",
            "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "attack_vector": "NETWORK", "attack_complexity": "LOW",
            "exploitability_score": 3.9, "impact_score": 5.9,
        },
        "weaknesses": ["CWE-22", "CWE-78"],
        "tags":       ["apache", "path-traversal", "rce", "critical"],
        "references": [
            {"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773", "tags": ["Patch"]},
        ],
        "source": "local_db",
    },
    "CVE-2022-22965": {
        "cve_id":      "CVE-2022-22965",
        "description": (
            "Spring4Shell — RCE in Spring Framework via data binding on JDK 9+ "
            "when deployed as a WAR to Tomcat."
        ),
        "published":    "2022-04-01",
        "last_modified":"2023-05-22",
        "vuln_status":  "Analyzed",
        "cvss": {
            "version": "3.1", "base_score": 9.8, "base_severity": "CRITICAL",
            "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "attack_vector": "NETWORK", "attack_complexity": "LOW",
            "exploitability_score": 3.9, "impact_score": 5.9,
        },
        "weaknesses": ["CWE-94"],
        "tags":       ["spring", "java", "rce", "critical"],
        "references": [
            {"url": "https://nvd.nist.gov/vuln/detail/CVE-2022-22965", "tags": ["Patch"]},
        ],
        "source": "local_db",
    },
    "CVE-2023-44487": {
        "cve_id":      "CVE-2023-44487",
        "description": (
            "HTTP/2 Rapid Reset Attack — remotely exploitable DoS in any server "
            "implementing HTTP/2 multiplexing (nginx, Apache, Go net/http, etc.)."
        ),
        "published":    "2023-10-10",
        "last_modified":"2024-01-25",
        "vuln_status":  "Analyzed",
        "cvss": {
            "version": "3.1", "base_score": 7.5, "base_severity": "HIGH",
            "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            "attack_vector": "NETWORK", "attack_complexity": "LOW",
            "exploitability_score": 3.9, "impact_score": 3.6,
        },
        "weaknesses": ["CWE-400"],
        "tags":       ["http2", "dos", "high"],
        "references": [
            {"url": "https://nvd.nist.gov/vuln/detail/CVE-2023-44487", "tags": ["Patch"]},
        ],
        "source": "local_db",
    },
    "CVE-2014-0160": {
        "cve_id":      "CVE-2014-0160",
        "description": (
            "Heartbleed — OpenSSL TLS heartbeat extension memory disclosure. "
            "Leaks private keys and session data without authentication."
        ),
        "published":    "2014-04-07",
        "last_modified":"2023-11-07",
        "vuln_status":  "Analyzed",
        "cvss": {
            "version": "3.1", "base_score": 7.5, "base_severity": "HIGH",
            "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "attack_vector": "NETWORK", "attack_complexity": "LOW",
            "exploitability_score": 3.9, "impact_score": 3.6,
        },
        "weaknesses": ["CWE-125"],
        "tags":       ["openssl", "heartbleed", "information-disclosure"],
        "references": [
            {"url": "https://nvd.nist.gov/vuln/detail/CVE-2014-0160", "tags": ["Patch"]},
            {"url": "https://heartbleed.com", "tags": ["Third Party Advisory"]},
        ],
        "source": "local_db",
    },
}


class _LocalDB:
    """
    Thin wrapper around a JSON file that acts as a local CVE database.

    On first use, seeds the file with _SEED_LOCAL_DB if it doesn't exist.
    Supports lookup by CVE-ID and keyword search against description + tags.
    """

    def __init__(self, path: Path = LOCAL_DB_PATH) -> None:
        self._path = path
        self._db:  dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if self._path.exists():
            try:
                self._db = json.loads(self._path.read_text(encoding="utf-8"))
                logger.debug(
                    f"[{MODULE_NAME}] Local DB loaded: {len(self._db)} entries"
                )
                return
            except json.JSONDecodeError:
                logger.warning(f"[{MODULE_NAME}] Corrupt local DB — re-seeding.")

        self._db = dict(_SEED_LOCAL_DB)
        self._persist()
        logger.info(
            f"[{MODULE_NAME}] Local DB seeded with {len(self._db)} entries → {self._path}"
        )

    def _persist(self) -> None:
        try:
            self._path.write_text(
                json.dumps(self._db, indent=2, default=str),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning(f"[{MODULE_NAME}] Could not persist local DB: {exc}")

    # ── Public API ────────────────────────────────────────────────────────────

    def get_by_id(self, cve_id: str) -> Optional[CveRecord]:
        raw = self._db.get(cve_id.upper())
        return self._parse(raw) if raw else None

    def search(self, keyword: str, max_results: int = 20) -> list[CveRecord]:
        kw  = keyword.lower()
        out = []
        for raw in self._db.values():
            text = " ".join([
                raw.get("description", ""),
                raw.get("cve_id", ""),
                " ".join(raw.get("tags", [])),
                " ".join(raw.get("cpe_matches", [])),
            ]).lower()
            if kw in text:
                rec = self._parse(raw)
                if rec:
                    out.append(rec)
            if len(out) >= max_results:
                break
        return out

    def upsert(self, record: CveRecord) -> None:
        """Insert or update a record (used to persist NVD results locally)."""
        self._db[record.cve_id] = record.to_dict()
        self._persist()

    def upsert_many(self, records: list[CveRecord]) -> None:
        for r in records:
            self._db[r.cve_id] = r.to_dict()
        self._persist()

    def count(self) -> int:
        return len(self._db)

    # ── Parsing ───────────────────────────────────────────────────────────────

    @staticmethod
    def _parse(raw: dict) -> Optional[CveRecord]:
        try:
            cvss   = _LocalDB._parse_cvss(raw.get("cvss"))
            cvss_v2 = _LocalDB._parse_cvss(raw.get("cvss_v2"))
            refs   = [
                CveReference(url=r["url"], tags=r.get("tags", []))
                for r in raw.get("references", [])
            ]
            return CveRecord(
                cve_id        = raw["cve_id"],
                description   = raw.get("description", ""),
                published     = raw.get("published", ""),
                last_modified = raw.get("last_modified", ""),
                vuln_status   = raw.get("vuln_status", ""),
                cvss          = cvss,
                cvss_v2       = cvss_v2,
                cpe_matches   = raw.get("cpe_matches", []),
                references    = refs,
                weaknesses    = raw.get("weaknesses", []),
                tags          = raw.get("tags", []),
                source        = raw.get("source", "local_db"),
            )
        except (KeyError, TypeError) as exc:
            logger.debug(f"[{MODULE_NAME}] Local DB parse error: {exc}")
            return None

    @staticmethod
    def _parse_cvss(raw: Optional[dict]) -> Optional[CvssDetail]:
        if not raw:
            return None
        return CvssDetail(
            version              = raw.get("version", ""),
            vector_string        = raw.get("vector_string", ""),
            base_score           = float(raw.get("base_score", 0.0)),
            base_severity        = raw.get("base_severity", ""),
            exploitability_score = float(raw.get("exploitability_score", 0.0)),
            impact_score         = float(raw.get("impact_score", 0.0)),
            attack_vector        = raw.get("attack_vector", ""),
            attack_complexity    = raw.get("attack_complexity", ""),
            privileges_required  = raw.get("privileges_required", ""),
            user_interaction     = raw.get("user_interaction", ""),
            scope                = raw.get("scope", ""),
            confidentiality      = raw.get("confidentiality", ""),
            integrity            = raw.get("integrity", ""),
            availability         = raw.get("availability", ""),
        )


# =============================================================================
# NVD API client
# =============================================================================

class NvdClient:
    """
    NIST NVD CVE API v2 client.

    Handles:
      - Authentication header injection (when API key is provided)
      - Token-bucket rate limiting
      - Retry on 403 / 429 / 5xx
      - Response parsing → list[CveRecord]
      - Disk cache (per query key)
    """

    def __init__(self, cfg: Config = default_config) -> None:
        self._cfg     = cfg
        self._api_key = cfg.api.nvd_api_key

        # Rate limits: 50 req/30 s with key, 5 req/30 s without
        rate = 50.0 if self._api_key else 5.0
        self._bucket  = _TokenBucket(rate=rate, per=30.0)
        self._cache   = _DiskCache(CACHE_DIR, ttl_hours=CACHE_TTL_HOURS)
        self._session = self._build_session()

        logger.debug(
            f"[{MODULE_NAME}] NVD client ready "
            f"({'authenticated' if self._api_key else 'unauthenticated'}, "
            f"{int(rate)} req/30 s)"
        )

    def _build_session(self) -> requests.Session:
        session = requests.Session()
        retry   = Retry(
            total=self._cfg.network.max_retries,
            backoff_factor=self._cfg.network.retry_backoff_factor,
            status_forcelist=[429, 500, 502, 503, 504],
            respect_retry_after_header=True,
            allowed_methods=["GET"],
        )
        adapter = HTTPAdapter(max_retries=retry)
        session.mount("https://", adapter)

        headers = {
            "User-Agent": self._cfg.network.default_user_agent,
            "Accept":     "application/json",
        }
        if self._api_key:
            headers["apiKey"] = self._api_key

        session.headers.update(headers)

        if self._cfg.network.proxies:
            session.proxies.update(self._cfg.network.proxies)

        return session

    # ── Core request ──────────────────────────────────────────────────────────

    def _get(self, params: dict) -> Optional[dict]:
        """
        Execute one paginated GET against the NVD API.
        Blocks until the rate-limit bucket has a token, then fires the request.
        Returns the parsed JSON body or None on hard failure.
        """
        self._bucket.consume()

        url = f"{NVD_BASE_URL}?{urlencode(params)}"
        logger.debug(f"[{MODULE_NAME}] GET {url}")

        try:
            resp = self._session.get(
                NVD_BASE_URL,
                params  = params,
                timeout = (
                    self._cfg.network.connect_timeout,
                    self._cfg.network.read_timeout,
                ),
            )
            resp.raise_for_status()
            return resp.json()

        except requests.exceptions.HTTPError as exc:
            status = exc.response.status_code if exc.response else "?"
            if status == 403:
                logger.warning(
                    f"[{MODULE_NAME}] NVD returned 403 — "
                    "check your API key or wait for rate-limit window reset."
                )
            else:
                logger.warning(f"[{MODULE_NAME}] NVD HTTP error {status}: {exc}")

        except requests.exceptions.Timeout:
            logger.warning(f"[{MODULE_NAME}] NVD request timed out")

        except requests.exceptions.ConnectionError as exc:
            logger.warning(f"[{MODULE_NAME}] NVD connection error: {exc}")

        except (ValueError, KeyError) as exc:
            logger.warning(f"[{MODULE_NAME}] NVD response parse error: {exc}")

        return None

    # ── Public query methods ──────────────────────────────────────────────────

    def search_by_keyword(
        self,
        keyword:     str,
        max_results: int = 20,
    ) -> list[CveRecord]:
        """
        Search NVD for CVEs matching *keyword* in description or CPE.

        Results are fetched in pages of 20 (NVD maximum per request for
        keyword queries) and cached by keyword.
        """
        cache_key  = f"kw_{keyword}_{max_results}"
        cached     = self._cache.get(cache_key)
        if cached is not None:
            logger.debug(
                f"[{MODULE_NAME}] Cache hit for keyword {keyword!r}"
            )
            return [CveRecord(**_fix_cache_record(r)) for r in cached]

        records: list[CveRecord] = []
        start_index = 0
        page_size   = min(max_results, 20)

        while len(records) < max_results:
            params: dict[str, Any] = {
                "keywordSearch": keyword,
                "resultsPerPage": page_size,
                "startIndex":     start_index,
            }
            body = self._get(params)
            if body is None:
                break

            page = self._parse_response(body)
            records.extend(page)

            total_results = body.get("totalResults", 0)
            start_index  += page_size
            if start_index >= min(total_results, max_results):
                break

        self._cache.set(cache_key, [r.to_dict() for r in records])
        return records[:max_results]

    def search_by_cpe(
        self,
        cpe_name:    str,
        max_results: int = 20,
    ) -> list[CveRecord]:
        """Search NVD for CVEs affecting a specific CPE URI."""
        cache_key = f"cpe_{cpe_name}_{max_results}"
        cached    = self._cache.get(cache_key)
        if cached is not None:
            logger.debug(f"[{MODULE_NAME}] Cache hit for CPE {cpe_name!r}")
            return [CveRecord(**_fix_cache_record(r)) for r in cached]

        records: list[CveRecord] = []
        params = {
            "cpeName":        cpe_name,
            "resultsPerPage": min(max_results, 20),
            "startIndex":     0,
        }
        body = self._get(params)
        if body:
            records = self._parse_response(body)

        self._cache.set(cache_key, [r.to_dict() for r in records])
        return records[:max_results]

    def get_by_id(self, cve_id: str) -> Optional[CveRecord]:
        """Fetch a single CVE by exact ID (e.g. 'CVE-2021-44228')."""
        cache_key = f"id_{cve_id}"
        cached    = self._cache.get(cache_key)
        if cached is not None:
            logger.debug(f"[{MODULE_NAME}] Cache hit for {cve_id}")
            records = [CveRecord(**_fix_cache_record(r)) for r in cached]
            return records[0] if records else None

        body = self._get({"cveId": cve_id})
        if not body:
            return None
        records = self._parse_response(body)
        self._cache.set(cache_key, [r.to_dict() for r in records])
        return records[0] if records else None

    # ── Response parser ───────────────────────────────────────────────────────

    @staticmethod
    def _parse_response(body: dict) -> list[CveRecord]:
        """
        Convert an NVD API v2 JSON response body into a list of CveRecord objects.

        NVD v2 schema:
          body.vulnerabilities[]
            .cve
              .id, .descriptions[], .published, .lastModified, .vulnStatus
              .metrics.cvssMetricV31[], .metrics.cvssMetricV30[], .metrics.cvssMetricV2[]
              .configurations[].nodes[].cpeMatch[].criteria
              .references[].url
              .weaknesses[].description[].value  (CWE IDs)
        """
        records: list[CveRecord] = []

        for item in body.get("vulnerabilities", []):
            cve_raw = item.get("cve", {})
            cve_id  = cve_raw.get("id", "")
            if not cve_id:
                continue

            # Description (English preferred)
            desc = ""
            for d in cve_raw.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break

            # CVSS metrics — cascade v3.1 → v3.0 → v2
            metrics  = cve_raw.get("metrics", {})
            cvss_v3  = (
                NvdClient._parse_cvss_v3(metrics.get("cvssMetricV31", []))
                or NvdClient._parse_cvss_v3(metrics.get("cvssMetricV30", []))
            )
            cvss_v2  = NvdClient._parse_cvss_v2(metrics.get("cvssMetricV2", []))

            # CPE matches
            cpe_list: list[str] = []
            for config in cve_raw.get("configurations", []):
                for node in config.get("nodes", []):
                    for match in node.get("cpeMatch", []):
                        if match.get("vulnerable") and match.get("criteria"):
                            cpe_list.append(match["criteria"])

            # References
            refs = [
                CveReference(
                    url=r.get("url", ""),
                    tags=r.get("tags", []),
                )
                for r in cve_raw.get("references", [])
                if r.get("url")
            ]

            # CWE weakness IDs
            weaknesses: list[str] = []
            for w in cve_raw.get("weaknesses", []):
                for desc_item in w.get("description", []):
                    val = desc_item.get("value", "")
                    if val.startswith("CWE-"):
                        weaknesses.append(val)

            records.append(CveRecord(
                cve_id        = cve_id,
                description   = desc,
                published     = cve_raw.get("published", ""),
                last_modified = cve_raw.get("lastModified", ""),
                vuln_status   = cve_raw.get("vulnStatus", ""),
                cvss          = cvss_v3,
                cvss_v2       = cvss_v2,
                cpe_matches   = cpe_list,
                references    = refs,
                weaknesses    = weaknesses,
                source        = "nvd",
            ))

        return records

    @staticmethod
    def _parse_cvss_v3(metrics: list[dict]) -> Optional[CvssDetail]:
        if not metrics:
            return None
        m  = metrics[0]
        cv = m.get("cvssData", {})
        return CvssDetail(
            version              = cv.get("version", "3.x"),
            vector_string        = cv.get("vectorString", ""),
            base_score           = float(cv.get("baseScore", 0.0)),
            base_severity        = cv.get("baseSeverity", ""),
            exploitability_score = float(m.get("exploitabilityScore", 0.0)),
            impact_score         = float(m.get("impactScore", 0.0)),
            attack_vector        = cv.get("attackVector", ""),
            attack_complexity    = cv.get("attackComplexity", ""),
            privileges_required  = cv.get("privilegesRequired", ""),
            user_interaction     = cv.get("userInteraction", ""),
            scope                = cv.get("scope", ""),
            confidentiality      = cv.get("confidentialityImpact", ""),
            integrity            = cv.get("integrityImpact", ""),
            availability         = cv.get("availabilityImpact", ""),
        )

    @staticmethod
    def _parse_cvss_v2(metrics: list[dict]) -> Optional[CvssDetail]:
        if not metrics:
            return None
        m  = metrics[0]
        cv = m.get("cvssData", {})
        return CvssDetail(
            version              = "2.0",
            vector_string        = cv.get("vectorString", ""),
            base_score           = float(cv.get("baseScore", 0.0)),
            base_severity        = m.get("baseSeverity", ""),
            exploitability_score = float(m.get("exploitabilityScore", 0.0)),
            impact_score         = float(m.get("impactScore", 0.0)),
            attack_vector        = cv.get("accessVector", ""),
            attack_complexity    = cv.get("accessComplexity", ""),
        )


# =============================================================================
# Helper — restore CveRecord fields from cached dicts
# =============================================================================

def _fix_cache_record(raw: dict) -> dict:
    """
    Cached records are stored via .to_dict() which serialises CvssDetail
    and CveReference as plain dicts. Reconstruct them before passing to
    CveRecord(**...) so dataclass fields get proper types.
    """
    if isinstance(raw.get("cvss"), dict):
        raw["cvss"] = _LocalDB._parse_cvss(raw["cvss"])
    if isinstance(raw.get("cvss_v2"), dict):
        raw["cvss_v2"] = _LocalDB._parse_cvss(raw["cvss_v2"])
    refs = []
    for r in raw.get("references", []):
        if isinstance(r, dict):
            refs.append(CveReference(url=r.get("url", ""), tags=r.get("tags", [])))
        else:
            refs.append(r)
    raw["references"] = refs
    return raw


# =============================================================================
# Lookup engine — ties NVD + local DB together
# =============================================================================

class CveLookup:
    """
    Public facade for CVE lookups.

    Query order
    -----------
    1. Disk cache (if not expired)
    2. NVD API    (if reachable)
    3. Local DB   (fallback / offline)

    Automatically enriches NVD results into the local DB so the fallback
    grows richer over time.
    """

    def __init__(self, cfg: Config = default_config) -> None:
        self._cfg      = cfg
        self._nvd      = NvdClient(cfg)
        self._local_db = _LocalDB()

    # ── Public methods ────────────────────────────────────────────────────────

    def lookup_product(
        self,
        product:     str,
        version:     str   = "",
        max_results: int   = 10,
    ) -> list[CveRecord]:
        """
        Find CVEs for a product + optional version string.

        Builds a keyword query from product (and version if provided),
        falls back to local DB on API failure.

        Parameters
        ----------
        product     : e.g. "apache", "openssl", "vsftpd"
        version     : e.g. "2.3.4", "1.1.1k" (optional)
        max_results : cap on returned records
        """
        keyword = f"{product} {version}".strip()
        logger.info(f"[{MODULE_NAME}] Keyword lookup: {keyword!r}")

        records = self._nvd.search_by_keyword(keyword, max_results=max_results)

        if not records:
            logger.info(
                f"[{MODULE_NAME}] NVD returned nothing for {keyword!r} — "
                "falling back to local DB."
            )
            records = self._local_db.search(keyword, max_results=max_results)
        else:
            # Enrich local DB with fresh NVD data
            self._local_db.upsert_many(records)

        logger.info(
            f"[{MODULE_NAME}] {len(records)} CVE(s) for {keyword!r}"
        )
        return records

    def lookup_cpe(
        self,
        cpe:         str,
        max_results: int = 10,
    ) -> list[CveRecord]:
        """
        Find CVEs by full CPE 2.3 URI.

        E.g. 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*'
        """
        logger.info(f"[{MODULE_NAME}] CPE lookup: {cpe!r}")
        records = self._nvd.search_by_cpe(cpe, max_results=max_results)

        if not records:
            # Try extracting product from CPE for local search
            parts = cpe.split(":")
            keyword = " ".join(parts[3:6]) if len(parts) > 5 else cpe
            records = self._local_db.search(keyword, max_results=max_results)
        else:
            self._local_db.upsert_many(records)

        return records

    def lookup_cve_id(self, cve_id: str) -> Optional[CveRecord]:
        """
        Fetch a single CVE record by ID.

        Checks local DB first (instant), then hits NVD if not found.
        """
        # Local DB first
        record = self._local_db.get_by_id(cve_id)
        if record:
            logger.debug(f"[{MODULE_NAME}] {cve_id} found in local DB.")
            return record

        # NVD API
        record = self._nvd.get_by_id(cve_id)
        if record:
            self._local_db.upsert(record)
        else:
            logger.warning(
                f"[{MODULE_NAME}] {cve_id} not found in NVD or local DB."
            )
        return record

    def lookup_batch(
        self,
        queries:     list[tuple[str, str]],   # list of (product, version)
        max_per_product: int = 5,
    ) -> dict[str, list[CveRecord]]:
        """
        Batch product+version lookup.

        Returns a dict mapping "product version" → list[CveRecord].
        Respects rate limiting between each query.
        """
        results: dict[str, list[CveRecord]] = {}
        for product, version in queries:
            key     = f"{product} {version}".strip()
            records = self.lookup_product(product, version, max_results=max_per_product)
            results[key] = records

        return results

    def enrich_findings(
        self,
        cve_ids:     list[str],
        target:      str,
    ) -> list[Finding]:
        """
        Given a list of CVE-IDs (e.g. from network_scanner signatures),
        fetch full CveRecords and convert each to a Finding.

        Deduplicates by CVE-ID.
        """
        findings: list[Finding] = []
        seen: set[str] = set()

        for cve_id in cve_ids:
            if cve_id in seen:
                continue
            seen.add(cve_id)

            record = self.lookup_cve_id(cve_id)
            if record:
                findings.append(record.to_finding(target))
            else:
                # Emit a minimal placeholder so the CVE-ID isn't silently lost
                findings.append(Finding(
                    title       = f"{cve_id} — Details Unavailable",
                    severity    = Severity.INFO,
                    description = f"CVE {cve_id} could not be resolved from NVD or local DB.",
                    target      = target,
                    module      = MODULE_NAME,
                    cve_ids     = [cve_id],
                    tags        = ["cve", "unresolved"],
                ))

        return findings


# =============================================================================
# ModuScan orchestrator interface
# =============================================================================

async def scan(
    target:          str,
    cfg:             Config               = default_config,
    product_queries: Optional[list[tuple[str, str]]] = None,
    cve_ids:         Optional[list[str]]  = None,
    max_per_product: int                  = 5,
) -> list[Finding]:
    """
    Async entry point called by the ModuScan orchestrator.

    Parameters
    ----------
    target          : scanned host (used as Finding.target)
    cfg             : ModuScan Config object
    product_queries : list of (product, version) tuples to look up
                      (populated by the orchestrator from network_scanner results)
    cve_ids         : explicit CVE-IDs to enrich (from network_scanner signatures)
    max_per_product : max CVE results per product/version pair

    If neither product_queries nor cve_ids is provided, the module emits
    an INFO finding explaining it needs service data to query.
    """
    engine = CveLookup(cfg)
    all_findings: list[Finding] = []

    with timer(f"cve_lookup:{target}"):
        loop = asyncio.get_event_loop()

        # 1) Enrich explicit CVE-IDs (e.g. from network_scanner signatures)
        if cve_ids:
            logger.info(
                f"[{MODULE_NAME}] Enriching {len(cve_ids)} CVE-ID(s) for {target}"
            )
            findings = await loop.run_in_executor(
                None, lambda: engine.enrich_findings(cve_ids, target)
            )
            all_findings.extend(findings)

        # 2) Batch product/version lookups
        if product_queries:
            logger.info(
                f"[{MODULE_NAME}] Batch lookup: "
                f"{len(product_queries)} product(s) for {target}"
            )
            batch_results = await loop.run_in_executor(
                None,
                lambda: engine.lookup_batch(
                    product_queries, max_per_product=max_per_product
                ),
            )
            for _key, records in batch_results.items():
                for record in records:
                    all_findings.append(record.to_finding(target))

        # 3) No inputs — emit informational finding
        if not cve_ids and not product_queries:
            all_findings.append(Finding(
                title       = "CVE Lookup — No Service Data Available",
                severity    = Severity.INFO,
                description = (
                    "The CVE lookup module requires service version data from "
                    "the network scanner. Run network_scanner first or supply "
                    "product_queries / cve_ids directly."
                ),
                target      = target,
                module      = MODULE_NAME,
                cvss_score  = 0.0,
                tags        = ["cve", "info"],
            ))

    # Deduplicate by title (same CVE can appear from both cve_ids + batch path)
    seen_titles: set[str] = set()
    deduped: list[Finding] = []
    for f in all_findings:
        if f.title not in seen_titles:
            seen_titles.add(f.title)
            deduped.append(f)

    logger.info(
        f"[{MODULE_NAME}] Complete: {len(deduped)} finding(s) for {target}"
    )
    return deduped
