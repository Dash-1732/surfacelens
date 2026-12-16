"""Known vulnerabilities for fingerprinted versions.

- JavaScript libraries: OSV.dev (open, keyless database aggregating GitHub advisories).
- PHP: end-of-life branches, from the dates published on php.net/supported-versions.
"""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import date
from urllib.request import Request, urlopen

from ..http import USER_AGENT
from ..models import Finding, Severity
from .fingerprint import Technology

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
MAX_DETAILS = 60
OSV_SEVERITY = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MODERATE": Severity.MEDIUM, "LOW": Severity.LOW}
# shortcut: static table, review when a PHP branch reaches end of life (php.net/supported-versions)
PHP_EOL = {
    "5": date(2018, 12, 31),
    "7.0": date(2019, 1, 10),
    "7.1": date(2019, 12, 1),
    "7.2": date(2020, 11, 30),
    "7.3": date(2021, 12, 6),
    "7.4": date(2022, 11, 28),
    "8.0": date(2023, 11, 26),
    "8.1": date(2025, 12, 31),
    "8.2": date(2026, 12, 31),
}


@dataclass
class Vuln:
    host: str
    technology: str
    version: str
    id: str
    cve: str
    summary: str
    severity: str  # critical | high | medium | low
    fixed: str
    url: str

    def to_dict(self) -> dict:
        return asdict(self)


def _post(url: str, body: dict, timeout: float = 20.0) -> dict:
    req = Request(
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "User-Agent": USER_AGENT}
    )
    with urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https endpoint)
        return json.load(r)


def _get(url: str, timeout: float = 20.0) -> dict:
    with urlopen(Request(url, headers={"User-Agent": USER_AGENT}), timeout=timeout) as r:  # noqa: S310
        return json.load(r)


def _v(s: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:4])


def fixed_version(vuln: dict, package: str, version: str) -> str:
    """The fix of the range that contains *version* (advisories often list one range per major line)."""
    current, fallback = _v(version), ""
    for aff in vuln.get("affected", []):
        if aff.get("package", {}).get("name") != package:
            continue
        for rng in aff.get("ranges", []):
            events = rng.get("events", [])
            intro = next((e["introduced"] for e in events if "introduced" in e), "0")
            fixed = next((e["fixed"] for e in events if "fixed" in e), "")
            if not fixed:
                continue
            fallback = fallback or fixed
            if _v(intro) <= current < _v(fixed):
                return fixed
    return fallback


def parse_vuln(raw: dict, host: str, tech: Technology) -> Vuln:
    cve = next((a for a in raw.get("aliases", []) if a.startswith("CVE-")), "")
    sev = OSV_SEVERITY.get(str(raw.get("database_specific", {}).get("severity", "")).upper(), Severity.MEDIUM)
    return Vuln(
        host,
        tech.name,
        tech.version,
        raw["id"],
        cve,
        (raw.get("summary") or raw.get("details", ""))[:200],
        sev.name.lower(),
        fixed_version(raw, tech.package, tech.version),
        f"https://osv.dev/vulnerability/{raw['id']}",
    )


def check_osv(techs: dict[str, list[Technology]], post=_post, get=_get) -> list[Vuln]:
    pairs = [(host, t) for host, ts in techs.items() for t in ts if t.ecosystem and t.package and t.version]
    if not pairs:
        return []
    # one query per distinct package version, then map back to every host using it
    distinct = sorted({(t.ecosystem, t.package, t.version) for _, t in pairs})
    res = post(OSV_BATCH, {"queries": [{"package": {"ecosystem": e, "name": p}, "version": v} for e, p, v in distinct]})
    ids_by = {
        key: [v["id"] for v in r.get("vulns", [])] for key, r in zip(distinct, res.get("results", []), strict=False)
    }
    wanted = sorted({i for ids in ids_by.values() for i in ids})[:MAX_DETAILS]

    def detail(vid: str) -> dict | None:
        try:
            return get(OSV_VULN.format(id=vid))
        except (OSError, ValueError):  # one failed advisory must not lose the others
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        details = {k: v for k, v in zip(wanted, pool.map(detail, wanted), strict=True) if v}
    out = []
    for host, t in pairs:
        for vid in ids_by.get((t.ecosystem, t.package, t.version), []):
            if vid in details:
                out.append(parse_vuln(details[vid], host, t))
    return out


def check_php(techs: dict[str, list[Technology]], today: date | None = None) -> list[Vuln]:
    today = today or date.today()
    out = []
    for host, ts in techs.items():
        for t in ts:
            if t.name != "PHP" or not t.version:
                continue
            major = t.version.split(".")[0]
            branch = major if major == "5" else ".".join(t.version.split(".")[:2])
            eol = PHP_EOL.get(branch)
            if eol and eol < today:
                out.append(
                    Vuln(
                        host,
                        "PHP",
                        t.version,
                        f"php-eol-{branch}",
                        "",
                        f"PHP {branch} has been unsupported since {eol.isoformat()}: security flaws are no longer fixed.",
                        "high",
                        "8.3",
                        "https://www.php.net/supported-versions.php",
                    )
                )
    return out


def vuln_findings(vulns: list[Vuln]) -> list[Finding]:
    """One finding per vulnerable technology on a host, at its worst severity."""
    groups: dict[tuple[str, str, str], list[Vuln]] = {}
    for v in vulns:
        groups.setdefault((v.host, v.technology, v.version), []).append(v)
    out = []
    for (host, tech, version), vs in groups.items():
        worst = max(Severity[v.severity.upper()] for v in vs)
        fixes = sorted(
            {v.fixed for v in vs if v.fixed}, key=lambda s: [int(x) if x.isdigit() else 0 for x in s.split(".")]
        )
        ids = ", ".join((v.cve or v.id) for v in vs[:8]) + (f" (+{len(vs) - 8})" if len(vs) > 8 else "")
        out.append(
            Finding(
                id=f"recon.vuln.{tech.lower().replace(' ', '-')}",
                title=f"{tech} {version} has {len(vs)} known vulnerabilit{'y' if len(vs) == 1 else 'ies'} on {host}",
                severity=worst,
                description="; ".join(v.summary for v in vs[:3]),
                evidence=ids,
                remediation=f"Upgrade {tech} to {fixes[-1]} or later."
                if fixes
                else f"Upgrade {tech} to a supported version.",
                cwe=1104,
            )
        )
    return out
