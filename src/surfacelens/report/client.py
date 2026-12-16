"""Client report: a printable A4 document for a non-technical reader, exported to PDF with Edge.

Each finding carries an indicative mapping to ISO/IEC 27001:2022 Annex A controls and to the
OWASP Top 10 (2021), so the client can file it in an existing compliance effort.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unicodedata
from datetime import datetime
from html import escape
from pathlib import Path

from .. import __version__

WEB = Path(__file__).resolve().parent.parent / "web"
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_LABEL = {
    "fr": {"critical": "Critique", "high": "Élevé", "medium": "Moyen", "low": "Faible", "info": "Info"},
    "en": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"},
}

# (id prefix, ISO/IEC 27001:2022 Annex A control, OWASP Top 10 2021). First match wins.
MAPPING = [
    ("tls.", "A.8.24 Utilisation de la cryptographie", "A02 Cryptographic Failures"),
    ("transport.", "A.8.24 Utilisation de la cryptographie", "A02 Cryptographic Failures"),
    ("headers.hsts", "A.8.24 Utilisation de la cryptographie", "A02 Cryptographic Failures"),
    ("headers.", "A.8.26 Exigences de sécurité des applications", "A05 Security Misconfiguration"),
    ("cookies.", "A.8.26 Exigences de sécurité des applications", "A07 Identification and Authentication Failures"),
    ("exposure.", "A.8.12 Prévention de la fuite de données", "A01 Broken Access Control"),
    ("cors.", "A.8.26 Exigences de sécurité des applications", "A05 Security Misconfiguration"),
    ("methods.", "A.8.9 Gestion des configurations", "A05 Security Misconfiguration"),
    ("disclosure.", "A.8.9 Gestion des configurations", "A05 Security Misconfiguration"),
    ("securitytxt.", "A.6.8 Signalement des événements de sécurité", "—"),
    ("dns.spf", "A.5.14 Transfert des informations", "—"),
    ("dns.dmarc", "A.5.14 Transfert des informations", "—"),
    ("mail.", "A.5.14 Transfert des informations", "—"),
    ("dns.", "A.8.21 Sécurité des services réseau", "—"),
    ("recon.port.", "A.8.20 Sécurité des réseaux", "A05 Security Misconfiguration"),
    ("recon.vuln.", "A.8.8 Gestion des vulnérabilités techniques", "A06 Vulnerable and Outdated Components"),
    ("recon.typosquat", "A.5.7 Renseignement sur les menaces", "—"),
]
ISO_EN = {
    "Utilisation de la cryptographie": "Use of cryptography",
    "Exigences de sécurité des applications": "Application security requirements",
    "Prévention de la fuite de données": "Data leakage prevention",
    "Gestion des configurations": "Configuration management",
    "Signalement des événements de sécurité": "Information security event reporting",
    "Transfert des informations": "Information transfer",
    "Sécurité des services réseau": "Security of network services",
    "Sécurité des réseaux": "Networks security",
    "Gestion des vulnérabilités techniques": "Management of technical vulnerabilities",
    "Renseignement sur les menaces": "Threat intelligence",
}

TXT = {
    "fr": {
        "title": "Évaluation de la surface d'attaque",
        "prepared": "Rapport établi le",
        "scope": "Périmètre",
        "summary": "Synthèse",
        "site": "Site",
        "grade": "Note",
        "issues": "Problèmes",
        "priorities": "Priorités",
        "method": "Méthode et limites",
        "method_body": (
            "SurfaceLens observe ce que chaque site expose publiquement : chiffrement, en-têtes de sécurité, cookies, "
            "enregistrements DNS et messagerie, fichiers sensibles accessibles, versions de logiciels connues pour être "
            "vulnérables. Les contrôles actifs (recherche de fichiers exposés, CORS, méthodes HTTP, ports ouverts) ne sont "
            "lancés que sur les domaines pour lesquels une autorisation écrite a été déclarée. Ce rapport n'est pas un test "
            "d'intrusion : il ne tente aucune exploitation et ne voit pas ce qui se trouve derrière une authentification."
        ),
        "detail": "Résultats détaillés",
        "evidence": "Constat",
        "fix": "Correction",
        "iso": "ISO 27001",
        "owasp": "OWASP",
        "plan": "Plan d'action",
        "now": "Immédiatement",
        "d30": "Sous 30 jours",
        "d90": "Sous 90 jours",
        "none": "Aucun problème relevé.",
        "recon": "Audit du domaine",
        "hosts": "Hôtes",
        "ports": "Ports ouverts",
        "vulns": "Vulnérabilités connues",
        "mail": "Messagerie",
        "look": "Domaines imitateurs",
        "mapping": "Correspondance des contrôles",
        "mapping_note": "Correspondance indicative, à valider dans le cadre de votre propre analyse de risques.",
        "confidential": "Document confidentiel, destiné au seul client.",
        "overall": "Note la plus basse du périmètre",
        "scores": "Notes calculées sur 100 : chaque problème retire des points selon sa gravité.",
        "page": "Page",
        "worst": {
            "A": "Exposition maîtrisée : rien d'urgent.",
            "B": "Bon niveau, quelques améliorations simples.",
            "C": "Plusieurs faiblesses à corriger dans le mois.",
            "D": "Faiblesses importantes, à traiter rapidement.",
            "E": "Exposition sérieuse : correction prioritaire.",
            "F": "Problème critique : à corriger immédiatement.",
        },
    },
    "en": {
        "title": "Attack-surface assessment",
        "prepared": "Report prepared on",
        "scope": "Scope",
        "summary": "Summary",
        "site": "Site",
        "grade": "Grade",
        "issues": "Issues",
        "priorities": "Priorities",
        "method": "Method and limits",
        "method_body": (
            "SurfaceLens looks at what each site exposes publicly: encryption, security headers, cookies, DNS and email "
            "records, reachable sensitive files, software versions known to be vulnerable. Active checks (exposed files, "
            "CORS, HTTP methods, open ports) only run on domains for which written permission was declared. This report "
            "is not a penetration test: it attempts no exploitation and does not see what sits behind a login."
        ),
        "detail": "Detailed results",
        "evidence": "Evidence",
        "fix": "Fix",
        "iso": "ISO 27001",
        "owasp": "OWASP",
        "plan": "Action plan",
        "now": "Now",
        "d30": "Within 30 days",
        "d90": "Within 90 days",
        "none": "No issue found.",
        "recon": "Domain audit",
        "hosts": "Hosts",
        "ports": "Open ports",
        "vulns": "Known vulnerabilities",
        "mail": "Email",
        "look": "Lookalike domains",
        "mapping": "Control mapping",
        "mapping_note": "Indicative mapping, to be confirmed in your own risk assessment.",
        "confidential": "Confidential, for the client only.",
        "overall": "Lowest grade in scope",
        "scores": "Scores out of 100: each issue removes points according to its severity.",
        "page": "Page",
        "worst": {
            "A": "Exposure under control: nothing urgent.",
            "B": "Good level, a few simple improvements.",
            "C": "Several weaknesses to fix within the month.",
            "D": "Significant weaknesses, to address soon.",
            "E": "Serious exposure: fix as a priority.",
            "F": "Critical problem: fix immediately.",
        },
    },
}

STYLE = """
@page{size:A4;margin:16mm 15mm 18mm}
*{box-sizing:border-box}body{margin:0;color:#0d1726;font:10.5pt/1.5 "Segoe UI",system-ui,sans-serif;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.cover{height:257mm;display:flex;flex-direction:column;justify-content:space-between;padding:6mm 0;page-break-after:always}
.brand{display:flex;align-items:center;gap:8px;font-weight:700;font-size:12pt;color:#0b6f7c}
.brand i{width:14px;height:14px;border:2.5px solid #0b9fb0;border-radius:50%;display:inline-block}
.cover h1{font-size:30pt;line-height:1.1;margin:0 0 10mm;letter-spacing:-.01em;max-width:150mm}
.cover .client{font-size:15pt;font-weight:600;margin:0}.cover .date{color:#4a5a73;margin:2mm 0 0}
.cover .grade-big{display:flex;align-items:center;gap:6mm;margin-top:14mm}
.cover ul{margin:3mm 0 0;padding-left:5mm;color:#33445e}
.conf{font-size:9pt;color:#5d6d86;border-top:1px solid #d5dce6;padding-top:3mm}
h2{font-size:16pt;margin:0 0 4mm;padding-bottom:2mm;border-bottom:2px solid #0b9fb0;break-after:avoid}
h3{font-size:12.5pt;margin:7mm 0 2mm;break-after:avoid}
section{margin-bottom:9mm}.break{page-break-before:always}
.lead{font-size:11.5pt;color:#22324a;max-width:165mm}
table{width:100%;border-collapse:collapse;font-size:9.5pt}th{text-align:left;font-size:8pt;text-transform:uppercase;letter-spacing:.04em;color:#5d6d86;border-bottom:1.5px solid #c3ccd8;padding:2mm}
td{border-bottom:1px solid #e1e6ee;padding:2mm;vertical-align:top}tr{break-inside:avoid}
.g{display:inline-grid;place-items:center;width:9mm;height:9mm;border-radius:2mm;border:2px solid;font:800 13pt "Segoe UI",system-ui,sans-serif}
.g.big{width:26mm;height:26mm;font-size:40pt;border-width:3px;border-radius:5mm}
.g-A,.g-B{color:#0f8a5f}.g-C{color:#b7791f}.g-D{color:#d4572a}.g-E,.g-F{color:#c62845}
.cover-kpis{display:flex;gap:4mm;margin-top:8mm}.cover-kpis div{border-top:2px solid #0d1726;padding-top:2mm;min-width:28mm}
.cover-kpis b{display:block;font-size:20pt;line-height:1.1}.cover-kpis span{font-size:9pt;color:#4a5a73}
.sev{display:inline-block;font:700 7.5pt "Segoe UI",sans-serif;text-transform:uppercase;letter-spacing:.05em;padding:1mm 2mm;border-radius:1mm;color:#fff;white-space:nowrap}
.s-critical{background:#c62845}.s-high{background:#b23f17}.s-medium{background:#8a5a0f}.s-low{background:#2f5fae}.s-info{background:#56637a}
.finding{border:1px solid #d5dce6;border-left:4px solid var(--c);border-radius:2mm;padding:3mm 4mm;margin:3mm 0;break-inside:avoid}
.finding h4{margin:0 0 1.5mm;font-size:11pt;display:flex;gap:3mm;align-items:baseline}
.finding p{margin:1mm 0}.finding .k{font-weight:600;color:#33445e}
.finding code{font:8.5pt "Cascadia Mono",Consolas,monospace;background:#f1f4f8;padding:.5mm 1.5mm;border-radius:1mm;word-break:break-all}
.tags{margin-top:1.5mm;font-size:8.5pt;color:#4a5a73}.tags b{color:#0d1726;font-weight:600}
.counts span{margin-right:3mm;white-space:nowrap}.mono{font-family:"Cascadia Mono",Consolas,monospace;font-size:9.5pt}
.note{font-size:9pt;color:#5d6d86}.kpis{display:flex;gap:4mm;margin:3mm 0}
.kpi{flex:1;border:1px solid #d5dce6;border-radius:2mm;padding:3mm}.kpi b{display:block;font-size:17pt}
"""


def _fr_table() -> dict:
    try:
        return json.loads((WEB / "fr.json").read_text(encoding="utf-8"))
    except OSError:
        return {}


def translate(f: dict, lang: str, fr: dict) -> tuple[str, str, str]:
    title, desc, fix = f.get("title", ""), f.get("description", ""), f.get("remediation", "")
    if lang != "fr":
        return title, desc, fix
    fid = f["id"]
    m = re.match(r"^(.+) \(port (\d+)\) is reachable (from the Internet|on the network) on (.+)$", title)
    if fid.startswith("recon.port.") and m:
        where = "sur le réseau" if m[3] == "on the network" else "depuis Internet"
        return (
            f"{m[1]} (port {m[2]}) accessible {where} sur {m[4]}",
            desc,
            "Fermez le port au pare-feu, ou réservez-le à un VPN ou à une liste d'adresses autorisées.",
        )
    m = re.match(r"^(.+) (\S+) has (\d+) known vulnerabilit(?:y|ies) on (.+)$", title)
    if fid.startswith("recon.vuln.") and m:
        n, up = int(m[3]), re.search(r"to (\S+) or later", fix)
        return (
            f"{m[1]} {m[2]} : {n} vulnérabilité{'s' if n > 1 else ''} connue{'s' if n > 1 else ''} sur {m[4]}",
            desc,
            f"Mettre {m[1]} à jour vers la version {up[1]} ou plus récente."
            if up
            else f"Passer {m[1]} à une version maintenue.",
        )
    if fid in fr:
        t, d, x = fr[fid]
        q, num = re.search(r"'([^']+)'", title), re.search(r"(TLS\s?v?[\d.]+|\d[\d ]*)", title)
        return t.replace("{n}", q[1] if q else num[1].strip() if num else ""), d, x
    return title, desc, fix


def mapping(fid: str, lang: str) -> tuple[str, str]:
    for prefix, iso, owasp in MAPPING:
        if fid.startswith(prefix):
            if lang == "en":
                code, _, name = iso.partition(" ")
                iso = f"{code} {ISO_EN.get(name, name)}"
            return iso, owasp
    return "—", "—"


def _host(target: str) -> str:
    return re.sub(r"^https?://", "", target).rstrip("/")


def render_client(scans: list[dict], recons: list[dict], lang: str = "fr", client: str = "", title: str = "") -> str:
    L, fr = TXT[lang], _fr_table()
    S = SEV_LABEL[lang]
    e = escape
    date = datetime.now().strftime("%d/%m/%Y") if lang == "fr" else datetime.now().strftime("%Y-%m-%d")
    grades = [s["grade"] for s in scans]
    worst = max(grades) if grades else ""
    sites = [_host(s["target"]) for s in scans] + [
        r["domain"] for r in recons if r["domain"] not in {_host(s["target"]) for s in scans}
    ]

    all_f = [(f, _host(s["target"])) for s in scans for f in s.get("findings", [])]
    all_f += [(f, r["domain"]) for r in recons for f in r.get("findings", [])]
    all_f.sort(key=lambda x: SEV_ORDER.index(x[0]["severity"]))

    def finding(f: dict, where: str = "") -> str:
        t, d, x = translate(f, lang, fr)
        iso, ow = mapping(f["id"], lang)
        c = {"critical": "#c62845", "high": "#d4572a", "medium": "#b7791f", "low": "#3b6fc4"}.get(
            f["severity"], "#6b7a90"
        )
        return (
            f'<div class="finding" style="--c:{c}"><h4><span class="sev s-{f["severity"]}">{S[f["severity"]]}</span>{e(t)}</h4>'
            + (f"<p>{e(d)}</p>" if d else "")
            + (
                f'<p><span class="k">{L["evidence"]} :</span> <code>{e(f["evidence"][:300])}</code></p>'
                if f.get("evidence")
                else ""
            )
            + (f'<p><span class="k">{L["fix"]} :</span> {e(x)}</p>' if x else "")
            + f'<div class="tags"><b>{L["iso"]}</b> {e(iso)}'
            + (f" · <b>{L['owasp']}</b> {e(ow)}" if ow != "—" else "")
            + (f" · {e(where)}" if where else "")
            + "</div></div>"
        )

    out = [
        f'<!DOCTYPE html><html lang="{lang}"><head><meta charset="utf-8"><title>{e(title or L["title"])}</title>'
        f"<style>{STYLE}</style></head><body>"
    ]
    # cover
    out.append(
        f'<div class="cover"><div><div class="brand"><i></i>SurfaceLens</div></div><div>'
        f'<h1>{e(title or L["title"])}</h1><p class="client">{e(client)}</p>'
        f'<p class="date">{L["prepared"]} {date}</p>'
        + (
            f'<div class="grade-big"><span class="g big g-{worst}">{worst}</span><div><b>{L["overall"]}</b>'
            f'<p style="margin:1mm 0 0">{e(L["worst"][worst])}</p></div></div>'
            if worst
            else ""
        )
        + '<div class="cover-kpis">'
        + f"<div><b>{len(sites)}</b><span>{L['scope']}</span></div>"
        + "".join(
            f"<div><b>{n}</b><span>{S[k]}</span></div>"
            for k in ("critical", "high", "medium")
            if (n := sum(1 for f, _ in all_f if f["severity"] == k))
        )
        + "</div>"
        + f'<p style="margin-top:10mm"><b>{L["scope"]}</b></p><ul>'
        + "".join(f'<li class="mono">{e(s)}</li>' for s in sites)
        + f'</ul></div><div class="conf">{L["confidential"]} SurfaceLens {__version__}</div></div>'
    )
    # summary
    out.append(f"<section><h2>{L['summary']}</h2>")
    if scans:
        out.append(
            f"<table><thead><tr><th>{L['site']}</th><th>{L['grade']}</th><th>Score</th><th>{L['issues']}</th></tr></thead><tbody>"
        )
        for s in scans:
            counts = " ".join(
                f'<span><span class="sev s-{k}">{S[k]}</span> {n}</span>'
                for k in SEV_ORDER
                if (n := s["counts"].get(k))
            )
            out.append(
                f'<tr><td class="mono">{e(_host(s["target"]))}</td><td><span class="g g-{s["grade"]}">{s["grade"]}</span></td>'
                f'<td>{s["score"]}/100</td><td class="counts">{counts or "—"}</td></tr>'
            )
        out.append(f'</tbody></table><p class="note">{L["scores"]}</p>')
    top = [x for x in all_f if x[0]["severity"] in ("critical", "high", "medium")][:6]
    if top:
        out.append(
            f"<h3>{L['priorities']}</h3><ol>"
            + "".join(
                f'<li><b>{e(translate(f, lang, fr)[0])}</b> <span class="note">({e(w)})</span></li>' for f, w in top
            )
            + "</ol>"
        )
    out.append(f'<h3>{L["method"]}</h3><p class="lead">{L["method_body"]}</p></section>')
    # details per site
    for s in scans:
        out.append(
            f'<section class="break"><h2>{L["detail"]} · <span class="mono">{e(_host(s["target"]))}</span></h2>'
            f'<div class="kpis"><div class="kpi"><span class="note">{L["grade"]}</span><b><span class="g g-{s["grade"]}">{s["grade"]}</span>'
            f' {s["score"]}/100</b></div><div class="kpi"><span class="note">{L["issues"]}</span><b>{len(s["findings"])}</b></div></div>'
        )
        out.append("".join(finding(f) for f in s["findings"]) or f"<p>{L['none']}</p>")
        out.append("</section>")
    for r in recons:
        mail = r.get("mail") or {}
        out.append(
            f'<section class="break"><h2>{L["recon"]} · <span class="mono">{e(r["domain"])}</span></h2><div class="kpis">'
            f'<div class="kpi"><span class="note">{L["hosts"]}</span><b>{len(r["hosts"])}</b></div>'
            f'<div class="kpi"><span class="note">{L["ports"]}</span><b>{len(r["ports"]) if r.get("port_scan") != "skipped" else "—"}</b></div>'
            f'<div class="kpi"><span class="note">{L["vulns"]}</span><b>{len(r.get("vulns") or [])}</b></div>'
            + (
                f'<div class="kpi"><span class="note">{L["mail"]}</span><b>{mail["score"]["passed"]}/{mail["score"]["total"]}</b></div>'
                if mail
                else ""
            )
            + (
                f'<div class="kpi"><span class="note">{L["look"]}</span><b>{len(r.get("lookalikes") or [])}</b></div>'
                if "lookalikes" in r
                else ""
            )
            + "</div>"
        )
        out.append("".join(finding(f) for f in r["findings"]) or f"<p>{L['none']}</p>")
        out.append("</section>")
    # action plan
    buckets = [(L["now"], ("critical", "high")), (L["d30"], ("medium",)), (L["d90"], ("low", "info"))]
    out.append(f'<section class="break"><h2>{L["plan"]}</h2>')
    for label, sevs in buckets:
        items = [x for x in all_f if x[0]["severity"] in sevs]
        if not items:
            continue
        out.append(
            f"<h3>{label}</h3><table><tbody>"
            + "".join(
                f'<tr><td style="width:18mm"><span class="sev s-{f["severity"]}">{S[f["severity"]]}</span></td>'
                f'<td><b>{e(translate(f, lang, fr)[0])}</b><br><span class="note">{e(translate(f, lang, fr)[2])}</span></td>'
                f'<td class="mono" style="width:45mm">{e(w)}</td></tr>'
                for f, w in items
            )
            + "</tbody></table>"
        )
    out.append("</section>")
    # mapping annex
    used = sorted({mapping(f["id"], lang) for f, _ in all_f} - {("—", "—")})
    if used:
        out.append(
            f"<section><h2>{L['mapping']}</h2><table><thead><tr><th>ISO/IEC 27001:2022</th><th>OWASP Top 10 (2021)</th></tr></thead><tbody>"
            + "".join(f"<tr><td>{e(i)}</td><td>{e(o)}</td></tr>" for i, o in used)
            + f'</tbody></table><p class="note">{L["mapping_note"]}</p></section>'
        )
    out.append("</body></html>")
    return "".join(out)


def find_browser() -> str | None:
    for exe in ("msedge", "chrome", "google-chrome", "chromium"):
        p = shutil.which(exe)
        if p:
            return p
    for c in (
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ):
        if Path(c).exists():
            return c
    return None


def html_to_pdf(html: str, out: Path) -> Path:
    browser = find_browser()
    if not browser:
        raise RuntimeError("Microsoft Edge or Chrome is needed to produce the PDF")
    out.parent.mkdir(parents=True, exist_ok=True)
    # Edge helper processes can still hold the profile folder when it exits: cleanup errors must not fail the export
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        src = Path(tmp) / "report.html"
        src.write_text(html, encoding="utf-8")
        subprocess.run(  # noqa: S603 (browser found on this machine, fixed flags)
            [
                browser,
                "--headless=new",
                "--disable-gpu",
                "--no-pdf-header-footer",
                f"--user-data-dir={tmp}/p",
                f"--print-to-pdf={out}",
                src.as_uri(),
            ],
            check=True,
            timeout=120,
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )  # noqa: S603
    if not out.exists():
        raise RuntimeError("the browser did not write the PDF")
    return out


REPORTS_DIR = Path.home() / "Documents" / "SurfaceLens" / "Rapports"


def report_path(name: str) -> Path:
    ascii_name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_name.lower()).strip("-")[:50] or "rapport"
    return REPORTS_DIR / f"{slug}-{datetime.now():%Y%m%d-%H%M%S}.pdf"
