"use strict";
(() => {
  const TOKEN = document.querySelector('meta[name="sl-token"]').content;
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];

  // ---------- i18n ----------
  const UI = {
    fr: {
      skip: "Aller au contenu", navScan: "Nouveau scan", navHistory: "Historique",
      scanTitle: "Analyser un site",
      scanLede: "Entrez l'adresse d'un site. SurfaceLens mesure ce qu'il expose à Internet et vous dit quoi corriger en premier.",
      targetLabel: "Site à analyser", scanBtn: "Scanner", scanning: "Analyse…",
      activeTitle: "Contrôles actifs",
      activeText: " : recherche de fichiers exposés, test CORS et méthode TRACE. À utiliser uniquement sur un site que vous êtes autorisé à tester.",
      historyTitle: "Historique des scans", historyLede: "Les 50 derniers scans, enregistrés sur cet ordinateur uniquement.",
      whatTitle: "Ce que SurfaceLens vérifie", passive: "passif", active: "actif",
      emptyTarget: "Entrez l'adresse du site à analyser, par exemple exemple.com.",
      running: "Analyse en cours", of: "sur",
      measures: "Mesures", measure: "Mesure", value: "Valeur", reference: "Plage normale", position: "Position", status: "État",
      flag: { ok: "NORMAL", warn: "ÉCART", bad: "HORS NORME", na: "N/A" },
      findings: "Problèmes à corriger", noFindings: "Aucun problème à corriger sur la surface exposée.",
      notApplicable: "Non applicable à ce profil", fix: "Correction", evidence: "Preuve",
      profile: "Profil", sampled: "Analysé le", duration: "Durée", checks: "contrôles", target: "Site",
      newScan: "Nouveau scan", export: "Exporter",
      sev: { critical: "CRITIQUE", high: "ÉLEVÉ", medium: "MOYEN", low: "FAIBLE", info: "INFO" },
      sevN: (k, n) => `${n} ${{ critical: "critique", high: "élevé", medium: "moyen", low: "faible", info: "info" }[k]}${n > 1 && k !== "info" ? "s" : ""}`,
      sevShort: { critical: "critique", high: "élevé", medium: "moyen", low: "faible", info: "info" },
      verdict: (r) => {
        const c = r.counts, top = c.critical ? "critical" : c.high ? "high" : c.medium ? "medium" : null;
        if (top === "critical") return "Problème critique : à corriger immédiatement.";
        if (top === "high") return "Des failles importantes sont exposées : à corriger rapidement.";
        if (top === "medium") return "Bonne base, mais plusieurs protections manquent.";
        if (r.findings.length) return "Surface bien protégée : quelques améliorations mineures.";
        return "Surface exposée saine : rien à corriger sur ce qui dépend de vous.";
      },
      profiles: { "static site": "site statique", "web application": "application web",
        "web application with a login form": "application web avec formulaire de connexion", on: "sur" },
      managed: (p) => `géré par ${p}, pas par le propriétaire du site`,
      historyEmpty: "Aucun scan pour l'instant. Lancez votre premier scan depuis « Nouveau scan ».",
      open: "Ouvrir", del: "Supprimer", confirmDel: "Confirmer ?", none: "aucun", date: "Date", grade: "Note", score: "Score", issues: "Problèmes",
      failed: "Le scan n'a pas pu aboutir", retry: "Vérifiez l'adresse et votre connexion, puis réessayez.",
      checkErrors: "Contrôles en erreur",
      checkNames: { tls: "Chiffrement TLS", headers: "En-têtes de sécurité", cookies: "Cookies", transport: "Redirection HTTPS",
        disclosure: "Fuite d'informations", dns: "DNS et e-mail", securitytxt: "Contact sécurité", exposure: "Fichiers exposés",
        cors: "Politique CORS", methods: "Méthodes HTTP" },
      checksInfo: {
        tls: "Certificat, expiration, versions de TLS", headers: "En-têtes de sécurité et analyse de la CSP",
        cookies: "Attributs Secure, HttpOnly, SameSite", transport: "Redirection de HTTP vers HTTPS",
        disclosure: "Versions de logiciels affichées", dns: "SPF, DMARC, DNSSEC et CAA",
        securitytxt: "Fichier security.txt (RFC 9116)", exposure: "Fichiers .git, .env, sauvegardes exposés",
        cors: "Partage de ressources entre origines", methods: "Méthode TRACE activée",
      },
    },
    en: {
      skip: "Skip to content", navScan: "New scan", navHistory: "History",
      scanTitle: "Scan a website",
      scanLede: "Enter a site address. SurfaceLens measures what it exposes to the Internet and tells you what to fix first.",
      targetLabel: "Site to scan", scanBtn: "Scan", scanning: "Scanning…",
      activeTitle: "Active checks",
      activeText: ": probe for exposed files, test CORS and the TRACE method. Only use on a site you are authorised to test.",
      historyTitle: "Scan history", historyLede: "The last 50 scans, stored on this computer only.",
      whatTitle: "What SurfaceLens checks", passive: "passive", active: "active",
      emptyTarget: "Enter the address of the site to scan, for example example.com.",
      running: "Scan in progress", of: "of",
      measures: "Measurements", measure: "Measurement", value: "Value", reference: "Normal range", position: "Position", status: "Status",
      flag: { ok: "NORMAL", warn: "DEVIATION", bad: "OUT OF RANGE", na: "N/A" },
      findings: "Issues to fix", noFindings: "No issues to fix on the exposed surface.",
      notApplicable: "Not applicable to this profile", fix: "Fix", evidence: "Evidence",
      profile: "Profile", sampled: "Scanned at", duration: "Duration", checks: "checks", target: "Site",
      newScan: "New scan", export: "Export",
      sev: { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", info: "INFO" },
      sevN: (k, n) => `${n} ${k}`,
      sevShort: { critical: "critical", high: "high", medium: "medium", low: "low", info: "info" },
      verdict: (r) => {
        const c = r.counts, top = c.critical ? "critical" : c.high ? "high" : c.medium ? "medium" : null;
        if (top === "critical") return "Critical issue: fix it now.";
        if (top === "high") return "Serious weaknesses are exposed: fix them soon.";
        if (top === "medium") return "Solid base, but several protections are missing.";
        if (r.findings.length) return "Well protected surface: a few minor improvements.";
        return "Healthy exposed surface: nothing to fix on what you control.";
      },
      profiles: null,
      managed: (p) => `managed by ${p}, not by the site owner`,
      historyEmpty: "No scans yet. Run your first one from “New scan”.",
      open: "Open", del: "Delete", confirmDel: "Confirm?", none: "none", date: "Date", grade: "Grade", score: "Score", issues: "Issues",
      failed: "The scan could not complete", retry: "Check the address and your connection, then try again.",
      checkErrors: "Checks with errors",
      checkNames: { tls: "TLS encryption", headers: "Security headers", cookies: "Cookies", transport: "HTTPS redirect",
        disclosure: "Information leaks", dns: "DNS and email", securitytxt: "Security contact", exposure: "Exposed files",
        cors: "CORS policy", methods: "HTTP methods" },
      checksInfo: {
        tls: "Certificate, expiry, TLS versions", headers: "Security headers and CSP analysis",
        cookies: "Secure, HttpOnly, SameSite flags", transport: "HTTP to HTTPS redirect",
        disclosure: "Software versions disclosed", dns: "SPF, DMARC, DNSSEC and CAA",
        securitytxt: "security.txt file (RFC 9116)", exposure: "Exposed .git, .env, backups",
        cors: "Cross-origin resource sharing", methods: "TRACE method enabled",
      },
    },
  };
  const CHECKS = [["tls", 0], ["headers", 0], ["cookies", 0], ["transport", 0], ["disclosure", 0], ["dns", 0],
    ["securitytxt", 0], ["exposure", 1], ["cors", 1], ["methods", 1]];
  let lang = localStorage.getItem("sl-lang") || "fr";
  let FR = {};
  const t = () => UI[lang];

  // ---------- tiny DOM helpers (text only, never HTML from data) ----------
  function h(tag, attrs = {}, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "style") el.style.cssText = v; // CSSOM, allowed by the strict CSP
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : String(kid));
    return el;
  }
  const ICONS = {
    chev: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="m5 7.5 5 5 5-5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    check: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="m4.5 10.5 3.5 3.5 7.5-8" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    shield: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V6L12 3Z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="m8.8 12.2 2.3 2.3 4.3-4.6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    alert: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M10 2.8 18 17H2L10 2.8Z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M10 8v4" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="10" cy="14.6" r="1" fill="currentColor"/></svg>',
    download: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M10 3v9.5m0 0-3.5-3.5M10 12.5l3.5-3.5M4 15.5h12" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    plus: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M10 4.5v11M4.5 10h11" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>',
  };
  const icon = (name) => { const s = document.createElement("span"); s.style.display = "contents"; s.innerHTML = ICONS[name]; return s; };

  // ---------- translation of findings ----------
  function trFinding(f) {
    if (lang !== "fr" || !FR[f.id]) return { title: f.title, description: f.description, remediation: f.remediation };
    const [title, description, remediation] = FR[f.id];
    const q = f.title.match(/'([^']+)'/), num = f.title.match(/(TLS\s?v?[\d.]+|\d[\d ]*)/);
    const param = q ? q[1] : num ? num[1].trim() : "";
    let extra = "";
    if (/Raised one level/.test(f.description)) extra = " Gravité relevée d'un niveau : cette page contient un formulaire de connexion.";
    if (/no MX record/.test(f.remediation)) extra = "";
    const fix = /no MX record/.test(f.remediation)
      ? remediation + " Ce domaine n'a pas de serveur de messagerie : 'v=spf1 -all' et 'v=DMARC1; p=reject' suffisent."
      : remediation;
    let tt = title.replace("{n}", param);
    if (f.id.startsWith("cors.") && /credentials/.test(f.title)) tt += " avec identifiants";
    return { title: tt, description: description + extra, remediation: fix };
  }
  function trProfile(p) {
    const map = t().profiles;
    if (!map || !p) return p;
    const [kind, plat] = p.split(" on ");
    return (map[kind] || kind) + (plat ? ` ${map.on} ${plat}` : "");
  }
  function trReason(r) {
    const m = r.match(/managed by (.+?), not by the site owner/);
    return m ? t().managed(m[1]) : r;
  }
  const mLabel = (m) => (lang === "fr" && FR["_m." + m.id]) || m.label;
  function refText(m) {
    const managed = m.ref_text.match(/\(managed by (.+)\)/);
    let base = m.ref_text.replace(/\s*\(managed by .+\)/, "");
    if (lang === "fr") base = base.replace(/(\d+) d\b/g, "$1 j").replace(" or ", " ou ").replace("(strict)", "(strict)");
    return managed ? `${base} · ${t().managed(managed[1]).split(",")[0]}` : base;
  }
  const fmtDisplay = (s) => (lang === "fr" ? s.replace(/^(\d+) d$/, "$1 j").replace("no policy", "aucune politique").replace("missing", "absent") : s);

  // ---------- API ----------
  async function api(path, body) {
    const opts = body === undefined ? {} : {
      method: "POST", headers: { "Content-Type": "application/json", "X-SurfaceLens-Token": TOKEN }, body: JSON.stringify(body),
    };
    const r = await fetch(path, opts);
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || r.statusText);
    return data;
  }

  // ---------- views ----------
  const stage = $("#stage");
  let current = null; // last rendered result
  let busy = false;

  function setView(name) {
    $$(".view").forEach((v) => (v.hidden = v.id !== `view-${name}`));
    $$(".nav-item").forEach((b) => b.dataset.view === name ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
    if (name === "history") renderHistory();
    if (SL.onView[name]) SL.onView[name]();
    $("#main").focus({ preventScroll: true });
  }

  function renderIdle() {
    stage.replaceChildren(
      h("div", { class: "section" },
        h("div", { class: "section-head" }, h("h2", {}, t().whatTitle), h("span", { class: "n" }, `${CHECKS.length} ${t().checks}`)),
        h("div", { class: "checks-wrap" }, h("div", { class: "checks-grid" }, CHECKS.map(([name, act]) =>
          h("div", { class: "check-cell" },
            h("div", { class: "name" }, h("span", {}, t().checkNames[name]), h("span", { class: "mode-tag" + (act ? " active" : "") }, act ? t().active : t().passive)),
            h("code", { class: "cid" }, name),
            h("p", {}, t().checksInfo[name])))))));
  }

  function renderRunning(target, job) {
    const done = new Set(job.done);
    const names = CHECKS.filter(([, a]) => $("#active").checked || !a).map(([n]) => n);
    const nextName = names.find((n) => !done.has(n));
    const total = job.total || names.length; // server sets total once the scan starts
    const pct = Math.round((job.done.length / total) * 100);
    stage.replaceChildren(
      h("div", { class: "panel progress", "aria-busy": "true" },
        h("div", { class: "progress-top" },
          h("span", { class: "target" }, target),
          h("span", { class: "tally" }, `${t().running} · ${job.done.length} ${t().of} ${total}`)),
        h("div", { class: "track", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(pct) },
          h("i", { style: `width:${pct}%` })),
        h("ul", { class: "steps" }, names.map((n) =>
          h("li", { class: done.has(n) ? "done" : n === nextName ? "next" : "" },
            done.has(n) ? icon("check") : h("span", { class: "dot" }), n)))));
  }

  const d = () => (lang === "fr" ? " j" : " d");
  const SCALE_LABELS = {
    "tls.cert_days": () => ["0", "365" + d()],
    "tls.protocol_version": () => ["TLS 1.0", "TLS 1.3"],
    "headers.hsts_age": () => ["0", "730" + d()],
    "dns.spf": () => [lang === "fr" ? "aucun" : "none", "-all"],
    "dns.dmarc": () => [lang === "fr" ? "aucune" : "none", "reject"],
  };
  const num = (x, digits = 1) => Number(x).toLocaleString(lang, { minimumFractionDigits: digits, maximumFractionDigits: digits });

  function bar(m) {
    const [lo, hi] = m.scale, span = hi - lo || 1;
    const pos = (v) => Math.min(100, Math.max(0, ((v - lo) / span) * 100));
    const band = h("span", { class: "band" });
    band.style.left = pos(m.ref[0]) + "%";
    band.style.width = (pos(m.ref[1]) - pos(m.ref[0])) + "%";
    if (m.ref[0] === m.ref[1]) band.classList.add("point");
    const mk = h("span", { class: "mk" });
    // no value at all (e.g. no CSP) is the worst case: pin the marker off the far end
    const target = m.value == null ? (m.status === "bad" ? 100 : 0) : pos(m.value);
    requestAnimationFrame(() => requestAnimationFrame(() => (mk.style.left = target + "%")));
    const [a, b] = SCALE_LABELS[m.id] ? SCALE_LABELS[m.id]() : [String(lo), String(hi)];
    return h("div", { class: "barwrap" },
      h("div", { class: `bar ${m.status}`, role: "img", "aria-label": `${fmtDisplay(m.display)} / ${refText(m)}` }, band, mk),
      h("div", { class: "ends", "aria-hidden": "true" }, h("span", {}, a), h("span", {}, b)));
  }

  // allow line breaks only after "/" so a host name never splits mid-word
  const breakUrl = (u) => u.split(/(?<=\/)/).flatMap((part, i) => (i ? [h("wbr"), part] : [part]));

  function renderResult(r) {
    current = r;
    const T = t();
    const exportBtns = ["html", "json", "sarif", "md"].map((f) =>
      h("a", { class: "btn", href: `/api/export/${r.id}?format=${f}`, download: "" }, f === "md" ? "Markdown" : f.toUpperCase()));
    const counts = Object.entries(r.counts).reverse().filter(([, n]) => n);
    const head = h("div", { class: "panel specimen result-enter" },
      h("div", { class: `grade g-${r.grade}`, role: "img", "aria-label": `${T.grade} ${r.grade}` }, r.grade),
      h("div", {},
        h("div", { class: "score" }, `${r.score}`, h("small", {}, " / 100")),
        h("p", { class: "verdict" }, T.verdict(r)),
        h("dl", { class: "meta-grid" },
          h("dt", {}, T.target), h("dd", { class: "mono url" }, breakUrl(r.target)),
          h("dt", {}, T.profile), h("dd", {}, trProfile(r.profile)),
          h("dt", {}, T.sampled), h("dd", {}, new Date(r.started_at).toLocaleString(lang)),
          h("dt", {}, T.duration), h("dd", {}, `${num(r.duration_s)} s · ${r.checks_run.length} ${T.checks}`))),
      h("div", { class: "actions" },
        h("button", { type: "button", class: "btn", onclick: () => { renderIdle(); $("#target").focus(); $("#target").select(); } }, icon("plus"), T.newScan),
        SL.reportButton ? SL.reportButton({ scans: [r.id] }) : null,
        h("span", { class: "sr" }, T.export),
        h("div", { class: "btn-row", role: "group", "aria-label": T.export }, exportBtns)),
      counts.length ? h("div", { class: "pills" }, counts.map(([k, n]) =>
        h("span", { class: "pill", style: `color:var(--${k})` }, h("b"), T.sevN(k, n)))) : null);

    const measures = r.measurements.length ? h("div", { class: "section" },
      h("div", { class: "section-head" }, h("h2", {}, T.measures), h("span", { class: "n" }, String(r.measurements.length))),
      h("div", { class: "panel" }, h("table", { class: "measures" },
        h("thead", {}, h("tr", {}, h("th", {}, T.measure), h("th", {}, T.value), h("th", {}, T.reference), h("th", {}, T.position), h("th", {}, T.status))),
        h("tbody", {}, r.measurements.map((m) => h("tr", { class: m.status },
          h("td", {}, mLabel(m)),
          h("td", { class: "val" }, fmtDisplay(m.display)),
          h("td", { class: "ref", "data-label": T.reference }, refText(m)),
          h("td", { class: "cell-bar" }, bar(m)),
          h("td", {}, h("span", { class: `flag ${m.status}` }, T.flag[m.status])))))))) : null;

    const list = r.findings.length
      ? h("div", { class: "findings" }, r.findings.map((f) => {
          const tr = trFinding(f);
          const refs = [...(f.references || []).filter((u) => u.startsWith("https://")).map((u) =>
            h("a", { href: u, target: "_blank", rel: "noopener noreferrer" }, u.replace(/^https:\/\//, "").slice(0, 52))),
            f.cwe ? h("a", { href: `https://cwe.mitre.org/data/definitions/${f.cwe}.html`, target: "_blank", rel: "noopener noreferrer" }, `CWE-${f.cwe}`) : null];
          return h("details", { class: `finding sev-${f.severity}` },
            h("summary", {}, h("span", { class: "sev" }, T.sev[f.severity]), h("span", { class: "title" }, tr.title), icon("chev")),
            h("div", { class: "body" },
              h("p", {}, tr.description),
              f.evidence ? h("div", { class: "evidence", "aria-label": T.evidence }, f.evidence) : null,
              tr.remediation ? h("div", { class: "fix" }, icon("check"), h("span", {}, h("strong", {}, lang === "fr" ? `${T.fix} : ` : `${T.fix}: `), tr.remediation)) : null,
              refs.some(Boolean) ? h("div", { class: "refs" }, refs) : null));
        }))
      : h("div", { class: "panel empty" }, icon("shield"), h("p", {}, T.noFindings));
    const findings = h("div", { class: "section" },
      h("div", { class: "section-head" }, h("h2", {}, T.findings), h("span", { class: "n" }, String(r.findings.length))), list);
    list.querySelectorAll("summary svg").forEach((s) => s.classList.add("chev"));

    const na = r.not_applicable.length ? h("div", { class: "section" },
      h("details", { class: "fold" },
        h("summary", {}, `${T.notApplicable} (${r.not_applicable.length})`, icon("chev")),
        h("div", { class: "panel" }, h("ul", { class: "na-list" }, r.not_applicable.map((f) =>
          h("li", {}, h("span", {}, trFinding(f).title), h("span", { class: "why" }, trReason(f.reason)))))))) : null;

    const errs = r.errors.length ? h("p", { class: "errors" }, `${T.checkErrors} : `, r.errors.map((e) => `${e.check} (${e.message})`).join(" · ")) : null;
    const extra = (SL.resultSections || []).map((fn) => fn(r)).filter(Boolean);
    const top = extra.filter((e) => e.classList.contains("cmp")); // comparison right under the grade
    stage.replaceChildren(head, ...top, measures || "", findings, ...extra.filter((e) => !top.includes(e)), na || "", errs || "");
  }

  function renderError(msg, code) {
    stage.replaceChildren(h("div", { class: "panel alert", role: "alert" }, icon("alert"),
      h("div", {}, h("strong", {}, t().failed), h("p", {}, msg),
        code === "scope" ? h("button", { type: "button", class: "btn", onclick: () => setView("projects") }, t().openProjects)
          : h("p", {}, t().retry))));
  }

  async function renderHistory() {
    const box = $("#history");
    const items = await api("/api/history").catch(() => []);
    updateCount(items.length);
    if (!items.length) return box.replaceChildren(h("div", { class: "panel empty" }, h("p", {}, t().historyEmpty)));
    const T = t();
    box.replaceChildren(h("div", { class: "panel" }, h("table", { class: "htable" },
      h("thead", {}, h("tr", {}, h("th", {}, T.target), h("th", {}, T.date), h("th", {}, T.grade), h("th", {}, T.score), h("th", {}, T.issues), h("th", {}, h("span", { class: "sr" }, "Actions")))),
      h("tbody", {}, items.map((i) => h("tr", {},
        h("td", { class: "site" }, i.target),
        h("td", { class: "when" }, new Date(i.started_at).toLocaleString(lang)),
        h("td", {}, h("span", { class: `mini-grade g-${i.grade}` }, i.grade)),
        h("td", { class: "val" }, `${i.score}/100`),
        h("td", {}, (() => {
          const shown = Object.entries(i.counts).reverse().filter(([, n]) => n);
          if (!shown.length) return h("span", { class: "quiet" }, T.none);
          return h("div", { class: "pills-inline" }, shown.map(([k, n]) => {
            const label = T.sevN(k, n);
            return h("span", { class: "pill", style: `color:var(--${k})`, title: label }, h("b"), T.sevN(k, n));
          }));
        })()),
        h("td", {}, h("div", { class: "row-actions" },
          h("button", { type: "button", class: "icon-btn", onclick: () => openResult(i.id) }, T.open),
          h("button", { type: "button", class: "icon-btn danger", "aria-label": `${T.del} ${i.target}`,
            onclick: async (ev) => {
              const btn = ev.currentTarget;
              if (!btn.dataset.armed) { // first click arms, second click deletes
                btn.dataset.armed = "1"; btn.textContent = T.confirmDel;
                setTimeout(() => { if (btn.isConnected) { delete btn.dataset.armed; btn.textContent = T.del; } }, 3500);
                return;
              }
              await api("/api/delete", { id: i.id }); renderHistory();
            } }, T.del)))))))));
  }

  function updateCount(n) {
    const c = $("#history-count");
    c.hidden = !n;
    c.textContent = n;
  }

  async function openResult(id) {
    const r = await api(`/api/result/${id}`);
    setView("scan");
    $("#target").value = r.target;
    renderResult(r);
  }

  // ---------- scan flow ----------
  function startScan(ev) {
    ev.preventDefault();
    const input = $("#target"), err = $("#target-error");
    const target = input.value.trim();
    if (!target) {
      err.textContent = t().emptyTarget; err.hidden = false; input.setAttribute("aria-invalid", "true"); input.focus();
      return;
    }
    err.hidden = true; input.removeAttribute("aria-invalid");
    queueScans([{ target, active: $("#active").checked, project: $("#project-select").value }]);
  }

  // Runs one or more scans in sequence; the last result stays on screen.
  async function queueScans(items) {
    if (busy || !items.length) return;
    setView("scan");
    const btn = $("#scan-btn");
    busy = true; btn.disabled = true; btn.firstElementChild.textContent = t().scanning;
    try {
      for (const [n, item] of items.entries()) {
        $("#target").value = item.target;
        if (item.project) $("#project-select").value = item.project;
        const label = items.length > 1 ? `${item.target} · ${(t().queue || ((i, k) => `${i}/${k}`))(n + 1, items.length)}` : item.target;
        const { job } = await api("/api/scan", item);
        renderRunning(label, { done: [], total: 0 });
        for (;;) {
          await new Promise((res) => setTimeout(res, 250));
          const j = await api(`/api/job/${job}`);
          if (j.status === "running") { renderRunning(label, j); continue; }
          if (j.status === "error") { renderError(j.code === "scope" ? t().scopeRefused : j.error, j.code); break; }
          renderResult(await api(`/api/result/${j.result}`));
          break;
        }
      }
      api("/api/history").then((h) => updateCount(h.length)).catch(() => {});
    } catch (e) {
      renderError(e.message);
    } finally {
      busy = false; btn.disabled = false; btn.firstElementChild.textContent = t().scanBtn;
    }
  }

  // ---------- language ----------
  function applyLang() {
    document.documentElement.lang = lang;
    $$("[data-i18n]").forEach((el) => { const v = t()[el.dataset.i18n]; if (typeof v === "string") el.textContent = v; });
    $("#target").placeholder = lang === "fr" ? "exemple.com" : "example.com";
    $$(".lang button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.lang === lang)));
    if (!$("#view-history").hidden) renderHistory();
    if (current && stage.querySelector(".specimen")) renderResult(current);
    else if (!stage.querySelector(".progress")) renderIdle();
    SL.onLang.forEach((fn) => fn());
  }

  // ---------- shared with projects.js ----------
  const inScope = (host, patterns) => patterns.some((p) => p.startsWith("*.")
    ? host.endsWith(p.slice(1)) && host !== p.slice(2) : host === p);
  const SL = window.SL = { UI, h, $, $$, api, icon, t, lang: () => lang, openResult, queueScans, inScope, setView, num, trFinding,
    onView: {}, onLang: [] };

  // ---------- boot ----------
  $("#scan-form").addEventListener("submit", startScan);
  $$(".nav-item").forEach((b) => b.addEventListener("click", () => setView(b.dataset.view)));
  $$(".lang button").forEach((b) => b.addEventListener("click", () => { lang = b.dataset.lang; localStorage.setItem("sl-lang", lang); applyLang(); }));
  fetch("/fr.json").then((r) => r.json()).then((d) => { FR = d; applyLang(); }).catch(applyLang);
  api("/api/history").then((h) => updateCount(h.length)).catch(() => {});
  document.addEventListener("DOMContentLoaded", applyLang); // extension scripts add their strings after boot
  // every data table gets per-cell labels from its header, used by the stacked phone layout
  const labelTables = (root) => root.querySelectorAll("table.htable").forEach((tb) => {
    const heads = [...tb.querySelectorAll("thead th")].map((th) => (th.querySelector(".sr") ? "" : th.textContent.trim()));
    tb.querySelectorAll("tbody tr").forEach((tr) => [...tr.children].forEach((td, i) => { if (heads[i]) td.dataset.label = heads[i]; }));
  });
  new MutationObserver(() => labelTables(document.getElementById("main"))).observe(document.getElementById("main"), { childList: true, subtree: true });
  setInterval(() => fetch("/api/ping").catch(() => {}), 60000); // keeps the desktop instance alive while open
})();
