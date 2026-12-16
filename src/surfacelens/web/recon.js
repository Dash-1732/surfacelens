"use strict";
// Domain audit view (reconnaissance). Later steps register extra sections in SL.reconSections.
(() => {
  const SL = window.SL;
  const { h, $, api, icon } = SL;

  Object.assign(SL.UI.fr, {
    navRecon: "Audit de domaine", reconTitle: "Audit de domaine",
    reconLede: "Inventaire de ce qu'un domaine expose : sous-domaines, technologies et versions, ports ouverts. Le scan de ports n'est lancé que sur votre périmètre autorisé.",
    reconLabel: "Domaine à auditer", reconBtn: "Auditer", reconRunning: "Audit en cours",
    rSteps: { subdomains: "Sous-domaines (certificats publics)", tech: "Technologies et versions", vulns: "Vulnérabilités connues (OSV)", mail: "Sécurité des e-mails", typos: "Domaines imitateurs", ports: "Ports ouverts" },
    rHosts: "Hôtes", rLive: "actifs", rTech: "Technologies", rPorts: "Ports ouverts", rFindings: "Problèmes",
    rHost: "Hôte", rAddr: "Adresse", rServices: "Services", rNone: "aucun",
    rPortSkipped: "Scan de ports non lancé : aucun hôte de ce domaine n'est dans un périmètre autorisé.",
    rPortPartial: "Scan de ports limité aux hôtes de votre périmètre autorisé.",
    rNoResolve: "ne répond pas", rPast: "Audits précédents", rOpen: "Ouvrir", rErrors: "Étapes incomplètes",
    rNoFindings: "Aucun problème relevé sur l'inventaire.", rHostsN: (n) => `${n} hôte${n > 1 ? "s" : ""}`,
    rDangerous: "à risque", rLiveN: (n) => `${n} actif${n > 1 ? "s" : ""}`, rFindN: (n) => `${n} problème${n > 1 ? "s" : ""}`,
    rWorst: (k) => `le plus grave : ${{ critical: "critique", high: "élevé", medium: "moyen", low: "faible", info: "info" }[k]}`,
    rPortsSkippedShort: "non scannés",
    reconPorts: "Scanner les ports ouverts (seulement sur votre périmètre autorisé)",
    rBack: "Audits précédents", reconEmpty: "Entrez un domaine, par exemple exemple.com.",
    rVerdict: { critical: "Problème critique sur le domaine : à corriger immédiatement.", high: "Exposition sérieuse : corrigez les points élevés en priorité.",
      medium: "Plusieurs faiblesses à corriger dans le mois.", low: "Bon niveau : quelques améliorations simples.", none: "Rien à signaler sur l'inventaire du domaine." },
  });
  Object.assign(SL.UI.en, {
    navRecon: "Domain audit", reconTitle: "Domain audit",
    reconLede: "An inventory of what a domain exposes: subdomains, technologies and versions, open ports. Port scanning only runs on your authorised scope.",
    reconLabel: "Domain to audit", reconBtn: "Audit", reconRunning: "Audit running",
    rSteps: { subdomains: "Subdomains (public certificates)", tech: "Technologies and versions", vulns: "Known vulnerabilities (OSV)", mail: "Email security", typos: "Lookalike domains", ports: "Open ports" },
    rHosts: "Hosts", rLive: "live", rTech: "Technologies", rPorts: "Open ports", rFindings: "Issues",
    rHost: "Host", rAddr: "Address", rServices: "Services", rNone: "none",
    rPortSkipped: "Port scan not run: no host of this domain is in an authorised scope.",
    rPortPartial: "Port scan limited to the hosts in your authorised scope.",
    rNoResolve: "does not resolve", rPast: "Previous audits", rOpen: "Open", rErrors: "Incomplete steps",
    rNoFindings: "No issue found in the inventory.", rHostsN: (n) => `${n} host${n > 1 ? "s" : ""}`,
    rDangerous: "risky", rLiveN: (n) => `${n} live`, rFindN: (n) => `${n} issue${n > 1 ? "s" : ""}`,
    rWorst: (k) => `worst: ${k}`,
    rPortsSkippedShort: "not scanned",
    reconPorts: "Scan open ports (only inside your authorised scope)",
    rBack: "Previous audits", reconEmpty: "Enter a domain, for example example.com.",
    rVerdict: { critical: "Critical problem on the domain: fix it now.", high: "Serious exposure: fix the high items first.",
      medium: "Several weaknesses to fix within the month.", low: "Good level: a few simple improvements.", none: "Nothing to report in the domain inventory." },
  });
  const t = () => SL.t();
  // French text for reconnaissance findings (the engine writes English).
  const PORT_FR = {
    21: "Transfert de fichiers en clair : les identifiants circulent sans chiffrement.",
    23: "Accès à distance en clair : ne doit jamais être exposé.",
    445: "Partage de fichiers Windows : porte d'entrée fréquente des rançongiciels.",
    1433: "Base de données exposée sur Internet.", 1521: "Base de données exposée sur Internet.",
    3306: "Base de données exposée sur Internet.", 5432: "Base de données exposée sur Internet.",
    3389: "Bureau à distance Windows : cible permanente d'attaques par force brute.",
    5900: "Bureau à distance, souvent mal protégé.",
    6379: "Stockage en mémoire, souvent sans authentification.",
    9200: "Index de recherche, souvent sans authentification.", 27017: "Base de données, souvent sans authentification.",
  };
  SL.trRecon = SL.trRecon || [];
  SL.trRecon.push((f) => {
    const m = f.id.match(/^recon\.port\.(\d+)$/);
    if (!m) return null;
    const t2 = f.title.match(/^(.+) \(port (\d+)\) is reachable (from the Internet|on the network) on (.+)$/);
    if (!t2) return null;
    return { title: `${t2[1]} (port ${t2[2]}) accessible ${t2[3] === "on the network" ? "sur le réseau" : "depuis Internet"} (${t2[4]})`,
      description: PORT_FR[m[1]] || f.description,
      remediation: "Fermez le port au pare-feu, ou réservez-le à un VPN ou à une liste d'adresses autorisées." };
  });
  const trF = (f) => {
    if (SL.lang() !== "fr") return f;
    for (const fn of SL.trRecon) { const r = fn(f); if (r) return { ...f, ...r }; }
    return { ...f, ...SL.trFinding(f) };
  };
  SL.reconSections = SL.reconSections || [];

  const stage = () => $("#recon-stage");
  let current = null, busy = false;

  function running(domain, job) {
    const T = t(), done = new Set(job.done || []);
    const steps = ["subdomains", "tech", "vulns", "mail", "typos", "ports"];
    const pct = Math.round((done.size / steps.length) * 100);
    stage().replaceChildren(h("div", { class: "panel progress", "aria-busy": "true" },
      h("div", { class: "progress-top" }, h("span", { class: "target" }, domain),
        h("span", { class: "tally" }, `${T.reconRunning} · ${done.size} ${T.of} ${steps.length}`)),
      h("div", { class: "track", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(pct) },
        h("i", { style: `width:${Math.max(pct, 4)}%` })),
      h("ul", { class: "steps" }, steps.map((s) =>
        h("li", { class: done.has(s) ? "done" : s === job.current ? "next" : "" },
          done.has(s) ? icon("check") : h("span", { class: "dot" }), T.rSteps[s])))));
  }


  function findingsBlock(findings) {
    const T = t();
    return h("div", { class: "section" },
      h("div", { class: "section-head" }, h("h2", {}, T.rFindings), h("span", { class: "n" }, String(findings.length))),
      findings.length ? h("div", { class: "findings" }, findings.map(trF).map((f) =>
        h("details", { class: `finding sev-${f.severity}` },
          h("summary", {}, h("span", { class: "sev" }, T.sev[f.severity]), h("span", { class: "title" }, f.title), icon("chev")),
          h("div", { class: "body" },
            f.description ? h("p", {}, f.description) : null,
            f.evidence ? h("pre", { class: "evidence" }, f.evidence) : null,
            f.remediation ? h("p", { class: "fix" }, h("b", {}, T.fix || "Correction", " : "), f.remediation) : null))))
        : h("div", { class: "panel empty" }, h("p", {}, T.rNoFindings)));
  }

  function render(r) {
    current = r;
    const T = t();
    const live = r.hosts.filter((x) => x.resolves);
    const techCount = new Set(Object.values(r.technologies).flat().map((x) => x.name)).size;
    const portsBy = {};
    r.ports.forEach((p) => (portsBy[p.host] = portsBy[p.host] || []).push(p));
    const risky = r.ports.filter((p) => p.dangerous).length;
    const portNote = r.port_scan === "skipped" ? T.rPortSkipped : r.port_scan === "partial" ? T.rPortPartial : "";
    const worst = ["critical", "high", "medium", "low", "info"].find((s) => r.findings.some((f) => f.severity === s));
    const level = worst === "info" || !worst ? (worst ? "low" : "none") : worst;
    const tone = { critical: "bad", high: "bad", medium: "warn", low: "", none: "ok" }[level];

    stage().replaceChildren(...[
      h("button", { type: "button", class: "link-back", onclick: () => { current = null; past(true); } }, "← ", T.rBack),
      h("div", { class: "panel recon-head" },
        h("div", {}, h("h2", { class: "mono-host" }, r.domain),
          h("p", { class: `verdict tone-${level}` }, T.rVerdict[level]),
          h("p", { class: "quiet" }, `${new Date(r.started_at).toLocaleString(SL.lang())} · ${SL.num ? SL.num(r.duration_s) : r.duration_s} s`),
          SL.reportButton({ recons: [r.id] })),
        h("dl", { class: "meta-grid recon-meta" },
          h("dt", {}, T.rHosts), h("dd", {}, h("b", { class: "mono" }, String(r.hosts.length)), ` · ${T.rLiveN(live.length)}`),
          h("dt", {}, T.rTech), h("dd", {}, h("b", { class: "mono" }, String(techCount))),
          h("dt", {}, T.rPorts), h("dd", {}, r.port_scan === "skipped" ? h("span", { class: "quiet" }, T.rPortsSkippedShort)
            : [h("b", { class: "mono" }, String(r.ports.length)), risky ? h("span", { class: "tone-bad" }, ` · ${risky} ${T.rDangerous}`) : null]),
          h("dt", {}, T.rFindings), h("dd", {}, h("b", { class: `mono tone-${tone || "plain"}` }, String(r.findings.length)),
            worst ? ` · ${T.rWorst(worst)}` : ""))),
      portNote && r.port_scan !== "skipped" ? h("p", { class: "scope-hint no recon-note" }, portNote) : null,
      r.errors.length ? h("p", { class: "scope-hint recon-note" }, `${T.rErrors} : ${r.errors.join(" · ")}`) : null,
      SL.reconMap ? SL.reconMap(r) : null,
      findingsBlock(r.findings),
      ...SL.reconSections.map((fn) => fn(r)).filter(Boolean),
      h("div", { class: "section" },
        h("div", { class: "section-head" }, h("h2", {}, T.rHosts), h("span", { class: "n" }, String(r.hosts.length))),
        h("div", { class: "panel" }, h("table", { class: "htable hosts" },
          h("thead", {}, h("tr", {}, h("th", {}, T.rHost), h("th", {}, T.rAddr), h("th", {}, T.rTech), h("th", {}, T.rServices))),
          h("tbody", {}, r.hosts.map((x) => {
            const techs = r.technologies[x.name] || [];
            const ports = portsBy[x.name] || [];
            return h("tr", { class: x.resolves ? "" : "dead" },
              h("td", { class: "site" }, x.name, x.cname ? h("small", { class: "cname" }, `→ ${x.cname}`) : null),
              h("td", { class: "addr" }, x.resolves ? (x.addresses.join(", ") || "CNAME") : T.rNoResolve),
              h("td", {}, techs.length ? h("div", { class: "chips" }, techs.map((tc) =>
                h("span", { class: "chip", title: tc.evidence }, tc.name, tc.version ? h("b", {}, " " + tc.version) : null))) : "—"),
              h("td", {}, ports.length ? h("div", { class: "chips" }, ports.map((p) =>
                h("span", { class: "chip port" + (p.dangerous ? " risky" : ""), title: [p.note, p.banner].filter(Boolean).join(" · ") },
                  String(p.port), h("small", {}, " " + p.service)))) : "—"));
          })))))].filter(Boolean));
  }

  async function past(force = false) {
    const items = await api("/api/recon").catch(() => []);
    if (busy || (!force && stage().querySelector(".recon-head"))) return;
    if (!items.length) return stage().replaceChildren();
    const T = t();
    stage().replaceChildren(h("div", { class: "section" },
      h("div", { class: "section-head" }, h("h2", {}, T.rPast), h("span", { class: "n" }, String(items.length))),
      h("div", { class: "panel" }, h("table", { class: "htable" }, h("tbody", {}, items.map((i) =>
        h("tr", {},
          h("td", { class: "site" }, i.domain),
          h("td", { class: "when" }, new Date(i.started_at).toLocaleString(SL.lang())),
          h("td", {}, T.rHostsN(i.hosts)),
          h("td", {}, T.rFindN(i.findings)),
          h("td", {}, h("div", { class: "row-actions" },
            h("button", { type: "button", class: "icon-btn", onclick: async () => render(await api(`/api/recon/${i.id}`)) }, T.rOpen))))))))));
  }

  $("#recon-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (busy) return;
    const input = $("#recon-domain"), err = $("#recon-error"), btn = $("#recon-btn");
    const domain = input.value.trim();
    if (!domain) { err.textContent = t().reconEmpty; err.hidden = false; input.setAttribute("aria-invalid", "true"); input.focus(); return; }
    err.hidden = true; input.removeAttribute("aria-invalid");
    busy = true; btn.disabled = true;
    try {
      const { job } = await api("/api/recon", { domain, project: $("#recon-project").value, ports: $("#recon-ports").checked });
      running(domain, { done: [] });
      for (;;) {
        await new Promise((res) => setTimeout(res, 400));
        const j = await api(`/api/job/${job}`);
        if (j.status === "running") { running(domain, j); continue; }
        if (j.status === "error") { fail(j.error); break; }
        render(await api(`/api/recon/${j.result}`));
        break;
      }
    } catch (e) {
      fail(e.message);
    } finally { busy = false; btn.disabled = false; }
  });
  const fail = (msg) => stage().replaceChildren(h("div", { class: "panel alert", role: "alert" }, icon("alert"),
    h("div", {}, h("strong", {}, t().failed), h("p", {}, msg), h("p", {}, t().retry))));

  // the audit has its own project picker, filled from the same list as the scan form
  function syncProjects() {
    const src = $("#project-select"), dst = $("#recon-project"), keep = dst.value;
    dst.replaceChildren(...[...src.options].map((o) => h("option", { value: o.value }, o.textContent)));
    dst.value = [...dst.options].some((o) => o.value === keep) ? keep : "";
  }

  SL.openRecon = async (id) => { SL.setView("recon"); render(await api(`/api/recon/${id}`)); };
  SL.onView.recon = () => { syncProjects(); if (!current) past(); };
  SL.onLang.push(() => { syncProjects(); if (current && !$("#view-recon").hidden) render(current); });
})();
