"use strict";
// Ready-to-paste fixes (step 6): server snippets on a scan result, DNS records on a domain audit.
(() => {
  const SL = window.SL;
  const { h } = SL;
  Object.assign(SL.UI.fr, { fxTitle: "Corrections prêtes à copier", fxLede: "Configuration à ajouter sur votre serveur pour corriger les problèmes ci-dessus. Le serveur détecté est sélectionné.",
    fxCopy: "Copier", fxCopied: "Copié", fxCsp: "Politique CSP proposée", fxCspLede: "Construite à partir des ressources que la page charge aujourd'hui. Testez-la d'abord avec l'en-tête Content-Security-Policy-Report-Only.",
    fxInline: "La page contient du code JavaScript ou CSS intégré : la politique l'autorise ('unsafe-inline'). Déplacez ce code dans des fichiers pour pouvoir retirer cette exception.",
    fxDetected: "détecté", dnsTitle: "Enregistrements DNS à publier", dnsLede: "Valeurs proposées pour corriger la messagerie. Remplacez les adresses de rapport par les vôtres.",
    dnsName: "Nom", dnsType: "Type", dnsValue: "Valeur" });
  Object.assign(SL.UI.en, { fxTitle: "Ready-to-paste fixes", fxLede: "Configuration to add to your server to fix the issues above. The detected server is selected.",
    fxCopy: "Copy", fxCopied: "Copied", fxCsp: "Suggested CSP", fxCspLede: "Built from the resources the page loads today. Try it first with the Content-Security-Policy-Report-Only header.",
    fxInline: "The page has inline JavaScript or CSS: the policy allows it ('unsafe-inline'). Move that code to files so the exception can be removed.",
    fxDetected: "detected", dnsTitle: "DNS records to publish", dnsLede: "Suggested values to fix email. Replace the report addresses with your own.",
    dnsName: "Name", dnsType: "Type", dnsValue: "Value" });

  // comment lines of the generated configuration, in French (the engine writes them in English)
  const COMMENTS_FR = {
    "# HTTP -> HTTPS, permanent": "# HTTP -> HTTPS, redirection permanente",
    "# inside the HTTPS server { } block": "# dans le bloc server { } HTTPS",
    "# cookies named by the scan only (nginx 1.19.3+, proxied applications)": "# seulement les cookies relevés par le scan (nginx 1.19.3+, applications derrière proxy)",
    "# .htaccess or <VirtualHost *:443> (needs mod_headers)": "# .htaccess ou <VirtualHost *:443> (nécessite mod_headers)",
    "# in the main server config (not .htaccess):": "# dans la configuration principale du serveur (pas dans .htaccess) :",
    "# Cloudflare Pages / Netlify: file _headers at the root of the published folder": "# Cloudflare Pages / Netlify : fichier _headers à la racine du dossier publié",
    "# Cloudflare dashboard > SSL/TLS > Edge Certificates > Always Use HTTPS: On": "# Tableau de bord Cloudflare > SSL/TLS > Edge Certificates > Always Use HTTPS : On",
    "# Other Cloudflare sites: Rules > Transform Rules > Modify Response Header": "# Autres sites Cloudflare : Rules > Transform Rules > Modify Response Header",
    "# Caddy redirects HTTP to HTTPS automatically": "# Caddy redirige automatiquement HTTP vers HTTPS",
    "<!-- needs the URL Rewrite module -->": "<!-- nécessite le module URL Rewrite -->",
  };
  const localise = (code) => SL.lang() !== "fr" ? code
    : Object.entries(COMMENTS_FR).reduce((acc, [en, fr]) => acc.split(en).join(fr), code);

  const LABELS = { nginx: "Nginx", apache: "Apache", iis: "IIS", cloudflare: "Cloudflare / Netlify", caddy: "Caddy" };

  function copyBtn(getText) {
    const T = SL.t();
    const b = h("button", { type: "button", class: "icon-btn copy" }, T.fxCopy);
    b.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(getText()); b.textContent = T.fxCopied; setTimeout(() => (b.textContent = SL.t().fxCopy), 1600); } catch { /* clipboard refused */ }
    });
    return b;
  }

  SL.resultSections = SL.resultSections || [];
  SL.resultSections.push((r) => {
    const fx = r.fixes;
    if (!fx || !fx.servers) return null;
    const T = SL.t();
    let active = fx.server || "nginx";
    const uid = `fx-${r.id || "x"}`;
    const code = h("pre", { class: "code wrap", role: "tabpanel", id: `${uid}-panel`, tabindex: "0" });
    const tabs = h("div", { class: "tabs", role: "tablist", "aria-label": T.fxTitle });
    const keys = Object.keys(fx.servers);
    const draw = (focus = false) => {
      code.textContent = localise(fx.servers[active]);
      code.setAttribute("aria-labelledby", `${uid}-${active}`);
      tabs.replaceChildren(...keys.map((k) => h("button", {
        type: "button", role: "tab", id: `${uid}-${k}`, "aria-controls": `${uid}-panel`,
        "aria-selected": String(k === active), tabindex: k === active ? "0" : "-1", class: "tab" + (k === active ? " on" : ""),
        onclick: () => { active = k; draw(true); },
        onkeydown: (ev) => {
          const i = keys.indexOf(active), next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: keys.length - 1 }[ev.key];
          if (next === undefined) return;
          ev.preventDefault(); active = keys[(next + keys.length) % keys.length]; draw(true);
        } }, LABELS[k], k === fx.server ? h("small", {}, " · " + T.fxDetected) : null)));
      if (focus) tabs.querySelector('[aria-selected="true"]').focus();
    };
    draw();
    const cspCode = h("pre", { class: "code wrap" }, fx.csp);
    return h("div", { class: "section" },
      h("div", { class: "section-head" }, h("h2", {}, T.fxTitle)),
      h("p", { class: "quiet fx-lede" }, T.fxLede),
      h("div", { class: "panel fx" }, h("div", { class: "fx-bar" }, tabs, copyBtn(() => localise(fx.servers[active]))), code),
      fx.headers.some((x) => x.name === "Content-Security-Policy") ? h("div", { class: "panel fx fx-csp" },
        h("div", { class: "fx-bar" }, h("strong", {}, T.fxCsp), copyBtn(() => fx.csp)),
        h("p", { class: "quiet" }, T.fxCspLede), cspCode,
        fx.notes.includes("inline") ? h("p", { class: "scope-hint no" }, T.fxInline) : null) : null);
  });

  // DNS records for the mail findings of a domain audit
  function dnsRecords(r) {
    const d = r.domain, m = r.mail, ids = new Set(r.findings.map((f) => f.id)), out = [];
    if (!m) return out;
    const noMail = !m.mx.length;
    if (ids.has("dns.spf.missing") || ids.has("dns.spf.pass_all") || ids.has("dns.spf.weak_all"))
      out.push([d, "TXT", noMail ? "v=spf1 -all" : "v=spf1 mx include:<votre-fournisseur> -all"]);
    if (ids.has("dns.dmarc.missing") || ids.has("dns.dmarc.monitor_only") || ids.has("mail.dmarc.no_reports") || ids.has("mail.dmarc.partial")) {
      // never weaken an existing policy: p=reject stays reject, quarantine stays at least quarantine
      const current = (m.dmarc && m.dmarc.policy) || "none";
      const policy = noMail ? "reject" : current === "reject" ? "reject" : "quarantine";
      const rua = m.dmarc && m.dmarc.rua ? m.dmarc.rua : `mailto:dmarc@${d}`;
      out.push([`_dmarc.${d}`, "TXT", `v=DMARC1; p=${policy}; rua=${rua}`]);
    }
    if (ids.has("mail.mta_sts.missing")) {
      out.push([`_mta-sts.${d}`, "TXT", `v=STSv1; id=${new Date().toISOString().slice(0, 10).replaceAll("-", "")}`]);
      out.push([`https://mta-sts.${d}/.well-known/mta-sts.txt`, "HTTPS",
        `version: STSv1\nmode: testing\n${m.mx.map((x) => "mx: " + x.replace(/^\d+\s+/, "").replace(/\.$/, "")).join("\n")}\nmax_age: 604800`]);
    }
    if (m.mx.length && !m.tls_rpt) out.push([`_smtp._tls.${d}`, "TXT", `v=TLSRPTv1; rua=mailto:tlsrpt@${d}`]);
    if (r.findings.some((f) => f.id === "dns.caa.missing")) out.push([d, "CAA", '0 issue "letsencrypt.org"']);
    return out;
  }
  SL.reconSections.push((r) => {
    const rows = dnsRecords(r);
    if (!rows.length) return null;
    const T = SL.t();
    return h("div", { class: "section" },
      h("div", { class: "section-head" }, h("h2", {}, T.dnsTitle), h("span", { class: "n" }, String(rows.length))),
      h("p", { class: "quiet fx-lede" }, T.dnsLede),
      h("div", { class: "panel" }, h("table", { class: "htable dns" },
        h("thead", {}, h("tr", {}, h("th", {}, T.dnsName), h("th", {}, T.dnsType), h("th", {}, T.dnsValue), h("th", {}, h("span", { class: "sr" }, T.fxCopy)))),
        h("tbody", {}, rows.map(([n, ty, v]) => h("tr", {},
          h("td", { class: "site" }, n), h("td", {}, ty), h("td", {}, h("pre", { class: "code inline" }, v)),
          h("td", {}, copyBtn(() => v))))))));
  });
})();
