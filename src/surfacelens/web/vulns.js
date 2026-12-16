"use strict";
// Known vulnerabilities section of the domain audit (step 3).
(() => {
  const SL = window.SL;
  const { h } = SL;
  Object.assign(SL.UI.fr, { vTitle: "Vulnérabilités connues", vTech: "Composant", vId: "Référence", vFixed: "Corrigé en",
    vHost: "Hôte", vSev: "Gravité", vNone: "Aucune version vulnérable connue parmi les composants détectés." });
  Object.assign(SL.UI.en, { vTitle: "Known vulnerabilities", vTech: "Component", vId: "Reference", vFixed: "Fixed in",
    vHost: "Host", vSev: "Severity", vNone: "No known vulnerable version among the detected components." });

  SL.trRecon.push((f) => {
    const m = f.title.match(/^(.+) (\S+) has (\d+) known vulnerabilit(?:y|ies) on (.+)$/);
    if (!f.id.startsWith("recon.vuln.") || !m) return null;
    const n = Number(m[3]), up = f.remediation.match(/to (\S+) or later/);
    return { title: `${m[1]} ${m[2]} : ${n} vulnérabilité${n > 1 ? "s" : ""} connue${n > 1 ? "s" : ""} sur ${m[4]}`,
      remediation: up ? `Mettez ${m[1]} à jour vers la version ${up[1]} ou plus récente.` : `Passez ${m[1]} à une version encore maintenue.` };
  });

  const summary = (v) => {
    const m = SL.lang() === "fr" && v.id.startsWith("php-eol-") && v.summary.match(/since (\S+):/);
    return m ? `PHP ${v.id.slice(8)} n'est plus maintenu depuis le ${new Date(m[1]).toLocaleDateString("fr")} : ses failles ne sont plus corrigées.` : v.summary;
  };
  const SEV = { critical: 4, high: 3, medium: 2, low: 1 };
  SL.reconSections.push((r) => {
    if (!r.vulns) return null;
    const T = SL.t();
    const seen = new Set(), rows = r.vulns
      .filter((v) => !seen.has(v.id + v.technology) && seen.add(v.id + v.technology))
      .sort((a, b) => SEV[b.severity] - SEV[a.severity]);
    return h("div", { class: "section" },
      h("div", { class: "section-head" }, h("h2", {}, T.vTitle), h("span", { class: "n" }, String(rows.length))),
      rows.length ? h("div", { class: "panel" }, h("table", { class: "htable vulns" },
        h("thead", {}, h("tr", {}, h("th", {}, T.vTech), h("th", {}, T.vId), h("th", {}, h("span", { class: "sr" }, T.vSev)), h("th", {}, T.vFixed))),
        h("tbody", {}, rows.map((v) => h("tr", {},
          h("td", {}, h("strong", {}, v.technology), h("span", { class: "ver" }, " " + v.version)),
          h("td", {}, h("a", { href: v.url, target: "_blank", rel: "noopener noreferrer", class: "vid" }, v.cve || v.id),
            h("small", { class: "vsum" }, summary(v))),
          h("td", {}, h("span", { class: `sev-tag sev-${v.severity}` }, T.sev[v.severity])),
          h("td", { class: "ver" }, v.fixed || "—"))))))
        : h("div", { class: "panel empty" }, h("p", {}, T.vNone)));
  });
})();
