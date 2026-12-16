"use strict";
// Email security and lookalike domains sections of the domain audit (step 4).
(() => {
  const SL = window.SL;
  const { h, icon } = SL;
  Object.assign(SL.UI.fr, { mTitle: "Sécurité des e-mails", mControls: (a, b) => `${a} contrôle${a > 1 ? "s" : ""} sur ${b}`,
    mControlsLabel: "contrôles en place", mState: { ok: "en place", warn: "à renforcer", bad: "absent", na: "sans objet" }, mMx: "Serveurs de messagerie", mNoMx: "aucun : le domaine ne reçoit pas d'e-mails", mMissing: "absent",
    mLookups: (n) => `${n} requête${n > 1 ? "s" : ""} DNS sur 10`, mPolicy: "politique", mSelectors: "sélecteurs trouvés",
    mNotFound: "non trouvé sur les sélecteurs courants", mMode: "mode", mOptional: "facultatif",
    mPlatform: (p) => `Domaine hébergé par ${p} : la messagerie et les domaines imitateurs relèvent du domaine de la plateforme.`,
    lTitle: "Domaines imitateurs", lDomain: "Domaine", lKind: "Type de faute", lAddr: "Adresse", lMail: "Messagerie",
    lNone: "Aucune variante courante de ce domaine n'est enregistrée.", lYes: "oui", lNo: "non",
    lKinds: { omission: "lettre oubliée", repetition: "lettre doublée", transposition: "lettres inversées", keyboard: "touche voisine",
      homoglyph: "caractère ressemblant", hyphenation: "tiret ajouté", "other TLD": "autre extension", "added word": "mot ajouté" } });
  Object.assign(SL.UI.en, { mTitle: "Email security", mControls: (a, b) => `${a} of ${b} controls`,
    mControlsLabel: "controls in place", mState: { ok: "in place", warn: "to strengthen", bad: "missing", na: "not applicable" }, mMx: "Mail servers", mNoMx: "none: the domain receives no email", mMissing: "missing",
    mLookups: (n) => `${n} of 10 DNS lookups`, mPolicy: "policy", mSelectors: "selectors found",
    mNotFound: "not found on common selectors", mMode: "mode", mOptional: "optional",
    mPlatform: (p) => `Domain hosted by ${p}: email and lookalike domains belong to the platform's domain.`,
    lTitle: "Lookalike domains", lDomain: "Domain", lKind: "Typo kind", lAddr: "Address", lMail: "Mail",
    lNone: "No common variant of this domain is registered.", lYes: "yes", lNo: "no",
    lKinds: { omission: "missing letter", repetition: "doubled letter", transposition: "swapped letters", keyboard: "next key",
      homoglyph: "look-alike character", hyphenation: "added hyphen", "other TLD": "other extension", "added word": "added word" } });

  function row(label, state, value, detail) {
    return h("div", { class: `mrow ${state}` },
      h("span", { class: "mstate", title: SL.t().mState[state] }, state === "ok" ? icon("check") : h("i"),
        h("span", { class: "sr" }, SL.t().mState[state])),
      h("span", { class: "mlabel" }, label),
      h("span", { class: "mval" }, value, detail ? h("small", {}, detail) : null));
  }

  SL.reconSections.push((r) => {
    const T = SL.t();
    if (r.platform && !r.mail) return h("p", { class: "scope-hint recon-note" }, T.mPlatform(r.platform));
    const m = r.mail;
    if (!m) return null;
    const pol = m.dmarc.policy;
    return h("div", { class: "section" },
      h("div", { class: "section-head" }, h("h2", {}, T.mTitle), h("span", { class: "n", title: T.mControls(m.score.passed, m.score.total) }, `${m.score.passed}/${m.score.total}`),
        h("span", { class: "quiet" }, T.mControlsLabel)),
      h("div", { class: "panel mail" },
        row(T.mMx, m.mx.length ? "ok" : "na", m.mx.length ? m.mx.map((x) => x.replace(/\.$/, "")).join(", ") : T.mNoMx),
        row("SPF", !m.spf.record ? "bad" : m.spf.lookups > 10 ? "warn" : "ok", m.spf.record || T.mMissing,
          m.spf.record ? T.mLookups(m.spf.lookups) : null),
        row("DMARC", !m.dmarc.record ? "bad" : pol === "reject" ? "ok" : pol === "quarantine" ? "ok" : "warn",
          m.dmarc.record || T.mMissing, m.dmarc.record ? `${T.mPolicy} p=${pol}` : null),
        row("DKIM", m.dkim.length ? "ok" : m.mx.length ? "warn" : "na", m.dkim.length ? m.dkim.join(", ") : T.mNotFound,
          m.dkim.length ? T.mSelectors : null),
        row("MTA-STS", m.mta_sts.record && m.mta_sts.mode === "enforce" ? "ok" : m.mta_sts.record ? "warn" : m.mx.length ? "warn" : "na",
          m.mta_sts.record || T.mMissing, m.mta_sts.mode ? `${T.mMode} ${m.mta_sts.mode}` : null),
        row("TLS-RPT", m.tls_rpt ? "ok" : "na", m.tls_rpt || T.mMissing),
        row("BIMI", m.bimi ? "ok" : "na", m.bimi || T.mMissing, T.mOptional)));
  });

  SL.reconSections.push((r) => {
    if (!r.lookalikes) return null;
    const T = SL.t();
    const rows = [...r.lookalikes].sort((a, b) => b.mx.length - a.mx.length);
    return h("div", { class: "section" },
      h("div", { class: "section-head" }, h("h2", {}, T.lTitle), h("span", { class: "n" }, String(rows.length))),
      rows.length ? h("div", { class: "panel" }, h("table", { class: "htable" },
        h("thead", {}, h("tr", {}, h("th", {}, T.lDomain), h("th", {}, T.lKind), h("th", {}, T.lAddr), h("th", {}, T.lMail))),
        h("tbody", {}, rows.map((x) => h("tr", {},
          h("td", { class: "site" }, x.domain),
          h("td", {}, T.lKinds[x.kind] || x.kind),
          h("td", { class: "addr" }, x.addresses.join(", ") || "—"),
          h("td", {}, x.mx.length ? h("span", { class: "sev-tag sev-medium", title: x.mx.join(", ") }, T.lYes) : h("span", { class: "quiet" }, T.lNo)))))))
        : h("div", { class: "panel empty" }, h("p", {}, T.lNone)));
  });
})();
