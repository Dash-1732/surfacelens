"use strict";
// Client projects view. Loaded after app.js, which exposes window.SL helpers.
(() => {
  const SL = window.SL;
  const { h, $, $$, api, icon } = SL;

  Object.assign(SL.UI.fr, {
    navProjects: "Projets", projectLabel: "Projet", noProject: "Sans projet",
    projectsTitle: "Projets clients",
    projectsLede: "Regroupez les sites de chaque client et déclarez les domaines que vous êtes autorisé à tester activement.",
    newProject: "Nouveau projet", editProject: "Modifier le projet", save: "Enregistrer", cancel: "Annuler",
    pName: "Nom du projet", pClient: "Client", pSites: "Sites à analyser", pSitesHelp: "Une adresse par ligne.",
    pScope: "Périmètre autorisé pour les tests actifs", pScopeHelp: "Un domaine par ligne : exemple.com pour le domaine exact, *.exemple.com pour tous ses sous-domaines.",
    pAuthRef: "Référence de l'autorisation", pAuthRefPh: "Contrat signé le 16/12/2026 par M. Dupont",
    pAuthConfirm: "Je confirme disposer d'une autorisation écrite du propriétaire pour tester activement ces domaines.",
    pNameMissing: "Donnez un nom au projet.", pDelete: "Supprimer le projet", pDeleteConfirm: "Confirmer la suppression",
    pNotes: "Notes", projectsEmpty: "Aucun projet. Créez un projet par client pour suivre ses sites et son périmètre autorisé.",
    authorized: "Autorisé", notAuthorized: "Passif uniquement", sitesN: (n) => `${n} site${n > 1 ? "s" : ""}`,
    scanAll: "Tout scanner", scanSite: "Scanner", lastScan: "Dernier scan", never: "jamais", back: "Tous les projets",
    scopeOk: (p) => `Domaine autorisé (projet « ${p} ») : les contrôles actifs sont possibles.`,
    scopeNo: "Ce domaine n'est dans aucun périmètre autorisé : seuls les contrôles passifs sont possibles.",
    scopeRefused: "Contrôles actifs refusés : ce domaine n'est dans aucun périmètre autorisé. Ajoutez-le au périmètre d'un projet, avec la référence de votre autorisation.",
    openProjects: "Ouvrir les projets", queue: (i, n) => `Site ${i} sur ${n}`,
    authNeedsScope: "Pour activer l'autorisation, indiquez au moins un domaine dans le périmètre.",
  });
  Object.assign(SL.UI.en, {
    navProjects: "Projects", projectLabel: "Project", noProject: "No project",
    projectsTitle: "Client projects",
    projectsLede: "Group each client's sites and declare the domains you are authorised to test actively.",
    newProject: "New project", editProject: "Edit project", save: "Save", cancel: "Cancel",
    pName: "Project name", pClient: "Client", pSites: "Sites to scan", pSitesHelp: "One address per line.",
    pScope: "Authorised scope for active tests", pScopeHelp: "One domain per line: example.com for the exact domain, *.example.com for all its subdomains.",
    pAuthRef: "Authorisation reference", pAuthRefPh: "Contract signed on 16/12/2026 by Mr Smith",
    pAuthConfirm: "I confirm I hold written permission from the owner to actively test these domains.",
    pNameMissing: "Give the project a name.", pDelete: "Delete project", pDeleteConfirm: "Confirm deletion",
    pNotes: "Notes", projectsEmpty: "No projects yet. Create one per client to track its sites and authorised scope.",
    authorized: "Authorised", notAuthorized: "Passive only", sitesN: (n) => `${n} site${n > 1 ? "s" : ""}`,
    scanAll: "Scan all", scanSite: "Scan", lastScan: "Last scan", never: "never", back: "All projects",
    scopeOk: (p) => `Authorised domain (project “${p}”): active checks are allowed.`,
    scopeNo: "This domain is in no authorised scope: only passive checks are possible.",
    scopeRefused: "Active checks refused: this domain is in no authorised scope. Add it to a project's scope with your authorisation reference.",
    openProjects: "Open projects", queue: (i, n) => `Site ${i} of ${n}`,
    authNeedsScope: "To enable authorisation, list at least one domain in the scope.",
  });
  const t = () => SL.t();

  let projects = [];
  let openId = null;

  async function load() {
    projects = await api("/api/projects").catch(() => []);
    const c = $("#projects-count");
    c.hidden = !projects.length;
    c.textContent = projects.length;
    fillSelect();
    return projects;
  }

  function fillSelect() {
    const sel = $("#project-select"), keep = sel.value;
    sel.replaceChildren(h("option", { value: "" }, t().noProject),
      ...projects.map((p) => h("option", { value: p.id }, p.client ? `${p.name} · ${p.client}` : p.name)));
    sel.value = projects.some((p) => p.id === keep) ? keep : "";
  }

  const hostOf = (u) => { try { return new URL(u.includes("://") ? u : "https://" + u).hostname; } catch { return u; } };

  function lastScanFor(site, pid, history) {
    const host = hostOf(site);
    return history.find((i) => hostOf(i.target) === host && (!pid || i.project === pid));
  }

  async function render() {
    $("#new-project").hidden = false;
    await load();
    const box = $("#projects");
    if (openId && projects.some((p) => p.id === openId)) return renderDetail(projects.find((p) => p.id === openId), box);
    openId = null;
    if (!projects.length) return box.replaceChildren(h("div", { class: "panel empty" }, h("p", {}, t().projectsEmpty)));
    const T = t();
    box.replaceChildren(h("div", { class: "project-list" }, projects.map((p) =>
      h("button", { type: "button", class: "panel project-row", onclick: () => { openId = p.id; render(); } },
        h("span", { class: "p-main" }, h("strong", {}, p.name), p.client ? h("span", { class: "p-client" }, p.client) : null),
        h("span", { class: "p-sites" }, T.sitesN(p.sites.length)),
        authBadge(p),
        icon("chev")))));
  }

  function authBadge(p) {
    const T = t();
    return p.authorized
      ? h("span", { class: "auth ok", title: p.scope.join(", ") }, icon("shield"), `${T.authorized} · ${p.scope.length}`)
      : h("span", { class: "auth no" }, T.notAuthorized);
  }

  async function renderDetail(p, box) {
    const T = t();
    const history = await api("/api/history").catch(() => []);
    box.replaceChildren(
      h("button", { type: "button", class: "link-back", onclick: () => { openId = null; render(); } }, "← ", T.back),
      h("div", { class: "panel project-head" },
        h("div", {}, h("h2", {}, p.name), p.client ? h("p", { class: "p-client" }, p.client) : null,
          p.notes ? h("p", { class: "p-notes" }, p.notes) : null),
        h("div", { class: "project-head-side" }, authBadge(p),
          SL.reportButton({ project: p, history }),
          h("button", { type: "button", class: "btn", onclick: () => editor(p) }, T.editProject))),
      p.authorized ? h("div", { class: "scope-box" },
        h("span", { class: "scope-label" }, T.pScope), h("div", { class: "scope-chips" }, p.scope.map((s) => h("code", {}, s))),
        p.authorization ? h("p", { class: "p-notes" }, p.authorization) : null) : null,
      h("div", { class: "section" },
        h("div", { class: "section-head" }, h("h2", {}, T.pSites), h("span", { class: "n" }, String(p.sites.length)),
          p.sites.length ? h("button", { type: "button", class: "btn btn-push", onclick: () => scanQueue(p, p.sites) }, T.scanAll) : null),
        p.sites.length ? h("div", { class: "panel" }, h("table", { class: "htable" },
          h("thead", {}, h("tr", {}, h("th", {}, T.target), h("th", {}, T.lastScan), h("th", {}, T.grade), h("th", {}, h("span", { class: "sr" }, "Actions")))),
          h("tbody", {}, p.sites.map((s) => {
            const last = lastScanFor(s, p.id, history);
            return h("tr", {},
              h("td", { class: "site" }, s),
              h("td", { class: "when" }, last ? new Date(last.started_at).toLocaleString(SL.lang()) : T.never),
              h("td", {}, last ? h("button", { type: "button", class: `mini-grade g-${last.grade}`, title: `${last.score}/100`,
                onclick: () => SL.openResult(last.id) }, last.grade) : "—"),
              h("td", {}, h("div", { class: "row-actions" },
                h("button", { type: "button", class: "icon-btn", onclick: () => scanQueue(p, [s]) }, T.scanSite))));
          })))) : h("div", { class: "panel empty" }, h("p", {}, T.pSitesHelp))));
  }

  function scanQueue(p, sites) {
    SL.queueScans(sites.map((s) => ({ target: s, project: p.id, active: p.authorized && SL.inScope(hostOf(s), p.scope) })));
  }

  function delBtn(p) {
    const T = t();
    const b = h("button", { type: "button", class: "icon-btn push-end" }, T.pDelete);
    b.addEventListener("click", async () => {
      if (!b.dataset.armed) {
        b.dataset.armed = "1"; b.textContent = T.pDeleteConfirm;
        setTimeout(() => { if (b.isConnected) { delete b.dataset.armed; b.textContent = T.pDelete; } }, 4000);
        return;
      }
      await api("/api/projects/delete", { id: p.id });
      openId = null; render();
    });
    return b;
  }

  function editor(p = null) {
    const T = t();
    const err = h("p", { class: "form-error", role: "alert", hidden: true });
    const nameErr = h("p", { class: "form-error", id: "pname-err", role: "alert", hidden: true }, T.pNameMissing);
    const f = (name, label, el, help) => h("label", { class: "pfield" }, h("span", { class: "plabel" }, label), el,
      help ? h("span", { class: "phelp" }, help) : null);
    const name = h("input", { type: "text", required: true, value: p?.name || "", maxlength: "120" });
    const client = h("input", { type: "text", value: p?.client || "", maxlength: "120" });
    const sites = h("textarea", { rows: "4", spellcheck: "false", class: "mono" }); sites.value = (p?.sites || []).join("\n");
    const scope = h("textarea", { rows: "3", spellcheck: "false", class: "mono" }); scope.value = (p?.scope || []).join("\n");
    const ref = h("input", { type: "text", value: p?.authorization || "", placeholder: T.pAuthRefPh, maxlength: "300" });
    const ok = h("input", { type: "checkbox" }); ok.checked = !!p?.authorized;
    const notes = h("textarea", { rows: "2" }); notes.value = p?.notes || "";
    const lines = (ta) => ta.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    const form = h("form", { class: "panel project-form", novalidate: true },
      h("h2", {}, p ? T.editProject : T.newProject),
      h("div", { class: "pgrid" }, h("div", {}, f("name", T.pName, name), nameErr), f("client", T.pClient, client)),
      f("sites", T.pSites, sites, T.pSitesHelp),
      f("scope", T.pScope, scope, T.pScopeHelp),
      f("ref", T.pAuthRef, ref),
      h("label", { class: "opt" }, ok, h("span", {}, T.pAuthConfirm)),
      f("notes", T.pNotes, notes),
      err,
      h("div", { class: "form-actions" },
        h("button", { type: "submit", class: "btn-primary" }, h("span", {}, T.save)),
        h("button", { type: "button", class: "btn", onclick: () => render() }, T.cancel),
        p ? delBtn(p) : null));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (!name.value.trim()) {
        nameErr.hidden = false; name.setAttribute("aria-invalid", "true"); name.setAttribute("aria-describedby", "pname-err"); name.focus(); return;
      }
      nameErr.hidden = true; name.removeAttribute("aria-invalid");
      if (ok.checked && !lines(scope).length) { err.textContent = T.authNeedsScope; err.hidden = false; scope.focus(); return; }
      try {
        const saved = await api("/api/projects/save", { id: p?.id, name: name.value, client: client.value, sites: lines(sites),
          scope: lines(scope), authorization: ref.value, authorized: ok.checked, notes: notes.value });
        openId = saved.id;
        render();
      } catch (e) { err.textContent = e.message; err.hidden = false; }
    });
    $("#projects").replaceChildren(form);
    $("#new-project").hidden = true; // one primary action at a time
    name.focus();
  }

  // scope hint under the scan form
  let hintTimer = null;
  async function updateHint() {
    const hint = $("#scope-hint"), target = $("#target").value.trim();
    if (!target) { hint.textContent = ""; hint.className = "scope-hint"; return; }
    const r = await api(`/api/scope-check?target=${encodeURIComponent(target)}`).catch(() => null);
    if (!r || !r.host) return;
    hint.className = "scope-hint " + (r.authorized ? "ok" : "no");
    hint.textContent = r.authorized ? t().scopeOk(r.project) : t().scopeNo;
    $("#active").disabled = !r.authorized;
    if (!r.authorized) $("#active").checked = false;
  }
  $("#target").addEventListener("input", () => { clearTimeout(hintTimer); hintTimer = setTimeout(updateHint, 300); });
  $("#new-project").addEventListener("click", () => editor());

  SL.onView.projects = render;
  SL.onLang.push(() => { fillSelect(); if (!$("#view-projects").hidden) render(); updateHint(); });
  load();
})();
