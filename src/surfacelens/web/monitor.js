"use strict";
// Monitoring view (step 7) and "changes since the previous scan" on a scan result.
(() => {
  const SL = window.SL;
  const { h, $, api, icon } = SL;
  Object.assign(SL.UI.fr, {
    navMonitor: "Surveillance", monTitle: "Surveillance", monNew: "Surveiller un site",
    monLede: "Relance vos scans et audits à intervalle régulier, compare chaque résultat au précédent et vous alerte quand la situation se dégrade.",
    monEmpty: "Aucune surveillance. Ajoutez un site : SurfaceLens le réanalyse tout seul et vous prévient s'il se dégrade.",
    monTarget: "Site ou domaine", monKind: "Type d'analyse", monScan: "Scan du site", monRecon: "Audit du domaine",
    monEvery: "Fréquence", monFreq: { 1: "Toutes les heures", 6: "Toutes les 6 heures", 12: "Toutes les 12 heures", 24: "Tous les jours", 168: "Toutes les semaines" },
    monActive: "Contrôles actifs (seulement dans le périmètre autorisé)", monSave: "Enregistrer", monCancel: "Annuler",
    monLast: "Dernière analyse", monNever: "pas encore", monRunNow: "Lancer", monDel: "Supprimer", monConfirm: "Confirmer ?",
    monEdit: "Modifier", monPaused: "En pause", monEnabled: "Surveillance active (décochez pour la mettre en pause)", monSaved: "Réglages enregistrés.",
    monCount: { new: (n) => `${n} nouveau${n > 1 ? "x" : ""} problème${n > 1 ? "s" : ""}`, fixed: (n) => `${n} problème${n > 1 ? "s" : ""} corrigé${n > 1 ? "s" : ""}`,
      hosts: (n) => `+${n} hôte${n > 1 ? "s" : ""}`, ports: (n) => `+${n} port${n > 1 ? "s" : ""} ouvert${n > 1 ? "s" : ""}`,
      lookalikes: (n) => `+${n} domaine${n > 1 ? "s" : ""} imitateur${n > 1 ? "s" : ""}` }, monResume: "Reprendre", monPause: "Mettre en pause", monNoChange: "aucun changement",
    monEvents: "Changements détectés", monNoEvents: "Aucun changement pour l'instant. Le premier résultat sert de référence.",
    monOpen: "Voir le résultat", monAlertTag: "Alerte",
    monAlerts: "Alertes", monWin: "Notification Windows", monTg: "Telegram", monTgToken: "Jeton du bot",
    monTgTokenSet: "enregistré (laisser vide pour le garder)", monTgChat: "Identifiant de la conversation",
    monTgHelp: "Créez un bot avec @BotFather, envoyez-lui un message, puis indiquez son jeton et votre identifiant de conversation (donné par @userinfobot).",
    monTest: "Envoyer un test", monTestOk: (s) => s.length ? `Envoyé : ${s.join(", ")}` : "Rien n'a été envoyé : vérifiez les réglages.",
    monBg: "Analyse en arrière-plan", monBgOn: "Active : Windows lance les surveillances toutes les heures, même application fermée.",
    monBgOff: "Inactive : les surveillances ne tournent que lorsque l'application est ouverte.",
    monBgEnable: "Activer", monBgDisable: "Désactiver", monErr: "Erreur",
    cmpTitle: "Changements depuis le scan précédent", cmpSince: (d) => `Comparé au scan du ${d}`, cmpNew: "Nouveaux problèmes",
    cmpFixed: "Problèmes corrigés", cmpNone: "Aucun changement depuis le scan précédent.", cmpGrade: "Note", cmpFixedTag: "corrigé",
  });
  Object.assign(SL.UI.en, {
    navMonitor: "Monitoring", monTitle: "Monitoring", monNew: "Monitor a site",
    monLede: "Re-runs your scans and audits on a schedule, compares each result with the previous one and alerts you when things get worse.",
    monEmpty: "Nothing monitored yet. Add a site: SurfaceLens re-scans it on its own and tells you if it gets worse.",
    monTarget: "Site or domain", monKind: "Analysis", monScan: "Site scan", monRecon: "Domain audit",
    monEvery: "Frequency", monFreq: { 1: "Every hour", 6: "Every 6 hours", 12: "Every 12 hours", 24: "Daily", 168: "Weekly" },
    monActive: "Active checks (only inside the authorised scope)", monSave: "Save", monCancel: "Cancel",
    monLast: "Last run", monNever: "not yet", monRunNow: "Run", monDel: "Delete", monConfirm: "Confirm?",
    monEdit: "Edit", monPaused: "Paused", monEnabled: "Monitoring on (untick to pause it)", monSaved: "Settings saved.",
    monCount: { new: (n) => `${n} new issue${n > 1 ? "s" : ""}`, fixed: (n) => `${n} issue${n > 1 ? "s" : ""} fixed`,
      hosts: (n) => `+${n} host${n > 1 ? "s" : ""}`, ports: (n) => `+${n} open port${n > 1 ? "s" : ""}`,
      lookalikes: (n) => `+${n} lookalike domain${n > 1 ? "s" : ""}` }, monResume: "Resume", monPause: "Pause", monNoChange: "no change",
    monEvents: "Detected changes", monNoEvents: "No change yet. The first result is the baseline.",
    monOpen: "Open result", monAlertTag: "Alert",
    monAlerts: "Alerts", monWin: "Windows notification", monTg: "Telegram", monTgToken: "Bot token",
    monTgTokenSet: "saved (leave empty to keep it)", monTgChat: "Chat ID",
    monTgHelp: "Create a bot with @BotFather, send it a message, then enter its token and your chat ID (from @userinfobot).",
    monTest: "Send a test", monTestOk: (s) => s.length ? `Sent: ${s.join(", ")}` : "Nothing was sent: check the settings.",
    monBg: "Background runs", monBgOn: "On: Windows runs the monitors every hour, even with the app closed.",
    monBgOff: "Off: monitors only run while the app is open.",
    monBgEnable: "Turn on", monBgDisable: "Turn off", monErr: "Error",
    cmpTitle: "Changes since the previous scan", cmpSince: (d) => `Compared with the scan of ${d}`, cmpNew: "New issues",
    cmpFixed: "Fixed issues", cmpNone: "No change since the previous scan.", cmpGrade: "Grade", cmpFixedTag: "fixed",
  });
  const t = () => SL.t();
  const when = (s) => new Date(s).toLocaleString(SL.lang());
  let data = null, editing = null, timer = null;

  async function load() {
    data = await api("/api/monitors").catch(() => null);
    const c = $("#monitor-count");
    if (data) { c.hidden = !data.monitors.length; c.textContent = data.monitors.length; }
    return data;
  }

  const save = async (m, patch) => { await api("/api/monitors/save", { ...m, ...patch }); render(); };

  function editor(m) {
    const T = t();
    const target = h("input", { type: "text", spellcheck: "false", value: m?.target || "", placeholder: "exemple.com" });
    const kind = h("select", {}, h("option", { value: "scan" }, T.monScan), h("option", { value: "recon" }, T.monRecon));
    kind.value = m?.kind || "scan";
    const every = h("select", {}, Object.entries(T.monFreq).map(([v, l]) => h("option", { value: v }, l)));
    every.value = String(m?.every_hours || 24);
    const active = h("input", { type: "checkbox" }); active.checked = !!m?.active;
    const enabled = h("input", { type: "checkbox" }); enabled.checked = m ? m.enabled : true;
    const project = h("select", {}, h("option", { value: "" }, T.noProject),
      ...[...$("#project-select").options].slice(1).map((o) => h("option", { value: o.value }, o.textContent)));
    project.value = m?.project || "";
    const err = h("p", { class: "form-error", role: "alert", hidden: true });
    const f = (label, el) => h("label", { class: "pfield" }, h("span", { class: "plabel" }, label), el);
    const form = h("form", { class: "panel project-form", novalidate: true },
      h("h2", {}, m ? m.target : T.monNew),
      f(T.monTarget, target),
      h("div", { class: "pgrid" }, f(T.monKind, kind), f(T.monEvery, every)),
      f(T.projectLabel, project),
      h("label", { class: "opt" }, active, h("span", {}, T.monActive)),
      h("label", { class: "opt" }, enabled, h("span", {}, T.monEnabled)),
      err,
      h("div", { class: "form-actions" }, h("button", { type: "submit", class: "btn-primary" }, h("span", {}, T.monSave)),
        h("button", { type: "button", class: "btn", onclick: () => { editing = null; render(); } }, T.monCancel),
        m ? delBtn(m) : null));
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (!target.value.trim()) { err.textContent = T.emptyTarget; err.hidden = false; target.setAttribute("aria-invalid", "true"); target.focus(); return; }
      try {
        await api("/api/monitors/save", { id: m?.id, target: target.value, kind: kind.value, every_hours: Number(every.value),
          project: project.value, active: active.checked, enabled: enabled.checked });
        editing = null; render();
      } catch (e) { err.textContent = e.message; err.hidden = false; }
    });
    return form;
  }

  function delBtn(m) {
    const T = t();
    const del = h("button", { type: "button", class: "icon-btn push-end" }, T.monDel);
    del.addEventListener("click", async () => {
      if (del.dataset.armed) { await api("/api/monitors/delete", { id: m.id }); editing = null; render(); return; }
      del.dataset.armed = "1"; del.textContent = T.monConfirm;
      setTimeout(() => { if (del.isConnected) { delete del.dataset.armed; del.textContent = T.monDel; } }, 4000);
    });
    return del;
  }

  // the server stores counts, the page words them in the current language
  function changeText(st) {
    const T = t();
    if (!st) return "";
    const parts = [];
    if (st.grade && st.grade[0] !== st.grade[1]) parts.push(`${T.cmpGrade} ${st.grade[0]} → ${st.grade[1]}`);
    for (const k of ["new", "fixed", "hosts", "ports", "lookalikes"]) if (st[k]) parts.push(T.monCount[k](st[k]));
    return parts.join(", ") || T.monNoChange;
  }

  function monitorRow(m) {
    const T = t();
    const lc = m.last_change || {};
    const text = lc.stats ? changeText(lc.stats) : "";
    const state = lc.error ? h("span", { class: "mon-state bad", title: lc.error }, T.monErr)
      : lc.alert ? h("span", { class: "mon-state bad" }, text)
        : lc.changed ? h("span", { class: "mon-state warn" }, text)
          : m.last_run ? h("span", { class: "mon-state ok" }, T.monNoChange) : null;
    return h("tr", { class: m.enabled ? "" : "paused" },
      h("td", { class: "site" }, m.target,
        h("small", { class: "subline" }, [m.kind === "recon" ? T.monRecon : T.monScan, T.monFreq[m.every_hours], m.enabled ? null : T.monPaused].filter(Boolean).join(" · "))),
      h("td", { class: "when" }, m.last_run ? when(m.last_run) : T.monNever, state ? h("div", {}, state) : null),
      h("td", {}, h("div", { class: "row-actions" },
        h("button", { type: "button", class: "icon-btn", onclick: async () => { await api("/api/monitors/run", { id: m.id }); poll(); } }, T.monRunNow),
        h("button", { type: "button", class: "icon-btn", onclick: () => { editing = m; render(); } }, T.monEdit))));
  }

  // a finding in a change list: its severity badge, then its title; fixed ones carry a "fixed" tag instead
  function evItem(f, fixed = false) {
    const T = t();
    return h("li", { class: fixed ? "fixed" : "" },
      fixed ? h("span", { class: "fixed-tag" }, T.cmpFixedTag) : h("span", { class: `sev-tag sev-${f.severity}` }, T.sev[f.severity]),
      h("span", {}, SL.trFinding(f).title));
  }

  function eventRow(e) {
    const T = t(), d = e.diff;
    const open = () => (e.kind === "recon" ? SL.openRecon(e.result) : (SL.setView("scan"), SL.openResult(e.result)));
    return h("li", { class: "mon-event" + (e.alert ? " alert" : "") },
      h("div", { class: "ev-head" },
        e.alert ? h("span", { class: "sev-tag sev-critical" }, T.monAlertTag) : null,
        h("strong", {}, e.target), h("span", { class: "quiet" }, when(e.at)),
        h("button", { type: "button", class: "icon-btn btn-push", onclick: open }, T.monOpen)),
      h("ul", { class: "ev-list" },
        d.kind === "scan" && d.grade[0] !== d.grade[1] ? h("li", {}, `${T.cmpGrade} ${d.grade[0]} → ${d.grade[1]}`) : null,
        ...d.new.slice(0, 5).map((f) => evItem(f)),
        ...d.fixed.slice(0, 5).map((f) => evItem(f, true)),
        ...(d.kind === "recon" ? ["hosts", "ports", "lookalikes"].flatMap((k) => d[k].new.slice(0, 4).map((x) => h("li", {}, h("span", { class: "ev-kind" }, T.monCount[k](1).replace(/^\+?1 /, "")), h("span", { class: "mono" }, x)))) : [])));
  }

  function settingsPanel() {
    const T = t(), s = data.settings;
    const win = h("input", { type: "checkbox" }); win.checked = s.windows;
    const token = h("input", { type: "password", autocomplete: "off", placeholder: s.has_token ? T.monTgTokenSet : "123456:ABC..." });
    const chat = h("input", { type: "text", value: s.telegram_chat, placeholder: "123456789" });
    const msg = h("p", { class: "scope-hint", "aria-live": "polite" });
    const persist = () => api("/api/settings/save", { windows: win.checked, telegram_token: token.value, telegram_chat: chat.value, lang: SL.lang() });
    win.addEventListener("change", persist);
    const bg = h("div", { class: "bg-task" },
      h("div", {}, h("strong", {}, T.monBg), h("p", { class: "quiet" }, data.task ? T.monBgOn : T.monBgOff)),
      h("button", { type: "button", class: "btn", onclick: async () => { await api("/api/task", { enabled: !data.task }).catch(() => {}); render(); } },
        data.task ? T.monBgDisable : T.monBgEnable));
    return h("div", { class: "section" },
      h("div", { class: "section-head" }, h("h2", {}, T.monAlerts)),
      h("form", { class: "panel project-form mon-settings", onsubmit: (ev) => ev.preventDefault() },
        h("label", { class: "opt" }, win, h("span", {}, T.monWin)),
        h("div", { class: "pgrid" },
          h("label", { class: "pfield" }, h("span", { class: "plabel" }, `${T.monTg} · ${T.monTgToken}`), token),
          h("label", { class: "pfield" }, h("span", { class: "plabel" }, T.monTgChat), chat)),
        h("p", { class: "phelp" }, T.monTgHelp),
        h("div", { class: "form-actions" },
          h("button", { type: "button", class: "btn", onclick: async () => { await persist(); token.value = ""; msg.textContent = T.monSaved; } }, T.monSave),
          h("button", { type: "button", class: "btn", onclick: async () => { await persist(); const r = await api("/api/settings/test", {}); msg.textContent = T.monTestOk(r.sent); } }, T.monTest)),
        msg, bg));
  }

  async function render() {
    if (!(await load())) return;
    const T = t(), box = $("#monitor");
    $("#new-monitor").hidden = editing !== null;
    if (editing !== null) return box.replaceChildren(editor(editing || null));
    box.replaceChildren(
      data.monitors.length ? h("div", { class: "panel" }, h("table", { class: "htable" },
        h("thead", {}, h("tr", {}, h("th", {}, T.monTarget), h("th", {}, T.monLast), h("th", {}, h("span", { class: "sr" }, "Actions")))),
        h("tbody", {}, data.monitors.map(monitorRow)))) : h("div", { class: "panel empty" }, h("p", {}, T.monEmpty)),
      h("div", { class: "section" },
        h("div", { class: "section-head" }, h("h2", {}, T.monEvents), h("span", { class: "n" }, String(data.events.length))),
        data.events.length ? h("ul", { class: "mon-events" }, data.events.slice(0, 20).map(eventRow))
          : h("div", { class: "panel empty" }, h("p", {}, T.monNoEvents))),
      settingsPanel());
  }

  // refresh while a run started from the page is in progress
  function poll() {
    clearInterval(timer);
    let n = 0;
    timer = setInterval(() => { if (++n > 40 || $("#view-monitor").hidden) clearInterval(timer); else if (editing === null) render(); }, 3000);
  }

  $("#new-monitor").addEventListener("click", () => { editing = false; render(); });
  SL.onView.monitor = () => { editing = null; render(); };
  SL.onLang.push(() => { if (!$("#view-monitor").hidden) render(); });
  load();

  // "changes since the previous scan" on a result
  SL.resultSections.unshift((r) => {
    if (!r.id) return null;
    const box = h("div", { class: "section cmp", hidden: true });
    api(`/api/compare/${r.id}`).then((d) => {
      if (!d || !d.previous) return;
      const T = t();
      const changed = d.new.length || d.fixed.length || d.grade[0] !== d.grade[1];
      box.replaceChildren(
        h("div", { class: "section-head" }, h("h2", {}, T.cmpTitle)),
        h("div", { class: "panel cmp-body" },
          h("p", { class: "quiet" }, T.cmpSince(when(d.since)),
            d.grade[0] !== d.grade[1] ? h("strong", { class: "cmp-grade" }, ` · ${T.cmpGrade} ${d.grade[0]} → ${d.grade[1]}`) : null),
          changed ? h("div", { class: "cmp-cols" },
            h("div", {}, h("h3", {}, T.cmpNew, " ", h("span", { class: "n" }, String(d.new.length))),
              h("ul", { class: "ev-list" }, d.new.map((f) => evItem(f)))),
            h("div", {}, h("h3", {}, T.cmpFixed, " ", h("span", { class: "n" }, String(d.fixed.length))),
              h("ul", { class: "ev-list" }, d.fixed.map((f) => evItem(f, true)))))
            : h("p", { class: "quiet" }, T.cmpNone)));
      box.hidden = false;
    }).catch(() => {});
    return box;
  });
})();
