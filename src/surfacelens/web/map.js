"use strict";
// Attack-surface map of a domain audit (step 5): radial SVG graph, pan/zoom, node details.
(() => {
  const SL = window.SL;
  const { h } = SL;
  Object.assign(SL.UI.fr, { mapTitle: "Carte de la surface d'attaque", mapHint: "Survolez ou sélectionnez un élément. Molette pour zoomer, glisser pour déplacer.",
    mapReset: "Recentrer", mapMail: "Messagerie", mapLook: "Imitateurs", mapMore: (n) => `+${n} autres`,
    mapKinds: { domain: "Domaine", host: "Hôte", tech: "Technologie", port: "Port ouvert", mx: "Serveur de messagerie", look: "Domaine imitateur", group: "Groupe" },
    mapLegend: [["risk", "À risque"], ["warn", "À surveiller"], ["ok", "Exposé"], ["dead", "Ne répond pas"]], mapPick: "Sélectionnez un élément de la carte pour voir son détail.",
    techCat: { "web server": "serveur web", language: "langage", "JavaScript library": "bibliothèque JavaScript", "JavaScript framework": "framework JavaScript",
      hosting: "hébergement", "site builder": "créateur de site", analytics: "mesure d'audience" },
    mapKeys: "Flèches pour passer d'un élément à l'autre." });
  Object.assign(SL.UI.en, { mapTitle: "Attack-surface map", mapHint: "Hover or select an item. Scroll to zoom, drag to pan.",
    mapReset: "Recenter", mapMail: "Mail", mapLook: "Lookalikes", mapMore: (n) => `+${n} more`,
    mapKinds: { domain: "Domain", host: "Host", tech: "Technology", port: "Open port", mx: "Mail server", look: "Lookalike domain", group: "Group" },
    mapLegend: [["risk", "At risk"], ["warn", "Watch"], ["ok", "Exposed"], ["dead", "Not resolving"]], mapPick: "Select an item on the map to see its details.", techCat: {},
    mapKeys: "Arrow keys move between items." });

  const NS = "http://www.w3.org/2000/svg";
  const s = (tag, attrs = {}, ...kids) => {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    kids.flat().forEach((k) => k != null && el.append(k));
    return el;
  };
  const MAX_HOSTS = 36, R1 = 190, R2 = 300;
  const SEVRANK = { critical: 4, high: 3, medium: 2, low: 1 };

  function build(r) {
    const T = SL.t();
    const nodes = [], edges = [];
    const add = (n) => (nodes.push(n), n);
    const root = add({ id: "root", kind: "domain", label: r.domain, x: 0, y: 0, tone: "ok", info: [] });
    const vulnBy = {}; (r.vulns || []).forEach((v) => (vulnBy[v.host] = vulnBy[v.host] || []).push(v));
    const portsBy = {}; r.ports.forEach((p) => (portsBy[p.host] = portsBy[p.host] || []).push(p));

    const hosts = [...r.hosts].sort((a, b) => b.resolves - a.resolves).slice(0, MAX_HOSTS);
    const groups = [];
    if (r.mail && r.mail.mx.length) groups.push("mail");
    if (r.lookalikes && r.lookalikes.length) groups.push("look");
    const slots = hosts.length + groups.length;
    const step = (2 * Math.PI) / Math.max(slots, 1);

    hosts.forEach((ho, i) => {
      const a = -Math.PI / 2 + i * step;
      const vulns = vulnBy[ho.name] || [], ports = portsBy[ho.name] || [];
      const worst = Math.max(0, ...vulns.map((v) => SEVRANK[v.severity]));
      const tone = !ho.resolves ? "dead" : ports.some((p) => p.dangerous) || worst >= 3 ? "risk" : worst ? "warn" : "ok";
      const hn = add({ id: "h" + i, kind: "host", label: ho.name === r.domain ? "@" : ho.name.replace("." + r.domain, ""), full: ho.name,
        x: Math.cos(a) * R1, y: Math.sin(a) * R1, tone,
        info: [ho.addresses.join(", ") || (ho.cname ? "→ " + ho.cname : ""), vulns.length ? `${vulns.length} CVE` : ""].filter(Boolean) });
      edges.push([root, hn, tone === "dead" ? "dead" : ""]);
      const leaves = [
        ...ports.map((p) => ({ kind: "port", label: String(p.port), tone: p.dangerous ? "risk" : "ok", info: [p.service, p.note, p.banner].filter(Boolean) })),
        ...(r.technologies[ho.name] || []).map((t) => {
          const tv = vulns.filter((v) => v.technology === t.name), w = Math.max(0, ...tv.map((v) => SEVRANK[v.severity]));
          return { kind: "tech", label: t.version ? `${t.name} ${t.version}` : t.name, tone: w >= 3 ? "risk" : w ? "warn" : "ok",
            info: [T.techCat[t.category] || t.category, tv.length ? tv.map((v) => v.cve || v.id).slice(0, 6).join(", ") : "", t.evidence].filter(Boolean) };
        }),
      ];
      const spread = Math.min(step * 0.8, 0.22 * leaves.length);
      leaves.forEach((lf, j) => {
        const la = a + (leaves.length > 1 ? -spread / 2 + (spread * j) / (leaves.length - 1) : 0);
        const rr = R2 + (leaves.length > 2 && j % 2 ? 46 : 0); // stagger crowded fans so labels do not collide
        const ln = add({ id: `h${i}l${j}`, ...lf, x: Math.cos(la) * rr, y: Math.sin(la) * rr });
        edges.push([hn, ln, ""]);
      });
    });
    if (r.hosts.length > MAX_HOSTS) root.info.push(T.mapMore(r.hosts.length - MAX_HOSTS));

    groups.forEach((g, k) => {
      const a = -Math.PI / 2 + (hosts.length + k) * step;
      const items = g === "mail" ? r.mail.mx.map((m) => ({ kind: "mx", label: m.replace(/^\d+\s+/, "").replace(/\.$/, ""), tone: "ok", info: [m] }))
        : r.lookalikes.map((l) => ({ kind: "look", label: l.domain, tone: l.mx.length ? "risk" : "warn", info: [l.addresses.join(", "), l.mx.length ? "MX: " + l.mx.join(", ") : ""].filter(Boolean) }));
      const gn = add({ id: "g" + g, kind: "group", label: g === "mail" ? T.mapMail : T.mapLook, x: Math.cos(a) * R1, y: Math.sin(a) * R1,
        tone: g === "look" ? (items.some((x) => x.tone === "risk") ? "risk" : "warn") : "ok", info: [String(items.length)] });
      edges.push([root, gn, g === "look" ? "threat" : ""]);
      const spread = Math.min(step * 0.8, 0.2 * items.length);
      items.slice(0, 14).forEach((it, j, arr) => {
        const la = a + (arr.length > 1 ? -spread / 2 + (spread * j) / (arr.length - 1) : 0);
        const rr = R2 + (arr.length > 2 && j % 2 ? 46 : 0);
        const ln = add({ id: `g${g}${j}`, ...it, x: Math.cos(la) * rr, y: Math.sin(la) * rr });
        edges.push([gn, ln, g === "look" ? "threat" : ""]);
      });
    });
    root.tone = nodes.some((n) => n.tone === "risk") ? "risk" : nodes.some((n) => n.tone === "warn") ? "warn" : "ok";
    return { nodes, edges };
  }

  SL.reconMap = (r) => {
    const T = SL.t();
    const { nodes, edges } = build(r);
    // fit the drawing to its nodes, with room for the labels on each side
    const xs = nodes.map((n) => n.x), ys = nodes.map((n) => n.y);
    const fit = () => {
      const padX = 150, padY = 40;
      const x0 = Math.min(...xs) - padX, x1 = Math.max(...xs) + padX, y0 = Math.min(...ys) - padY, y1 = Math.max(...ys) + padY;
      const side = Math.max(x1 - x0, y1 - y0);
      return { x: (x0 + x1 - side) / 2, y: (y0 + y1 - side) / 2, w: side, h: side };
    };
    let vb = fit();
    const svg = s("svg", { class: "smap", role: "group", "aria-label": T.mapTitle });
    const setVb = () => svg.setAttribute("viewBox", `${vb.x} ${vb.y} ${vb.w} ${vb.h}`);
    setVb();
    const rings = s("g", { class: "rings" }, s("circle", { r: R1 }), s("circle", { r: R2 }));
    const edgeEls = edges.map(([a, b, kind]) => {
      const el = s("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: `edge ${kind}` });
      el._ends = [a.id, b.id];
      return el;
    });
    const detail = h("div", { class: "map-detail", "aria-live": "polite" }, h("p", { class: "quiet" }, T.mapPick));
    let selected = null;

    const show = (n) => {
      detail.replaceChildren(...[
        h("span", { class: `map-kind tone-${n.tone}` }, T.mapKinds[n.kind]),
        h("strong", { class: "map-name" }, n.full || n.label),
        n.info.length ? h("ul", {}, n.info.map((x) => h("li", {}, x))) : null].filter(Boolean));
    };
    const focus = (n, on) => {
      edgeEls.forEach((e) => e.classList.toggle("lit", on && e._ends.includes(n.id)));
      svg.classList.toggle("dim", on);
      nodeEls.forEach((el) => el.classList.toggle("lit", on && (el._n === n || edgeEls.some((e) => e.classList.contains("lit") && e._ends.includes(el._n.id)))));
    };
    const nodeEls = nodes.map((n) => {
      const big = n.kind === "domain" ? 16 : n.kind === "host" || n.kind === "group" ? 9 : 6;
      const shape = n.kind === "port" ? s("rect", { x: -big, y: -big, width: big * 2, height: big * 2, rx: 2 })
        : n.kind === "group" ? s("rect", { x: -big, y: -big, width: big * 2, height: big * 2, rx: 2, transform: "rotate(45)" })
          : s("circle", { r: big });
      const lbl = n.label.length > 26 ? n.label.slice(0, 25) + "…" : n.label;
      const len = Math.hypot(n.x, n.y) || 1, cx = n.x / len, cy = n.y / len;
      const vertical = Math.abs(cx) < 0.3; // near the top or bottom: centre the label outside the node
      const text = n.kind === "domain" ? s("text", { y: 36, "text-anchor": "middle", class: "lbl root" }, lbl)
        : vertical ? s("text", { y: cy < 0 ? -big - 7 : big + 15, "text-anchor": "middle", class: `lbl ${n.kind}` }, lbl)
          : s("text", { x: (cx > 0 ? 1 : -1) * (big + 7), y: 4, "text-anchor": cx > 0 ? "start" : "end", class: `lbl ${n.kind}` }, lbl);
      const g = s("g", { class: `node k-${n.kind} tone-${n.tone}`, transform: `translate(${n.x.toFixed(1)} ${n.y.toFixed(1)})`,
        tabindex: n.kind === "domain" ? "0" : "-1", role: "button", "aria-label": `${T.mapKinds[n.kind]} ${n.full || n.label}` }, shape, text);
      g._n = n;
      g.addEventListener("mouseenter", () => { focus(n, true); show(n); });
      g.addEventListener("mouseleave", () => { focus(n, false); if (selected) show(selected); });
      g.addEventListener("focus", () => { focus(n, true); show(n); });
      g.addEventListener("blur", () => focus(n, false));
      g.addEventListener("click", () => { selected = n; nodeEls.forEach((el) => el.classList.toggle("sel", el._n === n)); show(n); });
      g.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); g.dispatchEvent(new Event("click")); return; }
        // one tab stop for the whole map; arrows walk the nodes (roving tabindex)
        const i = nodeEls.indexOf(g), last = nodeEls.length - 1;
        const next = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: last }[ev.key];
        if (next === undefined) return;
        ev.preventDefault();
        const to = nodeEls[(next + nodeEls.length) % nodeEls.length];
        g.setAttribute("tabindex", "-1"); to.setAttribute("tabindex", "0"); to.focus();
      });
      return g;
    });
    svg.append(rings, s("g", {}, edgeEls), s("g", {}, nodeEls));

    // pan and zoom on the viewBox
    svg.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      const k = ev.deltaY > 0 ? 1.12 : 1 / 1.12, box = svg.getBoundingClientRect();
      const px = vb.x + ((ev.clientX - box.left) / box.width) * vb.w, py = vb.y + ((ev.clientY - box.top) / box.height) * vb.h;
      const w = Math.min(Math.max(vb.w * k, 200), ext * 4), f = w / vb.w;
      vb = { x: px - (px - vb.x) * f, y: py - (py - vb.y) * f, w, h: w };
      setVb();
    }, { passive: false });
    let drag = null;
    svg.addEventListener("pointerdown", (ev) => { if (ev.target.closest(".node")) return; drag = { x: ev.clientX, y: ev.clientY, vb: { ...vb } }; svg.setPointerCapture(ev.pointerId); svg.classList.add("grab"); });
    svg.addEventListener("pointermove", (ev) => {
      if (!drag) return;
      const box = svg.getBoundingClientRect(), f = vb.w / box.width;
      vb = { ...drag.vb, x: drag.vb.x - (ev.clientX - drag.x) * f, y: drag.vb.y - (ev.clientY - drag.y) * f };
      setVb();
    });
    const end = () => { drag = null; svg.classList.remove("grab"); };
    svg.addEventListener("pointerup", end); svg.addEventListener("pointercancel", end);
    const reset = h("button", { type: "button", class: "icon-btn", onclick: () => { vb = fit(); setVb(); } }, T.mapReset);

    return h("div", { class: "section" },
      h("div", { class: "section-head" }, h("h2", {}, T.mapTitle), h("span", { class: "n" }, String(nodes.length)), h("span", { class: "btn-push" }, reset)),
      h("div", { class: "panel map-wrap" },
        h("div", { class: "map-canvas" }, svg),
        h("aside", { class: "map-side" }, detail,
          h("ul", { class: "map-legend" }, T.mapLegend.map(([k, l]) => h("li", {}, h("i", { class: `tone-${k}` }), l))),
          h("p", { class: "map-hint" }, T.mapHint, " ", T.mapKeys))));
  };
})();
