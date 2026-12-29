/* IntelPulse · the console's shell: the rail, the bar across the top, the command palette, the time
 * range every pane reads, and, in the demo, the attacks a visitor can launch.
 *
 * suite.js routes and hands each pane its place; this file is what stays on screen between panes.
 */
(function () {
  "use strict";

  const Kit = window.IntelPulseSiemKit, S = window.IntelPulseServerKit;
  if (!Kit || !S) return;
  const { place, icon, span, number, plural } = Kit;
  const { esc, badge, whole, objects } = S;
  const $ = (sel, scope) => (scope || document).querySelector(sel);
  const $$ = (sel, scope) => Array.from((scope || document).querySelectorAll(sel));
  const data = () => window.IntelPulseData;
  const demo = () => !data().server;

  const NAV = [
    { items: [{ id: "dashboard", label: "Overview", icon: "i-grid" }] },
    { label: "Detect", items: [
      { id: "alerts", label: "Alerts", icon: "i-bell", count: true },
      { id: "search", label: "Search", icon: "i-search" },
      { id: "detections", label: "Detections", icon: "i-target" }] },
    { label: "Investigate", items: [
      { id: "cases", label: "Cases", icon: "i-flag" },
      { id: "entities", label: "Entities", icon: "i-server" },
      { id: "campaigns", label: "Campaigns", icon: "i-spark" }] },
    { label: "Intelligence", items: [
      { id: "workbench", label: "Workbench", icon: "i-bot" },
      { id: "indicators", label: "Indicators", icon: "i-shield" },
      { id: "sources", label: "Sources", icon: "i-globe" }] },
    { label: "Collect", items: [{ id: "logs", label: "Log sources", icon: "i-layers" }] }
  ];
  const WORKSPACE_ICONS = { settings: "i-key", team: "i-user", tokens: "i-lock", audit: "i-doc", profile: "i-check-circle", server: "i-server" };
  /* Addresses of 2.x, and where what they showed is now. */
  const MOVED = { surface: "entities", activity: "cases", triage: "cases", tickets: "cases", narratives: "campaigns", "all-findings": "indicators", overview: "dashboard" };

  const RANGES = [[1, "1 h"], [6, "6 h"], [24, "24 h"], [72, "3 days"], [168, "7 days"], [720, "30 days"]];
  const keep = {
    get(k, d) { try { const v = localStorage.getItem("ip:" + k); return v === null ? d : JSON.parse(v); } catch (_) { return d; } },
    set(k, v) { try { localStorage.setItem("ip:" + k, JSON.stringify(v)); } catch (_) { /* private mode */ } }
  };
  let chosen = RANGES.some(([h]) => h === keep.get("range", 24)) ? keep.get("range", 24) : 24;
  let go = () => {}, again = () => {}, toast = () => {};

  const query = () => new URLSearchParams((location.hash.split("?")[1]) || "");
  const hours = () => { const h = Number(query().get("h")); return h >= 1 && h <= 8784 ? h : chosen; };

  /* ── the rail ── */
  function nav(host, session) {
    const user = session && session.user;
    const own = user ? (window.IntelPulseWorkspacePanes || []).filter((p) => (!p.admin || user.role === "admin") && (!p.owner || user.owner)) : [];
    const groups = NAV.concat(own.length ? [{ label: "Workspace", id: "nav-workspace", items: own.map((p) => ({ id: p.id, label: p.label, icon: WORKSPACE_ICONS[p.id] || "i-grid" })) }] : []);
    host.innerHTML = groups.map((g, i) => '<div class="nav-set"' + (g.id ? ' id="' + g.id + '"' : "") + (g.label ? ' role="group" aria-labelledby="nav-l' + i + '"' : "") + ">" + (g.label ? '<p class="nav-label" id="nav-l' + i + '">' + esc(g.label) + "</p>" : "") +
      g.items.map((it) => '<a class="nav-item" href="#/console/' + it.id + '" data-pane="' + it.id + '" title="' + esc(it.label) + '">' + icon(it.icon) + "<span>" + esc(it.label) + "</span>" + (it.count ? '<b class="badge-n" id="nav-count" hidden></b>' : "") + "</a>").join("") + "</div>").join("");
  }
  const current = (host, pane) => $$(".nav-item", host).forEach((n) => { if (n.dataset.pane === pane) n.setAttribute("aria-current", "page"); else n.removeAttribute("aria-current"); });

  async function counts() {
    const box = $("#nav-count");
    if (!box) return;
    try {
      const found = await data().request("/api/alerts?status=active&limit=1");
      const urgent = whole(found.levels.critical) + whole(found.levels.high);
      box.hidden = !whole(found.total);
      box.textContent = whole(found.total) > 999 ? "999+" : found.total;
      box.classList.toggle("hot", urgent > 0);
      box.title = plural(found.total, "open alert") + ", " + number(urgent) + " critical or high";
    } catch (_) { box.hidden = true; }
  }

  /* ── the bar across the top ── */
  function bar() {
    const box = $("#topbar");
    if (!box) return;
    const own = hours(), listed = RANGES.some(([h]) => h === own);
    $("#c-range", box).innerHTML = RANGES.map(([h, label]) => '<option value="' + h + '"' + (h === own ? " selected" : "") + ">" + label + "</option>").join("") + (listed ? "" : '<option value="' + own + '" selected>' + own + " h</option>");
    const hold = $("#c-live", box);
    hold.hidden = !demo() || !window.IntelPulseDemo;
    if (!hold.hidden) paintLive();
    $("#c-launch", box).hidden = !demo() || !window.IntelPulseDemo;
  }
  function paintLive() {
    const on = window.IntelPulseDemo.live(), b = $("#c-live");
    b.setAttribute("aria-pressed", String(on));
    b.innerHTML = '<i class="pulse" aria-hidden="true"></i><span>' + (on ? "Live" : "Held") + "</span>";
    b.title = on ? "Made-up events keep arriving. Press to hold them." : "Nothing new arrives. Press to let events come again.";
  }

  /* ── attacks to launch, and how they go ── */
  function launchMenu(open) {
    const menu = $("#launch-menu"), button = $("#c-launch");
    menu.hidden = !open;
    button.setAttribute("aria-expanded", String(open));
    if (!open) return;
    menu.innerHTML = '<p class="launch-head"><b>Launch an attack</b><span>Raw logs are written as it happens. The detections have to find it.</span></p>' + window.IntelPulseDemo.scenarios.map((s) =>
      '<button type="button" data-launch="' + esc(s.id) + '"><b>' + esc(s.title) + "</b><span>" + esc(s.about) + "</span><em>" + s.seconds + " s</em></button>").join("");
    $("button", menu).focus();
  }
  function attackBar(attack) {
    const box = $("#attack");
    if (!attack) { box.hidden = true; return; }
    const passed = (Date.now() - attack.began) / 1000, share = attack.done ? 1 : Math.min(1, passed / attack.seconds);
    box.hidden = false;
    box.classList.toggle("done", attack.done);
    const found = attack.found, first = found[0];
    box.innerHTML = '<div class="raid-top"><span class="raid-dot" aria-hidden="true"></span><b>' + esc(attack.title) + "</b><span>" + (attack.done
        ? (found.length ? plural(found.length, "alert") + " from " + plural(attack.events, "line") + "; the first after " + first.after + " s" : "Nothing was found") : plural(attack.events, "line") + " so far") + "</span>" +
      '<a class="btn btn-light btn-sm" href="' + esc(place("entities", [attack.watch.kind, attack.watch.name])) + '">' + (attack.done ? "What it did" : "Watch " + esc(attack.watch.name)) + "</a>" +
      (attack.done ? '<button type="button" class="round-btn" data-attack-close aria-label="Close">' + icon("i-close") + "</button>" : "") + "</div>" +
      '<ol class="raid-found">' + found.slice(-6).map((f) => '<li><a href="' + esc(place("alerts", [f.id])) + '">' + badge(f.level) + "<span>" + esc(f.title) + "</span><em>" + f.after + " s</em></a></li>").join("") + "</ol>" +
      '<i class="raid-line" style="transform:scaleX(' + share.toFixed(3) + ')"></i>';
  }

  /* ── the palette: go anywhere, find anything ── */
  let options = [], at = 0, asked = 0, opener = null;
  const COMMANDS = () => NAV.concat([{ items: (window.IntelPulseWorkspacePanes || []).filter(() => data().session && data().session.user).map((p) => ({ id: p.id, label: p.label, icon: WORKSPACE_ICONS[p.id] })) }])
    .flatMap((g) => g.items.map((it) => ({ icon: it.icon, title: it.label, note: g.label || "Go to", run: () => go("#/console/" + it.id) })))
    .concat([{ icon: "i-target", title: "New detection", note: "Detect", run: () => go("#/console/detections/new") }, { icon: "i-shield", title: "ATT&CK coverage", note: "Detect", run: () => go("#/console/detections/coverage") },
      { icon: "i-moon", title: "Switch theme", note: "Look", run: () => $("#theme-btn").click() }, { icon: "i-spark", title: "Ask the assistant", note: "Help", run: () => window.IntelPulseAssistant && window.IntelPulseAssistant.open(true) }, { icon: "i-doc", title: "Help", note: "Help", run: () => { location.href = "help.html"; } }])
    .concat(demo() && window.IntelPulseDemo ? window.IntelPulseDemo.scenarios.map((s) => ({ icon: "i-bolt", title: s.title, note: "Launch an attack", run: () => window.IntelPulseDemo.launch(s.id) })) : []);

  function drawPalette(found) {
    options = found; at = 0;
    const box = $("#pal-list");
    let last = "";
    box.innerHTML = found.length ? found.map((o, i) => { const head = o.section !== last ? '<li class="pal-head" role="presentation">' + esc(o.section) + "</li>" : ""; last = o.section;
      return head + '<li role="option" id="pal-' + i + '" data-i="' + i + '" aria-selected="' + (i === 0) + '">' + (o.badge || icon(o.icon)) + "<b>" + esc(o.title) + "</b><span>" + esc(o.note || "") + "</span></li>"; }).join("") : '<li class="pal-none" role="presentation">Nothing by that name. Press Enter to search the events for it.</li>';
    $("#pal-in").setAttribute("aria-activedescendant", found.length ? "pal-0" : "");
  }
  function mark(i) {
    if (!options.length) return;
    at = (i + options.length) % options.length;
    $$("#pal-list [role=option]").forEach((li) => li.setAttribute("aria-selected", String(Number(li.dataset.i) === at)));
    $("#pal-" + at).scrollIntoView({ block: "nearest" });
    $("#pal-in").setAttribute("aria-activedescendant", "pal-" + at);
  }
  async function find(value) {
    const q = value.trim(), low = q.toLowerCase(), mine = ++asked;
    const commands = COMMANDS().filter((c) => !low || (c.title + " " + c.note).toLowerCase().includes(low)).slice(0, low ? 6 : 30).map((c) => Object.assign({ section: "Go to" }, c));
    const events = q ? [{ section: "Events", icon: "i-search", title: q, note: "Search the events", run: () => go(place("search", [], { q: q })) }] : [];
    drawPalette(commands.concat(events));
    if (q.length < 2) return;
    try {
      const [things, alerts] = await Promise.all([data().request("/api/entities?limit=6&q=" + encodeURIComponent(q)), data().request("/api/alerts?limit=5&q=" + encodeURIComponent(q))]);
      if (mine !== asked || $("#palette").hidden) return;
      const kept = at;
      drawPalette(commands.concat(objects(things).map((e) => ({ section: "Entities", icon: Kit.KIND_ICON[e.kind], title: e.name, note: "risk " + whole(e.risk), run: () => go(place("entities", [e.kind, e.name])) })),
        objects(alerts.alerts).map((a) => ({ section: "Alerts", badge: badge(a.level), title: a.title, note: Kit.ago(a.last), run: () => go(place("alerts", [a.id], { status: "all" })) })), events));
      if (kept < options.length) mark(kept);
    } catch (_) { /* the commands are still there */ }
  }
  function palette(open, start) {
    const box = $("#palette");
    if (open === !box.hidden) return;
    box.hidden = !open;
    document.documentElement.classList.toggle("modal", open);
    if (open) { opener = document.activeElement; $("#pal-in").value = start || ""; find(start || ""); $("#pal-in").focus(); }
    else if (opener && opener.focus) opener.focus();
  }
  const pick = () => { const q = $("#pal-in").value.trim(), chosen_ = options[at]; palette(false); if (chosen_) chosen_.run(); else if (q) go(place("search", [], { q: q })); };

  const typing = (event) => /^(INPUT|TEXTAREA|SELECT)$/.test(event.target.tagName) || event.target.isContentEditable;
  const inConsole = () => !$("#page-console").hidden;

  function wire() {
    $("#omni").addEventListener("click", () => palette(true));
    $("#c-range").addEventListener("change", (event) => { chosen = Number(event.target.value); keep.set("range", chosen); const q = query(); if (q.has("h") || q.has("from")) { ["h", "from", "to"].forEach((k) => q.delete(k)); go(location.hash.split("?")[0] + (q.size ? "?" + q : "")); } else again(); bar(); });
    $("#c-live").addEventListener("click", () => { window.IntelPulseDemo.live(!window.IntelPulseDemo.live()); paintLive(); });
    $("#c-launch").addEventListener("click", () => launchMenu($("#launch-menu").hidden));
    $("#launch-menu").addEventListener("click", (event) => { const b = event.target.closest("[data-launch]"); if (b) { launchMenu(false); window.IntelPulseDemo.launch(b.dataset.launch); $("#c-launch").focus(); } });
    $("#attack").addEventListener("click", (event) => { if (event.target.closest("[data-attack-close]")) attackBar(null); });
    document.addEventListener("click", (event) => { if (!$("#launch-menu").hidden && !event.target.closest("#launch-menu, #c-launch")) launchMenu(false); });
    $("#palette").addEventListener("click", (event) => { const li = event.target.closest("[role=option]"); if (li) { at = Number(li.dataset.i); pick(); } else if (event.target.id === "palette") palette(false); });
    $("#pal-in").addEventListener("input", (event) => find(event.target.value));
    $("#palette").addEventListener("keydown", (event) => {
      if (event.key === "ArrowDown") { event.preventDefault(); mark(at + 1); }
      else if (event.key === "ArrowUp") { event.preventDefault(); mark(at - 1); }
      else if (event.key === "Enter") { event.preventDefault(); pick(); }
      else if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); palette(false); }
      else if (event.key === "Tab") event.preventDefault();            /* one field: focus stays in the dialog */
    });
    document.addEventListener("keydown", (event) => {
      if (!inConsole()) return;
      if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === "k") { event.preventDefault(); palette($("#palette").hidden); }
      else if (event.key === "/" && !typing(event) && !event.ctrlKey && !event.metaKey) { event.preventDefault(); const field = $("#console-body #q-in, #console-body #al-q, #console-body #dn-q, #console-body #en-q"); if (field) field.focus(); else palette(true); }
      else if (event.key === "Escape" && !$("#launch-menu").hidden) { launchMenu(false); $("#c-launch").focus(); }
    });
    window.addEventListener("intelpulse:loading", (event) => {
      const line = $("#shell-load"), done = event.detail.progress >= 1;
      line.hidden = done; line.style.transform = "scaleX(" + event.detail.progress.toFixed(3) + ")";
      if (done) counts();
    });
    window.addEventListener("intelpulse:attack", (event) => { if (inConsole()) attackBar(event.detail); });
    let due = 0;
    window.addEventListener("intelpulse:events", (event) => { if (!due && event.detail.alerts.length) due = setTimeout(() => { due = 0; if (inConsole()) counts(); }, 400); });
    setInterval(() => { if (inConsole() && !document.hidden && !demo()) counts(); }, 30000);
  }

  window.IntelPulseShell = {
    NAV, MOVED, nav, current, counts, bar, palette, hours, query, typing,
    start(tools) { go = tools.go; again = tools.again; toast = tools.toast; wire(); },
    /* What a pane may ask of its surroundings. */
    context(tools) {
      const session = data().session;
      return Object.assign({
        query, typing, hours, counts,
        span: () => { const q = query(); return q.get("from") && q.get("to") ? { from: q.get("from"), to: q.get("to") } : q.get("h") ? { h: q.get("h") } : {}; },
        wide: () => matchMedia("(min-width: 1101px)").matches,
        admin: () => demo() || Boolean(session && session.user && session.user.role === "admin"),
        setQuery(next) {
          const q = new URLSearchParams(Object.entries(next).filter(([, v]) => v !== undefined && v !== null && v !== "")), base = location.hash.split("?")[0].split("/").slice(0, 3).join("/");
          history.replaceState(null, "", base + (q.size ? "?" + q : ""));
        },
        triage(text) { window.IntelPulseShell.handed = text; go("#/console/workbench"); }
      }, tools);
    }
  };
})();
