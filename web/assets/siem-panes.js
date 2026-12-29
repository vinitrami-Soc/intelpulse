/* IntelPulse · the SIEM's panes: Overview, Alerts, Search, Detections, Entities, Log sources.
 *
 * Each is written once, for the API. On a server the API answers; in the demo the tab does
 * (demo-live.js), with the same JSON. A pane is { title, sub, body(), mount(root, ctx) }: body() is
 * the frame, painted at once; mount() fetches, fills it, and returns { leave(), route(place) }.
 * route() is called when only the address below the pane changed, so a list keeps its place while
 * its detail changes.
 *
 * Everything shown came out of a log, which an attacker may have written: text is escaped where it is
 * drawn, a value is never a link by itself, and an export cannot start a formula.
 */
(function () {
  "use strict";

  const K = window.IntelPulseServerKit, E = window.IntelPulseSiemEngine;
  if (!K || !E) return;
  const { esc, badge, whole, text, list, objects, emptyState, failed, life, quiet, safeUrl } = K;
  const $ = (sel, scope) => (scope || document).querySelector(sel);
  const $$ = (sel, scope) => Array.from((scope || document).querySelectorAll(sel));

  const SECOND = 1000, MINUTE = 60 * SECOND, HOUR = 60 * MINUTE, DAY = 24 * HOUR;
  const LEVELS = ["critical", "high", "medium", "low", "informational"];
  const STATUS = { open: "Open", acknowledged: "Acknowledged", closed: "Closed" };
  const VERDICTS = { true_positive: "True positive", false_positive: "False positive", benign: "Benign", duplicate: "Duplicate" };
  const KIND = { host: "Host", user: "Person", ip: "Address" };
  const KIND_ICON = { host: "i-server", user: "i-user", ip: "i-globe" };
  const FIELD_NAMES = { "event.dataset": "Source", "event.action": "Action", "event.outcome": "Outcome", "host.name": "Host", "user.name": "Person",
    "source.ip": "From", "destination.ip": "To" };

  const icon = (id, cls) => '<svg aria-hidden="true"' + (cls ? ' class="' + cls + '"' : "") + '><use href="#' + id + '"/></svg>';
  const number = (n) => whole(n).toLocaleString("en");
  const compact = (n) => { const v = whole(n); return v < 10000 ? v.toLocaleString("en") : v < 1e6 ? (v / 1000).toFixed(v < 1e5 ? 1 : 0) + "K" : (v / 1e6).toFixed(1) + "M"; };
  const plural = (n, one, many) => number(n) + " " + (whole(n) === 1 ? one : many || one + "s");
  const two = (n) => String(n).padStart(2, "0");
  const request = (path, options) => window.IntelPulseData.request(path, options);
  const get = (view, path) => request(path, { signal: view.signal });
  const send = (view, method, path, body) => request(path, { method: method, signal: view.signal, body: body === undefined ? undefined : JSON.stringify(body) });

  /* ── times: the reader's own clock, with UTC a hover away ── */
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const clock = (ms, seconds) => { const d = new Date(ms); return two(d.getHours()) + ":" + two(d.getMinutes()) + (seconds ? ":" + two(d.getSeconds()) : ""); };
  const dayOf = (ms) => { const d = new Date(ms); return d.getDate() + " " + MONTHS[d.getMonth()]; };
  const at = (ms, seconds) => (dayOf(ms) === dayOf(Date.now()) ? "" : dayOf(ms) + ", ") + clock(ms, seconds);
  const utc = (ms) => new Date(ms).toISOString().replace("T", " ").slice(0, 19) + " UTC";
  const time = (ms, shown) => '<time datetime="' + new Date(whole(ms)).toISOString() + '" title="' + utc(whole(ms)) + '">' + esc(shown || at(whole(ms))) + "</time>";
  function span(ms) {
    const s = Math.max(0, Math.round(ms / SECOND));
    if (s < 90) return s + " s";
    if (s < 5400) return Math.round(s / 60) + " min";
    if (s < 129600) return (s / 3600).toFixed(s < 36000 && s % 3600 > 360 ? 1 : 0).replace(/\.0$/, "") + " h";
    return Math.round(s / 86400) + " days";
  }
  const ago = (ms) => { const passed = Date.now() - ms; return passed < 45 * SECOND ? "just now" : span(passed) + " ago"; };
  const agoTag = (ms) => time(ms, ago(ms));
  const seconds = (s) => span(s * SECOND);

  /* ── addresses inside the console ── */
  const place = (pane, parts, query) => {
    const q = new URLSearchParams(Object.entries(query || {}).filter(([, v]) => v !== undefined && v !== null && v !== ""));
    return "#/console/" + [pane].concat(parts || []).map((p) => encodeURIComponent(p)).join("/") + (q.size ? "?" + q.toString() : "");
  };
  const term = (field, value) => field + ":" + E.exact(value);
  const searchFor = (q, extra) => place("search", [], Object.assign({ q: q }, extra));
  const entity = (kind, name, cls) => '<a class="ent' + (cls ? " " + cls : "") + '" href="' + esc(place("entities", [kind, name])) + '" title="' + esc((KIND[kind] || "") + " " + name) + '">' +
    icon(KIND_ICON[kind] || "i-target") + "<span>" + esc(name) + "</span></a>";
  const technique = (t) => {
    const href = safeUrl(t.url);
    return href ? '<a class="wb-chip attack" href="' + esc(href) + '" target="_blank" rel="noopener noreferrer" title="' + esc(t.name + " · " + list(t.tactics).join(", ")) + '">' + esc(t.id) + " <span>" + esc(t.name) + "</span></a>" : "";
  };
  const groupText = (group) => Object.values(group || {}).map(text).join(" · ");
  const active = (a) => a.status !== "closed";
  const statusText = (a) => (a.status === "closed" ? "Closed" + (VERDICTS[a.verdict] ? ", " + VERDICTS[a.verdict].toLowerCase() : "") : STATUS[a.status] || "Open");
  const initials = (p) => text(p.display_name || p.username).split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join("");
  const lookbehind = (hours) => (hours % 24 ? hours + " h" : hours === 24 ? "24 h" : hours / 24 + " days");

  /* A pane draws itself again while someone is in it. Whoever was on a control stays on it: the one
     that means the same is found in what replaced it. */
  function paint(box, html) {
    const el = document.activeElement;
    let same = "";
    if (el && el !== box && box.contains(el)) {
      const near = el.closest("[data-ev], li[data-id]"), named = (node, names) => names.filter((n) => node.hasAttribute(n)).map((n) => "[" + n + '="' + CSS.escape(node.getAttribute(n)) + '"]').join("");
      same = (near && near !== el && box.contains(near) ? named(near, ["data-ev", "data-id"]) + " " : "") + el.localName + named(el, ["id", "href"].concat(el.localName === "input" ? "value" : [], Object.keys(el.dataset).map((k) => "data-" + k.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase()))));
    }
    box.innerHTML = html;
    const again = same && box.querySelector(same);
    if (again) again.focus({ preventScroll: true });
  }

  /* Someone is choosing or typing in it: a redraw nobody asked for waits for the next one. */
  const inUse = (box) => Boolean(box.querySelector("select:focus, textarea:focus, input:focus"));

  /* ═════════════════════════════════════════════ charts ═══
     Columns over time. One axis, 2px gaps, the value in a tooltip for the pointer and for the arrow
     keys, and the same numbers as a table under it. */
  function nice(max) {
    if (max <= 4) return 4;
    const power = 10 ** Math.floor(Math.log10(max));
    return [1, 2, 4, 5, 10].map((m) => m * power).find((v) => v >= max);
  }
  const TICKS = [MINUTE, 5 * MINUTE, 10 * MINUTE, 15 * MINUTE, 30 * MINUTE, HOUR, 2 * HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY, 2 * DAY, 7 * DAY];
  function columns(host, o) {
    const from = o.from - (o.from % o.step), count = Math.max(1, Math.ceil((o.to - from) / o.step));
    const rows = Array.from({ length: count }, (_, i) => ({ t: from + i * o.step, n: {} }));
    objects(o.rows).forEach(([t, n]) => { const i = Math.round((t - from) / o.step); if (rows[i]) rows[i].n = n; });
    const total = (row) => o.keys.reduce((sum, key) => sum + whole(row.n[key.k]), 0);
    const max = nice(Math.max(1, ...rows.map(total)));
    const wide = host.clientWidth || 600, every = TICKS.find((s) => (o.to - from) / s <= Math.max(3, wide / 110)) || DAY;
    const shift = new Date(from).getTimezoneOffset() * MINUTE, ticks = [];
    for (let t = Math.ceil((from - shift) / every) * every + shift; t < o.to; t += every) ticks.push(t);
    const where = (t) => (((t - from) / (count * o.step)) * 100).toFixed(2) + "%";
    const old = $(".ch-plot", host), reading = old && old === document.activeElement ? Number(old.dataset.at) : null, tabled = Boolean($(".ch-table[open]", host));
    host.innerHTML =
      '<div class="ch" style="--ch-h:' + (o.height || 132) + 'px">' +
        '<div class="ch-y" aria-hidden="true"><span>' + compact(max) + "</span><span>" + compact(max / 2) + "</span><span>0</span></div>" +
        '<div class="ch-plot" tabindex="0" role="img" aria-label="' + esc(o.label) + '">' +
          '<i class="ch-line" style="top:0"></i><i class="ch-line" style="top:50%"></i><i class="ch-line base" style="top:100%"></i>' +
          '<div class="ch-cols">' + rows.map((row) => '<div class="ch-col">' + o.keys.slice().reverse().map((key) => (whole(row.n[key.k])
            ? '<i class="' + key.cls + '" style="height:' + ((whole(row.n[key.k]) / max) * 100).toFixed(2) + '%"></i>' : "")).join("") + "</div>").join("") + "</div>" +
          '<div class="ch-tip" hidden></div></div>' +
        '<div class="ch-x" aria-hidden="true">' + ticks.map((t) => '<span style="left:' + where(t) + '">' + esc(every >= DAY || (new Date(t).getHours() === 0 && new Date(t).getMinutes() === 0) ? dayOf(t) : clock(t)) + "</span>").join("") + "</div>" +
      "</div>" +
      '<div class="ch-foot">' + (o.keys.length > 1 ? '<ul class="ch-key">' + o.keys.filter((key) => rows.some((r) => whole(r.n[key.k]))).map((key) => '<li><i class="' + key.cls + '"></i>' + esc(key.label) + "</li>").join("") + "</ul>" : "<span></span>") +
        '<details class="ch-table"><summary>Table</summary><div class="table-wrap"><table class="table sv-table"><thead><tr><th>From</th>' +
          o.keys.map((key) => "<th>" + esc(key.label) + "</th>").join("") + "</tr></thead><tbody>" + rows.filter(total).map((row) => '<tr><td data-label="From">' + time(row.t) + "</td>" +
          o.keys.map((key) => '<td data-label="' + esc(key.label) + '" class="mono">' + number(row.n[key.k]) + "</td>").join("") + "</tr>").join("") + "</tbody></table></div></details></div>";

    const plot = $(".ch-plot", host), tip = $(".ch-tip", host), cols = $$(".ch-col", host);
    let now = -1;
    const show = (i) => {
      if (now >= 0 && cols[now]) cols[now].classList.remove("on");
      now = Math.max(-1, Math.min(rows.length - 1, i));
      if (now < 0) { tip.hidden = true; return; }
      cols[now].classList.add("on");
      const row = rows[now];
      plot.dataset.at = row.t;
      tip.innerHTML = "<b>" + esc(at(row.t)) + " to " + esc(clock(row.t + o.step)) + "</b>" + o.keys.filter((key) => whole(row.n[key.k])).map((key) =>
        '<span><i class="' + key.cls + '"></i>' + esc(key.label) + "<em>" + number(row.n[key.k]) + "</em></span>").join("") + (total(row) ? "" : "<span>Nothing</span>");
      tip.hidden = false;
      const x = ((now + 0.5) / rows.length) * plot.clientWidth, half = tip.offsetWidth / 2;
      tip.style.left = Math.max(half, Math.min(plot.clientWidth - half, x)) + "px";
    };
    const under = (event) => { const box = plot.getBoundingClientRect(); return Math.floor(((event.clientX - box.left) / box.width) * rows.length); };
    plot.addEventListener("pointermove", (event) => show(under(event)));
    plot.addEventListener("pointerleave", () => show(-1));
    plot.addEventListener("blur", () => show(-1));
    plot.addEventListener("keydown", (event) => {
      const move = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
      if (move) { event.preventDefault(); show(now < 0 ? (move > 0 ? 0 : rows.length - 1) : Math.max(0, now + move)); }
      if (event.key === "Enter" && o.onPick && now >= 0) o.onPick(rows[now].t, rows[now].t + o.step);
    });
    if (tabled) $(".ch-table", host).open = true;
    if (reading !== null) { plot.focus({ preventScroll: true }); if (reading) show(rows.findIndex((r) => r.t === reading)); }
    if (o.onPick) {
      plot.classList.add("pick");
      plot.addEventListener("click", (event) => { const row = rows[under(event)]; if (row) o.onPick(row.t, row.t + o.step); });
    }
  }
  const LEVEL_KEYS = LEVELS.map((level) => ({ k: level, label: level[0].toUpperCase() + level.slice(1), cls: "lv-" + level }));
  const VOLUME_KEYS = [{ k: "flagged", label: "Noted by a rule", cls: "vol-noted" }, { k: "rest", label: "Other events", cls: "lv-rest" }];
  const volumeRows = (bars) => list(bars).map(([t, n, flagged]) => [t, { flagged: flagged, rest: n - flagged }]);

  const meter = (value, label) => '<span class="meter" role="img" aria-label="' + esc(label) + '"><i style="width:' + Math.max(0, Math.min(100, value)) + '%" class="' +
    (value >= 80 ? "lv-critical" : value >= 50 ? "lv-high" : value >= 25 ? "lv-medium" : "lv-low") + '"></i></span>';

  /* ═════════════════════════════════════════════ one event ═══ */
  /* What an event says, in a line. A log that is already a line is its own; JSON is told from its
     fields, and the whole of it is one press away. */
  function gist(e) {
    if (!/^\s*[[{]/.test(e.message)) return e.message;
    const f = e.fields, from = f["source.ip"], to = f["destination.ip"] || f["destination.domain"], who = f["user.name"], whom = f["user.target.name"];
    const join = (parts) => parts.filter(Boolean).join(" ");
    if (f["url.original"] || f["url.path"]) return join([f["http.request.method"], f["url.original"] || f["url.path"], f["http.response.status_code"], from && "from " + from]);
    if (f["dns.question.name"]) return join(["lookup", f["dns.question.name"], from && "from " + from]);
    if (f["process.command_line"]) return join([f["process.command_line"], who && "by " + who, f["process.parent.name"] && "under " + f["process.parent.name"]]);
    if (f["event.category"] === "network" && from && to) return join([from, "→", to + (f["destination.port"] ? ":" + f["destination.port"] : ""), whole(f["source.bytes"]) && "sent " + size(f["source.bytes"])]);
    const act = (f["event.action"] || f["rule.name"] || f["event.code"] || "event").replace(/_/g, " ") + (f["event.outcome"] === "failure" ? ", refused" : "");
    return join([act + ":", who && whom && who !== whom ? who + " → " + whom : who || whom, f["rule.name"] && f["event.action"] && f["rule.name"], f["file.path"], f["registry.path"], f["service.name"] && f["event.category"] === "configuration" && f["service.name"],
      f["group.name"] && "group " + f["group.name"], f["host.name"] && "on " + f["host.name"], from && "from " + from, f["source.geo.country_name"] && "(" + f["source.geo.country_name"] + ")"]);
  }
  const size = (n) => { const v = whole(n); return v < 1024 ? v + " B" : v < 1048576 ? Math.round(v / 1024) + " KB" : v < 1073741824 ? (v / 1048576).toFixed(v < 10485760 ? 1 : 0) + " MB" : (v / 1073741824).toFixed(1) + " GB"; };
  const TITLE_FIELDS = ["event.dataset"];
  function eventRow(e, open, mark) {
    const names = Object.keys(e.fields).sort();
    return '<details class="ev"' + (open ? " open" : "") + ' data-ev="' + whole(e.id) + '"><summary>' +
      '<span class="ev-t">' + time(e.t, at(e.t, true)) + "</span>" +
      '<span class="ev-src">' + esc(e.fields["event.dataset"] || "") + "</span>" +
      (e.rules.length ? '<span class="ev-hit" title="' + esc("Matched " + e.rules.join(", ")) + '">' + icon("i-target") + e.rules.length + "</span>" : "<span></span>") +
      '<code class="ev-line">' + marked(gist(e), mark) + "</code></summary>" +
      '<div class="ev-body"><dl class="ev-fields">' + names.filter((n) => !TITLE_FIELDS.includes(n) || names.length < 3).map((name) =>
        '<div><dt title="' + esc(name) + '">' + esc(name) + '</dt><dd><span class="mono">' + esc(e.fields[name]) + '</span><span class="ev-acts">' +
        '<button type="button" data-only="' + esc(name) + '" data-value="' + esc(e.fields[name]) + '" aria-label="' + esc("Only events with this " + name) + '" title="Only these">' + icon("i-plus") + "</button>" +
        '<button type="button" data-not="' + esc(name) + '" data-value="' + esc(e.fields[name]) + '" aria-label="' + esc("Leave out events with this " + name) + '" title="Leave these out">' + icon("i-minus") + "</button>" +
        '<button type="button" data-copy="' + esc(e.fields[name]) + '" aria-label="' + esc("Copy " + name) + '" title="Copy">' + icon("i-copy") + "</button></span></dd></div>").join("") + "</dl>" +
      '<div class="ev-raw"><span class="label-xs">As it arrived</span><pre>' + esc(e.message) + '</pre><button type="button" class="btn btn-light btn-sm" data-copy="' + esc(e.message) + '">' + icon("i-copy") + "Copy the line</button></div></div></details>";
  }
  /* The words searched for, marked in the line. */
  function marked(line, words) {
    const wanted = list(words).filter((w) => w.length > 1).slice(0, 8);
    if (!wanted.length) return esc(line);
    const found = new RegExp("(" + wanted.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")", "gi");
    return line.split(found).map((part, i) => (i % 2 ? "<mark>" + esc(part) + "</mark>" : esc(part))).join("");
  }
  function wordsIn(node, out) {
    const words = out || [];
    if (!node) return words;
    if (node.and || node.or) (node.and || node.or).forEach((n) => wordsIn(n, words));
    else if (node.text) words.push(node.text.replace(/^\*|\*$/g, "").replace(/\\([\\*?])/g, "$1"));
    else if (typeof node.eq === "string" && node.f !== "event.dataset") words.push(node.eq);
    return words;
  }
  async function copy(value, toast) {
    try { await navigator.clipboard.writeText(value); toast("Copied"); }
    catch (_) { toast("Your browser did not allow copying"); }
  }

  /* A list beside its detail; on a narrow window one at a time. */
  const SPLIT = (label, tools) => '<div class="split"><section class="card split-list" aria-label="' + esc(label) + '">' + tools + '<div class="split-rows" id="sp-rows" aria-busy="true">' + bars(6) + "</div></section>" +
    '<section class="card split-detail" id="sp-detail" aria-live="polite" tabindex="-1">' + bars(5) + "</section></div>";
  const bars = (n) => '<div class="sk-lines" role="status" aria-label="Loading">' + Array.from({ length: n }, (_, i) => '<span class="sk" style="width:' + (92 - ((i * 17) % 40)) + '%"></span>').join("") + "</div>";
  const back = (pane, label, query) => '<a class="split-back" href="' + esc(place(pane, [], query)) + '">' + icon("i-back") + esc(label) + "</a>";

  /* ═════════════════════════════════════════════ Overview ═══ */
  const TACTICS = E.attack.tactics;
  const overview = () => ({
    title: "Overview",
    sub: () => "What your logs show, over the last " + lookbehind(hours()) + ".",
    body: () => '<div class="kpis" id="ov-kpis" aria-busy="true">' + Array.from({ length: 4 }, () => '<article class="card kpi">' + bars(3) + "</article>").join("") + "</div>" +
      '<div class="panel-row"><section class="card panel" aria-labelledby="ov-a"><div class="panel-head"><h4 id="ov-a">New alerts</h4><a class="wb-link push" href="#/console/alerts">All alerts</a></div><div id="ov-alerts">' + bars(4) + "</div>" +
        '<div class="panel-head sub-head"><h4>Events</h4><a class="wb-link push" href="#/console/search">Search them</a></div><div id="ov-events">' + bars(4) + "</div></section>" +
      '<section class="card panel" aria-labelledby="ov-r"><div class="panel-head"><h4 id="ov-r">Most at risk</h4><a class="wb-link push" href="#/console/entities">Everything</a></div><div id="ov-risk">' + bars(6) + "</div></section></div>" +
      '<section class="card panel" aria-labelledby="ov-c"><div class="panel-head"><h4 id="ov-c">Where in an attack</h4><a class="wb-link push" href="#/console/detections/coverage">Coverage</a></div><div id="ov-chain">' + bars(2) + "</div></section>" +
      '<div class="panel-row"><section class="card panel" aria-labelledby="ov-n"><div class="panel-head"><h4 id="ov-n">Needs someone</h4></div><div id="ov-queue">' + bars(5) + "</div></section>" +
      '<section class="card panel" aria-labelledby="ov-l"><div class="panel-head"><h4 id="ov-l">Rules that fired</h4></div><div id="ov-rules">' + bars(5) + "</div></section></div>",
    mount(root, ctx) {
      const view = life();
      let busy = false;
      function draw(o, queue) {
        const total = LEVELS.reduce((n, level) => n + whole(o.active[level]), 0), urgent = whole(o.active.critical) + whole(o.active.high);
        /* more logs is neither good nor bad, so the arrow has no colour */
        const change = (now, before) => {
          if (!whole(before)) return "";
          const by = Math.round(((now - before) / before) * 100);
          if (Math.abs(by) < 3) return '<span class="chip flat">as before</span>';
          return '<span class="chip flat">' + icon(by > 0 ? "i-up" : "i-down") + (Math.abs(by) > 999 ? "over 10 times" : Math.abs(by) + "%") + "</span>";
        };
        const kpi = (ic, label, value, note, chip) => '<article class="card kpi"><div class="kpi-top"><span class="kpi-ic">' + icon(ic) + "</span><b>" + label + '</b></div><div class="val num">' + value + '</div><div class="kpi-foot"><small>' + note + "</small>" + (chip || "") + "</div></article>";
        const quietOnes = list(o.quiet).length;
        const box = $("#ov-kpis", root);
        box.removeAttribute("aria-busy");
        box.innerHTML =
          kpi("i-bell", "Open alerts", number(total), urgent ? plural(urgent, "is", "are") + " critical or high" : "none critical or high") +
          kpi("i-layers", "Events", compact(o.events), whole(o.events_before) ? "the " + lookbehind(o.hours) + " before: " + compact(o.events_before) : "in " + lookbehind(o.hours), change(o.events, o.events_before)) +
          kpi("i-clock", "Time to pick up", o.median_ack_ms === null ? "n/a" : span(o.median_ack_ms), o.median_close_ms === null ? "median; none closed yet" : "median; " + span(o.median_close_ms) + " to close") +
          kpi("i-server", "Log sources", number(o.sources), quietOnes ? '<a href="#/console/logs">' + plural(quietOnes, "has", "have") + " gone quiet</a>" : "all sending");
        columns($("#ov-alerts", root), { from: o.from, to: o.to, step: o.step, rows: o.alert_bars, keys: LEVEL_KEYS, height: 150,
          label: plural(o.alerts, "new alert") + " in " + lookbehind(o.hours) });
        columns($("#ov-events", root), { from: o.from, to: o.to, step: o.step, rows: volumeRows(o.volume), keys: VOLUME_KEYS, height: 96,
          label: plural(o.events, "event") + " in " + lookbehind(o.hours), onPick: (a, b) => ctx.go(place("search", [], { from: a, to: b })) });
        paint($("#ov-risk", root), objects(o.entities).length ? '<ol class="risk">' + objects(o.entities).slice(0, 7).map((e) =>
          "<li>" + entity(e.kind, e.name) + "<b>" + whole(e.risk) + "</b>" + meter(e.risk, "Risk " + whole(e.risk) + " of 100") +
          "<small>" + plural(e.alerts, "alert") + ", " + (whole(e.open) ? number(e.open) + " open" : "all closed") + " · " + esc(ago(e.last)) + "</small></li>").join("") + "</ol>"
          : emptyState("Nothing at risk", "Hosts, people and addresses appear here once an alert names them."));
        paint($("#ov-chain", root), chain(o.techniques));
        paint($("#ov-queue", root), objects(queue.alerts).length ? '<ul class="al-list across">' + objects(queue.alerts).map((a) => alertRow(a, { plain: true })).join("") + "</ul>"
          : emptyState("Nothing waiting", "Every alert has been closed."));
        paint($("#ov-rules", root), objects(o.rules).length ? '<ul class="tally">' + objects(o.rules).map((r) => { const most = Math.max(...o.rules.map((x) => whole(x.alerts)));
          return '<li><a href="' + esc(place("detections", [r.rule_id])) + '">' + esc(r.title) + "</a>" + badge(r.level) + '<b class="mono">' + number(r.alerts) + '</b><span class="tally-bar"><i class="lv-' + esc(r.level) + '" style="width:' + Math.round((whole(r.alerts) / most) * 100) + '%"></i></span></li>'; }).join("") + "</ul>"
          : emptyState("No rule fired", "Nothing in this window matched a detection."));
      }
      async function load() {
        if (busy) return;
        busy = true;
        try {
          const [o, queue] = await Promise.all([get(view, "/api/siem/overview?hours=" + hours()), get(view, "/api/alerts?status=active&limit=6")]);
          if (!view.alive) return;
          const first = $(".first-run", root);
          if (!whole(o.events) && !whole(o.sources)) { if (!first) nothingYet(root, view, ctx); return; }
          /* The first logs are in, and the frame gave way to the first-run note: start again, unless the
             note is still sending the sample, which starts again itself when it is done. */
          if (first) { if (!$("[data-sample]", root).disabled) ctx.again(); return; }
          draw(o, queue);
        } catch (error) {
          if (!quiet(view, error)) failed($("#ov-alerts", root), error, load);
        } finally { busy = false; }
      }
      load();
      const timer = refresh(view, load, 15000);
      return { leave() { timer(); view.end(); } };
    }
  });

  /* fifteen across: a name that has to break in half is worse than a shorter one */
  const SHORT = { Reconnaissance: "Recon", "Resource Development": "Resources", "Privilege Escalation": "Privileges", "Defense Impairment": "Defenses off", "Credential Access": "Credentials", "Lateral Movement": "Movement", "Command and Control": "Control" };
  /* The kill chain, left to right, with how many alerts each step has. */
  function chain(techniques) {
    const per = TACTICS.map(() => new Map());
    Object.entries(techniques || {}).forEach(([id, n]) => {
      const t = E.describe(id), i = TACTICS.indexOf(t.tactic);
      if (i >= 0) per[i].set(t.id, [t.name, whole(n)]);
    });
    const sums = per.map((m) => Array.from(m.values()).reduce((n, [, c]) => n + c, 0)), most = Math.max(1, ...sums);
    return '<ol class="chain">' + TACTICS.map((tactic, i) => {
      const step = sums[i] ? Math.max(1, Math.ceil((sums[i] / most) * 5)) : 0;
      return '<li class="s' + step + '" title="' + esc(tactic + "\n" + (Array.from(per[i].entries()).map(([id, [name, n]]) => id + " " + name + ": " + n).join("\n") || "Nothing seen")) + '"><b>' + (sums[i] || "") + "</b><span>" + esc(SHORT[tactic] || tactic) + "</span></li>";
    }).join("") + "</ol>";
  }

  /* A server that has not been sent a log yet: say how, rather than draw zeros. */
  function nothingYet(root, view, ctx) {
    root.innerHTML = '<section class="card panel first-run"><h4>No logs yet</h4><p>Send this workspace its first logs and the detections start on them at once. Or load three days of a made-up company to see it work; one press takes it out again.</p>' +
      '<div class="wb-row"><a class="btn btn-dark" href="#/console/logs">Send logs' + icon("i-arrow") + '</a><button type="button" class="btn btn-light" data-sample>Load the sample days</button></div><p class="wb-hint" id="first-note" role="status"></p></section>';
    view.on($("[data-sample]", root), "click", async (event) => {
      event.target.disabled = true;
      await loadSample(view, (words) => { $("#first-note", root).textContent = words; });
      if (view.alive) ctx.again();
    });
  }
  async function loadSample(view, say) {
    const Sample = window.IntelPulseSample;
    const log = Sample.generate({ now: Date.now() });
    try {
      for (let i = 0; i < log.length; i += 1500) {
        say("Sending the sample days: " + number(Math.min(log.length, i + 1500)) + " of " + number(log.length) + " lines");
        await request("/api/events?sample=true", { method: "POST", type: "application/x-ndjson", signal: view.signal, body: log.slice(i, i + 1500).map((e) => e.raw).join("\n") });
      }
      say("The sample days are in.");
    } catch (error) { if (!quiet(view, error)) say("That did not work: " + error.message); }
  }

  /* Draw again on a timer while someone is looking, and when the demo's events arrive. */
  function refresh(view, load, every) {
    let due = 0;
    const timer = setInterval(() => { if (!document.hidden) load(); }, every);
    view.on(window, "intelpulse:events", (event) => {
      if (due || !(event.detail.alerts.length || event.detail.attack)) return;
      due = setTimeout(() => { due = 0; if (view.alive) load(); }, 700);
    });
    return () => { clearInterval(timer); clearTimeout(due); };
  }

  /* ═════════════════════════════════════════════ Alerts ═══ */
  function alertRow(a, how) {
    const o = how || {}, href = place("alerts", [a.id], o.query);
    return '<li class="al' + (active(a) ? "" : " done") + '" data-id="' + whole(a.id) + '">' +
      (o.plain ? "" : '<label class="al-pick"><input type="checkbox" value="' + whole(a.id) + '"' + (o.picked ? " checked" : "") + '><span class="sr-only">Select ' + esc(a.title) + "</span></label>") +
      '<a href="' + esc(href) + '"' + (o.current ? ' aria-current="true"' : "") + ">" + badge(a.level) + "<b>" + esc(a.title) + '</b><span class="al-who mono">' + esc(groupText(a.group)) + "</span>" +
      '<span class="al-meta">' + agoTag(a.last) + (whole(a.count) > 1 ? " · " + number(a.count) + " events" : "") + (a.status !== "open" ? " · " + esc(statusText(a).toLowerCase()) : "") +
        (a.assignee ? ' · <span class="who" title="' + esc(a.assignee.display_name) + '">' + esc(initials(a.assignee)) + "</span>" : "") + (a.case_id ? " · case" : "") + "</span></a></li>";
  }

  const alerts = () => ({
    title: "Alerts",
    sub: "What the detections found, most serious first.",
    wide: true,
    body: () => SPLIT("Alerts",
      '<div class="split-tools"><div class="seg" role="group" aria-label="Status">' + [["active", "Open"], ["closed", "Closed"], ["", "All"]].map(([v, label]) => '<button type="button" data-status="' + v + '">' + label + "</button>").join("") + "</div>" +
        '<label class="sr-only" for="al-q">Filter alerts</label><input class="wb-field" id="al-q" type="search" placeholder="Title, host, person, address" autocomplete="off" spellcheck="false">' +
        '<div class="lv-filter" id="al-levels" role="group" aria-label="Level"></div></div>' +
        '<div class="bulk" id="al-bulk" hidden></div>'),
    mount(root, ctx) {
      const view = life(), picked = new Set();
      let rows = [], total = 0, currentId = 0, members = [], busy = false, timer = 0, turn = 0;
      const filters = () => ({ status: ctx.query().get("status") ?? "active", level: ctx.query().get("level") || "", q: ctx.query().get("q") || "", rule: ctx.query().get("rule") || "" });
      const keep = () => { const f = filters(); return { status: f.status === "active" ? undefined : f.status || "all", level: f.level, q: f.q, rule: f.rule }; };
      const status = () => { const s = filters().status; return s === "all" ? "" : s; };

      function drawTools(levels) {
        $$("[data-status]", root).forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.status === status())));
        const f = filters();
        if (document.activeElement !== $("#al-q", root)) $("#al-q", root).value = f.q;
        $("#al-levels", root).innerHTML = LEVELS.map((level) => '<button type="button" data-level="' + level + '" aria-pressed="' + (f.level === level) + '" class="' + level + '"><i class="lv-' + level + '"></i>' +
          number(levels[level]) + '<span class="sr-only"> ' + level + "</span></button>").join("") + (f.rule ? '<button type="button" class="rule-only" data-rule-off>One rule ' + icon("i-close") + "</button>" : "");
        $$("[data-level]", root).forEach((b) => { b.title = b.dataset.level; });
      }
      function drawRows() {
        const box = $("#sp-rows", root), at = box.scrollTop;
        box.removeAttribute("aria-busy");
        paint(box, rows.length ? '<ul class="al-list">' + rows.map((a) => alertRow(a, { query: keep(), current: a.id === currentId, picked: picked.has(a.id) })).join("") + "</ul>" +
          (total > rows.length ? '<button type="button" class="btn btn-light btn-sm more" data-more>Show more of ' + number(total) + "</button>" : "")
          : emptyState("No alerts here", filters().q || filters().level || filters().rule ? "Nothing matches these filters." : "Nothing is waiting. New alerts appear by themselves."));
        box.scrollTop = at;
        drawBulk();
      }
      function drawBulk() {
        const bar = $("#al-bulk", root);
        bar.hidden = !picked.size;
        if (picked.size) bar.innerHTML = "<b>" + plural(picked.size, "alert") + '</b><button type="button" class="btn btn-light btn-sm" data-bulk="acknowledged">Acknowledge</button>' + closer("Close as", "data-bulk-close") +
          '<button type="button" class="btn btn-light btn-sm" data-none>Clear</button>';
      }
      const closer = (label, attr) => '<select class="wb-field sv-select" ' + attr + ' aria-label="' + label + '"><option value="">' + label + "…</option>" + Object.entries(VERDICTS).map(([v, name]) => '<option value="' + v + '">' + name + "</option>").join("") + "</select>";

      async function loadList(limit) {
        if (busy) return;
        busy = true;
        const f = filters(), q = new URLSearchParams({ limit: String(limit || Math.max(50, rows.length)) });
        if (status()) q.set("status", status());
        ["level", "q", "rule"].forEach((k) => { if (f[k]) q.set(k, f[k]); });
        const count = new URLSearchParams(q);
        count.delete("level"); count.set("limit", "1");
        try {
          const [found, all] = await Promise.all([get(view, "/api/alerts?" + q), f.level ? get(view, "/api/alerts?" + count) : null]);
          if (!view.alive) return;
          rows = objects(found.alerts); total = whole(found.total);
          picked.forEach((id) => { if (!rows.some((a) => a.id === id)) picked.delete(id); });
          drawTools((all || found).levels || {});
          drawRows();
          if (!currentId && rows.length && ctx.wide()) loadDetail(rows[0].id, true);
          else if (!currentId) $("#sp-detail", root).innerHTML = emptyState("No alert chosen", "Pick one to see what happened and what to do.");
        } catch (error) { if (!quiet(view, error)) failed($("#sp-rows", root), error, () => loadList()); }
        finally { busy = false; }
      }

      async function loadDetail(id, silent, idle) {
        const mine = ++turn;
        currentId = id;
        $$(".al a", root).forEach((a) => { if (Number(a.parentNode.dataset.id) === id) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current"); });
        const box = $("#sp-detail", root);
        try {
          const [a] = await Promise.all([get(view, "/api/alerts/" + id), members.length ? null : get(view, "/api/users").then((m) => { members = objects(m).filter((x) => !x.disabled); }, () => {})]);
          if (!view.alive || turn !== mine || (idle && inUse(box))) return;
          const kept = box.dataset.id === String(id) ? box.scrollTop : 0;
          const opened = box.dataset.id === String(id) ? $$(".ev[open]", box).map((d) => d.dataset.ev) : [];
          box.dataset.id = id;
          paint(box, detail(a, opened));
          box.scrollTop = kept;
          if (!silent && !ctx.wide()) box.focus({ preventScroll: true });      /* the list is gone from view: a reader starts here */
        } catch (error) {
          if (quiet(view, error)) return;
          box.innerHTML = back("alerts", "Alerts", keep()) + emptyState("This alert is not here", esc(error.message));
        }
      }

      function detail(a, opened) {
        const rule = a.rule || {}, others = objects(a.related), story = others.concat([a]).sort((x, y) => x.first - y.first || x.id - y.id);
        const lasted = a.last - a.first, joins = others.find((s) => s.case_id && active(s));
        return back("alerts", "Alerts", keep()) +
          '<header class="dt-head"><div class="dt-line">' + badge(a.level) + '<span class="st ' + esc(a.status) + '">' + esc(statusText(a)) + "</span>" + (a.sample ? '<span class="st">sample data</span>' : "") + '<span class="mono dt-id">#' + whole(a.id) + "</span></div>" +
            "<h4>" + esc(a.title) + "</h4>" +
            '<p class="dt-what">' + plural(a.count, "event") + (lasted > SECOND ? " in " + span(lasted) : "") + ", " + time(a.first, at(a.first, true)) + (lasted > SECOND ? " to " + time(a.last, clock(a.last, true)) : "") +
              (whole(a.distinct) > 1 && rule.field ? ", " + number(a.distinct) + " different " + esc(FIELD_NAMES[rule.field] || rule.field).toLowerCase() + " values" : "") + ". " + esc(rule.description || "") + "</p>" +
            '<div class="dt-acts">' + (a.status === "open" ? '<button type="button" class="btn btn-dark btn-sm" data-do="acknowledged">Acknowledge</button>' : "") +
              (a.status === "closed" ? '<button type="button" class="btn btn-light btn-sm" data-do="open">Reopen</button>' : closer("Close as", "data-close")) +
              '<select class="wb-field sv-select" data-assign aria-label="Assignee"><option value="">Nobody</option>' + members.map((m) => '<option value="' + whole(m.id) + '"' + (a.assignee && a.assignee.id === m.id ? " selected" : "") + ">" + esc(m.display_name || m.username) + "</option>").join("") + "</select>" +
              (a.case_id ? '<a class="btn btn-light btn-sm" href="' + esc(place("cases", [a.case_id])) + '">Its case</a>' : '<button type="button" class="btn btn-light btn-sm" data-case>Open a case</button>' +
                (joins ? '<button type="button" class="btn btn-light btn-sm" data-case="' + esc(joins.case_id) + '" title="' + esc("The case of “" + joins.title + "”") + '">Add to the related case</button>' : "")) + "</div>" +
            '<p class="wb-hint" id="dt-note" role="status"></p></header>' +
          '<section class="dt-sec"><h5>Involved</h5><div class="ents">' + objects(a.entities).map((e) => entity(e.kind, e.name)).join("") + (objects(a.entities).length ? "" : '<span class="wb-hint">' + esc(groupText(a.group)) + "</span>") + "</div></section>" +
          (list(rule.respond).length ? '<section class="dt-sec"><h5>What to do</h5><ol class="steps">' + list(rule.respond).map((step) => "<li>" + esc(step) + "</li>").join("") + "</ol></section>" : "") +
          (others.length ? '<section class="dt-sec"><h5>What else happened, within a day</h5><ol class="story">' + story.map((s) => "<li" + (s.id === a.id ? ' class="here"' : "") + '><i class="lv-' + esc(s.level) + '"></i>' + time(s.first, at(s.first)) +
            (s.id === a.id ? "<b>" + esc(s.title) + "</b>" : '<a href="' + esc(place("alerts", [s.id], keep())) + '">' + esc(s.title) + "</a>") + "<small>" + esc([(s.techniques[0] || {}).tactic, groupText(s.group)].filter(Boolean).join(" · ")) + "</small></li>").join("") + "</ol></section>" : "") +
          '<section class="dt-sec"><h5>The events' + (objects(a.events).length < whole(a.count) ? ", " + number(objects(a.events).length) + " of " + number(a.count) : "") + '</h5><div class="evs">' + objects(a.events).map((e) => eventRow(e, opened.includes(String(e.id)))).join("") + "</div>" +
            (whole(a.events_gone) ? '<p class="wb-hint">' + plural(a.events_gone, "event") + " past the days this workspace keeps.</p>" : "") + "</section>" +
          '<section class="dt-sec"><h5>Found by</h5><p><a class="wb-link" href="' + esc(place("detections", [a.rule_id])) + '">' + esc(rule.title || a.rule_id) + "</a></p>" +
            '<div class="wb-chips">' + objects(a.techniques).map(technique).join("") + "</div>" +
            (list(rule.falsepositives).length ? '<p class="wb-hint">Harmless when: ' + esc(list(rule.falsepositives).join("; ")) + ".</p>" : "") + "</section>";
      }

      async function change(ids, body, said) {
        try {
          await send(view, "PATCH", "/api/alerts", Object.assign({ ids: ids }, body));
          if (!view.alive) return;
          ctx.toast(said);
          ctx.counts();
          if (body.status === "closed" && ids.includes(currentId) && status() === "active") {
            const i = rows.findIndex((a) => a.id === currentId), next = rows.filter((a) => !ids.includes(a.id))[Math.max(0, i)] || rows.filter((a) => !ids.includes(a.id))[0];
            picked.clear();
            await loadList();
            if (next && ctx.wide()) { ctx.go(place("alerts", [next.id], keep())); return; }
          } else await loadList();
          if (currentId) loadDetail(currentId, true);
        } catch (error) {
          if (quiet(view, error)) return;
          const note = $("#dt-note", root);
          if (note) note.textContent = "That did not work: " + error.message;
        }
      }
      const close = (ids, verdict) => { if (verdict) change(ids, { status: "closed", verdict: verdict }, plural(ids.length, "alert") + " closed as " + VERDICTS[verdict].toLowerCase()); };
      const refilter = (changes) => { ctx.setQuery(Object.assign(keep(), changes)); currentId = 0; loadList(50); };

      view.on(root, "click", async (event) => {
        const on = (sel) => event.target.closest(sel);
        let el;
        if ((el = on("[data-status]"))) refilter({ status: el.dataset.status === "active" ? undefined : el.dataset.status || "all" });
        else if ((el = on("[data-level]"))) refilter({ level: filters().level === el.dataset.level ? "" : el.dataset.level });
        else if (on("[data-rule-off]")) refilter({ rule: "" });
        else if (on("[data-more]")) loadList(rows.length + 50);
        else if ((el = on("[data-bulk]"))) change(Array.from(picked), { status: el.dataset.bulk }, "Acknowledged");
        else if (on("[data-none]")) { picked.clear(); drawRows(); }
        else if ((el = on("[data-do]"))) change([currentId], { status: el.dataset.do }, el.dataset.do === "open" ? "Reopened" : "Acknowledged");
        else if ((el = on("[data-case]"))) {
          el.disabled = true;
          try { const made = await send(view, "POST", "/api/alerts/" + currentId + "/case", { case_id: el.dataset.case }); if (!view.alive) return; ctx.toast(el.dataset.case ? "Added to the case" : "Case opened"); ctx.go(place("cases", [made.case_id])); }
          catch (error) { if (!quiet(view, error)) { el.disabled = false; $("#dt-note", root).textContent = "No case was opened: " + error.message; } }
        } else pivot(event, ctx);
      });
      view.on(root, "change", (event) => {
        const el = event.target;
        if (el.matches(".al-pick input")) { if (el.checked) picked.add(Number(el.value)); else picked.delete(Number(el.value)); drawBulk(); }
        else if (el.matches("[data-close]")) close([currentId], el.value);
        else if (el.matches("[data-bulk-close]")) close(Array.from(picked), el.value);
        else if (el.matches("[data-assign]")) change([currentId], { assignee_id: el.value ? Number(el.value) : null }, el.value ? "Assigned" : "Nobody has it now");
      });
      view.on($("#al-q", root), "input", () => { clearTimeout(timer); timer = setTimeout(() => refilter({ q: $("#al-q", root).value.trim() }), 250); });
      view.on(document, "keydown", (event) => {
        if (ctx.typing(event) || event.ctrlKey || event.metaKey || event.altKey) return;
        const i = rows.findIndex((a) => a.id === currentId), to = { j: i + 1, k: i - 1 }[event.key];
        if (to !== undefined && rows[to]) { event.preventDefault(); ctx.go(place("alerts", [rows[to].id], keep())); $('.al[data-id="' + rows[to].id + '"]', root)?.scrollIntoView({ block: "nearest" }); }
        if (event.key === "a" && i >= 0 && rows[i].status === "open") change([currentId], { status: "acknowledged" }, "Acknowledged");
        if (event.key === "x" && i >= 0) { if (!picked.delete(currentId)) picked.add(currentId); drawRows(); }
      });

      const show = (parts) => {
        const id = Number(parts[0]) || 0;
        root.firstElementChild.classList.toggle("has-detail", Boolean(id));
        if (id) loadDetail(id, !rows.length); else { currentId = 0; if (rows.length) loadList(); }
      };
      show(ctx.parts());
      loadList(50);
      const stop = refresh(view, () => { loadList(); if (currentId) loadDetail(currentId, true, true); }, 20000);
      return { leave() { stop(); clearTimeout(timer); view.end(); }, route: show };
    }
  });

  /* A field's little buttons, anywhere an event is shown. */
  function pivot(event, ctx) {
    const only = event.target.closest("[data-only]"), not = event.target.closest("[data-not]"), copied = event.target.closest("[data-copy]");
    if (copied) { copy(copied.dataset.copy, ctx.toast); return true; }
    const el = only || not;
    if (!el) return false;
    const now = ctx.pane() === "search" ? (ctx.query().get("q") || "").trim() : "", added = (not ? "not " : "") + term(el.dataset.only || el.dataset.not, el.dataset.value);
    const [where, pipe] = [now.split(/\s*\|/)[0], ""];
    ctx.go(searchFor((where ? (/\sor\s/i.test(where) ? "(" + where + ")" : where) + " and " : "") + added + pipe, ctx.pane() === "search" ? ctx.span() : {}));
    return true;
  }

  /* ═════════════════════════════════════════════ Search ═══ */
  const COMMON = ["user", "host", "ip", "src", "dst", "port", "proc", "cmd", "file", "domain", "url", "status", "dataset", "category", "action", "outcome", "code", "rule", "threat"];
  const TRY = [["Failed sign-ins by address", "outcome:failure category:authentication | stats count, dc(user) by src"], ["PowerShell that hides", "cmd:*powershell* cmd:/-w\\w*\\s+h|-enc/"],
    ["Commands run as root", "dataset:linux.sudo"], ["Known-bad addresses", "threat:*"], ["Rarest programs", "category:process | rare process.name"]];

  const search = () => ({
    title: "Search",
    sub: "Every event, by field, by words, or counted.",
    body: () => '<section class="card panel q-card"><form id="q-form" role="search"><div class="q-box"><label class="sr-only" for="q-in">Search events</label>' +
        '<textarea id="q-in" rows="1" spellcheck="false" autocomplete="off" autocapitalize="off" placeholder="user:alice outcome:failure" role="combobox" aria-expanded="false" aria-controls="q-hints" aria-autocomplete="list"></textarea>' +
        '<ul class="q-hints" id="q-hints" role="listbox" aria-label="Suggestions" hidden></ul></div><button type="submit" class="btn btn-dark">Search</button></form>' +
        '<p class="wb-error" id="q-error" role="alert" hidden></p>' +
        '<div class="q-tools" id="q-tools"></div></section>' +
      '<div id="q-out">' + "</div>",
    mount(root, ctx) {
      const view = life(), input = $("#q-in", root);
      let last = null, saved = [], facetValues = {}, running = null, hint = -1;
      const q = () => ctx.query().get("q") || "";

      function drawTools() {
        const window_ = ctx.span();
        $("#q-tools", root).innerHTML =
          (window_.from ? '<span class="q-span">' + esc(at(Number(window_.from), true)) + " to " + esc(at(Number(window_.to), true)) + ' <button type="button" data-span-off aria-label="Back to the time range above">' + icon("i-close") + "</button></span>" : "") +
          '<label class="sr-only" for="q-saved">Saved searches</label><select class="wb-field sv-select" id="q-saved"><option value="">Saved and examples…</option>' +
            (saved.length ? '<optgroup label="Saved">' + saved.map((s) => '<option value="s' + whole(s.id) + '">' + esc(s.name) + "</option>").join("") + "</optgroup>" : "") +
            '<optgroup label="Examples">' + TRY.map(([name], i) => '<option value="t' + i + '">' + esc(name) + "</option>").join("") + "</optgroup></select>" +
          (q() ? '<button type="button" class="btn btn-light btn-sm" data-save>Save</button><a class="btn btn-light btn-sm" href="' + esc(place("detections", ["new"], { q: q() })) + '">Make it a detection</a>' : "") +
          (last && last.events.length ? '<button type="button" class="btn btn-light btn-sm" data-export="csv">CSV</button><button type="button" class="btn btn-light btn-sm" data-export="json">JSON</button>' : "") +
          (saved.some((s) => s.query === q() && q()) ? '<button type="button" class="btn btn-light btn-sm" data-unsave="' + saved.find((s) => s.query === q()).id + '">Forget this one</button>' : "");
      }
      const fit = () => { input.style.height = "auto"; input.style.height = Math.min(160, input.scrollHeight + 2) + "px"; };

      async function run(before) {
        const box = $("#q-out", root), error = $("#q-error", root), window_ = ctx.span();
        if (!before) { input.value = q(); fit(); error.hidden = true; input.removeAttribute("aria-invalid"); if (!last) box.innerHTML = '<section class="card panel">' + bars(8) + "</section>"; box.setAttribute("aria-busy", "true"); }
        const p = new URLSearchParams(window_.from ? { q: q(), from: window_.from, to: window_.to } : { q: q(), hours: String(hours()) });
        p.set("limit", "50");
        if (before) p.set("before", before.join("."));
        const mine = running = {};
        try {
          const found = await get(view, "/api/search?" + p);
          if (!view.alive || running !== mine) return;
          if (before) { last.events = last.events.concat(found.events); last.next = found.next; more(found); return; }
          last = found;
          facetValues = found.facets || {};
          box.removeAttribute("aria-busy");
          box.innerHTML = results(found);
          if (whole(found.total)) columns($("#q-chart", root), { from: found.from, to: found.to, step: found.step, rows: volumeRows(found.histogram), keys: VOLUME_KEYS, height: 76, label: plural(found.total, "event") + " over time",
            onPick: (a, b) => ctx.go(searchFor(q(), { from: a, to: b })) });
          drawTools();
        } catch (wrong) {
          if (quiet(view, wrong) || running !== mine) return;
          box.removeAttribute("aria-busy");
          if (wrong.code === "query") {
            input.setAttribute("aria-invalid", "true");
            error.innerHTML = esc(wrong.message[0].toUpperCase() + wrong.message.slice(1)) + (Number.isInteger(wrong.at) && q() ? '<code class="q-at">' + esc(q().slice(0, wrong.at)) + "<mark>" + (esc(q().slice(wrong.at, wrong.at + 12)) || "&nbsp;") + "</mark>" + esc(q().slice(wrong.at + 12)) + "</code>" : "");
            error.hidden = false;
            box.innerHTML = ""; last = null; drawTools();
          } else failed(box, wrong, () => run());
        }
      }
      const marks = () => { try { return wordsIn(E.parseQuery(q()).where); } catch (_) { return []; } };
      function more(found) {
        const words = marks();
        $(".evs", root).insertAdjacentHTML("beforeend", found.events.map((e) => eventRow(e, false, words)).join(""));
        const button = $("[data-older]", root);
        if (button && !found.next) button.remove(); else if (button) button.disabled = false;
      }
      function results(r) {
        const head = '<section class="card panel"><div class="panel-head"><h4>' + (r.capped ? "More than " : "") + plural(r.total, "event") + '</h4><span class="wb-hint push">' + whole(r.took_ms) + " ms</span></div>" + (whole(r.total) ? '<div id="q-chart"></div>' : emptyState("Nothing matches", q() ? "Try a longer time range, or fewer words." : "No events in this window.")) + "</section>";
        if (r.stats) return head + stats(r.stats);
        if (!whole(r.total)) return head;
        const words = marks();
        return head + '<div class="q-grid"><details class="card panel facet-fold"' + (ctx.wide() ? " open" : "") + '><summary>Common values</summary><div class="facets">' + Object.entries(r.facets || {}).map(([name, values]) => { const most = values[0][1];
            return "<div><h5>" + esc(FIELD_NAMES[name] || name) + "</h5><ul>" + values.map(([v, n]) => '<li><button type="button" data-only="' + esc(name) + '" data-value="' + esc(v) + '" title="Only ' + esc(v) + '"><span>' + esc(v) + "</span><em>" + compact(n) + '</em><i style="width:' + Math.round((n / most) * 100) + '%"></i></button>' +
              '<button type="button" class="out" data-not="' + esc(name) + '" data-value="' + esc(v) + '" aria-label="' + esc("Leave out " + v) + '" title="Leave out">' + icon("i-minus") + "</button></li>").join("") + "</ul></div>"; }).join("") + "</div></details>" +
          '<section class="card panel" aria-label="Events"><div class="evs">' + r.events.map((e) => eventRow(e, false, words)).join("") + "</div>" + (r.next ? '<button type="button" class="btn btn-light btn-sm more" data-older>Older events</button>' : "") + "</section></div>";
      }
      function stats(s) {
        const n = whole(s.groups), first = s.columns[n], most = Math.max(1, ...s.rows.map((r) => Number(r[n]) || 0));
        return '<section class="card panel"><div class="table-wrap"><table class="table sv-table stats"><thead><tr>' + s.columns.map((c, i) => "<th" + (i >= n ? ' class="fig"' : "") + ">" + esc(FIELD_NAMES[c] || c) + "</th>").join("") + (n ? "<th><span class=\"sr-only\">" + esc(first) + " as a bar</span></th>" : "") + "</tr></thead><tbody>" +
          s.rows.map((row) => "<tr>" + row.map((v, i) => '<td data-label="' + esc(s.columns[i]) + '"' + (i >= n ? ' class="fig mono"' : "") + ">" + (i < n ? '<button type="button" class="wb-link" data-only="' + esc(s.columns[i]) + '" data-value="' + esc(v) + '">' + esc(v) + "</button>" : v === null ? "n/a" : esc(typeof v === "number" ? v.toLocaleString("en") : v)) + "</td>").join("") +
            (n ? '<td class="stat-bar" data-label=""><i style="width:' + Math.round(((Number(row[n]) || 0) / most) * 100) + '%"></i></td>' : "") + "</tr>").join("") + "</tbody></table></div>" + (s.rows.length ? "" : emptyState("No groups", "No event has the fields this counts by.")) + "</section>";
      }

      /* ── suggestions: a field's name, then the values it has. The common values are at hand; the rest
         are asked for, as the search anyone could write: field:start* | top 8 field ── */
      let asking = 0;
      async function values(field, start) {
        const mine = ++asking;
        await new Promise((done) => setTimeout(done, 140));
        if (mine !== asking || !view.alive) return;
        const one = (E.aliases[field.toLowerCase()] || [field])[0];
        try {
          const found = await get(view, "/api/search?" + new URLSearchParams({ q: one + ":" + (start ? start + "*" : "*") + " | top 8 " + one, hours: String(hours()) }));
          if (mine !== asking || !found.stats) return;
          facetValues[one] = found.stats.rows.concat(list(facetValues[one]).filter(([v]) => !found.stats.rows.some((r) => r[0] === v)));
          suggest(true);
        } catch (_) { /* a field nobody has: nothing to suggest */ }
      }
      function suggest(answered) {
        const upto = input.value.slice(0, input.selectionStart), word = /(?:^|[\s(])(?:not\s+)?([\w.@-]*)(:?)([^\s()"]*)$/.exec(upto);
        const box = $("#q-hints", root);
        let found = [];
        if (word && document.activeElement === input) {
          const [, name, colon, value] = word;
          if (colon) {
            const fields = E.aliases[name.toLowerCase()] || [name], seen = new Set();
            fields.forEach((f) => list(facetValues[f]).forEach(([v]) => { if (v.startsWith(value.toLowerCase()) && v !== value) seen.add(v); }));
            found = Array.from(seen).slice(0, 7).map((v) => ({ label: v, put: E.exact(v) + " ", cut: value.length }));
            if (answered !== true && found.length < 4 && /^[\w.@:-]*$/.test(value)) values(name, value);
          } else if (name) found = COMMON.filter((f) => f.startsWith(name.toLowerCase()) && f !== name).slice(0, 7).map((f) => ({ label: f + ":", put: f + ":", cut: name.length, note: list(E.aliases[f])[0] }));
        }
        hint = -1;
        box.hidden = !found.length;
        input.setAttribute("aria-expanded", String(Boolean(found.length)));
        input.removeAttribute("aria-activedescendant");
        box.innerHTML = found.map((h, i) => '<li role="option" id="q-hint-' + i + '" data-put="' + esc(h.put) + '" data-cut="' + h.cut + '"><span class="mono">' + esc(h.label) + "</span>" + (h.note ? "<small>" + esc(h.note) + "</small>" : "") + "</li>").join("");
      }
      const closeHints = () => { $("#q-hints", root).hidden = true; input.setAttribute("aria-expanded", "false"); hint = -1; };
      function take(li) {
        const end = input.selectionStart, start = end - Number(li.dataset.cut);
        input.setRangeText(li.dataset.put, start, end, "end");
        input.focus(); fit(); suggest();
      }
      const submit = () => { closeHints(); const next = searchFor(input.value.trim(), ctx.span()); if (location.hash === next) run(); else ctx.go(next); };

      view.on(input, "input", () => { fit(); asking += 1; suggest(); });
      view.on(input, "blur", () => setTimeout(closeHints, 120));
      view.on(input, "keydown", (event) => {
        const items = $$("#q-hints li", root), open = !$("#q-hints", root).hidden;
        if (open && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
          event.preventDefault();
          hint = (hint + (event.key === "ArrowDown" ? 1 : items.length + (hint < 0 ? 0 : -1))) % items.length;
          items.forEach((li, i) => li.setAttribute("aria-selected", String(i === hint)));
          input.setAttribute("aria-activedescendant", "q-hint-" + hint);
        } else if (open && (event.key === "Tab" || event.key === "Enter") && hint >= 0) { event.preventDefault(); take(items[hint]); }
        else if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); submit(); }
        else if (event.key === "Escape" && open) { event.stopPropagation(); closeHints(); }
      });
      view.on($("#q-hints", root), "pointerdown", (event) => { const li = event.target.closest("li"); if (li) { event.preventDefault(); take(li); } });
      view.on($("#q-form", root), "submit", (event) => { event.preventDefault(); submit(); });
      view.on(root, "change", (event) => {
        if (event.target.id !== "q-saved" || !event.target.value) return;
        const kind = event.target.value[0], id = Number(event.target.value.slice(1));
        const chosen = kind === "t" ? { query: TRY[id][1] } : saved.find((s) => s.id === id);
        ctx.go(searchFor(chosen.query));
      });
      view.on(root, "click", async (event) => {
        const on = (sel) => event.target.closest(sel);
        let el;
        if (on("[data-span-off]")) ctx.go(searchFor(q()));
        else if ((el = on("[data-older]"))) { el.disabled = true; run(last.next); }
        else if ((el = on("[data-export]"))) download(el.dataset.export, last.events);
        else if (on("[data-save]")) {
          const box = $("#q-tools", root);
          box.innerHTML = '<form class="q-save"><label class="sr-only" for="q-name">Name</label><input class="wb-field" id="q-name" maxlength="120" required placeholder="A name for this search"><button class="btn btn-dark btn-sm">Save</button><button type="button" class="btn btn-light btn-sm" data-cancel>Cancel</button></form>';
          $("#q-name", box).focus();
        } else if (on("[data-cancel]")) drawTools();
        else if ((el = on("[data-unsave]"))) { await send(view, "DELETE", "/api/searches/" + el.dataset.unsave).catch(() => {}); loadSaved(); }
        else pivot(event, ctx);
      });
      view.on(root, "submit", async (event) => {
        if (!event.target.matches(".q-save")) return;
        event.preventDefault();
        try { await send(view, "POST", "/api/searches", { name: $("#q-name", root).value, query: q(), hours: hours() }); ctx.toast("Search saved"); loadSaved(); }
        catch (error) { if (!quiet(view, error)) ctx.toast("Not saved: " + error.message); }
      });
      async function loadSaved() { try { saved = objects(await get(view, "/api/searches")); } catch (_) { saved = []; } if (view.alive) drawTools(); }
      drawTools(); loadSaved(); run();
      if (!q() && ctx.wide()) input.focus({ preventScroll: true });
      return { leave() { view.end(); }, route() { last = null; run(); drawTools(); } };
    }
  });

  /* A cell a spreadsheet would run as a formula starts with a quote instead. */
  const csvCell = (v) => { const s = text(v).replace(/\r?\n/g, " "); return '"' + (/^[=+\-@\t]/.test(s) ? "'" + s : s).replace(/"/g, '""') + '"'; };
  function download(kind, events) {
    let body;
    if (kind === "json") body = JSON.stringify(events.map((e) => Object.assign({ "@timestamp": new Date(e.t).toISOString(), message: e.message, rules: e.rules }, e.fields)), null, 2);
    else {
      const names = Array.from(new Set(events.flatMap((e) => Object.keys(e.fields)))).sort();
      body = ["@timestamp"].concat(names, "message").map(csvCell).join(",") + "\r\n" + events.map((e) => [new Date(e.t).toISOString()].concat(names.map((n) => e.fields[n] || ""), e.message).map(csvCell).join(",")).join("\r\n");
    }
    const link = document.createElement("a"), url = URL.createObjectURL(new Blob([body], { type: kind === "json" ? "application/json" : "text/csv" }));
    link.href = url; link.download = "events." + kind; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  /* ═════════════════════════════════════════════ Detections ═══ */
  const SOURCES_OF = { platform: "IntelPulse", search: "A search", sigma: "Sigma" };
  function inWords(rule, titles) {
    const names = (ids) => ids.map((id) => "<b>" + esc(titles.get(id) || id) + "</b>"), grouped = list(rule.group_by).map((g) => esc((FIELD_NAMES[g] || g).toLowerCase())).join(" and ");
    const within = " within " + seconds(rule.window), same = grouped ? " for the same " + grouped : "";
    if (rule.type === "event_count") return number(rule.at_least) + " or more of " + names(rule.bases).join(" or ") + same + within + ".";
    if (rule.type === "value_count") return number(rule.at_least) + " or more different " + esc((FIELD_NAMES[rule.field] || rule.field).toLowerCase()) + " values in " + names(rule.bases).join(" or ") + same + within + ".";
    if (rule.type === "value_sum") return "The " + esc(rule.field) + " of " + names(rule.bases).join(" or ") + " adds up to " + number(rule.at_least) + " or more" + same + within + ".";
    return objects(rule.steps).map((s) => (whole(s.need) > 1 ? number(s.need) + " × " : "") + names([s.rule])[0]).join(rule.type === "temporal_ordered" ? ", then " : " and ") + same + within + ".";
  }

  const detections = () => ({
    title: "Detections",
    sub: "The rules that turn events into alerts.",
    wide: true,
    actions: '<a class="btn btn-dark btn-sm" href="#/console/detections/new">' + "New detection</a>",
    body: () => '<div class="tabs" role="group" aria-label="View"><a href="#/console/detections" data-tab="rules">Rules</a><a href="#/console/detections/coverage" data-tab="coverage">ATT&amp;CK coverage</a></div><div id="dn-body"></div>',
    mount(root, ctx) {
      const view = life();
      let rules = [], titles = new Map(), current = "", q = "", level = "", show = "all";
      const canEdit = ctx.admin();

      const shown = () => rules.filter((r) => (!level || r.level === level) && (show === "all" || (show === "off" ? !r.enabled : show === "own" ? !r.builtin : whole(r.alerts_7d) > 0)) &&
        (!q || (r.title + " " + r.id + " " + r.techniques.map((t) => t.id + " " + t.name + " " + t.tactic).join(" ")).toLowerCase().includes(q)));
      const row = (r) => '<li class="al' + (r.enabled ? "" : " done") + '" data-id="' + esc(r.id) + '"><a href="' + esc(place("detections", [r.id])) + '"' + (r.id === current ? ' aria-current="true"' : "") + ">" + badge(r.level) + "<b>" + esc(r.title) + "</b>" +
        '<span class="al-who">' + esc(r.techniques.map((t) => t.id).join(" · ") || "no technique") + '</span><span class="al-meta">' + (r.enabled ? (whole(r.alerts_7d) ? plural(r.alerts_7d, "alert") + " in 7 days" : "quiet for 7 days") : "off") + (r.builtin ? "" : " · yours") + (list(r.exceptions).length ? " · " + plural(r.exceptions.length, "exception") : "") + "</span></a></li>";

      function drawList() {
        const found = shown(), box = $("#sp-rows", root);
        if (!box) return;
        box.removeAttribute("aria-busy");
        box.innerHTML = found.length ? '<ul class="al-list">' + found.map(row).join("") + "</ul>" : emptyState("No rule matches", "Try another word or level.");
        $("#dn-count", root).textContent = plural(found.length, "rule") + ", " + number(found.filter((r) => r.enabled).length) + " on";
      }
      function frame() {
        $("#dn-body", root).innerHTML = SPLIT("Rules", '<div class="split-tools"><label class="sr-only" for="dn-q">Filter rules</label><input class="wb-field" id="dn-q" type="search" placeholder="Title or technique" value="' + esc(q) + '" autocomplete="off">' +
          '<label class="sr-only" for="dn-level">Level</label><select class="wb-field sv-select" id="dn-level"><option value="">Any level</option>' + LEVELS.map((l) => "<option" + (l === level ? " selected" : "") + ">" + l + "</option>").join("") + "</select>" +
          '<label class="sr-only" for="dn-show">Show</label><select class="wb-field sv-select" id="dn-show">' + [["all", "All rules"], ["fired", "Fired in 7 days"], ["own", "Yours"], ["off", "Turned off"]].map(([v, l]) => '<option value="' + v + '"' + (v === show ? " selected" : "") + ">" + l + "</option>").join("") + '</select><p class="wb-hint" id="dn-count"></p></div>');
      }

      function detail(r) {
        const query = r.where ? E.write(r.where) : "";
        const exceptions = list(r.exceptions);
        return back("detections", "Rules") + '<header class="dt-head"><div class="dt-line">' + badge(r.level) + '<span class="st ' + (r.enabled ? "acknowledged" : "closed") + '">' + (r.enabled ? "On" : "Off") + '</span><span class="mono dt-id">' + esc(r.id) + "</span></div><h4>" + esc(r.title) + '</h4><p class="dt-what">' + esc(r.description || "A search saved as a detection.") + "</p>" +
            '<div class="dt-acts">' + (canEdit ? '<button type="button" class="btn ' + (r.enabled ? "btn-light" : "btn-dark") + ' btn-sm" data-enable="' + !r.enabled + '">' + (r.enabled ? "Turn off" : "Turn on") + "</button>" +
              '<select class="wb-field sv-select" data-set-level aria-label="Level">' + LEVELS.map((l) => '<option value="' + l + '"' + (l === r.level ? " selected" : "") + ">" + l + (l === r.default_level ? " (its own)" : "") + "</option>").join("") + "</select>" : "") +
              '<a class="btn btn-light btn-sm" href="' + esc(place("alerts", [], { status: "all", rule: r.id })) + '">' + plural(r.alerts_7d, "alert") + " in 7 days</a>" +
              (canEdit && !r.builtin ? '<button type="button" class="btn btn-light btn-sm" data-delete>Delete</button>' : "") + '</div><p class="wb-hint" id="dt-note" role="status"></p></header>' +
          '<section class="dt-sec"><h5>It looks for</h5>' + (r.kind === "correlation" ? '<p class="logic">' + inWords(r, titles) + "</p>" : r.kind === "platform" ? '<p class="logic">Something the server notices by itself, not an event.</p>'
            : '<pre class="logic-q"><code>' + esc(query) + "</code></pre>" + '<div class="wb-row"><a class="btn btn-light btn-sm" href="' + esc(searchFor(query)) + '">Search for it</a></div>') +
            (list(r.group_by).length ? '<p class="wb-hint">One alert for each ' + esc(list(r.group_by).map((g) => (FIELD_NAMES[g] || g).toLowerCase()).join(", ")) + "; repeats within " + seconds(r.fold) + " join it.</p>" : "") + "</section>" +
          (objects(r.techniques).length ? '<section class="dt-sec"><h5>ATT&amp;CK</h5><div class="wb-chips">' + r.techniques.map(technique).join("") + "</div></section>" : "") +
          (list(r.respond).length ? '<section class="dt-sec"><h5>What to do when it fires</h5><ol class="steps">' + r.respond.map((s) => "<li>" + esc(s) + "</li>").join("") + "</ol></section>" : "") +
          (r.kind === "platform" ? "" : '<section class="dt-sec"><h5>Exceptions</h5>' + (exceptions.length ? '<ul class="exc">' + exceptions.map((e, i) => '<li><code class="mono">' + esc(e.query) + "</code><small>" + esc([e.note, e.by].filter(Boolean).join(" · ")) + "</small>" + (canEdit ? '<button type="button" class="round-btn" data-exc-off="' + i + '" aria-label="Remove this exception">' + icon("i-close") + "</button>" : "") + "</li>").join("") + "</ul>" : '<p class="wb-hint">None. An exception is a search: events it matches never raise this alert.</p>') +
            (canEdit ? '<form class="exc-new"><label class="sr-only" for="exc-q">Events to leave out</label><input class="wb-field mono" id="exc-q" required maxlength="2000" placeholder="src:10.20.0.0/16" spellcheck="false" autocomplete="off"><label class="sr-only" for="exc-n">Why</label><input class="wb-field" id="exc-n" maxlength="300" placeholder="Why" autocomplete="off"><button class="btn btn-light btn-sm">Add</button></form>' : "") + "</section>") +
          (list(r.falsepositives).length ? '<section class="dt-sec"><h5>Harmless when</h5><ul class="plain">' + r.falsepositives.map((f) => "<li>" + esc(f) + "</li>").join("") + "</ul></section>" : "") +
          (list(r.references).length ? '<section class="dt-sec"><h5>Read more</h5><ul class="plain">' + r.references.map((u) => (safeUrl(u) ? '<li><a class="wb-link" target="_blank" rel="noopener noreferrer" href="' + esc(safeUrl(u)) + '">' + esc(u.replace(/^https?:\/\//, "")) + "</a></li>" : "")).join("") + "</ul></section>" : "") +
          '<p class="wb-hint dt-from">From ' + esc(SOURCES_OF[r.source] || r.source || "the built-in pack") + (r.author ? ", by " + esc(r.author) : "") + ".</p>";
      }

      function composer() {
        const given = ctx.query().get("q") || "";
        return back("detections", "Rules") + '<header class="dt-head"><h4>New detection</h4><p class="dt-what">Write what to look for as a search. Try it on the last days before you keep it.</p></header>' +
          '<form id="nr" class="nr"><div class="tabs small" role="group" aria-label="Written as"><button type="button" data-as="query" aria-pressed="true">A search</button><button type="button" data-as="sigma" aria-pressed="false">Sigma</button></div>' +
          '<div data-part="query"><label class="label-xs" for="nr-t">Title</label><input class="wb-field" id="nr-t" maxlength="200" minlength="3" placeholder="Curl run as root">' +
            '<label class="label-xs" for="nr-q">It looks for</label><textarea class="wb-field mono" id="nr-q" rows="3" maxlength="4000" spellcheck="false" placeholder="cmd:*curl* and user.target.name:root">' + esc(given) + "</textarea>" +
            '<div class="sv-grid"><div><label class="label-xs" for="nr-l">Level</label><select class="wb-field" id="nr-l">' + LEVELS.map((l) => "<option" + (l === "medium" ? " selected" : "") + ">" + l + "</option>").join("") + "</select></div>" +
            '<div><label class="label-xs" for="nr-g">One alert for each</label><select class="wb-field" id="nr-g">' + [["", "host, person and address"], ["host.name", "host"], ["user.name", "person"], ["source.ip", "address"]].map(([v, l]) => '<option value="' + v + '">' + l + "</option>").join("") + "</select></div></div></div>" +
          '<div data-part="sigma" hidden><label class="label-xs" for="nr-s">Sigma rule</label><textarea class="wb-field mono" id="nr-s" rows="14" maxlength="64000" spellcheck="false" placeholder="title: …&#10;logsource: …&#10;detection: …"></textarea><p class="wb-hint">Paste a rule from SigmaHQ as it is. Most load; the ones that cannot say why.</p></div>' +
          '<div class="dt-acts"><button type="button" class="btn btn-light btn-sm" data-try>Try it on ' + lookbehind(hours()) + "</button>" + (canEdit ? '<button class="btn btn-dark btn-sm">Keep it</button>' : '<span class="wb-hint">Only an admin can keep a rule.</span>') + '</div><p class="wb-error" id="nr-e" role="alert" hidden></p><div id="nr-out" aria-live="polite"></div></form>';
      }
      const written = () => ($('[data-part="sigma"]', root).hidden ? { title: $("#nr-t", root).value.trim() || "Untitled rule", query: $("#nr-q", root).value.trim(), level: $("#nr-l", root).value, group_by: $("#nr-g", root).value ? [$("#nr-g", root).value] : [] } : { sigma: $("#nr-s", root).value });
      const complain = (error) => { const box = $("#nr-e", root); if (box) { box.textContent = error ? error.message[0].toUpperCase() + error.message.slice(1) : ""; box.hidden = !error; } };
      async function attempt() {
        const out = $("#nr-out", root);
        out.innerHTML = bars(3); complain(null);
        try {
          const found = await send(view, "POST", "/api/rules/try?hours=" + hours(), written());
          if (!view.alive) return;
          out.innerHTML = '<p class="nr-found"><b>' + plural(found.alert_count, "alert") + "</b> from " + plural(found.events, "event") + " in " + lookbehind(found.hours) + ". " +
            (whole(found.alert_count) > 20 ? "That is a lot: narrow it, or it will be ignored." : whole(found.alert_count) ? "Look at a few before you keep it." : "It would have stayed quiet.") + "</p>" +
            (objects(found.alerts).length ? '<ul class="al-list tight">' + found.alerts.slice(0, 8).map((a) => "<li>" + time(a.first) + '<span class="mono">' + esc(groupText(a.group)) + "</span><em>" + plural(a.count, "event") + "</em></li>").join("") + "</ul>" : "");
        } catch (error) { if (!quiet(view, error)) { out.innerHTML = ""; complain(error); } }
      }

      function coverage() {
        const per = TACTICS.map(() => new Map());
        rules.forEach((r) => r.techniques.forEach((t) => t.tactics.forEach((tactic) => {
          const i = TACTICS.indexOf(tactic), top = t.id.split(".")[0];
          if (i < 0) return;
          if (!per[i].has(top)) per[i].set(top, { id: top, name: E.describe(top).name, rules: new Map(), alerts: 0 });
          const cell = per[i].get(top);
          if (!cell.rules.has(r.id)) { cell.rules.set(r.id, r); cell.alerts += whole(r.alerts_7d); }
        })));
        const most = Math.max(1, ...per.flatMap((m) => Array.from(m.values(), (c) => c.alerts))), covered = new Set(per.flatMap((m) => Array.from(m.keys()))), named = new Set(rules.flatMap((r) => r.techniques.map((t) => t.id)));
        $("#dn-body", root).innerHTML = '<section class="card panel"><div class="panel-head"><h4>' + plural(named.size, "technique") + " covered" + (named.size > covered.size ? ", shown as " + number(covered.size) + " with their sub-techniques" : "") + "</h4>" + '<ul class="ch-key push"><li><i class="cov0"></i>A rule watches</li><li><i class="ramp1"></i>Seen this week</li><li><i class="ramp5"></i>Seen most</li></ul></div>' +
          '<div class="cov" tabindex="0" role="group" aria-label="Techniques by tactic, scrollable">' + TACTICS.map((tactic, i) => '<div class="cov-col"><h5>' + esc(tactic) + "<em>" + per[i].size + "</em></h5>" + Array.from(per[i].values()).sort((a, b) => b.alerts - a.alerts || (a.id < b.id ? -1 : 1)).map((c) =>
            '<a class="cov-cell ' + (c.alerts ? "ramp" + Math.max(1, Math.ceil((c.alerts / most) * 5)) : "cov0") + '" href="' + esc(place("detections", c.rules.size === 1 ? [Array.from(c.rules.keys())[0]] : [], c.rules.size === 1 ? {} : { find: c.id })) + '" title="' + esc(Array.from(c.rules.values(), (r) => r.title).join("\n")) + '"><b>' + esc(c.name) + "</b><span>" + esc(c.id) + " · " + plural(c.rules.size, "rule") + (c.alerts ? " · " + plural(c.alerts, "alert") : "") + "</span></a>").join("") + (per[i].size ? "" : '<p class="wb-hint">No rule yet</p>') + "</div>").join("") +
          '</div><p class="wb-hint">ATT&amp;CK Enterprise ' + esc(E.attack.version) + ". A technique with no cell has no rule here: that is a gap to know about, not a promise that nothing happened.</p></section>";
      }

      function draw(parts) {
        const first = parts[0] || "";
        $$("[data-tab]", root).forEach((a) => { if ((a.dataset.tab === "coverage") === (first === "coverage")) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current"); });
        if (first === "coverage") { current = ""; coverage(); return; }
        if (ctx.query().get("find")) { q = ctx.query().get("find").toLowerCase(); }
        if (!$(".split", root)) frame();
        $(".split", root).classList.toggle("has-detail", Boolean(first));
        const box = $("#sp-detail", root);
        if (first === "new") { current = ""; drawList(); box.innerHTML = composer(); if (!ctx.query().get("q")) $("#nr-t", root).focus({ preventScroll: true }); else attempt(); return; }
        const list_ = shown(), r = rules.find((x) => x.id === first) || (first ? null : ctx.wide() ? list_[0] : null);
        current = r ? r.id : "";
        drawList();
        box.scrollTop = 0;
        box.innerHTML = r ? detail(r) : first ? back("detections", "Rules") + emptyState("No such rule", "It may have been deleted.") : emptyState("No rule chosen", "Pick one to see what it looks for.");
      }
      async function load() {
        try {
          rules = objects(await get(view, "/api/rules"));
          if (!view.alive) return;
          titles = new Map(E.rules.concat(rules).map((r) => [r.id, r.title]));
          rules.sort((a, b) => LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level) || whole(b.alerts_7d) - whole(a.alerts_7d) || (a.title < b.title ? -1 : 1));
          draw(ctx.parts());
        } catch (error) { if (!quiet(view, error)) failed($("#dn-body", root), error, load); }
      }
      async function tune(body, said) {
        try { await send(view, "PATCH", "/api/rules/" + encodeURIComponent(current), body); if (!view.alive) return; ctx.toast(said); await load(); }
        catch (error) { if (!quiet(view, error)) $("#dt-note", root).textContent = "Not changed: " + error.message; }
      }
      const now = () => rules.find((r) => r.id === current);
      view.on(root, "click", async (event) => {
        const on = (sel) => event.target.closest(sel);
        let el;
        if ((el = on("[data-enable]"))) tune({ enabled: el.dataset.enable === "true" }, el.dataset.enable === "true" ? "On, from the next event" : "Off");
        else if ((el = on("[data-exc-off]"))) tune({ exceptions: now().exceptions.filter((_, i) => i !== Number(el.dataset.excOff)).map((e) => ({ query: e.query, note: e.note || "" })) }, "Exception removed");
        else if ((el = on("[data-delete]"))) {
          if (el.dataset.armed !== "1") { el.dataset.armed = "1"; el.textContent = "Press again to delete"; return; }
          try { await send(view, "DELETE", "/api/rules/" + encodeURIComponent(current)); ctx.toast("Deleted"); await load(); ctx.go("#/console/detections"); }
          catch (error) { if (!quiet(view, error)) $("#dt-note", root).textContent = error.message; }
        } else if ((el = on("[data-as]"))) {
          $$("[data-as]", root).forEach((b) => b.setAttribute("aria-pressed", String(b === el)));
          $$("[data-part]", root).forEach((p) => { p.hidden = p.dataset.part !== el.dataset.as; });
        } else if (on("[data-try]")) attempt();
      });
      view.on(root, "change", (event) => {
        if (event.target.matches("[data-set-level]")) tune({ level: event.target.value === now().default_level ? null : event.target.value }, "Level changed");
        if (event.target.id === "dn-level") { level = event.target.value; drawList(); }
        if (event.target.id === "dn-show") { show = event.target.value; drawList(); }
      });
      view.on(root, "input", (event) => { if (event.target.id === "dn-q") { q = event.target.value.trim().toLowerCase(); drawList(); } });
      view.on(root, "submit", async (event) => {
        event.preventDefault();
        if (event.target.matches(".exc-new")) tune({ exceptions: now().exceptions.map((e) => ({ query: e.query, note: e.note || "" })).concat([{ query: $("#exc-q", root).value.trim(), note: $("#exc-n", root).value.trim() }]) }, "Exception added");
        else if (event.target.id === "nr") {
          complain(null);
          try { const made = await send(view, "POST", "/api/rules", written()); if (!view.alive) return; ctx.toast("Detection added: it runs from now on"); await load(); ctx.go(place("detections", [made.id])); }
          catch (error) { if (!quiet(view, error)) complain(error); }
        }
      });
      $("#dn-body", root).innerHTML = '<section class="card panel">' + bars(8) + "</section>";
      load();
      return { leave() { view.end(); }, route: draw };
    }
  });

  /* ═════════════════════════════════════════════ Entities ═══ */
  const entities = () => ({
    title: "Entities",
    sub: "The hosts, people and addresses your alerts name, riskiest first.",
    wide: true,
    body: () => SPLIT("Entities", '<div class="split-tools"><div class="seg" role="group" aria-label="Kind">' + [["", "All"], ["host", "Hosts"], ["user", "People"], ["ip", "Addresses"]].map(([v, l]) => '<button type="button" data-kind="' + v + '">' + l + "</button>").join("") + "</div>" +
      '<label class="sr-only" for="en-q">Filter entities</label><input class="wb-field" id="en-q" type="search" placeholder="Part of a name" autocomplete="off" spellcheck="false"></div>'),
    mount(root, ctx) {
      const view = life();
      let rows = [], current = ["", ""], timer = 0;
      const kind = () => ctx.query().get("kind") || "";
      const same = (e) => e.kind === current[0] && e.name.toLowerCase() === current[1].toLowerCase();
      function drawList() {
        $$("[data-kind]", root).forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.kind === kind())));
        const box = $("#sp-rows", root);
        box.removeAttribute("aria-busy");
        paint(box, rows.length ? '<ul class="al-list en">' + rows.map((e) => '<li class="al"><a href="' + esc(place("entities", [e.kind, e.name], { kind: kind() })) + '"' + (same(e) ? ' aria-current="true"' : "") + '><span class="en-ic">' + icon(KIND_ICON[e.kind]) + "</span><b>" + esc(e.name) + '</b><span class="en-risk">' + whole(e.risk) + "</span>" + meter(e.risk, "Risk " + whole(e.risk) + " of 100") +
          '<span class="al-meta">' + plural(e.alerts, "alert") + ", " + (whole(e.open) ? number(e.open) + " open" : "all closed") + " · " + agoTag(e.last) + "</span></a></li>").join("") + "</ul>" : emptyState("Nothing to show", $("#en-q", root).value ? "No name matches." : "No alert has named anything in seven days."));
      }
      async function loadList() {
        const p = new URLSearchParams({ limit: "200" });
        if (kind()) p.set("kind", kind());
        if ($("#en-q", root).value.trim()) p.set("q", $("#en-q", root).value.trim());
        try {
          rows = objects(await get(view, "/api/entities?" + p));
          if (!view.alive) return;
          drawList();
          if (!current[0] && rows.length && ctx.wide()) loadDetail([rows[0].kind, rows[0].name]);
          else if (!current[0]) $("#sp-detail", root).innerHTML = emptyState("Nothing chosen", "Pick one to see why it is at risk.");
        } catch (error) { if (!quiet(view, error)) failed($("#sp-rows", root), error, loadList); }
      }
      async function loadDetail(next) {
        const changed = current.join("\n") !== next.join("\n");
        current = next;
        if (rows.length) drawList();
        const box = $("#sp-detail", root);
        if (changed && $(".dt-head", box) === null) box.innerHTML = bars(6);
        try {
          const e = await get(view, "/api/entity?" + new URLSearchParams({ kind: next[0], name: next[1] }));
          if (!view.alive || current !== next) return;
          paint(box, detail(e));
          if (changed) box.scrollTop = 0;
          if (whole(e.events)) columns($("#en-chart", root), { from: Date.now() - 7 * DAY, to: Date.now(), step: e.step, rows: volumeRows(e.histogram), keys: VOLUME_KEYS, height: 72, label: plural(e.events, "event") + " in seven days",
            onPick: (a, b) => ctx.go(searchFor(query(e), { from: a, to: b })) });
        } catch (error) { if (!quiet(view, error)) box.innerHTML = back("entities", "Entities") + emptyState("Nothing here names it", esc(error.message)); }
      }
      const query = (e) => ({ host: "host", user: "user", ip: "ip" })[e.kind] + ":" + E.exact(e.name);
      function detail(e) {
        const parts = objects(e.risk.parts), score = whole(e.risk.score);
        const why = !parts.length ? "No alert counts against it." : score >= 80 ? "Treat it as compromised until shown otherwise." : score >= 50 ? "Several things point at it. Look today." : score >= 25 ? "Worth a look when there is time." : "Little points at it.";
        return back("entities", "Entities") + '<header class="dt-head en-head"><div class="en-score"><b>' + score + "</b><span>risk, of 100</span></div><div><div class=\"dt-line\"><span class=\"st\">" + icon(KIND_ICON[e.kind]) + esc(KIND[e.kind] || "") + "</span></div><h4>" + esc(e.name) + '</h4><p class="dt-what">' + why + "</p>" +
            '<div class="dt-acts"><a class="btn btn-dark btn-sm" href="' + esc(searchFor(query(e), { h: 168 })) + '">Its ' + plural(e.events, "event") + '</a><a class="btn btn-light btn-sm" href="' + esc(place("alerts", [], { status: "all", q: e.name })) + '">Its alerts</a>' +
            (e.kind === "ip" && !E.isPrivate(e.name) ? '<button type="button" class="btn btn-light btn-sm" data-lookup="' + esc(e.name) + '">Look it up</button>' : "") + "</div></div></header>" +
          (parts.length ? '<section class="dt-sec"><h5>Why ' + score + '</h5><ul class="why">' + parts.map((p) => "<li><span>" + esc(p.title) + "</span>" + badge(p.level) + "<small>" + agoTag(p.last) + '</small><span class="tally-bar"><i class="lv-' + esc(p.level) + '" style="width:' + Math.round(p.p * 100) + '%"></i></span><b class="mono">' + Math.round(p.p * 100) + "%</b></li>").join("") + "</ul>" +
            '<p class="wb-hint">Each kind of alert counts once, at its strongest, and halves every two days. Together: 100 × (1 − ' + parts.slice(0, 4).map((p) => (1 - p.p).toFixed(2)).join(" × ") + (parts.length > 4 ? " × …" : "") + ") = " + score + ".</p></section>" : "") +
          (whole(e.events) ? '<section class="dt-sec"><h5>Seven days of it</h5><div id="en-chart"></div></section>' : "") +
          (objects(e.alerts).length ? '<section class="dt-sec"><h5>Alerts</h5><ol class="story">' + objects(e.alerts).slice().sort((a, b) => a.first - b.first).map((s) => '<li><i class="lv-' + esc(s.level) + '"></i>' + time(s.first) + '<a href="' + esc(place("alerts", [s.id], { status: "all" })) + '">' + esc(s.title) + "</a><small>" + esc(statusText(s)) + "</small></li>").join("") + "</ol></section>" : "") +
          (Object.keys(e.facets || {}).length ? '<section class="dt-sec"><h5>In its events</h5><div class="facets inline">' + Object.entries(e.facets).filter(([name]) => !(e.kind === "host" && name === "host.name") && !(e.kind === "user" && name === "user.name")).map(([name, values]) => "<div><h5>" + esc(FIELD_NAMES[name] || name) + "</h5><ul>" + values.slice(0, 5).map(([v, n]) =>
            '<li><button type="button" data-with="' + esc(query(e) + " and " + term(name, v)) + '"><span>' + esc(v) + "</span><em>" + compact(n) + '</em><i style="width:' + Math.round((n / values[0][1]) * 100) + '%"></i></button></li>').join("") + "</ul></div>").join("") + "</div></section>" : "");
      }
      view.on(root, "click", (event) => {
        const kindButton = event.target.closest("[data-kind]"), more = event.target.closest("[data-with]"), look = event.target.closest("[data-lookup]");
        if (kindButton) { ctx.setQuery({ kind: kindButton.dataset.kind }); current = ["", ""]; root.firstElementChild.classList.remove("has-detail"); loadList(); }
        else if (more) ctx.go(searchFor(more.dataset.with, { h: 168 }));
        else if (look) ctx.triage(look.dataset.lookup);
      });
      view.on($("#en-q", root), "input", () => { clearTimeout(timer); timer = setTimeout(loadList, 220); });
      const show = (parts) => {
        const chosen = parts.length > 1 && KIND[parts[0]] ? [parts[0], parts.slice(1).join("/")] : null;
        root.firstElementChild.classList.toggle("has-detail", Boolean(chosen));
        if (chosen) loadDetail(chosen); else if (rows.length) { current = ["", ""]; loadList(); }
      };
      show(ctx.parts());
      loadList();
      const stop = refresh(view, () => { loadList(); if (current[0]) loadDetail(current); }, 30000);
      return { leave() { stop(); clearTimeout(timer); view.end(); }, route: show };
    }
  });

  /* ═════════════════════════════════════════════ Log sources ═══ */
  const EXAMPLE = "Dec 29 10:14:02 web-09 sshd[812]: Accepted password for root from 203.0.113.77 port 40112 ssh2";
  function recipes(origin) {
    const token = "$TOKEN";
    return [
      ["curl", "A file, now", "curl -H \"Authorization: Bearer " + token + "\" \\\n  --data-binary @/var/log/auth.log \\\n  " + origin + "/api/events"],
      ["Vector", "vector.yaml", "sinks:\n  intelpulse:\n    type: splunk_hec_logs\n    inputs: [your_source]\n    endpoint: " + origin + "\n    default_token: \"" + token + "\"\n    encoding: {codec: json}"],
      ["Fluent Bit", "fluent-bit.conf", "[OUTPUT]\n    Name          splunk\n    Match         *\n    Host          " + origin.replace(/^https?:\/\//, "").replace(/:\d+$/, "") + "\n    Port          " + (/:(\d+)$/.exec(origin) || [0, origin.startsWith("https") ? 443 : 80])[1] + "\n    TLS           " + (origin.startsWith("https") ? "On" : "Off") + "\n    Splunk_Token  " + token],
      ["OpenTelemetry", "Collector", "exporters:\n  splunk_hec:\n    endpoint: " + origin + "/services/collector\n    token: \"" + token + "\""],
      ["Docker", "One container", "docker run --log-driver=splunk \\\n  --log-opt splunk-url=" + origin + " \\\n  --log-opt splunk-token=" + token + " \\\n  --log-opt splunk-format=raw nginx"],
      ["Syslog", "Firewalls and routers", "# on the server, with SYSLOG_TOKEN set in .env\ndocker compose --profile syslog up -d\n# then point the device at port 5514, UDP or TCP"]
    ];
  }
  const logSources = () => ({
    title: "Log sources",
    sub: "Who sends what, and who has stopped.",
    body: () => '<div class="kpis" id="ls-kpis">' + Array.from({ length: 4 }, () => '<article class="card kpi">' + bars(3) + "</article>").join("") + "</div>" +
      '<section class="card panel"><div class="panel-head"><h4>Sources</h4></div><div id="ls-table">' + bars(6) + "</div></section>" +
      '<div class="panel-row even"><section class="card panel" aria-labelledby="ls-p"><div class="panel-head"><h4 id="ls-p">Paste any log</h4></div><p class="wb-hint">Lines, JSON or NDJSON. The format is recognised by itself, and the detections run on it at once.</p>' +
        '<form id="ls-form"><label class="sr-only" for="ls-in">Log lines</label><textarea class="wb-input" id="ls-in" spellcheck="false" placeholder="' + esc(EXAMPLE) + '"></textarea><div class="wb-row"><button class="btn btn-dark btn-sm">Read it</button><button type="button" class="btn btn-light btn-sm" data-example>Use an example</button>' +
        '<label class="btn btn-light btn-sm wb-file">Choose a file<input type="file" id="ls-file" class="sr-only"></label></div></form><div id="ls-said" role="status"></div></section>' +
      '<section class="card panel" aria-labelledby="ls-h"><div class="panel-head"><h4 id="ls-h">Send logs all the time</h4></div><div id="ls-how"></div></section></div>' +
      '<section class="card panel"><div class="panel-head"><h4>Formats it reads</h4></div><div class="wb-chips" id="ls-formats"></div><p class="wb-hint">Anything else is kept as text and can still be searched.</p></section>',
    mount(root, ctx) {
      const view = life(), demo = !window.IntelPulseData.server, origin = demo ? "https://intel.example.org" : location.origin;
      let chosen = 0;
      function how() {
        const all = recipes(origin);
        $("#ls-how", root).innerHTML = '<div class="tabs small" role="group" aria-label="With">' + all.map(([name], i) => '<button type="button" data-how="' + i + '" aria-pressed="' + (i === chosen) + '">' + name + "</button>").join("") + "</div>" +
          '<p class="label-xs">' + esc(all[chosen][1]) + '</p><pre class="logic-q"><code>' + esc(all[chosen][2]) + '</code></pre><div class="wb-row"><button type="button" class="btn btn-light btn-sm" data-copy="' + esc(all[chosen][2]) + '">' + icon("i-copy") + "Copy</button>" +
          (demo ? "" : ctx.admin() ? '<a class="btn btn-light btn-sm" href="#/console/tokens">Make a token</a>' : "") + '</div><p class="wb-hint">' + (demo ? "The demo has no server to send to. On yours, the" : "The") + " token's scope is <code>ingest</code>: it can send, and read nothing.</p>";
      }
      async function load() {
        try {
          const s = await get(view, "/api/logsources");
          if (!view.alive) return;
          const all = objects(s.sources), silent = all.filter((x) => x.quiet);
          const kpi = (ic, label, value, note) => '<article class="card kpi"><div class="kpi-top"><span class="kpi-ic">' + icon(ic) + "</span><b>" + label + '</b></div><div class="val num">' + value + '</div><div class="kpi-foot"><small>' + note + "</small></div></article>";
          $("#ls-kpis", root).innerHTML = kpi("i-server", "Sources", number(all.length), silent.length ? plural(silent.length, "has", "have") + " gone quiet" : "all sending") + kpi("i-layers", "Kept", compact(s.stored), "events you can search") +
            kpi("i-clock", "Today", compact(s.today), "events since midnight UTC") + kpi("i-target", "Daily budget", Math.min(100, Math.round((whole(s.today) / Math.max(1, whole(s.budget))) * 100)) + "%", "used of " + compact(s.budget));
          $("#ls-table", root).innerHTML = all.length ? '<div class="table-wrap"><table class="table sv-table"><thead><tr><th>Source</th><th>Sent by</th><th class="fig">Events</th><th class="fig">Size</th><th>Last seen</th><th>State</th></tr></thead><tbody>' + all.map((x) => '<tr><td data-label="Source"><a class="wb-link" href="' + esc(searchFor("dataset:" + E.exact(x.dataset))) + '">' + esc(x.name) + '</a><span class="sv-sub mono">' + esc(x.dataset) + '</span></td><td data-label="Sent by">' + esc(x.sender) + '</td><td data-label="Events" class="fig mono">' + number(x.events) + '</td><td data-label="Size" class="fig mono">' + size(x.bytes) + '</td><td data-label="Last seen">' + agoTag(x.last_seen) + '</td><td data-label="State"><span class="st ' + (x.quiet ? "open" : "acknowledged") + '">' + (x.quiet ? "Quiet" : "Sending") + "</span></td></tr>").join("") + "</tbody></table></div>"
            : emptyState("Nothing is sending yet", "Paste a log below, or point a collector here.");
          $("#ls-formats", root).innerHTML = objects(s.formats).map((f) => '<span class="wb-chip">' + esc(f.name) + "</span>").join("");
          if (!demo && ctx.admin()) sampleButtons(all.some((x) => x.sender === "sample data"));
        } catch (error) { if (!quiet(view, error)) failed($("#ls-table", root), error, load); }
      }
      function sampleButtons(loaded) {
        let row = $("#ls-sample", root);
        if (!row) { row = document.createElement("div"); row.id = "ls-sample"; row.className = "wb-row"; $("#ls-table", root).after(row); }
        row.innerHTML = loaded ? '<button type="button" class="btn btn-light btn-sm" data-sample-off>Remove the sample days</button>' : '<button type="button" class="btn btn-light btn-sm" data-sample>Load three sample days</button>';
      }
      async function read(body) {
        const said = $("#ls-said", root);
        if (!body.trim()) { said.innerHTML = '<p class="wb-error">Paste at least one line.</p>'; return; }
        said.innerHTML = bars(2);
        try {
          const before = Date.now(), r = await request("/api/events", { method: "POST", type: "text/plain", body: body, signal: view.signal });
          if (!view.alive) return;
          const names = new Map(E.formats.map((f) => [f.id, f.name]));
          said.innerHTML = '<div class="said"><p><b>' + plural(r.accepted, "event") + "</b> read as " + Object.entries(r.datasets).map(([d, n]) => esc(names.get(d) || d) + " (" + number(n) + ")").join(", ") + ". " + (whole(r.alerts) ? "<b>" + plural(r.alerts, "new alert") + "</b>." : "No new alert.") + "</p>" +
            '<div class="wb-row"><a class="btn btn-light btn-sm" href="' + esc(place("search", [], { q: "(" + Object.keys(r.datasets).map((d) => "dataset:" + E.exact(d)).join(" or ") + ")", h: 8760 })) + '">See the events</a>' + (whole(r.alerts) ? '<a class="btn btn-dark btn-sm" href="#/console/alerts">See the alerts</a>' : "") + '</div><p class="wb-hint">Read in ' + (Date.now() - before) + " ms" + (demo ? ", in this tab" : "") + ".</p></div>";
          load(); ctx.counts();
        } catch (error) { if (!quiet(view, error)) said.innerHTML = '<p class="wb-error">' + esc(error.message) + "</p>"; }
      }
      view.on($("#ls-form", root), "submit", (event) => { event.preventDefault(); read($("#ls-in", root).value); });
      view.on($("#ls-file", root), "change", async (event) => {
        const file = event.target.files[0];
        if (!file) return;
        if (file.size > 5 * 1048576) { $("#ls-said", root).innerHTML = '<p class="wb-error">A file can be 5 MB here. Send a larger one with curl, in parts.</p>'; return; }
        read(await file.text());
      });
      view.on(root, "click", async (event) => {
        const pick = event.target.closest("[data-how]"), copied = event.target.closest("[data-copy]"), note = (words) => { $("#ls-said", root).innerHTML = '<p class="wb-hint">' + esc(words) + "</p>"; };
        if (pick) { chosen = Number(pick.dataset.how); how(); }
        else if (copied) copy(copied.dataset.copy, ctx.toast);
        else if (event.target.closest("[data-example]")) { const now = new Date(), stamp = MONTHS[now.getUTCMonth()] + " " + String(now.getUTCDate()).padStart(2, " ") + " " + two(now.getUTCHours()) + ":" + two(now.getUTCMinutes()) + ":" + two(now.getUTCSeconds()); $("#ls-in", root).value = EXAMPLE.replace(/^\w+ \d+ [\d:]+/, stamp); }
        else if (event.target.closest("[data-sample]")) { event.target.disabled = true; await loadSample(view, note); load(); ctx.counts(); }
        else if (event.target.closest("[data-sample-off]")) { event.target.disabled = true; try { const r = await send(view, "DELETE", "/api/events?what=sample"); note(plural(r.deleted, "sample event") + " removed, with their alerts."); } catch (error) { note(error.message); } load(); ctx.counts(); }
      });
      how(); load();
      const timer = refresh(view, load, 30000);
      return { leave() { timer(); view.end(); } };
    }
  });

  /* The time range the shell holds; a link may carry its own (h). */
  const hours = () => (window.IntelPulseShell ? window.IntelPulseShell.hours() : 24);

  window.IntelPulseSiemPanes = { dashboard: overview, alerts, search, detections, entities, "logs": logSources };
  window.IntelPulseSiemKit = { SPLIT, back, paint, inUse, place, searchFor, entity, badge, ago, agoTag, at, time, span, number, plural, icon, initials, columns, bars, send, statusText, refresh, KIND, KIND_ICON, LEVELS, VERDICTS };
})();
