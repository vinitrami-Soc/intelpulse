/* IntelPulse · the site's front page. Nothing on it is a picture of the product: the attack in the
 * hero runs through the real engine in this tab, and every figure below is counted from the engine's own
 * rules and formats when the page is drawn. If a rule is added, the page says so by itself.
 *
 *   IntelPulseSite.start({ go, play })    draw it; play(id) opens the console on an attack
 *
 * Log lines are text someone else wrote, here as everywhere: escaped where they are drawn.
 */
(function () {
  "use strict";

  const E = window.IntelPulseSiemEngine, Demo = window.IntelPulseSiemDemo, Sample = window.IntelPulseSample, Scoring = window.IntelPulseEngine;
  const $ = (sel, scope) => (scope || document).querySelector(sel);
  const $$ = (sel, scope) => Array.from((scope || document).querySelectorAll(sel));
  const esc = (t) => String(t == null ? "" : t).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const icon = (id) => '<svg aria-hidden="true"><use href="#' + id + '"/></svg>';
  const plural = (n, one, many) => n.toLocaleString("en") + " " + (n === 1 ? one : many || one + "s");
  const badge = (level) => '<span class="wb-badge ' + esc(level) + '">' + esc(level) + "</span>";
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const LINES = 13, PLAY_MS = 13000, HOLD_MS = 7000;
  /* A JSON log says when and from where before it says what: the line is shown from where it gets to the point. */
  const pointed = (raw) => { const i = raw.search(/"(?:event_data|eventName|eventType|displayMessage|userPrincipalName|alert|query)":/); return raw[0] === "{" && i > 40 ? "… " + raw.slice(i) : raw; };

  /* One attack in an engine of its own. ms is how far into it the clock stands. */
  function stage(scenario) {
    const began = Date.now(), steps = scenario.steps();
    let clock = began, next = 0;
    const demo = Demo.create({ now: () => clock, team: Sample.team });
    /* an ordinary minute first: an attack does not arrive in an empty log */
    const rng = Sample.random(7), before = [];
    for (let i = 0; before.length < LINES - 1; i++) before.push(...Sample.background(began - 60000 + i * 4000, rng));
    demo.take(before.slice(0, LINES - 1), { sample: true });
    return {
      demo, scenario, before: before.slice(0, LINES - 1).map((e) => e.raw), count: steps.length + LINES - 1, length: steps[steps.length - 1][0] || 1,
      get sent() { return LINES - 1 + next; },
      upTo(ms) {
        const lines = [], opened = [];
        while (next < steps.length && steps[next][0] <= ms) {
          clock = began + steps[next][0];
          const event = steps[next][1](clock), taken = demo.take([event], { sample: true });
          lines.push({ text: pointed(event.raw), hit: taken.opened.length > 0 });
          taken.opened.forEach((id) => opened.push(demo.request("/api/alerts/" + id)));
          next += 1;
        }
        return { lines, opened };
      },
      risk() {
        try { return demo.request("/api/entity?kind=" + scenario.watch.kind + "&name=" + encodeURIComponent(scenario.watch.name)).risk; }
        catch (_) { return { score: 0, parts: [] }; }
      }
    };
  }
  const finished = new Map();
  /* The same attack, already over: what the walkthrough searches and reckons with. */
  function over(id) {
    if (!finished.has(id)) { const s = stage(Sample.scenarios.find((x) => x.id === id)); s.upTo(Infinity); finished.set(id, s); }
    return finished.get(id);
  }

  /* ─────────────────────────────────────────── the hero: an attack, as it happens */
  function hero(play) {
    const root = $("#stage"), log = $("#st-log"), say = $("#st-say"), chain = $("#st-chain"), playButton = $("#st-play");
    let now = null, at = 0, last = 0, held = 0, running = !still, seen = false, chosen = false, timer = 0, lit = new Set();

    $("#st-pick").innerHTML = Sample.scenarios.map((s) => '<button type="button" data-scenario="' + s.id + '" aria-pressed="false">' + esc(s.title) + "</button>").join("");
    chain.innerHTML = E.attack.tactics.map((t) => '<li title="' + esc(t) + '"><i></i><span>' + esc(t.replace(/(Recon|Develop|Exfil|Persis|Impair)(?=[a-z]{4})/g, "$1\u00ad")) + "</span></li>").join("");      // fifteen narrow columns: a long word may break

    function begin(id) {
      now = stage(Sample.scenarios.find((s) => s.id === id));
      at = 0; held = 0; lit = new Set();
      log.innerHTML = now.before.map((raw) => "<li><code>" + esc(pointed(raw)) + "</code></li>").join(""); say.innerHTML = '<li class="st-wait">Nothing yet. An ordinary minute.</li>';
      $$("li", chain).forEach((li) => li.classList.remove("on"));
      $$("[data-scenario]", root).forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.scenario === id)));
      $("#st-about").textContent = now.scenario.about;
      $("#st-watch").textContent = now.scenario.watch.name;
      figures();
      if (still) advance(now.length);
    }
    function figures() {
      const risk = now.risk().score;
      $("#st-lines").textContent = plural(now.sent, "line");
      $("#st-alerts").textContent = plural($$("li:not(.st-wait)", say).length, "alert");
      $("#st-risk").textContent = risk;
      $("#st-dial").style.setProperty("--p", risk / 100);
    }
    function advance(to) {
      at = Math.min(now.length, to);
      const { lines, opened } = now.upTo(at);
      if (!lines.length) return;
      log.insertAdjacentHTML("beforeend", lines.slice(-LINES).map((l) => "<li" + (l.hit ? ' class="hit"' : "") + "><code>" + esc(l.text) + "</code></li>").join(""));
      while (log.children.length > LINES) log.firstElementChild.remove();
      if (opened.length) {
        const wait = $(".st-wait", say);
        if (wait) wait.remove();
        opened.forEach((a) => {
          const t = a.techniques[0] || {};
          say.insertAdjacentHTML("afterbegin", "<li>" + badge(a.level) + "<b>" + esc(a.title) + "</b><small>" + esc([t.id && t.id + " " + t.name, Object.values(a.group)[0]].filter(Boolean).join(" · ")) + "</small></li>");
          a.techniques.forEach((x) => { const i = E.attack.tactics.indexOf(x.tactic); if (i >= 0 && !lit.has(i)) { lit.add(i); chain.children[i].classList.add("on"); } });
        });
      }
      figures();
    }
    function tick(t) {
      timer = 0;
      if (!running || !seen || document.hidden) { last = 0; return; }
      const passed = last ? Math.min(200, t - last) : 0;
      last = t;
      if (at < now.length) advance(at + (passed * now.length) / PLAY_MS);
      else if ((held += passed) > HOLD_MS) {
        if (chosen) { hold(false); return; }
        const i = Sample.scenarios.indexOf(now.scenario);
        begin(Sample.scenarios[(i + 1) % Sample.scenarios.length].id);
      }
      timer = requestAnimationFrame(tick);
    }
    const wake = () => { if (!timer && running && seen && !document.hidden) { last = 0; timer = requestAnimationFrame(tick); } };
    function hold(on) {
      running = on;
      playButton.innerHTML = icon(on ? "i-pause" : "i-play");
      playButton.setAttribute("aria-label", on ? "Pause the attack" : "Play the attack");
      wake();
    }
    playButton.hidden = still;
    playButton.addEventListener("click", () => { if (!running && at >= now.length) begin(now.scenario.id); hold(!running); });
    $("#st-pick").addEventListener("click", (event) => {
      const button = event.target.closest("[data-scenario]");
      if (!button) return;
      chosen = true;
      begin(button.dataset.scenario);
      if (!still) hold(true);
    });
    $$("[data-play]").forEach((b) => b.addEventListener("click", () => play(now.scenario.id)));
    document.addEventListener("visibilitychange", wake);
    new IntersectionObserver((entries) => { seen = entries[entries.length - 1].isIntersecting; wake(); }, { threshold: 0.15 }).observe(root);
    begin(Sample.scenarios[0].id);
    hold(running);
    depth(root);
  }

  /* The stage leans towards the pointer and lies flat once the page has moved on. */
  function depth(root) {
    if (still || !matchMedia("(hover: hover) and (pointer: fine) and (min-width: 901px)").matches) return;
    const plane = $(".stage-in", root);
    let x = 0, y = 0, tx = 0, ty = 0, frame = 0;
    const draw = () => {
      x += (tx - x) * 0.12; y += (ty - y) * 0.12;
      const flat = Math.max(0, 1 - scrollY / 420);
      plane.style.setProperty("--ry", (x * 5 * flat).toFixed(2) + "deg");
      plane.style.setProperty("--rx", ((6 - y * 4) * flat).toFixed(2) + "deg");
      plane.style.setProperty("--lift", flat.toFixed(3));
      frame = Math.abs(tx - x) + Math.abs(ty - y) > 0.002 ? requestAnimationFrame(draw) : 0;
    };
    const wake = () => { if (!frame) frame = requestAnimationFrame(draw); };
    $(".sky").addEventListener("pointermove", (event) => {
      const box = root.getBoundingClientRect();
      tx = Math.max(-1, Math.min(1, (event.clientX - box.left) / box.width * 2 - 1));
      ty = Math.max(-1, Math.min(1, (event.clientY - box.top) / box.height * 2 - 1));
      wake();
    });
    $(".sky").addEventListener("pointerleave", () => { tx = ty = 0; wake(); });
    addEventListener("scroll", wake, { passive: true });
    wake();
  }

  /* ─────────────────────────────────────────── what it reads, as a strip that moves */
  function reads() {
    const names = E.formats.map((f) => f.name);
    const run = (hidden) => '<div class="mq-run"' + (hidden ? ' aria-hidden="true"' : "") + ">" + names.map((n) => '<span class="src">' + esc(n) + "</span>").join("") + "</div>";
    $("#marquee .mq-track").innerHTML = run(false) + run(true) + run(true);
  }

  /* ─────────────────────────────────────────── from a line to a closed case */
  const p2 = (n) => String(n).padStart(2, "0");
  function examples() {
    const d = new Date(), MONTH = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][d.getUTCMonth()];
    const clock = p2(d.getUTCHours()) + ":" + p2(d.getUTCMinutes()) + ":" + p2(d.getUTCSeconds());
    return [
      ["Linux sign-in", MONTH + " " + String(d.getUTCDate()).padStart(2, " ") + " " + clock + " web-01 sshd[2210]: Failed password for root from 203.0.113.10 port 51122 ssh2"],
      ["Windows event", '{"EventID":4688,"Channel":"Security","Computer":"LON-WS-0442","SubjectUserName":"j.okafor","NewProcessName":"C:\\\\Windows\\\\System32\\\\vssadmin.exe","CommandLine":"vssadmin delete shadows /all /quiet"}'],
      ["AWS CloudTrail", '{"eventVersion":"1.08","eventTime":"' + d.toISOString() + '","eventSource":"cloudtrail.amazonaws.com","eventName":"StopLogging","userIdentity":{"type":"IAMUser","userName":"a.kaya"},"sourceIPAddress":"203.0.113.91","awsRegion":"eu-west-2"}'],
      ["Web server", '203.0.113.91 - - [' + p2(d.getUTCDate()) + "/" + MONTH + "/" + d.getUTCFullYear() + ":" + clock + ' +0000] "GET /uploads/x.php?cmd=id HTTP/1.1" 200 312 "-" "curl/8.5"'],
      ["Firewall", '<164>%ASA-4-106023: Deny tcp src outside:203.0.113.10/51122 dst inside:10.0.0.5/22 by access-group "outside_in"']
    ];
  }
  const NAMES = { "event.dataset": "Source", "event.category": "Kind", "event.action": "Action", "event.outcome": "Outcome", "user.name": "Person", "host.name": "Host", "source.ip": "From", "destination.ip": "To",
    "process.name": "Program", "process.command_line": "Command", "url.original": "Address asked for", "http.response.status_code": "Answer", "destination.port": "Port", "cloud.region": "Region" };
  let rules = null;
  const STEPS = {
    collect: {
      html: () => '<div class="wk-pick" role="group" aria-label="Example lines">' + examples().map(([name], i) => '<button type="button" data-line="' + i + '" aria-pressed="' + (i === 0) + '">' + name + "</button>").join("") + "</div>" +
        '<label class="wk-label" for="wk-line">The line, as it arrives. Change it, or paste your own</label><textarea class="wb-field wk-in" id="wk-line" rows="3" spellcheck="false" autocomplete="off"></textarea><div id="wk-read" aria-live="polite"></div>',
      mount(box) {
        const lines = examples(), field = $("#wk-line", box);
        const draw = () => {
          const event = E.parse(field.value, Date.now()), view = E.view(event), format = E.formats.find((f) => f.id === view["event.dataset"]);
          rules = rules || new E.RuleSet(E.rules);
          const hits = field.value.trim() ? rules.match(view).map((id) => E.rules.find((r) => r.id === id)).filter((r) => r && !r.silent) : [];
          const names = Object.keys(NAMES).filter((k) => view[k]);
          $("#wk-read", box).innerHTML = '<dl class="wk-fields">' + names.map((k) => "<div><dt>" + NAMES[k] + "</dt><dd>" + esc(k === "event.dataset" && format ? format.name : view[k]) + "</dd></div>").join("") + "</dl>" +
            '<p class="wk-said">' + (hits.length ? hits.slice(0, 2).map((r) => badge(r.level) + " <b>" + esc(r.title) + "</b>").join(" ") : "No detection fires on this line alone. Some need several in a row, as in the attack above.") + "</p>";
        };
        field.value = lines[0][1];
        field.addEventListener("input", draw);
        box.addEventListener("click", (event) => {
          const b = event.target.closest("[data-line]");
          if (!b) return;
          $$("[data-line]", box).forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
          field.value = lines[Number(b.dataset.line)][1];
          draw();
        });
        draw();
      }
    },
    search: {
      html: () => '<div class="wk-pick" role="group" aria-label="Example searches">' + ["outcome:failure | stats count by user", "cmd:*shadow*", "user:root outcome:success", "src:203.0.113.0/24 not outcome:failure"].map((q, i) => '<button type="button" class="mono" data-q="' + esc(q) + '" aria-pressed="' + (i === 0) + '">' + esc(q) + "</button>").join("") + "</div>" +
        '<label class="wk-label" for="wk-q">Search the lines of the SSH attack</label><input class="wb-field wk-in" id="wk-q" type="search" spellcheck="false" autocomplete="off" autocapitalize="off"><div id="wk-found" aria-live="polite"></div>',
      mount(box) {
        const field = $("#wk-q", box), ssh = over("ssh");
        const draw = () => {
          const out = $("#wk-found", box);
          let found;
          try { found = ssh.demo.request("/api/search?hours=24&limit=4&q=" + encodeURIComponent(field.value)); }
          catch (error) { out.innerHTML = '<p class="wk-said">' + esc(error.message) + "</p>"; return; }
          const s = found.stats;
          out.innerHTML = '<p class="wk-said"><b>' + plural(found.total, "line") + "</b> of " + ssh.count + "</p>" + (s ? '<table class="wk-table"><thead><tr>' + s.columns.map((c) => "<th>" + esc(c) + "</th>").join("") + "</tr></thead><tbody>" +
            s.rows.slice(0, 5).map((r) => "<tr>" + r.map((v) => "<td>" + esc(v === null ? "none" : v) + "</td>").join("") + "</tr>").join("") + "</tbody></table>"
            : '<ol class="wk-lines">' + found.events.map((e) => "<li><code>" + esc(e.message) + "</code></li>").join("") + "</ol>");
        };
        field.value = $("[data-q]", box).dataset.q;
        field.addEventListener("input", () => { $$("[data-q]", box).forEach((x) => x.setAttribute("aria-pressed", String(x.dataset.q === field.value))); draw(); });
        box.addEventListener("click", (event) => { const b = event.target.closest("[data-q]"); if (b) { field.value = b.dataset.q; field.dispatchEvent(new Event("input")); } });
        draw();
      }
    },
    risk: {
      html() {
        const s = over("ransomware"), parts = s.risk().parts;
        return '<p class="wk-said"><b class="mono">' + esc(s.scenario.watch.name) + "</b>, a file server, after the ransomware attack. Take an alert away and see what is left.</p>" +
          '<ul class="wk-risk">' + parts.map((p, i) => '<li><label><input type="checkbox" checked data-part="' + i + '" value="' + p.p + '"><span>' + esc(p.title) + "</span>" + badge(p.level) + '<b class="mono">' + p.p.toFixed(2) + "</b></label></li>").join("") + "</ul>" +
          '<p class="wk-sum" id="wk-sum" role="status"></p>';
      },
      mount(box) {
        const draw = () => {
          const kept = $$("[data-part]:checked", box).map((c) => Number(c.value)), score = Math.round(100 * (1 - kept.reduce((left, p) => left * (1 - p), 1)));
          $("#wk-sum", box).innerHTML = '<code>100 × (1 − ' + (kept.length ? kept.map((p) => (1 - p).toFixed(2)).join(" × ") : "1") + ")</code> <b>" + score + "</b><span>risk, of 100</span>";
        };
        box.addEventListener("change", draw);
        draw();
      }
    },
    decide: {
      html: () => '<div class="wk-pick" role="group" aria-label="Format"><button type="button" data-as="markdown" aria-pressed="true">Report</button><button type="button" data-as="stix" aria-pressed="false">STIX 2.1</button></div><pre class="wk-doc" id="wk-doc" tabindex="0" role="region" aria-label="The case, as a file"></pre>',
      mount(box) {
        const s = over("ssh"), alert = s.demo.request("/api/alerts/" + s.demo.alerts().find((a) => a.level === "critical").id);
        const result = Scoring.demoTriage([alert.title].concat(alert.events.map((e) => e.message)).join("\n"), window.INTELPULSE_DEMO || { intel: {} }, { title: alert.title });
        result.alert = { source: "intelpulse", alert_id: "alert-" + alert.id, severity: alert.level, description: (E.rules.find((r) => r.id === alert.rule_id) || {}).description, entities: alert.entities,
          attack_techniques: alert.techniques.map((t) => t.id), first_seen: new Date(alert.first).toISOString(), last_seen: new Date(alert.last).toISOString(), evidence: alert.events.map((e) => ({ time: new Date(e.t).toISOString(), label: e.fields["event.dataset"], text: e.message })) };
        const draw = async (as) => {
          const text = as === "stix" ? JSON.stringify(await Scoring.toStix({ id: result.case_id, workspace_id: 1, title: alert.title, priority: alert.level, verdict: result.verdict, max_score: result.score, created_at: new Date().toISOString(), indicators: result.indicators },
            alert.techniques.map((t) => t.id), Sample.company.name, E.describe), null, 2) : Scoring.toMarkdown(result);
          $("#wk-doc", box).textContent = text;
        };
        box.addEventListener("click", (event) => { const b = event.target.closest("[data-as]"); if (!b) return; $$("[data-as]", box).forEach((x) => x.setAttribute("aria-pressed", String(x === b))); draw(b.dataset.as); });
        draw("markdown");
      }
    }
  };
  /* One of several, by its button: arrow keys move between them, as tabs do. */
  function tabs(list, show) {
    const all = $$('[role="tab"]', list);
    const pick = (tab, focus) => { all.forEach((t) => { t.setAttribute("aria-selected", String(t === tab)); t.tabIndex = t === tab ? 0 : -1; }); show(tab); if (focus) tab.focus(); };
    list.addEventListener("click", (event) => { const tab = event.target.closest('[role="tab"]'); if (tab) pick(tab); });
    list.addEventListener("keydown", (event) => {
      const i = all.indexOf(document.activeElement), to = { ArrowDown: i + 1, ArrowRight: i + 1, ArrowUp: i - 1, ArrowLeft: i - 1, Home: 0, End: all.length - 1 }[event.key];
      if (i < 0 || to === undefined) return;
      event.preventDefault();
      pick(all[(to + all.length) % all.length], true);
    });
    pick(all[0]);
  }
  function walkthrough() {
    const panel = $("#wk-panel");
    tabs($("#wk-steps"), (tab) => {
      const step = STEPS[tab.dataset.step], box = document.createElement("div");
      panel.setAttribute("aria-labelledby", tab.id);
      box.innerHTML = step.html();
      panel.replaceChildren(box);
      step.mount(box);
    });
  }

  /* ─────────────────────────────────────────── what it looks for */
  function coverage() {
    const live = E.rules.filter((r) => !r.silent && r.kind !== "platform"), per = E.attack.tactics.map(() => new Map());
    live.forEach((r) => r.techniques.forEach((id) => { const t = E.describe(id); t.tactics.forEach((tactic) => { const m = per[E.attack.tactics.indexOf(tactic)]; if (!m.has(t.id)) m.set(t.id, { t: t, rules: [] }); m.get(t.id).rules.push(r.title); }); }));
    const all = new Set(live.flatMap((r) => r.techniques.map((id) => E.describe(id).id)));
    $("#cv-rules").textContent = live.length;
    $("#cv-techniques").textContent = all.size;
    $("#cv-formats").textContent = E.formats.length;
    $("#cv").innerHTML = E.attack.tactics.map((tactic, i) => '<li><span class="cv-name">' + esc(tactic) + '</span><span class="cv-cells">' + Array.from(per[i].values()).sort((a, b) => b.rules.length - a.rules.length || (a.t.id < b.t.id ? -1 : 1)).map((x) =>
      '<a class="cov-' + Math.min(5, x.rules.length + 1) + '" href="#/console/detections?find=' + encodeURIComponent(x.t.id) + '" title="' + esc(x.t.id + " " + x.t.name + ": " + x.rules.join(", ")) + '"><span class="sr-only">' + esc(x.t.id + " " + x.t.name + ", " + plural(x.rules.length, "detection")) + "</span></a>").join("") +
      '</span><span class="cv-n">' + per[i].size + "</span></li>").join("");
  }

  /* ─────────────────────────────────────────── a verdict, source by source */
  function verdict() {
    const value = "203.0.113.10", known = (window.INTELPULSE_DEMO || { intel: {} }).intel[value] || [], root = $("#vd");
    const rows = known.filter((s) => (s.signals || []).length).sort((a, b) => b.signals[0].value * Scoring.WEIGHTS[b.signals[0].key] - a.signals[0].value * Scoring.WEIGHTS[a.signals[0].key]);
    $("#vd-list").innerHTML = rows.map((s, i) => { const sig = s.signals[0]; return '<li><label><input type="checkbox" checked data-source="' + i + '"><span class="vd-name">' + esc(s.label) + "</span><small>" + esc(sig.rationale) + '</small><span class="vd-bar"><i style="width:' + Math.round(sig.value * 100) + '%"></i></span><b class="mono">' + sig.value.toFixed(2) + " × " + Scoring.WEIGHTS[sig.key] + "</b></label></li>"; }).join("");
    const draw = () => {
      const kept = $$("[data-source]:checked", root).map((c) => rows[Number(c.dataset.source)]);
      const made = Scoring.scoreIndicator({ value: value, type: "ip" }, kept);
      const mean = made.evidence.reduce((sum, e) => sum + e.weighted, 0) / (made.evidence.reduce((sum, e) => sum + e.weight, 0) || 1);
      const best = kept.map((s) => ({ label: s.label, n: s.signals[0].value * Scoring.AUTHORITY[s.signals[0].key] })).sort((a, b) => b.n - a.n)[0];
      $("#vd-out").innerHTML = '<b class="vd-score">' + made.score + "</b>" + badge(made.verdict) + "<dl><div><dt>Weighted mean of " + plural(kept.length, "source") + "</dt><dd>" + Math.round(mean * 100) + "</dd></div><div><dt>" + (best ? "Floor, from " + esc(best.label) : "Floor") + "</dt><dd>" + Math.round((best ? best.n : 0) * 100) +
        "</dd></div><div><dt>Confidence</dt><dd>" + Math.round(made.confidence * 100) + "%</dd></div></dl>";
    };
    root.addEventListener("change", draw);
    draw();
  }

  /* ─────────────────────────────────────────── run it */
  const HOST = "https://intel.example.org";
  const RUN = {
    start: "git clone https://github.com/vinitrami-Soc/intelpulse\ncd intelpulse\nmake keys                 # once: the key that seals evidence\ndocker compose up --build -d\ndocker compose exec api python -m app.cli setup-code\n\n# then open http://localhost:8000/#/setup",
    curl: "# an API token with the ingest scope, made in the console\ncurl " + HOST + "/api/events \\\n  -H \"Authorization: Bearer $TOKEN\" \\\n  --data-binary @/var/log/auth.log",
    vector: "# vector.yaml. It speaks Splunk's protocol; Fluent Bit, the\n# OpenTelemetry collector and Docker can send the same way\nsinks:\n  intelpulse:\n    type: splunk_hec_logs\n    inputs: [your_source]\n    endpoint: " + HOST + "\n    default_token: \"${TOKEN}\"\n    encoding: {codec: json}",
    syslog: "# /etc/rsyslog.d/90-intelpulse.conf\n# the deploy kit's syslog profile listens on 5514\n*.* action(type=\"omfwd\" target=\"10.0.0.8\"\n           port=\"5514\" protocol=\"tcp\")"
  };
  function run(toast) {
    const box = $("#rn-code");
    tabs($("#rn-tabs"), (tab) => { box.textContent = RUN[tab.dataset.run]; box.setAttribute("aria-labelledby", tab.id); });
    $("#rn-copy").addEventListener("click", () => { navigator.clipboard.writeText(box.textContent).then(() => toast("Copied"), () => toast("Your browser did not allow copying")); });
  }

  window.IntelPulseSite = {
    start({ play, toast }) {
      if (!E || !Demo || !Sample || !Scoring) return;       /* a script did not load: the words still stand */
      hero(play); reads(); walkthrough(); coverage(); verdict(); run(toast);
      $$("[data-count-of]").forEach((n) => { n.textContent = { rules: E.rules.filter((r) => !r.silent && r.kind !== "platform").length, formats: E.formats.length }[n.dataset.countOf]; });
    }
  };
})();
