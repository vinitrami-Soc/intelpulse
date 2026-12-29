/* The demo, alive: the synthetic company's logs, loaded a slice at a time and then kept coming.
 *
 * siem-demo.js is the server in the tab; this file feeds it. It loads the last three days without
 * freezing the page, does the older alerts the way a team would have, adds a few ordinary events
 * every few seconds, and plays the attacks a visitor launches. It also keeps the demo's cases, made by
 * the same scoring engine as the workbench.
 *
 *   IntelPulseDemo.start()          load once; resolves when the console can be used
 *   IntelPulseDemo.request(path, o) the API, answered here
 *   IntelPulseDemo.launch(id)       play an attack; "intelpulse:attack" events say how it goes
 *   IntelPulseDemo.live(on)         let events keep coming, or hold them
 *
 * "intelpulse:events" fires on the window when events arrive: { alerts: [ids], attack }.
 */
(function () {
  "use strict";

  const Demo = window.IntelPulseSiemDemo, Sample = window.IntelPulseSample, Scoring = window.IntelPulseEngine;
  if (!Demo || !Sample || !Scoring) return;

  const HOUR = 3600000, SLICE = 350, TICK = 5000;
  const DATASET = window.INTELPULSE_DEMO || { intel: {} };
  const has = (object, key) => Object.prototype.hasOwnProperty.call(object, key);
  const say = (name, detail) => window.dispatchEvent(new CustomEvent(name, { detail: detail }));

  /* the workbench's sample intelligence, as the offline feeds a server would match against */
  const FEEDS = { "203.0.113.10": "feodo", "203.0.113.200": "firehol_level1", "cdn.example.org": "urlhaus", "198.51.100.42": "firehol_level1" };
  const intel = {};
  Object.keys(FEEDS).forEach((value) => {
    const known = has(DATASET.intel, value) ? DATASET.intel[value] : [];
    intel[value] = { feed: FEEDS[value], family: known.flatMap((s) => s.malware_families || [])[0] || "" };
  });

  /* ── cases: the workbench's engine over what the alert holds ── */
  const cases = [];
  const person = (id) => { const p = Sample.team.find((m) => m.id === id); return p ? { id: p.id, username: p.username, display_name: p.display_name } : null; };
  const iso = (ms) => new Date(ms).toISOString();

  const RANK = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };
  const worse = (a, b) => ((RANK[a] || 0) >= (RANK[b] || 0) ? a : b);
  const YOU = Sample.team[0];
  const write = (c, what, detail, at, by) => c.timeline.push({ at: iso(at || Date.now()), by: by || YOU.username, what: what, detail: detail || {} });

  function openCase(alert, rule, at, into) {
    const same = cases.find((c) => (into ? c.id === into : c.alert_id === alert.id));
    if (into) {
      if (!same) throw new Demo.Refused(404, "not_found", "no such case");
      if (same.status === "closed") throw new Demo.Refused(409, "closed", "that case is closed: reopen it, or open another");
      same.priority = worse(same.priority, alert.level);
      write(same, "case.alert_added", { alert: alert.id, title: alert.title });
    }
    if (same) return { case_id: same.id, verdict: same.verdict, score: same.max_score, duplicate: true };
    const text = [alert.title].concat(alert.entities.map((e) => e.name), alert.events.map((e) => e.message)).join("\n");
    const result = Scoring.demoTriage(text, DATASET, { title: alert.title });
    const made = {
      id: result.case_id, title: alert.title, verdict: result.verdict, max_score: result.score, indicator_count: result.indicator_count, source: "detection",
      analyst: null, duration_ms: result.duration_ms, created_at: iso(at || Date.now()), status: "new", assignee: null, closed_reason: null, closed_at: null,
      ticket_count: 0, held: false, input_deleted_at: null, created_by: 1, alert_id: alert.id, result: result, priority: worse(alert.level, result.verdict), notes: [], timeline: [],
      alert: { source: "intelpulse", alert_id: "alert-" + alert.id, title: alert.title, severity: alert.level, attack_techniques: alert.techniques.map((t) => t.id), first_seen: iso(alert.first), last_seen: iso(alert.last), description: rule ? rule.description : "", entities: alert.entities,
        evidence: alert.events.map((e) => ({ time: iso(e.t), label: e.fields["event.dataset"], text: e.message })) }
    };
    result.alert = made.alert;                            /* the report is about the alert, not only its indicators */
    write(made, "triage.completed", {}, at);
    write(made, "alert.received", { source: "intelpulse", severity: alert.level }, at);
    cases.unshift(made);
    cases.sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
    return { case_id: made.id, verdict: made.verdict, score: made.max_score, duplicate: false };
  }
  const shownCase = (c) => { const out = Object.assign({}, c); delete out.result; delete out.alert; delete out.alert_id; delete out.notes; delete out.timeline; return out; };
  /* The API's answer for one case: with its alerts, which are the engine's, not this file's. */
  const alertsOf = (c) => siem.alerts().filter((a) => a.case_id === c.id).sort((a, b) => a.first - b.first || a.id - b.id).map((a) => siem.request("/api/alerts/" + a.id));
  const wholeCase = (c) => Object.assign(shownCase(c), { case_id: c.id, score: c.max_score, indicators: c.result.indicators, alert: c.alert, tickets: [], ticket_sinks: [], raw_input: null,
    notes: c.notes, timeline: c.timeline, alerts: alertsOf(c) });
  const stix = (c) => Scoring.toStix(Object.assign({ workspace_id: 1, indicators: c.result.indicators }, shownCase(c)),
    Array.from(new Set(alertsOf(c).flatMap((a) => a.techniques.map((t) => t.id)))), Sample.company.name, window.IntelPulseSiemEngine.describe);

  let nextNote = 1;
  const written = (body) => { const words = String((body || {}).text || "").trim(); if (!words || words.length > 8000) throw new Demo.Refused(422, "invalid", "a note needs some text"); return words; };
  function addNote(c, words, by, at) {
    const note = { id: nextNote, text: words, author: person(by || YOU.id), created_at: iso(at || Date.now()), edited_at: null };
    nextNote += 1; c.notes.push(note);
    return note;
  }
  function noteOf(c, id) {
    const found = c.notes.find((n) => n.id === Number(id));
    if (!found) throw new Demo.Refused(404, "not_found", "no such note");
    return found;
  }
  const flagged = (indicator) => (indicator.sources || []).filter((s) => (s.signals || []).some((x) => x.value > 0)).map((s) => s.label);

  function caseOf(id) {
    const found = cases.find((c) => c.id === id);
    if (!found) throw new Demo.Refused(404, "not_found", "no such case");
    return found;
  }
  const paged = (rows, p, usual) => rows.slice(Number(p.offset || 0), Number(p.offset || 0) + Number(p.limit || usual));
  function listCases(p) {
    const q = (p.q || "").trim().toLowerCase();
    return paged(cases.filter((c) =>
      (!p.status || (p.status === "open" ? c.status !== "closed" : c.status === p.status)) && (!p.verdict || c.verdict === p.verdict) &&
      (!p.assignee || (p.assignee === "none" ? !c.assignee : (c.assignee || {}).id === (p.assignee === "me" ? 1 : Number(p.assignee)))) &&
      (!p.priority || c.priority === p.priority) && (!q || c.title.toLowerCase().includes(q) || c.result.indicators.some((i) => i.value.toLowerCase().includes(q)))).sort((a, b) => (p.sort === "priority" ? RANK[b.priority] - RANK[a.priority] : 0)), p, 25).map(shownCase);
  }
  function changeCase(id, body) {
    const c = caseOf(id), said = {}, was = { status: c.status, closed_reason: c.closed_reason, assignee: (c.assignee || {}).id };
    if (has(body, "assignee_id")) c.assignee = person(body.assignee_id);
    if (body.status) {
      if (body.status === "closed" && !body.closed_reason && !c.closed_reason) throw new Demo.Refused(422, "invalid", "closing a case needs a reason");
      c.closed_reason = body.status === "closed" ? body.closed_reason || c.closed_reason : null;
      c.closed_at = body.status === "closed" ? iso(Date.now()) : null;
      c.status = body.status;
      const ids = alertsOf(c).filter((a) => a.status !== "closed").map((a) => a.id);
      if (c.status === "closed" && ids.length) siem.request("/api/alerts", { method: "PATCH", body: JSON.stringify({ ids: ids, status: "closed", verdict: c.closed_reason }) });
    }
    ["status", "closed_reason"].forEach((k) => { if (c[k] !== was[k]) said[k] = { from: was[k], to: c[k] }; });
    if ((c.assignee || {}).id !== was.assignee) said.assignee = c.assignee ? c.assignee.display_name : null;
    if (Object.keys(said).length) write(c, "case.updated", said);
    return { case_id: c.id, status: c.status, assignee: c.assignee, closed_reason: c.closed_reason, closed_at: c.closed_at, tickets: [] };
  }
  function indicators(p) {
    const found = new Map(), q = (p.q || "").trim().toLowerCase();
    cases.forEach((c) => c.result.indicators.forEach((i) => {
      if (!found.has(i.value)) {
        found.set(i.value, { value: i.value, type: i.type, verdict: i.verdict, score: i.score, confidence: i.confidence, first_seen: c.created_at, last_seen: c.created_at,
          cases: 0, latest_case_id: c.id, malware_families: i.malware_families || [], flagged_by: flagged(i) });
      }
      const row = found.get(i.value);
      row.cases += 1; row.first_seen = c.created_at;       /* newest case first, so the last one seen is the oldest */
    }));
    const rows = Array.from(found.values()).filter((r) => (!p.verdict || r.verdict === p.verdict) && (!q || r.value.toLowerCase().includes(q)));
    const order = { score: (a, b) => b.score - a.score, cases: (a, b) => b.cases - a.cases }[p.sort] || ((a, b) => (a.last_seen < b.last_seen ? 1 : a.last_seen > b.last_seen ? -1 : 0));
    return paged(rows.sort(order), p, 50);
  }
  const report = (id, fmt) => {
    const c = caseOf(id);
    return fmt === "json" ? JSON.stringify(Scoring.toTicketJson(c.result), null, 2) : Scoring.toMarkdown(c.result);
  };

  const ROUTES = [
    ["GET", /^\/api\/cases$/, (_, p) => listCases(p)],
    ["GET", /^\/api\/cases\/([\w-]+)$/, ([id]) => wholeCase(caseOf(id))],
    ["GET", /^\/api\/cases\/([\w-]+)\/stix$/, ([id]) => stix(caseOf(id))],
    ["POST", /^\/api\/cases\/([\w-]+)\/notes$/, ([id], p, body) => addNote(caseOf(id), written(body))],
    ["PATCH", /^\/api\/cases\/([\w-]+)\/notes\/(\d+)$/, ([id, note], p, body) => Object.assign(noteOf(caseOf(id), note), { text: written(body), edited_at: iso(Date.now()) })],
    ["DELETE", /^\/api\/cases\/([\w-]+)\/notes\/(\d+)$/, ([id, note]) => { const c = caseOf(id), gone = noteOf(c, note); c.notes = c.notes.filter((n) => n !== gone); write(c, "case.note_deleted", { note: gone.id }); return null; }],
    ["PATCH", /^\/api\/cases\/([\w-]+)$/, ([id], p, body) => changeCase(id, body)],
    ["GET", /^\/api\/cases\/([\w-]+)\/report$/, ([id], p) => report(id, p.fmt)],
    ["GET", /^\/api\/indicators$/, (_, p) => indicators(p)],
    ["GET", /^\/api\/users$/, () => Sample.team.map((m) => ({ id: m.id, username: m.username, display_name: m.display_name, disabled: false }))],
    ["GET", /^\/api\/tickets$/, () => []]
  ];

  /* ── loading, a slice at a time ── */
  const siem = Demo.create({ intel: intel, team: Sample.team, openCase: openCase });
  const rng = Sample.random(Date.now() % 1e9);
  let started = null, progress = 0, live = true, attack = null, timer = 0;
  const pause = () => new Promise((done) => setTimeout(done, 0));

  /* Cases the team opened while the visitor was not here. */
  const OPENED = [
    { rule: "auth_bruteforce_success", status: "new", who: null, notes: [] },
    { rule: "win_lsass_access", status: "in_progress", who: 2, notes: ["Isolated the host. Its owner is on leave and did not sign in.", "Every account that used it since Monday gets a new password. Two left: the backup service and the owner."] },
    { rule: "aws_logging_stopped", status: "closed", who: 3, notes: ["Logging is on again. The access key was in a public build log; it is revoked and the log is gone."] },
    { rule: "dns_tunnel", status: "closed", who: 2, notes: ["The tool came with a browser extension. Removed, and the domain is on the block list."] }
  ];

  async function load() {
    const now = Date.now(), log = Sample.generate({ now: now });
    for (let i = 0; i < log.length; i += SLICE) {
      const part = log.slice(i, i + SLICE);
      siem.take(part, { sample: true, received: part[part.length - 1].t });
      progress = Math.min(1, (i + SLICE) / log.length);
      say("intelpulse:loading", { progress: progress });
      await pause();
    }
    siem.quietSources();
    siem.alerts().forEach((alert) => {
      const work = Sample.worked(alert, now);
      if (!work) return;
      Object.assign(alert, { status: work.status, verdict: work.verdict || null, assignee_id: work.assignee_id, acknowledged_at: work.ack, closed_at: work.closed || null });
    });
    OPENED.forEach(({ rule, status, who, notes }) => {
      const alert = siem.alerts().find((a) => a.rule_id === rule), worker = person(who);
      if (!alert) return;
      const at = alert.created_at + 6 * 60000, detail = siem.request("/api/alerts/" + alert.id);
      alert.case_id = openCase(detail, detail.rule, at).case_id;
      const c = caseOf(alert.case_id);
      c.status = status; c.assignee = worker;
      if (worker) write(c, "case.updated", { status: { from: "new", to: "in_progress" }, assignee: worker.display_name }, at + 4 * 60000, worker.username);
      notes.forEach((words, i) => addNote(c, words, who, at + (30 + i * 47) * 60000));
      if (status !== "closed") return;
      c.closed_reason = "true_positive"; c.closed_at = iso(at + 2 * HOUR);
      write(c, "case.updated", { status: { from: "in_progress", to: "closed" }, closed_reason: { from: null, to: "true_positive" } }, at + 2 * HOUR, worker.username);
    });
  }

  function start() {
    if (!started) started = load().then(() => { timer = setInterval(tick, TICK); }, (error) => { started = null; throw error; });
    return started;
  }

  function tick() {
    if (!live || document.hidden) return;
    const taken = siem.take(Sample.background(Date.now(), rng), { sample: true });
    say("intelpulse:events", { alerts: taken.opened, accepted: taken.accepted, attack: null });
  }

  /* ── attacks ── */
  function launch(id) {
    const scenario = Sample.scenarios.find((s) => s.id === id);
    if (!scenario || attack) return Promise.resolve(false);
    return start().then(() => {
      const steps = scenario.steps(), began = Date.now(), found = [];
      attack = { id: id, title: scenario.title, watch: scenario.watch, seconds: scenario.seconds, began: began, found: found, events: 0, done: false };
      say("intelpulse:attack", attack);
      let next = 0;
      const step = () => {
        const passed = Date.now() - began, due = [];
        while (next < steps.length && steps[next][0] <= passed) { due.push(steps[next][1](Date.now())); next += 1; }
        if (due.length) {
          const taken = siem.take(due, { sample: true });
          attack.events += taken.accepted;
          taken.opened.forEach((alertId) => {
            const a = siem.alerts().find((x) => x.id === alertId);
            found.push({ id: a.id, title: a.title, level: a.level, after: Math.max(1, Math.round((Date.now() - began) / 1000)) });
          });
          say("intelpulse:events", { alerts: taken.opened, accepted: taken.accepted, attack: id });
        }
        if (next < steps.length) { say("intelpulse:attack", attack); setTimeout(step, 250); return; }
        const over = Object.assign({}, attack, { done: true });
        attack = null;
        say("intelpulse:attack", over);
      };
      step();
      return true;
    });
  }

  async function request(path, options) {
    await start();
    const how = options || {}, url = new URL(path, "http://demo"), method = (how.method || "GET").toUpperCase();
    try {
      for (const [verb, pattern, answer] of ROUTES) {
        const m = verb === method && pattern.exec(url.pathname);
        if (!m) continue;
        const made = await answer(m.slice(1), Object.fromEntries(url.searchParams), how.body ? JSON.parse(how.body) : {});
        return typeof made === "string" ? made : JSON.parse(JSON.stringify(made));
      }
      return siem.request(path, how);
    } catch (error) {
      if (!(error instanceof Demo.Refused)) throw error;
      throw Object.assign(new window.IntelPulseData.ApiError(error.status, error.code, error.message), error.extra);
    }
  }

  window.IntelPulseDemo = {
    start, request, launch,
    live(on) { if (on !== undefined) live = Boolean(on); return live; },
    stop() { clearInterval(timer); live = false; },
    get progress() { return progress; },
    get attack() { return attack; },
    scenarios: Sample.scenarios.map((s) => ({ id: s.id, title: s.title, about: s.about, seconds: s.seconds, watch: s.watch })),
    company: Sample.company
  };
})();
