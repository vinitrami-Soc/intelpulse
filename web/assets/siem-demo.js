/* The demo's server, in the tab.
 *
 * It answers the same requests as backend/app/routers/siem.py with the same JSON, over events kept
 * in memory: so every pane is written once, for the API, and does not know which it is talking to.
 * web/tests/siem-demo.test.mjs holds the two to the same answers.
 *
 * Nothing it holds leaves the page, and nothing is kept when the page closes.
 */
(function (root, factory) {
  const api = factory(root);
  root.IntelPulseSiemDemo = api;
  if (typeof module === "object" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : this, function (root) {
  "use strict";

  const E = root.IntelPulseSiemEngine || require("./siem-engine.js");
  const { fold, cut } = E;

  const HOUR = 3600000, DAY = 24 * HOUR, MINUTE = 60000;
  const LEVELS = ["informational", "low", "medium", "high", "critical"];
  const RANK = Object.fromEntries(LEVELS.map((level, n) => [level, n]));
  const WEIGHT = { critical: 0.8, high: 0.5, medium: 0.25, low: 0.1, informational: 0.02 };
  const VERDICTS = ["true_positive", "false_positive", "benign", "duplicate"];
  const STEPS = [1, 5, 10, 30, 60, 300, 600, 1800, 3600, 10800, 21600, 43200, 86400, 604800].map((s) => s * 1000);
  const FACETS = ["event.dataset", "event.action", "event.outcome", "host.name", "user.name", "source.ip", "destination.ip"];
  const INDICATORS = ["destination.ip", "source.ip", "dns.question.name", "url.domain", "destination.domain", "url.full",
    "file.hash.sha256", "file.hash.sha1", "file.hash.md5"];
  const NAMES = Object.assign(Object.fromEntries(E.formats.map((f) => [f.id, f.name])), {
    "windows.security": "Windows Security", "windows.sysmon": "Sysmon", "windows.powershell": "PowerShell", "windows.defender": "Microsoft Defender",
    "windows.system": "Windows System", windows: "Windows events", syslog: "Other syslog", generic: "Unrecognised text" });
  const KEEP = 40000;          /* events held; the oldest go first */
  const BUDGET = 1000000, MAX_BATCH = 10000;

  const bytes = new TextEncoder();
  const by = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  const count = (map, key, n) => map.set(key, (map.get(key) || 0) + (n === undefined ? 1 : n));
  const stepFor = (start, end) => STEPS.find((s) => s >= Math.max(1, Math.floor((end - start) / 60))) || STEPS[STEPS.length - 1];
  const tidy = (value) => (Number.isInteger(value) ? value : Math.round(value * 1e6) / 1e6);
  const median = (values) => {
    if (!values.length) return null;
    const v = values.slice().sort((a, b) => a - b), mid = v.length >> 1;
    return Math.round(v.length % 2 ? v[mid] : (v[mid - 1] + v[mid]) / 2);
  };

  class Refused extends Error {
    constructor(status, code, detail, extra) { super(detail); this.status = status; this.code = code; this.extra = extra || {}; }
  }

  /* One field holds the ids of every rule an event matched; the rest is the engine's. */
  function matcher(node) {
    if (node.and) { const t = node.and.map(matcher); return (e) => t.every((f) => f(e)); }
    if (node.or) { const t = node.or.map(matcher); return (e) => t.some((f) => f(e)); }
    if (node.not) { const t = matcher(node.not); return (e) => !t(e); }
    if (node.f === "detection.rules") {
      if (node.exists) return (e) => e.rules.length > 0;
      if (node.eq !== undefined || node.in) { const wanted = (node.in || [node.eq]).map(fold); return (e) => wanted.some((w) => e.rules.includes(w)); }
      if (node.like !== undefined) { const t = E.likeTest("* " + node.like + " *"); return (e) => t(" " + e.rules.join(" ") + " "); }
      return () => false;
    }
    const test = E.compileTest(node);
    return (e) => test(e.view);
  }

  function create(options) {
    const opts = options || {};
    const clock = opts.now || (() => Date.now());
    const intel = opts.intel || {};                         /* value → { feed, family } */
    const team = opts.team || [{ id: 1, username: "you", display_name: "You" }];
    let events = [], alerts = [], searches = [], sources = new Map(), usage = new Map();
    let own = new Map(), tuned = new Map(), rules = null, ruleset = null, nextId = 1, nextAlert = 1, nextSearch = 1;
    let byRule = new Map();                                 /* base rule → its events, in time order */
    const cases = opts.openCase || (() => { throw new Refused(501, "demo", "cases open on a server"); });

    /* ── rules ── */
    function merged() {
      if (rules) return rules;
      rules = new Map();
      E.rules.concat(Array.from(own.values())).forEach((rule) => {
        const change = tuned.get(rule.id) || {};
        const level = change.level || rule.level;
        rules.set(rule.id, Object.assign({}, rule, {
          enabled: change.enabled !== false, level: level, default_level: rule.level, exceptions: change.exceptions || [],
          builtin: !own.has(rule.id), updated_at: change.updated_at || null
        }));
      });
      ruleset = new E.RuleSet(rules.values());
      return rules;
    }
    const changedRules = () => { rules = null; merged(); };
    const active = () => { merged(); return ruleset; };

    function shownRule(rule) {
      const out = {};
      ["id", "title", "description", "level", "kind", "falsepositives", "references", "author", "group_by", "fold", "respond", "source", "enabled", "builtin"]
        .forEach((k) => { out[k] = rule[k] === undefined ? (k === "references" ? [] : k === "author" ? "" : null) : rule[k]; });
      out.default_level = rule.default_level || rule.level;
      out.techniques = techniques(rule.techniques);
      out.exceptions = (rule.exceptions || []).map((e) => ({ query: e.query, note: e.note, by: e.by, at: e.at }));
      out.written = rule.written || null;
      out.updated_at = rule.updated_at || null;
      if (rule.kind === "correlation") Object.assign(out, { type: rule.type, window: rule.window, at_least: rule.at_least, field: rule.field, bases: rule.bases, steps: rule.steps });
      else if (rule.kind === "event") out.where = rule.where;
      return out;
    }
    const techniques = (list) => list.map((id) => E.describe(id)).filter((t, n, all) => all.findIndex((o) => o.id === t.id) === n);

    /* ── taking events in: read, marked, matched, stored, and made into alerts ── */
    function candidates(fields) {
      return INDICATORS.map((name) => [name, fields[name]]).filter(([name, v]) => v && !(name.endsWith(".ip") && E.isPrivate(v))).map(([, v]) => v.toLowerCase());
    }

    function take(records, how) {
      const settings = how || {}, received = settings.received || clock();
      const rows = [];
      records.forEach((record) => {
        const sent = record && typeof record === "object" && has(record, "raw") ? record : { raw: record };
        if (typeof sent.raw === "string" ? !sent.raw.trim() : !sent.raw) return;
        const event = E.parse(sent.raw, sent.t || received, sent.host || settings.host || "");
        const hit = candidates(event.fields).find((v) => has(intel, v));
        if (hit) {
          Object.assign(event.fields, { "threat.indicator": hit, "threat.feed": intel[hit].feed });
          if (intel[hit].family) event.fields["threat.family"] = intel[hit].family;
        }
        const view = E.view(event);
        rows.push({ t: event.t, received: received, fields: event.fields, message: event.message, view: view, rules: active().match(view),
          sender: sent.sender || settings.sender || team[0].username, sample: Boolean(settings.sample),
          size: bytes.encode(typeof sent.raw === "string" ? sent.raw : JSON.stringify(sent.raw)).length });
      });
      rows.sort((a, b) => a.t - b.t);
      rows.forEach((row) => { row.id = nextId; nextId += 1; });
      place(rows);
      const opened = raise(rows, settings.created || received, Boolean(settings.sample));
      tally(rows, received);
      const datasets = {};
      rows.forEach((row) => { const d = row.fields["event.dataset"]; datasets[d] = (datasets[d] || 0) + 1; });
      if (events.length > KEEP) drop(events.slice(0, events.length - KEEP));
      return { accepted: rows.length, alerts: opened.length, opened: opened, datasets: datasets };
    }

    function place(rows) {
      if (!rows.length) return;
      const late = events.length && events[events.length - 1].t > rows[0].t;
      events = events.concat(rows);
      if (late) events.sort((a, b) => a.t - b.t || a.id - b.id);
      const touched = new Set();
      rows.forEach((row) => row.rules.forEach((id) => {
        if (!byRule.has(id)) byRule.set(id, []);
        byRule.get(id).push(row);
        touched.add(id);
      }));
      touched.forEach((id) => byRule.get(id).sort((a, b) => a.t - b.t || a.id - b.id));
    }
    function drop(gone) {
      const ids = new Set(gone);
      events = events.filter((e) => !ids.has(e));
      byRule = new Map(Array.from(byRule, ([id, list]) => [id, list.filter((e) => !ids.has(e))]));
    }
    /* the index of the first event at or after t */
    function from(list, t) {
      let low = 0, high = list.length;
      while (low < high) { const mid = (low + high) >> 1; if (list[mid].t < t) low = mid + 1; else high = mid; }
      return low;
    }

    function raise(rows, created, sample) {
      const set = active(), groups = new Map(), opened = [];
      const join = (rule, row, group, hit) => {
        const key = E.keyOf(group), at = rule.id + "\n\n" + key;
        if (!groups.has(at)) groups.set(at, { rule: rule, key: key, group: group, first: row, hits: [] });
        groups.get(at).hits.push(hit);
      };
      rows.forEach((row) => {
        if (!row.rules.length) return;
        row.rules.forEach((id) => { if (set.alerting.has(id)) { const rule = set.rules.get(id); join(rule, row, E.groupOf(rule, row.view), { t: row.t, id: row.id }); } });
        set.correlations.forEach((rule) => {
          const hit = E.correlationHit(rule, row.id, row.t, row.view, row.rules);
          const group = hit && E.groupOf(rule, row.view);
          if (group && !set.excepted(rule, row.view)) join(rule, row, group, hit);
        });
      });
      const fresh = new Map(rows.map((row) => [row.id, row]));
      groups.forEach((g) => {
        const repeat = g.rule.fold * 1000;
        const open = alerts.filter((a) => a.rule_id === g.rule.id && a.key === g.key && a.last >= g.hits[0].t - repeat).sort((a, b) => b.last - a.last)[0] || null;
        const span = open ? new E.Span(open.first, open.last, open.count, open.event_ids.slice(), open.distinct) : null;
        const hits = g.rule.kind === "correlation" ? around(g, set) : g.hits;
        E.advance(g.rule, hits, span).forEach((changed) => {
          let alert = open;
          if (changed !== span) {
            alert = { id: nextAlert, rule_id: g.rule.id, title: g.rule.title, level: g.rule.level, techniques: g.rule.techniques, key: g.key, group: g.group,
              distinct: changed.distinct, status: "open", verdict: null, assignee_id: null, case_id: null, created_at: created, acknowledged_at: null,
              closed_at: null, sample: sample, entities: new Map() };
            nextAlert += 1;
            alerts.push(alert);
            opened.push(alert.id);
          }
          Object.assign(alert, { first: changed.first, last: changed.last, count: changed.count, event_ids: changed.ids.slice() });
          const seen = changed.ids.filter((id) => fresh.has(id)).map((id) => fresh.get(id).view);
          (seen.length ? seen : [g.first.view]).forEach((v) => E.entitiesOf(v).forEach((e) => {
            const at = e.kind + "\n" + cut(fold(e.name), 255);
            if (!alert.entities.has(at) && alert.entities.size < 40) alert.entities.set(at, { kind: e.kind, name: cut(e.name, 255) });
          }));
        });
      });
      return opened;
    }

    /* a correlation's new matches, with the group's earlier ones near them */
    function around(g, set) {
      const window = g.rule.window * 1000, fresh = new Set(g.hits.map((h) => h.id)), old = new Map();
      const first = g.hits[0].t - window, last = g.hits[g.hits.length - 1].t + window;
      g.rule.bases.forEach((base) => {
        const list = byRule.get(base) || [];
        for (let i = from(list, first + 1); i < list.length && list[i].t < last; i++) {
          const row = list[i];
          if (fresh.has(row.id) || old.has(row.id)) continue;
          const group = E.groupOf(g.rule, row.view);
          if (!group || E.keyOf(group) !== g.key || set.excepted(g.rule, row.view)) continue;
          const hit = E.correlationHit(g.rule, row.id, row.t, row.view, row.rules);
          if (hit) old.set(row.id, Object.assign(hit, { new: false }));
        }
      });
      return g.hits.concat(Array.from(old.values())).sort((a, b) => a.t - b.t || a.id - b.id);
    }

    function tally(rows, received) {
      rows.forEach((row) => {
        const dataset = row.fields["event.dataset"], at = dataset + "\n" + row.sender;
        if (!sources.has(at)) sources.set(at, { dataset: dataset, sender: row.sender, events: 0, bytes: 0, first_seen: received, last_seen: received });
        const source = sources.get(at);
        source.events += 1; source.bytes += row.size; source.last_seen = Math.max(source.last_seen, received);
      });
      count(usage, Math.floor(received / DAY), rows.length);
    }

    function quietSources() {
      const now = clock(), rule = merged().get("log_source_quiet");
      if (!rule || !rule.enabled) return 0;
      let raised = 0;
      sources.forEach((s) => {
        const group = { "event.dataset": s.dataset, "log.sender": s.sender }, key = E.keyOf(group);
        if (now - s.last_seen <= DAY || now - s.last_seen >= 3 * DAY || s.events < 100) return;
        if (alerts.some((a) => a.rule_id === rule.id && a.key === key && a.first === s.last_seen)) return;
        alerts.push({ id: nextAlert, rule_id: rule.id, title: rule.title, level: rule.level, techniques: rule.techniques, key: key, group: group, first: s.last_seen,
          last: now, count: 1, distinct: 0, event_ids: [], status: "open", verdict: null, assignee_id: null, case_id: null, created_at: now,
          acknowledged_at: null, closed_at: null, sample: true, entities: new Map() });
        nextAlert += 1; raised += 1;
      });
      return raised;
    }

    /* ── searching ── */
    function read(query) {
      try { return E.parseQuery(query); }
      catch (error) { if (error instanceof E.QueryError) throw new Refused(422, "query", error.message, { at: error.at }); throw error; }
    }
    const between = (start, end) => events.slice(from(events, start), from(events, end));
    const shownEvent = (e) => ({ id: e.id, t: e.t, received: e.received, fields: e.fields, message: e.message, rules: e.rules.slice() });

    function histogram(rows, start, end) {
      const step = stepFor(start, end), bars = new Map();
      rows.forEach((e) => {
        const at = e.t - (e.t % step);
        if (!bars.has(at)) bars.set(at, [at, 0, 0]);
        bars.get(at)[1] += 1;
        if (e.rules.length) bars.get(at)[2] += 1;
      });
      return [step, Array.from(bars.values()).sort((a, b) => a[0] - b[0])];
    }
    const top = (map, n) => Array.from(map).sort((a, b) => b[1] - a[1] || by(a[0], b[0])).slice(0, n);
    function facets(rows) {
      const found = {};
      FACETS.forEach((name) => {
        const seen = new Map();
        rows.forEach((e) => { const v = e.fields[name]; if (v) count(seen, cut(fold(v), name.endsWith(".ip") ? 45 : 255)); });
        if (seen.size) found[name] = top(seen, 6);
      });
      return found;
    }
    function figures(rows, stats) {
      const groups = new Map();
      rows.forEach((e) => {
        const values = stats.by.map((name) => e.view[name]);
        if (values.some((v) => !v)) return;
        const names = values.map(fold), at = names.join("\n");
        if (!groups.has(at)) groups.set(at, { names: names, rows: [] });
        groups.get(at).rows.push(e);
      });
      if (!stats.by.length && !groups.size) groups.set("", { names: [], rows: [] });
      const measure = { count: (list) => list.length,
        dc: (list, f) => new Set(list.map((e) => e.view[f]).filter((v) => v !== undefined).map(fold)).size };
      const numbers = (list, f) => list.map((e) => E.number(e.view[f])).filter((v) => v !== null);
      const total = (v) => v.reduce((a, b) => a + b, 0);
      const more = { sum: total, min: (v) => v.reduce((a, b) => Math.min(a, b)), max: (v) => v.reduce((a, b) => Math.max(a, b)), avg: (v) => total(v) / v.length };
      const made = Array.from(groups.values(), (g) => g.names.concat(stats.aggs.map((a) => {
        if (measure[a.fn]) return measure[a.fn](g.rows, a.field);
        const values = numbers(g.rows, a.field);
        return values.length ? tidy(more[a.fn](values)) : null;
      })));
      const n = stats.by.length, way = stats.order === "asc" ? 1 : -1;
      made.sort((a, b) => (a[n] === null) - (b[n] === null) || way * (a[n] - b[n]) || a.slice(0, n).reduce((r, v, i) => r || by(v, b[i]), 0));
      return { columns: stats.by.concat(stats.aggs.map((a) => (a.fn === "count" ? "count" : a.fn + "(" + a.field + ")"))), groups: n, rows: made.slice(0, stats.limit) };
    }

    function search(params) {
      const began = root.performance ? root.performance.now() : 0;
      const [start, end] = range(params), limit = whole(params.limit, 50, 1, 500);
      const query = read(params.q || ""), test = matcher(query.where);
      const rows = between(start, end).filter(test);
      const out = { from: start, to: end, stats: query.stats ? figures(rows, query.stats) : null };
      let left = query.stats ? [] : rows;
      if (params.before) { const [t, id] = params.before.split(".").map(Number); left = left.filter((e) => e.t < t || (e.t === t && e.id < id)); }
      const page = left.slice(-limit).reverse();
      out.events = page.map(shownEvent);
      out.next = left.length > limit ? [page[page.length - 1].t, page[page.length - 1].id] : null;
      if (!params.before) {
        out.total = rows.length; out.capped = false;
        [out.step, out.histogram] = histogram(rows, start, end);
        out.facets = query.stats ? {} : facets(rows);
      }
      out.took_ms = root.performance ? Math.round(root.performance.now() - began) : 0;
      return out;
    }
    const whole = (value, usual, low, high) => {
      if (value === undefined || value === "") return usual;
      const n = Number(value);
      if (!Number.isInteger(n) || n < low || n > high) throw new Refused(422, "invalid", "a number from " + low + " to " + high + " is expected");
      return n;
    };
    function range(params) {
      const end = params.to ? Number(params.to) : clock() + MINUTE;
      const start = params.from ? Number(params.from) : end - whole(params.hours, 24, 1, 8784) * HOUR;
      if (start >= end) throw new Refused(422, "range", "the search ends before it starts");
      return [start, end];
    }

    /* ── alerts ── */
    const person = (id) => { const p = team.find((m) => m.id === id); return p ? { id: p.id, username: p.username, display_name: p.display_name } : null; };
    function shownAlert(a) {
      const rule = E.rules.find((r) => r.id === a.rule_id);
      const order = (rule ? rule.group_by : []).concat(Object.keys(a.group).sort()), group = {};
      order.forEach((name) => { if (has(a.group, name)) group[name] = a.group[name]; });
      return { id: a.id, rule_id: a.rule_id, title: a.title, level: a.level, group: group, techniques: techniques(a.techniques), first: a.first, last: a.last,
        count: a.count, distinct: a.distinct, status: a.status, verdict: a.verdict, assignee: person(a.assignee_id), case_id: a.case_id, created_at: a.created_at,
        acknowledged_at: a.acknowledged_at, closed_at: a.closed_at, sample: a.sample };
    }
    const named = (a) => Array.from(a.entities.entries()).sort((x, y) => by(x[1].kind, y[1].kind) || by(x[0], y[0])).map(([, e]) => ({ kind: e.kind, name: e.name }));
    const names = (a, kind, name) => a.entities.has(kind + "\n" + cut(fold(name), 255));

    function listed(params) {
      const q = fold((params.q || "").trim()), since = params.hours ? clock() - whole(params.hours, 24, 1, 8784) * HOUR : 0;
      const found = alerts.filter((a) =>
        (!params.status || (params.status === "active" ? a.status !== "closed" : a.status === params.status)) &&
        (!params.level || a.level === params.level) && (!params.rule || a.rule_id === params.rule) &&
        (params.assignee === undefined || params.assignee === "" || (a.assignee_id || 0) === Number(params.assignee)) && a.last >= since &&
        (!params.kind || !params.name || names(a, params.kind, params.name)) &&
        (!q || fold(a.title).includes(q) || Array.from(a.entities.keys()).some((k) => k.slice(k.indexOf("\n") + 1).includes(q))));
      found.sort((a, b) => ((params.sort || "level") === "level" ? RANK[b.level] - RANK[a.level] : 0) || b.last - a.last || b.id - a.id);
      const levels = {}, offset = whole(params.offset, 0, 0, 100000);
      LEVELS.slice().reverse().forEach((level) => { levels[level] = found.filter((a) => a.level === level).length; });
      return { total: found.length, levels: levels,
        alerts: found.slice(offset, offset + whole(params.limit, 50, 1, 200)).map((a) => Object.assign(shownAlert(a), { entities: named(a) })) };
    }
    function alertOf(id) {
      const alert = alerts.find((a) => a.id === Number(id));
      if (!alert) throw new Refused(404, "not_found", "no such alert");
      return alert;
    }
    function detail(id) {
      const alert = alertOf(id), wanted = new Set(alert.event_ids), held = events.filter((e) => wanted.has(e.id));
      const related = alerts.filter((a) => a !== alert && a.last >= alert.first - DAY && a.first <= alert.last + DAY &&
        Array.from(alert.entities.keys()).some((key) => a.entities.has(key))).sort((a, b) => a.first - b.first || a.id - b.id).slice(0, 50);
      return Object.assign(shownAlert(alert), { entities: named(alert), events: held.map(shownEvent), events_gone: wanted.size - held.length, related: related.map(shownAlert) });
    }
    function update(ids, changes) {
      const found = ids.map(alertOf);
      if (!["status", "verdict", "assignee_id"].some((k) => has(changes, k))) throw new Refused(422, "invalid", "nothing to change: send status, verdict or assignee_id");
      if (changes.assignee_id && !person(changes.assignee_id)) throw new Refused(422, "invalid", "the assignee must be an active member of this workspace");
      let changed = 0;
      const now = clock();
      found.forEach((a) => {
        const status = changes.status || a.status, before = [a.status, a.verdict, a.assignee_id].join();
        if (status === "closed" && !VERDICTS.includes(changes.verdict || a.verdict)) throw new Refused(422, "invalid", "closing an alert needs a verdict: " + VERDICTS.join(", "));
        if (status !== "closed" && changes.verdict) throw new Refused(422, "invalid", "only a closed alert has a verdict");
        if (has(changes, "assignee_id")) a.assignee_id = changes.assignee_id;
        if (status === "closed") { a.verdict = changes.verdict || a.verdict; a.closed_at = a.status === "closed" ? a.closed_at : now; }
        else { a.verdict = null; a.closed_at = null; }
        if (status !== "open" && a.acknowledged_at === null) a.acknowledged_at = now;
        a.status = status;
        if (before !== [a.status, a.verdict, a.assignee_id].join()) changed += 1;
      });
      return changed;
    }

    /* ── risk: 100 × (1 − Π(1 − pᵢ)) over distinct rules, each halved every two days ── */
    function risk(list, now) {
      const best = new Map();
      list.forEach((a) => {
        if (a.verdict === "false_positive" || a.verdict === "benign") return;
        const p = (WEIGHT[a.level] || 0) * 0.5 ** (Math.max(0, now - a.last) / (48 * HOUR));
        if (!best.has(a.rule_id) || p > best.get(a.rule_id).p) best.set(a.rule_id, { rule_id: a.rule_id, title: a.title, level: a.level, last: a.last, p: p });
      });
      const parts = Array.from(best.values()).sort((a, b) => b.p - a.p || by(a.rule_id, b.rule_id));
      const left = parts.reduce((product, part) => product * (1 - part.p), 1);
      return { score: Math.floor(100 * (1 - left) + 0.5), parts: parts.map((part) => Object.assign({}, part, { p: Math.round(part.p * 1e4) / 1e4 })) };
    }
    function risky(now, wanted) {
      const found = new Map();
      alerts.filter((a) => a.last >= now - 7 * DAY).sort((a, b) => b.last - a.last || a.id - b.id).forEach((a) => a.entities.forEach((e, key) => {
        if (!wanted(e.kind, key.slice(key.indexOf("\n") + 1))) return;
        if (!found.has(key)) found.set(key, { kind: e.kind, name: e.name, alerts: [] });
        found.get(key).alerts.push({ id: a.id, rule_id: a.rule_id, title: a.title, level: a.level, first: a.first, last: a.last, verdict: a.verdict, status: a.status });
      }));
      return Array.from(found.values());
    }
    function entities(params) {
      const now = clock(), q = fold((params.q || "").trim());
      return risky(now, (kind, name) => (!params.kind || kind === params.kind) && (!q || name.includes(q))).map((f) => ({
        kind: f.kind, name: f.name, risk: risk(f.alerts, now).score, alerts: f.alerts.length, open: f.alerts.filter((a) => a.status !== "closed").length,
        level: f.alerts.reduce((worst, a) => (RANK[a.level] > RANK[worst] ? a.level : worst), f.alerts[0].level),
        first: Math.min(...f.alerts.map((a) => a.first)), last: Math.max(...f.alerts.map((a) => a.last))
      })).sort((a, b) => b.risk - a.risk || b.last - a.last || by(a.name, b.name)).slice(0, whole(params.limit, 100, 1, 500));
    }
    function entity(params) {
      const now = clock(), name = fold(params.name || ""), kind = params.kind;
      const fields = { host: ["host.name"], user: ["user.name"], ip: ["source.ip", "destination.ip"] }[kind];
      if (!fields || !name) throw new Refused(422, "invalid", "send kind (host, user or ip) and name");
      const found = risky(now, (k, n) => k === kind && n === cut(name, 255))[0];
      const rows = events.filter((e) => e.t >= now - 7 * DAY && fields.some((f) => e.fields[f] && fold(e.fields[f]) === name));
      if (!found && !rows.length) throw new Refused(404, "not_found", "nothing here names it in the last seven days");
      const [step, bars] = histogram(rows, now - 7 * DAY, now);
      return { kind: kind, name: found ? found.name : params.name, risk: risk(found ? found.alerts : [], now), alerts: found ? found.alerts.slice(0, 100) : [],
        events: rows.length, first: rows.length ? rows[0].t : null, last: rows.length ? rows[rows.length - 1].t : null, step: step, histogram: bars, facets: facets(rows) };
    }

    const logSources = () => Array.from(sources.values()).sort((a, b) => b.last_seen - a.last_seen || by(a.dataset, b.dataset) || by(a.sender, b.sender)).map((s) => Object.assign({ dataset: s.dataset,
      name: NAMES[s.dataset] || s.dataset, sender: s.sender, events: s.events, bytes: s.bytes, first_seen: s.first_seen, last_seen: s.last_seen }, { quiet: clock() - s.last_seen > DAY }));

    function overview(params) {
      const now = clock(), hours = whole(params.hours, 24, 1, 720), span = hours * HOUR, start = now - span;
      const made = (low, high) => alerts.filter((a) => a.first >= low && a.first < high).length;
      const rows = between(start, now + HOUR), recent = alerts.filter((a) => a.last >= start), step = stepFor(start, now);
      const active = {}, bars = new Map(), used = new Map(), rulesSeen = new Map();
      LEVELS.slice().reverse().forEach((level) => { active[level] = alerts.filter((a) => a.status !== "closed" && a.level === level).length; });
      recent.forEach((a) => {
        const at = Math.max(a.first, start), bar = at - (at % step);
        if (!bars.has(bar)) bars.set(bar, {});
        bars.get(bar)[a.level] = (bars.get(bar)[a.level] || 0) + 1;
        a.techniques.forEach((id) => count(used, id));
        if (!rulesSeen.has(a.rule_id)) rulesSeen.set(a.rule_id, { rule_id: a.rule_id, title: a.title, level: a.level, alerts: 0 });
        rulesSeen.get(a.rule_id).alerts += 1;
      });
      const all = logSources();
      return { hours: hours, from: start, to: now, step: step, events: rows.length, events_before: between(start - span, start).length,
        alerts: made(start, now + HOUR), alerts_before: made(start - span, start), active: active, volume: histogram(rows, start, now)[1],
        alert_bars: Array.from(bars).sort((a, b) => a[0] - b[0]), techniques: Object.fromEntries(top(used, used.size)),
        rules: Array.from(rulesSeen.values()).sort((a, b) => RANK[b.level] - RANK[a.level] || b.alerts - a.alerts || by(a.rule_id, b.rule_id)).slice(0, 8),
        median_ack_ms: median(recent.filter((a) => a.acknowledged_at).map((a) => a.acknowledged_at - a.created_at)),
        median_close_ms: median(recent.filter((a) => a.closed_at).map((a) => a.closed_at - a.created_at)),
        entities: entities({ limit: 8 }), sources: all.length, quiet: all.filter((s) => s.quiet) };
    }

    /* ── rules, as people change them ── */
    function rulesListed() {
      const since = clock() - 7 * DAY, seen = new Map();
      alerts.filter((a) => a.last >= since).forEach((a) => { const [n, last] = seen.get(a.rule_id) || [0, 0]; seen.set(a.rule_id, [n + 1, Math.max(last, a.last)]); });
      return Array.from(merged().values()).filter((r) => !r.silent).map((r) => Object.assign(shownRule(r), {
        alerts_7d: (seen.get(r.id) || [0, null])[0], last_alert: (seen.get(r.id) || [0, null])[1] }));
    }
    function compile(source, slug) {
      if (source.sigma !== undefined) throw new Refused(422, "sigma", "the demo has no YAML reader: your own server imports Sigma rules as they are");
      const query = read(source.query || "");
      if (query.stats) throw new Refused(422, "query", "leave out the part after `|`: a rule tests single events");
      if (query.where.all) throw new Refused(422, "query", "an empty query matches everything: say what to look for");
      if (!source.title || source.title.trim().length < 3) throw new Refused(422, "invalid", "a rule needs a title");
      const id = slug || source.title.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 80) || "search";
      return { id: id, title: source.title, description: "", level: source.level || "medium", kind: "event", where: E.simplify(query.where), silent: false, techniques: [],
        falsepositives: [], respond: [], group_by: source.group_by && source.group_by.length ? source.group_by : ["host.name", "user.name", "source.ip"], fold: 3600, source: "search", written: source };
    }
    function ruleOf(id) {
      const rule = merged().get(id);
      if (!rule || rule.silent) throw new Refused(404, "not_found", "no such rule");
      return rule;
    }
    function tune(id, changes) {
      ruleOf(id);
      const next = Object.assign({}, tuned.get(id));
      if (has(changes, "enabled")) next.enabled = changes.enabled;
      if (has(changes, "level")) next.level = changes.level;
      if (has(changes, "exceptions")) next.exceptions = changes.exceptions.map((e) => ({ query: e.query, note: e.note || "", by: team[0].username, at: clock(), where: compile({ title: "exception", query: e.query }).where }));
      if (has(changes, "source")) {
        if (!own.has(id)) throw new Refused(422, "builtin", "a built-in rule cannot be rewritten: turn it off and save your own");
        own.set(id, compile(changes.source, id));
      }
      next.updated_at = clock();
      tuned.set(id, next);
      changedRules();
      return shownRule(merged().get(id));
    }
    function attempt(source, params) {
      const hours = whole(params.hours, 24, 1, 720), rule = Object.assign(compile(source), { enabled: true });
      const set = new E.RuleSet([rule]), rows = between(clock() - hours * HOUR, Infinity).filter((e) => set.match(e.view).length).reverse();
      const found = E.run(set, rows.map((e) => ({ t: e.t, view: e.view })));
      return { rule: shownRule(Object.assign(rule, { builtin: false, written: null })), hours: hours, events: rows.length, truncated: false, alert_count: found.length,
        alerts: found.slice(-50).reverse().map((a) => ({ first: a.first, last: a.last, count: a.count, distinct: a.distinct, group: a.group, event_ids: a.ids.map((i) => rows[i].id) })) };
    }

    /* ── what a body holds: an array, {"events": […]}, one object, or a record on each line ── */
    function records(text) {
      if (/^\s*[[{]/.test(text)) {
        try {
          const data = JSON.parse(text), list = Array.isArray(data) ? data : Array.isArray(data.events) ? data.events : [data];
          return list.filter((r) => typeof r === "string" || (r && typeof r === "object" && !Array.isArray(r))).map((r) => (typeof r === "string" ? r : JSON.stringify(r)));
        } catch (_) { /* a record on each line, then */ }
      }
      return text.split("\n").filter((line) => line.trim());
    }
    function receive(text, params) {
      const list = records(text), used = usage.get(Math.floor(clock() / DAY)) || 0;
      if (list.length > MAX_BATCH) throw new Refused(413, "too_many", "a batch holds at most 10,000 events: this one has " + list.length.toLocaleString("en"));
      if (used + list.length > BUDGET) throw new Refused(429, "event_budget", "that is more than a day's budget");
      const taken = take(list, { host: params.host });
      return { accepted: taken.accepted, alerts: taken.alerts, datasets: taken.datasets };
    }
    function forget(what) {
      const gone = what === "all" ? events.slice() : events.filter((e) => e.sample);
      drop(gone);
      if (what !== "all") alerts = alerts.filter((a) => !a.sample);
      return { deleted: gone.length };
    }

    /* ── the routes ── */
    const ROUTES = [
      ["GET", /^\/api\/siem\/overview$/, (_, p) => overview(p)],
      ["GET", /^\/api\/search$/, (_, p) => search(p)],
      ["GET", /^\/api\/events\/(\d+)$/, ([id]) => { const e = events.find((x) => x.id === Number(id)); if (!e) throw new Refused(404, "not_found", "no such event"); return shownEvent(e); }],
      ["POST", /^\/api\/events$/, (_, p, body) => receive(typeof body === "string" ? body : JSON.stringify(body), p)],
      ["DELETE", /^\/api\/events$/, (_, p) => forget(p.what || "sample")],
      ["GET", /^\/api\/searches$/, () => searches.slice().sort((a, b) => by(a.name, b.name))],
      ["POST", /^\/api\/searches$/, (_, p, body) => { read(body.query || ""); const s = { id: nextSearch, name: body.name, query: body.query || "", hours: body.hours || 24 }; nextSearch += 1; searches.push(s); return s; }],
      ["DELETE", /^\/api\/searches\/(\d+)$/, ([id]) => { if (!searches.some((s) => s.id === Number(id))) throw new Refused(404, "not_found", "no such saved search"); searches = searches.filter((s) => s.id !== Number(id)); return null; }],
      ["GET", /^\/api\/alerts$/, (_, p) => listed(p)],
      ["PATCH", /^\/api\/alerts$/, (_, p, body) => ({ changed: update(body.ids, body) })],
      ["GET", /^\/api\/alerts\/(\d+)$/, ([id]) => { const found = detail(id); return Object.assign(found, { rule: rulesListed().find((r) => r.id === found.rule_id) || null }); }],
      ["PATCH", /^\/api\/alerts\/(\d+)$/, ([id], p, body) => { update([Number(id)], body); return detail(id); }],
      ["POST", /^\/api\/alerts\/(\d+)\/case$/, ([id], p, body) => {
        const alert = alertOf(id), made = cases(detail(id), merged().get(alert.rule_id), clock(), body && body.case_id);
        alert.case_id = made.case_id;
        if (alert.status === "open") update([alert.id], { status: "acknowledged" });
        return made;
      }],
      ["GET", /^\/api\/rules$/, () => rulesListed()],
      ["POST", /^\/api\/rules$/, (_, p, body) => {
        const rule = compile(body);
        if (merged().has(rule.id)) throw new Refused(409, "taken", "there is a rule called `" + rule.id + "` already: give this one another name");
        own.set(rule.id, rule); tuned.set(rule.id, { updated_at: clock() }); changedRules();
        return shownRule(merged().get(rule.id));
      }],
      ["POST", /^\/api\/rules\/try$/, (_, p, body) => attempt(body, p)],
      ["PATCH", /^\/api\/rules\/([a-z0-9_-]+)$/, ([id], p, body) => tune(id, body)],
      ["DELETE", /^\/api\/rules\/([a-z0-9_-]+)$/, ([id]) => { if (!own.has(id)) throw new Refused(404, "not_found", "no such rule of your own; a built-in rule is turned off, not deleted"); own.delete(id); tuned.delete(id); changedRules(); return null; }],
      ["GET", /^\/api\/entities$/, (_, p) => entities(p)],
      ["GET", /^\/api\/entity$/, (_, p) => entity(p)],
      ["GET", /^\/api\/logsources$/, () => ({ sources: logSources(), formats: E.formats, today: usage.get(Math.floor(clock() / DAY)) || 0, budget: BUDGET, stored: events.length, max_batch_bytes: 5242880 })]
    ];

    /* What the page calls for `request("/api/alerts?status=active", { method, body })`. Answers are
       copies: a pane that changes what it was given changes nothing here. */
    function request(path, how) {
      const settings = how || {}, method = (settings.method || "GET").toUpperCase();
      const url = new URL(path, "http://demo"), params = Object.fromEntries(url.searchParams);
      for (const [verb, pattern, answer] of ROUTES) {
        const m = verb === method && pattern.exec(url.pathname);
        if (!m) continue;
        let body = settings.body;
        if (typeof body === "string" && url.pathname !== "/api/events") body = JSON.parse(body);
        const made = answer(m.slice(1), params, body === undefined ? {} : body);
        return made === null || made === undefined ? null : JSON.parse(JSON.stringify(made));
      }
      throw new Refused(404, "demo", "the demo does not answer this");
    }

    return { request, take, quietSources, alerts: () => alerts, size: () => events.length, handles: (path) => ROUTES.some(([, p]) => p.test(new URL(path, "http://demo").pathname)) };
  }

  const has = (object, key) => Object.prototype.hasOwnProperty.call(object, key);

  return { create, Refused };
});
