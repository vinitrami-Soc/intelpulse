/* IntelPulse · cases, indicators, campaigns and sources, and the kit every pane is built with.
 *
 * Cases and Indicators are written for the API, whoever answers it: a server, or the demo in the tab
 * (demo-live.js). Campaigns and Sources read a server; the demo keeps its own (console-panes.js,
 * suite.js).
 *
 * Each view is { title, sub, body(), mount(root, ctx) }, like the panes in
 * console-panes.js: body() is the frame, painted at once; mount() fetches and
 * fills it, and returns an unmount that aborts whatever is still in flight, so
 * a slow answer never lands in a view that has gone.
 *
 * Everything a server sends is input. Text is escaped where it is written, a
 * number is made a finite number before it is drawn, a link is scheme-checked,
 * and nothing is ever stored in the browser.
 */
(function () {
  "use strict";

  const U = (window.IntelPulsePanes && window.IntelPulsePanes.util) || null;
  if (!U) return;
  const { esc, safeUrl, badge, formatWhen } = U;

  const $ = (sel, scope) => (scope || document).querySelector(sel);
  const $$ = (sel, scope) => Array.from((scope || document).querySelectorAll(sel));
  const finite = (value) => { const n = Number(value); return Number.isFinite(n) ? n : 0; };
  const whole = (value) => Math.max(0, Math.floor(finite(value)));
  const list = (value) => (Array.isArray(value) ? value : []);
  const objects = (value) => list(value).filter((item) => item && typeof item === "object");
  const text = (value) => (typeof value === "string" ? value : value == null ? "" : String(value));
  const count = (n, one, many) => whole(n).toLocaleString() + " " + (whole(n) === 1 ? one : many || one + "s");
  const when = (value) => (value ? formatWhen(value) : "never");

  const BANDS = ["critical", "high", "medium", "low", "informational"];
  const STATUS = { new: "Awaiting triage", in_progress: "In progress", closed: "Closed" };
  const REASONS = { true_positive: "true positive", false_positive: "false positive", benign: "benign", duplicate: "duplicate" };
  /* The session's request: same origin, the cookie, the CSRF token on writes. */
  const request = (path, options) => window.IntelPulseData.request(path, options);

  /* ─── shared pieces ─── */
  const loading = '<p class="wb-hint sv-loading" role="status">Loading…</p>';

  function emptyState(title, detail) {
    return '<div class="empty-state">' +
      '<svg aria-hidden="true" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M8.5 13.5h7"/></svg>' +
      "<b>" + title + "</b><span>" + detail + "</span></div>";
  }
  const toWorkbench = 'Paste an alert in the <a class="wb-link" href="#/console/workbench">workbench</a> and its case lands here.';

  function failed(box, error, retry) {
    const detail = error && error.message ? error.message : "the server did not answer";
    box.innerHTML = '<div class="empty-state" role="alert">' +
      '<svg aria-hidden="true" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v6M12 16.5v.5"/></svg>' +
      "<b>This view could not load</b><span>" + esc(detail) + "</span>" +
      '<button type="button" class="btn btn-light btn-sm" data-sv-retry>Try again</button></div>';
    const again = $("[data-sv-retry]", box);
    if (again) again.addEventListener("click", retry);
  }

  function table(columns, rows) {
    return '<div class="table-wrap"><table class="table sv-table"><thead><tr>' +
      columns.map((c) => "<th>" + esc(c) + "</th>").join("") + "</tr></thead><tbody>" + rows.join("") +
      "</tbody></table></div>";
  }
  /* One element per cell: on a phone a cell is a grid of its label and its content. */
  const cell = (label, html, cls) => '<td data-label="' + esc(label) + '"' + (cls ? ' class="' + cls + '"' : "") + ">" +
    '<div class="sv-cell">' + html + "</div></td>";
  const verdict = (v, score) => badge(v) + (score == null ? "" : '<span class="sv-sub mono">score ' + whole(score) + "</span>");

  /* A view's life: an AbortController for its requests, and listeners removed on the way out. */
  function life() {
    const controller = new AbortController();
    const off = [];
    return {
      signal: controller.signal,
      get alive() { return !controller.signal.aborted; },
      on(node, type, handler) { node.addEventListener(type, handler); off.push(() => node.removeEventListener(type, handler)); },
      end() { controller.abort(); off.forEach((undo) => undo()); }
    };
  }
  const get = (view, path) => request(path, { signal: view.signal });
  const quiet = (view, error) => !view.alive || (error && error.name === "AbortError");

  /* ─────────────────────────────────────────── Indicators */
  function indicators() {
    return {
      title: "Indicators",
      sub: "Each indicator once, with its latest verdict.",
      body: () =>
        '<section class="card panel" aria-labelledby="sv-ind-h">' +
          '<div class="panel-head"><h2 id="sv-ind-h">Indicators</h2></div>' +
          '<form class="wb-row sv-filters" role="search" id="sv-search">' +
            '<label class="sr-only" for="sv-q">Search indicators</label>' +
            '<input class="wb-field" id="sv-q" type="search" name="q" maxlength="200" autocomplete="off" placeholder="Part of an address, domain or hash">' +
            '<label class="sr-only" for="sv-verdict">Verdict</label>' +
            '<select class="wb-field sv-select" id="sv-verdict" name="verdict"><option value="">Any verdict</option>' +
              BANDS.map((b) => '<option value="' + b + '">' + b + "</option>").join("") + "</select>" +
            '<label class="sr-only" for="sv-sort">Sort by</label>' +
            '<select class="wb-field sv-select" id="sv-sort" name="sort">' +
              '<option value="last_seen">Last seen</option><option value="score">Score</option><option value="cases">Cases</option></select>' +
            '<button type="submit" class="btn btn-dark btn-sm">Search</button></form>' +
          '<div id="sv-ind">' + loading + "</div>" +
          '<div class="wb-row" id="sv-more-row" hidden><button type="button" class="btn btn-light btn-sm" id="sv-more">Show more</button></div>' +
        "</section>",
      mount(root) {
        const view = life();
        const PAGE = 50;
        let offset = 0, rows = [];
        async function load(more) {
          if (!more) { offset = 0; rows = []; }
          const params = new URLSearchParams({ limit: String(PAGE), offset: String(offset) });
          for (const [key, value] of new FormData($("#sv-search", root)).entries()) {
            if (typeof value === "string" && value.trim()) params.set(key, value.trim());
          }
          try {
            const page = objects(await get(view, "/api/indicators?" + params.toString()));
            if (!view.alive) return;
            rows = rows.concat(page);
            offset += page.length;
            $("#sv-more-row", root).hidden = page.length < PAGE;
            $("#sv-ind", root).innerHTML = rows.length
              ? table(["Indicator", "Verdict", "Cases", "Flagged by", "First seen", "Last seen"], rows.map((r) => "<tr>" +
                  cell("Indicator", esc(r.value) + '<span class="sv-sub">' + esc(r.type) +
                    (list(r.malware_families).length ? " · " + esc(list(r.malware_families).map(text).join(", ")) : "") + "</span>", "mono sv-wide") +
                  cell("Verdict", verdict(r.verdict, r.score)) +
                  cell("Cases", String(whole(r.cases))) +
                  cell("Flagged by", esc(list(r.flagged_by).map(text).join(", ") || "none")) +
                  cell("First seen", esc(when(r.first_seen)), "mono") + cell("Last seen", esc(when(r.last_seen)), "mono") + "</tr>"))
              : emptyState("No indicators match", $("#sv-q", root).value ? "Try another part of the value." : toWorkbench);
          } catch (error) {
            if (!quiet(view, error)) failed($("#sv-ind", root), error, () => load(false));
          }
        }
        view.on($("#sv-search", root), "submit", (event) => { event.preventDefault(); load(false); });
        view.on($("#sv-more", root), "click", () => load(true));
        load(false);
        return () => view.end();
      }
    };
  }

  /* ─────────────────────────────────────────── Campaign graph */
  /* A campaign as the graph component draws it (console-panes.js, the same one the
     demo uses): the campaign is the hub, each thing its cases share is a cluster,
     and a cluster's members are the cases that share it. Two clusters are linked
     when a case shares both. Every number is made here; every text is the
     server's and is escaped, or set as text, where the graph draws it. */
  const GRAPH_KIND = { malware: "malware", indicator: "ioc", infrastructure: "infra" };
  const verdictIn = (v) => (BANDS.includes(v) ? v : "informational");
  function graphData(c) {
    const titleOf = new Map(objects(c.cases).map((k) => [text(k.id), text(k.title) || text(k.id).slice(0, 8)]));
    const total = Math.max(1, whole(c.case_count));
    const now = new Date().getFullYear();
    const year = (iso) => { const y = parseInt(text(iso).slice(0, 4), 10); return y >= 1970 && y <= now + 1 ? y : now; };
    const clusters = objects(c.links).slice(0, 12).map((l, i) => {
      const ids = list(l.cases).map(text).filter(Boolean);
      return { id: "k" + i, label: text(l.value) || "shared", kind: GRAPH_KIND[l.kind] || "infra",
        pct: Math.max(1, Math.min(100, Math.round((ids.length / total) * 100))), seen: year(l.first_seen),
        nodes: Math.min(12, ids.length), sev: verdictIn(l.verdict), ids: ids };
    });
    const links = [];
    clusters.forEach((a, i) => clusters.slice(i + 1).forEach((b) => {
      if (a.ids.some((id) => b.ids.includes(id))) links.push([a.id, b.id]);
    }));
    const members = {};
    clusters.forEach((k) => { members[k.id] = k.ids.slice(0, 12).map((id) => titleOf.get(id) || id.slice(0, 8)); });
    const years = Array.from(new Set(clusters.map((k) => k.seen))).sort((a, b) => a - b);
    const label = text(c.label) || "Campaign";
    return {
      hub: { label: label, sub: count(c.case_count, "case"), seen: years.length ? years[0] : year(c.first_seen), sev: verdictIn(c.verdict) },
      title: label + " · what this campaign is built from",
      aria: "Relationship graph of the campaign " + label + " in this workspace",
      note: "From this workspace's cases of the last 90 days. A cluster is something two or more of them share; its members are those cases.",
      clusters: clusters.map((k) => ({ id: k.id, label: k.label, kind: k.kind, pct: k.pct, seen: k.seen, nodes: k.nodes, sev: k.sev })),
      links: links, years: years.length ? years : [now], members: members
    };
  }

  function campaignCases(c) {
    return '<section class="card panel sv-card sv-gap" aria-labelledby="sv-cc-h">' +
      '<div class="panel-head"><h2 id="sv-cc-h">Its cases</h2>' + badge(c.verdict) + "</div>" +
      '<p class="wb-hint">' + count(c.case_count, "case") + ", " + esc(when(c.first_seen)) + " to " + esc(when(c.last_seen)) + ". Shared: " +
        objects(c.links).slice(0, 6).map((l) => "<strong>" + esc(l.value) + "</strong> (" + esc(l.kind) + ", " +
          count(list(l.cases).length, "case") + ")").join(", ") + ".</p>" +
      table(["Case", "Verdict", "Status", "Opened"], objects(c.cases).map((k) => "<tr>" +
        cell("Case", esc(k.title), "sv-wide") + cell("Verdict", badge(k.verdict)) +
        cell("Status", esc(STATUS[k.status] || "")) + cell("Opened", esc(when(k.created_at)), "mono") + "</tr>")) +
      "</section>";
  }

  function campaigns() {
    const graph = window.IntelPulsePanes && window.IntelPulsePanes.graph;
    return {
      title: "Campaign graph",
      sub: "Cases that share a family or infrastructure.",
      body: () => '<div id="sv-campaigns">' + loading + "</div>",
      mount(root, ctx) {
        const view = life();
        let found = [], unmountGraph = null;
        const leaveGraph = () => {
          if (!unmountGraph) return;
          const done = unmountGraph;
          unmountGraph = null;
          try { done(); } catch (_) { /* the graph is going either way */ }
        };

        function show(index) {
          leaveGraph();
          const c = found[index] || found[0];
          const host = $("#sv-graph", root);
          if (graph && host) {
            const data = graphData(c);
            host.innerHTML = graph.body(data);
            unmountGraph = graph.mount(host, ctx, data) || null;
          }
          $("#sv-campaign-cases", root).innerHTML = campaignCases(c);
        }

        async function load() {
          try {
            const body = await get(view, "/api/campaigns");
            if (!view.alive) return;
            found = objects(body && body.campaigns);
            const box = $("#sv-campaigns", root);
            if (!found.length) {
              box.innerHTML = '<section class="card panel">' + emptyState("No campaign yet",
                "Two cases become a campaign when they share a malware family, an indicator or infrastructure " +
                "such as an ASN. " + toWorkbench) + "</section>";
              return;
            }
            box.innerHTML = (found.length > 1
              ? '<div class="wb-row sv-pick"><label class="label-xs" for="sv-pick">Campaign</label>' +
                '<select class="wb-field sv-select" id="sv-pick">' + found.map((c, i) => '<option value="' + i + '">' +
                  esc(c.label) + " · " + count(c.case_count, "case") + " · " + esc(c.verdict) + "</option>").join("") + "</select></div>"
              : "") +
              '<div id="sv-graph"></div><div id="sv-campaign-cases"></div>';
            const pick = $("#sv-pick", root);
            if (pick) view.on(pick, "change", () => show(whole(pick.value)));
            show(0);
          } catch (error) {
            if (!quiet(view, error)) failed($("#sv-campaigns", root), error, load);
          }
        }
        load();
        return () => { leaveGraph(); view.end(); };
      }
    };
  }

  /* ─────────────────────────────────────────── Intelligence sources */
  function sources(guide) {
    return {
      title: "Intelligence sources",
      sub: "What each source answered this week.",
      body: () =>
        '<section class="card panel" aria-labelledby="sv-src-h">' +
          '<div class="panel-head"><h2 id="sv-src-h">This workspace\'s sources, last 7 days</h2></div>' +
          '<div id="sv-sources">' + loading + "</div></section>" +
        '<section class="card panel sv-gap" aria-labelledby="sv-feeds-h">' +
          '<div class="panel-head"><h2 id="sv-feeds-h">Offline feeds, shared by the server</h2></div>' +
          '<div id="sv-feeds">' + loading + "</div></section>" +
        '<div class="sv-gap">' + guide() + "</div>",
      mount(root) {
        const view = life();
        async function load() {
          try {
            const body = await get(view, "/api/sources");
            if (!view.alive) return;
            const providers = objects(body && body.providers);
            $("#sv-sources", root).innerHTML = table(["Source", "State", "Asked", "Errors", "Median", "Last error"],
              providers.map((p) => {
                const state = !p.enabled ? "Off" : p.needs_key && !p.key_set ? "On, no key: skipped" : "On";
                const last = p.last_error && typeof p.last_error === "object"
                  ? esc(text(p.last_error.message) || text(p.last_error.status)) + '<span class="sv-sub">' + esc(when(p.last_error.at)) + "</span>"
                  : "none";
                return "<tr>" + cell("Source", esc(p.label || p.name)) + cell("State", esc(state)) +
                  cell("Asked", whole(p.queries) + " (" + whole(p.answered) + " answered)") +
                  cell("Errors", whole(p.errors) + (whole(p.rate_limited) ? ", " + whole(p.rate_limited) + " rate limited" : "")) +
                  cell("Median", p.median_latency_ms == null ? "n/a" : whole(p.median_latency_ms) + " ms", "mono") +
                  cell("Last error", last, "sv-wide") + "</tr>";
              }));
            const feeds = objects(body && body.feeds);
            $("#sv-feeds", root).innerHTML = feeds.length
              ? table(["Feed", "Rows", "Last refresh", "State"], feeds.map((f) => "<tr>" +
                  cell("Feed", esc(f.feed), "mono") + cell("Rows", whole(f.stored_rows).toLocaleString()) +
                  cell("Last refresh", esc(when(f.ran_at)), "mono") + cell("State", f.ok ? "ok" : esc("failed: " + text(f.detail))) + "</tr>"))
              : emptyState("No feed imported", "The server's owner imports the offline feeds with <code>make feeds</code>.");
          } catch (error) {
            if (!quiet(view, error)) failed($("#sv-sources", root), error, load);
          }
        }
        load();
        return () => view.end();
      }
    };
  }

  /* The pieces the workspace panes (console-admin.js) build with, so both files
     escape, fetch, fail and empty the same way. */
  window.IntelPulseServerKit = {
    esc, safeUrl, badge, when, whole, text, list, objects, count, table, cell, emptyState, failed,
    loading, life, get, quiet, request
  };

  /* name -> (session, helpers) => view. suite.js asks for a view only when signed in. */
  window.IntelPulseServerViews = {
    indicators: () => indicators(),
    campaigns: () => campaigns(),
    sources: (session, helpers) => sources(helpers.sourcesGuide)
  };
})();
