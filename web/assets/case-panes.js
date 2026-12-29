/* IntelPulse · Cases: what someone is working on, from the first alert to the reason it was closed.
 *
 * The list beside the case, as Alerts has it. A case holds its alerts, its indicators, what it was
 * made from, and one line of activity: every change from the audit log and every note, in order.
 * Written for the API, like every pane; in the demo the tab answers it (demo-live.js).
 *
 * Titles, evidence and notes are text someone else wrote. They are escaped where they are drawn.
 */
(function () {
  "use strict";

  const K = window.IntelPulseServerKit, S = window.IntelPulseSiemKit, E = window.IntelPulseSiemEngine;
  if (!K || !S || !E) return;
  const { esc, badge, whole, text, list, objects, emptyState, failed, life, quiet, get, safeUrl } = K;
  const { SPLIT, back, paint, inUse, place, searchFor, plural, number, agoTag, time, at, icon, initials, send, statusText, refresh, VERDICTS } = S;
  const $ = (sel, scope) => (scope || document).querySelector(sel);
  const $$ = (sel, scope) => Array.from((scope || document).querySelectorAll(sel));

  const PAGE = 50, NOTE_LIMIT = 8000;
  const STATUS = { new: "Waiting", in_progress: "In progress", closed: "Closed" };
  const FROM = { detection: "a detection", paste: "the workbench", ui: "the workbench", upload: "an uploaded file", webhook: "another tool", api: "the API", manual: "the workbench" };
  const SINKS = { jira: "Jira", servicenow: "ServiceNow" };
  const ms = (iso) => Date.parse(iso) || 0;
  const state = (c) => (c.status === "closed" ? "Closed" + (VERDICTS[c.closed_reason] ? ", " + VERDICTS[c.closed_reason].toLowerCase() : "") : STATUS[c.status] || "Waiting");
  const dot = { new: "open", in_progress: "acknowledged", closed: "closed" };
  /* The demo's visitor is its first analyst, and an admin. */
  const me = () => (window.IntelPulseData.session && window.IntelPulseData.session.user) || (window.IntelPulseData.server ? {} : { id: 1, role: "admin", demo: true });

  function row(c, how) {
    return '<li class="al' + (c.status === "closed" ? " done" : "") + '" data-id="' + esc(c.id) + '"><a href="' + esc(place("cases", [c.id], how.query)) + '"' + (how.current ? ' aria-current="true"' : "") + ">" +
      badge(c.priority || c.verdict) + "<b>" + esc(c.title || "Untitled") + '</b><span class="al-who">' + (whole(c.indicator_count) ? plural(c.indicator_count, "indicator") : "No indicators") + ", from " + esc(FROM[c.source] || c.source) + "</span>" +
      '<span class="al-meta">' + agoTag(ms(c.created_at)) + " · " + esc(state(c).toLowerCase()) + (c.assignee ? ' · <span class="who" title="' + esc(c.assignee.display_name) + '">' + esc(initials(c.assignee)) + "</span>" : "") +
        (whole(c.ticket_count) ? " · " + plural(c.ticket_count, "ticket") : "") + (c.held ? " · held" : "") + "</span></a></li>";
  }

  /* ── what happened: one sentence for each line of the audit log ── */
  function told(entry) {
    const d = entry.detail || {}, said = [];
    if (entry.what === "case.updated") {
      if (d.status) said.push(d.status.to === "closed" ? "closed it" + (d.closed_reason && VERDICTS[d.closed_reason.to] ? " as " + VERDICTS[d.closed_reason.to].toLowerCase() : "") : d.status.from === "closed" ? "opened it again" : d.status.to === "in_progress" ? "started work" : "put it back in the queue");
      else if (d.closed_reason) said.push("changed the reason to " + (VERDICTS[d.closed_reason.to] || "none").toLowerCase());
      if ("assignee" in d) said.push(d.assignee ? "gave it to " + d.assignee : "took it from everyone");
      return said.join(" and ") || "changed it";
    }
    return { "triage.completed": "looked the indicators up", "alert.received": /^intelpulse$/i.test(d.source) ? "opened the case" : "sent it from “" + text(d.source || "another tool") + "”", "case.alert_added": "added the alert “" + text(d.title) + "”",
      "ticket.created": "raised " + text(d.key) + " in " + (SINKS[d.sink] || text(d.sink)), "case.held": "put it on hold, past retention", "case.released": "released it to retention",
      "case.input_deleted": "deleted what it was made from", "case.note_deleted": "deleted a note" }[entry.what] || entry.what;
  }
  function activity(c) {
    const user = me();
    const entries = objects(c.timeline).map((t) => ({ t: ms(t.at), html: '<i aria-hidden="true"></i>' + time(ms(t.at), at(ms(t.at))) + "<p><b>" + esc(t.by) + "</b> " + esc(told(t)) + "</p>" }))
      .concat(objects(c.notes).map((n) => ({ t: ms(n.created_at), html: '<i aria-hidden="true" class="wrote"></i>' + time(ms(n.created_at), at(ms(n.created_at))) +
        '<div class="note" data-note="' + whole(n.id) + '"><p class="note-by"><b>' + esc(n.author ? n.author.display_name || n.author.username : "Someone who has left") + "</b>" + (n.edited_at ? " <small>changed " + agoTag(ms(n.edited_at)) + "</small>" : "") + "</p>" +
        '<p class="note-text">' + esc(n.text) + "</p>" + (n.author && n.author.id === user.id ? '<button type="button" class="note-act" data-edit>Edit</button>' : "") +
        ((n.author && n.author.id === user.id) || user.role === "admin" ? '<button type="button" class="note-act" data-drop-note>Delete</button>' : "") + "</div>" })));
    entries.sort((a, b) => a.t - b.t);
    return '<ol class="acts">' + entries.map((x) => "<li>" + x.html + "</li>").join("") + "</ol>";
  }

  /* ── what it was made from ── */
  function madeFrom(c) {
    if (c.input_deleted_at) return '<p class="wb-hint">Deleted ' + esc(at(ms(c.input_deleted_at))) + ". The verdict and the indicators stay.</p>";
    const a = c.alert || {}, evidence = objects(a.evidence).filter((e) => e.text);
    const out = (a.description ? '<p class="dt-what">' + esc(a.description) + "</p>" : "") +
      evidence.slice(0, 30).map((e) => '<div class="proof"><span class="label-xs">' + esc([e.label, e.time && at(ms(e.time), true)].filter(Boolean).join(" · ")) + "</span><pre>" + esc(e.text) + "</pre></div>").join("") +
      (evidence.length > 30 ? '<p class="wb-hint">' + plural(evidence.length - 30, "line") + " more in the report.</p>" : "") +
      (c.raw_input && !evidence.length ? '<div class="proof"><pre>' + esc(c.raw_input) + "</pre></div>" : "");
    return out || '<p class="wb-hint">Nothing was kept with it.</p>';
  }

  function indicators(c) {
    const rows = objects(c.indicators);
    if (!rows.length) return '<p class="wb-hint">No indicator was found in it.</p>';
    const kinds = { ip: "ip", domain: null, url: null, hash: null };
    return '<div class="table-wrap"><table class="table sv-table"><thead><tr><th>Indicator</th><th>Verdict</th><th>Known as</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>' + rows.slice().sort((a, b) => b.score - a.score).map((i) =>
      '<tr><td data-label="Indicator" class="sv-wide"><div class="sv-cell"><span class="mono">' + esc(i.value) + '</span><span class="sv-sub">' + esc(i.type) + "</span></div></td>" +
      '<td data-label="Verdict"><div class="sv-cell">' + badge(i.verdict) + '<span class="sv-sub mono">' + whole(i.score) + " of 100</span></div></td>" +
      '<td data-label="Known as"><div class="sv-cell">' + (list(i.malware_families).length ? esc(list(i.malware_families).join(", ")) : '<span class="sv-sub">nothing known</span>') + "</div></td>" +
      '<td data-label="Look further"><div class="sv-cell"><div class="sv-controls"><a class="btn btn-light btn-sm" href="' + esc(searchFor((kinds[i.type] ? kinds[i.type] + ":" : "") + (kinds[i.type] ? E.exact(text(i.value)) : '"' + text(i.value).replace(/"/g, "") + '"'), { h: 168 })) + '">In the logs</a>' +
        '<button type="button" class="btn btn-light btn-sm" data-lookup="' + esc(i.value) + '">Look it up</button></div></div></td></tr>').join("") + "</tbody></table></div>";
  }

  const cases = () => ({
    title: "Cases",
    sub: "What someone is working on, and what came of it.",
    wide: true,
    body: () => SPLIT("Cases",
      '<div class="split-tools"><div class="seg" role="group" aria-label="Status">' + [["open", "Open"], ["closed", "Closed"], ["", "All"]].map(([v, label]) => '<button type="button" data-status="' + v + '">' + label + "</button>").join("") + "</div>" +
        '<label class="sr-only" for="cs-who">Assignee</label><select class="wb-field sv-select" id="cs-who"><option value="">Anyone</option><option value="me">Mine</option><option value="none">Nobody’s</option></select>' +
        '<label class="sr-only" for="cs-sort">Order</label><select class="wb-field sv-select" id="cs-sort"><option value="priority">Most urgent first</option><option value="new">Newest first</option></select>' +
        '<label class="sr-only" for="cs-q">Filter cases</label><input class="wb-field" id="cs-q" type="search" maxlength="200" placeholder="A title, or part of an indicator" autocomplete="off" spellcheck="false"></div>'),
    mount(root, ctx) {
      const view = life();
      let rows = [], more = false, currentId = "", current = null, members = [], timer = 0, busy = false, turn = 0;
      const filters = () => ({ status: ctx.query().get("status") ?? "open", q: ctx.query().get("q") || "", assignee: ctx.query().get("assignee") || "", sort: ctx.query().get("sort") || "priority" });
      const keep = () => { const f = filters(); return { status: f.status === "open" ? undefined : f.status || "all", q: f.q, assignee: f.assignee, sort: f.sort === "priority" ? undefined : f.sort }; };
      const status = () => { const s = filters().status; return s === "all" ? "" : s; };
      const path = (extra) => "/api/cases/" + encodeURIComponent(currentId) + (extra || "");

      function drawTools() {
        const f = filters();
        $$("[data-status]", root).forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.status === status())));
        if (document.activeElement !== $("#cs-q", root)) $("#cs-q", root).value = f.q;
        $("#cs-who", root).value = f.assignee; $("#cs-sort", root).value = f.sort;
      }
      function drawRows() {
        const box = $("#sp-rows", root), top = box.scrollTop, f = filters();
        box.removeAttribute("aria-busy");
        paint(box, rows.length ? '<ul class="al-list">' + rows.map((c) => row(c, { query: keep(), current: c.id === currentId })).join("") + "</ul>" + (more ? '<button type="button" class="btn btn-light btn-sm more" data-more>Show more</button>' : "")
          : f.q || f.assignee ? emptyState("No cases match", "Try fewer words, or another filter.")
            : status() === "open" ? emptyState("Nothing open", 'Open a case from an <a class="wb-link" href="#/console/alerts">alert</a>, or paste something in the <a class="wb-link" href="#/console/workbench">workbench</a>.') : emptyState("No cases yet", "They start from an alert, the workbench, or another tool."));
        box.scrollTop = top;
      }
      async function loadList(limit) {
        if (busy) return;
        busy = true;
        drawTools();
        const f = filters(), wanted = Math.min(200, limit || Math.max(PAGE, rows.length)), q = new URLSearchParams({ limit: String(wanted), sort: f.sort });
        if (status()) q.set("status", status());
        if (f.q) q.set("q", f.q);
        if (f.assignee) q.set("assignee", f.assignee);
        try {
          const found = objects(await get(view, "/api/cases?" + q));
          if (!view.alive) return;
          rows = found; more = found.length === wanted && wanted < 200;
          drawRows();
          if (!currentId && rows.length && ctx.wide()) loadDetail(rows[0].id, true);
          else if (!currentId) $("#sp-detail", root).innerHTML = emptyState("No case chosen", "Pick one to see its alerts, its notes and what to do with it.");
        } catch (error) { if (!quiet(view, error)) failed($("#sp-rows", root), error, () => loadList()); }
        finally { busy = false; }
      }

      async function loadDetail(id, silent, idle) {
        const mine = ++turn;
        currentId = id;
        $$(".al a", root).forEach((a) => { if (a.parentNode.dataset.id === id) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current"); });
        const box = $("#sp-detail", root);
        try {
          const [c] = await Promise.all([get(view, path()), members.length ? null : get(view, "/api/users").then((m) => { members = objects(m).filter((x) => !x.disabled); }, () => {})]);
          if (!view.alive || turn !== mine || (idle && inUse(box))) return;
          const same = box.dataset.id === id, kept = same ? box.scrollTop : 0, draft = same && $("#cs-note", box) ? $("#cs-note", box).value : "";
          if (same && $(".note textarea", box)) return;            /* someone is changing a note: nothing moves under them */
          current = c; box.dataset.id = id;
          paint(box, detail(c));
          box.scrollTop = kept;
          if (draft) $("#cs-note", box).value = draft;
          if (!silent && !ctx.wide()) box.focus({ preventScroll: true });
        } catch (error) {
          if (quiet(view, error)) return;
          box.innerHTML = back("cases", "Cases", keep()) + emptyState("This case is not here", esc(error.message));
        }
      }

      function detail(c) {
        const user = me(), admin = user.role === "admin", own = admin || (user.id && whole(c.created_by) === user.id), closed = c.status === "closed";
        const its = objects(c.alerts), sinks = list(c.ticket_sinks).filter((s) => SINKS[s]);
        return back("cases", "Cases", keep()) +
          '<header class="dt-head"><div class="dt-line">' + badge(c.priority || c.verdict) + '<span class="st ' + (dot[c.status] || "open") + '">' + esc(state(c)) + "</span>" + (c.held ? '<span class="st">held past retention</span>' : "") + '<span class="mono dt-id">' + esc(text(c.case_id).slice(0, 8)) + "</span></div>" +
            "<h2>" + esc(c.title || "Untitled") + "</h2>" +
            '<p class="dt-what">Opened ' + agoTag(ms(c.created_at)) + " from " + esc(FROM[c.source] || c.source) + ". " + (whole(c.indicator_count) ? "The threat feeds call its " + plural(c.indicator_count, "indicator") + " <b>" + esc(c.verdict) + "</b>, " + whole(c.score) + " of 100." : "No indicator was found in it.") + "</p>" +
            '<div class="dt-acts">' + (c.status === "new" ? '<button type="button" class="btn btn-dark btn-sm" data-state="in_progress">Start work</button>' : "") +
              (closed ? '<button type="button" class="btn btn-light btn-sm" data-state="in_progress">Reopen</button>'
                : '<select class="wb-field sv-select" data-close aria-label="Close as"><option value="">Close as…</option>' + Object.entries(VERDICTS).map(([v, name]) => '<option value="' + v + '">' + name + "</option>").join("") + "</select>") +
              '<select class="wb-field sv-select" data-assign aria-label="Assignee"><option value="">Nobody</option>' + members.map((m) => '<option value="' + whole(m.id) + '"' + (c.assignee && c.assignee.id === m.id ? " selected" : "") + ">" + esc(m.display_name || m.username) + "</option>").join("") + "</select>" +
              '<button type="button" class="btn btn-light btn-sm" data-file="report">Report</button><button type="button" class="btn btn-light btn-sm" data-file="stix" title="STIX 2.1, for MISP, OpenCTI and other threat-intelligence platforms">STIX</button>' +
              sinks.map((s) => '<button type="button" class="btn btn-light btn-sm" data-ticket="' + s + '">Raise in ' + SINKS[s] + "</button>").join("") + "</div>" +
            '<p class="wb-hint" id="cs-said" role="status"></p></header>' +
          (list(c.tickets).length ? '<section class="dt-sec"><h3>Tickets</h3><div class="wb-chips">' + objects(c.tickets).map((t) => { const href = safeUrl(t.url), name = esc((SINKS[t.sink] || t.sink) + " " + t.key); return href ? '<a class="wb-chip" href="' + esc(href) + '" target="_blank" rel="noopener noreferrer">' + name + "</a>" : '<span class="wb-chip">' + name + "</span>"; }).join("") + "</div></section>" : "") +
          (its.length ? '<section class="dt-sec"><h3>' + (its.length === 1 ? "Its alert" : "Its " + number(its.length) + " alerts") + '</h3><ol class="story">' + its.map((a) => '<li><i class="lv-' + esc(a.level) + '"></i>' + time(a.first, at(a.first)) + '<a href="' + esc(place("alerts", [a.id], { status: "all" })) + '">' + esc(a.title) + "</a><small>" + esc([Object.values(a.group || {}).map(text).join(" · "), statusText(a).toLowerCase()].filter(Boolean).join(" · ")) + "</small></li>").join("") + "</ol></section>" : "") +
          '<section class="dt-sec"><h3>Activity</h3>' + activity(c) +
            '<form class="note-new" id="cs-new"><label class="sr-only" for="cs-note">New note</label><textarea class="wb-field" id="cs-note" rows="3" maxlength="' + NOTE_LIMIT + '" placeholder="What you found, what you did, what is left"></textarea><button type="submit" class="btn btn-dark btn-sm">Add note</button></form></section>' +
          '<section class="dt-sec"><h3>Indicators</h3>' + indicators(c) + "</section>" +
          '<section class="dt-sec"><h3>What it was made from</h3>' + madeFrom(c) + "</section>" +
          (user.demo || !own ? "" : '<section class="dt-sec"><h3>Keeping it</h3><div class="wb-row">' +
            (admin ? '<button type="button" class="btn btn-light btn-sm" data-hold>' + (c.held ? "Release to retention" : "Hold past retention") + "</button>" : "") +
            (!c.held && !c.input_deleted_at ? '<button type="button" class="btn btn-light btn-sm" data-drop-input>Delete what it was made from</button>' : "") +
            (admin ? '<button type="button" class="btn btn-light btn-sm" data-delete-case>Delete the case</button>' : "") + "</div></section>");
      }

      const say = (words) => { const box = $("#cs-said", root); if (box) box.textContent = words; };
      /* Every write: do it, say so, draw the case again. */
      async function act(method, where, body, said, button) {
        if (button) button.disabled = true;
        try {
          const answer = await send(view, method, where, body);
          if (!view.alive) return null;
          ctx.toast(typeof said === "function" ? said(answer) : said);
          ctx.counts();
          await Promise.all([loadList(), currentId && loadDetail(currentId, true)]);
          return answer || true;
        } catch (error) {
          if (!quiet(view, error)) { if (button) button.disabled = false; say("That did not work: " + error.message); }
          return null;
        }
      }
      /* What cannot be undone takes two presses. */
      const sure = (button, words) => { if (button.dataset.armed) return true; button.dataset.armed = "1"; button.textContent = words; return false; };
      async function file(kind, button) {
        button.disabled = true;
        try {
          const made = await get(view, path(kind === "stix" ? "/stix" : "/report?fmt=markdown")), stix = kind === "stix";
          const blob = new Blob([typeof made === "string" ? made : JSON.stringify(made, null, 2)], { type: stix ? "application/stix+json" : "text/markdown" });
          const link = document.createElement("a"), url = URL.createObjectURL(blob);
          link.href = url; link.download = "case-" + currentId.slice(0, 8) + (stix ? ".stix.json" : ".md"); link.click();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch (error) { if (!quiet(view, error)) say("No file: " + error.message); }
        if (view.alive) button.disabled = false;
      }
      function edit(box) {
        const note = objects(current.notes).find((n) => n.id === Number(box.dataset.note));
        if (!note) return;
        box.innerHTML = '<form data-note-form><label class="sr-only" for="cs-edit">Your note</label><textarea class="wb-field" id="cs-edit" rows="4" maxlength="' + NOTE_LIMIT + '"></textarea><div class="wb-row"><button type="submit" class="btn btn-dark btn-sm">Save</button><button type="button" class="btn btn-light btn-sm" data-as-it-was>Leave it</button></div></form>';
        $("textarea", box).value = note.text;
        $("textarea", box).focus();
      }
      const undoEdit = () => { $("#sp-detail", root).dataset.id = ""; return loadDetail(currentId, true); };
      const refilter = (changes) => { ctx.setQuery(Object.assign(keep(), changes)); currentId = ""; root.firstElementChild.classList.remove("has-detail"); loadList(PAGE); };

      view.on(root, "click", (event) => {
        const on = (sel) => event.target.closest(sel);
        let el;
        if ((el = on("[data-status]"))) refilter({ status: el.dataset.status === "open" ? undefined : el.dataset.status || "all" });
        else if (on("[data-more]")) loadList(rows.length + PAGE);
        else if ((el = on("[data-state]"))) act("PATCH", path(), { status: el.dataset.state }, current.status === "closed" ? "Open again" : "It is in progress", el);
        else if ((el = on("[data-file]"))) file(el.dataset.file, el);
        else if ((el = on("[data-ticket]"))) act("POST", path("/ticket?sink=" + el.dataset.ticket), undefined, (t) => "Raised " + text(t && t.key), el);
        else if ((el = on("[data-lookup]"))) ctx.triage(el.dataset.lookup);
        else if ((el = on("[data-edit]"))) edit(el.closest(".note"));
        else if (on("[data-as-it-was]")) undoEdit();
        else if ((el = on("[data-drop-note]"))) { if (sure(el, "Press again to delete")) act("DELETE", path("/notes/" + el.closest(".note").dataset.note), undefined, "Note deleted", el); }
        else if ((el = on("[data-hold]"))) act(current.held ? "DELETE" : "POST", path("/hold"), undefined, current.held ? "Released" : "Held", el);
        else if ((el = on("[data-drop-input]"))) { if (sure(el, "Press again: this cannot be undone")) act("DELETE", path("/input"), undefined, "Deleted; the verdict stays", el); }
        else if ((el = on("[data-delete-case]")) && sure(el, "Press again to delete the case")) {
          const gone = path();
          currentId = "";
          act("DELETE", gone, undefined, "Case deleted").then((done) => { if (done) ctx.go(place("cases", [], keep())); });
        }
      });
      view.on(root, "change", (event) => {
        const el = event.target;
        if (el.matches("[data-close]") && el.value) act("PATCH", path(), { status: "closed", closed_reason: el.value }, "Closed as " + VERDICTS[el.value].toLowerCase() + (objects(current.alerts).length ? ", with its " + (current.alerts.length === 1 ? "alert" : "alerts") : ""));
        else if (el.matches("[data-assign]")) act("PATCH", path(), { assignee_id: el.value ? Number(el.value) : null }, el.value ? "Assigned" : "Nobody has it now");
        else if (el.id === "cs-who") refilter({ assignee: el.value });
        else if (el.id === "cs-sort") refilter({ sort: el.value === "priority" ? undefined : el.value });
      });
      view.on(root, "submit", async (event) => {
        event.preventDefault();
        const form = event.target, box = $("textarea", form), words = box.value.trim(), button = $('[type="submit"]', form);
        if (!words) { box.focus(); return; }
        if (form.id === "cs-new") { box.value = ""; if (!(await act("POST", path("/notes"), { text: words }, "Note added", button))) box.value = words; }
        else if (await act("PATCH", path("/notes/" + form.closest(".note").dataset.note), { text: words }, "Note changed", button)) undoEdit();
      });
      view.on(root, "keydown", (event) => {
        if ((event.ctrlKey || event.metaKey) && event.key === "Enter" && event.target.matches("textarea")) event.target.form.requestSubmit();
      });
      view.on($("#cs-q", root), "input", () => { clearTimeout(timer); timer = setTimeout(() => refilter({ q: $("#cs-q", root).value.trim() }), 250); });
      view.on(document, "keydown", (event) => {
        if (ctx.typing(event) || event.ctrlKey || event.metaKey || event.altKey) return;
        const i = rows.findIndex((c) => c.id === currentId), next = rows[{ j: i + 1, k: i - 1 }[event.key]];
        if (next) { event.preventDefault(); ctx.go(place("cases", [next.id], keep())); }
      });

      const show = (parts) => {
        const id = text(parts[0]);
        root.firstElementChild.classList.toggle("has-detail", Boolean(id));
        if (id) loadDetail(id, !rows.length); else { currentId = ""; if (rows.length) loadList(); }
      };
      show(ctx.parts());
      loadList(PAGE);
      const stop = refresh(view, () => { loadList(); if (currentId) loadDetail(currentId, true, true); }, 20000);
      return { leave() { stop(); clearTimeout(timer); view.end(); }, route: show };
    }
  });

  window.IntelPulseSiemPanes.cases = cases;
})();
