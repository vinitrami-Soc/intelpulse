(function () {
  "use strict";
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const store = {
    get(k, d) { try { const v = localStorage.getItem("ip:" + k); return v === null ? d : JSON.parse(v); } catch (_) { return d; } },
    set(k, v) { try { localStorage.setItem("ip:" + k, JSON.stringify(v)); } catch (_) {} }
  };

  /* The weights and authority values are the ones backend/app ships. A source
     with no key configured reports "skipped" — never "clean". */
  /* Each source carries a guide for someone meeting it for the first time:
     what it is, why IntelPulse asks it, what comes back, whether it needs a
     key, and the one thing to keep in mind when reading its answer. */
  const SOURCES = [
    { name: "AbuseIPDB", kind: "live", weight: 1.0, authority: 0.80, note: "Address reputation, corroboration-weighted",
      checks: "IP addresses", site: "https://www.abuseipdb.com/",
      what: "A community database where network owners report the IP addresses that attacked them: brute force, scanning, spam and exploitation.",
      why: "It answers the first question about any address: has anyone else seen it misbehave, and how many separate people say so.",
      gives: "An abuse confidence score from 0 to 100, the number of reports and distinct reporters, the country and the kind of network.",
      key: "Yes, a free AbuseIPDB key. The free plan has a daily lookup limit.",
      watch: "Reports are crowd sourced. A shared cloud or VPN address can carry old reports from a previous tenant, which is why one report is never enough on its own." },
    { name: "AlienVault OTX", kind: "live", weight: 0.9, authority: 0.70, note: "Community pulses, prone to syndication",
      checks: "IPs, domains, URLs, hashes and CVEs", site: "https://otx.alienvault.com/",
      what: "Open Threat Exchange, where researchers publish pulses: write-ups of a campaign together with the indicators it used.",
      why: "It links an indicator to named campaigns, malware families and ATT&CK techniques, which turns a bare IP into a story.",
      gives: "How many pulses mention it, their names, the malware families and adversaries they cite, and ATT&CK technique IDs.",
      key: "Yes, a free OTX key.",
      watch: "Pulses copy each other, so ten pulses can be one report repeated. That is why its authority is 0.70 and not higher." },
    { name: "ThreatFox", kind: "live", weight: 1.2, authority: 0.95, note: "abuse.ch, confirmed command and control",
      checks: "IPs, domains, URLs and hashes", site: "https://threatfox.abuse.ch/",
      what: "An abuse.ch database of indicators confirmed to belong to malware: command and control servers, payload hosts and sample hashes.",
      why: "A ThreatFox listing is close to proof. When it says an address is a botnet C2, that is usually the most important fact in the ticket.",
      gives: "The malware family, the threat type (for example botnet_cc), the reporter's confidence and when it was first seen.",
      key: "Yes, a free abuse.ch Auth-Key. The same key works for URLhaus.",
      watch: "It only knows what has been confirmed. No answer from ThreatFox means not listed, never safe." },
    { name: "URLhaus", kind: "live", weight: 1.1, authority: 0.95, note: "abuse.ch, malware distribution URLs",
      checks: "URLs, domains and hashes", site: "https://urlhaus.abuse.ch/",
      what: "An abuse.ch database of web addresses that serve malware.",
      why: "It tells you whether a link in an email or a proxy log was used to deliver a payload, and whether it is still live.",
      gives: "Whether the URL is listed, whether it is online or offline, the threat, its tags and the payloads seen there.",
      key: "Yes, the same free abuse.ch Auth-Key as ThreatFox.",
      watch: "Malware URLs are short lived. An offline listing still matters for an incident that happened last week." },
    { name: "GreyNoise", kind: "live", weight: 0.6, authority: 0.50, note: "Context: is this an internet-wide scanner",
      checks: "IP addresses", site: "https://www.greynoise.io/",
      what: "A service that watches the whole internet for mass scanning.",
      why: "Most noisy addresses in a firewall log are harmless scanners. GreyNoise says which ones, so nobody escalates background noise.",
      gives: "Whether the address scans the internet, a classification (benign, malicious or unknown) and the scanner's name when it is known.",
      key: "A free community key is enough.",
      watch: "When it says benign, IntelPulse multiplies the score by 0.45: a known scanner is noise, not a campaign. It is context more than a verdict." },
    { name: "Local blocklist", kind: "offline", weight: 1.0, authority: 0.90, note: "Feodo Tracker and FireHOL, imported",
      checks: "IP addresses", site: "https://feodotracker.abuse.ch/",
      what: "Feodo Tracker (abuse.ch's list of botnet C2 servers) and FireHOL's curated blocklists, downloaded to your own machine.",
      why: "It works with no keys and no internet at query time, and it remembers infrastructure that live feeds have already dropped.",
      gives: "Which list an address appears on, and the malware family when the list names one.",
      key: "No. Import the lists once with make feeds.",
      watch: "Lists are historical. An address on an old list may have been cleaned up and handed to someone else, so check the date." },
    { name: "GeoIP / ASN", kind: "offline", weight: 0.25, authority: 0.30, note: "MaxMind GeoLite2, hosting context only",
      checks: "IP addresses", site: "https://dev.maxmind.com/geoip/geolite2-free-geolocation-data",
      what: "MaxMind's free GeoLite2 databases: which country an address is in, and which network (ASN) owns it.",
      why: "Hosting context helps a person read everything else: a home broadband address and a bulletproof hosting range tell different stories.",
      gives: "The country, the network owner and its ASN, and a note when that network is known for abuse.",
      key: "Not at query time. The database is downloaded once with a free MaxMind account.",
      watch: "Location is context, never a verdict. That is why it has the lowest weight and authority of any source." },
    { name: "CVE lookup", kind: "offline", weight: 0, authority: 0, note: "Local NVD slice and the CISA KEV list",
      checks: "CVE identifiers", site: "https://nvd.nist.gov/",
      what: "A local copy of NIST's National Vulnerability Database, plus CISA's list of vulnerabilities known to be exploited (KEV).",
      why: "When an alert names a CVE, the questions are how bad it is and whether attackers are using it right now.",
      gives: "The CVSS score and vector, the description, the publish date, and whether CISA lists it as exploited in the wild.",
      key: "No. Import it once with make feeds.",
      watch: "It scores CVEs only, straight from CVSS and the KEV flag, so it does not join the average the other sources share." }
  ];

  const icon = (id, cls) => '<svg' + (cls ? ' class="' + cls + '"' : "") + '><use href="#' + id + '"/></svg>';

  /* ───────────────────────────────────────────────────────── theme */
  function applyTheme(mode) {
    document.documentElement.setAttribute("data-theme", mode);
    $("#theme-icon").innerHTML = '<use href="#' + (mode === "dark" ? "i-sun" : "i-moon") + '"/>';
    $("#theme-btn").setAttribute("aria-label", mode === "dark" ? "Switch to light theme" : "Switch to dark theme");
    $("#c-theme").innerHTML = icon(mode === "dark" ? "i-sun" : "i-moon") + "<span>" + (mode === "dark" ? "Light theme" : "Dark theme") + "</span>";
    syncChrome();
    store.set("theme", mode);
  }
  applyTheme(store.get("theme", "light"));
  $("#theme-btn").addEventListener("click", (event) => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    const swap = () => { applyTheme(next); drawAll(); };
    toast(next === "dark" ? "Dark theme on" : "Light theme on");
    if (reduce || typeof document.startViewTransition !== "function") { swap(); return; }
    /* Wipe the new theme in as a circle growing out of the button itself. */
    const box = (routeIsConsole() ? $("#c-theme") : event.currentTarget).getBoundingClientRect();
    const x = box.left + box.width / 2, y = box.top + box.height / 2;
    const reach = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
    document.startViewTransition(swap).ready.then(() => {
      document.documentElement.animate(
        { clipPath: ["circle(0px at " + x + "px " + y + "px)", "circle(" + reach + "px at " + x + "px " + y + "px)"] },
        { duration: 560, easing: "cubic-bezier(.22, 1, .36, 1)", pseudoElement: "::view-transition-new(root)" }
      );
    }).catch(() => {});
  });

  /* ──────────────────────────────────────────────────────── toast */
  let toastTimer;
  /* Text, never markup: the workbench toasts indicator values, and those come
     out of pasted logs. */
  function toast(message) {
    const el = $("#toast");
    el.innerHTML = icon("i-check-circle") + "<span></span>";
    el.lastChild.textContent = message;
    el.classList.add("on");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("on"), 2400);
  }

  function emptyState(title, detail) {
    return '<div class="empty-state">' +
      '<svg aria-hidden="true" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M8.5 13.5h7"/></svg>' +
      "<b>" + title + "</b><span>" + detail + "</span></div>";
  }

  /* A source row opens its guide. The name is the button; the rest of the row is a larger target for
     the same thing. */
  function wirePanels(scope) {
    $$(".src-open", scope).forEach((btn) => btn.addEventListener("click", () => {
      const open = btn.getAttribute("aria-expanded") !== "true";
      btn.setAttribute("aria-expanded", String(open));
      const detail = document.getElementById(btn.getAttribute("aria-controls"));
      if (detail) detail.hidden = !open;
      btn.closest("tr").classList.toggle("open", open);
    }));
    $$(".src-row", scope).forEach((tr) => tr.addEventListener("click", (event) => {
      if (!event.target.closest(".src-open, a")) $(".src-open", tr).click();
    }));
  }

  /* How much a source counts, in words a beginner can use. */
  function countsFor(src) {
    if (!src.weight) return "It is not part of the shared average. It scores the one kind of indicator it covers on its own.";
    const voice = src.weight >= 1.1 ? "one of the heaviest voices in the average"
      : src.weight >= 0.9 ? "a full voice in the average"
      : src.weight >= 0.5 ? "a lighter voice in the average" : "a quiet voice, there for context";
    return "Weight " + src.weight.toFixed(2) + ": " + voice + ". Authority " + src.authority.toFixed(2) +
      ": on its own, one confirmed hit can hold the score at up to " + Math.round(src.authority * 100) + "/100.";
  }
  function sourceGuide(src) {
    const plain = (t) => String(t).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
    const fact = (title, text) => '<div class="src-fact"><b>' + title + "</b><p>" + plain(text) + "</p></div>";
    return '<div class="src-guide">' +
      '<p class="src-lede">' + plain(src.what) + "</p>" +
      '<div class="src-facts">' +
        fact("Why IntelPulse asks it", src.why) +
        fact("What it gives back", src.gives) +
        fact("How much it counts", countsFor(src)) +
        fact("Needs an API key?", src.key) +
      "</div>" +
      '<div class="src-watch"><b>Good to know</b><span>' + plain(src.watch) + "</span></div>" +
      '<div class="src-foot"><span>Checks <strong>' + plain(src.checks) + "</strong></span>" +
        '<a class="src-site" href="' + plain(src.site) + '" target="_blank" rel="noopener noreferrer">' +
          plain(src.site.replace(/^https:\/\/(www\.)?/, "").replace(/\/.*$/, "")) + " ↗</a></div>" +
    "</div>";
  }

  function sourcesMarkup() {
    const row = (src, i) => '<tr class="src-row"><td data-label="Source">' +
        '<button type="button" class="src-open" aria-expanded="false" aria-controls="src-guide-' + i + '">' +
          '<svg class="src-chev" aria-hidden="true"><use href="#i-chev"/></svg>' +
          '<span class="src-name"><strong>' + src.name + '</strong><span class="src-note">' + src.note + "</span></span>" +
        "</button></td>" +
      '<td data-label="Kind"><span class="tag ' + src.kind + '">' + src.kind + "</span></td>" +
      '<td data-label="Weight" class="mono">' + (src.weight ? src.weight.toFixed(2) : "n/a") + "</td>" +
      '<td data-label="Authority" class="mono">' + (src.authority ? src.authority.toFixed(2) : "n/a") + "</td></tr>" +
      '<tr class="src-detail" id="src-guide-' + i + '" hidden><td colspan="4">' + sourceGuide(src) + "</td></tr>";
    return '<section class="card panel">' +
      '<div class="panel-head"><h2>Every source, and what its word is worth</h2></div>' +
      '<p style="color:var(--ink-2);font-size:12.5px;margin-bottom:12px">Weight decides how much a source ' +
      'moves the weighted mean. Authority decides how high it can hold the score on its own: one confirmed ' +
      'ThreatFox listing still reads critical when four quiet sources disagree. Select a source to see what ' +
      'it is, why IntelPulse asks it and what it gives back.</p>' +
      (SOURCES.length === 0
        ? emptyState("No sources configured",
            "Connect a backend, or add API keys, and every source will be listed here with its weight.")
        : '<div class="table-wrap"><table class="table"><thead><tr><th>Source</th><th>Kind</th>' +
          "<th>Weight</th><th>Authority</th></tr></thead><tbody>" +
          SOURCES.map(row).join("") + "</tbody></table></div>") +
      '<p style="color:var(--ink-3);font-size:11.5px;margin-top:12px">A source with no API key configured ' +
      "reports <code>skipped</code>. It never reports <em>clean</em>, and the difference matters when " +
      "someone reads the ticket six months later.</p></section>";
  }

  /* A pane from console-panes.js carries mount(), which wires it and returns an unmount. If that
     script failed to load, say so in the pane rather than rendering a blank one. */
  function interactivePane(name) {
    const pane = window.IntelPulsePanes && window.IntelPulsePanes[name];
    if (!pane || !window.IntelPulseEngine) return missing();
    return { title: pane.title, sub: pane.sub, body: pane.body, mount: pane.mount };
  }
  const missing = () => ({ title: "This pane did not load", sub: "", body: () => emptyState("A script this pane needs did not load",
    "Reload the page. If it keeps happening, the browser is blocking it.") });

  /* Every pane, by its name in the address. The SIEM's (siem-panes.js) and the cases and indicators
     (console-server.js) are written once, for the API, whoever answers it. A Map, not an object
     literal: the key comes from the URL, and a Map has no prototype for "#/console/constructor" or
     "__proto__" to reach. */
  const SHELL = window.IntelPulseShell;
  const own = (table, name) => (table && Object.prototype.hasOwnProperty.call(table, name) ? table[name] : null);
  const siemPane = (name) => () => { const make = own(window.IntelPulseSiemPanes, name); return make ? make() : missing(); };
  const apiView = (name, instead) => () => {
    const make = own(window.IntelPulseServerViews, name);
    return (make && (signedIn() || !instead)) ? make(DATA_SOURCE.session, { sourcesGuide: sourcesMarkup }) : instead ? instead() : missing();
  };
  const SERVER_ONLY = new Set(["settings", "team", "tokens", "audit", "profile", "server"]);
  const PANES = new Map([
    ...["dashboard", "alerts", "cases", "search", "detections", "entities", "logs"].map((name) => [name, siemPane(name)]),
    ["indicators", apiView("indicators")],
    ["campaigns", apiView("campaigns", () => interactivePane("graph"))],
    ["workbench", () => interactivePane("workbench")],
    ["sources", apiView("sources", () => ({ title: "Intelligence sources", sub: "The weight and the authority behind every verdict.", body: sourcesMarkup, wire: true }))],
    ...Array.from(SERVER_ONLY, (name) => [name, apiView(name)])
  ]);

  /* Interactive panes hold listeners, timers and in-flight requests. Whatever is open is unmounted
     before anything else is painted over it. */
  let mounted = null;
  function leavePane() {
    if (!mounted) return;
    const done = mounted.leave;
    mounted = null;
    try { done(); } catch (error) { console.error(error); }
  }

  function renderConsole(pane) {
    leavePane();
    const spec = (PANES.get(pane) || PANES.get("dashboard"))();
    const say = (part) => (typeof part === "function" ? part() : part || "");
    const host = $("#console-body");
    host.innerHTML = '<header class="console-head"><div><h1>' + say(spec.title) + "</h1><p>" + say(spec.sub) + "</p></div>" +
      '<div class="head-right">' + say(spec.actions) + "</div></header>" + '<div id="console-panels" data-pane="' + pane + '">' + say(spec.body) + "</div>";
    const panels = $("#console-panels");
    if (spec.wire) wirePanels(panels);
    const tools = { toast, go, icon, parts: () => hashParts().slice(2).map(readPart), pane: () => pane, again: () => renderConsole(pane) };
    const made = spec.mount ? spec.mount(panels, SHELL ? SHELL.context(tools) : tools) : null;
    mounted = typeof made === "function" ? { pane: pane, leave: made } : made ? Object.assign({ pane: pane }, made) : null;
  }
  const readPart = (part) => { try { return decodeURIComponent(part); } catch (_) { return part; } };

  /* Who is signed in, in the rail's foot. Names a person typed are set as text, never as markup. */
  let railFor = null;
  function syncRail() {
    const session = DATA_SOURCE && DATA_SOURCE.session, user = signedIn() ? session.user : null;
    const key = user ? [user.username, user.role, user.owner, user.displayName].join() : "none";
    if (railFor === key) return;
    railFor = key;
    if (SHELL) SHELL.nav($("#side-nav-full"), user ? session : null);
    const who = $("#side-who");
    who.textContent = "";
    if (user) {
      const name = document.createElement("b"), where = document.createElement("small");
      name.id = "c-who"; name.textContent = user.displayName + " · " + (user.owner ? "owner" : user.role);
      where.id = "c-workspace"; where.textContent = session.workspace ? session.workspace.name : "";
      who.append(name, where);
    } else if (!serverMode()) {
      const name = document.createElement("b"), note = document.createElement("small");
      name.textContent = window.IntelPulseDemo ? window.IntelPulseDemo.company.name : "Demo";
      note.textContent = "A made-up company. All synthetic.";
      who.append(name, note);
    }
    $("#c-signout").hidden = !user;
    $("#c-signin").hidden = Boolean(user) || serverMode();
  }
  /* Picking the pane that is open fires no hashchange. It draws it again, and puts the drawer away. */
  $("#side-nav-full").addEventListener("click", (event) => {
    const item = event.target.closest("a");
    if (!item || event.ctrlKey || event.metaKey || event.shiftKey) return;
    if (item.getAttribute("href") === location.hash) { event.preventDefault(); renderConsole(item.dataset.pane); scrollTo({ top: 0 }); }
    openDrawer(false);
  });
  $("#c-signout").addEventListener("click", () => signOut());
  $("#c-theme").addEventListener("click", () => $("#theme-btn").click());
  $("#c-ask").addEventListener("click", () => { openDrawer(false); window.IntelPulseAssistant?.open(true); });
  $("#c-collapse").addEventListener("click", () => {
    /* Wide enough for two columns: collapse the rail to icons. Narrow: the rail is a drawer. */
    if (narrow.matches) { openDrawer(true); return; }
    const compact = $("#console-full").classList.toggle("compact");
    store.set("rail", compact);
    $("#c-collapse").setAttribute("aria-label", compact ? "Expand sidebar" : "Collapse sidebar");
  });
  if (store.get("rail", false) === true) $("#console-full").classList.add("compact");

  /* ─────────────────────────────────────────────────────── routing */
  /* ───────────────────────────────── drawers: the console rail, the nav menu */
  const narrow = matchMedia("(max-width: 900px)");

  function openDrawer(open) {
    const shell = $("#console-full");
    if (!shell) return;
    shell.classList.toggle("drawer", open);
    $("#drawer-scrim").classList.toggle("on", open);
    document.body.style.overflow = open ? "hidden" : "";
    if (open) $(".nav-item", $("#side-nav-full"))?.focus();
  }
  $("#drawer-scrim").addEventListener("click", () => openDrawer(false));
  $("#side-close").addEventListener("click", () => openDrawer(false));

  function openMenu(open) {
    $("#menu").classList.toggle("on", open);
    $("#menu-scrim").classList.toggle("on", open);
    $("#burger").setAttribute("aria-expanded", String(open));
    $("#burger-icon").innerHTML = '<use href="#' + (open ? "i-close" : "i-menu") + '"/>';
    $("#burger").setAttribute("aria-label", open ? "Close the menu" : "Open the menu");
    if (open) $("a", $("#menu"))?.focus();
  }
  $("#burger").addEventListener("click", () => openMenu(!$("#menu").classList.contains("on")));
  $("#menu-scrim").addEventListener("click", () => openMenu(false));
  $$("#menu a, #menu button").forEach((el) => el.addEventListener("click", () => openMenu(false)));

  /* Going back to two columns must not leave a drawer stranded open. */
  narrow.addEventListener("change", (event) => {
    if (!event.matches) { openDrawer(false); openMenu(false); }
    $("#c-collapse").setAttribute("aria-label", event.matches ? "Open the menu" : "Collapse sidebar");
  });

  addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    if ($("#menu").classList.contains("on")) { openMenu(false); $("#burger").focus(); }
    if ($("#console-full")?.classList.contains("drawer")) { openDrawer(false); }
  });

  /* #/console/sources rather than #/console: which view is open is state, and
     state that cannot be linked to cannot be shared, bookmarked or reloaded. */
  function hashParts() { return location.hash.replace(/^#\/?/, "").split("?")[0].split("/"); }
  /* Which of the two pages the URL names. Deliberately free of PANES: the theme
     runs this during boot, before that table has been initialised. */
  function routeIsConsole() { return hashParts()[0] === "console"; }

  function paneFromHash() {
    if (!routeIsConsole()) return null;
    /* Known panes only: "#/console/__proto__" is a URL anyone can type, and it
       falls back to the dashboard rather than reaching anything else. */
    const asked = hashParts()[1], name = own(SHELL && SHELL.MOVED, asked) || asked;    /* an address of 2.x still works */
    if (SERVER_ONLY.has(name) && !signedIn()) return "dashboard";
    return PANES.has(name) ? name : "dashboard";
  }

  /* Assigning the hash it already holds fires no hashchange, so the router would
     never run — and whatever opened the link (the drawer) would stay open. */
  function go(hash) {
    if (location.hash === hash) route();
    else location.hash = hash;
  }

  /* Server mode (assets/data.js): the console needs a session, and #/signin and
     #/setup are the way in. In the demo neither exists and every route behaves
     as it always has. */
  const DATA_SOURCE = window.IntelPulseData;
  function serverMode() { return Boolean(DATA_SOURCE && DATA_SOURCE.server); }
  function signedIn() { return serverMode() && Boolean(DATA_SOURCE.session && DATA_SOURCE.session.user); }
  function accountFromHash() {
    const first = hashParts()[0];
    if (!["signin", "setup", "password", "signup", "join", "forgot", "reset", "confirm"].includes(first)) return null;
    /* The demo has no server to hold an account: every way in is one honest page. */
    return serverMode() ? first : "demo";
  }
  function wayIn() { return DATA_SOURCE.session && DATA_SOURCE.session.setupNeeded ? "#/setup" : "#/signin"; }
  async function signOut() {
    try { await DATA_SOURCE.source.signOut(); }
    catch (_) { /* the session is gone either way */ }
    go("#/signin");
    toast("Signed out");
  }
  addEventListener("intelpulse:signed-out", () => {
    if (routeIsConsole()) { window.IntelPulseAccount.remember(location.hash); go("#/signin"); }
    toast("Your session ended: sign in again");
  });

  /* The browser paints its chrome with this colour, so it has to match what is
     really at the top of the page: the sky on the site, the console's own ground
     inside the tool. Read the live token rather than repeating its value. */
  function syncChrome() {
    const meta = $('meta[name="theme-color"]');
    if (!meta) return;
    const token = routeIsConsole() ? "--ground" : "--sky-top";
    const value = getComputedStyle(document.documentElement).getPropertyValue(token).trim();
    if (value) meta.content = value;
  }

  let shownRoute = null;
  function showAccount(view) {
    leavePane();
    shownRoute = view;
    $("#page-home").hidden = true;
    $("#page-console").hidden = true;
    $("#page-account").hidden = false;
    window.IntelPulseAccount.render(view, $("#account-root"), (target) => go(target));
    const skip = $("#skip");
    if (skip) { skip.href = "#page-account"; skip.textContent = "Skip to the form"; }
    syncChrome();
    openDrawer(false);
    openMenu(false);
    window.scrollTo({ top: 0 });
  }

  /* #/product, #/privacy, #/help, #/about and #/terms are documents of their own (product.html ...),
     so a search engine and a reader without script both get them; the routes forward there. */
  const DOC_PAGES = { product: "product.html", privacy: "privacy.html", help: "help.html", about: "about.html",
    terms: "terms.html" };

  function route() {
    const parts = hashParts();
    if (parts.length === 1 && Object.hasOwn(DOC_PAGES, parts[0])) { location.replace(DOC_PAGES[parts[0]]); return; }
    const account = accountFromHash();
    /* Sign in on the site's nav: there is nothing to sign in to once someone is. */
    $$("[data-signin-link]").forEach((link) => { link.hidden = signedIn(); });
    if (account === "demo") { showAccount("demo"); return; }
    if (account) {
      const session = DATA_SOURCE.session || {};
      const mustChange = Boolean(session.user && session.user.mustChangePassword);
      /* an emailed link works whoever is signed in on this browser */
      if (account === "reset" || account === "confirm") { showAccount(account); return; }
      if (account === "forgot" && (session.user || !session.emailEnabled)) { go(session.user ? "#/console/dashboard" : "#/signin"); return; }
      if (account === "password") {
        if (!session.user) { go("#/signin"); return; }
        if (!mustChange) { go("#/console/dashboard"); return; }
        showAccount(account);
        return;
      }
      if (session.user) { go(mustChange ? "#/password" : "#/console/dashboard"); return; }
      if (account === "setup" && !session.setupNeeded) { go("#/signin"); return; }
      if (account === "signin" && session.setupNeeded) { go("#/setup"); return; }
      if (account === "signup" && !session.signupOpen) { go(session.setupNeeded ? "#/setup" : "#/signin"); return; }
      showAccount(account);
      return;
    }
    if (serverMode() && routeIsConsole() && !signedIn()) {
      window.IntelPulseAccount.remember(location.hash);
      go(wayIn());
      return;
    }
    if (serverMode() && routeIsConsole() && DATA_SOURCE.session.user.mustChangePassword) {
      window.IntelPulseAccount.remember(location.hash);
      go("#/password");
      return;
    }
    $("#page-account").hidden = true;
    const pane = paneFromHash();
    const toConsole = pane !== null;
    /* The pane is part of the route: switching views is a navigation too. */
    const name = toConsole ? "console/" + pane : "home";
    /* First call is the page loading: leave the browser's restored scroll alone. */
    const moved = shownRoute !== null && shownRoute !== name;
    const arrived = toConsole !== (shownRoute || "").startsWith("console");
    shownRoute = name;

    if (!toConsole) leavePane();
    document.documentElement.classList.toggle("in-console", toConsole);
    $("#page-home").hidden = toConsole;
    $("#page-console").hidden = !toConsole;
    const label = toConsole ? "Back to site" : "Open console";
    [$("#nav-cta"), $("#menu-cta")].forEach((cta) => {
      cta.dataset.route = toConsole ? "home" : "console";
      cta.innerHTML = label + '<svg><use href="#i-arrow"/></svg>';
    });
    if (toConsole) {
      syncRail();
      if (SHELL) { SHELL.current($("#side-nav-full"), pane); SHELL.bar(); }
      /* the same pane at another place: it moves there itself, and its list stays where it was */
      if (!moved && mounted && mounted.pane === pane && mounted.route) mounted.route(hashParts().slice(2).map(readPart));
      else renderConsole(pane);
      if (arrived && SHELL) SHELL.counts();
    }
    const skip = $("#skip");
    if (skip) {
      skip.href = toConsole ? "#console-body" : "#page-home";
      skip.textContent = toConsole ? "Skip to the findings" : "Skip to the content";
    }
    syncChrome();
    openDrawer(false);
    openMenu(false);
    if (moved) window.scrollTo({ top: 0 });
  }
  let booted = false;
  addEventListener("hashchange", () => { if (booted) route(); });

  /* An <a href="#console-body"> would rewrite the hash the router reads, which
     would throw the reader back to the site. Move the focus by hand instead. */
  $("#skip")?.addEventListener("click", (event) => {
    event.preventDefault();
    const target = $(routeIsConsole() ? "#console-body" : "#page-home");
    if (!target) return;
    target.setAttribute("tabindex", "-1");
    target.focus({ preventScroll: true });
    target.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
  });

  document.addEventListener("click", (event) => {
    const routeBtn = event.target.closest("[data-route]");
    if (routeBtn) {
      event.preventDefault();
      const wantConsole = routeBtn.dataset.route === "console";
      /* Compare the route, not the hash: #/console/sources is still the console.
         Already there and the link still has a job — take the reader to the top. */
      if (wantConsole === (paneFromHash() !== null)) {
        openDrawer(false); openMenu(false);
        scrollTo({ top: 0, behavior: reduce ? "auto" : "smooth" });
      } else go(wantConsole ? "#/console/dashboard" : "#/home");
      return;
    }
    const scrollBtn = event.target.closest("[data-scroll]");
    if (scrollBtn) {
      event.preventDefault();
      if (paneFromHash() !== null) go("#/home");
      setTimeout(() => {
        const target = $(scrollBtn.dataset.scroll);
        if (target) target.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
      }, 80);
    }
  });

  /* ───────────────────────────────────── scroll: progress, reveal, parallax */
  const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => { if (entry.isIntersecting) { entry.target.classList.add("in"); observer.unobserve(entry.target); } });
  }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
  $$(".rise").forEach((node, i) => { node.style.transitionDelay = Math.min(i * 40, 240) + "ms"; observer.observe(node); });

  let lastY = 0;
  function onScroll() {
    const y = scrollY;
    const max = document.body.scrollHeight - innerHeight;
    $("#progress").style.width = (max > 0 ? (y / max) * 100 : 0) + "%";
    $("#nav").classList.toggle("hide", y > lastY && y > 220);
    $("#to-top").classList.toggle("on", y > 520);
    lastY = y;
    if (!reduce) {
      $$(".cloud").forEach((cloud) => {
        const depth = Number(cloud.dataset.depth || 0.2);
        cloud.style.transform = "translate3d(0," + (y * depth).toFixed(1) + "px,0)";
      });
    }
  }
  addEventListener("scroll", onScroll, { passive: true });

  $("#to-top").addEventListener("click", () => scrollTo({ top: 0, behavior: reduce ? "auto" : "smooth" }));

  /* The front page. On a server the console is the workspace's, and an attack is the demo's to launch. */
  window.IntelPulseSite?.start({ toast, play(id) {
    go("#/console/dashboard");
    if (!serverMode()) window.IntelPulseDemo?.launch(id);
  } });

  /* ── the rail of log formats: one run scrolls out while its twin scrolls in, so the
     loop never shows a seam. Drag, wheel and arrow keys all move it by hand. */
  (function sideScroller() {
    const rail = $("#marquee"), run = $(".mq-run", rail);
    if (!run) return;
    let hold = false, drag = null;
    const pause = () => { hold = true; }, resume = () => { hold = false; };
    rail.addEventListener("pointerenter", pause);
    rail.addEventListener("pointerleave", resume);
    rail.addEventListener("focusin", pause);
    rail.addEventListener("focusout", resume);
    rail.addEventListener("pointerdown", (event) => {
      drag = { x: event.clientX };
      rail.setPointerCapture(event.pointerId);
      rail.classList.add("grabbing");
    });
    /* By the step since the last move, not from where the drag began. From the
       start, a long drag that set out near the seam wrote positions past the
       end of the track; the browser clamped them and the rail stopped following
       the pointer (measured: 565px for a 700px drag). By the step, the wrap
       below keeps every write inside the middle run. */
    rail.addEventListener("pointermove", (event) => {
      if (!drag) return;
      rail.scrollLeft += drag.x - event.clientX;
      drag.x = event.clientX;
    });
    const release = () => { drag = null; rail.classList.remove("grabbing"); };
    rail.addEventListener("pointerup", release);
    rail.addEventListener("pointercancel", release);

    /* Chromium snaps a programmatic scrollLeft to whole pixels, so writing
       "+= 0.4" every frame would round straight back and never move. Carry the
       position in a float and write that; resync whenever something else
       (a drag, the wheel, arrow keys) moves the rail out from under us. */
    let pos = 0, applied = -1;
    (function step() {
      const span = run.getBoundingClientRect().width;
      if (span > 0) {
        if (applied < 0 || Math.abs(rail.scrollLeft - applied) > 1.5) pos = rail.scrollLeft;
        if (!hold && !drag && !reduce) pos += 0.4;
        /* Three identical runs: stay inside the middle one so a shift of exactly
           one run is invisible, and neither edge can hit the scroll clamp. */
        if (pos >= span * 2) pos -= span;
        else if (pos < span * 0.5) pos += span;
        rail.scrollLeft = pos;
        applied = rail.scrollLeft;
      }
      requestAnimationFrame(step);
    })();
  })();

  /* ────────────────────────────────────────────────────────── boot */
  function drawAll() {
    /* these two paint an SVG with the theme's colours read once; the rest follow the tokens by themselves */
    if (mounted && ["workbench", "campaigns"].includes(mounted.pane)) renderConsole(mounted.pane);
  }
  if (SHELL) SHELL.start({ go, toast, again: () => { if (mounted || !$("#page-console").hidden) renderConsole(paneFromHash() || "dashboard"); } });
  window.IntelPulseAssistant?.start({ go });

  /* The first route waits for data.js to know whether a server is behind this
     page: a static host answers in milliseconds, and so does a server. */
  (DATA_SOURCE ? DATA_SOURCE.ready : Promise.resolve()).then(() => { booted = true; route(); }, () => { booted = true; route(); });
  onScroll();

  window.IntelPulseSuite = { toast };
})();
