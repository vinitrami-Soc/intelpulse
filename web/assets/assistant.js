/* IntelPulse · the assistant: a help panel, and deliberately not a chat bot.
 *
 * It matches a question against the topics below and answers from two places: this project's own
 * documentation, and the API the console uses (on a server the workspace's, in the demo the tab's). No
 * model is called. What it has no answer for, it says it has no answer for.
 *
 *   IntelPulseAssistant.start({ go, toast })    wire the panel; suite.js calls it once
 *   IntelPulseAssistant.ask(text), open(on), topics
 */
(function () {
  "use strict";

  const $ = (sel) => document.querySelector(sel);
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const esc = (t) => String(t == null ? "" : t).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const count = (n, one, many) => Number(n).toLocaleString("en") + " " + (Number(n) === 1 ? one : many || one + "s");
  const E = window.IntelPulseSiemEngine, LEVELS = ["critical", "high", "medium", "low", "informational"];
  const RULES = E ? E.rules.filter((r) => !r.silent && r.kind !== "platform") : [], FORMATS = E ? E.formats : [];
  const TECHNIQUES = new Set(RULES.flatMap((r) => r.techniques)).size;
  const data = () => window.IntelPulseData;
  const get = (path) => data().request(path);
  const link = (href, words) => '<a class="wb-link" href="' + esc(href) + '">' + esc(words) + "</a>";
  const place = (...parts) => "#/console/" + parts.map(encodeURIComponent).join("/");
  const list = (items) => "<ul>" + items.map((x) => "<li>" + x + "</li>").join("") + "</ul>";
  const span = (ms) => (ms < 5400000 ? Math.round(ms / 60000) + " minutes" : (ms / 3600000).toFixed(1).replace(/\.0$/, "") + " hours");

  let go = () => {};
  const jump = (sel) => { if (location.hash.startsWith("#/console")) go("#/home"); setTimeout(() => $(sel)?.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" }), 90); };
  const top = () => scrollTo({ top: 0, behavior: reduce ? "auto" : "smooth" });
  /* label → what pressing it does. Data, so an answer never carries a handler past the CSP. */
  const ACT = {
    console: ["Open the overview", () => go("#/console/dashboard")],
    alerts: ["Open the alerts", () => go("#/console/alerts")],
    cases: ["Open the cases", () => go("#/console/cases")],
    search: ["Open the search", () => go("#/console/search")],
    detections: ["Open the detections", () => go("#/console/detections")],
    coverage: ["Show the coverage", () => go("#/console/detections/coverage")],
    entities: ["Show who is at risk", () => go("#/console/entities")],
    logs: ["Open the log sources", () => go("#/console/logs")],
    workbench: ["Open the workbench", () => go("#/console/workbench")],
    graph: ["Open the campaigns", () => go("#/console/campaigns")],
    sources: ["Open the intelligence sources", () => go("#/console/sources")],
    how: ["Show how it works", () => jump("#how")],
    scoring: ["Show the scoring", () => jump("#scoring")],
    run: ["Show how to run it", () => jump("#run")],
    theme: ["Switch the theme", () => $("#theme-btn").click()],
    home: ["Back to the main page", () => { go("#/home"); setTimeout(top, 90); }],
    top: ["Back to the top", top]
  };

  const overview = () => get("/api/siem/overview?hours=24");
  const split = (levels) => LEVELS.filter((l) => levels[l]).map((l) => levels[l] + " " + l).join(", ");

  /* Phrases outrank words, and a longer phrase a shorter one. One question has one owner. */
  const KB = [
    /* ── what is happening: asked of the API ── */
    { id: "now", keys: ["how many alerts", "open alerts", "what is happening", "right now", "summary of today", "anything urgent", "status", "how are we doing", "what happened today"], acts: ["alerts", "console"],
      live: async () => { const o = await overview(), open = LEVELS.reduce((n, l) => n + (o.active[l] || 0), 0);
        return "<p><strong>" + count(open, "alert") + " open</strong>" + (open ? ": " + split(o.active) : "") + ". " + count(o.events, "event") + " came in over the last 24 hours, from " + count(o.sources, "source") + ".</p>" +
          (o.median_ack_ms === null ? "" : "<p>An alert is picked up after " + span(o.median_ack_ms) + ", in the middle of the range.</p>"); } },
    { id: "worst", keys: ["critical", "what is critical", "critical alerts", "worst alert", "worst alerts", "most severe", "most urgent", "what should i look at", "where do i start", "top alerts", "list the alerts"], acts: ["alerts"],
      live: async () => { const found = (await get("/api/alerts?status=active&limit=4")).alerts;
        return found.length ? "<p>Start with these:</p>" + list(found.map((a) => link(place("alerts", a.id), a.title) + "<br>" + esc(a.level) + ", " + esc(Object.values(a.group).join(" · ")))) : "<p>Nothing is open. New alerts appear by themselves.</p>"; } },
    { id: "risk", keys: ["at risk", "who is at risk", "riskiest", "risk score", "compromised", "which host", "which user", "entities", "entity", "how is risk calculated"], acts: ["entities"],
      live: async () => { const top_ = (await get("/api/entities?limit=3"));
        return (top_.length ? "<p>Most at risk:</p>" + list(top_.map((e) => link(place("entities", e.kind, e.name), e.name) + ", " + e.risk + " of 100")) : "<p>No alert has named anyone in seven days.</p>") +
          "<p>A risk is <code>100 × (1 − Π(1 − p))</code> over the alerts that name it. Each kind of alert counts once and halves every two days. An entity's page shows the sum.</p>"; } },
    { id: "quiet", keys: ["quiet source", "stopped sending", "missing logs", "log sources", "which log sources", "which sources send", "who sends logs", "what is sending", "silent"], acts: ["logs"],
      live: async () => { const s = (await get("/api/logsources")).sources, quiet = s.filter((x) => x.quiet);
        return "<p>" + count(s.length, "source has", "sources have") + " sent logs." + (quiet.length ? " Gone quiet: <strong>" + quiet.map((x) => esc(x.name)).join(", ") + "</strong>." : " All of them still do.") + "</p>"; } },
    { id: "opencases", keys: ["open cases", "cases are open", "how many cases", "my cases", "who is working", "case load"], acts: ["cases"],
      live: async () => { const c = await get("/api/cases?status=open&sort=priority&limit=50");
        return c.length ? "<p>" + count(c.length, "case is", "cases are") + " open. The most urgent:</p>" + list(c.slice(0, 3).map((x) => link(place("cases", x.id), x.title) + ", " + esc(x.assignee ? "with " + x.assignee.display_name : "nobody has it"))) : "<p>No case is open.</p>"; } },

    /* ── going somewhere ── */
    { id: "home", keys: ["main page", "home page", "go home", "landing page", "front page", "take me back", "go back", "start page", "leave the console", "take me to the main page", "back to the site"], acts: ["home", "how"], html: "<p>The main page is one press away.</p>" },
    { id: "top", keys: ["scroll up", "to the top", "go up", "top of the page"], acts: ["top"], html: "<p>Back to the top.</p>" },
    { id: "console", keys: ["console", "dashboard", "open the console", "overview page", "show me the dashboard"], acts: ["console", "alerts"],
      html: "<p>The console opens on the overview: what is open, what came in, who is most at risk, and how far into an attack it all sits. <kbd>Ctrl K</kbd> goes anywhere from there.</p>" },
    { id: "help", keys: ["what can you do", "what can i ask", "what do you know", "options", "commands", "capabilities"], acts: ["alerts", "how", "scoring"],
      html: "<p>Ask what is happening: open alerts, who is at risk, which source has gone quiet, which cases are open. I look it up as the console does.</p>" +
        "<p>Or ask how it works: searching, detections, Sigma, cases, scoring, sending logs, running your own.</p>" },

    /* ── what it is ── */
    { id: "what", keys: ["what is intelpulse", "what does it do", "tell me about intelpulse", "intelpulse", "about this project", "what is this website", "what is this site", "what is this page", "what is this thing", "explain this", "simple words", "in simple terms", "give me an overview", "walk me through", "tour", "eli5", "what am i looking at", "what is a siem", "siem"], acts: ["console", "how"],
      html: "<p><strong>IntelPulse is a SIEM</strong>: the place your logs go so that an attack in them is noticed.</p>" +
        "<p>It reads " + FORMATS.length + " kinds of log, runs " + RULES.length + " detections on each event as it arrives, lines related alerts up as one story, scores who is at risk, and turns it into a case with a report. Everything it says can be opened down to the raw line.</p>" },
    { id: "why", keys: ["what problem does this solve", "why was this built", "why does this exist", "what is the point", "who is this for", "use case", "why would i use this", "purpose", "what makes this different", "how is this different", "compared to", "versus", "splunk", "elastic", "wazuh", "sentinel", "alternative"], acts: ["how", "detections"],
      html: "<p>Most SIEMs give you a number and ask for trust. This one shows the line, the rule and the arithmetic, so a small team can check an answer, disagree with it, and change the rule.</p>" +
        "<p>It is built for one server and up to a few million events a day. For petabytes, or a fleet of agents it manages for you, look at Elastic, Splunk or Wazuh.</p>" },
    { id: "name", keys: ["name of this tool", "what is this called", "what is it called", "project name", "what is the name", "why is it called intelpulse"], acts: ["console"],
      html: "<p><strong>IntelPulse</strong>. <em>Intel</em> for the threat intelligence it checks addresses against, <em>pulse</em> for the logs that keep coming.</p>" },
    { id: "owner", keys: ["who is the owner", "who made this", "who made it", "who built this", "who built it", "who created this", "author", "developer", "who wrote this", "who owns this", "made by", "built by", "vinit", "contact", "portfolio", "hire"], acts: ["home"],
      html: "<p>Built by <strong>Vinit Rami</strong>, a cybersecurity analyst, as part of a defensive-security portfolio. The source and the design notes are in the repository.</p>" },
    { id: "licence", keys: ["is it free", "is this free", "does it cost", "open source", "licence", "license", "mit", "can i use this", "can i fork", "pricing", "how much does it cost"], acts: ["run"], html: "<p>Free and open source, under the <strong>MIT</strong> licence. The bundled fonts carry the SIL Open Font Licence.</p>" },
    { id: "code", keys: ["where is the code", "source code", "github", "repo", "repository", "can i see the code"], acts: ["run"],
      html: '<p>On GitHub: <a class="wb-link" href="https://github.com/vinitrami-Soc/intelpulse" target="_blank" rel="noopener noreferrer">vinitrami-Soc/intelpulse</a>. <code>docs/</code> holds the API, the security notes and the scoring model.</p>' },
    { id: "stack", keys: ["stack", "built with", "technology", "framework", "programming language", "written in"], html: "<p>FastAPI, SQLAlchemy, Celery, Redis and Postgres (SQLite for one person). The pages are plain HTML, CSS and JavaScript with no build step.</p>" },
    { id: "real", keys: ["is this real", "real data", "synthetic", "fake", "sample data", "dataset", "made up", "is this a demo", "is this live", "production ready", "is it a toy"], acts: ["console", "run"],
      html: "<p>The engine is real and the company is not. The demo runs the product's own engine in this tab, on logs of a made-up firm with documentation addresses (RFC 5737) and reserved names.</p><p>On your own server it is the same pages over your own logs.</p>" },

    /* ── the SIEM ── */
    { id: "query", keys: ["search", "query", "query language", "how do i search", "syntax", "find events", "kql", "spl", "filter"], acts: ["search"],
      html: "<p>Type words, or fields: <code>user:alice outcome:failure</code>. The fields have short names (<code>user</code>, <code>host</code>, <code>src</code>, <code>cmd</code>), and the box suggests them.</p>" +
        list(["<code>src:10.0.0.0/8</code> a network", "<code>cmd:*powershell*</code> part of a value", "<code>url:/\\.php\\?.*union/</code> an expression", "<code>outcome:failure | stats count by user</code> figures"]), src: "docs/API.md, Searching" },
    { id: "detections", keys: ["detection", "detections", "rule", "rules", "sigma", "write a rule", "custom rule", "new detection", "what does it detect", "what can it detect", "correlation"], acts: ["detections", "coverage"],
      html: "<p>" + RULES.length + " detections for " + TECHNIQUES + " ATT&amp;CK techniques, in Sigma. " + RULES.filter((r) => r.kind === "correlation").length + " of them need several events in a row, such as ten failed sign-ins and then one that works.</p>" +
        "<p>Write your own from any search, or paste Sigma. It is tried on the last days before you keep it. A noisy one can be turned down, given exceptions, or switched off.</p>" },
    { id: "attack", keys: ["mitre", "attack framework", "att ck", "tactics", "techniques", "coverage", "kill chain"], acts: ["coverage"], html: "<p>Every detection names its ATT&amp;CK techniques, from Enterprise " + esc(E ? E.attack.version : "") + ". The coverage view shows which tactics have detections, and which have few.</p>" },
    { id: "alerts", keys: ["alert", "what is an alert", "acknowledge", "close an alert", "false positive", "too many alerts", "noise", "exception", "alert fatigue", "shortcuts", "keyboard", "hotkey"], acts: ["alerts"],
      html: "<p>Repeats fold into one alert with a count. Close it with a verdict: a false positive or a benign one stops counting towards risk. If it comes back for the same reason, add an exception to its detection.</p>" +
        "<p>In the list, <kbd>J</kbd> and <kbd>K</kbd> move, <kbd>A</kbd> acknowledges, <kbd>X</kbd> selects.</p>" },
    { id: "cases", keys: ["case", "cases", "incident", "investigation", "notes", "timeline", "stix", "misp", "opencti", "ticket", "report", "jira", "servicenow", "markdown", "export"], acts: ["cases"],
      html: "<p>Open a case from an alert, and add related alerts to it. It keeps the notes, who did what and when, the indicators and the evidence. Closing it closes its alerts.</p><p>It leaves as a report, as a ticket in Jira or ServiceNow, or as STIX 2.1.</p>" },
    { id: "send", keys: ["send logs", "how do i send logs", "ingest", "collect", "agent", "vector", "fluent bit", "syslog", "splunk hec", "opentelemetry", "forward logs", "connect a source", "log formats", "what can it read", "formats", "which logs", "windows logs", "cloudtrail", "okta"], acts: ["logs", "run"],
      html: "<p>Post lines or JSON to <code>/api/events</code> with an <em>ingest</em> token. Vector, Fluent Bit, OpenTelemetry and Docker can send as they would to Splunk. Firewalls can use syslog.</p><p>It knows " + FORMATS.length + " formats: " + esc(FORMATS.map((f) => f.name).join(", ")) + ". Anything else in JSON or syslog is kept and can be searched.</p>", src: "docs/API.md, Sending events" },
    { id: "notify", keys: ["notify", "notification", "notifications", "slack", "teams", "discord", "webhook", "email me", "who is told", "page me"], html: "<p>An admin adds channels in Settings: Slack, Teams, Discord, a signed webhook, or email. Each hears from a level up, and one batch of logs makes one message.</p>" },
    { id: "attackdemo", keys: ["launch an attack", "simulate", "simulation", "example attack", "show me an attack", "ransomware", "example", "show me an example", "try it", "demo", "get started", "start"], acts: ["console", "alerts"],
      html: "<p>In the demo's console, <strong>Launch an attack</strong> sends the raw logs of one of five attacks through the engine: ransomware, a guessed SSH password, a cloud account taken over, a web shell, and data leaving through DNS.</p>" },
    { id: "retention", keys: ["retention", "how long", "how long are logs kept", "storage", "disk space", "delete logs"], html: "<p>Log events are kept 30 days unless an admin says otherwise (1 to 365), and so is the text a case was made from. Alerts, verdicts and notes stay.</p>" },

    /* ── intelligence and scoring ── */
    { id: "scoring", keys: ["scoring", "score", "scored", "formula", "arithmetic", "calculate", "calculated", "weighted mean", "how does scoring work", "how is the score calculated", "weights", "authority", "floor", "verdict", "bands", "thresholds"], acts: ["scoring", "workbench"],
      html: "<p>Every source's answer becomes a signal from 0 to 1. The score is the larger of two numbers:</p>" + list(["the mean of the signals, weighted by source, over the sources that <strong>answered</strong>", "the floor: the best single signal times how far its source is trusted"]) +
        "<p>So one confirmed ThreatFox listing still reads critical when four sources saw nothing. 85 and up is critical, 70 high, 40 medium, 15 low.</p>", src: "docs/SCORING.md" },
    { id: "confidence", keys: ["confidence", "confident", "how confident", "how sure", "certainty", "how accurate", "accuracy", "reliable", "can i trust it"], acts: ["scoring"], html: "<p>Confidence stands apart from the score: how many of the sources answered, and how far they agree. 85 from one source is not 85 from five.</p>", src: "docs/SCORING.md" },
    { id: "sources", keys: ["what sources", "sources do you query", "which sources", "vendors", "providers", "abuseipdb", "otx", "greynoise", "threatfox", "urlhaus", "who do you query", "threat intelligence", "intelligence sources", "offline", "feodo", "firehol", "cisa", "kev", "nvd", "geoip", "no keys", "without api keys"], acts: ["sources", "workbench"],
      html: "<p>AbuseIPDB, AlienVault OTX, GreyNoise, ThreatFox and URLhaus are asked live. Feodo Tracker, FireHOL, CISA's exploited list, an NVD slice and GeoLite2 are kept on the server.</p><p>It works with no keys at all. A source without one reports <code>skipped</code>, never <em>clean</em>.</p>" },
    { id: "sourcedown", keys: ["source is down", "api down", "vendor down", "rate limited", "what if it fails", "timeout"], acts: ["sources"], html: "<p>The verdict still lands, from the sources that answered, and says which did not. Each is asked at the same time with its own timeout.</p>" },
    { id: "workbench", keys: ["workbench", "open the workbench", "where do i paste", "paste an alert", "what can i paste", "ioc", "indicator", "hash", "domain", "url", "cve", "defang", "run a triage", "triage"], acts: ["workbench"],
      html: "<p>Paste an alert, a log or a list of indicators into the workbench. It finds the addresses, domains, hashes and CVEs (defanged or not), looks each up everywhere at once, and writes the ticket.</p><p>Private addresses, file names and user names are never sent to anyone.</p>" },
    { id: "graph", keys: ["graph", "relationship", "campaign", "campaigns", "show me the graph", "visualise", "visualize"], acts: ["graph"], html: "<p>Cases that share a malware family, an indicator or infrastructure are drawn as one campaign, with what they share in the middle.</p>" },

    /* ── running it, and trusting it ── */
    { id: "selfhost", keys: ["self host", "host it myself", "run it locally", "run my own", "deploy", "docker", "install", "set it up", "requirements", "server", "oracle", "cloudflare", "postgres"], acts: ["run"],
      html: "<p>With Docker: <code>make keys</code>, then <code>docker compose up --build</code>. For a team, <code>./deploy/setup.sh</code> sets up Postgres, Redis, backups and a tunnel with no open port.</p>", src: "docs/DEPLOY.md" },
    { id: "speed", keys: ["how fast", "speed", "performance", "throughput", "limits", "how many events", "how much can it handle", "file size limit", "scale"], html: "<p>On a four-core machine with Postgres it took in 2,700 events a second with every detection running, and searched 60,000 events in under half a second. One request holds up to 5 MB.</p><p>A workspace has a daily event budget that the server's owner sets.</p>" },
    { id: "security", keys: ["security", "ssrf", "xss", "csp", "hardening", "safe", "injection", "secure", "encryption", "encrypted"], html: "<p>Logs are written by attackers too, so everything shown is treated as hostile text.</p>" + list(["No inline script runs: the page's policy forbids it, and output is escaped", "The server calls only hosts it was told about, over HTTPS, and never an address inside its own network", "Case evidence, notes and keys are encrypted at rest; log events are not, because they are searched", "Every change is in an audit log whose records are chained, so a missing one shows"]), src: "docs/SECURITY.md" },
    { id: "privacy", keys: ["privacy", "private", "do you store my data", "is my data safe", "track", "tracking", "telemetry", "analytics", "cookies", "does anything leave", "what leaves"], html: "<p>In the demo nothing leaves this tab: no analytics, no cookies, no backend. On your own server the logs stay there, and only the indicators you look up go to the sources you switched on.</p>" },
    { id: "whoami", keys: ["who are you", "what are you", "are you an ai", "are you a bot", "chatgpt", "claude", "which model", "are you real", "how do you work", "are you human"], html: "<p>This page's assistant, and not a language model. I match your question to a topic and answer from the documentation, or look it up the way the console does. What I do not know, I say.</p>" },

    { id: "theme", keys: ["theme", "dark mode", "light mode", "dark", "light"], acts: ["theme"], html: "<p>Light or dark, and your choice is remembered.</p>" },
    { id: "greeting", keys: ["good morning", "good evening", "good afternoon", "howdy", "namaste"], acts: ["alerts", "how"], html: "<p>Hello. Ask me what is open right now, or how any of this works.</p>" },
    { id: "thanks", keys: ["thank you", "thanks a lot", "cheers", "that helps", "helpful"], html: "<p>You are welcome.</p>" },
    { id: "bye", keys: ["goodbye", "see you", "that is all", "nothing else", "close"], html: "<p>Press Escape to close this, or <kbd>?</kbd> to bring it back.</p>" }
  ];
  /* A few words name a topic only when they are the whole question: "hi" must not reach "this". */
  const WHOLE = { about: "what", "about this": "what", info: "what", "what is this": "what", overview: "what", explain: "what", summary: "now", help: "help", menu: "help", top: "top", up: "top", home: "home", back: "home", main: "home",
    hi: "greeting", hello: "greeting", hey: "greeting", yo: "greeting", hiya: "greeting", "hi there": "greeting", "hello there": "greeting", thanks: "thanks", "thank you": "thanks", ty: "thanks", thx: "thanks", great: "thanks", bye: "bye", exit: "bye",
    name: "name", owner: "owner", author: "owner", code: "code", alerts: "now", cases: "opencases", risk: "risk", critical: "worst" };
  const CHIPS = ["What is critical right now?", "Who is at risk?", "How do I search?", "What does it detect?", "How is the score calculated?", "How do I run my own?"];

  const norm = (t) => t.toLowerCase().replace(/[^a-z0-9+ ]+/g, " ").replace(/\s+/g, " ").trim();
  function match(question) {
    const text = norm(question), words = text.split(" ");
    if (!text) return null;
    if (Object.prototype.hasOwnProperty.call(WHOLE, text)) return KB.find((e) => e.id === WHOLE[text]);
    let best = null, high = 0;
    for (const entry of KB) {
      const single = entry.keys.filter((key) => !key.includes(" "));
      let score = entry.keys.reduce((sum, key) => sum + (key.includes(" ") && (" " + text + " ").includes(" " + key + " ") ? 1.2 + key.length / 12 : 0), 0);
      /* a word counts once, however many keys it is like; "scores" finds "score" */
      for (const word of words) score += single.includes(word) ? 1 : word.length >= 4 && single.some((key) => key.length >= 4 && (word.startsWith(key) || key.startsWith(word))) ? 0.7 : 0;
      if (score > high) { high = score; best = entry; }
    }
    return high >= 0.7 ? best : null;
  }

  function start(tools) {
    go = tools.go;
    const log = $("#ai-log"), panel = $("#ai-panel"), fab = $("#ai-fab"), input = $("#ai-input");
    let greeted = false;
    function bubble(who, html, acts, src) {
      const row = document.createElement("div");
      row.className = "ai-msg " + who;
      row.innerHTML = '<div class="ai-bubble">' + html + "</div>" + (acts && acts.length ? '<div class="ai-acts">' + acts.map((key) => '<button type="button" data-act="' + key + '">' + esc(ACT[key][0]) + "</button>").join("") + "</div>" : "") +
        (src ? '<p class="ai-src">Source: ' + esc(src) + "</p>" : "");
      log.appendChild(row);
      log.scrollTop = log.scrollHeight;
      return row;
    }
    async function ask(question) {
      const words = String(question || "").trim().slice(0, 300);
      if (!words) return;
      bubble("you", "<p>" + esc(words) + "</p>");
      const wait = bubble("bot", "<i></i><i></i><i></i>"), hit = match(words);
      wait.firstElementChild.classList.add("ai-typing");
      let made = null;
      if (hit && hit.live) {
        if (data().server && !(data().session && data().session.user)) made = "<p>Sign in, and I can look that up in your workspace.</p>";
        else { try { made = await hit.live(); } catch (_) { made = "<p>I could not look that up just now. The console may say more.</p>"; } }
      } else await new Promise((done) => setTimeout(done, reduce ? 0 : 200));
      wait.remove();
      if (!hit) bubble("bot", "<p>I do not have an answer for that one, and I would rather say so than invent it.</p><p>Ask what is open right now, or about searching, detections, cases, scoring, sending logs or running your own.</p>", ["alerts", "how", "run"]);
      else bubble("bot", made || hit.html, hit.acts, made ? (data().server ? "your workspace, just now" : "the demo's data, just now") : hit.src);
    }
    const small = matchMedia("(max-width: 560px)");
    log.addEventListener("click", (event) => {
      const button = event.target.closest("[data-act]"), away = event.target.closest('a[href^="#/"]');
      if (button && ACT[button.dataset.act]) ACT[button.dataset.act][1]();
      if ((button || away) && small.matches) open(false);
    });
    $("#ai-chips").innerHTML = CHIPS.map((q) => '<button type="button">' + esc(q) + "</button>").join("");
    $("#ai-chips").addEventListener("click", (event) => { const button = event.target.closest("button"); if (button) ask(button.textContent); });
    $("#ai-form").addEventListener("submit", (event) => { event.preventDefault(); ask(input.value); input.value = ""; });
    function open(on) {
      panel.classList.toggle("on", on);
      panel.inert = !on;      // closed, it is out of the way of the keyboard and of a screen reader
      $("#ai-scrim").classList.toggle("on", on && small.matches);
      fab.setAttribute("aria-expanded", String(on));
      if (!on) { fab.focus(); return; }
      if (!greeted) { greeted = true; bubble("bot", "<p>Ask what is happening, or how something works. I look the first up as the console does, and answer the second from the documentation.</p>"); }
      setTimeout(() => input.focus({ preventScroll: true }), 120);
    }
    fab.addEventListener("click", () => open(true));
    $("#ai-close").addEventListener("click", () => open(false));
    $("#ai-scrim").addEventListener("click", () => open(false));
    addEventListener("keydown", (event) => {
      const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(event.target.tagName) || event.target.isContentEditable;
      if (event.key === "Escape" && panel.classList.contains("on")) { open(false); return; }
      if (event.key === "?" && !typing && !panel.classList.contains("on")) { event.preventDefault(); open(true); }
    });
    Object.assign(window.IntelPulseAssistant, { ask, open });
  }

  window.IntelPulseAssistant = { start, match: (q) => (match(q) || {}).id || null, topics: KB.map((e) => e.id), chips: CHIPS };
})();
