/* The SIEM console in a real browser, over the demo: the panes a person works in, end to end.
 *
 * Everything here is the product answering itself: the numbers on a pane are compared with the API's
 * (which siem-demo.test.mjs holds to the server's), an attack is launched and has to be found, a rule
 * is written and has to fire, and a hostile log is pasted and has to stay text on every pane.
 *
 *   PLAYWRIGHT_MODULE=… INTELPULSE_URL=http://127.0.0.1:8123/ node web/tests/siem.spec.mjs
 */
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || "playwright");
const BASE = process.env.INTELPULSE_URL || "http://127.0.0.1:8123/";

let failures = 0;
function check(name, ok, detail) {
  if (!ok) failures++;
  console.log((ok ? "PASS  " : "FAIL  ") + name + (detail === undefined || detail === "" ? "" : "  — " + detail));
}

const browser = await chromium.launch();
const errors = [];
const offsite = new Set();
async function open(hash, options) {
  const context = await browser.newContext(Object.assign({ viewport: { width: 1440, height: 900 }, acceptDownloads: true }, options));
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: new URL(BASE).origin }).catch(() => {});
  const page = await context.newPage();
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => { if (m.type() === "error") errors.push("console: " + m.text()); });
  page.on("request", (r) => { const u = new URL(r.url()); if (/^http/.test(u.protocol) && u.origin !== new URL(BASE).origin) offsite.add(u.origin); });
  await page.goto(BASE + "#/console/" + hash, { waitUntil: "domcontentloaded" });
  await page.evaluate(() => window.IntelPulseDemo.start());
  await page.evaluate(() => window.IntelPulseDemo.live(false));
  return page;
}
const visit = (page, hash) => page.evaluate((h) => { location.hash = "#/console/" + h; }, hash);
const api = (page, path, options) => page.evaluate(([p, o]) => window.IntelPulseData.request(p, o), [path, options]);
const until = (page, fn, arg) => page.waitForFunction(fn, arg, { timeout: 6000 }).then(() => true, () => false);
const text = (page, sel) => page.$eval(sel, (el) => el.textContent.replace(/\s+/g, " ").trim()).catch(() => "");
const hash = (page) => page.evaluate(() => location.hash);

/* ─────────────────────────────────────────── numbers are counted */
async function overview() {
  const page = await open("dashboard");
  await page.waitForSelector("#ov-risk .risk li");
  const [o, queue] = [await api(page, "/api/siem/overview?hours=24"), await api(page, "/api/alerts?status=active&limit=1")];
  const shown = await page.$$eval("#ov-kpis .val", (v) => v.map((x) => x.textContent.trim()));
  const active = Object.values(o.active).reduce((a, b) => a + b, 0);
  check("the overview's open alerts, the queue and the rail's badge are one number",
    shown[0] === String(active) && queue.total === active && (await text(page, "#nav-count")) === String(active), shown[0] + ", " + queue.total + ", " + await text(page, "#nav-count"));
  check("its events are the events of the window", shown[1].replace(/\D/g, "") === String(o.events), shown[1] + " of " + o.events);
  await page.$eval("#ov-events .ch-table", (d) => { d.open = true; });
  const summed = await page.$$eval("#ov-events .ch-table td.mono", (cells) => cells.reduce((n, c) => n + Number(c.textContent.replace(/\D/g, "")), 0));
  check("the chart's table adds up to them", summed === o.events, summed + " of " + o.events);
  await page.focus("#ov-alerts .ch-plot");
  for (let i = 0; i < 60 && await page.$eval("#ov-alerts .ch-tip", (t) => t.hidden || /Nothing/.test(t.textContent)); i++) await page.keyboard.press("ArrowRight");
  check("a chart is read with the arrow keys", /\d/.test(await text(page, "#ov-alerts .ch-tip em")), await text(page, "#ov-alerts .ch-tip"));
  /* the pane draws itself again when an alert arrives: the reader stays where they were */
  const again = async (sel) => {
    await page.evaluate((s) => { document.querySelector(s).classList.add("stale"); window.dispatchEvent(new CustomEvent("intelpulse:events", { detail: { alerts: [1], attack: null } })); }, sel);
    return until(page, (s) => !document.querySelector(s + ".stale"), sel);
  };
  const readOut = await text(page, "#ov-alerts .ch-tip b");
  check("and keeps its place when the pane draws itself again", await again("#ov-alerts .ch-plot") && await page.evaluate(() => document.activeElement.matches("#ov-alerts .ch-plot")) && await text(page, "#ov-alerts .ch-tip b") === readOut, readOut);
  await page.focus("#ov-queue li:nth-child(2) a");
  const on = await page.evaluate(() => document.activeElement.getAttribute("href"));
  check("so does a link someone is on", await again("#ov-queue li:nth-child(2) a") && await page.evaluate(() => document.activeElement.getAttribute("href")) === on, on);
  await page.selectOption("#c-range", "72");
  check("the time range changes every figure", await until(page, (before) => { const v = document.querySelectorAll("#ov-kpis .val")[1]; return v && v.textContent.trim() !== before; }, shown[1]));
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.waitForSelector("#ov-risk .risk li");
  check("and is remembered", await page.$eval("#c-range", (s) => s.value) === "72");
  await page.context().close();
}

/* ─────────────────────────────────────────── working alerts */
async function alerts() {
  const page = await open("alerts");
  await page.waitForSelector(".dt-head h2");
  const ids = () => page.$$eval(".split-list .al", (l) => l.map((x) => Number(x.dataset.id)));
  const list = await ids(), current = () => page.$eval('.al a[aria-current="true"]', (a) => Number(a.parentNode.dataset.id)).catch(() => 0);
  check("the most serious alert is open beside the list", (await current()) === list[0]);
  await page.keyboard.press("j");
  const opened = (id) => until(page, (n) => location.hash.includes("/alerts/" + n) && document.querySelector("#sp-detail").dataset.id === String(n) &&
    document.querySelector('.al a[aria-current="true"]')?.parentNode.dataset.id === String(n), id);
  check("J moves to the next, and the address follows", await opened(list[1]), await hash(page));
  await page.keyboard.press("k");
  await opened(list[0]);
  await page.keyboard.press("a");
  check("A acknowledges it", await until(page, () => /Acknowledged/.test(document.querySelector(".dt-line").textContent)));
  await page.selectOption("[data-assign]", "2");
  check("it can be given to someone", await until(page, () => document.querySelector("[data-assign]").value === "2" && document.querySelector(".al .who")));
  await page.waitForTimeout(400);
  const before = Number(await text(page, "#nav-count"));
  await page.selectOption("[data-close]", "true_positive");
  check("closing it asks for a verdict, takes it off the list and opens the next", await until(page, (id) => !document.querySelector('.split-list .al[data-id="' + id + '"]') && document.querySelector("#sp-detail").dataset.id !== String(id), list[0]));
  check("and the rail counts one fewer", await until(page, (n) => Number(document.querySelector("#nav-count").textContent) === n - 1, before), before + " → " + await text(page, "#nav-count"));
  await page.click('[data-status="closed"]');
  check("it is under Closed, with its verdict", await until(page, (id) => /true positive/.test(document.querySelector('.split-list .al[data-id="' + id + '"]')?.textContent || ""), list[0]));
  await page.click('[data-status="active"]');
  await page.click('[data-level="high"]');
  await until(page, () => location.hash.includes("level=high"));
  await until(page, () => [...document.querySelectorAll(".split-list .wb-badge")].every((b) => b.classList.contains("high")));
  check("a level filters the list and is in the address", (await page.$$eval(".split-list .wb-badge", (b) => b.length && b.every((x) => x.classList.contains("high")))) && /level=high/.test(await hash(page)), await hash(page));
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.waitForSelector(".split-list .al");
  check("the address opens the same list again", await page.$$eval(".split-list .wb-badge", (b) => b.length > 0 && b.every((x) => x.classList.contains("high"))));
  await page.evaluate(() => window.IntelPulseDemo.live(false));
  await visit(page, "alerts");
  await page.waitForSelector(".al-pick input");
  await page.evaluate(() => [...document.querySelectorAll(".al-pick input")].slice(0, 3).forEach((b) => b.click()));
  const total = (await api(page, "/api/alerts?status=active&limit=1")).total;
  await page.selectOption("[data-bulk-close]", "benign");
  await until(page, () => document.querySelector("#al-bulk").hidden);
  check("three can be closed at once", (await api(page, "/api/alerts?status=active&limit=1")).total === total - 3);
  await page.waitForSelector("[data-case], .dt-acts a");
  const open_ = (await api(page, "/api/alerts?status=active&limit=50")).alerts.find((a) => !a.case_id);
  await visit(page, "alerts/" + open_.id);
  await until(page, (id) => document.querySelector("#sp-detail").dataset.id === String(id), open_.id);
  await page.click("[data-case]");
  await page.waitForSelector(".acts");
  check("an alert opens its case", await until(page, (title) => /console\/cases\/[\w-]+$/.test(location.hash) && document.querySelector(".dt-head h2").textContent === title && document.querySelector(".story a").textContent === title, open_.title), open_.title);
  const [file] = await Promise.all([page.waitForEvent("download"), page.click('[data-file="report"]')]);
  check("a case's report downloads", /^case-.+\.md$/.test(file.suggestedFilename()), file.suggestedFilename());
  const [bundle] = await Promise.all([page.waitForEvent("download"), page.click('[data-file="stix"]')]);
  const stix = JSON.parse(await (await bundle.createReadStream()).toArray().then((parts) => Buffer.concat(parts).toString()));
  check("and as STIX 2.1, whole", stix.type === "bundle" && stix.objects.at(-1).object_refs.every((id) => stix.objects.some((o) => o.id === id)), stix.objects.map((o) => o.type).join(", "));

  /* a second alert of the same story joins the case, and closes with it */
  const id = (await hash(page)).split("/").pop(), second = (await api(page, "/api/alerts?status=active&limit=50")).alerts.find((a) => !a.case_id);
  await api(page, "/api/alerts/" + second.id + "/case", { method: "POST", body: JSON.stringify({ case_id: id }) });
  await page.fill("#cs-note", "Two alerts, one story.");
  await page.keyboard.press("Control+Enter");
  check("a note is kept, by the keyboard", await until(page, () => [...document.querySelectorAll(".note-text")].some((n) => n.textContent === "Two alerts, one story.")));
  check("another alert joins the case", await until(page, () => document.querySelectorAll(".story li").length === 2) && /added the alert/.test(await text(page, ".acts")));
  await page.click(".note [data-edit]");
  await page.fill(".note textarea", "Two alerts, one person.");
  await page.click(".note [type=submit]");
  check("a note is changed by its author", await until(page, () => document.querySelector(".note-text")?.textContent === "Two alerts, one person."));
  await page.selectOption("[data-close]", "true_positive");
  await until(page, () => /Closed, true positive/.test(document.querySelector(".dt-line").textContent));
  const after = await Promise.all([open_.id, second.id].map((n) => api(page, "/api/alerts/" + n)));
  check("closing the case closes its alerts the same way", after.every((a) => a.status === "closed" && a.verdict === "true_positive"), after.map((a) => a.status).join(", "));
  await visit(page, "cases?status=all");
  await page.waitForSelector(".split-list .al");
  const order = await page.$$eval(".split-list .al .wb-badge", (all) => all.map((b) => b.classList[1]));
  const rank = ["critical", "high", "medium", "low", "informational"], ranks = order.map((o) => rank.indexOf(o));
  check("the most urgent case is first", ranks.length >= 4 && ranks.every((r, i) => r >= 0 && (!i || r >= ranks[i - 1])), order.join(", "));
  await page.context().close();
}

/* ─────────────────────────────────────────── searching */
async function search() {
  const page = await open("search");
  await page.waitForSelector(".ev");
  await page.fill("#q-in", "user:j.ok");
  await page.waitForSelector("#q-hints li");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Tab");
  check("the search box finishes a value it has seen", /^user:j\.okafor\s*$/.test(await page.inputValue("#q-in")), await page.inputValue("#q-in"));
  await page.evaluate(() => { document.querySelector("#q-out").firstElementChild.dataset.old = ""; });
  await page.keyboard.press("Enter");
  check("Enter runs it, and the search is in the address", await until(page, () => /q=user/.test(location.hash)));
  /* the list of the search before is there until this one's answer takes its place */
  await until(page, () => !document.querySelector("#q-out [data-old]") && document.querySelector('.facets [data-only="event.dataset"]'));
  /* Found, read and clicked in one evaluate. The answer to Enter takes the place of the list before it,
     and $eval looks for the button in one step and calls the function in another: the click could land
     on a button that had just been taken away. */
  const wanted = await page.evaluate(() => { const b = document.querySelector('.facets [data-only="event.dataset"]'); b.click(); return b.dataset.value; });
  await until(page, () => /event\.dataset/.test(document.querySelector("#q-in").value));
  await until(page, (d) => [...document.querySelectorAll(".ev-src")].length > 0 && [...document.querySelectorAll(".ev-src")].every((s) => s.textContent === d), wanted);
  check("a common value narrows it", await page.$$eval(".ev-src", (all, d) => all.length > 0 && all.every((s) => s.textContent === d), wanted), wanted + " in " + await page.inputValue("#q-in") + " at " + await hash(page));
  await page.click(".ev summary");
  await page.hover(".ev[open] .ev-fields > div");
  await page.click(".ev[open] [data-not]");
  check("a field can leave events out", await until(page, () => / and not /.test(document.querySelector("#q-in").value)), await page.inputValue("#q-in"));
  await page.fill("#q-in", "user:(alice or");
  await page.click("#q-form .btn-dark");
  check("a query that cannot be read says why and where", await until(page, () => !document.querySelector("#q-error").hidden) && (await page.$("#q-error mark")) !== null && (await page.getAttribute("#q-in", "aria-invalid")) === "true", await text(page, "#q-error"));
  await page.fill("#q-in", "outcome:failure | stats count, dc(user) by src");
  await page.click("#q-form .btn-dark");
  await page.waitForSelector(".table.stats tbody tr");
  const [first, answer] = [await page.$eval(".table.stats .fig.mono", (c) => c.textContent), await api(page, "/api/search?hours=24&q=" + encodeURIComponent("outcome:failure | stats count, dc(user) by src"))];
  check("figures are a table", first === String(answer.stats.rows[0][1]), first + " of " + answer.stats.rows[0][1]);
  await visit(page, "search?q=" + encodeURIComponent("dataset:linux.sshd"));
  await page.waitForSelector("[data-save]");
  await until(page, () => document.querySelector(".ev-src")?.textContent === "linux.sshd");
  await page.click("[data-save]");
  await page.fill("#q-name", "SSH");
  await page.click(".q-save .btn-dark");
  check("a search is kept, and offered again", await until(page, () => [...document.querySelectorAll("#q-saved option")].some((o) => o.textContent === "SSH")));
  await page.click("#q-chart .ch-plot", { position: { x: 400, y: 40 } });
  check("a bar opens its own minutes", await until(page, () => /from=\d+&to=\d+/.test(location.hash) && document.querySelector(".q-span")), await hash(page));
  await page.context().close();
}

/* ─────────────────────────────────────────── detections */
async function detections() {
  const page = await open("detections");
  await page.waitForSelector(".dt-head h2");
  check("every built-in rule is listed", /^6\d rules/.test(await text(page, "#dn-count")), await text(page, "#dn-count"));
  await visit(page, "detections/win_encoded_powershell");
  await until(page, () => /encoded command/.test(document.querySelector(".dt-head h2").textContent));
  check("a rule shows what it looks for as a search", /process\.command_line/.test(await text(page, ".logic-q")));
  await page.click('.dt-sec a[href*="#/console/search"]');
  check("which can be run", await until(page, () => /^#\/console\/search\?q=/.test(location.hash)));
  await visit(page, "detections/win_encoded_powershell");
  await page.waitForSelector("[data-enable]");
  await page.click("[data-enable]");
  check("a rule can be turned off", await until(page, () => /^Off/.test(document.querySelector(".dt-line .st").textContent)));
  await page.click("[data-enable]");
  await until(page, () => /^On/.test(document.querySelector(".dt-line .st").textContent));
  await page.fill("#exc-q", "user:");
  await page.click(".exc-new .btn");
  check("an exception that cannot be read is refused in words", await until(page, () => /needs a value/.test(document.querySelector("#dt-note").textContent)), await text(page, "#dt-note"));
  await page.fill("#exc-q", "host:lab-*");
  await page.fill("#exc-n", "the lab");
  await page.click(".exc-new .btn");
  check("and one that can is kept", await until(page, () => /host:lab-\*/.test(document.querySelector(".exc")?.textContent || "")));
  await visit(page, "detections/new?q=" + encodeURIComponent("proc:notepad.exe"));
  check("a new rule is tried on what is already there", await until(page, () => /alerts? from/.test(document.querySelector("#nr-out")?.textContent || "")), await text(page, ".nr-found"));
  await page.fill("#nr-t", "Someone opened Notepad");
  await page.click("#nr .btn-dark");
  check("and kept", await until(page, () => /detections\/someone_opened_notepad/.test(location.hash)), await hash(page));
  const taken = await api(page, "/api/events", { method: "POST", body: JSON.stringify([{ EventID: 1, Channel: "Microsoft-Windows-Sysmon/Operational", Computer: "LAB-9", Image: "C:\\Windows\\notepad.exe", CommandLine: "notepad.exe", User: "CORP\\zed" }]) });
  check("it fires on the next event", taken.alerts === 1, JSON.stringify(taken));
  await until(page, () => document.querySelector("[data-delete]"));
  await page.click("[data-delete]");
  check("deleting asks twice", /again/.test(await text(page, "[data-delete]")));
  await page.click("[data-delete]");
  check("and then it is gone", await until(page, () => location.hash === "#/console/detections") && !(await api(page, "/api/rules")).some((r) => r.id === "someone_opened_notepad"));
  await visit(page, "detections/coverage");
  await page.waitForSelector(".cov-cell");
  const names = await page.evaluate(() => { const E = window.IntelPulseSiemEngine, ids = new Set(E.rules.filter((r) => !r.silent).flatMap((r) => r.techniques.map((t) => E.describe(t).id))); return [ids.size, new Set([...ids].map((id) => id.split(".")[0])).size]; });
  check("it counts techniques as the front page does, and says how it folds them", (await text(page, "#dn-body h2")).startsWith(names[0] + " techniques covered, shown as " + names[1] + " "), await text(page, "#dn-body h2"));
  check("coverage has every tactic, and a cell leads to its rules", (await page.$$(".cov-col")).length === 15 && await page.$$eval(".cov-cell", (c) => c.every((a) => a.getAttribute("href").startsWith("#/console/detections"))));
  await page.context().close();
}

/* ─────────────────────────────────────────── an attack, launched */
async function attack() {
  const page = await open("dashboard");
  await page.waitForSelector("#ov-risk .risk li");
  await page.click("#c-launch");
  check("the attacks to launch are listed", (await page.$$("[data-launch]")).length === 5);
  await page.click('[data-launch="webshell"]');
  check("the attack shows itself under way", await until(page, () => !document.querySelector("#attack").hidden));
  await page.waitForSelector("#attack.done", { timeout: 30000 });
  const found = await page.$$eval("#attack li", (l) => l.map((x) => x.textContent));
  check("and is found from its raw lines alone", found.some((t) => /Web shell in use/.test(t)) && found.some((t) => /Reverse shell/.test(t)), found.join(" | "));
  await page.click("#attack .btn");
  check("its host opens, at risk", await until(page, () => Number(document.querySelector(".en-score b")?.textContent) >= 80), await text(page, ".en-score"));
  const [parts, score] = [await page.$$eval(".why b.mono", (b) => b.map((x) => Number(x.textContent.replace("%", "")) / 100)), Number(await text(page, ".en-score b"))];
  const again = 100 * (1 - parts.reduce((left, p) => left * (1 - p), 1));
  check("the risk is the arithmetic beside it", Math.abs(again - score) < 1.2, again.toFixed(1) + " and " + score);
  await page.context().close();
}

/* ─────────────────────────────────────────── a log that attacks the reader */
async function hostile() {
  const page = await open("logs");
  await page.waitForSelector("#ls-table table");
  const markup = '<img src=x onerror="window.pwned=1"><b id="planted">';
  const lines = ["Dec 29 10:00:00 " + "web-66 sshd[1]: Accepted password for root from 203.0.113.66 port 1 ssh2",
    JSON.stringify({ EventID: 1102, Channel: "Security", Computer: markup, SubjectUserName: markup }),
    JSON.stringify({ message: "=cmd|' /C calc'!A0 " + markup, user: { name: "=1+1" }, "host": { name: "@evil" }, action: "javascript:alert(1)" })];
  await page.fill("#ls-in", lines.join("\n"));
  await page.click("#ls-form .btn-dark");
  check("a pasted log is read, and says what it was", await until(page, () => /3 events/.test(document.querySelector("#ls-said").textContent)), await text(page, "#ls-said p"));
  const planted = () => page.evaluate(() => Boolean(window.pwned || document.querySelector("#planted") || [...document.querySelectorAll("#page-console img")].length || [...document.querySelectorAll("a[href]")].some((a) => /^\s*javascript:/i.test(a.getAttribute("href")))));
  const seen = [];
  for (const place of ["alerts?status=all", "search?h=8760&q=" + encodeURIComponent('code:1102 or "calc"'), "entities", "entities/host/" + encodeURIComponent(markup), "logs", "dashboard", "cases", "indicators"]) {
    await visit(page, place);
    await page.waitForTimeout(350);
    await page.$$eval(".ev", (all) => all.slice(0, 4).forEach((d) => { d.open = true; }));
    if (await planted()) seen.push(place);
  }
  await page.keyboard.press("Control+k");
  await page.keyboard.type("<img");
  await page.waitForTimeout(400);
  if (await planted()) seen.push("palette");
  check("its markup stays text on every pane", seen.length === 0, seen.join(", "));
  check("and is shown as it was", (await text(page, "#pal-list")).includes("<img src=x"));
  await page.keyboard.press("Escape");
  await visit(page, "search?h=8760&q=calc");
  await page.waitForSelector('[data-export="csv"]');
  const [file] = await Promise.all([page.waitForEvent("download"), page.click('[data-export="csv"]')]);
  const csv = await (await file.createReadStream()).toArray().then((parts) => Buffer.concat(parts).toString());
  check("no cell of an export starts a formula", !/(^|,|\n)"?[=+@-](?!-)[^,\n]*cmd/m.test(csv) && !/(^|,)"[=+@-]/m.test(csv) && csv.includes("\"'=1+1\""), csv.split("\n")[1]?.slice(0, 160));
  await page.context().close();
}

/* ─────────────────────────────────────────── the palette, old addresses, the keyboard */
async function shell() {
  const page = await open("dashboard");
  await page.waitForSelector("#ov-risk .risk li");
  await page.focus("#omni");
  await page.keyboard.press("Control+k");
  check("Ctrl K opens the palette in its field", await page.evaluate(() => !document.querySelector("#palette").hidden && document.activeElement.id === "pal-in"));
  await page.keyboard.type("web-01");
  await until(page, () => /Entities/.test(document.querySelector("#pal-list").textContent));
  await page.keyboard.press("Enter");
  check("it finds a host and opens it", await until(page, () => location.hash === "#/console/entities/host/web-01" && document.querySelector(".en-score")), await hash(page));
  await page.focus("#omni");
  await page.keyboard.press("Enter");
  await page.keyboard.press("Escape");
  check("Escape closes it and gives the focus back", await page.evaluate(() => document.querySelector("#palette").hidden && document.activeElement.id === "omni"));
  await page.keyboard.press("Tab");
  await page.evaluate(() => document.activeElement.blur());
  await page.keyboard.press("/");
  check("/ goes to the pane's own filter", await page.evaluate(() => document.activeElement.id === "en-q"), await page.evaluate(() => document.activeElement.id || document.activeElement.tagName));
  const forwards = { surface: "Entities", triage: "Cases", activity: "Cases", tickets: "Cases", narratives: "Campaign", "all-findings": "Indicators", nonsense: "Overview" };
  const lost = [];
  for (const [from, to] of Object.entries(forwards)) {
    await visit(page, from);
    await page.waitForTimeout(60);
    if (!(await text(page, "#console-body h1")).startsWith(to)) lost.push(from + " → " + await text(page, "#console-body h1"));
  }
  check("an address from 2.x opens what replaced it", lost.length === 0, lost.join(", "));
  await page.click("#c-live");
  check("the events can be let run and held", await page.$eval("#c-live", (b) => b.getAttribute("aria-pressed") === "true"));
  const held = await page.evaluate(() => window.IntelPulseDemo.request("/api/logsources").then((s) => s.stored));
  check("and while they run, they come", await page.waitForFunction((n) => window.IntelPulseDemo.request("/api/logsources").then((s) => s.stored > n), held, { timeout: 9000, polling: 500 }).then(() => true, () => false));
  await page.context().close();
}

/* ─────────────────────────────────────────── every control answers, every pane fits */
const PANES = ["dashboard", "alerts", "search?q=user:a.kaya&h=72", "detections", "detections/coverage", "detections/new", "entities", "logs", "cases", "indicators"];
async function controls() {
  const page = await open("dashboard");
  const dead = [];
  let pressed = 0;
  for (const pane of PANES) {
    await visit(page, pane);
    await page.waitForTimeout(400);
    const count = await page.evaluate(() => {
      window.__list = () => [...document.querySelectorAll("#console-body button, #console-body summary, #console-body a[href]")].filter((el) => el.checkVisibility() && el.getBoundingClientRect().width > 1);
      window.__kinds = new Set();
      return window.__list().length;
    });
    for (let i = 0; i < count; i++) {
      const label = await page.evaluate(async ([index, home]) => {
        const el = window.__list()[index];
        if (!el) return "";
        const kind = [el.tagName, el.className, Object.keys(el.dataset).join()].join("|");        /* one of each kind is enough */
        if (window.__kinds.has(kind) || el.target === "_blank" || el.hasAttribute("aria-current") || el.dataset.export || el.dataset.file || el.getAttribute("href") === location.hash) return "";      /* a file is checked elsewhere; a link to here has nowhere to go */
        window.__kinds.add(kind);
        el.scrollIntoView({ block: "center", behavior: "instant" });
        const box = el.getBoundingClientRect(), hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
        const name = (el.getAttribute("aria-label") || el.textContent).trim().replace(/\s+/g, " ").slice(0, 40);
        if (!hit || !(el.contains(hit) || hit.contains(el))) return "!" + name + " is under " + (hit ? hit.tagName + "." + hit.className : "nothing");
        let changed = 0;
        const watch = new MutationObserver((r) => { changed += r.length; });
        watch.observe(document.body, { subtree: true, childList: true, attributes: true, characterData: true });
        const typed = () => [...document.querySelectorAll("#console-body textarea, #console-body input")].map((f) => f.value).join("|");
        const before = location.hash, was = typed(), focus = document.activeElement;
        el.click();
        await new Promise((r) => setTimeout(r, 90));
        watch.disconnect();
        const answered = changed > 0 || location.hash !== before || typed() !== was || (document.activeElement !== focus && document.activeElement.matches("input, textarea"));      /* a form that lacks something goes to the field */
        if (location.hash !== before) { location.hash = "#/console/" + home; await new Promise((r) => setTimeout(r, 260)); }
        return (answered ? "+" : "-") + name;
      }, [i, pane]);
      if (label) pressed++;
      if (label && label[0] !== "+") dead.push(pane + ": " + label);
    }
  }
  check("every kind of control on every pane answers", dead.length === 0, dead.length ? dead.slice(0, 6).join("; ") : pressed + " pressed");
  await page.context().close();
}

async function fits() {
  const bad = [];
  await Promise.all([[320, "light", true], [390, "dark", true], [768, "light", true], [1024, "dark", false], [1440, "light", false]].map(async ([width, theme, touch]) => {
    const page = await open("dashboard", { viewport: { width, height: 844 }, hasTouch: touch, isMobile: touch });
    await page.evaluate((t) => { document.documentElement.dataset.theme = t; }, theme);
    for (const pane of [...PANES, "alerts/36", "entities/host/web-01", "detections/auth_bruteforce", "campaigns", "workbench", "sources"]) {
      await visit(page, pane);
      await page.waitForTimeout(380);
      const seen = await page.evaluate((coarse) => {
        const over = document.documentElement.scrollWidth - document.documentElement.clientWidth;
        const small = !coarse ? [] : [...document.querySelectorAll("#topbar button, #console-body button, #console-body select, #console-body input:not([type=checkbox]), #console-body .btn")]
          .filter((el) => el.checkVisibility() && el.getBoundingClientRect().height > 1 && el.getBoundingClientRect().height < 43.5 && !el.closest(".sr-only") && !el.classList.contains("sr-only"))
          .map((el) => (el.getAttribute("aria-label") || el.textContent || el.id).trim().slice(0, 24) + " " + Math.round(el.getBoundingClientRect().height) + "px");
        return { over, small: [...new Set(small)].slice(0, 3) };
      }, touch);
      if (seen.over > 0) bad.push(width + " " + pane + " is " + seen.over + "px too wide");
      if (seen.small.length) bad.push(width + " " + pane + ": " + seen.small.join(", "));
    }
    await page.context().close();
  }));
  check("every pane fits every width, with room for a finger", bad.length === 0, bad.slice(0, 8).join(" | "));
}

const ran = { overview, alerts, search, detections, attack, hostile, shell, controls, fits };
const only = process.argv.slice(2);
await Promise.all(Object.entries(ran).filter(([name]) => !only.length || only.includes(name)).map(async ([name, run]) => {
  try { await run(); } catch (error) { check(name + " ran to its end", false, String(error.message).split("\n").slice(0, 3).join(" ")); }
}));
check("no script error on any pane", errors.length === 0, [...new Set(errors)].slice(0, 4).join(" | "));
check("and nothing was asked of another host", offsite.size === 0, [...offsite].join(", "));
await browser.close();
console.log(failures ? failures + " check(s) failed" : "all checks passed");
process.exit(failures ? 1 : 0);
