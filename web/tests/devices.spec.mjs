/* Every view, on every size of screen, in whichever engine it is given.
 *
 * The other suites work through what a view does. This one asks what a person on a different device
 * would hit first: something wider than the screen, text cut off at its edge or drawn over other text,
 * a script error in one browser, a control the keyboard reaches and the eye does not. With AXE set to
 * axe-core's file it runs that too, on each view in both themes, and accepts no finding.
 *
 *   PLAYWRIGHT_MODULE=… INTELPULSE_URL=http://127.0.0.1:8123/ [BROWSER=firefox|webkit] [AXE=…/axe.min.js] \
 *     node web/tests/devices.spec.mjs
 */
import { readFileSync } from "node:fs";
const playwright = await import(process.env.PLAYWRIGHT_MODULE || "playwright");
const BASE = process.env.INTELPULSE_URL || "http://127.0.0.1:8123/", ENGINE = process.env.BROWSER || "chromium";
const AXE = process.env.AXE ? readFileSync(process.env.AXE, "utf8") : "";

let failures = 0;
function check(name, ok, detail) {
  if (!ok) failures++;
  console.log((ok ? "PASS  " : "FAIL  ") + name + (detail === undefined || detail === "" ? "" : "  — " + detail));
}

/* [name, address, what is there when it is drawn, what to do first] */
const con = (view) => "#/console/" + view;
const VIEWS = [
  ["front page", "", ".st-say li"], ["product", "product.html", "h1"], ["about", "about.html", "h1"], ["help", "help.html", "h1"], ["privacy", "privacy.html", "h1"], ["terms", "terms.html", "h1"],
  ["sign in", "#/signin", "h1.account-title"],
  ["overview", con("dashboard"), "#ov-risk .risk li"], ["alerts", con("alerts"), ".al-list li, .al li"], ["an alert", con("alerts/36"), ".dt-head h2"],
  ["search", con("search?h=72&q=user:a.kaya"), ".ev"], ["figures", con("search?h=72&q=" + encodeURIComponent("outcome:failure | stats count, dc(user) by src")), ".table.stats"],
  ["detections", con("detections"), ".al li, .al-list li"], ["a rule", con("detections/auth_bruteforce_success"), ".dt-head h2"], ["coverage", con("detections/coverage"), ".cov-cell"], ["a new rule", con("detections/new"), ".dt-head h2"],
  ["entities", con("entities"), ".risk li, .en"], ["a host", con("entities/host/web-01"), ".en-score"], ["log sources", con("logs"), "#console-body table tbody tr"],
  ["cases", con("cases"), ".al a"], ["a case", con("cases"), ".al a", async (page) => { await page.evaluate(() => [...document.querySelectorAll(".al a")].find((a) => /LSASS/.test(a.textContent)).click()); await page.waitForSelector(".note"); }],
  ["workbench", con("workbench"), ".wb-starter"], ["a verdict", con("workbench"), ".wb-starter", async (page) => { await page.evaluate(() => document.querySelector('.wb-starter[data-scenario="firewall"]').click()); await page.waitForSelector("#wb-results:not([hidden]) .wb-ioc"); }],
  ["campaigns", con("campaigns"), "#cg-svg .cg-node"], ["indicators", con("indicators"), "#console-body table tbody tr"], ["sources", con("sources"), ".src-row"],
  ["the palette", con("dashboard"), "#ov-risk .risk li", async (page) => { await page.keyboard.press("Control+k"); await page.waitForSelector("#pal-list [role=option]"); }],
  ["the attacks", con("dashboard"), "#ov-risk .risk li", async (page) => { await page.evaluate(() => document.querySelector("#c-launch").click()); await page.waitForSelector("[data-launch]"); }]
];
const SIZES = [["small phone", 320, 568], ["phone", 360, 740], ["iPhone", 390, 844], ["large phone", 430, 932], ["phone on its side", 844, 390], ["tablet", 768, 1024],
  ["tablet on its side", 1024, 768], ["laptop", 1280, 720], ["desktop", 1440, 900], ["full HD", 1920, 1080], ["wide", 2560, 1440]];

/* In the page: what is cut off, and what is drawn over something else. */
function survey() {
  const width = document.documentElement.clientWidth, cut = [], spots = [];
  const out = { over: Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - width, cut, on: [] };
  const say = (el) => el.tagName.toLowerCase() + (el.id ? "#" + el.id : el.className && typeof el.className === "string" ? "." + el.className.split(" ")[0] : "") + " “" + el.textContent.trim().replace(/\s+/g, " ").slice(0, 32) + "”";
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let node; (node = walk.nextNode());) {
    if (!node.textContent.trim()) continue;
    const el = node.parentElement;
    if (!el.checkVisibility({ opacityProperty: true, visibilityProperty: true }) || el.closest("[inert], .sr-only, .skip, [aria-hidden=true], svg, option, .marquee, .side:not(.open), .menu:not(.open)")) continue;
    const range = document.createRange(); range.selectNodeContents(node);
    const clips = []; let layer = "", unseen = false;
    for (let up = el; up && up !== document.body; up = up.parentElement) {
      const style = getComputedStyle(up);
      if (style.clipPath === "inset(50%)") { unseen = true; break; }       // a name for a screen reader, out of sight on purpose
      if (/fixed|sticky/.test(style.position) && !layer) layer = up.id || up.className || up.tagName;
      if (/auto|scroll|hidden|clip/.test(style.overflowX + style.overflowY)) clips.push([up.getBoundingClientRect(), /auto|scroll/.test(style.overflowX), style.textOverflow === "ellipsis" || style.webkitLineClamp !== "none"]);
    }
    if (unseen) continue;
    for (const r of range.getClientRects()) {
      if (r.width < 3 || r.height < 3) continue;
      const scrolls = clips.some(([, s]) => s), short = clips.some(([, , e]) => e);
      if (!scrolls && !short && (r.right > width + 1 || r.left < -1)) { cut.push(say(el) + " " + Math.round(r.left) + "…" + Math.round(r.right)); break; }
      if (!scrolls && !short && clips.some(([box]) => r.right > box.right + 2 && r.left < box.right)) { cut.push(say(el) + " cut by its box"); break; }
      let x1 = r.left, x2 = r.right, y1 = r.top + r.height * 0.2, y2 = r.bottom - r.height * 0.2;      // the letters, not the leading
      for (const [box] of clips) { x1 = Math.max(x1, box.left); x2 = Math.min(x2, box.right); y1 = Math.max(y1, box.top); y2 = Math.min(y2, box.bottom); }
      if (x2 - x1 > 2 && y2 - y1 > 2) spots.push({ el, layer, x1, x2, y1, y2 });
    }
  }
  spots.sort((a, b) => a.y1 - b.y1);
  for (let i = 0; i < spots.length; i++) for (let j = i + 1; j < spots.length && spots[j].y1 < spots[i].y2; j++) {
    const a = spots[i], b = spots[j];
    if (a.el === b.el || a.layer !== b.layer) continue;
    const w = Math.min(a.x2, b.x2) - Math.max(a.x1, b.x1), h = Math.min(a.y2, b.y2) - Math.max(a.y1, b.y1);
    if (w > 3 && h > 3) out.on.push(say(a.el) + " over " + say(b.el));
  }
  return out;
}

const browser = await playwright[ENGINE].launch(), offsite = new Set(), wrong = { over: [], cut: [], on: [], errors: [], late: [] };
const phones = ENGINE !== "firefox";       // Firefox has no phone mode in Playwright; its small windows are still small
async function open(width, height, theme) {
  const small = width < 1100 && phones;
  const context = await browser.newContext({ viewport: { width, height }, reducedMotion: "reduce", hasTouch: small, isMobile: small, bypassCSP: Boolean(AXE) });
  await context.addInitScript((t) => { try { localStorage.setItem("ip:theme", JSON.stringify(t)); } catch { /* not there yet */ } }, theme);
  return context;
}
async function draw(context, [name, address, ready, first], where, note) {
  const page = await context.newPage();
  page.on("pageerror", (e) => note(where + ": " + e.message));
  page.on("console", (m) => { if (m.type() === "error") note(where + ": " + m.text()); });
  page.on("request", (r) => { const u = new URL(r.url()); if (/^http/.test(u.protocol) && u.origin !== new URL(BASE).origin) offsite.add(u.origin); });
  await page.goto(BASE + address, { waitUntil: "load" });
  try {
    await page.waitForSelector(ready, { timeout: 25000 });
    if (address.startsWith("#/console")) await page.evaluate(() => window.IntelPulseDemo.live(false));
    if (first) await first(page);
    await page.evaluate(() => document.fonts.ready);
    await page.waitForTimeout(250);
  } catch (e) { wrong.late.push(where + ": " + e.message.split("\n")[0]); }
  return page;
}
const workers = (jobs, work) => Promise.all([1, 2, 3, 4].map(async () => { for (let job; (job = jobs.shift());) await work(job); }));

/* ─────────────────────────────────────────── every view on every screen */
await workers(SIZES.map((s, i) => [...s, i % 2 ? "dark" : "light"]), async ([size, width, height, theme]) => {
  const context = await open(width, height, theme);
  for (const view of VIEWS) {
    const where = view[0] + ", " + size + " (" + width + ")", page = await draw(context, view, where, (e) => wrong.errors.push(e));
    const seen = await page.evaluate(survey);
    if (seen.over > 1) wrong.over.push(where + " by " + seen.over);
    seen.cut.slice(0, 3).forEach((c) => wrong.cut.push(where + ": " + c));
    seen.on.slice(0, 3).forEach((c) => wrong.on.push(where + ": " + c));
    await page.close();
  }
  await context.close();
});
const looked = VIEWS.length + " views on " + SIZES.length + " screens in " + ENGINE;
const none = (name, list) => { check(name, !list.length, list.length ? list.length + ": " + list.slice(0, 12).join(" | ") : looked); };
none("every view draws", wrong.late);
none("nothing is wider than its screen", wrong.over);
none("no text is cut off where it cannot be scrolled to", wrong.cut);
none("no text is drawn over other text", wrong.on);
none("nothing throws, and nothing is logged as an error", wrong.errors);
check("nothing is asked of any other host", offsite.size === 0, [...offsite].join(", "));

/* ─────────────────────────────────────────── the keyboard goes only where the eye can follow */
if (ENGINE !== "webkit") {                 // Safari's Tab skips links unless its owner says otherwise
  const lost = [];
  await workers([[390, 844], [1440, 900]].flatMap(([w, h]) => ["front page", "overview", "an alert", "search", "workbench"].map((name) => [w, h, VIEWS.find((v) => v[0] === name)])), async ([width, height, view]) => {
    const context = await open(width, height, "light"), where = view[0] + " at " + width, page = await draw(context, view, where, () => {});
    await page.evaluate(() => { document.activeElement?.blur(); scrollTo(0, 0); });
    for (let i = 0; i < 45; i++) {
      await page.keyboard.press("Tab");
      /* a frame between presses: Firefox scrolls once a frame, and of three presses inside one it follows the first */
      await page.evaluate(() => new Promise((ok) => requestAnimationFrame(() => requestAnimationFrame(ok))));
      const unseen = () => page.evaluate(() => {
        const el = document.activeElement;
        if (!el || el === document.body) return "";
        const r = el.getBoundingClientRect(), box = el.closest("label") ? el.closest("label").getBoundingClientRect() : r;
        const hidden = !el.checkVisibility({ visibilityProperty: true }) || box.width < 1 || box.right < 1 || box.left > innerWidth - 1 || box.bottom < 1 || box.top > innerHeight - 1;
        return hidden ? el.tagName.toLowerCase() + "#" + el.id + " “" + (el.getAttribute("aria-label") || el.textContent).trim().slice(0, 30) + "” at " + [box.left, box.top, box.width, box.height].map(Math.round) + ", scrolled to " + Math.round(scrollY) : "";
      });
      let bad = await unseen();
      for (let wait = 0; bad && wait < 10; wait++) { await page.waitForTimeout(100); bad = await unseen(); }      // it may still be scrolling there
      if (bad) { lost.push(where + ", press " + (i + 1) + ": " + bad); break; }
    }
    await context.close();
  });
  check("Tab never lands on something that cannot be seen", !lost.length, lost.join(" | "));
}

/* ─────────────────────────────────────────── axe-core */
if (AXE) {
  const found = new Map(); let pages = 0;
  await workers(VIEWS.flatMap((v) => [[v, "light", 1440, 900], [v, "dark", 1440, 900], [v, "light", 390, 844]]), async ([view, theme, width, height]) => {
    const context = await open(width, height, theme), page = await draw(context, view, view[0], () => {});
    await page.evaluate(AXE);
    for (const v of await page.evaluate(() => window.axe.run(document, { resultTypes: ["violations"] }).then((r) => r.violations.map((x) => [x.id, x.nodes.map((n) => n.target.join(" ")).slice(0, 2).join(", ")]))))
      found.set(v[0] + " in " + view[0] + " (" + theme + ", " + width + ")", v[1]);
    pages++;
    await context.close();
  });
  check("axe-core finds nothing, on any view, in either theme", !found.size, found.size ? [...found].slice(0, 12).map(([k, v]) => k + ": " + v).join(" | ") : pages + " pages");
}

await browser.close();
console.log("\n" + (failures ? failures + " FAILED" : "all checks passed"));
process.exit(failures ? 1 : 0);
