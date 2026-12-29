/* Browser tests for the landing page and operator console (web/index.html).
 *
 * The workbench tests cover the analyst tool; these cover the surface in front
 * of it. The rule this file exists to enforce is simple: every control a
 * visitor can see does something. A button that looks pressable and answers
 * nothing is a bug, so the sweep below clicks all of them and fails on any
 * that leave the page unchanged.
 *
 * It also holds the front page to the engine: every figure on it is compared with the one the rules
 * and the attack give, because the page before it was a picture, and its numbers did not add up.
 *
 * Run:  python3 -m http.server 8123 --directory web   # one terminal
 *       node web/tests/suite.spec.mjs                 # another
 * Needs Playwright with Chromium available.
 */
let chromium;
try {
  ({ chromium } = await import(process.env.PLAYWRIGHT_MODULE || "playwright"));
} catch {
  console.error("Playwright is required for these tests: npm i -D playwright");
  console.error("(or set PLAYWRIGHT_MODULE to an installed copy)");
  process.exit(2);
}

const BASE = process.env.INTELPULSE_URL || "http://127.0.0.1:8123/";
let failures = 0;
const check = (name, ok, detail) => {
  console.log((ok ? "PASS  " : "FAIL  ") + name + (detail ? "  — " + detail : ""));
  if (!ok) failures++;
};

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
page.on("console", (m) => {
  if (m.type() === "error" && !/net::|favicon|font/i.test(m.text())) errors.push("console: " + m.text());
});

await page.goto(BASE, { waitUntil: "domcontentloaded" });
await page.waitForTimeout(1200);

/* ───────────────────────────────────────────────────────── structure */
check("the landing page renders its hero", await page.$eval("h1", (h) => h.textContent.trim().length > 20));
/* The attack in the hero runs through the engine. It is played to its end, then asked the same questions. */
const until = (fn, arg, timeout) => page.waitForFunction(fn, arg, { timeout: timeout || 8000 }).then(() => true, () => false);
const read = (sel) => page.$eval(sel, (el) => el.textContent.replace(/\s+/g, " ").trim()).catch(() => "");
check("an attack is under way without a press", await until(() => document.querySelectorAll("#st-log li").length > 5 && /alert/.test(document.querySelector("#st-alerts").textContent)));
await page.click("#st-play");
const heldAt = await read("#st-lines");
await page.waitForTimeout(700);
check("it can be paused", (await read("#st-lines")) === heldAt && (await page.getAttribute("#st-play", "aria-label")) === "Play the attack", heldAt);
await page.click('[data-scenario="ssh"]');
check("another attack is one press away, and plays", await until(() => /^1 alert|[2-9] alerts/.test(document.querySelector("#st-alerts").textContent)) && (await page.getAttribute('[data-scenario="ssh"]', "aria-pressed")) === "true");
const told = await page.evaluate(() => {
  const Demo = window.IntelPulseSiemDemo, Sample = window.IntelPulseSample, s = Sample.scenarios.find((x) => x.id === "ssh"), t0 = Date.now();
  let now = t0; const demo = Demo.create({ now: () => now, team: Sample.team }), steps = s.steps();
  steps.forEach(([ms, make]) => { now = t0 + ms; demo.take([make(now)], { sample: true }); });
  return { alerts: demo.alerts().length, lines: steps.length, risk: demo.request("/api/entity?kind=" + s.watch.kind + "&name=" + s.watch.name).risk.score, tactics: new Set(demo.alerts().flatMap((a) => demo.request("/api/alerts/" + a.id).techniques.map((x) => x.tactic))).size };
});
check("played to its end, it says what the engine says", await until((n) => document.querySelectorAll("#st-say li").length === n, told.alerts, 22000) &&
  await until((n) => Number(document.querySelector("#st-risk").textContent) === n, told.risk), JSON.stringify(told) + " and " + await read("#st-alerts") + ", risk " + await read("#st-risk"));
check("and lights the tactics it went through", (await page.$$("#st-chain li.on")).length === told.tactics, (await page.$$("#st-chain li.on")).length + " of " + told.tactics);
check("its lines are the lines sent", parseInt(await read("#st-lines"), 10) === told.lines + 12, await read("#st-lines"));

const engine = await page.evaluate(() => {
  const E = window.IntelPulseSiemEngine, live = E.rules.filter((r) => !r.silent && r.kind !== "platform");
  return { rules: live.length, formats: E.formats.length, techniques: new Set(live.flatMap((r) => r.techniques.map((t) => E.describe(t).id))).size };
});
check("the page counts the engine's own rules, techniques and formats", (await read("#cv-rules")) === String(engine.rules) && (await read("#cv-techniques")) === String(engine.techniques) && (await read("#cv-formats")) === String(engine.formats), JSON.stringify(engine));
check("every tactic has its row, and its count is its squares", await page.$$eval("#cv li", (rows) => rows.length === 15 && rows.every((r) => r.querySelectorAll("a").length === Number(r.querySelector(".cv-n").textContent))));

/* the walkthrough: the visitor's own line, search and arithmetic, answered by the engine */
await page.fill("#wk-line", 'Dec 29 10:00:00 db-07 sudo: mallory : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow <img src=x onerror="window.pwned=1">');
check("a line of one's own is read", /db-07/.test(await read("#wk-read")) && /mallory/.test(await read("#wk-read")) && /Password file read/.test(await read("#wk-read")), await read("#wk-read"));
check("and its markup stays text", await page.evaluate(() => window.pwned === undefined && !document.querySelector("#wk-panel img")));
await page.focus("#wk-t1");
await page.keyboard.press("ArrowDown");
check("the steps are tabs, by the arrow keys", (await page.getAttribute("#wk-t2", "aria-selected")) === "true" && await page.evaluate(() => document.activeElement.id === "wk-t2"));
await page.fill("#wk-q", "user:root outcome:success | stats count");
check("a search is answered", /line/.test(await read("#wk-found")), await read("#wk-found"));
await page.fill("#wk-q", "user:(root or");
check("and one that cannot be read says why", (await read("#wk-found")).length > 10 && !/ of \d+$/.test(await read("#wk-found")), await read("#wk-found"));
await page.click('[data-step="risk"]');
const before_ = Number(await read("#wk-sum b"));
await page.click(".wk-risk input");
const kept = await page.$$eval(".wk-risk input:checked", (all) => all.map((c) => Number(c.value)));
check("a risk is worked out in front of you", Number(await read("#wk-sum b")) === Math.round(100 * (1 - kept.reduce((left, p) => left * (1 - p), 1))) && before_ >= Number(await read("#wk-sum b")), before_ + " then " + await read("#wk-sum b"));
await page.click('[data-step="decide"]');
check("the report of a critical alert says to contain it", /P1: contain within 1 hour/.test(await read("#wk-doc")) && !/nothing needs containing/.test(await read("#wk-doc")));
await page.click('[data-as="stix"]');
check("and the same case is STIX", await until(() => { try { return JSON.parse(document.querySelector("#wk-doc").textContent).type === "bundle"; } catch (_) { return false; } }));

/* a verdict, source by source */
await page.$$eval("#vd-list input", (all) => all.slice(0, 4).forEach((c) => c.click()));
const recount = await page.evaluate(() => {
  const S = window.IntelPulseEngine, kept = [...document.querySelectorAll("#vd-list input:checked")].map((c) => c.closest("label").querySelector(".vd-name").textContent);
  return { score: S.scoreIndicator({ value: "203.0.113.10", type: "ip" }, window.INTELPULSE_DEMO.intel["203.0.113.10"].filter((s) => kept.includes(s.label))).score, kept: kept.length };
});
check("a source switched off changes the score to the engine's", (await read(".vd-score")) === String(recount.score) && recount.kept === 3, await read(".vd-score") + " with " + recount.kept + " sources");
await page.click('[data-run="vector"]');
check("the commands change with their tab", /splunk_hec_logs/.test(await read("#rn-code")));

/* ───────────────────────── every visible control answers when clicked */
/* The page's own CSP forbids inline script — which is the point of having it —
   so the probe goes in through the debugger rather than a <script> tag. */
const inert = [];
let probed = 0;
const page_of = (url) => url.split("#")[0];
function probeOf(page) {
const installProbe = () => page.evaluate(() => {
  window.__probe = {
    mut: 0,
    list() {
      return [...document.querySelectorAll('button, a[href], [role="button"]')].filter((el) => {
        const r = el.getBoundingClientRect();
        if (r.width <= 1 || r.height <= 1 || el.offsetParent === null) return false;
        /* Controls inside a CLOSED overlay are not being offered to anyone yet;
           they get their own checks, opened. Named explicitly rather than by
           computed opacity, which would also skip every section still waiting
           on its reveal animation. */
        return !el.closest(".menu:not(.on)") && !el.closest("#ai-panel:not(.on)");
      });
    },
    label: (el) => (el.textContent || el.getAttribute("aria-label") || el.tagName)
      .trim().replace(/\s+/g, " ").slice(0, 40)
  };
  /* the attack in the hero changes the page by itself: only a control of its own is answered by that */
  new MutationObserver((records) => { window.__probe.mut += records.filter((r) => window.__probe.onStage || !(r.target.nodeType === 1 ? r.target : r.target.parentElement)?.closest("#stage")).length; })
    .observe(document.documentElement, { subtree: true, childList: true, attributes: true, characterData: true });
});
async function reset(where) {
  /* Some controls are ordinary links to the workbench or the graph. Following
     one is a correct answer, not a failure — come back and carry on. */
  if (page_of(page.url()) !== page_of(BASE)) {
    await page.goto(BASE, { waitUntil: "domcontentloaded" });
    await installProbe();
    await page.waitForTimeout(700);
  }
  /* Instant, not smooth. The page sets `html { scroll-behavior: smooth }`, so a
     bare scrollTo(0, 0) from the bottom of the page is an animation that is still
     running when the next probe calls scrollIntoView -- which jumps into place and
     is then dragged back up by the tail of the old scroll. A footer control, at
     the very end of the page, ended up below the viewport and read as "not
     hit-testable" on some runs and not others. Measured: centre y 1049 in a
     1000px viewport. Settling the reveal animation was tried first and did not
     remove it. This made it rarer but not gone; the probe below re-measures. */
  await page.evaluate((w) => {
    location.hash = "#/" + w;
    scrollTo({ top: 0, behavior: "instant" });
  }, where);
  await page.waitForTimeout(260);
}

/* A link with target="_blank" answers a click by opening a new tab and leaves
   this page exactly as it was, so none of the signals below can see it. The
   footer grew its first such links (the source code, the scoring doc, the
   author) and the sweep called all three dead. Opening a tab is as much an
   answer as following a link to the workbench — count the popup, then close it.
   Playwright reports a popup only once its first navigation commits, and
   github.com took longer than the sweep's 360ms in CI (measured locally: 200 to
   320ms even with the request failing). So a navigation that leaves the site is
   answered with a stub page -- the sweep no longer depends on github.com being
   reachable or quick -- and a link that opens a tab gets up to 3s to do it.
   Only navigations are stubbed: fonts and the like still load for real. */
let popped = 0;
page.context().on("page", (tab) => { popped++; tab.close().catch(() => {}); });
const stubbed = page.context().route((url) => url.hostname !== new URL(BASE).hostname, (route) =>
  route.request().isNavigationRequest()
    ? route.fulfill({ status: 200, contentType: "text/html", body: "<!doctype html><title>stub</title>" })
    : route.continue());
async function sweep(where, part, parts) {
  await stubbed;
  await installProbe();
  await reset(where);
  const total = await page.evaluate(() => window.__probe.list().length);
  for (let i = part; i < total; i += parts) {
    /* Read before the click: a stubbed popup can be reported before this
       evaluate resolves, and a count taken after it would already include it. */
    const poppedBefore = popped;
    const shot = await page.evaluate(async (index) => {
      let el = window.__probe.list()[index];
      if (!el) return null;
      const label = window.__probe.label(el);
      /* Up to three tries. The page can still be settling (a web font swapping
         in reflows every section above the footer), and a control measured
         mid-reflow sat below a viewport it fits in. One that is still out of
         reach after three tries is reported, with what is in the way. */
      let box;
      /* A control in the floating nav cannot be scrolled into view: the nav
         tucks itself away while the page moves down, and the previous probe
         (a nav link to a section further down) can leave a smooth scroll still
         running on a slow machine, keeping it tucked through every attempt
         below (seen in CI: "Evidence" at y -35, scrollY 518). Do what a person
         does to get it back: stop, and scroll up a little. */
      const nav = el.closest("#nav");
      if (nav && nav.classList.contains("hide")) {
        scrollTo({ top: scrollY, behavior: "instant" });        // ends a smooth scroll in flight
        scrollTo({ top: Math.max(0, scrollY - 2), behavior: "instant" });
        for (let waited = 0; waited < 1200 && (nav.classList.contains("hide")
             || nav.getBoundingClientRect().top < 0); waited += 50) {
          await new Promise((r) => setTimeout(r, 50));
        }
      }
      for (let attempt = 0; attempt < 3; attempt++) {
        /* a section that was drawn again while we waited has a new control in the old one's place */
        if (!el.isConnected) el = window.__probe.list().find((one) => window.__probe.label(one) === label) || el;
        el.scrollIntoView({ block: "center", behavior: "instant" });
        /* A control pinned to the viewport (the brand, the theme button) does
           not move the page when scrolled into view. Leave the page off the
           very top so a "back to top" control has something to do and its
           answer shows — but stay under the 220px mark, past which the nav
           tucks itself away. */
        if (scrollY < 8) scrollTo({ top: 180, behavior: "instant" });
        await new Promise((r) => setTimeout(r, 140));
        box = el.getBoundingClientRect();
        const cy = box.top + box.height / 2;
        if (el.isConnected && cy >= 0 && cy <= innerHeight) break;
      }
      const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
      const reachable = !!hit && (el.contains(hit) || hit.contains(el));
      /* Name what is in the way, so a failure says what to fix instead of
         only that something is wrong. */
      const blocker = reachable ? "" : !hit
        ? "nothing: centre " + Math.round(box.left + box.width / 2) + "," + Math.round(box.top + box.height / 2)
          + " is outside the " + innerWidth + "x" + innerHeight + " viewport (box h=" + Math.round(box.height) + ", scrollY " + Math.round(scrollY) + ")"
        : hit.tagName.toLowerCase()
        + (hit.id ? "#" + hit.id : "") + (hit.classList.length ? "." + [...hit.classList].join(".") : "")
        + " at " + Math.round(box.left + box.width / 2) + "," + Math.round(box.top + box.height / 2);
      window.__probe.mut = 0;
      window.__probe.onStage = Boolean(el.closest("#stage"));
      window.__probe.before = { hash: location.hash, y: Math.round(scrollY) };
      el.click();
      return { label, reachable, blocker, opensTab: el.matches('a[target="_blank"]'), scrolls: el.matches('[data-scroll], a[href^="#"]:not([href^="#/"])'), leaves: el.matches("a[href]") && !el.target && el.pathname !== location.pathname };
    }, i);
    if (!shot) continue;
    probed++;
    /* Look for the answer until it shows, for as long as a slow machine may need: a fixed pause was
       too short for a smooth scroll under load, and too long for everything else. */
    let answered = false;
    for (let waited = 0; !answered && waited < (shot.opensTab || shot.leaves || shot.scrolls ? 4000 : 1600); waited += 60) {
      await page.waitForTimeout(60);
      answered = page_of(page.url()) !== page_of(BASE) || popped > poppedBefore;
      if (answered || shot.opensTab || shot.leaves) continue;      // a link to another page has answered once it is open, not before
      const now = await page.evaluate(() => ({
        mut: window.__probe.mut, hash: location.hash, y: Math.round(scrollY), before: window.__probe.before
      })).catch(() => null);
      answered = !now || now.mut > 0 || now.hash !== now.before.hash || Math.abs(now.y - now.before.y) > 4;
    }
    if (!shot.reachable) inert.push(where + " › " + shot.label + " (not hit-testable, under " + shot.blocker + ")");
    else if (!answered) inert.push(where + " › " + shot.label + " (no effect)");
    await reset(where);
  }
}
return { reset, sweep };
}
/* The console's own controls, pane by pane, are siem.spec.mjs's. Each click is followed by a pause to
   see its answer, so four windows share the list. */
await Promise.all([0, 1, 2, 3].map(async (part) => {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
  const own = await context.newPage();
  own.on("pageerror", (e) => errors.push(e.message));
  await own.goto(BASE, { waitUntil: "domcontentloaded" });
  await own.waitForTimeout(900);
  await probeOf(own).sweep("home", part, 4);
  await context.close();
}));
const { reset } = probeOf(page);
check("every visible control answers a click", inert.length === 0,
  inert.length ? probed + " probed, dead: " + inert.slice(0, 6).join("; ") : probed + " controls probed");

/* ── the brand link is the one control whose answer is invisible from the top */
await reset("home");
await page.evaluate(() => scrollTo(0, 2400));
await page.waitForTimeout(400);
await page.evaluate(() => scrollBy(0, -120));   // scrolling up brings the nav back
await page.waitForTimeout(500);
await page.click("#nav .brand");
await page.waitForTimeout(900);
check("the brand mark returns you to the top", await page.evaluate(() => scrollY) < 40);

/* The assistant's controls only exist once it is open, so the sweep above
   cannot reach them. They answer to the same rule. */
await reset("home");
/* The sweep clicked the assistant open on its way past; the button hides itself
   behind the panel while it is open, so put it back first. */
await page.evaluate(() => {
  if (document.querySelector("#ai-panel").classList.contains("on")) document.querySelector("#ai-close").click();
});
await page.waitForTimeout(400);
await page.click("#ai-fab");
await page.waitForTimeout(500);
check("the assistant opens from its button", await page.$eval("#ai-panel", (el) => el.classList.contains("on")));
const chips = await page.$$("#ai-chips button");
check("it suggests somewhere to start", chips.length >= 4, chips.length + " suggestions");
const saidBefore = (await page.$$("#ai-log .ai-msg.bot")).length;
await chips[0].click();
/* the first answer is looked up, and the demo's three days are read for it */
await until(() => !document.querySelector("#ai-log .ai-typing"), null, 20000);
check("a suggestion is answered", (await page.$$("#ai-log .ai-msg.bot")).length === saidBefore + 1);
check("the answer carries its source",
  (await page.$$eval("#ai-log .ai-src", (els) => els.length)) >= 1);
const acts = await page.$$("#ai-log [data-act]");
check("the answer offers somewhere to go", acts.length >= 1);
/* An assistant that shrugs at plain English is worse than no assistant. These
   are the questions a visitor actually types — two of them were reported from a
   phone, both answered "I do not have an answer for that one". */
const DECLINED = "do not have an answer";
async function ask(question) {
  await page.fill("#ai-input", question);
  await page.press("#ai-input", "Enter");
  await until(() => !document.querySelector("#ai-log .ai-typing"), null, 12000);
  return page.$eval("#ai-log .ai-msg.bot:last-child", (el) => el.textContent.trim());
}

const MUST_ANSWER = [
  "Take me to the main page",
  "About",
  "help",
  "what can you do",
  "go home",
  "open the workbench",
  "take me to the top",
  "who built this",
  "show me the graph",
  "what is this"
];
const shrugged = [];
for (const question of MUST_ANSWER) {
  const answer = await ask(question);
  if (answer.includes(DECLINED)) shrugged.push(question);
}
check("the assistant answers plain-English requests",
  shrugged.length === 0, shrugged.join(" · ") || MUST_ANSWER.length + " asked");

/* Every question the panel offers must be one it can answer. Suggesting a
   question and then declining it is the worst version of this bug. */
const offered = await page.$$eval("#ai-chips button", (els) => els.map((e) => e.textContent.trim()));
const badChips = [];
for (const question of offered) {
  if ((await ask(question)).includes(DECLINED)) badChips.push(question);
}
check("every suggestion it offers is one it can answer",
  badChips.length === 0, badChips.join(" · ") || offered.length + " suggestions");

/* "Take me to the main page" should take you there, not describe the journey. */
await page.evaluate(() => { location.hash = "#/console/sources"; });
await page.waitForTimeout(600);
const navAnswer = await ask("take me to the main page");
const goHome = await page.$('#ai-log .ai-msg.bot:last-child [data-act="home"]');
check("a navigation request offers the button that performs it",
  goHome !== null && !navAnswer.includes(DECLINED),
  navAnswer.slice(0, 60));
if (goHome) {
  await goHome.click();
  await page.waitForTimeout(700);
  check("and pressing it lands on the site, not the console",
    (await page.evaluate(() => location.hash)) === "#/home",
    await page.evaluate(() => location.hash));
  await page.click("#ai-fab").catch(() => {});
  await page.waitForTimeout(400);
}

await page.click("#ai-close");
await page.waitForTimeout(400);
check("the close button closes it", !(await page.$eval("#ai-panel", (el) => el.classList.contains("on"))));

/* ─────────────────────────────────────────────────── the side scroller */
await reset("home");
await page.evaluate(() => document.querySelector("#reads").scrollIntoView({ block: "center" }));
await page.waitForTimeout(450);
const at = () => page.evaluate(() => document.querySelector("#marquee").scrollLeft);
const runs = await page.$$("#reads .mq-run");
const span = await page.$eval("#reads .mq-run", (el) => el.getBoundingClientRect().width);
const track = await page.$eval("#reads .mq-track", (el) => el.getBoundingClientRect().width);
check("the rail is built from three identical runs", runs.length === 3 && Math.abs(track - span * 3) < 3,
  "a shift of exactly one run has to be invisible");
check("the second and third runs are hidden from assistive tech",
  await page.$$eval("#reads .mq-run", (els) => els.slice(1).every((e) => e.getAttribute("aria-hidden") === "true")));

const before = await at();
await page.waitForTimeout(1400);
const after = await at();
check("the rail advances on its own", after - before > 12, Math.round(after - before) + "px in 1.4s");

await page.hover("#marquee");
await page.waitForTimeout(120);
const held0 = await at();
await page.waitForTimeout(800);
const held1 = await at();
check("the rail stops under the cursor", Math.abs(held1 - held0) < 1);

const rail = await page.$eval("#marquee", (el) => {
  const r = el.getBoundingClientRect();
  return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
});
await page.mouse.move(rail.x, rail.y);
await page.mouse.down();
await page.mouse.move(rail.x - 220, rail.y, { steps: 12 });
await page.mouse.up();
const dragged = await at();
/* Modulo one run: a drag that crosses the seam wraps by exactly one run,
   which is invisible by design. Measured raw, a drag that started near the
   seam read as -1419px for 220 and failed CI for the wrap, not the drag. */
const travelled = (from, to) => (((to - from) % span) + span) % span;
check("the rail can be dragged", Math.abs(travelled(held1, dragged) - 220) < 40,
  Math.round(travelled(held1, dragged)) + "px for a 220px drag");

/* A long drag that sets out just before the seam. Positioned from the drag's
   start, it wrote past the end of the track, the browser clamped it, and the
   rail stopped following the pointer: 565px for a 700px drag. */
await page.evaluate((s) => { document.querySelector("#marquee").scrollLeft = Math.round(s * 2 - 100); }, span);
await page.waitForTimeout(80);
const longFrom = await at();
await page.mouse.move(rail.x + 350, rail.y);
await page.mouse.down();
await page.mouse.move(rail.x - 350, rail.y, { steps: 35 });
await page.mouse.up();
const longTo = await at();
check("a long drag across the seam keeps following the pointer", Math.abs(travelled(longFrom, longTo) - 700) < 40,
  Math.round(travelled(longFrom, longTo)) + "px for a 700px drag");

await page.mouse.move(rail.x, rail.y);
await page.mouse.down();
await page.mouse.move(rail.x + 1400, rail.y, { steps: 20 });
await page.mouse.up();
const back = await at();
check("dragging the other way wraps instead of hitting a wall",
  back > span * 0.4 && back < span * 2.1, Math.round(back) + "px, run span " + Math.round(span));

await page.mouse.move(6, 6);
const left0 = await at();
await page.waitForTimeout(900);
check("the rail resumes when the cursor leaves", (await at()) - left0 > 8);

/* ───────────────────────────────────────────────────────────── theme */
/* The nav tucks away while you scroll down, so come back to the top first. */
await page.evaluate(() => scrollTo(0, 0));
await page.waitForTimeout(500);
/* the sweep pressed the theme button on its way: start from light whatever it left */
if (await page.evaluate(() => document.documentElement.dataset.theme) === "dark") {
  await page.click("#theme-btn");
  await page.waitForTimeout(900);
}
await page.click("#theme-btn");
await page.waitForTimeout(900);
check("the theme button switches to dark", await page.evaluate(() => document.documentElement.dataset.theme) === "dark");
check("the icon flips to its opposite",
  await page.$eval("#theme-icon use", (u) => u.getAttribute("href")) === "#i-sun");
await page.reload({ waitUntil: "domcontentloaded" });
await page.waitForTimeout(900);
check("the choice survives a reload", await page.evaluate(() => document.documentElement.dataset.theme) === "dark");
check("dark mode still draws the page", (await page.$$("#cv a")).length > 60);
await page.click("#theme-btn");
await page.waitForTimeout(900);
check("the theme button switches back to light", await page.evaluate(() => document.documentElement.dataset.theme) === "light");

/* ──────────────────────────────────────────────────────────── routing */
await page.evaluate(() => { location.hash = "#/console"; });
await page.waitForTimeout(700);
check("the console route shows the console", await page.$eval("#page-console", (el) => !el.hidden));
check("the console route hides the landing page", await page.$eval("#page-home", (el) => el.hidden));
check("the console takes the whole window, without the site's nav", await page.evaluate(() => {
  const box = document.querySelector("#console-full").getBoundingClientRect();
  return box.left === 0 && box.width === document.documentElement.clientWidth && getComputedStyle(document.querySelector("#nav")).display === "none";
}));
await page.waitForSelector("#ov-risk .risk li");
check("the console renders its metrics", (await page.$$("#console-body .kpi .val")).length === 4);
check("the console offers the way back to the site", await page.$eval('.side-foot a[href="#/home"]', (el) => el.checkVisibility()));

await page.evaluate(() => {
  [...document.querySelectorAll("#side-nav-full .nav-item")].find((n) => n.dataset.pane === "campaigns")?.click();
});
await page.waitForTimeout(500);
check("a sidebar entry changes the pane",
  (await page.$eval("#console-body h1", (h) => h.textContent)).includes("Campaign graph"));
/* The sidebar used to list Projects, pentests and password audits — features
   this product does not have. Every entry now has to render something. */
const panes = await page.$$eval("#side-nav-full .nav-item", (els) => els.map((e) => e.dataset.pane));
check("the sidebar lists nothing the product does not do",
  !panes.some((p) => ["projects", "external", "internal", "passwords", "active"].includes(p)),
  panes.join(", "));
await page.evaluate(() => {
  [...document.querySelectorAll("#side-nav-full .nav-item")].find((n) => n.dataset.pane === "sources")?.click();
});
await page.waitForTimeout(500);
check("the sources view shows the real weights and authority values",
  (await page.$eval("#console-body", (el) => el.textContent)).includes("0.95") &&
  (await page.$$eval("#console-body .table tbody tr", (r) => r.length)) >= 8);
await page.evaluate(() => {
  [...document.querySelectorAll("#side-nav-full .nav-item")].find((n) => n.dataset.pane === "dashboard")?.click();
});
await page.waitForTimeout(420);

await page.click("#c-collapse");
await page.waitForTimeout(420);
check("the sidebar collapses", await page.$eval("#console-full", (el) => el.classList.contains("compact")));
await page.click("#c-collapse");
await page.waitForTimeout(420);
check("the sidebar comes back", await page.$eval("#console-full", (el) => !el.classList.contains("compact")));

/* The sources table is the one thing wide enough to burst its card: nowrap
   cells made an auto-layout table grow straight through the panel edge. */
for (const width of [1440, 1024, 390]) {
  await page.setViewportSize({ width, height: 900 });
  await page.evaluate(() => {
    location.hash = "#/console/sources";
  });
  await page.waitForTimeout(700);
  const fit = await page.evaluate(() => {
    const wrap = document.querySelector("#console-body .table-wrap");
    if (!wrap) return null;
    const card = wrap.closest(".card");
    return {
      spill: Math.round(wrap.getBoundingClientRect().right - card.getBoundingClientRect().right),
      scrolls: wrap.scrollWidth > wrap.clientWidth,
      page: document.documentElement.scrollWidth - document.documentElement.clientWidth
    };
  });
  check("a wide table stays inside its card at " + width + "px",
    !!fit && fit.spill <= 0 && fit.page === 0,
    fit ? "spill " + fit.spill + "px, page over " + fit.page + "px" : "no table found");
}
await page.setViewportSize({ width: 1440, height: 1000 });

/* Web Interface Guidelines: stateful UI should be deep-linkable, and the
   browser chrome colour should match the page it is sitting above. */
await page.evaluate(() => { location.hash = "#/console/sources"; });
await page.waitForTimeout(800);
check("a console view can be linked to directly",
  (await page.$eval("#console-body h1", (h) => h.textContent)).includes("Intelligence sources"),
  await page.$eval("#console-body h1", (h) => h.textContent.trim()));

/* Reported: the sources were a table you could only read. Every row opens a
   guide for someone meeting the source for the first time. */
{
  const closed = await page.$$eval(".src-detail", (rows) => rows.filter((r) => !r.hidden).length);
  await page.click(".src-row:nth-of-type(3) td[data-label='Weight']");
  await page.waitForTimeout(200);
  const guide = await page.evaluate(() => {
    const btn = document.querySelectorAll(".src-open")[1];
    const detail = document.getElementById(btn.getAttribute("aria-controls"));
    return { expanded: btn.getAttribute("aria-expanded"), shown: !detail.hidden, text: detail.textContent,
      sources: document.querySelectorAll(".src-open").length, guides: document.querySelectorAll(".src-guide").length };
  });
  check("each intelligence source opens a guide that says why it is asked and what it gives",
    closed === 0 && guide.expanded === "true" && guide.shown && /Why IntelPulse asks it/.test(guide.text) &&
      /What it gives back/.test(guide.text) && guide.sources === guide.guides && guide.sources >= 8,
    JSON.stringify({ closed, expanded: guide.expanded, shown: guide.shown, sources: guide.sources }));
  await page.focus(".src-open");
  await page.keyboard.press("Enter");
  check("a source guide opens from the keyboard too",
    await page.$eval(".src-open", (b) => b.getAttribute("aria-expanded") === "true"));
}

await page.evaluate(() => {
  [...document.querySelectorAll("#side-nav-full .nav-item")].find((n) => n.dataset.pane === "campaigns")?.click();
});
await page.waitForTimeout(600);
check("picking a view puts it in the address bar",
  (await page.evaluate(() => location.hash)) === "#/console/campaigns",
  await page.evaluate(() => location.hash));

await page.reload({ waitUntil: "domcontentloaded" });
await page.waitForTimeout(1100);
check("and it survives a reload",
  (await page.$eval("#console-body h1", (h) => h.textContent)).includes("Campaign graph"));

/* Measure what is actually painted under the browser chrome rather than
   trusting the tag: read the topmost non-fixed surface at the top of the
   viewport and take the colour it starts with. */
/* Ten sidebar entries sit between the top of the console and the findings.
   The first Tab should offer a way past them — and taking it must not navigate. */
for (const [where, hash, target] of [
  ["the site", "#/home", "page-home"],
  ["the console", "#/console/indicators", "console-body"]
]) {
  await page.evaluate((h) => { location.hash = h; }, hash);
  /* Reload rather than blur: it is the only way to be sure the tab sequence
     starts at the top of the document and not wherever the last check left it. */
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.waitForTimeout(1100);
  await page.keyboard.press("Tab");
  const first = await page.evaluate(() => document.activeElement.id);
  check("the first tab stop on " + where + " is the skip link", first === "skip", first || "(none)");
  await page.keyboard.press("Enter");
  await page.waitForTimeout(500);
  check("taking it lands in the content, not another page",
    (await page.evaluate(() => document.activeElement.id)) === target &&
    (await page.evaluate(() => location.hash)) === hash,
    (await page.evaluate(() => document.activeElement.id)) + " @ " + (await page.evaluate(() => location.hash)));
}

/* A hash is user input. "#/console/__proto__" is a URL anyone can type, and a
   bare object lookup answers it with Object.prototype, or with a function
   ("constructor", "hasOwnProperty") that is then called. */
for (const junk of ["__proto__", "constructor", "hasOwnProperty", "toString", "nope"]) {
  await page.evaluate((h) => { location.hash = "#/console/" + h; }, junk);
  await page.waitForTimeout(500);
  const heading = await page.$eval("#console-body h1", (h) => h.textContent.trim()).catch(() => "");
  check("#/console/" + junk + " falls back to the dashboard",
    heading.length > 0 && heading !== "undefined", heading || "(nothing rendered)");
}

/* Redrawing on a theme flip must redraw the view that is open — swapping the
   body back to the dashboard leaves the URL and the sidebar lying about it. */
await page.evaluate(() => { location.hash = "#/console/sources"; });
await page.waitForTimeout(600);
await page.click("#c-theme");
await page.waitForTimeout(900);
check("flipping the theme keeps the open view",
  (await page.$eval("#console-body h1", (h) => h.textContent)).includes("Intelligence sources"),
  await page.$eval("#console-body h1", (h) => h.textContent.trim()));
await page.click("#c-theme");
await page.waitForTimeout(900);

/* The theme toggle swaps inside document.startViewTransition() with a 560ms
   reveal. While that runs, the live content sits behind the transition's
   snapshot and elementsFromPoint() returns only <html> — so a fixed wait read
   an empty paint whenever the transition started late, which under load it
   does. Measured: 18 of 20 runs empty on main, arriving from deep in the page.
   The product was right the whole time (the sky's first stop is exactly the
   meta colour in both themes); the test was reading the page mid-animation.
   Wait for the transition to finish instead of guessing how long it takes. */
const themeSettled = () => page.waitForFunction(() => !document.getAnimations().some((a) =>
  String((a.effect && a.effect.pseudoElement) || "").includes("view-transition")), null, { timeout: 4000 });

const chrome = async () => page.evaluate(() => {
  const stack = document.elementsFromPoint(Math.round(innerWidth / 2), 2);
  const el = stack.find((n) => getComputedStyle(n).position !== "fixed" &&
    getComputedStyle(n).background !== "none") || document.body;
  let paint = "";
  for (let n = el; n && !paint; n = n.parentElement) {
    const cs = getComputedStyle(n);
    const stop = cs.backgroundImage.match(/rgba?\([\d.,\s]+\)/);
    if (stop) paint = stop[0];
    else if (cs.backgroundColor && cs.backgroundColor !== "rgba(0, 0, 0, 0)") paint = cs.backgroundColor;
  }
  const rgb = (paint.match(/[\d.]+/g) || []).slice(0, 3).map(Number);
  return {
    meta: document.querySelector('meta[name="theme-color"]').content.trim().toLowerCase(),
    paint: "#" + rgb.map((n) => Math.round(n).toString(16).padStart(2, "0")).join(""),
    where: el.tagName.toLowerCase() + "." + (el.className || "")
  };
});

for (const [where, hash, theme] of [["the site", "#/home", "#theme-btn"], ["the console", "#/console/dashboard", "#c-theme"]]) {
  // Instant: a smooth scroll to the top is an animation too.
  await page.evaluate((h) => { location.hash = h; scrollTo({ top: 0, behavior: "instant" }); }, hash);
  await page.waitForTimeout(700);
  await themeSettled();
  const light = await chrome();
  check("the browser chrome matches " + where, light.meta === light.paint,
    light.meta + " vs " + light.paint + " (" + light.where + ")");
  await page.click(theme);
  await page.waitForTimeout(900);
  await themeSettled();
  const dark = await chrome();
  check("and still matches it in the dark", dark.meta === dark.paint,
    dark.meta + " vs " + dark.paint);
  check("so the chrome changed with the theme", light.meta !== dark.meta,
    light.meta + " \u2192 " + dark.meta);
  await page.click(theme);
  await page.waitForTimeout(900);
}

/* ──────────────────────────────────────────────── footer and anchors
   The footer's "Notify me" form went: it told visitors they were subscribed
   with no backend behind it. What replaced it is checked here in a real
   browser rather than only statically. */
await page.evaluate(() => { location.hash = "#/home"; });
await page.waitForTimeout(500);
const foot = await page.$$eval("footer.foot a", (links) => links.map((a) => ({
  href: a.getAttribute("href"), target: a.target, rel: a.rel, text: a.textContent.trim()
})));
const external = foot.filter((l) => /^https?:/.test(l.href));
check("every footer link that leaves the site opens safely in a new tab",
  external.length > 0 && external.every((l) => l.target === "_blank" && /noopener/.test(l.rel)),
  external.length + " external, " + external.filter((l) => !/noopener/.test(l.rel)).length + " without noopener");
check("the footer has no two links to the same place",
  new Set(foot.map((l) => l.href)).size === foot.length,
  foot.length + " links, " + new Set(foot.map((l) => l.href)).size + " destinations");
await page.click('footer.foot a[data-route="console"]');
await page.waitForTimeout(700);
check("the footer's console link opens the console, not a scroll position",
  (await page.evaluate(() => location.hash)).startsWith("#/console"));
await page.evaluate(() => { location.hash = "#/home"; });
await page.waitForTimeout(500);

await page.evaluate(() => { scrollTo(0, 0); location.hash = "#how"; });
await page.waitForTimeout(1100);
const heading = await page.$eval("#how h2", (el) => el.getBoundingClientRect().top);
const navBottom = await page.$eval("#nav", (el) => el.getBoundingClientRect().bottom);
check("an anchor jump clears the floating nav", heading > navBottom - 4,
  "heading at " + Math.round(heading) + ", nav ends at " + Math.round(navBottom));

/* ───────────────────────────────────────────────────────── responsive */
for (const width of [390, 768, 1280]) {
  await page.setViewportSize({ width, height: 900 });
  await page.evaluate(() => { location.hash = "#/home"; scrollTo(0, 0); });
  await page.waitForTimeout(800);
  const overflow = await page.evaluate(() =>
    document.documentElement.scrollWidth - document.documentElement.clientWidth);
  check("no sideways scroll at " + width + "px", overflow === 0, overflow + "px over");
  const sheets = await page.$$eval("#stage .st-plane, #wk-panel, .vd-card, .rn-code", (all) => all.map((el) => el.getBoundingClientRect()).filter((r) => r.left < -1 || r.right > innerWidth + 1).length);
  check("the hero's sheets and every panel stay on the page at " + width + "px", sheets === 0, sheets + " over the edge");
}
await page.setViewportSize({ width: 1440, height: 1000 });

/* ──────────────────────────────────────────────────── reduced motion */
const still = await browser.newPage({ viewport: { width: 1280, height: 900 }, reducedMotion: "reduce" });
const stillErrors = [];
still.on("pageerror", (e) => stillErrors.push(e.message));
await still.goto(BASE, { waitUntil: "domcontentloaded" });
await still.waitForTimeout(1000);
await still.evaluate(() => document.querySelector("#reads").scrollIntoView({ block: "center" }));
await still.waitForTimeout(400);
const quiet0 = await still.evaluate(() => document.querySelector("#marquee").scrollLeft);
await still.waitForTimeout(1200);
const quiet1 = await still.evaluate(() => document.querySelector("#marquee").scrollLeft);
check("the rail holds still for prefers-reduced-motion", Math.abs(quiet1 - quiet0) < 1);
await still.evaluate(() => scrollTo(0, 0));
await still.waitForTimeout(300);
check("reduced motion still reveals the sections",
  await still.$eval("#reads.rise", (el) => getComputedStyle(el).opacity === "1"));
check("and shows the whole attack at once, with nothing to pause", await still.evaluate(() => document.querySelectorAll("#st-say li").length >= 5 && document.querySelector("#st-play").hidden &&
  document.getAnimations().filter((a) => a.playState === "running").length === 0));
await still.click("#theme-btn");
await still.waitForTimeout(500);
check("the theme button works without the wipe",
  await still.evaluate(() => document.documentElement.dataset.theme) === "dark");
check("reduced motion raises no errors", stillErrors.length === 0, stillErrors[0]);
await still.close();

/* ─────────────────────────────── the demo has no workspace panes */
await page.evaluate(() => { location.hash = "#/console/settings"; });
await page.waitForTimeout(500);
check("the demo opens the overview for a server-only pane's address",
  await page.evaluate(() => !document.querySelector("#nav-workspace") && !document.querySelector("#st-providers") &&
    /Overview/.test(document.querySelector("#console-body h1")?.textContent || "")));

/* ──────────────────────────── the product, privacy and help pages (spec 9.5) */
const docs = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
const docErrors = [];
const offsite = [];
docs.on("pageerror", (e) => docErrors.push(e.message));
docs.on("console", (m) => { if (m.type() === "error") docErrors.push("console: " + m.text()); });
docs.on("request", (r) => { if (!r.url().startsWith(new URL(BASE).origin) && !r.url().startsWith("data:")) offsite.push(r.url()); });
const described = new Set();
for (const [file, label] of [["product.html", "Product"], ["privacy.html", "Privacy"], ["help.html", "Help"],
  ["about.html", "About"], ["terms.html", "Terms"]]) {
  const answer = await docs.goto(BASE + file, { waitUntil: "load" });
  const facts = await docs.evaluate(() => ({
    title: document.title,
    description: document.querySelector('meta[name="description"]')?.content || "",
    h1: document.querySelectorAll("h1").length,
    current: document.querySelector('.doc-nav [aria-current="page"]')?.textContent.trim(),
    console: document.querySelector('.doc-nav a[href="index.html#/console"]') !== null
  }));
  described.add(facts.description);
  check(file + " loads with its own title", answer.ok() && facts.title === label + " · IntelPulse", facts.title);
  check(file + " has one h1, and its nav marks where the reader is", facts.h1 === 1 && facts.current === label,
    facts.h1 + " h1, current " + facts.current);
  check(file + " links back into the console", facts.console);
  for (const width of [320, 768, 1440]) {
    await docs.setViewportSize({ width, height: 900 });
    const over = await docs.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    check(file + " has no sideways scroll at " + width + "px", over === 0, over + "px over");
  }
  await docs.setViewportSize({ width: 1440, height: 1000 });
}
check("each page has a description of its own", described.size === 5, described.size + " descriptions");

await docs.keyboard.press("Tab");
check("the first Tab on a page reaches its skip link",
  await docs.evaluate(() => document.activeElement?.classList.contains("skip") && document.activeElement.getAttribute("href") === "#doc"));

/* the theme a reader picked on the site carries over, before anything paints */
await docs.evaluate(() => localStorage.setItem("ip:theme", JSON.stringify("dark")));
await docs.goto(BASE + "privacy.html", { waitUntil: "domcontentloaded" });
check("a page opens in the theme the site was left in", await docs.evaluate(() => document.documentElement.dataset.theme) === "dark");
const linkInk = await docs.evaluate(() => {
  const a = document.querySelector(".doc-body p a, .doc-body li a");
  return a ? getComputedStyle(a).color : "";
});
check("links in a dark page take the light flame", linkInk === "rgb(255, 143, 107)", linkInk);
await docs.evaluate(() => localStorage.removeItem("ip:theme"));

for (const [hash, file] of [["#/product", "product.html"], ["#/privacy", "privacy.html"], ["#/help", "help.html"],
  ["#/about", "about.html"], ["#/terms", "terms.html"]]) {
  await docs.goto(BASE + hash, { waitUntil: "domcontentloaded" });
  await docs.waitForURL((url) => url.pathname.endsWith("/" + file), { timeout: 5000 }).catch(() => {});
  check(hash + " forwards to " + file, new URL(docs.url()).pathname.endsWith("/" + file), docs.url());
}
await docs.goto(BASE, { waitUntil: "domcontentloaded" });
check("the site's footer links all five pages",
  await docs.evaluate(() => ["product.html", "privacy.html", "help.html", "about.html", "terms.html"]
    .every((h) => document.querySelector('footer a[href="' + h + '"]'))));
check("the pages load nothing from another host", offsite.length === 0, offsite.slice(0, 3).join(" | "));
check("the pages raise no script errors", docErrors.length === 0, docErrors.slice(0, 3).join(" | "));
await docs.close();

/* ────────────────────────────────────────── sign-in, in the demo
   The demo has no server to hold an account. Sign in is offered all the same,
   on the site and in the console, and says so instead of pretending. */
await page.goto(BASE + "#/console/surface", { waitUntil: "domcontentloaded" });
await page.waitForSelector("#c-signin", { timeout: 5000 }).catch(() => {});
check("the console offers Sign in in the demo",
  await page.evaluate(() => document.querySelector("#c-signin")?.getAttribute("href") === "#/signin"));
check("the site's nav offers Sign in",
  await page.evaluate(() => [...document.querySelectorAll("[data-signin-link]")].some((a) => a.getAttribute("href") === "#/signin")));
await page.click("#c-signin");
await page.waitForSelector("#page-account:not([hidden]) #account-title", { timeout: 5000 }).catch(() => {});
const demoSignIn = await page.evaluate(() => ({
  title: document.querySelector("#account-title")?.textContent || "",
  note: document.querySelector(".account-demo")?.textContent || "",
  off: [...document.querySelectorAll("#account-form input")].every((i) => i.matches(":disabled")),
  inputs: document.querySelectorAll("#account-form input").length,
  back: document.querySelector("#account-demo-go")?.getAttribute("href"),
  guide: document.querySelector('.account-actions a[target="_blank"]')?.getAttribute("rel") || ""
}));
check("#/signin in the demo opens the sign-in page", demoSignIn.title === "Sign in to IntelPulse", demoSignIn.title);
check("it says accounts live on your own server", /your own server/.test(demoSignIn.note), demoSignIn.note.slice(0, 60));
check("its form is there, and off", demoSignIn.inputs === 2 && demoSignIn.off, demoSignIn.inputs + " inputs");
check("it leads back into the demo and to the deploy guide",
  demoSignIn.back === "#/console/workbench" && /noopener/.test(demoSignIn.guide), demoSignIn.back + " · " + demoSignIn.guide);
await page.click("#account-demo-go");
/* the hash changes first and the route draws on hashchange, so wait for the drawing */
await page.waitForFunction(() => location.hash === "#/console/workbench" && document.querySelector("#page-account").hidden,
  null, { timeout: 5000 }).catch(() => {});
check("Continue with the demo opens the workbench",
  await page.evaluate(() => location.hash === "#/console/workbench" && document.querySelector("#page-account").hidden));

/* ───────────────────────────────────────────────────────────── errors */
check("the page raises no script errors", errors.length === 0, errors.slice(0, 3).join(" | "));

await browser.close();
console.log("\n" + (failures ? failures + " FAILED" : "all checks passed"));
process.exit(failures ? 1 : 0);
