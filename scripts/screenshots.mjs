/* Every picture the documents show, taken from the demo: the console, an attack being caught, a phone.
 *
 *   PLAYWRIGHT_MODULE=.../playwright/index.mjs node scripts/screenshots.mjs [name...]
 *
 * It serves web/ on 127.0.0.1 for the length of the run and saves to docs/screenshots/, at twice the
 * pixels. The demo runs the product's own engine on a made-up company (RFC 5737 addresses, RFC 2606
 * names), so a picture is what the console shows and nothing in it is anybody's.
 */
import { mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "./serve.mjs";

const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || "playwright");
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(ROOT, "docs", "screenshots");
mkdirSync(OUT, { recursive: true });
const only = process.argv.slice(2), { base, close } = await serve(join(ROOT, "web"));
const browser = await chromium.launch();

const alertOf = (page, rule) => page.evaluate(async (r) => (await window.IntelPulseData.request("/api/alerts?limit=1&rule=" + r)).alerts[0].id, rule);
const caught = async (page) => {
  await page.click("#c-launch");
  await page.click('[data-launch="ransomware"]');
  await page.waitForSelector("#attack.done", { timeout: 40000 });
};
/* name: [where in the console, theme, width, height, what has to be there, what to do first] */
const SHOTS = {
  overview: ["dashboard", "light", 1440, 900, "#ov-risk .risk li"],
  "overview-dark": ["dashboard", "dark", 1440, 900, "#ov-risk .risk li"],
  caught: ["dashboard", "light", 1440, 900, "#ov-risk .risk li", caught],
  alert: ["alerts", "light", 1440, 900, ".dt-head", async (page) => { const id = await alertOf(page, "auth_bruteforce_success"); await page.evaluate((n) => { location.hash = "#/console/alerts/" + n; }, id); await page.waitForSelector(".steps"); }],
  search: ["search?h=72&q=" + encodeURIComponent("outcome:failure category:authentication | stats count, dc(user) by src"), "light", 1440, 900, ".table.stats"],
  coverage: ["detections/coverage", "light", 1440, 900, ".cov"],
  entity: ["entities/host/web-01", "dark", 1440, 900, ".en-score"],
  case: ["cases", "light", 1440, 900, ".acts", async (page) => { await page.click('.al a:has-text("LSASS")'); await page.waitForSelector(".note"); }],
  workbench: ["workbench", "dark", 1440, 900, '.wb-starter[data-scenario="firewall"]', async (page) => {
    await page.click('.wb-starter[data-scenario="firewall"]');
    await page.waitForSelector("#wb-results:not([hidden]) .wb-ioc");
    await page.waitForTimeout(900);
    await page.evaluate(() => scrollTo({ top: document.querySelector("#wb-results").getBoundingClientRect().top + scrollY - 76, behavior: "instant" }));
  }],
  "phone-overview": ["dashboard", "dark", 390, 844, "#ov-risk .risk li"],
  "phone-alert": ["alerts", "light", 390, 844, ".al", async (page) => { const id = await alertOf(page, "auth_bruteforce_success"); await page.evaluate((n) => { location.hash = "#/console/alerts/" + n; }, id); await page.waitForSelector(".steps"); }],
  "phone-case": ["cases", "dark", 390, 844, ".al", async (page) => { await page.click('.al a:has-text("LSASS")'); await page.waitForSelector(".note"); }]
};

await Promise.all(Object.entries(SHOTS).filter(([name]) => !only.length || only.includes(name)).map(async ([name, [where, theme, width, height, ready, first]]) => {
  const phone = width < 500, context = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: 2, isMobile: phone, hasTouch: phone, reducedMotion: "reduce" });
  const page = await context.newPage();
  await page.addInitScript((t) => localStorage.setItem("ip:theme", JSON.stringify(t)), theme);
  await page.goto(base + "#/console/" + where, { waitUntil: "load" });
  await page.waitForSelector(ready, { timeout: 40000 });
  if (first) await first(page);
  await page.waitForTimeout(500);
  await page.screenshot({ path: join(OUT, name + ".png") });
  console.log("saved docs/screenshots/" + name + ".png");
  await context.close();
}));
await browser.close();
close();
