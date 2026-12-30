const playwright = await import(process.env.PLAYWRIGHT_MODULE || "playwright");
const BASE = process.env.INTELPULSE_URL || "http://127.0.0.1:8123/";
const browser = await playwright.firefox.launch(); let bad = 0, runs = 0;
async function once(n, parallel) {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, reducedMotion: "reduce" }), page = await context.newPage();
  await page.addInitScript(() => {
    window.log = []; const t0 = performance.now(), at = () => Math.round(performance.now() - t0);
    addEventListener("scroll", () => log.push(at() + " y=" + Math.round(scrollY) + " h=" + document.documentElement.scrollHeight), { passive: true });
    addEventListener("focusin", (e) => log.push(at() + " focus " + (e.target.id || e.target.className || e.target.tagName) + " " + e.target.textContent.trim().slice(0, 14)));
    for (const [o, k] of [[window, "scrollTo"], [window, "scrollBy"], [Element.prototype, "scrollIntoView"], [Element.prototype, "scrollTo"]]) { const was = o[k]; o[k] = function (...a) { log.push(at() + " CALL " + k); return was.apply(this, a); }; }
  });
  await page.goto(BASE, { waitUntil: "load" }); await page.waitForSelector(".st-say li"); await page.evaluate(() => document.fonts.ready); await page.waitForTimeout(250);
  await page.evaluate(() => { document.activeElement?.blur(); scrollTo(0, 0); });
  runs++;
  for (let i = 0; i < 45; i++) {
    await page.keyboard.press("Tab");
    await page.evaluate(() => new Promise((ok) => requestAnimationFrame(() => requestAnimationFrame(ok))));
    let out = "";
    for (let w = 0; w < 15; w++) {
      out = await page.evaluate(() => { const r = document.activeElement.getBoundingClientRect(); return r.bottom < 1 || r.top > innerHeight - 1 ? [document.activeElement.textContent.trim().slice(0, 20), Math.round(r.top), Math.round(scrollY)].join(" ") : ""; });
      if (!out) break;
      await page.waitForTimeout(100);
    }
    if (out) { bad++; console.log("BAD run " + n + (parallel ? " of four at once" : " alone") + ", press " + (i + 1) + ": " + out + "\n    " + (await page.evaluate(() => log.slice(-16))).join("\n    ")); break; }
  }
  await context.close();
}
for (let n = 0; n < 12; n++) await once(n, false);
console.log("alone: " + bad + " of " + runs); bad = runs = 0;
for (let n = 0; n < 5; n++) await Promise.all([0, 1, 2, 3].map((k) => once(n * 4 + k, true)));
console.log("four at once: " + bad + " of " + runs);
await browser.close();
