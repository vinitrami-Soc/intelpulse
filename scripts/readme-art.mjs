/* The README's key art: docs/readme/*.png from docs/readme/art.html, and docs/readme/caught.gif.
 *
 *   PLAYWRIGHT_MODULE=.../playwright/index.mjs node scripts/screenshots.mjs    first: the shots in the slides
 *   PLAYWRIGHT_MODULE=.../playwright/index.mjs node scripts/readme-art.mjs [slides|gif]
 *
 * Each <section class="slide"> of art.html becomes docs/readme/<id>.png at twice the pixels, and the
 * repository's social preview at 1280 x 640. The GIF is the front page's hero: an attack played through
 * the engine, filmed. It needs ffmpeg.
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "./serve.mjs";

const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || "playwright");
const ROOT = join(dirname(fileURLToPath(import.meta.url)), ".."), OUT = join(ROOT, "docs", "readme");
const what = process.argv[2], { base, close } = await serve(ROOT);
const browser = await chromium.launch();

async function render(scale, ids) {
  /* One slide at a time, alone on a page the size of the slide: an element screenshot of a slide among
     others came out clipped at the wrong scale. */
  const page = await browser.newPage({ viewport: { width: 1400, height: 1200 }, deviceScaleFactor: scale });
  await page.goto(base + "docs/readme/art.html", { waitUntil: "load" });
  await page.evaluate(async () => {
    await document.fonts.ready;
    await Promise.all([...document.images].map((img) => img.decode()));
  });
  for (const [id, file] of ids) {
    const size = await page.evaluate((only) => {
      document.body.style.padding = "0";
      document.body.style.display = "block";
      for (const slide of document.querySelectorAll(".slide")) slide.style.display = slide.id === only ? "" : "none";
      const box = document.getElementById(only).getBoundingClientRect();
      return { width: Math.round(box.width), height: Math.round(box.height) };
    }, id);
    await page.setViewportSize(size);
    await page.waitForTimeout(200);
    await page.screenshot({ path: join(OUT, file), omitBackground: true });
    console.log("saved docs/readme/" + file + " (" + size.width + " x " + size.height + ")");
  }
  await page.close();
}

/* The hero, filmed for as long as the attack takes, then held on its end. */
async function film() {
  const frames = mkdtempSync(join(tmpdir(), "ip-film-")), page = await browser.newPage({ viewport: { width: 1200, height: 900 } });
  await page.goto(base + "web/index.html", { waitUntil: "load" });
  await page.addStyleTag({ content: ".nav-shell, .ai-fab, .to-top, #progress { display: none !important; }" });
  /* pressed from inside the page: a real click scrolls to the button first */
  const top = await page.evaluate(() => {
    document.querySelector('[data-scenario="ssh"]').click();
    document.querySelector(".stage-in").scrollIntoView({ block: "start", behavior: "instant" });
    scrollBy({ top: -40, behavior: "instant" });
    return document.querySelector(".stage-in").getBoundingClientRect().top;
  });
  const clip = { x: 20, y: Math.max(0, top - 24), width: 1160, height: 600 }, began = Date.now();
  let n = 0;
  for (; Date.now() - began < 15500; n++) writeFileSync(join(frames, String(n).padStart(4, "0") + ".png"), await page.screenshot({ clip }));
  const rate = (n / ((Date.now() - began) / 1000)).toFixed(2);
  execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-framerate", rate, "-i", join(frames, "%04d.png"), "-vf",
    "fps=8,scale=960:-1:flags=lanczos,tpad=stop_mode=clone:stop_duration=2.5,split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle", join(OUT, "caught.gif")]);
  rmSync(frames, { recursive: true });
  await page.close();
  console.log("saved docs/readme/caught.gif from " + n + " frames at " + rate + " a second");
}

await Promise.all([
  what === "gif" ? null : render(2, ["hero", "how", "work", "soc", "private", "numbers", "more"].map((id) => [id, id + ".png"])).then(() => render(1, [["social", "social-preview.png"]])),
  what === "slides" ? null : film()
]);
await browser.close();
close();
