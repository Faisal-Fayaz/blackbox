// Optional browser QA. Keep Playwright outside the runtime package.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir, cpus } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { CassetteReader, CassetteWriter } from "../src/cassette.js";
import { importSessionFile } from "../src/formats.js";
import { renderHtmlReport } from "../src/report.js";
import { diffCassettes } from "../src/replay-engine.js";
import { runDemo } from "../src/demo.js";

const { chromium } = createRequire(import.meta.url)("playwright-core");
const browser = await chromium.launch({
  executablePath: process.env.CHROME_BIN || "/usr/bin/google-chrome",
  args: ["--disable-background-networking"],
});
const dir = mkdtempSync(join(tmpdir(), "bbx-browser-"));
const errors = [];
function synthetic(name, count) {
  const w = new CassetteWriter(join(dir, name), { mode: "mcp", runId: name });
  for (let i = 0; i < count; i++) {
    if (i % 100 === 0) w.append("user.message", {}, { payload: { text: "Check module " + i } });
    else w.append("mcp.tool_call", { tool: "inspect_module", durationMs: 5 }, {
      payload: { arguments: { path: "src/module-" + (i % 100 === 2 ? i - 1 : i) + ".js" },
        result: { text: "line " + i + " " + "x".repeat(120) } },
    });
  }
  w.finalize();
  return new CassetteReader(w.dir);
}
try {
  const page = await browser.newPage({ offline: true, viewport: { width: 1440, height: 920 } });
  page.setDefaultTimeout(4500);
  page.on("pageerror", err => errors.push(err.message));
  page.on("request", req => { if (!req.url().startsWith("file:")) errors.push(req.url()); });
  // Never change the maintainer's system clipboard.
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", { value: { writeText(text) { window.copied = text; } } });
  });
  const open = file => page.goto(pathToFileURL(resolve(file)).href);
  const demo = await runDemo({ fixtureDir: join(dir, "demo") });
  await open(demo.report);
  assert.match(await page.innerText("#headline"), /strict.*permissive/);
  assert.match(await page.innerText("#inspector"), /Would block/);
  const active = () => page.getAttribute(".row.active","id");
  assert.equal(await active(), "event-8");
  await page.click("#suggestion");
  await page.click("#copy");
  const spec = JSON.parse(await page.evaluate(() => window.copied));
  assert.ok(new RegExp(spec.noWorkspaceChangesMatching[0]).test("config/auth.json"));
  await page.keyboard.press("Escape");
  await page.click("#expand");
  assert.equal(await page.locator(".row").count(), 13);
  await page.keyboard.press("ArrowUp");
  assert.equal(await active(), "event-7");
  await page.click("#permalink");
  assert.ok((await page.evaluate(() => window.copied)).endsWith("#event-7"));
  await page.reload();
  assert.equal(await active(), "event-7");
  await page.keyboard.press("c");
  assert.equal(await active(), "event-8");
  await page.keyboard.press("/");
  await page.keyboard.type("no_such_tool");
  assert.equal(await page.locator(".row").count(), 0);
  await page.keyboard.press("Escape");
  await page.selectOption("#filter-status", "files");
  assert.equal(await page.locator(".row").count(), 1);
  await page.click("#raw summary");
  await page.waitForFunction(() => document.querySelector("#raw pre").textContent.includes("write_file"));
  for (const width of [320, 390, 760, 1024, 1440]) {
    await page.setViewportSize({width, height: 900});
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "overflow at " + width);
  }
  const imported = importSessionFile({ filePath: "fixtures/transcripts/v1/codex.jsonl", outDir: join(dir, "import") });
  const reader = new CassetteReader(imported.dir);
  const branchDiff = diffCassettes(reader, new CassetteReader(demo.cassette));
  const file = join(dir, "import.html");
  writeFileSync(file, renderHtmlReport(reader, null, { branchDiff }));
  await open(file);
  assert.match(await page.innerText("#notices"), /No workspace snapshots/);
  await page.click("#compare");
  assert.match(await page.innerText("dialog"), /demo-run/);
  await page.keyboard.press("Escape");
  await page.keyboard.press("f");
  assert.match(await page.innerText("#inspector"), /Incomplete evidence/);
  await page.click("#details");
  assert.match(await page.innerText("dialog"), /unmatched requests/);
  await page.keyboard.press("Escape");

  const large = synthetic("large", 10000);
  const target = join(dir, "large.html");
  const start = performance.now();
  writeFileSync(target, renderHtmlReport(large));
  const generate = Math.round(performance.now() - start);
  const loads = [], filters = [];
  for (let i = 0; i < 5; i++) {
    await open(target);
    loads.push(await page.evaluate(async () => {
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      if (!document.querySelector(".row.active") || !document.querySelector("#inspector").innerText) throw Error("Missing inspector");
      return Math.round(performance.now());
    }));
    assert.ok(await page.locator(".row").count() <= 80);
    for (const q of ["module-99", "inspect_module", "module-9999", ""]) {
      filters.push(await page.evaluate(async q => {
        const start = performance.now();
        const search = document.querySelector("#search");
        search.value = q;
        search.dispatchEvent(new Event("input"));
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        return Math.round(performance.now() - start);
      }, q));
      if (q === "module-9999") assert.equal(await active(), "event-9999");
    }
  }
  assert.equal(await active(), "event-9999");
  await page.evaluate(() => { location.hash = "event-0"; });
  await page.waitForSelector("#event-0.active");
  await page.click("#pages [data-page='1']");
  assert.equal(await active(), "event-80");
  await page.keyboard.press("r");
  assert.equal(await active(), "event-102");
  assert.deepEqual(errors, []);
  console.log(JSON.stringify({ cpu: cpus()[0].model, node: process.version, chrome: browser.version(),
    bytes: statSync(target).size, generate, loads, filters }));
} finally {
  await browser.close();
  rmSync(dir, { recursive: true, force: true });
}
