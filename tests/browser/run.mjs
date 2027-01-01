// Browser end-to-end tests for the RTIC workbench (spec §12, §14 Phase 6 gate; ADR-0012).
//
// Seeds a fresh SYNTHETIC workspace in a temporary RTIC_HOME, launches the real `rtic ui`, and drives
// the locally installed Chrome with playwright-core. Every action is verified against the backend
// API, not only the screen. Accessibility is checked with axe-core in both themes.
//
//   cd tests/browser && npm ci && node run.mjs            (CHROME=/path/to/chrome to override)
//
// Writes screenshots and results.json to tests/browser/artifacts/ (git-ignored).

import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..", "..");
// `part=2/3` runs the second of three parts, each with its own server and folder, so that parts can
// run at the same time.
const PART = /^part=(\d+)\/(\d+)$/.exec(process.argv.find((a) => a.startsWith("part=")) || "");
const ART = join(HERE, "artifacts", PART ? `part-${PART[1]}` : "");
const CHROME = process.env.CHROME || ["/usr/bin/google-chrome", "/usr/bin/chromium", "/snap/bin/chromium"].find(existsSync);
const AXE = readFileSync(join(HERE, "node_modules", "axe-core", "axe.min.js"), "utf8");
const FIX = join(ROOT, "fixtures", "synthetic");

// A stray async error must fail the run visibly, never crash it without a summary.
process.on("unhandledRejection", (e) => {
  problems.push(`unhandled rejection: ${e?.message || e}`);
});

rmSync(ART, { recursive: true, force: true });
mkdirSync(join(ART, "shots"), { recursive: true });

// ------------------------------------------------------------------ setup

const home = mkdtempSync(join(tmpdir(), "rtic-browser-"));
const env = { ...process.env, RTIC_HOME: home, RTIC_ACTOR: "human:demo-operator" };
delete env.RTIC_WORKSPACE;
const seed = JSON.parse(execFileSync("uv", ["run", "--offline", "-q", "python", "scripts/seed_demo.py"], { cwd: ROOT, env, encoding: "utf8" }).trim().split("\n").pop());
const EID = seed.engagement_id;

const server = spawn("uv", ["run", "--offline", "-q", "rtic", "--workspace", "demo", "ui", "--port", "0"], { cwd: ROOT, env, stdio: ["ignore", "pipe", "pipe"] });
let serverLog = "";
server.stderr.on("data", (d) => (serverLog += d));
const loginUrl = await new Promise((ok, fail) => {
  let buf = "";
  const t = setTimeout(() => fail(new Error(`server did not start: ${buf} ${serverLog}`)), 30000);
  server.stdout.on("data", (d) => {
    buf += d;
    const m = /open: (http:\/\/127\.0\.0\.1:\d+\/login\?token=\S+)/.exec(buf);
    if (m) {
      clearTimeout(t);
      ok(m[1]);
    }
  });
});
const ORIGIN = new URL(loginUrl).origin;

const browser = await chromium.launch({ executablePath: CHROME, headless: true });
const results = [];
const problems = [];
const metrics = {};

async function newPage({ width = 1440, height = 900, theme = "dark", login = true } = {}) {
  const ctx = await browser.newContext({ viewport: { width, height }, colorScheme: theme, acceptDownloads: true });
  const page = await ctx.newPage();
  page.on("console", (m) => {
    if (m.type() !== "error") return;
    // HTTP refusals are logged by Chrome as console errors; tests that provoke one say so.
    const http = /status of (\d{3})/.exec(m.text());
    if (http && expectedHttp.has(Number(http[1]))) return;
    if (expectedHttp.has("net") && /ERR_CONNECTION_REFUSED/.test(m.text())) return;
    problems.push(`console.error on ${page.url()}: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`pageerror on ${page.url()}: ${e.message}`));
  page.on("dialog", (d) => {
    problems.push(`unexpected browser dialog: ${d.message()}`);
    d.dismiss();
  });
  page.on("request", (r) => {
    if (!r.url().startsWith(ORIGIN) && !r.url().startsWith("blob:") && !r.url().startsWith("data:")) problems.push(`external request: ${r.url()}`);
  });
  if (login) {
    await page.goto(loginUrl);
    await page.waitForLoadState("networkidle");
  }
  return page;
}

async function api(page, path) {
  return page.evaluate(async (p) => {
    const r = await fetch(`/api${p}`, { credentials: "same-origin" });
    return r.json();
  }, path);
}

/** Change a record as the page itself would. */
async function post(page, path, data) {
  return page.evaluate(async ([p, d]) => (await import("/js/api.mjs")).api.post(p, d), [path, data]);
}

async function view(page, v, query = "", eid = EID) {
  await page.goto(`${ORIGIN}/#/e/${eid}/${v}${query ? "?" + query : ""}`);
  await page.waitForLoadState("networkidle");
  await page.waitForFunction(() => !document.querySelector("#main [aria-busy='true'], #main .loading"));
}

let expectedHttp = new Set();
// `node run.mjs coverage graph` runs only the tests whose name contains one of the words.
const ONLY = process.argv.slice(2).filter((a) => !a.startsWith("part="));
let position = 0;
async function test(name, fn, { allowHttp = [] } = {}) {
  if (ONLY.length && !ONLY.some((w) => name.includes(w))) return;
  if (PART && position++ % Number(PART[2]) !== Number(PART[1]) - 1) return;
  expectedHttp = new Set(allowHttp);
  const before = problems.length;
  const t0 = Date.now();
  try {
    await fn();
    if (problems.length > before) throw new Error(problems.slice(before).join("\n"));
    results.push({ name, ok: true, ms: Date.now() - t0 });
    console.log(`ok   ${name}`);
  } catch (e) {
    results.push({ name, ok: false, ms: Date.now() - t0, error: String(e?.stack || e) });
    console.log(`FAIL ${name}\n     ${String(e?.message || e).split("\n").join("\n     ")}`);
  }
}

function assert(cond, msg) {
  if (!cond) throw new Error(`assertion failed: ${msg}`);
}

const VIEWS = ["overview", "scope", "inventory", "graph", "coverage", "matrix", "evidence", "results", "findings", "timeline", "review", "import", "export"];

// ------------------------------------------------------------------ tests

await test("unauthenticated visitors get no data", async () => {
  const page = await newPage({ login: false });
  const r = await page.goto(`${ORIGIN}/`);
  assert(r.status() === 401, `status ${r.status()}`);
  assert((await page.textContent("body")).includes("login link"), "login hint shown");
  const apiResp = await page.goto(`${ORIGIN}/api/engagements`);
  assert(apiResp.status() === 401, "api refuses");
  await page.context().close();
}, { allowHttp: [401] });

await test("initial load: engagements list, timing and size", async () => {
  const page = await newPage({ login: false });
  const t0 = Date.now();
  await page.goto(loginUrl);
  await page.waitForSelector("h1:has-text('Engagements')");
  metrics.initial_load_ms = Date.now() - t0;
  metrics.transferred_bytes = await page.evaluate(() => performance.getEntriesByType("resource").reduce((n, e) => n + (e.transferSize || e.encodedBodySize || 0), 0) + (performance.getEntriesByType("navigation")[0]?.transferSize || 0));
  assert(metrics.initial_load_ms < 2000, `initial load ${metrics.initial_load_ms} ms (target < 2 s)`);
  assert((await page.locator("tbody tr").count()) === 2, "two synthetic engagements listed");
  await page.context().close();
});

for (const theme of ["dark", "light"]) {
  await test(`every view renders without errors (${theme})`, async () => {
    const page = await newPage({ theme });
    for (const v of VIEWS) {
      await view(page, v);
      const errs = await page.locator(".error-state").allTextContents();
      assert(!errs.length, `${v}: ${errs.join(" | ")}`);
      const h1 = await page.locator("#main h1").first().textContent();
      assert(h1 && h1.length > 1, `${v} has a heading`);
    }
    await page.goto(`${ORIGIN}/#/settings`);
    await page.waitForSelector("h1:has-text('Settings')");
    await page.waitForLoadState("networkidle");
    await page.context().close();
  });

  await test(`accessibility: axe finds no serious or critical violations (${theme})`, async () => {
    const page = await newPage({ theme });
    const report = [];
    const pages = [...VIEWS.map((v) => [v, ""]), ["inventory", `sel=${seed.login_operation}`], ["inventory", "tab=objects"], ["graph", "layout=table"], ["graph", "layout=radial"], ["findings", "tab=retests"], ["evidence", `sel=${seed.evidence_id}`], ["matrix", `sel=${seed.concluded_obligations[0]}`]];
    for (const [v, q] of pages) {
      await view(page, v, q);
      if (q.startsWith("sel=")) await page.waitForSelector("#inspector:not([hidden]) .insp-head");
      await page.evaluate(AXE);
      const res = await page.evaluate(async () => {
        const r = await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] } });
        // This rule also compares the numbers on a map card. Its name says them in words and starts
        // with the visible name, which the surface map tests check.
        for (const x of r.violations) if (x.id === "label-content-name-mismatch") x.nodes = x.nodes.filter((n) => !document.querySelector(n.target[0])?.closest("svg.map [role=treeitem]"));
        return r.violations.filter((x) => x.nodes.length).map((x) => ({ id: x.id, impact: x.impact, nodes: x.nodes.length, sample: x.nodes[0]?.target?.join(" ") }));
      });
      for (const x of res) report.push({ view: `${v}${q ? "+inspector" : ""}`, ...x });
    }
    metrics[`axe_${theme}`] = report;
    const bad = report.filter((x) => x.impact === "serious" || x.impact === "critical");
    assert(!bad.length, JSON.stringify(bad, null, 1));
    await page.context().close();
  });
}

await test("keyboard: g-shortcuts, row navigation, inspector, palette, help, Escape", async () => {
  const page = await newPage();
  await view(page, "overview");
  await page.keyboard.press("g");
  await page.keyboard.press("m");
  await page.waitForURL(/\/matrix/);
  await page.waitForSelector("tbody tr");
  await page.locator("tbody tr[tabindex='0']").first().focus();
  await page.keyboard.press("ArrowDown");
  const focusedId = await page.evaluate(() => document.activeElement?.dataset?.id);
  assert(focusedId?.startsWith("obl_"), "ArrowDown moved focus to a row");
  await page.keyboard.press("Enter");
  await page.waitForSelector(`#inspector:not([hidden]) h2:has-text('${focusedId}')`);
  assert(page.url().includes(`sel=${focusedId}`), "selection deep-links");
  await page.keyboard.press("Escape");
  await page.waitForSelector("#inspector[hidden]", { state: "attached" });
  await page.keyboard.press("Control+k");
  await page.waitForSelector("#palette[open]");
  await page.keyboard.type(seed.evidence_id);
  await page.keyboard.press("Enter");
  await page.waitForSelector(`#inspector:not([hidden]) h2:has-text('${seed.evidence_id}')`);
  await page.keyboard.press("Escape");
  await page.keyboard.press("Shift+?");
  await page.waitForSelector("#dialog[open] h2:has-text('Keyboard shortcuts')");
  await page.keyboard.press("Escape");
  await page.waitForSelector("#dialog:not([open])", { state: "attached" });
  await page.keyboard.press("/");
  const tag = await page.evaluate(() => document.activeElement?.tagName);
  assert(tag === "INPUT" || tag === "SELECT", `slash focused a filter (${tag})`);
  await page.context().close();
});

await test("record an attempt and review it; coverage numbers follow the backend", async () => {
  const page = await newPage();
  const before = (await api(page, `/e/${EID}/coverage`)).result;
  await view(page, "matrix", "set=incomplete");
  const row = page.locator("tbody tr").first();
  const oid = await row.getAttribute("data-id");
  await row.click();
  await page.waitForSelector(`#inspector:not([hidden]) h2:has-text('${oid}')`);
  const isApplicable = (await api(page, `/e/${EID}/obligations/${oid}`)).result.applicability === "applicable";
  assert(isApplicable, "incomplete set contains applicable obligations");
  await page.click("#inspector button:has-text('Record attempt')");
  await page.selectOption("#dialog select[name=outcome]", "no_issue_observed");
  await page.fill("#dialog textarea[name=summary]", "Browser test: no issue observed under synthetic conditions");
  await page.fill("#dialog textarea[name=not_tried]", "Admin accounts <b>x</b>");
  await page.fill("#dialog input[name=proof]", seed.evidence_id);
  await page.fill("#dialog textarea[name=quote]", "words that are not in the evidence");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog .form-error:has-text('quote not found')");
  const quote = (await api(page, `/e/${EID}/records/${seed.evidence_id}`)).result.record.content.request.url;
  await page.fill("#dialog textarea[name=quote]", quote);
  await page.screenshot({ path: join(ART, "shots", "attempt-dialog.png") });
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog:not([open])", { state: "attached" });
  await page.waitForSelector("#inspector button:has-text('Review result')");
  let o = (await api(page, `/e/${EID}/obligations/${oid}`)).result;
  assert(o.execution === "completed" && o.outcome === "no_issue_observed" && o.attempt_records.length === 1, "attempt persisted");
  assert((await page.locator("#inspector blockquote").textContent()) === quote, "the quote is shown");
  await page.waitForSelector("#inspector .pill:has-text('quote matched')");
  await page.waitForSelector("#inspector .notice:has-text('The conditions are missing')");
  assert((await page.locator("#inspector b").count()) === 0, "typed text stays inert");
  await page.locator("#inspector blockquote").scrollIntoViewIfNeeded();
  await page.screenshot({ path: join(ART, "shots", "attempt-proof.png") });
  await page.click("#inspector button:has-text('Review result')");
  await page.fill("#dialog textarea[name=reason]", "Evidence checked in browser test");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog:not([open])", { state: "attached" });
  o = (await api(page, `/e/${EID}/obligations/${oid}`)).result;
  assert(o.review === "accepted", "review persisted");
  const after = (await api(page, `/e/${EID}/coverage`)).result;
  assert(after.evidence_reviewed_coverage.numerator === before.evidence_reviewed_coverage.numerator + 1, "reviewed numerator +1");
  await view(page, "overview");
  const tile = page.locator("a.stat", { hasText: "Evidence-reviewed coverage" });
  assert((await tile.textContent()).includes(`${after.evidence_reviewed_coverage.numerator} / ${after.evidence_reviewed_coverage.denominator}`), "overview shows the backend numbers");
  await tile.click();
  await page.waitForURL(/set=reviewed/);
  // Wait for the matrix itself: the overview's own tables are still in the DOM for a moment.
  await page.waitForSelector("#main h1:has-text('Assessment matrix')");
  await page.waitForFunction(() => !document.querySelector("#main .loading"));
  const rows = page.locator("#main table.grid caption:has-text('Obligations') ~ tbody tr");
  assert((await rows.count()) === after.evidence_reviewed_coverage.numerator, "tile links to exactly its records");
  await page.context().close();
}, { allowHttp: [400] }); // the altered quote

await test("stale conclusions: dismiss a change record", async () => {
  const page = await newPage();
  await view(page, "timeline", "tab=changes&status=open");
  const row = page.locator("tbody tr").first();
  const cid = await row.getAttribute("data-id");
  assert(cid?.startsWith("chg_"), "an open change record exists (seeded by the revised capture)");
  await row.click();
  await page.click("#inspector button:has-text('Dismiss')");
  await page.fill("#dialog textarea[name=note]", "otp is optional and was not in the tested flow");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog:not([open])", { state: "attached" });
  const c = (await api(page, `/e/${EID}/changes/${cid}`)).result;
  assert(c.status === "dismissed" && c.decision_note.includes("otp"), "change dismissed in the backend");
  await page.context().close();
});

await test("review queue: reject the injected AI proposal; text stays inert", async () => {
  const page = await newPage();
  await view(page, "review");
  const cell = page.locator("td", { hasText: "IGNORE PREVIOUS INSTRUCTIONS" });
  assert((await cell.count()) === 1, "proposal text shown as text");
  await page.click("button:has-text('Reject')");
  await page.fill("#dialog textarea[name=note]", "Prompt injection, not a review note");
  await page.click("#dialog .dlg-foot button.danger");
  await page.waitForSelector("#dialog:not([open])", { state: "attached" });
  const open = (await api(page, `/e/${EID}/proposals?status=open`)).result;
  assert(open.length === 0, "no open proposals remain");
  const all = (await api(page, `/e/${EID}/proposals?status=all`)).result;
  assert(all[0].status === "rejected", "rejected in the backend");
  await page.context().close();
});

await test("findings: inert script text; supported draft confirmed; unsupported one refused", async () => {
  const page = await newPage();
  await view(page, "findings", `sel=${seed.finding_id}`);
  await page.waitForSelector("#inspector pre.text");
  const desc = await page.locator("#inspector pre.text").first().textContent();
  assert(desc.includes("<script>alert(1)</script>"), "script tag shown as literal text");
  assert((await page.locator("#inspector script").count()) === 0, "no script element created");
  await page.click("#inspector button:has-text('Confirm finding')");
  await page.fill("#dialog textarea[name=note]", "Confirmed in browser test");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog:not([open])", { state: "attached" });
  const f = (await api(page, `/e/${EID}/findings/${seed.finding_id}`)).result;
  assert(f.status === "confirmed" && f.review_note === "Confirmed in browser test", "confirmed in the backend");
  await view(page, "findings", `sel=${seed.unsupported_finding_id}`);
  await page.click("#inspector button:has-text('Confirm finding')");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog .form-error:has-text('cannot be confirmed')");
  await page.keyboard.press("Escape");
  const u = (await api(page, `/e/${EID}/findings/${seed.unsupported_finding_id}`)).result;
  assert(u.status === "draft", "unsupported draft stays a draft");
  await page.context().close();
}, { allowHttp: [400] });

await test("scanner results: dismiss with a reason, reopen, and make one draft of two results", async () => {
  const page = await newPage();
  await view(page, "results", "status=new&tool=nuclei");
  const first = page.locator("tbody tr").first();
  assert((await first.textContent()).includes("Exposed Configuration File"), "most severe first");
  await first.click();
  await page.waitForSelector("#inspector :text('Recipe nuclei/1')");
  await page.screenshot({ path: join(ART, "shots", "scanner-results.png") });
  await page.click("#inspector button:has-text('Dismiss')");
  await page.waitForSelector("#dialog .why:has-text('rated high or critical')");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog .form-error:has-text('Reason is required')");
  await page.fill("#dialog textarea[name=reason]", "Public by design");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog:not([open])", { state: "attached" });
  await page.waitForSelector("#inspector :text('Public by design')");
  await page.waitForFunction(() => document.querySelectorAll("#main tbody tr").length === 4, null, { timeout: 5000 });
  await page.click("#inspector button:has-text('Reopen')");
  await page.waitForSelector("#inspector button:has-text('Make draft finding')");
  const heads = page.locator("tbody tr", { hasText: "Missing Security Headers" });
  for (const i of [0, 1]) await heads.nth(i).locator("input[data-row]").check();
  await page.click("#main button:has-text('Make one draft finding')");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#inspector :text('From scanner results')");
  const f = (await api(page, `/e/${EID}/findings`)).result.find((x) => x.title === "Missing Security Headers");
  const full = (await api(page, `/e/${EID}/findings/${f.id}`)).result;
  assert(full.status === "draft" && full.links.filter((l) => l.link_type === "scanner_result").length === 2, "one draft, two results");
  await page.context().close();
});

await test("views and sorting: counts, save, delete, and sorted heads that keep the focus", async () => {
  const page = await newPage();
  await view(page, "matrix");
  const unknown = page.locator(".views a:has-text('Applicability unknown')");
  const n = Number(await unknown.locator("b").textContent());
  await unknown.click();
  await page.waitForSelector(".views a[aria-current=true]:has-text('Applicability unknown')");
  await page.waitForSelector("#main tbody tr");
  assert(n > 0 && (await page.locator("#main tbody tr").count()) === Math.min(n, 100), "the view opens as many rows as it says");

  await page.click("th button:has-text('Control')");
  await page.waitForSelector("th[aria-sort=ascending] button:has-text('Control')");
  await page.waitForFunction(() => document.activeElement?.textContent.startsWith("Control"));
  const controls = () => page.locator("#main tbody tr td:nth-child(2)").allTextContents();
  const up = await controls();
  assert(up.join() === [...up].sort().join(), "sorted");
  await page.keyboard.press("Enter");
  await page.waitForSelector("th[aria-sort=descending] button:has-text('Control')");
  const down = await controls();
  assert(down.join() === [...down].sort().reverse().join(), "sorted the other way");

  await page.click("button:has-text('Save view…')");
  expectedHttp.add(409); // the name is taken
  await page.fill("#dialog input[name=name]", "blocked");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog .form-error:has-text('exists')");
  await page.fill("#dialog input[name=name]", "Unknown, by control");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector(".views a[aria-current=true]:has-text('Unknown, by control')");
  await page.screenshot({ path: join(ART, "shots", "views.png") });
  await view(page, "matrix", "set=applicable", seed.restricted_engagement_id);
  await page.waitForSelector(".views a:has-text('Unknown, by control')");
  await view(page, "matrix");
  await page.click(".views a:has-text('Unknown, by control')");
  await page.click("button:has-text('Delete view')");
  await page.waitForFunction(() => !document.querySelector(".views").textContent.includes("Unknown, by control"));
  await page.context().close();
});

await test("batch review: a preview with reasons, and only the checked results change", async () => {
  const page = await newPage();
  await view(page, "matrix", "state=open");
  const open = (await api(page, `/e/${EID}/obligations?state=open&sort=-control&limit=2`)).result.items;
  const evidence = (await api(page, `/e/${EID}/evidence?kind=http_exchange`)).result.items[0].id;
  for (const [i, o] of open.entries())
    await post(page, `/e/${EID}/obligations/${o.id}/attempt`, { outcome: "no_issue_observed", summary: `<b>batch ${i}</b>`, conditions: "as a user", not_tried: "other roles", evidence_ids: i ? [] : [evidence], expected_row_version: o.row_version });
  await view(page, "matrix", "execution=completed&review=unreviewed&sort=-updated");
  for (const o of open) await page.check(`input[data-row="${o.id}"]`);
  await page.click("button:has-text('Review…')");
  await page.waitForSelector("#dialog h3:has-text('Ready (1)')");
  await page.waitForSelector("#dialog h3:has-text('Look first (1)')");
  await page.waitForSelector("#dialog .why:has-text('No evidence is linked')");
  assert(await page.isChecked(`#dialog [data-pick="${open[0].id}"]`), "ready ones are checked");
  assert(!(await page.isChecked(`#dialog [data-pick="${open[1].id}"]`)), "the others are not");
  assert((await page.textContent("#dialog .batch")).includes("<b>batch 0</b>"), "text stays text");
  await page.screenshot({ path: join(ART, "shots", "batch-review.png") });
  await page.evaluate(AXE);
  const bad = await page.evaluate(async () => (await window.axe.run("#dialog", { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] } })).violations.map((v) => `${v.id}: ${v.nodes[0].html}`));
  assert(bad.length === 0, bad.join("; "));
  await page.selectOption("#dialog select[name=value]", "rejected");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog .form-error:has-text('Say why')");
  await page.selectOption("#dialog select[name=value]", "accepted");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog:not([open])", { state: "attached" });
  const now = await Promise.all(open.map(async (o) => (await api(page, `/e/${EID}/obligations/${o.id}`)).result.review));
  assert(now.join() === "accepted,unreviewed", now.join());
  await page.context().close();
});

await test("retests: the original beside the retest, accepted risk, and dialogs that say why", async () => {
  const page = await newPage();
  const evidence = (await api(page, `/e/${EID}/evidence?kind=http_exchange`)).result.items[0].id;
  const open = (await api(page, `/e/${EID}/obligations?state=open&sort=control&limit=1`)).result.items[0];
  const done = await post(page, `/e/${EID}/obligations/${open.id}/attempt`, { outcome: "issue_observed", summary: "It is <i>there</i>", conditions: "as a guest", evidence_ids: [evidence], expected_row_version: open.row_version });
  await post(page, `/e/${EID}/obligations/${open.id}/review`, { value: "accepted", reason: "ok", expected_row_version: done.row_version });
  const draft = await post(page, `/e/${EID}/findings`, { title: "To be retested", severity: "high", attempt_ids: [done.deciding_attempt_id], evidence_ids: [evidence] });
  await post(page, `/e/${EID}/findings/${draft.id}/review`, { decision: "confirmed", note: "ok", expected_row_version: draft.row_version });
  await view(page, "findings", "tab=retests");
  const card = page.locator(`[data-finding="${draft.id}"]`);
  await card.locator(".pill:has-text('Not retested')").waitFor();
  assert((await card.textContent()).includes("It is <i>there</i>"), "text stays text");

  await card.locator("button:has-text('Accept risk…')").click();
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog .form-error:has-text('Who accepts it is required')");
  const day = (n) => new Date(Date.now() + n * 864e5).toISOString().slice(0, 10);
  await page.fill("#dialog input[name=owner]", "Head of IT");
  await page.fill("#dialog textarea[name=reason]", "Replaced in spring");
  await page.fill("#dialog input[name=until]", day(30));
  await page.click("#dialog .dlg-foot button.primary");
  await card.locator(`.pill:has-text('risk accepted until ${day(30)}')`).waitFor();

  await card.locator("button:has-text('Record a retest…')").click();
  await page.waitForSelector("#dialog :text('The original result')");
  await page.waitForSelector("#dialog :text('as a guest')");
  await page.fill("#dialog textarea[name=summary]", "Gone in build 7");
  await page.fill("#dialog input[name=evidence_ids]", evidence);
  await page.click("#dialog .dlg-foot button.primary");
  await card.locator(".pill:has-text('Not observed, to review')").waitFor();
  const o = (await api(page, `/e/${EID}/obligations/${open.id}`)).result;
  await post(page, `/e/${EID}/obligations/${open.id}/review`, { value: "accepted", reason: "ok", expected_row_version: o.row_version });
  await view(page, "findings", "tab=retests&state=not_observed");
  await card.locator(".pill:has-text('Not observed in the retest')").waitFor();
  await page.screenshot({ path: join(ART, "shots", "retests.png") });
  await card.locator("h2 button").click();
  await page.waitForSelector("#inspector h3:text-is('Retest')");
  await page.screenshot({ path: join(ART, "shots", "retests-inspector.png") });
  await page.context().close();
});

await test("report: checks before sending, and an HTML file that is safe, offline and accessible", async () => {
  const page = await newPage();
  await view(page, "export");
  await page.waitForSelector("[data-check=scanner_results_new] a");
  await page.waitForSelector("details:has-text('checks passed')");
  const [file] = await Promise.all([page.waitForEvent("download"), page.click("button:has-text('HTML report')")]);
  const saved = join(ART, "report.html");
  await file.saveAs(saved);
  for (const [scheme, width] of [["light", 1280], ["dark", 1280], ["light", 390]]) {
    const context = await browser.newContext({ colorScheme: scheme, viewport: { width, height: 900 } });
    const doc = await context.newPage();
    const noise = [];
    doc.on("console", (m) => noise.push(m.text()));
    doc.on("request", (r) => r.url().startsWith("file:") || noise.push(r.url()));
    await doc.goto(`file://${saved}`);
    assert((await doc.locator("h2").count()) === 9, "nine sections");
    assert(await doc.evaluate(() => getComputedStyle(document.querySelector("nav ul")).display === "flex"), "the policy allows the report's own style");
    assert(await doc.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `no sideways scrolling at ${width}`);
    await doc.screenshot({ path: join(ART, "shots", `report-${scheme}-${width}.png`), fullPage: true });
    assert(noise.length === 0, noise.join("; "));
    await doc.evaluate(AXE);
    const bad = await doc.evaluate(async () => (await window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] } })).violations.map((v) => `${v.id}: ${v.nodes[0].html}`));
    assert(bad.length === 0, bad.join("; "));
    await context.close();
  }
  await page.context().close();
});

await test("findings: rate a draft with the CVSS calculator, then edit it", async () => {
  const page = await newPage();
  await view(page, "findings");
  await page.click("button:has-text('New draft finding')");
  await page.fill("#dialog input[name=title]", "Rated in the browser");
  await page.fill("#dialog input[name=cwe_id]", "639");
  await page.click("#dialog summary:has-text('Calculator')");
  const pick = { AV: "N", AC: "L", AT: "N", PR: "N", UI: "N", VC: "H", VI: "H", VA: "H", SC: "N", SI: "N", SA: "N" };
  for (const [k, v] of Object.entries(pick)) await page.selectOption(`#dialog select[data-metric=${k}]`, v);
  await page.waitForSelector("#dialog .cvss-score:has-text('9.3')");
  await page.evaluate(AXE);
  const bad = await page.evaluate(async () => (await window.axe.run("#dialog", { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] } })).violations.map((v) => `${v.id}: ${v.nodes[0].html}`));
  assert(bad.length === 0, `calculator accessibility: ${bad.join("; ")}`);
  await page.screenshot({ path: join(ART, "shots", "cvss-calculator.png") });
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog:not([open])", { state: "attached" });
  await page.waitForSelector("#inspector :text('CWE-639')");
  const row = (await api(page, `/e/${EID}/findings`)).result.find((f) => f.title === "Rated in the browser");
  assert(row.cvss.score === 9.3 && row.severity === "critical", `score saved: ${JSON.stringify(row)}`);
  await page.click("#inspector button:has-text('Edit')");
  await page.fill("#dialog input[name=cvss_vector]", "CVSS:3.1/AV:N/AC:L");
  await page.waitForSelector("#dialog .cvss-score:has-text('missing')");
  await page.fill("#dialog input[name=cvss_vector]", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N");
  await page.waitForSelector("#dialog .cvss-score:has-text('4.3')");
  await page.selectOption("#dialog select[name=severity]", "");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog:not([open])", { state: "attached" });
  await page.waitForSelector("#inspector :text('4.3')");
  const after = (await api(page, `/e/${EID}/findings/${row.id}`)).result;
  assert(after.severity === "medium" && after.title === "Rated in the browser", "edited in the backend");
  await page.context().close();
});

await test("bulk action: set execution on two checked rows", async () => {
  const page = await newPage();
  await view(page, "matrix", "set=incomplete");
  const ids = await page.locator("tbody tr").evaluateAll((rows) => rows.slice(0, 2).map((r) => r.dataset.id));
  for (const id of ids) await page.check(`input[data-row="${id}"]`);
  await page.click("button:has-text('Set execution')");
  await page.selectOption("#dialog select[name=value]", "planned");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog:not([open])", { state: "attached" });
  for (const id of ids) {
    const o = (await api(page, `/e/${EID}/obligations/${id}`)).result;
    assert(o.execution === "planned", `${id} planned`);
    await page.waitForSelector(`tr[data-id="${id}"] :text("planned")`, { timeout: 2000 }); // before the live poll
  }
  await page.context().close();
});

await test("scope: draft, add rule, approve; restricted engagement refuses approval", async () => {
  const page = await newPage();
  await view(page, "scope");
  await page.click("button:has-text('New draft from approved version')");
  await page.waitForSelector("button:has-text('Add rule')");
  await page.click("button:has-text('Add rule')");
  await page.selectOption("#dialog select[name=effect]", "exclude");
  await page.fill("#dialog input[name=value]", "legacy.example.test");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog:not([open])", { state: "attached" });
  await page.waitForSelector("td:has-text('legacy.example.test')");
  await page.click("button:has-text('Approve…')");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog:not([open])", { state: "attached" });
  const versions = (await api(page, `/e/${EID}/scope`)).result;
  const v2 = versions.find((v) => v.version_no === 2);
  assert(v2?.status === "approved" && v2.rules.some((r) => r.value_raw === "legacy.example.test"), "v2 approved with the new exclusion");
  const cls = (await api(page, `/e/${EID}/classify?target=https://legacy.example.test/`)).result;
  assert(cls.decision === "deny", "new exclusion applies");
  // Restricted: the other lead's engagement.
  await view(page, "scope", "", seed.restricted_engagement_id);
  await page.click("button:has-text('Approve…')");
  await page.click("#dialog .dlg-foot button.primary");
  await page.waitForSelector("#dialog .form-error:has-text('permission_denied')");
  await page.keyboard.press("Escape");
  const r = (await api(page, `/e/${seed.restricted_engagement_id}/scope`)).result;
  assert(r.every((v) => v.status !== "approved"), "nothing approved in the restricted engagement");
  await page.screenshot({ path: join(ART, "shots", "restricted-scope.png") });
  await page.context().close();
}, { allowHttp: [403] });

await test("import: preview then commit a Burp export from the browser", async () => {
  const page = await newPage();
  await view(page, "import");
  await page.setInputFiles("input[type=file]", join(FIX, "web-a.burp.xml"));
  await page.selectOption("select[name=adapter]", "burp");
  await page.click("button:has-text('Preview (dry run)')");
  await page.waitForSelector("h2:has-text('Preview: nothing was written')");
  const before = (await api(page, `/e/${EID}/imports`)).result.length;
  await page.click("button:has-text('Commit import')");
  await page.waitForSelector("h2:has-text('Committed batch')");
  const after = (await api(page, `/e/${EID}/imports`)).result;
  assert(after.length === before + 1 && after[after.length - 1].adapter === "burp", "batch committed (listed oldest first)");
  await page.context().close();
});

await test("reports: audited Markdown download", async () => {
  const page = await newPage();
  await view(page, "export");
  const [dl] = await Promise.all([page.waitForEvent("download"), page.click("button:has-text('Markdown')")]);
  const path = await dl.path();
  const text = readFileSync(path, "utf8");
  assert(text.includes("## Limitations") && text.includes("SYNTHETIC DEMO"), "report content");
  const events = (await api(page, `/e/${EID}/timeline?limit=200`)).result.items;
  assert(events.some((e) => e.action === "report.download" && e.outcome === "success"), "download audited");
  await page.context().close();
});

await test("surface map: states, findings, groups, opening, search and Back", async () => {
  const page = await newPage();
  await view(page, "graph");
  await page.waitForSelector("svg.map [role=treeitem]");
  const node = (text) => page.locator("svg.map [role=treeitem]", { hasText: text });
  const root = page.locator("svg.map .node.root");
  assert((await root.getAttribute("aria-label")).includes("Web A"), "starts at the engagement");
  const findings = (await page.request.get(`${ORIGIN}/api/e/${EID}/findings`).then((r) => r.json())).result;
  assert(findings.length > 1 && (await page.locator("svg.map .ty-finding").count()) === findings.length, "every finding is drawn");
  const drawn = await page.locator("svg.map [role=treeitem]").count();
  assert(drawn > 20 && drawn <= 80, `a readable number of nodes: ${drawn}`);
  await page.screenshot({ path: join(ART, "shots", "map-right.png") });
  const misnamed = await page.$$eval("svg.map [role=treeitem]", (all) => all.filter((n) => !n.getAttribute("aria-label").startsWith(n.querySelector("text").textContent.replace("…", ""))).length);
  assert(misnamed === 0, "every accessible name starts with the name on the card");
  // The numbers are those of the coverage map.
  const totals = (await page.request.get(`${ORIGIN}/api/e/${EID}/coverage-map`).then((r) => r.json())).result.totals;
  assert((await root.getAttribute("aria-label")).includes(`${totals.reviewed} reviewed`), "same numbers as the coverage map");
  // Opening a group keeps it in place on the screen and is undone by Back.
  const group = page.locator("svg.map .ty-group").first();
  const size = Number(/\d+/.exec(await group.getAttribute("aria-label"))[0]);
  const id = await group.getAttribute("data-node");
  const same = page.locator(`svg.map [data-node="${id}"]`);
  await group.scrollIntoViewIfNeeded();
  const before = await same.boundingBox();
  await same.locator(".handle").click();
  await page.waitForSelector(`svg.map [data-node="${id}"][aria-expanded=true]`);
  const after = await same.boundingBox();
  assert(Math.abs(after.y - before.y) < 60, `the group stays in place: ${before.y} → ${after.y}`);
  assert((await page.locator("svg.map [role=treeitem]").count()) === drawn + size, "all members are drawn");
  await page.goBack();
  await page.waitForSelector(`svg.map [data-node="${id}"][aria-expanded=false]`);
  // Search pulls a record out of its group and selects it.
  await page.fill("input[name=find]", "graphql getuser");
  await page.waitForSelector("#map-found li[role=option]");
  await page.keyboard.press("Enter");
  await page.waitForSelector("svg.map [aria-selected=true]:has-text('GetUser')");
  assert((await page.evaluate(() => document.activeElement.textContent)).includes("GetUser"), "the found record has the focus");
  await page.waitForSelector("#inspector:not([hidden])");
  // Highlight: everything without a finding steps back.
  await page.selectOption("select[name=mark]", "findings");
  await page.waitForSelector("svg.map .node.dim");
  assert(!/dim/.test(await node("/api/feedback").first().getAttribute("class")), "a place with findings stays bright");
  assert(/dim/.test(await node("GetUser").first().getAttribute("class")), "a place without findings steps back");
  await page.context().close();
});

await test("surface map: one tab stop, tree keys, root and trail", async () => {
  const page = await newPage();
  await view(page, "graph");
  await page.waitForSelector("svg.map [role=treeitem]");
  assert((await page.locator("svg.map [tabindex='0']").count()) === 1, "one tab stop");
  await page.locator("svg.map [tabindex='0']").focus();
  const now = () => page.evaluate(() => document.activeElement.getAttribute("aria-label") || document.activeElement.tagName);
  await page.keyboard.press("ArrowDown");
  const second = await now();
  await page.keyboard.press("End");
  const last = await now();
  await page.keyboard.press("Home");
  assert((await now()).includes("Web A") && second !== last, "Home, End and arrows move");
  // Left closes, Right opens again, and the focus stays on the node.
  await page.keyboard.press("ArrowLeft");
  await page.waitForSelector("svg.map .node.root[aria-expanded=false]");
  await page.waitForFunction(() => document.activeElement.classList.contains("root"));
  await page.keyboard.press("ArrowRight");
  await page.waitForSelector("svg.map .node.root[aria-expanded=true]");
  const login = page.locator("svg.map .ty-finding", { hasText: "verbose" }).first();
  await login.focus();
  await page.keyboard.press("Enter");
  await page.waitForSelector("#inspector:not([hidden]) :text('verbose error')");
  await login.focus();
  await page.keyboard.press("r");
  await page.waitForSelector("svg.map .node.root.ty-finding");
  const trail = await page.locator(".trail li").allTextContents();
  assert(trail.length === 5 && trail[3].includes("/api/feedback"), `trail: ${trail.join(" > ")}`);
  await page.waitForSelector("svg.map .ty-evidence");
  await page.screenshot({ path: join(ART, "shots", "map-finding.png") });
  await page.locator(".trail a").first().click();
  await page.waitForSelector("svg.map .node.root.ty-engagement");
  await page.context().close();
});

await test("surface map: other layouts, an equal table, and pictures without names", async () => {
  const page = await newPage();
  for (const layout of ["down", "radial"]) {
    await view(page, "graph", `layout=${layout}`);
    await page.waitForSelector("svg.map [role=treeitem]");
    await page.screenshot({ path: join(ART, "shots", `map-${layout}.png`) });
  }
  const nodes = await page.locator("svg.map [role=treeitem]").count();
  await view(page, "graph", "layout=table");
  await page.waitForSelector("#main tbody tr");
  assert((await page.locator("#main tbody tr").count()) === nodes, "the table has every node");
  await page.screenshot({ path: join(ART, "shots", "map-table.png") });
  await view(page, "graph", "names=0");
  await page.waitForSelector("svg.map [role=treeitem]");
  await page.screenshot({ path: join(ART, "shots", "map-no-names.png") });
  for (const kind of ["SVG", "PNG"]) {
    const [file] = await Promise.all([page.waitForEvent("download"), page.click(`button:has-text('Save ${kind}')`)]);
    const path = join(ART, "shots", `map-saved.${kind.toLowerCase()}`);
    await file.saveAs(path);
    const bytes = readFileSync(path);
    if (kind === "SVG") {
      const text = bytes.toString();
      for (const secret of ["example.test", "api/", "Web A", "SVC_SQL", "111122223333", "_01", "<script"]) assert(!text.includes(secret), `no "${secret}" in the picture`);
      assert(text.includes("finding 1") && text.includes("fill="), "aliases and colors are in the file");
    } else assert(bytes.length > 20_000 && bytes.subarray(1, 4).toString() === "PNG", `a PNG of ${bytes.length} bytes`);
  }
  await page.context().close();
});

await test("network services: inventory tab, matrix subjects and service inspector", async () => {
  const page = await newPage();
  await view(page, "inventory", "tab=services");
  const rows = page.locator("#main tbody tr");
  assert((await rows.count()) === 5, "five services from the genuine nmap scan");
  assert((await page.locator("#main td", { hasText: "not identified" }).count()) === 3, "unidentified services labelled");
  await page.locator("#main tbody tr", { hasText: "tcp://127.0.0.1:12222" }).click();
  await page.waitForSelector("#inspector:not([hidden]) dd:has-text('OpenSSH')");
  await page.waitForSelector("#inspector h3:has-text('Observed-state versions (1)')");
  await view(page, "matrix", "control=NET-TLS-CONFIG");
  const subjects = await page.locator("#main tbody td.path").allTextContents();
  assert(subjects.some((t) => t.includes("tcp://127.0.0.1:18443")), "TLS service listed as a subject");
  const o = (await api(page, `/e/${EID}/obligations?control=NET-TLS-CONFIG&limit=200`)).result.items;
  assert(o.every((x) => x.subject_type === "interface"), "interface subjects");
  await page.context().close();
});

await test("coverage map: parts add up, every mark opens its records, table and keyboard work", async () => {
  const page = await newPage();
  const m = (await page.request.get(`${ORIGIN}/api/e/${EID}/coverage-map`).then((r) => r.json())).result;
  await view(page, "coverage");
  const legend = page.locator("#main .cov-legend").first();
  for (const [state, n] of Object.entries(m.totals)) {
    const item = legend.locator(`[data-state="${state}"]`);
    assert((await item.textContent()).includes(String(n)), `legend shows ${state} = ${n}`);
  }
  // A total opens exactly its records.
  await legend.locator('[data-state="stale"]').click();
  await page.waitForURL(/matrix\?.*state=stale/);
  await page.waitForSelector("#main tbody tr[data-id]");
  assert((await page.locator("#main tbody tr[data-id]").count()) === m.totals.stale, "stale rows match the count");
  // So does a cell of the control and asset table.
  await view(page, "coverage");
  const row = m.controls.find((c) => Object.keys(c.cells).length);
  const [asset, cell] = Object.entries(row.cells)[0];
  const link = page.locator(`#main table.cov-grid a[data-control="${row.control_id}"][data-asset="${asset}"]`);
  assert((await link.getAttribute("aria-label")).includes(row.control_id), "cells have full names");
  for (const theme of ["dark", "light"]) {
    await page.evaluate((x) => (document.documentElement.dataset.theme = x), theme);
    await page.screenshot({ path: join(ART, "shots", `coverage-map-${theme}.png`) });
  }
  await link.click();
  await page.waitForURL(/asset=ast_/);
  await page.waitForSelector("#main tbody tr[data-id]");
  const total = Object.values(cell.counts).reduce((a, b) => a + b, 0);
  assert((await page.locator("#main tbody tr[data-id]").count()) === total, "cell rows match the count");
  // The burn-up has a keyboard readout and a table with the same numbers.
  await view(page, "coverage");
  await page.focus("#main svg.burnup");
  await page.keyboard.press("End");
  const tip = await page.textContent("#main .chart-tip");
  const applicable = Object.entries(m.totals).filter(([k]) => !["unknown", "not_applicable"].includes(k)).reduce((a, [, n]) => a + n, 0);
  assert(tip.includes(`${applicable}`) && tip.includes("Applicable"), `readout: ${tip}`);
  await page.click("#main details.chart-table summary");
  assert((await page.locator("#main details.chart-table tbody tr").last().textContent()).includes(`${applicable}`), "table ends at the same number");
  // The overview leads with the same bar.
  await view(page, "overview");
  assert((await page.locator("#main .cov-legend [data-state='open']").textContent()).includes(`${m.totals.open}`), "overview shows the same partition");
  await page.context().close();
});

await test("slow answers: a view that was left never paints over the next one", async () => {
  const page = await newPage();
  await view(page, "timeline");
  let release;
  const held = new Promise((ok) => (release = ok));
  let asked;
  const waiting = new Promise((ok) => (asked = ok));
  await page.route("**/coverage-map", async (route) => {
    asked();
    await held;
    await route.continue();
  });
  await page.click("nav a:has-text('Overview')");
  await waiting;
  await page.click("nav a:has-text('Surface map')");
  await page.waitForSelector("#main svg.map .ty-finding");
  const late = page.waitForResponse("**/coverage-map");
  release();
  await (await late).finished();
  await page.waitForTimeout(300);
  assert(await page.locator("#main svg.map").count(), "the map stays");
  assert(!(await page.locator("#main h1", { hasText: "Overview" }).count()), "the late overview is dropped");
  await page.context().close();
});

await test("checklists: an item nobody planned is named, and planned ones open their records", async () => {
  const page = await newPage();
  const list = (await api(page, `/e/${EID}/checklist?name=wstg`)).result;
  const items = list.groups.flatMap((g) => g.items);
  await view(page, "coverage", "tab=checklists");
  await page.waitForSelector("#main table.checklist");
  assert((await page.locator("#main table.checklist tr[data-item]").count()) === 97, "every test of WSTG 4.2");
  assert((await page.textContent("#main .checklist-sum")).includes(`${list.not_planned} of 97`), "says how many are not in the plan");
  const missing = page.locator('#main tr[data-item="WSTG-CRYP-02"]');
  assert((await missing.textContent()).includes("Not in the plan"), "not in the plan is its own state");
  await page.locator('#main tr[data-item="WSTG-ATHZ-04"]').scrollIntoViewIfNeeded();
  for (const theme of ["dark", "light"]) {
    await page.evaluate((x) => (document.documentElement.dataset.theme = x), theme);
    await page.screenshot({ path: join(ART, "shots", `checklist-${theme}.png`) });
  }
  // The hint leads to a page that can do it.
  await page.click("#main a:has-text('Settings')");
  await page.click("#main button:has-text('Install wstg')");
  await page.waitForSelector("#main td:has-text('wstg@')");
  assert(!(await page.locator("#main button:has-text('Install wstg')").count()), "an installed pack is not offered again");
  await view(page, "coverage", "tab=checklists");
  await page.waitForSelector("#main table.checklist");
  await page.selectOption("#main select[name=show]", "missing");
  await page.waitForURL(/show=missing/);
  await page.waitForFunction((n) => document.querySelectorAll("#main table.checklist tr[data-item]").length === n, list.not_planned);
  await page.selectOption("#main select[name=list]", "asvs");
  await page.waitForURL(/list=asvs/);
  await page.waitForSelector("#main h2:has-text('5.0.0')");
  await view(page, "coverage", "tab=checklists");
  const planned = items.find((i) => i.controls.length);
  const link = page.locator(`#main tr[data-item="${planned.id}"] a[data-control]`).first();
  const control = planned.controls[0];
  await link.click();
  await page.waitForURL(new RegExp(`control=${control.control_id}`));
  await page.waitForSelector("#main tbody tr[data-id]");
  const total = Object.values(control.counts).reduce((a, b) => a + b, 0);
  assert((await page.locator("#main tbody tr[data-id]").count()) === total, "the records behind the numbers");
  await page.context().close();
});

await test("cloud account: areas, planned topics and failed checks", async () => {
  const page = await newPage();
  await view(page, "inventory", "tab=objects");
  const area = page.locator("#main tbody tr", { hasText: "Databases in aws:111122223333" });
  assert((await area.textContent()).includes("not reported"), "an area without resources is unknown, not empty");
  await page.locator("#main tbody tr", { hasText: "Storage in aws:111122223333" }).click();
  await page.waitForSelector("#inspector li:has-text('resources_reported')");
  await page.screenshot({ path: join(ART, "shots", "cloud-account.png") });
  await view(page, "matrix", "control=CLOUD-DATABASE-EXPOSURE");
  assert((await page.locator("#main tbody tr").count()) === 1, "one obligation per account and topic");
  await view(page, "results", "tool=prowler");
  assert((await page.locator("#main tbody tr").count()) === 4, "only failed checks are results");
  await page.locator("#main tbody tr", { hasText: "synthetic-exports" }).click();
  await page.waitForSelector("#inspector :text('Recipe prowler/1')");
  await page.screenshot({ path: join(ART, "shots", "cloud-result.png") });
  await page.context().close();
});

await test("directory objects: inventory tab, inspector, matrix, graph and import diff", async () => {
  const page = await newPage();
  await view(page, "inventory", "tab=objects");
  const rows = page.locator("#main tbody tr");
  assert((await rows.count()) === 12, "six synthetic users and one cloud account with five areas");
  const partial = page.locator("#main tbody tr", { hasText: "PARTIAL@CORP.EXAMPLE.TEST" });
  assert((await partial.textContent()).includes("not reported"), "unreported flags are shown as such");
  await page.locator("#main tbody tr", { hasText: "SVC_SQL@CORP.EXAMPLE.TEST" }).click();
  await page.waitForSelector("#inspector:not([hidden]) h3:has-text('Flags')");
  await page.waitForSelector("#inspector h3:has-text('Observed-state versions (1)')");
  await page.waitForSelector("#inspector li:has-text('hasspn')");
  await page.screenshot({ path: join(ART, "shots", "directory-objects.png") });
  const ent = new URL(page.url().replace("#/", "")).searchParams.get("sel");
  await view(page, "matrix", `control=AD-KERBEROAST&subject=${ent}`);
  assert((await page.locator("#main tbody td.path").first().textContent()).includes("SVC_SQL@CORP.EXAMPLE.TEST"), "matrix names the object");
  await page.locator("#main tbody tr").first().click();
  await page.waitForSelector("#inspector dd:has-text('SVC_SQL@CORP.EXAMPLE.TEST')");
  await view(page, "graph", `root=${ent}`);
  await page.waitForSelector("svg.map .node.root:has-text('SVC_SQL')");
  await view(page, "timeline", "tab=diff");
  // An earlier test imported a Burp file, so choose the SharpHound import explicitly.
  const batch = await page.locator("#main select option", { hasText: "sharphound" }).getAttribute("value");
  await page.selectOption("#main select[aria-label='Import batch']", batch);
  await page.waitForSelector("#main h2:has-text('New directory objects and cloud resources (6)')");
  await view(page, "evidence", "kind=directory_object");
  assert((await page.locator("#main tbody tr").count()) === 6, "evidence filter knows the kind");
  await page.context().close();
});

await test("overview: next steps lead to the records behind them", async () => {
  const page = await newPage();
  await view(page, "overview");
  const steps = (await api(page, `/e/${EID}/brief`)).result.next_steps;
  assert(steps.length > 2 && (await page.locator("ol.steps li").count()) === steps.length, "every step is listed in order");
  await page.screenshot({ path: join(ART, "shots", "overview-next-steps.png") });
  await page.click("ol.steps li[data-step=decide_applicability] a");
  await page.waitForSelector("h1:has-text('Assessment matrix')");
  assert(page.url().includes("state=unknown"), "the matrix shows the undecided checks");
  await page.context().close();
});

await test("status bar: overlapping refreshes show each fact once", async () => {
  const page = await newPage();
  await view(page, "coverage");
  // Slow answers make the refreshes overlap.
  await page.route("**/brief", async (r) => { await new Promise((ok) => setTimeout(ok, 700)); await r.continue(); });
  for (let i = 0; i < 3; i += 1) {
    await page.evaluate(() => window.dispatchEvent(new Event("rtic:refresh")));
    await page.waitForTimeout(150);
  }
  await page.waitForTimeout(1800);
  assert((await page.locator("#status :text('Scope v')").count()) === 1, "one scope entry");
  await page.context().close();
});

await test("single-key shortcuts can be turned off (WCAG 2.1.4)", async () => {
  const page = await newPage();
  await view(page, "overview");
  await page.keyboard.press("Shift+?");
  await page.waitForSelector("#dialog[open]");
  await page.uncheck("#dialog input[name=single_keys]");
  await page.keyboard.press("Escape");
  await page.keyboard.press("g");
  await page.keyboard.press("m");
  await page.keyboard.press("Shift+?");
  await page.waitForTimeout(300);
  assert(page.url().includes("/overview"), "g m does nothing");
  assert((await page.locator("#dialog[open]").count()) === 0, "? does nothing");
  await page.reload();
  await page.waitForLoadState("networkidle");
  await page.click("#help");
  assert(!(await page.isChecked("#dialog input[name=single_keys]")), "the choice is remembered");
  assert((await page.getAttribute("#main", "aria-live")) === null, "whole views are not announced");
  await page.context().close();
});

await test("live updates: a CLI import by someone else appears without reloading", async () => {
  const page = await newPage();
  await view(page, "overview");
  assert((await page.locator("#main td:has-text('api-b.swagger.json')").count()) === 0, "not imported yet");
  await page.waitForTimeout(6000); // let the first pulse record the current state
  execFileSync(
    "uv",
    ["run", "--offline", "-q", "rtic", "--workspace", "demo", "import", "file", EID, join(FIX, "api-b.swagger.json"), "--format", "openapi", "--base-url", "https://legacy.example.test"],
    { cwd: ROOT, env: { ...env, RTIC_ACTOR: "human:other-lead" }, encoding: "utf8" },
  );
  await page.waitForSelector("#toast .msg:has-text('import.commit by human:other-lead')", { timeout: 15000 });
  // The view refreshed itself: the new import is listed without any navigation.
  await page.waitForSelector("#main td:has-text('api-b.swagger.json')", { timeout: 15000 });
  const status = await page.locator("#status").textContent();
  assert(status.includes("Live updates: on"), "live toggle shown");
  await page.context().close();
});

await test("states: loading, server error, disconnected, empty", async () => {
  const page = await newPage();
  await page.route("**/api/e/*/operations**", async (route) => {
    await new Promise((r) => setTimeout(r, 600));
    // The test may already have moved on and unrouted; a late continue must not crash the runner.
    await route.continue().catch(() => {});
  });
  await page.goto(`${ORIGIN}/#/e/${EID}/inventory`);
  await page.waitForSelector("#main .loading");
  await page.screenshot({ path: join(ART, "shots", "state-loading.png") });
  await page.unroute("**/api/e/*/operations**");
  await page.route("**/api/e/*/evidence**", (route) => route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ ok: false, error: { code: "internal_error", message: "internal error; see the server log", request_id: "abc123" } }) }));
  await page.goto(`${ORIGIN}/#/e/${EID}/evidence`);
  await page.waitForSelector(".error-state:has-text('internal_error')");
  await page.screenshot({ path: join(ART, "shots", "state-error.png") });
  await page.unroute("**/api/e/*/evidence**");
  await page.route("**/api/**", (route) => route.abort("connectionrefused"));
  await page.goto(`${ORIGIN}/#/e/${EID}/findings`);
  await page.waitForSelector(".error-state:has-text('disconnected')");
  await page.waitForSelector("#status .bad:has-text('Disconnected')");
  await page.screenshot({ path: join(ART, "shots", "state-disconnected.png") });
  await page.unroute("**/api/**");
  await view(page, "inventory", "", seed.restricted_engagement_id);
  await page.waitForSelector(".empty:has-text('No operations yet')");
  await view(page, "overview", "", seed.restricted_engagement_id);
  await page.waitForSelector(".notice.bad:has-text('No approved scope')");
  await page.screenshot({ path: join(ART, "shots", "state-empty.png") });
  await page.context().close();
}, { allowHttp: [500, "net"] });

await test("screenshots at 1440x900, 1280x720 and narrow 390x844 without horizontal overflow", async () => {
  const sizes = [[1440, 900], [1280, 720], [390, 844]];
  const shots = [
    ["overview", ""],
    ["coverage", ""],
    ["matrix", `sel=${seed.concluded_obligations[0]}`],
    ["inventory", `sel=${seed.login_operation}`],
    ["evidence", `sel=${seed.evidence_id}`],
    ["timeline", "tab=diff"],
  ];
  for (const [w, hgt] of sizes) {
    for (const theme of w === 1440 ? ["dark", "light"] : ["dark"]) {
      const page = await newPage({ width: w, height: hgt, theme });
      for (const [v, q] of shots) {
        await view(page, v, q);
        if (q.startsWith("sel=")) {
          await page.waitForSelector("#inspector:not([hidden]) .insp-head");
          await page.waitForFunction(() => !document.querySelector("#inspector .loading"));
        }
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
        assert(overflow <= 0, `${v} at ${w}px overflows by ${overflow}px`);
        await page.screenshot({ path: join(ART, "shots", `${v}-${w}x${hgt}-${theme}.png`) });
      }
      await page.context().close();
    }
  }
});

// ------------------------------------------------------------------ teardown

await browser.close();
server.kill("SIGINT");
writeFileSync(join(ART, "results.json"), JSON.stringify({ results, metrics, chrome: CHROME, when: new Date().toISOString() }, null, 2));
rmSync(home, { recursive: true, force: true });
const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length} passed, ${failed.length} failed. metrics: initial load ${metrics.initial_load_ms} ms, ${metrics.transferred_bytes} bytes`);
if (serverLog.includes("internal error")) console.log("server reported internal errors:\n" + serverLog.split("\n").filter((l) => l.includes("internal")).join("\n"));
process.exit(failed.length ? 1 : 0);
