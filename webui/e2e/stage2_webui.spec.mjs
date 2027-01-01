// Run with node webui/e2e/stage2_webui.spec.mjs against an isolated seeded
// server. Supply COOKIE_A (or AUTH_COOKIE) and COOKIE_B with TRACELOOM_
// prefixes, or a signer that reads a draft on stdin, writes signed JSON to
// stdout and selects the fixture identity via TRACELOOM_TEST_PRINCIPAL=A|B.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "playwright";
import { AxeBuilder } from "@axe-core/playwright";

const env = process.env;
assert.ok(env.TRACELOOM_TEST_URL, "Set TRACELOOM_TEST_URL to the seeded test server");
const url = new URL(env.TRACELOOM_TEST_URL);
assert.ok(["http:", "https:"].includes(url.protocol) && !url.username && !url.password);
const { origin } = url;
const screenshots = env.SCREENSHOT_DIR || await mkdtemp(join(tmpdir(), "traceloom-ui-"));
await mkdir(screenshots, { recursive: true, mode: 0o700 });

const themes = ["dark", "light", "high-contrast"];
const viewports = { desktop: [1440, 900], tablet: [768, 1024], mobile: [390, 844], reflow: [320, 568] };
const tags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const errors = { page: 0, console: 0, server: 0, csp: 0 };
let phase = "launch";
let audits = 0;

async function monitor(page) {
  page.on("pageerror", () => errors.page++);
  page.on("console", message => {
    if (message.type() === "error") errors.console++;
  });
  page.on("response", response => {
    if (response.status() >= 500) errors.server++;
  });
  await page.exposeFunction("recordPolicyViolation", () => errors.csp++);
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", () => window.recordPolicyViolation());
  });
}

function assertClean() {
  assert.deepEqual(errors, { page: 0, console: 0, server: 0, csp: 0 });
}

// APIRequestContext shares the browser's cookie jar. No response substitution,
// route interception or storage snapshots are used.
async function api(context, path, data) {
  const response = await context.request.fetch(path, {
    method: data === undefined ? "GET" : "POST", data,
    headers: { Origin: origin }, maxRedirects: 0
  });
  try {
    assert.equal(response.status(), 200, `Fixture request failed (HTTP ${response.status()})`);
    return await response.json();
  } finally {
    await response.dispose();
  }
}

async function authenticate(context, principal) {
  phase = "fixture authentication " + principal;
  await context.clearCookies();
  const cookie = principal === "A" ? env.TRACELOOM_COOKIE_A || env.TRACELOOM_AUTH_COOKIE : env.TRACELOOM_COOKIE_B;
  const methods = await api(context, "/v1/auth/methods");
  if (cookie) {
    const pair = cookie.split(";", 1)[0].trim();
    const secure = url.protocol === "https:";
    // Accept either a complete Set-Cookie pair or the raw fixture value.
    const match = /^([\w.-]+)=(.+)$/.exec(pair);
    const digest = createHash("sha256").update(methods.service_id).digest("hex").slice(0, 12);
    const name = match?.[1] || methods.cookie_name || (secure ? "__Host-slsso_" : "slsso_") + digest;
    const value = match?.[2] || pair;
    await context.addCookies([{ name, value, url: origin + "/", httpOnly: true, secure, sameSite: "Lax" }]);
  } else {
    assert.ok(env.TRACELOOM_SIGN_CHALLENGE_CMD,
      `Provide TRACELOOM_COOKIE_${principal} or TRACELOOM_SIGN_CHALLENGE_CMD for the two-principal gate`);
    const draft = await api(context, "/auth/challenge", { audience: methods.service_id });
    const result = spawnSync(env.TRACELOOM_SIGN_CHALLENGE_CMD, {
      shell: true, encoding: "utf8", input: JSON.stringify(draft) + "\n",
      env: { ...env, TRACELOOM_TEST_PRINCIPAL: principal }, timeout: 15000, maxBuffer: 65536
    });
    assert.ok(!result.error && result.status === 0, "Fixture signer failed");
    await api(context, "/auth/verify", { challenge: result.stdout.trim(), set_cookie: true });
  }
  return api(context, "/auth/me");
}

const overviewPath = "/v1/ui/overview";
const card = ".project-card";
const table = ".table-wrap[tabindex='0'][role='region'][aria-label]";
const trace = ".trace-card[tabindex='0'][role='region'][aria-label]";
const finished = '#fleet-content[aria-busy="false"]';
const format = n => n.toLocaleString("en-US");

async function overview(page, action, filter = "") {
  const [response] = await Promise.all([
    page.waitForResponse(res => res.url() === origin + overviewPath + filter && res.request().method() === "GET"),
    action()
  ]);
  assert.equal(response.status(), 200);
  assert.ok(await response.headerValue("x-traceloom-session"), "Missing session binding");
  const fleet = await response.json();
  await page.locator(finished).waitFor({ state: "attached" });
  const totals = fleet.fleet_totals;
  assert.deepEqual(await page.locator("#kpi-strip .kpi-value").allTextContents(), [
    format(totals.authorized_products), format(totals.attention_count),
    format(totals.regressed_issues) + " / " + format(totals.open_issues), format(totals.events_24h)
  ]);
  return fleet;
}

async function assertCards(page, rows) {
  assert.deepEqual(await page.locator(".card-id").allTextContents(), rows.map(row => row.product_id));
  assert.ok(await page.locator(card).evaluateAll(cards => cards.every(node => {
    const bars = node.querySelectorAll(".spark-svg rect");
    return bars.length === 24 && [...bars].every(bar => Number(bar.getAttribute("height")) > 0);
  })));
}

async function hygiene(page) {
  assert.equal(await page.locator("form, [style]").count(), 0);
  assert.ok(await page.evaluate(() => {
    const key = "traceloom_ui_theme_v1";
    return Object.keys(localStorage).every(k => k === key) &&
      [null, "dark", "light", "high-contrast"].includes(localStorage.getItem(key));
  }));
  assertClean();
}

async function setTheme(page, theme) {
  const toggle = page.locator(`[data-theme-set="${theme}"]`);
  await toggle.click();
  assert.equal(await toggle.getAttribute("aria-pressed"), "true");
  assert.equal(await page.locator(".theme-btn[aria-pressed=true]").count(), 1);
  assert.equal(await page.locator("html").getAttribute("data-theme"), theme);
  assert.equal(await page.evaluate(() => localStorage.getItem("traceloom_ui_theme_v1")), theme);
}

async function audit(page, view) {
  for (const [size, [width, height]] of Object.entries(viewports)) {
    await page.setViewportSize({ width, height });
    for (const theme of themes) {
      phase = `${view} ${size} ${theme}`;
      await setTheme(page, theme);
      await page.evaluate(async () => {
        window.scrollTo(0, 0);
        await document.fonts.ready;
        await Promise.allSettled(document.getAnimations().map(animation => animation.finished));
      });
      await hygiene(page);
      const layout = await page.evaluate(() => {
        const target = innerWidth <= 768 ? 44 : 36;
        const tooSmall = [...document.querySelectorAll("button, a, input, select, summary, textarea")]
          .filter(node => {
            const { width, height } = node.getBoundingClientRect();
            return width && height && (width < target || height < target);
          }).map(node => node.id || node.className || node.tagName);
        const columns = selector => {
          const grid = document.querySelector(selector);
          return grid ? getComputedStyle(grid).gridTemplateColumns.split(" ").length : 0;
        };
        return {
          width: Math.max(document.documentElement.scrollWidth, document.body.scrollWidth),
          tooSmall, cards: columns(".project-grid"), kpis: columns("#kpi-strip")
        };
      });
      assert.ok(layout.width <= width, `Document width ${layout.width} exceeds ${width}`);
      assert.deepEqual(layout.tooSmall, []);
      if (view === "overview") {
        assert.equal(layout.cards, width <= 680 ? 1 : width <= 1080 ? 2 : 3);
        assert.equal(layout.kpis, width <= 1080 ? 2 : 4);
      }
      await page.screenshot({ path: join(screenshots, phase.replaceAll(" ", "-") + ".png"),
        fullPage: true, caret: "initial" });
      const result = await new AxeBuilder({ page }).withTags(tags).analyze();
      assert.deepEqual(result.violations.map(({ id, nodes }) => [id, nodes.length]), []);
      await hygiene(page);
      audits++;
    }
  }
  await page.setViewportSize({ width: 1440, height: 900 });
}

async function controls(page, rows) {
  phase = "severity, search, sort and environment";
  const filters = {
    regressed: row => row.regressed_count > 0,
    attention: row => row.regressed_count > 0 || row.open_count > 0,
    quiet: row => !row.open_count && !row.regressed_count &&
      (row.last_event_at || row.events_24h || row.total_issues),
    all: () => true
  };
  for (const [key, matches] of Object.entries(filters)) {
    const pill = page.locator(`[data-filter-severity="${key}"]`);
    await pill.click();
    assert.equal(await pill.getAttribute("aria-pressed"), "true");
    await assertCards(page, rows.filter(matches));
  }
  const search = page.locator("#search-input");
  const top = rows.find(row => row.top_issue);
  for (const term of [top.product_id, top.display_name, top.top_issue.error_type, top.top_issue.service, "[.*", ""]) {
    const literal = term.toLowerCase().trim();
    await search.fill(literal);
    await assertCards(page, rows.filter(row =>
      [row.product_id, row.display_name, row.top_issue?.error_type, row.top_issue?.service]
        .some(value => value?.toLowerCase().includes(literal))));
  }
  const sort = page.locator("#sort-select");
  const byName = (a, b) => a.display_name.localeCompare(b.display_name, "en") ||
    a.product_id.localeCompare(b.product_id, "en");
  await sort.selectOption("name");
  await assertCards(page, [...rows].sort(byName));
  await sort.selectOption("volume");
  await assertCards(page, [...rows].sort((a, b) => b.events_24h - a.events_24h || byName(a, b)));
  await sort.selectOption("urgency");
  await assertCards(page, rows);
  const select = value => page.locator("#env-select").selectOption(value);
  for (const value of ["prod", "staging", "local", "all"]) {
    const snapshot = await overview(page, () => select(value), value === "all" ? "" : "?env=" + value);
    assert.equal(snapshot.env, value === "all" ? null : value);
    await assertCards(page, snapshot.products);
  }
}

async function tableNavigation(page) {
  phase = "compact table navigation and history";
  await page.locator("[data-density-set=table]").click();
  const wrap = page.locator(table);
  await wrap.focus();
  assert.ok(await wrap.evaluate(node => node === document.activeElement));
  assert.equal(await wrap.locator("tbody tr").count(), 18);
  await hygiene(page);
  const first = wrap.locator("tbody tr").first();
  const id = await first.locator(".cell-product-id").textContent();
  await first.locator("td").first().click();
  await page.waitForURL(origin + "/ui?product=" + encodeURIComponent(id));
  await waitForExplorer(page);
  await overview(page, () => page.goBack());
  await page.locator(table).waitFor();
  await page.goForward();
  await waitForExplorer(page);
  await overview(page, () => page.locator("#projects").click());
  await page.locator("[data-density-set=cards]").click();
  assert.equal(await page.locator(card).count(), 18);
}

async function waitForExplorer(page) {
  await page.locator('#workspace:not([hidden]) #list[aria-busy="false"]').waitFor({ state: "attached" });
  await page.locator('#detail[aria-busy="false"], #detail:not([aria-busy]) .state-panel').first().waitFor();
  assert.equal(await page.locator("#explorer [role=alert]").count(), 0);
  await hygiene(page);
}

async function tracedIssue(context, rows) {
  phase = "locate seeded issue with retained spans";
  for (const row of rows.filter(row => row.top_issue)) {
    const path = "/v1/products/" + encodeURIComponent(row.product_id) + "/query";
    const read = async dsl => (await api(context, path, { dsl })).data;
    const { spans } = await read("stats()");
    if (!spans) continue;
    const issues = await read("issues() take 50");
    for (const issue of issues) {
      if (!["regressed", "open"].includes(issue.state)) continue;
      const events = await read(`events(issue_id=${JSON.stringify(issue.issue_id)}) take 1`);
      const event = events[0]?.payload;
      if (!event?.trace_id) continue;
      const traceRows = await read(`trace(trace_id=${JSON.stringify(event.trace_id)})`);
      if (traceRows.length) return { row, issue, event, traceRows };
    }
  }
  assert.fail("Seed an active issue with a correlated trace on its latest event");
}

async function explorer(page, rows, fixture) {
  phase = "issue preview deep link";
  const top = rows.find(row => row.top_issue);
  await page.locator("a.issue-preview").first().click();
  await waitForExplorer(page);
  const params = new URL(page.url()).searchParams;
  assert.equal(params.get("product"), top.product_id);
  assert.equal(params.get("issue"), top.top_issue.issue_id);
  assert.equal(await page.locator("#detail .issue-id").textContent(), top.top_issue.issue_id);
  await overview(page, () => page.getByRole("link", { name: "← All Projects" }).click());

  phase = "inspect and switch product";
  const { row, issue, event, traceRows } = fixture;
  const other = rows.findIndex(candidate => candidate.product_id !== row.product_id);
  await page.locator(".card-cta").nth(other).click();
  await waitForExplorer(page);
  const switcher = page.locator("#product-switcher");
  assert.equal(await switcher.inputValue(), rows[other].product_id);
  await switcher.selectOption(row.product_id);
  await waitForExplorer(page);
  assert.equal(await switcher.inputValue(), row.product_id);
  assert.equal(await page.locator("#explorer-product-title").textContent(), row.display_name);
  assert.equal(new URL(page.url()).searchParams.get("product"), row.product_id);

  phase = "detail, waterfall, and versioned CLI command";
  const buttons = page.locator("#list .issue-row-btn");
  if (await page.locator("#detail .issue-id").textContent() !== issue.issue_id) {
    const path = "/v1/products/" + encodeURIComponent(row.product_id) + "/query";
    const { data } = await api(page.context(), path, { dsl: "issues() take 50" });
    await buttons.nth(data.findIndex(item => item.issue_id === issue.issue_id)).click();
    await waitForExplorer(page);
  }
  assert.equal(await page.locator("#detail .issue-id").textContent(), issue.issue_id);
  const waterfall = page.locator(trace);
  await waterfall.focus();
  assert.ok(await waterfall.evaluate(node => node === document.activeElement));
  assert.deepEqual(await waterfall.locator(".trace-tick").allTextContents(), ["0%", "33%", "67%", "100%"]);
  const bars = waterfall.locator(".trace-svg rect");
  assert.equal(await bars.count(), traceRows.length);
  assert.ok(await bars.evaluateAll(nodes => nodes.every(node =>
    ["x", "y", "width", "height", "rx"].every(key =>
      node.hasAttribute(key) && Number.isFinite(Number(node.getAttribute(key)))) &&
    Number(node.getAttribute("width")) >= 4)));
  assert.equal(await page.locator(".stack-frame").count(), event.frames?.length ?? 0);
  assert.equal(await page.locator(".breadcrumbs li").count(), event.breadcrumbs?.length ?? 0);
  assert.equal(await page.locator(".problem").count(), event.problem ? 1 : 0);
  const expected = `traceloom m --product ${row.product_id} 'triage(issue_id="${issue.issue_id}", expected_version=${issue.issue_version})'`;
  const hint = page.locator("#detail .cli-hint-box .snippet").first();
  assert.equal(await hint.locator("code").textContent(), expected);
  await hint.getByRole("button", { name: "Copy triage command" }).click();
  await hint.getByText("Copied", { exact: true }).waitFor();
  assert.ok(await page.evaluate(command => navigator.clipboard.readText().then(value => value === command), expected));
  await hygiene(page);
}

async function switchPrincipal(page, first, rows) {
  const context = page.context();
  const second = await authenticate(context, "B");
  phase = "principal switch on refresh";
  assert.ok(first.sub !== second.sub && first.session_id !== second.session_id, "Use distinct test principals");
  const expected = await api(context, overviewPath);
  const permitted = new Set(expected.products.map(row => row.product_id));
  const exclusive = rows.filter(row => !permitted.has(row.product_id));
  assert.ok(exclusive.length > 0, "Principal A must have at least one exclusive project");
  assert.equal(await page.locator("#identity").textContent(), `${first.name} · ${first.role}`);
  // Keep the original document alive. A reload would mask a stale client cache.
  await page.locator("#search-input").fill(exclusive[0].product_id);
  await Promise.all([
    page.waitForResponse(response => response.url() === origin + "/auth/me" && response.status() === 200),
    page.locator("#fleet-refresh").click()
  ]);
  await page.locator(finished).waitFor({ state: "attached" });
  assert.equal(await page.locator("#identity").textContent(), `${second.name} · ${second.role}`);
  assert.equal(await page.locator("#search-input").inputValue(), "");
  await assertCards(page, expected.products);
  assert.equal(await page.locator("#product-switcher option, #list li, #detail > *, #draft > *").count(), 0);
  assert.ok(await page.evaluate(ids => {
    const nodes = document.querySelectorAll(".card-id, .cell-product-id, option, a[href]");
    return [...nodes].every(node => !ids.includes(node.textContent) && !ids.includes(node.value) &&
      (!node.href || !ids.includes(new URL(node.href, location.href).searchParams.get("product"))));
  }, exclusive.map(row => row.product_id)));
  if (permitted.size) {
    await page.locator("[data-density-set=table]").click();
    const rendered = await page.locator(".cell-product-id").allTextContents();
    assert.deepEqual(rendered, [...permitted]);
  } else {
    assert.match(await page.locator("#fleet-content").textContent(), /CAP_ISSUES_READ/);
  }
  await hygiene(page);
}

async function suite(context) {
  const first = await authenticate(context, "A");
  const page = await context.newPage();
  page.setDefaultTimeout(15000);
  await monitor(page);
  phase = "authenticated landing";
  const initial = await overview(page, () => page.goto("/"));
  const rows = initial.products;
  assert.equal(initial.total_authorized, 18);
  assert.equal(rows.length, 18);
  assert.ok(rows.some(row => row.regressed_count > 0));
  assert.ok(rows.some(row => !row.regressed_count && row.open_count > 0));
  assert.ok(rows.some(row => !row.regressed_count && !row.open_count));
  await assertCards(page, rows);
  await hygiene(page);
  assert.equal(await page.locator("html").getAttribute("data-theme"), "dark");
  await controls(page, rows);
  await tableNavigation(page);
  await audit(page, "overview");
  phase = "persist high contrast across reload";
  await overview(page, () => page.reload());
  assert.equal(await page.locator("html").getAttribute("data-theme"), "high-contrast");
  assert.equal(await page.locator("[data-theme-set=high-contrast]").getAttribute("aria-pressed"), "true");
  await explorer(page, rows, await tracedIssue(context, rows));
  assert.equal(await page.locator("html").getAttribute("data-theme"), "high-contrast");
  await audit(page, "explorer");
  await overview(page, () => page.locator(".brand-link").click());
  await switchPrincipal(page, first, rows);
  assert.equal(audits, 24);
  assertClean();
}

let browser;
let context;
try {
  browser = await chromium.launch({ executablePath: env.CHROMIUM_EXECUTABLE_PATH || undefined });
  context = await browser.newContext({
    baseURL: origin, viewport: { width: 1440, height: 900 },
    permissions: ["clipboard-read", "clipboard-write"], reducedMotion: "reduce"
  });
  await suite(context);
} catch (error) {
  // Keep cookies, signer output, response bodies and telemetry out of CI logs.
  console.error("Failed during", phase, errors);
  if (error instanceof assert.AssertionError) {
    console.error(error.generatedMessage ? `Assertion failed (${error.operator})` : error.message);
    if (phase.startsWith("overview ") || phase.startsWith("explorer ")) {
      console.error("Audit details", error.actual);
    }
  } else {
    console.error(error.name);
  }
  process.exitCode = 1;
} finally {
  try {
    await context?.close();
  } finally {
    await browser?.close();
  }
}
if (!process.exitCode) {
  assertClean();
  console.log(`Passed ${audits} accessibility audits and principal isolation. Screenshots in ${screenshots}`);
}
