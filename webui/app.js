const byId = id => document.getElementById(id);
const product = byId("product-switcher");
const list = byId("list");
const detail = byId("detail");
const content = byId("fleet-content");
const banner = byId("fleet-banner");
const kpis = byId("kpi-strip");
const themes = ["dark", "light", "high-contrast"];
const themeKey = "traceloom_ui_theme_v1";
const issueIdPattern = /^[a-zA-Z0-9._-]{1,64}$/;
const format = value => BigInt(value).toLocaleString("en-US");

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function button(label, onClick, className = "btn-ghost") {
  const node = element("button", label, className);
  node.type = "button";
  node.addEventListener("click", onClick);
  return node;
}

function press(attribute, value) {
  for (const node of document.querySelectorAll(`[${attribute}]`)) {
    node.setAttribute("aria-pressed", String(node.getAttribute(attribute) === value));
  }
}

function applyTheme(theme, save) {
  if (!themes.includes(theme)) return;
  document.documentElement.dataset.theme = theme;
  press("data-theme-set", theme);
  if (save) {
    try {
      localStorage.setItem(themeKey, theme);
    } catch { /* Keep the in-memory preference when storage is restricted. */ }
  }
}

try {
  applyTheme(localStorage.getItem(themeKey), false);
} catch { /* The shell defaults to dark. */ }
for (const node of document.querySelectorAll("[data-theme-set]")) {
  node.addEventListener("click", () => applyTheme(node.dataset.themeSet, true));
}

// A navigation supersedes the previous view and its detail query. Authentication
// changes supersede every job, including a response already reading its body.
const controllers = new Map();
let authGeneration = 0;
let activeSessionId = null;
let serviceId;
let fleet;
let severity = "all";
let density = "cards";

async function run(slot, work, onError) {
  controllers.get(slot)?.abort();
  const controller = new AbortController();
  controllers.set(slot, controller);
  const { signal } = controller;
  const gen = authGeneration;
  try {
    await work(signal, gen);
  } catch (error) {
    if (gen !== authGeneration || signal.aborted) return;
    onError(error);
  } finally {
    if (controllers.get(slot) === controller) controllers.delete(slot);
  }
}

async function request(path, body, signal, gen) {
  signal.throwIfAborted();
  const options = {
    signal, credentials: "same-origin", mode: "same-origin", redirect: "error",
    // Send Origin on same-origin POSTs even under the page's no-referrer policy.
    referrerPolicy: "same-origin"
  };
  if (body !== undefined) {
    options.method = "POST";
    options.headers = { "Content-Type": "application/json" };
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  if (gen !== authGeneration || signal.aborted) return;
  const status = response.status;
  const session = response.headers.get("x-traceloom-session");
  if (activeSessionId !== null && session !== null && session !== activeSessionId) {
    invalidateSession();
    checkSession();
    return;
  }
  if (status === 401) {
    let message = "";
    if (activeSessionId !== null) message = "Your session has expired. Sign in again.";
    if (path === "/auth/verify") message = "Verification failed. Request a new challenge.";
    invalidateSession();
    showLogin(message, path === "/v1/auth/methods");
    return;
  }
  if (!response.ok) {
    const error = new Error(`Request failed (${status}).`);
    error.status = status;
    if (response.headers.get("content-type")?.includes("json")) {
      const problem = await response.json().catch(() => null);
      if (gen !== authGeneration || signal.aborted) return;
      error.message = problem?.detail || problem?.title || error.message;
    }
    throw error;
  }
  if (status === 204) return;
  const text = await response.text();
  if (gen !== authGeneration || signal.aborted || !text) return;
  // Retain decimal u64 versions, counts and nanoseconds on current engines.
  return JSON.parse(text, (key, value, context) =>
    typeof value === "number" && !Number.isSafeInteger(value) && context?.source
      ? context.source : value);
}

function clearChallenge() {
  byId("draft").replaceChildren();
  byId("signed").value = "";
  byId("verify").hidden = true;
  byId("challenge").textContent = "Request challenge";
  byId("auth-error").textContent = "";
}

function resetFilters() {
  byId("search").value = byId("env").value = byId("state").value = "";
  byId("state").disabled = byId("regressions").checked = false;
}

function clearResults() {
  controllers.get("stats")?.abort();
  controllers.get("selection")?.abort();
  list.replaceChildren();
  list.removeAttribute("aria-busy");
  detail.replaceChildren();
  detail.removeAttribute("aria-busy");
  byId("count").textContent = byId("stats").textContent = "";
}

function clearFleet() {
  fleet = null;
  kpis.replaceChildren();
  content.replaceChildren();
  banner.replaceChildren();
  content.removeAttribute("aria-busy");
  for (const count of document.querySelectorAll(".pill-btn .tabular")) count.remove();
}

function clearView() {
  controllers.get("view")?.abort();
  clearResults();
  clearFleet();
  product.replaceChildren();
  byId("workspace").hidden = true;
  byId("explorer-product-title").textContent = "Product Issue Explorer";
  byId("explorer-product-meta").textContent = "";
  byId("explorer-notice").replaceChildren();
  byId("fleet-refresh").disabled = byId("env-select").disabled = false;
}

function invalidateSession(resetRoute = true) {
  authGeneration++;
  for (const controller of controllers.values()) controller.abort();
  controllers.clear();
  if (resetRoute && activeSessionId !== null) history.replaceState(null, "", "/ui");
  activeSessionId = null;
  serviceId = undefined;
  clearView();
  resetFilters();
  clearChallenge();
  severity = "all";
  density = "cards";
  press("data-filter-severity", severity);
  press("data-density-set", density);
  byId("sort-select").value = "urgency";
  byId("env-select").value = "all";
  byId("search-input").value = "";
  for (const id of ["identity", "methods", "notice", "login-hint"]) byId(id).textContent = "";
  for (const id of ["identity", "logout", "crumbs", "login", "overview", "explorer"]) {
    byId(id).hidden = true;
  }
  document.title = "TraceLoom";
}

function authBusy(busy) {
  byId("challenge").disabled = byId("sign-in").disabled = busy;
}

function showLogin(message = "", deferMethods = false) {
  document.title = "TraceLoom — Sign in";
  byId("notice").textContent = "";
  byId("login").hidden = false;
  byId("auth-error").textContent = message;
  byId("login-hint").textContent = `traceloom auth login --url ${location.origin} --name <identity>`;
  authBusy(true);
  const retry = () => byId("methods").replaceChildren(button("Retry loading sign-in methods", () => showLogin()));
  if (deferMethods) return retry();
  byId("methods").textContent = "Loading sign-in methods…";
  run("methods", async (signal, gen) => {
    const methods = await request("/v1/auth/methods", undefined, signal, gen);
    if (gen !== authGeneration || signal.aborted) return;
    serviceId = methods.service_id;
    byId("methods").textContent = [methods.provider, methods.network, serviceId].filter(Boolean).join(" · ");
    authBusy(false);
  }, retry);
}

function checkSession() {
  byId("notice").textContent = "Checking your session…";
  run("auth", async (signal, gen) => {
    const caller = await request("/auth/me", undefined, signal, gen);
    if (gen !== authGeneration || signal.aborted) return;
    if (typeof caller.session_id !== "string" || !caller.session_id) {
      throw new Error("Missing session information.");
    }
    activeSessionId = caller.session_id;
    clearChallenge();
    byId("login").hidden = true;
    byId("identity").textContent = `${caller.name} · ${caller.role}`;
    byId("identity").hidden = byId("logout").hidden = byId("crumbs").hidden = false;
    byId("notice").textContent = "";
    route();
  }, error => showLogin(error.message));
}

function authError(error) {
  byId("auth-error").textContent = error.message;
  authBusy(false);
}

byId("challenge").addEventListener("click", () => {
  authBusy(true);
  clearChallenge();
  run("auth", async (signal, gen) => {
    const draft = await request("/auth/challenge", { audience: serviceId }, signal, gen);
    if (gen !== authGeneration || signal.aborted) return;
    byId("draft").replaceChildren(snippet(JSON.stringify(draft, null, 2), "challenge", signal, gen));
    byId("verify").hidden = false;
    byId("challenge").textContent = "New challenge";
    byId("signed").focus();
    authBusy(false);
  }, authError);
});

byId("sign-in").addEventListener("click", () => {
  const challenge = byId("signed").value.trim();
  try {
    if (!challenge.startsWith("{") || !JSON.parse(challenge).payload) throw new Error();
  } catch {
    byId("auth-error").textContent = "Paste the signed SealLink challenge object.";
    return;
  }
  authBusy(true);
  run("auth", async (signal, gen) => {
    await request("/auth/verify", { challenge, set_cookie: true }, signal, gen);
    if (gen !== authGeneration || signal.aborted) return;
    clearChallenge();
    checkSession();
  }, authError);
});

byId("logout").addEventListener("click", () => {
  invalidateSession();
  byId("login").hidden = false;
  byId("notice").textContent = "Signing out…";
  authBusy(true);
  run("auth", async (signal, gen) => {
    await request("/auth/logout", {}, signal, gen);
    if (gen !== authGeneration || signal.aborted) return;
    showLogin();
  }, () => showLogin("Sign out could not be confirmed. Your session may still be active."));
});

function snippet(text, label, signal, gen) {
  const box = element("div", null, "snippet");
  const feedback = element("span", "", "copy-feedback");
  feedback.setAttribute("role", "status");
  const copy = button("Copy", async () => {
    let result;
    try {
      await navigator.clipboard.writeText(text);
      result = "Copied";
    } catch {
      result = "Select the text to copy it.";
    }
    if (gen !== authGeneration || signal.aborted || !box.isConnected) return;
    feedback.textContent = result;
  });
  copy.setAttribute("aria-label", "Copy " + label);
  box.append(element("code", text, "cli-code"), copy, feedback);
  return box;
}

function productPath(id, issue) {
  const params = new URLSearchParams({ product: id });
  if (issue != null) params.set("issue", issue);
  return "/ui?" + params;
}

function navigate(path) {
  if (!activeSessionId) return;
  history.pushState(null, "", path);
  route();
  byId("main").focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

document.querySelector(".skip-link").addEventListener("click", event => {
  event.preventDefault();
  byId("main").focus();
});
document.addEventListener("click", event => {
  if (event.defaultPrevented || event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  const link = event.target.closest('a[href^="/ui"]');
  if (!link) return;
  event.preventDefault();
  navigate(link.getAttribute("href"));
});
window.addEventListener("popstate", route);
// Never restore a previous principal's DOM from the browser's back/forward cache.
window.addEventListener("pagehide", event => {
  if (event.persisted) invalidateSession(false);
});
window.addEventListener("pageshow", event => {
  if (event.persisted) checkSession();
});
product.addEventListener("change", () => navigate(productPath(product.value)));

function route() {
  if (!activeSessionId) return;
  const params = new URLSearchParams(location.search);
  const id = params.get("product");
  clearView();
  resetFilters();
  byId("overview").hidden = id !== null;
  byId("explorer").hidden = product.hidden = byId("product-separator").hidden = id === null;
  if (id === null) {
    byId("projects").setAttribute("aria-current", "page");
    document.title = "TraceLoom — Fleet Projects Overview";
    loadOverview();
  } else {
    byId("projects").removeAttribute("aria-current");
    document.title = "TraceLoom — Product Issue Explorer";
    loadProducts(id, params.get("issue"));
  }
}

function panel(title, description, retry) {
  const box = element("div", null, "state-panel");
  box.append(element("h2", title, "state-title"), element("p", description, "state-copy"));
  if (retry) {
    box.classList.add("state-panel--error");
    box.setAttribute("role", "alert");
    box.append(button("Retry", retry, "btn-primary"));
  }
  return box;
}

function skeleton(message) {
  const box = element("div");
  const grid = element("div", null, "project-grid");
  grid.setAttribute("aria-hidden", "true");
  for (let i = 0; i < 6; i++) {
    const card = element("div", null, "project-card");
    for (const part of ["line-lg", "line-sm", "box-kpi", "box-spark", "box-issue"]) {
      card.append(element("div", null, "skeleton-block skel-" + part));
    }
    grid.append(card);
  }
  box.append(element("div", message, "skeleton-status-bar"), grid);
  return box;
}

function loadOverview() {
  clearFleet();
  const env = byId("env-select").value;
  const path = "/v1/ui/overview" + (env === "all" ? "" : "?env=" + encodeURIComponent(env));
  const loading = busy => {
    content.setAttribute("aria-busy", String(busy));
    byId("fleet-refresh").disabled = byId("env-select").disabled = busy;
  };
  loading(true);
  byId("triage-bar").hidden = false;
  content.append(skeleton("Loading authorized products…"));
  run("view", async (signal, gen) => {
    const snapshot = await request(path, undefined, signal, gen);
    if (gen !== authGeneration || signal.aborted) return;
    fleet = snapshot;
    renderSummary(snapshot);
    renderFleet();
    loading(false);
  }, error => {
    clearFleet();
    loading(false);
    banner.append(panel("Could not load projects", error.message, loadOverview));
  });
}

function renderSummary({ fleet_totals: totals, products, total_authorized, truncated }) {
  const { authorized_products, attention_count, regressed_issues, open_issues, events_24h } = totals;
  if (truncated) {
    banner.append(element("p", `Showing top 256 of ${total_authorized} authorized products`, "fleet-banner"));
  }
  if (authorized_products > 0 && attention_count === 0) {
    const quiet = element("div", null, "fleet-banner fleet-banner--quiet");
    quiet.append(element("h2", "All quiet · No open issues or regressions", "banner-title"), badge("quiet"));
    banner.append(quiet);
  }
  function tile(label, value, caption) {
    const box = element("div", null, "kpi-tile");
    const number = element("p", value, "kpi-value tabular");
    box.append(element("p", label, "kpi-label"), number, element("p", caption, "kpi-sub"));
    kpis.append(box);
    return number;
  }
  tile("Authorized Products", format(authorized_products), "Projects you can read");
  const attention = tile("Needing Attention", format(attention_count), "With open or regressed issues");
  if (regressed_issues > 0) attention.parentElement.classList.add("kpi-tile--regressed");
  attention.classList.add(regressed_issues > 0 ? "kpi-value--regressed"
    : attention_count > 0 ? "kpi-value--open" : "kpi-value--neutral");
  tile("Regressed & Open", null, "Issues across all projects").append(
    element("span", format(regressed_issues), regressed_issues > 0 ? "kpi-value--regressed" : "kpi-value--neutral"),
    element("span", " / ", "kpi-value--neutral"),
    element("span", format(open_issues), open_issues > 0 ? "kpi-value--open" : "kpi-value--neutral"));
  tile("24h Events", format(events_24h), "Trailing 24 hours");
  byId("triage-bar").hidden = authorized_products === 0;
  // Pill counts describe the filterable subset, even when fleet totals are larger.
  for (const pill of document.querySelectorAll("[data-filter-severity]")) {
    const count = products.filter(row => matches(row, pill.dataset.filterSeverity)).length;
    pill.append(element("span", count, "tabular"));
  }
}

function statusOf(row) {
  if (row.regressed_count > 0) return "regressed";
  if (row.open_count > 0) return "open";
  return row.last_event_at || row.events_24h > 0 || row.total_issues > 0 ? "quiet" : "idle";
}

function matches(row, filter) {
  if (filter === "all") return true;
  if (filter === "attention") return row.regressed_count > 0 || row.open_count > 0;
  return statusOf(row) === filter;
}

function renderFleet() {
  if (!fleet) return;
  if (!fleet.fleet_totals.authorized_products) {
    content.replaceChildren(panel("No authorized projects",
      "Ask a project administrator for issues.read (CAP_ISSUES_READ) access to an active project."));
    return;
  }
  const search = byId("search-input").value.trim().toLowerCase();
  const rows = fleet.products.filter(row => matches(row, severity) &&
    [row.display_name, row.product_id, row.top_issue?.error_type, row.top_issue?.service]
      .some(field => field?.toLowerCase().includes(search)));
  // Filtering preserves the server's urgency order (including subsecond ties).
  const sort = byId("sort-select").value;
  const byName = (a, b) => a.display_name.localeCompare(b.display_name, "en") ||
    a.product_id.localeCompare(b.product_id, "en");
  if (sort === "name") rows.sort(byName);
  if (sort === "volume") rows.sort((a, b) => b.events_24h - a.events_24h || byName(a, b));
  if (!rows.length) {
    const empty = panel("No matching projects", "Try a different project, error or severity.");
    empty.append(button("Clear filters", () => {
      byId("search-input").value = "";
      severity = "all";
      press("data-filter-severity", severity);
      renderFleet();
      byId("search-input").focus();
    }));
    content.replaceChildren(empty);
  } else if (density === "table") {
    content.replaceChildren(compactTable(rows));
  } else {
    const grid = element("div", null, "project-grid");
    for (const row of rows) grid.append(projectCard(row));
    content.replaceChildren(grid);
  }
}

for (const pill of document.querySelectorAll("[data-filter-severity]")) {
  pill.addEventListener("click", () => {
    severity = pill.dataset.filterSeverity;
    press("data-filter-severity", severity);
    renderFleet();
  });
}
for (const toggle of document.querySelectorAll("[data-density-set]")) {
  toggle.addEventListener("click", () => {
    density = toggle.dataset.densitySet;
    press("data-density-set", density);
    renderFleet();
  });
}
byId("fleet-refresh").addEventListener("click", loadOverview);
byId("env-select").addEventListener("change", loadOverview);
byId("sort-select").addEventListener("change", renderFleet);
byId("search-input").addEventListener("input", renderFleet);

function badge(state) {
  const labels = {
    regressed: "Regressed", open: "Open", quiet: "Quiet", idle: "No data",
    resolved: "Resolved", triaged: "Triaged", muted: "Muted"
  };
  const kind = Object.hasOwn(labels, state) ? state : "idle";
  const pill = element("span", null, "status-pill status-pill--" + kind);
  pill.append(element("span", null, "status-dot"), element("span", labels[kind]));
  return pill;
}

function region(className, label) {
  const wrap = element("div", null, className);
  wrap.tabIndex = 0;
  wrap.setAttribute("role", "region");
  wrap.setAttribute("aria-label", label);
  return wrap;
}

function svgNode(tag, className, geometry, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  node.setAttribute("class", className);
  for (const [name, value] of Object.entries(geometry)) {
    if (!Number.isFinite(value)) throw new Error("Invalid chart coordinates.");
    node.setAttribute(name, String(value));
  }
  if (text != null) node.textContent = text;
  return node;
}

function chart(className, width, height, label) {
  const svg = svgNode("svg", className, {});
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", label);
  return svg;
}

function sparkline(row, compact = false) {
  const buckets = row.hourly_24h;
  const peak = Math.max(...buckets);
  const status = statusOf(row);
  const svg = chart(compact ? "spark-svg spark-svg--compact" : "spark-svg", 240, 36,
    `Hourly events over 24 hours, peak ${format(peak)} per hour`);
  svg.setAttribute("preserveAspectRatio", "none");
  buckets.forEach((count, index) => {
    const height = count > 0 ? Math.max(3, Math.round(34 * count / peak)) : 2;
    let color = "spark-bar";
    if (!count) color += "--muted";
    else if (status === "regressed" && count >= peak * 0.62) color += "--regressed";
    else if (status === "open" && count >= peak * 0.7) color += "--peak";
    svg.append(svgNode("rect", color, { x: index * 10, y: 36 - height, width: 8, height, rx: 1 }));
  });
  return svg;
}

function lastSeen(timestamp) {
  if (!timestamp) return "No events";
  const seconds = Math.max(0, Number(BigInt(fleet.generated_at_ns) / 1000000000n) - Date.parse(timestamp) / 1000);
  if (seconds < 60) return "Just now";
  if (seconds < 3600) return Math.floor(seconds / 60) + "m ago";
  if (seconds < 86400) return Math.floor(seconds / 3600) + "h ago";
  return Math.floor(seconds / 86400) + "d ago";
}

function projectLink(row, label, className, issue) {
  const link = element("a", label, className);
  link.href = productPath(row.product_id, issue);
  return link;
}

function preview(row, compact = false) {
  const issue = row.top_issue;
  if (!issue) {
    return element("div", statusOf(row) === "idle" ? "Awaiting telemetry" : "No active issues",
      compact ? "cell-muted" : "issue-preview issue-preview--quiet");
  }
  const link = projectLink(row, null, compact ? "cell-issue-link" : "issue-preview", issue.issue_id);
  link.append(element("span", issue.error_type, "issue-type"),
    element("span", `${issue.service} · ${issue.env}`, "issue-service"));
  return link;
}

function projectCard(row) {
  const status = statusOf(row);
  const card = element("article", null, "project-card project-card--" + status);
  const head = element("div", null, "card-head");
  const title = element("div", null, "card-title-wrap");
  title.append(element("h2", row.display_name, "card-title"), element("span", row.product_id, "card-id"));
  head.append(title, badge(status));

  const band = element("div", null, "card-kpis");
  for (const [label, value, hue] of [
    ["Regressed", row.regressed_count, "regressed"], ["Open", row.open_count, "open"], ["24h Events", row.events_24h, ""]
  ]) {
    const metric = element("div");
    const tone = value === 0 ? "zero" : hue;
    metric.append(element("span", label, "metric-label"),
      element("span", format(value), "metric-val tabular" + (tone ? " metric-val--" + tone : "")));
    band.append(metric);
  }
  const spark = element("div", null, "spark-wrap");
  const meta = element("div", null, "spark-meta");
  meta.append(element("span", "24h volume"), element("span", `Peak ${format(Math.max(...row.hourly_24h))}/h`, "tabular"));
  spark.append(meta, sparkline(row));

  const foot = element("div", null, "card-foot");
  const release = element("span", null, "foot-meta tabular");
  release.append(element("span", row.latest_release_sha || "—"), element("span", "· " + lastSeen(row.last_event_at)));
  const inspect = projectLink(row, "Inspect →", "card-cta");
  inspect.append(element("span", " " + row.display_name, "sr-only"));
  foot.append(release, inspect);
  card.append(head, band, spark, preview(row), foot);
  return card;
}

function compactTable(rows) {
  const wrap = region("table-wrap matrix-card", "Fleet projects compact table");
  const table = element("table", null, "ops-table");
  const header = table.createTHead().insertRow();
  for (const label of ["Product", "Status", "Regressed", "Open", "24h Events", "Top active issue", "Release", "Last seen", "Action"]) {
    const th = element("th", label);
    th.scope = "col";
    header.append(th);
  }
  const body = table.createTBody();
  for (const row of rows) {
    const tr = body.insertRow();
    tr.insertCell().append(element("span", row.display_name, "cell-product-name"),
      element("span", row.product_id, "cell-product-id"));
    tr.insertCell().append(badge(statusOf(row)));
    for (const [count, kind] of [[row.regressed_count, "regressed"], [row.open_count, "open"]]) {
      const cell = tr.insertCell();
      cell.className = "num cell-count-" + (count > 0 ? kind : "zero");
      cell.textContent = format(count);
    }
    const spark = element("div", null, "cell-spark tabular");
    spark.append(sparkline(row, true), element("span", format(row.events_24h)));
    tr.insertCell().append(spark);
    tr.insertCell().append(preview(row, true));
    tr.insertCell().textContent = row.latest_release_sha || "—";
    tr.insertCell().textContent = lastSeen(row.last_event_at);
    const inspect = projectLink(row, "Inspect →", "table-action");
    inspect.append(element("span", " " + row.display_name, "sr-only"));
    tr.insertCell().append(inspect);
    tr.addEventListener("click", event => {
      if (!event.target.closest("a") && !window.getSelection()?.toString()) navigate(productPath(row.product_id));
    });
  }
  wrap.append(table);
  return wrap;
}

// Explorer resolves even a direct link against the full authorized product
// list. An item outside the top 256 can still be reachable by its URL.
function loadProducts(id, issueId) {
  const notice = byId("explorer-notice");
  product.disabled = true;
  notice.replaceChildren(skeleton("Loading projects…"));
  run("view", async (signal, gen) => {
    const result = await request("/v1/ui/products", undefined, signal, gen);
    if (gen !== authGeneration || signal.aborted) return;
    notice.replaceChildren();
    const selected = result.products.find(row => row.product_id === id);
    for (const { product_id, display_name } of result.products) {
      const option = element("option", display_name === product_id ? product_id : `${display_name} · ${product_id}`);
      option.value = product_id;
      product.append(option);
    }
    product.disabled = !result.products.length;
    if (!selected) {
      product.selectedIndex = -1;
      notice.append(panel("Project unavailable", "Choose another project or return to All Projects."));
      return;
    }
    product.value = id;
    byId("explorer-product-title").textContent = selected.display_name;
    byId("explorer-product-meta").textContent = id + " · Product Issue Explorer";
    byId("workspace").hidden = false;
    refreshIssues(issueId);
  }, error => notice.replaceChildren(panel("Could not load projects", error.message, route)));
}

function endpoint() {
  return `/v1/products/${encodeURIComponent(product.value)}`;
}

async function query(dsl, signal, gen) {
  const result = await request(endpoint() + "/query", { dsl }, signal, gen);
  if (gen !== authGeneration || signal.aborted) return;
  return result.data;
}

async function findIssues(env, signal, gen) {
  const search = byId("search").value.trim();
  const regressions = byId("regressions").checked;
  const state = regressions ? "regressed" : byId("state").value;
  if (!search) {
    const args = [];
    if (env) args.push(`env=${JSON.stringify(env)}`);
    if (!regressions && state) args.push(`state=${JSON.stringify(state)}`);
    const operation = regressions ? "regressions" : "issues";
    const rows = await query(`${operation}(${args.join(", ")}) take 50`, signal, gen);
    return { rows, scope: "Latest 50 issues" };
  }

  const result = await request(endpoint() + "/grep", {
    query: search, env: env || undefined, take: 50
  }, signal, gen);
  if (gen !== authGeneration || signal.aborted) return;
  // FTS5 hits are events. Preserve the newest match for each issue and, when
  // filtering on issue state, resolve those hits in bounded batches.
  const hits = new Map();
  for (const hit of result.items.slice(0, 50)) {
    if (!hits.has(hit.issue_id)) hits.set(hit.issue_id, hit);
  }
  if (!state) return { rows: [...hits.values()], scope: "Latest 50 event hits" };
  const ids = [...hits.keys()];
  const rows = [];
  for (let i = 0; i < ids.length; i += 6) {
    const batch = await Promise.all(ids.slice(i, i + 6).map(async id => {
      try {
        return await query(`detail(issue_id=${JSON.stringify(id)})`, signal, gen);
      } catch (error) {
        if (error.status === 404) return null;
        throw error;
      }
    }));
    if (gen !== authGeneration || signal.aborted) return;
    rows.push(...batch.filter(issue => issue?.state === state));
  }
  return { rows, scope: "Filtered from latest 50 event hits" };
}

function refreshIssues(requestedIssue = null) {
  if (!product.value || !byId("env").reportValidity()) return;
  clearResults();
  if (requestedIssue === null) history.replaceState(null, "", productPath(product.value));
  const env = byId("env").value;
  const stats = byId("stats");
  run("stats", async (signal, gen) => {
    const args = env ? `env=${JSON.stringify(env)}` : "";
    const totals = await query(`stats(${args})`, signal, gen);
    if (gen !== authGeneration || signal.aborted) return;
    stats.textContent = ["issues", "events", "spans", "occurrences"]
      .map(key => `${format(totals[key])} ${key}`).join(" · ");
  }, () => { stats.textContent = "Totals unavailable"; });

  const count = byId("count");
  count.textContent = "Loading issues…";
  list.setAttribute("aria-busy", "true");
  run("view", async (signal, gen) => {
    const results = await findIssues(env, signal, gen);
    if (gen !== authGeneration || signal.aborted) return;
    const { rows, scope } = results;
    list.setAttribute("aria-busy", "false");
    count.textContent = `${rows.length} shown · ${scope}`;
    const selectedId = requestedIssue ?? rows[0]?.issue_id;
    let selected;
    for (const row of rows) {
      const item = element("li", null, "issue-list-item");
      const control = button(null, () => {
        history.pushState(null, "", productPath(product.value, row.issue_id));
        selectIssue(row.issue_id, control, true);
      }, "issue-row-btn");
      control.setAttribute("aria-pressed", "false");
      const top = element("span", null, "issue-row-top");
      top.append(element("span", row.error_type, "issue-row-name"));
      if (row.state) top.append(badge(row.state));
      const meta = [row.service, row.env, row.last_release_sha || row.release_sha];
      if (row.occurrence_count) meta.push(format(row.occurrence_count) + " events");
      control.append(top, element("span", row.message, "issue-row-msg"),
        element("span", meta.filter(Boolean).join(" · "), "issue-row-meta tabular"));
      if (row.issue_id === selectedId) selected = control;
      item.append(control);
      list.append(item);
    }
    if (selectedId != null && issueIdPattern.test(selectedId)) {
      selectIssue(selectedId, selected);
    } else if (requestedIssue !== null) {
      detail.append(panel("Issue unavailable", "Choose another issue from the list."));
    } else {
      detail.append(panel("No matching issues", "Try clearing the filters or selecting another project."));
    }
  }, error => {
    list.setAttribute("aria-busy", "false");
    count.textContent = "Issues unavailable";
    detail.replaceChildren(panel("Could not load issues", error.message, () => refreshIssues(requestedIssue)));
  });
}

byId("refresh").addEventListener("click", () => {
  if (!byId("workspace").hidden && !byId("env").reportValidity()) return;
  clearView();
  const params = new URLSearchParams(location.search);
  loadProducts(params.get("product"), params.get("issue"));
});
byId("apply").addEventListener("click", () => refreshIssues());
byId("filters").addEventListener("keydown", event => {
  if (event.key === "Enter" && !event.isComposing && event.target.matches(".control-input")) refreshIssues();
});
byId("clear").addEventListener("click", () => {
  resetFilters();
  refreshIssues();
});
byId("regressions").addEventListener("change", event => {
  byId("state").disabled = event.target.checked;
  refreshIssues();
});

function facts(fields) {
  const group = element("dl", null, "detail-meta-grid");
  for (const [key, value] of Object.entries(fields)) {
    const pair = element("div");
    pair.append(element("dt", key, "metric-label"), element("dd", value ?? "—", "mono tabular"));
    group.append(pair);
  }
  return group;
}

function section(parent, title, className) {
  const block = element("section", null, className);
  block.append(element("h3", title, "detail-section-title"));
  parent.append(block);
  return block;
}

function fieldsTable(parent, title, fields) {
  const table = element("table", null, "properties");
  table.setAttribute("aria-label", title);
  for (const [key, value] of Object.entries(fields)) {
    const row = table.insertRow();
    const label = element("th", key);
    label.scope = "row";
    row.append(label, element("td", typeof value === "object" ? JSON.stringify(value) : value));
  }
  parent.append(table);
}

function triageActions(state) {
  switch (state) {
    case "open":
    case "triaged":
    case "regressed":
      return ["triage", "resolve", "mute", "link_ref"];
    case "muted":
      return ["triage", "resolve", "link_ref"];
    case "resolved":
      return ["link_ref"];
    default:
      return [];
  }
}

function commands(issue, signal, gen) {
  const version = issue.issue_version;
  // Only canonical identifiers and an exact, positive u64 enter shell text.
  if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(product.value)
      || typeof issue.issue_id !== "string" || !issueIdPattern.test(issue.issue_id)
      || (typeof version !== "string" && !Number.isSafeInteger(version))
      || !/^[1-9][0-9]{0,19}$/.test(version) || BigInt(version) > 18446744073709551615n) {
    return element("p", "CLI commands unavailable for this issue version.");
  }
  const box = element("div", null, "cli-hint-box");
  const more = element("details");
  more.append(element("summary", "More commands"));
  box.append(element("span", "CLI triage · Run in a terminal with triage access", "cli-hint-label"));
  const args = `issue_id=${JSON.stringify(issue.issue_id)}, expected_version=${version}`;
  const actions = triageActions(issue.state);
  for (const action of actions) {
    const extra = action === "link_ref" ? ', ref_value="<reference>"' : "";
    const command = `traceloom m --product ${product.value} '${action}(${args}${extra})'`;
    const target = action === actions[0] ? box : more;
    if (extra) target.append(element("p", "Replace <reference> before linking."));
    target.append(snippet(command, action + " command", signal, gen));
  }
  if (actions.length > 1) box.append(more);
  return box;
}

function renderIssue(issue, signal, gen) {
  const header = element("div", null, "panel-head");
  header.append(element("h2", "Issue detail", "panel-title"), badge(issue.state),
    button("↑ Back to issues", () => byId("results").focus(), "btn-ghost back"));
  const body = element("div", null, "detail-body");
  const title = element("div", null, "detail-head");
  title.append(element("h3", issue.error_type, "detail-title"), element("span", issue.issue_id, "mono issue-id"));
  body.append(title, element("p", issue.message, "detail-message"),
    facts({
      Service: issue.service, Environment: issue.env, Occurrences: format(issue.occurrence_count),
      Version: issue.issue_version, "Release SHA": issue.last_release_sha,
      Assignee: issue.assignee, Priority: issue.priority, Reference: issue.ref_value
    }), commands(issue, signal, gen));
  detail.replaceChildren(header, body);
  return body;
}

function renderEvent(body, event) {
  const latest = section(body, "Latest event", "latest-event");
  latest.append(element("p", event.message, "detail-message"),
    facts({ "Event ID": event.event_id, Level: event.level, "Release SHA": event.release_sha,
      "Timestamp (ns)": event.timestamp_ns }));
  if (event.problem) {
    const problem = section(body, "Problem details · RFC 9457", "problem");
    fieldsTable(problem, "Problem details", event.problem);
  }
  if (event.frames?.length) {
    const frames = element("ol", null, "stack-frames");
    for (const frame of event.frames) {
      const row = element("li", null, "stack-frame");
      const source = [frame.path, frame.line, frame.col].filter(part => part != null).join(":");
      const label = [frame.module, frame.function, frame.in_app && "In app"].filter(Boolean);
      row.append(element("code", label.join(" · "), "frame-fn"), element("span", source, "frame-loc"));
      frames.append(row);
    }
    section(body, "Stack trace").append(frames);
  }
  if (event.breadcrumbs?.length) {
    const crumbs = element("ol", null, "breadcrumbs");
    for (const crumb of event.breadcrumbs) {
      const row = element("li");
      row.append(element("span", `${crumb.category} · ${crumb.level} · ${crumb.timestamp_ns} ns`, "metric-label"),
        element("span", crumb.message, "mono"));
      crumbs.append(row);
    }
    section(body, "Breadcrumbs").append(crumbs);
  }
  for (const [title, fields] of [["Tags", event.tags], ["Debug metadata", event.debug_meta]]) {
    if (fields && Object.keys(fields).length) fieldsTable(section(body, title), title, fields);
  }
}

function durationLabel(ns) {
  if (ns < 1000n) return ns + "ns";
  if (ns < 1000000n) return Number(ns) / 1000 + "µs";
  if (ns < 1000000000n) return (Number(ns) / 1e6).toFixed(2) + "ms";
  return (Number(ns) / 1e9).toPrecision(4) + "s";
}

function waterfall(traceId, spans, truncated = false) {
  const card = region("trace-card", "Correlated trace span waterfall");
  const meta = element("div", null, "trace-meta-row tabular");
  const countLabel = truncated ? `${spans.length}+ spans (truncated)` : `${spans.length} spans`;
  meta.append(element("span", traceId), element("span", countLabel));
  card.append(meta);
  if (!spans.length) {
    card.append(element("p", "No retained spans."));
    return card;
  }
  // Subtract as integers before scaling, so short spans survive epoch-sized timestamps.
  let first = BigInt(spans[0].start_ns);
  let last = first;
  for (const span of spans) {
    if (BigInt(span.start_ns) < first) first = BigInt(span.start_ns);
    if (BigInt(span.end_ns) > last) last = BigInt(span.end_ns);
  }
  const duration = last - first;
  const scale = 310 / Math.max(1, Number(duration));
  const height = spans.length * 28 + 36;
  const svg = chart("trace-svg", 604, height, "Trace span durations in start order");
  const durText = truncated
    ? `Partial duration ${durationLabel(duration)} (first ${spans.length} spans)`
    : "Duration " + durationLabel(duration);
  meta.append(element("span", durText));
  for (let i = 0; i < 4; i++) {
    const x = 196 + 310 * i / 3;
    svg.append(svgNode("line", "trace-gridline", { x1: x, y1: 16, x2: x, y2: height - 6 }),
      svgNode("text", "trace-dur trace-tick", { x, y: 12 }, Math.round(i * 100 / 3) + "%"));
  }
  const details = element("details");
  details.append(element("summary", "Span details and attributes"));
  spans.forEach((span, index) => {
    const start = BigInt(span.start_ns);
    const length = BigInt(span.end_ns) - start;
    const width = Math.max(4, Number(length) * scale);
    const x = 196 + Math.min(310 - width, Number(start - first) * scale);
    const y = 24 + index * 28;
    const name = span.name.length > 26 ? span.name.slice(0, 25) + "…" : span.name;
    let color = "trace-bar";
    if (span.status === "error") color += " trace-bar--error";
    if (span.status === "warn") color += " trace-bar--warn";
    svg.append(svgNode("text", "trace-label", { x: 4, y: y + 16 }, name),
      svgNode("rect", color, { x, y: y + 6, width, height: 14, rx: 3 }),
      svgNode("text", "trace-dur trace-time", { x: 600, y: y + 16 }, durationLabel(length)));
    details.append(element("h4", span.name), facts({
      Service: span.service, Duration: `${format(length)} ns`, Status: span.status,
      "Start (ns)": span.start_ns, "Span ID": span.span_id, "Parent span ID": span.parent_span_id
    }));
    if (Object.keys(span.attributes ?? {}).length) fieldsTable(details, "Span attributes", span.attributes);
  });
  card.append(svg, details);
  return card;
}

function selectIssue(id, control, focus = false) {
  list.querySelector('[aria-pressed="true"]')?.setAttribute("aria-pressed", "false");
  control?.setAttribute("aria-pressed", "true");
  detail.setAttribute("aria-busy", "true");
  detail.replaceChildren(element("p", "Loading issue…", "detail-body"));
  if (focus && matchMedia("(max-width: 1080px)").matches) detail.focus();
  const arg = `issue_id=${JSON.stringify(id)}`;
  let target = detail;
  run("selection", async (signal, gen) => {
    const issue = await query(`detail(${arg})`, signal, gen);
    if (gen !== authGeneration || signal.aborted) return;
    const body = renderIssue(issue, signal, gen);
    target = element("div", "Loading event…");
    body.append(target);
    const events = await query(`events(${arg}) take 1`, signal, gen);
    if (gen !== authGeneration || signal.aborted) return;
    if (!events.length) {
      target.textContent = "No retained events.";
    } else {
      const event = events[0].payload;
      renderEvent(body, event);
      target.remove();
      if (event.trace_id) {
        target = section(body, "Correlated trace span waterfall");
        const status = element("p", "Loading spans…");
        target.append(status);
        const rawSpans = await query(`trace(trace_id=${JSON.stringify(event.trace_id)}) take 51`, signal, gen);
        if (gen !== authGeneration || signal.aborted) return;
        const truncated = rawSpans.length > 50;
        const spans = truncated ? rawSpans.slice(0, 50) : rawSpans;
        status.replaceWith(waterfall(event.trace_id, spans, truncated));
      }
    }
    detail.setAttribute("aria-busy", "false");
  }, error => {
    detail.setAttribute("aria-busy", "false");
    target.replaceChildren(panel("Could not load issue data", error.message, () => selectIssue(id, control)));
  });
}

checkSession();
