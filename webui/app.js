const byId = id => document.getElementById(id);
const product = byId("product");
const filters = byId("filters");
const list = byId("list");
const detail = byId("detail");
const totals = ["issues", "events", "spans", "occurrences"];
const params = new URLSearchParams(location.search);
let pendingProduct = params.get("product");
let pendingIssue = params.get("issue");
let view;
let selection;
let serviceId;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

async function request(path, body, signal) {
  const options = {
    signal, credentials: "same-origin", mode: "same-origin", redirect: "error",
    // Keep Origin on same-origin POSTs even with the document's no-referrer policy.
    referrerPolicy: "same-origin"
  };
  if (body !== undefined) {
    options.method = "POST";
    options.headers = { "Content-Type": "application/json" };
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  const text = await response.text();
  signal?.throwIfAborted();
  // Preserve large integer versions and nanosecond timestamps where supported.
  const data = JSON.parse(text, (key, value, context) =>
    typeof value === "number" && !Number.isSafeInteger(value) && context?.source
      ? context.source : value);
  if (!response.ok) {
    const error = new Error(data.detail || data.title || "Request failed");
    error.status = response.status;
    throw error;
  }
  return data;
}

function snippet(text, label) {
  const box = element("div", undefined, "snippet");
  const copy = element("button", "Copy");
  copy.type = "button";
  copy.setAttribute("aria-label", "Copy " + label);
  copy.setAttribute("aria-live", "polite");
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      copy.textContent = "Copied";
    } catch {
      copy.textContent = "Select text to copy";
    }
  });
  box.append(element("code", text), copy);
  return box;
}

function clearView() {
  view?.abort();
  selection?.abort();
  list.replaceChildren();
  detail.replaceChildren();
  byId("count").textContent = "";
  byId("notice").textContent = "";
  for (const key of totals) byId(key).textContent = "—";
}

function showLogin(message = "") {
  clearView();
  product.replaceChildren();
  filters.reset();
  byId("state").disabled = false;
  byId("identity").textContent = "";
  byId("account").hidden = byId("explorer").hidden = byId("workspace").hidden = true;
  byId("login").hidden = false;
  byId("auth-error").textContent = message;
  byId("draft").replaceChildren();
  byId("verify").hidden = true;
  byId("verify").reset();
  byId("challenge").textContent = "Request challenge";
  byId("login-hint").textContent = `traceloom auth login --url ${location.origin} --name <identity>`;
}

function report(error, target, signal) {
  if (signal?.aborted) return;
  if (error.status === 401) {
    showLogin("Your session has expired. Sign in again.");
    return;
  }
  target.replaceChildren(element("span", error.message, "error"));
}

async function checkSession(afterLogin = false) {
  try {
    const caller = await request("/auth/me");
    byId("login").hidden = true;
    byId("identity").textContent = `${caller.name} · ${caller.role}`;
    byId("account").hidden = byId("explorer").hidden = false;
    await loadProducts();
  } catch (error) {
    if (error.status !== 401) throw error;
    showLogin(afterLogin ? "Session unavailable. Check HTTPS and cookie settings." : "");
  }
}

async function authAction(action) {
  const submit = byId("verify").querySelector('button[type="submit"]');
  byId("challenge").disabled = submit.disabled = true;
  byId("auth-error").textContent = "";
  try {
    await action();
  } catch (error) {
    byId("auth-error").textContent = error.message;
  } finally {
    byId("challenge").disabled = submit.disabled = false;
  }
}

byId("challenge").addEventListener("click", event => {
  const button = event.currentTarget;
  authAction(async () => {
    const draft = await request("/auth/challenge", { audience: serviceId });
    byId("draft").replaceChildren(snippet(JSON.stringify(draft, null, 2), "challenge"));
    byId("verify").hidden = false;
    byId("verify").reset();
    button.textContent = "New challenge";
    byId("signed").focus();
  });
});

byId("verify").addEventListener("submit", event => {
  event.preventDefault();
  authAction(async () => {
    const challenge = byId("signed").value.trim();
    if (!challenge.startsWith("{") || !JSON.parse(challenge).payload) {
      throw new Error("Paste the signed SealLink challenge object.");
    }
    // Pass the original signed JSON through without reserializing its fields.
    await request("/auth/verify", { challenge, set_cookie: true });
    byId("signed").value = "";
    byId("draft").replaceChildren();
    byId("verify").hidden = true;
    await checkSession(true);
  });
});

byId("logout").addEventListener("click", async event => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await request("/auth/logout", {});
    showLogin();
  } catch (error) {
    report(error, byId("notice"));
  } finally {
    button.disabled = false;
  }
});

async function loadProducts() {
  clearView();
  const previous = product.value;
  product.replaceChildren();
  byId("workspace").hidden = true;
  view = new AbortController();
  const { signal } = view;
  try {
    const { products } = await request("/v1/ui/products", undefined, signal);
    for (const { product_id, display_name } of products) {
      const label = display_name === product_id ? product_id : `${display_name} · ${product_id}`;
      const option = element("option", label);
      option.value = product_id;
      option.selected = previous === product_id;
      product.append(option);
    }
    if (pendingProduct !== null) {
      const requested = pendingProduct;
      pendingProduct = null;
      if (!products.some(row => row.product_id === requested)) {
        pendingIssue = null;
        product.selectedIndex = -1;
        byId("notice").textContent = "Requested product is unavailable.";
        return;
      }
      product.value = requested;
    }
    if (!products.length) {
      pendingIssue = null;
      byId("notice").textContent = "No active products are available to this account.";
      return;
    }
    if (previous !== product.value) resetFilters();
    refresh();
  } catch (error) {
    report(error, byId("notice"), signal);
  }
}

function resetFilters() {
  filters.reset();
  byId("state").disabled = false;
}

product.addEventListener("change", () => {
  resetFilters();
  refresh();
});
byId("refresh").addEventListener("click", () => {
  if (byId("workspace").hidden || filters.reportValidity()) loadProducts();
});
filters.addEventListener("submit", event => {
  event.preventDefault();
  refresh();
});
filters.querySelector('button[type="reset"]').addEventListener("click", event => {
  event.preventDefault();
  resetFilters();
  refresh();
});
byId("regressions").addEventListener("change", event => {
  byId("state").disabled = event.target.checked;
  if (filters.reportValidity()) refresh();
});

function endpoint() {
  return `/v1/products/${encodeURIComponent(product.value)}`;
}

async function query(dsl, signal) {
  const result = await request(endpoint() + "/query", { dsl }, signal);
  return result.data;
}

async function loadStats(signal) {
  try {
    const data = await query("stats()", signal);
    for (const key of totals) byId(key).textContent = data[key].toLocaleString();
  } catch (error) {
    report(error, byId("notice"), signal);
  }
}

async function findIssues(signal) {
  const search = byId("search").value.trim();
  const env = byId("env").value;
  const state = byId("state").value;
  const regressions = byId("regressions").checked;
  if (!search) {
    const args = [];
    if (env) args.push(`env=${JSON.stringify(env)}`);
    if (!regressions && state) args.push(`state=${JSON.stringify(state)}`);
    const operation = regressions ? "regressions" : "issues";
    const dsl = `${operation}(${args.join(", ")}) take 50`;
    return { rows: await query(dsl, signal), scope: "Latest 50 issues" };
  }

  const { items } = await request(endpoint() + "/grep", {
    query: search, env: env || undefined, take: 50
  }, signal);
  // Search hits are events, newest first. Keep the newest match for each issue.
  const hits = new Map();
  for (const hit of items.slice(0, 50)) {
    if (!hits.has(hit.issue_id)) hits.set(hit.issue_id, hit);
  }
  if (!state && !regressions) return { rows: [...hits.values()], scope: "Latest 50 event hits" };

  // Event recency and issue recency are independent. Resolve only the hits,
  // retaining their order even when detail requests finish out of order.
  const wanted = regressions ? "regressed" : state;
  const ids = [...hits.keys()];
  const rows = [];
  const batchSize = 6;
  for (let i = 0; i < ids.length; i += batchSize) {
    signal.throwIfAborted();
    const batch = await Promise.all(ids.slice(i, i + batchSize).map(async id => {
      try {
        return await query(`detail(issue_id=${JSON.stringify(id)})`, signal);
      } catch (error) {
        if (error.status === 404) return null;
        throw error;
      }
    }));
    rows.push(...batch.filter(issue => issue?.state === wanted));
  }
  return { rows, initialDetail: rows[0], scope: "Filtered matches from latest 50 event hits" };
}

async function refresh() {
  if (!product.value || !filters.reportValidity()) return;
  // Consume the link before awaiting so a product switch cannot inherit it.
  const requestedIssue = pendingIssue;
  pendingIssue = null;
  clearView();
  byId("workspace").hidden = false;
  view = new AbortController();
  const { signal } = view;
  loadStats(signal);
  byId("count").textContent = "Loading issues…";
  try {
    const { rows, scope, initialDetail } = await findIssues(signal);
    if (signal.aborted) return;
    byId("count").textContent = `${rows.length} shown · ${scope}`;
    let matchingButton = null;
    for (const row of rows) {
      const item = element("li");
      const button = element("button");
      button.type = "button";
      const top = element("span", undefined, "row");
      if (row.state) top.append(badge(row.state));
      top.append(element("span", `${row.service} · ${row.env}`, "small"));
      button.append(top, element("strong", row.error_type), element("span", row.message, "preview"));
      button.addEventListener("click", () => selectIssue(row.issue_id, button, true));
      if (row.issue_id === requestedIssue) matchingButton = button;
      item.append(button);
      list.append(item);
    }
    if (requestedIssue !== null) {
      selectIssue(requestedIssue, matchingButton, false);
    } else if (rows.length) {
      selectIssue(rows[0].issue_id, list.querySelector("button"), false, initialDetail);
    } else {
      detail.append(element("p", "No matching issues. Try clearing the filters."));
    }
  } catch (error) {
    report(error, byId("count"), signal);
  }
}

function badge(state) {
  return element("span", state, "badge " + state);
}

function facts(fields) {
  const group = element("dl", undefined, "facts");
  for (const [key, value] of Object.entries(fields)) {
    const pair = element("div");
    pair.append(element("dt", key), element("dd", value ?? "—"));
    group.append(pair);
  }
  return group;
}

function section(parent, title) {
  const block = element("section");
  block.append(element("h3", title));
  parent.append(block);
  return block;
}

function table(parent, title, fields) {
  if (!fields || !Object.keys(fields).length) return;
  const grid = element("table");
  grid.setAttribute("aria-label", title);
  for (const [key, value] of Object.entries(fields)) {
    const row = element("tr");
    const label = element("th", key);
    label.scope = "row";
    row.append(label, element("td", typeof value === "object" ? JSON.stringify(value) : value));
    grid.append(row);
  }
  parent.append(grid);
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

function commands(issue) {
  const box = element("details");
  // Only the canonical identifiers and decimal version can enter shell text.
  if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(product.value)
      || !/^[a-zA-Z0-9._-]{1,64}$/.test(issue.issue_id)
      || !/^[1-9][0-9]*$/.test(issue.issue_version)
      || (typeof issue.issue_version === "number" && !Number.isSafeInteger(issue.issue_version))) {
    return element("p", "CLI commands unavailable for this issue version.");
  }
  box.append(element("summary", "CLI triage commands"),
    element("p", "Run in your terminal with triage access. Replace <reference> before linking."));
  const args = `issue_id=${JSON.stringify(issue.issue_id)}, expected_version=${issue.issue_version}`;
  for (const action of triageActions(issue.state)) {
    const extra = action === "link_ref" ? ', ref_value="<reference>"' : "";
    const command = `traceloom m --product ${product.value} '${action}(${args}${extra})'`;
    box.append(snippet(command, action + " command"));
  }
  return box;
}

function renderIssue(issue) {
  const back = element("a", "↑ Back to issues", "back");
  back.href = "#results";
  const meta = element("div", undefined, "row");
  meta.append(element("span", issue.issue_id, "mono"), badge(issue.state));
  detail.replaceChildren(back, meta, element("h2", issue.error_type),
    element("p", issue.message, "message"),
    facts({
      Service: issue.service, Environment: issue.env, Occurrences: issue.occurrence_count,
      Version: issue.issue_version, "Release SHA": issue.last_release_sha,
      Assignee: issue.assignee, Priority: issue.priority, Reference: issue.ref_value
    }), commands(issue));
}

function renderEvent(parent, event) {
  parent.append(element("p", event.message, "message"),
    facts({ "Event ID": event.event_id, Level: event.level, "Release SHA": event.release_sha }));
  if (event.problem) {
    const problem = section(parent, "Problem details · RFC 9457");
    problem.className = "problem";
    table(problem, "Problem details", event.problem);
  }
  if (event.frames?.length) {
    const frames = element("ol");
    for (const frame of event.frames) {
      const row = element("li");
      const source = [frame.path, frame.line, frame.col].filter(part => part != null).join(":");
      const label = [frame.module, frame.function, frame.in_app && "In app"].filter(Boolean);
      row.append(element("code", label.join(" · ")),
        element("span", source, "small"));
      frames.append(row);
    }
    section(parent, "Stack trace").append(frames);
  }
  if (event.breadcrumbs?.length) {
    const crumbs = element("ol");
    for (const crumb of event.breadcrumbs) {
      const row = element("li");
      row.append(element("span", `${crumb.category} · ${crumb.level} · ${crumb.timestamp_ns} ns`, "small"),
        element("p", crumb.message, "message"));
      crumbs.append(row);
    }
    section(parent, "Breadcrumbs").append(crumbs);
  }
  for (const [title, fields] of [["Tags", event.tags], ["Debug metadata", event.debug_meta]]) {
    if (fields && Object.keys(fields).length) table(section(parent, title), title, fields);
  }
}

async function renderTrace(traceId, signal) {
  const trace = section(detail, "Correlated trace");
  const status = element("p", "Loading spans…");
  trace.append(element("code", traceId), status);
  try {
    const spans = await query(`trace(trace_id=${JSON.stringify(traceId)})`, signal);
    status.textContent = `${spans.length} spans shown · In start order`;
    for (const span of spans) {
      const card = element("div", undefined, "span");
      const duration = BigInt(span.end_ns) - BigInt(span.start_ns);
      card.append(element("strong", span.name), facts({
        Service: span.service, Duration: `${duration.toLocaleString()} ns`, Status: span.status,
        "Span ID": span.span_id, "Parent span ID": span.parent_span_id
      }));
      table(card, "Span attributes", span.attributes);
      trace.append(card);
    }
  } catch (error) {
    report(error, status, signal);
  }
}

async function selectIssue(id, button, focus, initialDetail) {
  selection?.abort();
  selection = new AbortController();
  const { signal } = selection;
  list.querySelector("[aria-current]")?.removeAttribute("aria-current");
  button?.setAttribute("aria-current", "true");
  detail.replaceChildren(element("p", "Loading issue…"));
  if (focus && matchMedia("(max-width: 48rem)").matches) detail.focus();
  const arg = `issue_id=${JSON.stringify(id)}`;
  try {
    const issue = initialDetail ?? await query(`detail(${arg})`, signal);
    if (signal.aborted) return;
    renderIssue(issue);
  } catch (error) {
    report(error, detail, signal);
    return;
  }
  const latest = section(detail, "Latest event");
  const status = element("p", "Loading event…");
  latest.append(status);
  try {
    const events = await query(`events(${arg}) take 5`, signal);
    if (signal.aborted) return;
    if (!events.length) {
      status.textContent = "No retained events.";
      return;
    }
    status.remove();
    const event = events[0].payload;
    renderEvent(latest, event);
    if (event.trace_id) await renderTrace(event.trace_id, signal);
  } catch (error) {
    report(error, latest, signal);
  }
}

async function start() {
  try {
    const methods = await request("/v1/auth/methods");
    serviceId = methods.service_id;
    byId("methods").textContent = [
      methods.provider, methods.network && "Network " + methods.network,
      serviceId && "Service " + serviceId
    ].filter(Boolean).join(" · ");
  } catch {
    byId("methods").textContent = "Could not load authentication methods.";
  }
  try {
    await checkSession();
  } catch (error) {
    showLogin(error.message);
  }
}

start();
