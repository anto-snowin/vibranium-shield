"use strict";

const $ = (id) => document.getElementById(id);
const LEVELS = ["critical", "high", "medium", "low"];
const SUPPORTED = /(\.tf|\.ya?ml|\.dockerfile|(^|\/)(dockerfile|containerfile)(\.[^/]*)?)$/i;
const SKIP = /(^|\/)(\.git|\.terraform|node_modules|\.venv|venv)\//;
const SAMPLE = {
  "main.tf": `resource "aws_security_group" "web" {
  name = "web"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "orders" {
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  password            = "example-not-a-real-password"
  publicly_accessible = true
}
`,
  "Dockerfile": `FROM python:latest
WORKDIR /app
ADD . /app
CMD ["python", "app.py"]
`,
};

let files = {};
let current = null;

// Everything from the server or a scanned file is added as text, never as HTML.
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "onclick") node.addEventListener("click", v);
    else node.setAttribute(k, v);
  }
  node.append(...children.filter((c) => c !== null));
  return node;
}

function say(text) {
  $("message").textContent = text || "";
  $("message").hidden = !text;
}

async function api(path, body) {
  const headers = {};
  const token = sessionStorage.getItem("vshield-token");
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let response;
  try {
    response = await fetch(path, { method: body === undefined ? "GET" : "POST", headers, body: body && JSON.stringify(body) });
  } catch {
    throw new Error("The server did not answer. Check that vshield serve is running.");
  }
  const isJson = (response.headers.get("content-type") || "").includes("json");
  const data = isJson ? await response.json() : await response.text();
  if (response.status === 401) $("login").hidden = false;
  if (!response.ok) {
    const detail = Array.isArray(data.detail) ? data.detail.map((d) => d.msg.replace(/^Value error, /, "")).join(" ") : data.detail;
    throw new Error(detail || `The request failed with status ${response.status}.`);
  }
  return data;
}

async function busy(button, work) {
  const label = button.textContent;
  button.disabled = true;
  button.textContent = "Working…";
  say("");
  try {
    await work();
  } catch (error) {
    say(error.message);
  } finally {
    button.disabled = false;
    button.textContent = label;
  }
}

// Files

function show(path) {
  current = path;
  const list = $("file-list");
  list.replaceChildren(...Object.keys(files).map((p) => el("option", { value: p }, p)));
  if (path) list.value = path;
  $("path").value = path || "";
  $("content").value = path ? files[path] : "";
  list.disabled = $("remove").disabled = !path;
}

function savePath() {
  const path = $("path").value.trim().replaceAll("\\", "/");
  if (!path || path === current) return;
  if (path in files) {
    say(`${path} is already in the list.`);
    $("path").value = current || "";
    return;
  }
  const text = $("content").value;
  if (current) delete files[current];
  files[path] = text;
  show(path);
}

function setFiles(next) {
  files = next;
  show(Object.keys(files)[0] || null);
}

async function readPicked(input) {
  const next = {};
  for (const f of input.files) {
    const path = (f.webkitRelativePath || f.name).replace(/^[^/]*\/(?=.)/, (m) => (f.webkitRelativePath ? "" : m));
    if (SUPPORTED.test(path) && !SKIP.test(path)) next[path] = await f.text();
  }
  input.value = "";
  if (!Object.keys(next).length) return say("None of those files are supported. Use .tf, .yml, .yaml or Dockerfile.");
  say("");
  setFiles(next);
}

function payload() {
  savePath();
  if (current) files[current] = $("content").value;
  if (!Object.keys(files).length) throw new Error("Add a file first: choose one, or enter a path and its content.");
  return { files };
}

// Results

const severity = (level) => el("span", { class: `sev ${level}` }, level[0].toUpperCase() + level.slice(1));

function tiles(counts, before) {
  return el("div", { class: "tiles" }, ...LEVELS.map((level) =>
    el("div", { class: "tile" }, severity(level), el("strong", {}, String(counts[level])),
      before ? el("span", { class: "meta" }, `was ${before[level]}`) : null)));
}

function finding(f) {
  return el("article", { class: "item" },
    el("div", { class: "head" }, el("h3", {}, f.title), severity(f.severity)),
    el("p", { class: "meta" }, `${f.file}:${f.line}, ${f.resource} (${f.rule_id})`),
    el("p", {}, `${f.message} ${f.remediation}`));
}

function diff(text) {
  const lines = text.trimEnd().split("\n").slice(2);
  return el("div", { class: "diff", tabindex: "0", role: "region", "aria-label": "Changes" }, ...lines.map((line) =>
    el("div", { class: line[0] === "+" ? "add" : line[0] === "-" ? "del" : "" }, line || " ")));
}

function patch(p) {
  const f = p.finding;
  const failed = p.checks.filter((c) => !c.passed);
  return el("article", { class: "item" },
    el("div", { class: "head" }, el("h3", {}, f.title), severity(f.severity)),
    el("p", { class: "meta" }, `${f.file}:${f.line}, ${f.resource} (${f.rule_id}). Fix by ${p.model || "built-in rule"}.`),
    failed.length ? el("p", {}, `Rejected: ${failed.map((c) => `${c.name}: ${c.detail}`).join("; ")}`)
      : el("p", {}, el("strong", {}, "Before you merge: "), p.explanation),
    p.diff ? diff(p.diff) : null,
    el("details", {}, el("summary", {}, `${p.checks.length - failed.length} of ${p.checks.length} checks passed, ${p.citations.length} references`),
      el("ul", {}, ...p.checks.map((c) => el("li", {}, `${c.passed ? "Passed" : "Failed"}: ${c.name}`)),
        ...p.citations.map((c) => el("li", {}, el("a", { href: c.url, target: "_blank", rel: "noreferrer" }, c.title))))));
}

function unread(errors) {
  return errors.map((e) => el("article", { class: "item" }, el("h3", {}, `Not checked: ${e.file}`), el("p", {}, e.message)));
}

function download(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  el("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function showHeal({ run_id, result }) {
  const good = result.patches.filter((p) => p.status === "validated");
  const bad = result.patches.filter((p) => p.status !== "validated");
  const changed = Object.entries(result.files);
  const nodes = [
    el("h2", {}, `${good.length} fixed, ${result.unresolved.length} still open`),
    el("p", { class: "meta" }, `Audit run ${run_id}`),
    tiles(result.after.counts_by_severity, result.before.counts_by_severity),
    ...unread(result.before.errors),
  ];
  if (good.length) nodes.push(el("h2", {}, "Fixes to review"), ...good.map(patch));
  if (changed.length) {
    nodes.push(el("div", { class: "row" }, ...changed.map(([path, text]) =>
      el("button", { type: "button", onclick: () => download(path.split("/").pop(), text) }, `Download ${path}`))));
  }
  if (bad.length) nodes.push(el("h2", {}, "Rejected fixes"), ...bad.map(patch));
  if (result.unresolved.length) nodes.push(el("h2", {}, "Still open"), ...result.unresolved.map(finding));
  $("results").replaceChildren(...nodes);
}

function showScan(result) {
  const n = result.findings.length;
  $("results").replaceChildren(
    el("h2", {}, n === 1 ? "1 finding" : `${n} findings`),
    el("p", { class: "meta" }, `${result.files_scanned} files checked in ${Math.max(1, Math.round(result.duration_ms))} ms`),
    tiles(result.counts_by_severity), ...unread(result.errors), ...result.findings.map(finding));
}

function showDrift(items) {
  $("drift-results").replaceChildren(
    el("h2", { class: "row" }, items.length ? `${items.length} drifted resource${items.length === 1 ? "" : "s"}` : "No drift in this plan"),
    ...items.map((d) => el("article", { class: "item" },
      el("div", { class: "head" }, el("h3", {}, `${d.address} was ${d.action}`), severity(d.severity)),
      ...d.changes.map((c) => el("p", {}, el("code", {}, `${c.path}: ${JSON.stringify(c.before)} → ${JSON.stringify(c.after)}`))),
      el("p", { class: "meta" }, d.advice))));
}

// Audit trail

async function loadAudit() {
  const [state, runs] = await Promise.all([api("/api/lineage/verify"), api("/api/runs")]);
  $("chain").textContent = state.valid ? `The hash chain is intact across ${state.events} events.`
    : `The hash chain is broken at event ${state.broken_at}. Someone changed or removed a record.`;
  $("run-detail").replaceChildren();
  $("runs").replaceChildren(...runs.map((r) => el("tr", {},
    el("td", {}, new Date(r.ts).toLocaleString()), el("td", {}, r.target || ""),
    el("td", { class: "num" }, String(r.found)), el("td", { class: "num" }, String(r.patches)),
    el("td", { class: "num" }, r.remaining === null ? "–" : String(r.remaining)),
    el("td", {}, el("button", { type: "button", onclick: (e) => busy(e.target, () => loadRun(r.run_id)) }, r.run_id)))));
  if (!runs.length) $("runs").append(el("tr", {}, el("td", { colspan: "6" }, "No runs yet.")));
}

async function loadRun(id) {
  const events = await api(`/api/runs/${encodeURIComponent(id)}`);
  const patches = events.filter((e) => e.kind === "patch").map((e) => patch(e.payload));
  const found = events.find((e) => e.kind === "scan").payload.findings;
  $("run-detail").replaceChildren(el("h2", {}, `Run ${id}`),
    el("p", { class: "meta" }, `Events ${events[0].seq} to ${events.at(-1).seq}. Last hash ${events.at(-1).hash}`),
    ...(patches.length ? patches : found.map(finding)));
  $("run-detail").scrollIntoView({ block: "start" });
}

// Start

async function connect() {
  const { models } = await api("/api/config");
  $("login").hidden = true;
  $("use-llm").disabled = !models.length;
  $("llm-label").textContent = models.length ? `Ask ${models[0]} on Nebius when there is no built-in fix`
    : "Model fixes are off: set NEBIUS_API_KEY on the server";
}

document.querySelectorAll("nav button").forEach((button) => button.addEventListener("click", () => {
  document.querySelectorAll("nav button").forEach((b) => b.removeAttribute("aria-current"));
  button.setAttribute("aria-current", "page");
  document.querySelectorAll("main").forEach((m) => { m.hidden = m.id !== button.dataset.view; });
  say("");
  if (button.dataset.view === "audit") loadAudit().catch((e) => say(e.message));
}));
$("login").addEventListener("submit", (e) => {
  e.preventDefault();
  sessionStorage.setItem("vshield-token", $("token").value);
  say("");
  connect().catch((error) => say(error.message));
});
$("pick").onclick = () => $("file-input").click();
$("pick-folder").onclick = () => $("folder-input").click();
$("pick-plan").onclick = () => $("plan-input").click();
$("file-input").onchange = $("folder-input").onchange = (e) => readPicked(e.target);
$("sample").onclick = () => setFiles({ ...SAMPLE });
$("remove").onclick = () => { delete files[current]; show(Object.keys(files)[0] || null); };
$("file-list").onchange = (e) => show(e.target.value);
$("path").onchange = savePath;
$("content").oninput = () => { if (current) files[current] = $("content").value; };
$("heal").onclick = (e) => busy(e.target, async () => showHeal(await api("/api/heal", { ...payload(), use_llm: $("use-llm").checked })));
$("scan").onclick = (e) => busy(e.target, async () => showScan(await api("/api/scan", payload())));
$("threats").onclick = (e) => busy(e.target, async () => download("threat-model.md", await api("/api/threat-model", payload())));
$("plan-input").onchange = async (e) => {
  const [file] = e.target.files;
  e.target.value = "";
  say("");
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const encoding = bytes[0] === 0xff && bytes[1] === 0xfe ? "utf-16le" : "utf-8"; // PowerShell redirects as UTF-16
    let plan;
    try { plan = JSON.parse(new TextDecoder(encoding).decode(bytes)); } catch { throw new Error("That file is not JSON."); }
    showDrift(await api("/api/drift", plan));
  } catch (error) { say(error.message); }
};
show(null);
connect().catch((e) => say(e.message));
