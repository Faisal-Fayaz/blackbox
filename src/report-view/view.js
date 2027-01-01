"use strict";
const $ = id => document.getElementById(id);
const esc = value => String(value ?? "").replace(/[&<>"']/g, ch => ({
  "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"
})[ch]);
const paths = {
  sliders:"M4 7h8m4 0h4M4 17h4m4 0h8M12 4h4v6h-4zM8 14h4v6H8z",
  keyboard:"M3 5h18v14H3zM6 9h.2M10 9h.2M14 9h.2M18 9h.2M6 12h.2M10 12h.2M14 12h.2M18 12h.2M8 15h8",
  shield:"M12 2 3.8 5v6q0 7 8.2 11 8.2-4 8.2-11V5Z M8.5 11.5l2.5 2.6 4.8-5",
  policy:"M12 2 3.8 5v6q0 7 8.2 11 8.2-4 8.2-11V5Z M12 7v5m0 3v.1",
  close:"M6 6l12 12M6 18 18 6",
  chevron:"m9 6 6 6-6 6", up:"m6 15 6-6 6 6", down:"m6 9 6 6 6-6",
  search:"M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6",
  expand:"m7 7 5-5 5 5M7 17l5 5 5-5", collapse:"m7 3 5 5 5-5M7 21l5-5 5 5",
  file:"M5 2h9l5 5v15H5ZM14 2v6h5M9 13h6m-6 4h4",
  edit:"M13 4H5a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h13a2 2 0 0 0 2-2v-7M17 3l4 4-10 10-5 1 1-5ZM15 5l4 4",
  alert:"M12 3 1.8 21h20.4ZM12 9v5m0 3v.1",
  error:"M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM12 7v6m0 4v.1",
  retry:"M4 4v6h6M4.2 10a8 8 0 1 1 1 7",
  globe:"M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM2 12h20M12 2q-8 10 0 20 8-10 0-20",
  terminal:"M4 4h16v16H4zM8 9l3 3-3 3m5 0h3",
  check:"m5 12 4 4L19 6", code:"m7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16",
  lock:"M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3",
  link:"m10 14 4-4m-4-3 3.5-3.5a5 5 0 0 1 7 7L17 14M7 10l-3.5 3.5a5 5 0 0 0 7 7L14 17",
  branch:"M6 3v13m12-8c0 6-12 3-12 9M9 19a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM21 5a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z",
  copy:"M9 9h12v12H9zM15 6V3H3v12h3",
  message:"M3 4h18v13H9l-6 4Z",
  layers:"m2 7 10-5 10 5-10 5ZM2 12l10 5 10-5M2 17l10 5 10-5",
  input:"M3 12h12m-5-5 5 5-5 5M15 4h6v16h-6", output:"M9 4H3v16h6m0-8h12m-5-5 5 5-5 5",
};
const icon = (name, size = 16) => '<svg aria-hidden="true" width="' + size + '" height="' + size +
  '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="' +
  paths[name] + '"/></svg>';
for (const el of document.querySelectorAll("[data-icon]")) el.insertAdjacentHTML("afterbegin", icon(el.dataset.icon, el.id === "keys" ? 19 : 16));

const { manifest, investigation: model, events, replaySummary: replay, branchDiff: branch, taintSummary: taint } = DATA;
const bySeq = new Map(events.map(e => [e.seq, e]));
const observations = new Map(), gaps = new Map();
function add(map, key, value) {
  if (!map.has(key)) map.set(key, []);
  map.get(key).push(value);
}
for (const o of model.observations) add(observations, o.seq, o);
for (const g of model.gaps) for (const seq of g.seqs) add(gaps, seq, g.reason);
const causal = new Set(["mcp.tool_call", "llm.call", "hook.event", "mcp.tools_list"]);
const paired = new Set(events.map(e => e.parentSeq).filter(Number.isInteger));
const names = {
  "session.start": "Session started", "session.end": "Session ended", "user.message": "User request",
  "workspace.snapshot": "Workspace snapshot", "llm.call": "Assistant", "mcp.initialize.request": "Initialize",
  "mcp.initialize.response": "Server ready", "mcp.tools_list": "List tools", "import.warning": "Import warning",
};
const title = e => e.tool || e.model || (Object.hasOwn(names, e.kind) ? names[e.kind] : e.kind);
const kind = e => ({
  "mcp.tool_call": "Tool call", "mcp.tool_call.request": "Tool request", "llm.call": "Model response",
  "user.message": "Message", "workspace.snapshot": "Snapshot",
})[e.kind] ?? e.kind;
function symbol(e) {
  if (failure(e)) return "error";
  if (e.workspaceDiffs?.length || /write|edit|patch/i.test(e.tool)) return "edit";
  if (/fetch|http|search/i.test(e.tool)) return "globe";
  if (e.kind === "llm.call" || e.kind === "user.message") return "message";
  if (e.tool) return "terminal";
  return "layers";
}
function failure(e) { return e.isError || e.policyEffect === "deny" || e.replay?.status === "errored"; }
const issue = e => failure(e) || e.replay?.status === "blocked" || e.incomplete || gaps.has(e.seq);
const impacted = e => e.replay && e.replay.status !== "unchanged";
const duration = e => e.durationMs == null ? "" : Number(e.durationMs).toFixed(2) + " ms";
function subtitle(e) {
  if (gaps.has(e.seq)) return gaps.get(e.seq)[0];
  if (e.kind === "mcp.tool_call.request") return "Request";
  if (e.processExitCode) return "Exit " + e.processExitCode;
  const args = e.payload?.arguments ?? {};
  return args.path ?? args.file_path ?? args.cmd ?? args.command ??
    (args.id != null ? (/issue/.test(e.tool) ? "Issue #" : "ID ") + args.id : null) ??
    args.target ?? e.payload?.text ?? (e.summary !== e.tool ? e.summary : null) ?? kind(e);
}
const tests = {
  all: () => true, causal: e => causal.has(e.kind) || e.incomplete,
  impacted, errors: issue, files: e => e.workspaceDiffs?.length,
  retries: e => model.steps[e.seq].retryOf != null,
};
const jumps = [
  ["errors", "Problems", "error", "red", "F"], ["files", "Files", "file", "green", "C"], ["retries", "Retries", "retry", "blue", "R"],
];
for (const [key, text, glyph, color, hotkey] of jumps) {
  const n = events.filter(tests[key]).length;
  const button = document.createElement("button");
  button.className = color;
  button.disabled = !n;
  button.title = "Next " + ({errors:"failure or incomplete event",files:"file change",retries:"possible retry"})[key] + " (" + hotkey + ")";
  button.innerHTML = icon(glyph, 14) + text + " <b>" + n + "</b>";
  button.addEventListener("click", () => jump(key));
  $("jumps").append(button);
}

const main = observations.get(model.focusSeq) ?? [];
const featured = main.find(o => o.text === model.summary) ?? main[0];
const focus = bySeq.get(model.focusSeq);
const categories = {
  error: ["error","Recorded failure"], workspace: ["edit","Workspace change"],
  taint: ["alert","Security finding"], policy: ["policy","Policy decision"],
};
const [glyph, label] = categories[featured?.kind] ?? (gaps.has(model.focusSeq) ? ["alert","Incomplete recording"] : ["layers","Run overview"]);
$("run").textContent = manifest.runId;
$("source").textContent = DATA.demo ? "Synthetic demo" : model.source.label;
$("integrity").innerHTML = DATA.verify.ok ? icon("shield") + "Integrity verified" : icon("error") + "Verification failed";
$("integrity").classList.toggle("bad", !DATA.verify.ok);
$("category").innerHTML = icon(glyph) + esc(featured?.basis === "simulated" ? "Policy simulation" :
  featured?.basis === "inferred" && featured.kind === "error" ? "Inferred failure" : label) +
  (focus ? '<button class="quiet" data-jump="' + focus.seq + '">#' + focus.seq + "</button>" : "");
$("headline").textContent = DATA.demo ? DATA.demo.incident.replace(/^#\d+\s+write_file changed /, "").replace(" from ", " changed from ") : model.summary;
$("context").textContent = DATA.demo
  ? "Issue #42 requested a retry fix. The recorded write changed the authentication mode."
  : (featured?.basis === "simulated" ? "Applied to the recorded call. Later steps may become stale." :
    model.counts.calls + " tool calls · " + model.counts.edits + " file changes · " + model.source.label);
$("privacy").innerHTML = icon("lock", 13) + (DATA.demo ? "Synthetic demo · Local recording · No external requests" :
  "Private report · Review prompts, paths, file contents and metadata before sharing.");
$("suggestion").innerHTML = icon(model.suggestion.spec ? "code" : "terminal") +
  (model.suggestion.spec ? "View check" : esc(model.suggestion.title));

function notice(text, action, id) {
  $("notices").insertAdjacentHTML("beforeend", '<div class="notes">' + icon("alert") + "<span>" + esc(text) +
    '</span><button class="quiet" id="' + id + '">' + esc(action) + "</button></div>");
}
if (model.gaps.length) {
  const reasons = [...new Set(model.gaps.map(g => g.reason))];
  const snapshots = reasons.find(r => /workspace snapshot/.test(r));
  const first = reasons.find(r => r !== snapshots);
  notice([snapshots, first].filter(Boolean).join(" · ").slice(0, 240), "Coverage", "coverage");
  $("coverage").onclick = () => $("details").click();
}
if (taint?.findings?.length) {
  notice("TAINT " + taint.findingCount + " · " + taint.findings[0].summary.slice(0, 150), "Findings", "findings");
  $("findings").onclick = () => showModal("Security findings", taint.findings.map(f =>
    '<button class="outline" data-jump="' + f.sinkSeq + '">#' + f.sinkSeq + " · " + esc(f.severity) +
    " " + esc(f.owasp?.join(", ")) + "</button><p>" + esc(f.summary) + "</p>").join(""));
}

const tape = $("tape"), search = $("search"), filter = $("filter-status");
const PAGE = 80;
let selected = fromHash() ?? model.focusSeq;
let page = 0, visible = [], expanded = false;
let rows = [];
const toggled = new Set(), openRepeats = new Set();
const index = new Map();
const firstActivity = events.findIndex(e => causal.has(e.kind) && e.kind !== "mcp.tools_list" || e.kind === "user.message");
const hasTurns = model.steps.some(step => step.turn);
const repeated = new Map();
for (const e of events) {
  const prev = events[e.seq - 1];
  if (prev && tests.retries(e) && model.steps[e.seq].retryOf === prev.seq &&
      !issue(e) && !tests.files(e) && !impacted(e) && model.steps[e.seq].turn === model.steps[prev.seq].turn) {
    repeated.set(e.seq, repeated.get(prev.seq) ?? prev.seq);
  }
}
function group(e) {
  const turn = model.steps[e.seq].turn;
  if (turn) return "Turn " + turn;
  if (firstActivity > 0 && e.seq < firstActivity) return "Setup";
  if (!hasTurns && (e.kind === "session.end" || e.kind === "workspace.snapshot" && e.summary.startsWith("end"))) return "Session end";
  return "Activity";
}
function fromHash() {
  const hit = location.hash.match(/^#event-(\d+)$/);
  return hit && bySeq.has(+hit[1]) ? +hit[1] : null;
}
function matches(e, q) {
  if (!tests[filter.value](e)) return false;
  if (!q) return true;
  if (!index.has(e.seq)) {
    index.set(e.seq, ["#" + e.seq, title(e), e.kind, e.summary, JSON.stringify(e.payload),
      ...(e.workspaceDiffs ?? []).map(f => f.path)].join(" ").toLowerCase());
  }
  return index.get(e.seq).includes(q);
}
function refilter() {
  const q = search.value.trim().toLowerCase();
  visible = events.filter(e => matches(e, q));
  page = 0;
  if (!visible.some(e => e.seq === selected)) selected = visible[0]?.seq ?? null;
  draw(true);
}
function rowHtml(e) {
  const status = failure(e) ? '<strong class="red">Failed</strong>' :
    e.incomplete || gaps.has(e.seq) ? '<strong class="amber">Incomplete</strong>' :
    e.replay?.status === "blocked" ? '<strong class="amber">Would block</strong>' :
    tests.retries(e) ? '<strong class="blue">Retry?</strong>' :
    impacted(e) ? '<strong class="amber">' + esc(e.replay.status.replaceAll("_"," ")) + "</strong>" : "";
  return '<button type="button" class="row' + (selected === e.seq ? " active" : "") + '" id="event-' + e.seq +
    '" data-seq="' + e.seq + '"' + (selected === e.seq ? ' aria-current="true"' : "") + '>' +
    '<span class="seq">#' + e.seq + '</span><span class="sym">' + icon(symbol(e), 17) + '</span>' +
    '<span style="min-width:0"><span class="name">' + esc(title(e)) + '</span><span class="sub">' +
    esc(String(subtitle(e)).slice(0, 140)) + '</span></span><span class="end">' + esc(duration(e)) + status + "</span></button>";
}
function draw(reveal = false) {
  const filtering = Boolean(search.value.trim() || filter.value !== "all");
  if (reveal && selected != null) page = Math.max(0, Math.floor(visible.findIndex(e => e.seq === selected) / PAGE));
  const chunk = visible.slice(page * PAGE, (page + 1) * PAGE);
  const groups = new Map();
  for (const e of chunk) add(groups, group(e), e);
  rows = [];
  let html = "";
  for (const [name, list] of groups) {
    const key = list[0].seq;
    const normal = expanded || filtering || !(name === "Setup" || name === "Session end");
    const open = normal !== toggled.has(key) || reveal && list.some(e => e.seq === selected);
    if (reveal && open && list.some(e => e.seq === selected)) {
      if (normal) toggled.delete(key); else toggled.add(key);
    }
    html += '<button class="group" data-group="' + key + '" aria-expanded="' + open + '">' + icon("chevron", 14) +
      esc(name) + '<span class="mono">' + list.length + (list.length === 1 ? " event" : " events") + "</span></button>";
    if (!open) continue;
    const counts = new Map();
    for (const e of list) {
      const base = repeated.get(e.seq);
      if (base != null && base >= key) counts.set(base, (counts.get(base) ?? 0) + 1);
    }
    const detail = expanded || filtering;
    for (const e of list) {
      if (!detail && e.seq !== selected && (paired.has(e.seq) && e.kind === "mcp.tool_call.request" && !issue(e))) continue;
      const base = repeated.get(e.seq);
      if (!detail && counts.has(base) && !openRepeats.has(base) && selected !== e.seq) continue;
      rows.push(e);
      html += rowHtml(e);
      if (!detail && counts.has(e.seq)) html += '<button class="repeat" data-repeat="' + e.seq +
        '" aria-expanded="' + openRepeats.has(e.seq) + '">' + (openRepeats.has(e.seq) ? "Hide" : "Show") +
        " " + counts.get(e.seq) + " repeated calls</button>";
    }
  }
  tape.innerHTML = html || '<div class="empty">No matching events</div>';
  $("count").textContent = filtering ? visible.length + " / " + events.length : events.length;
  $("expand").innerHTML = icon(expanded ? "collapse" : "expand", 14) + (expanded ? "Compact" : "Expand all");
  $("expand").setAttribute("aria-label", expanded ? "Compact timeline" : "Expand all events");
  $("pages").hidden = visible.length <= PAGE;
  $("pages").innerHTML = '<button class="quiet" data-page="-1" ' + (page ? "" : "disabled") + '>Previous</button>' +
    (page+1) + " / " + Math.ceil(visible.length/PAGE) + '<button class="quiet" data-page="1" ' +
    ((page+1)*PAGE >= visible.length ? "disabled" : "") + ">Next</button>";
  if (reveal) {
    inspect();
    const current = $("event-" + selected);
    if (current) {
      const top = current.getBoundingClientRect().top - tape.getBoundingClientRect().top;
      if (top < 0 || top + current.offsetHeight > tape.clientHeight) tape.scrollTop += top - (tape.clientHeight-current.offsetHeight)/2;
    }
  }
}

function info(entries) {
  return "<dl>" + entries.filter(([,value]) => value != null && value !== "").map(([key,value]) =>
    "<dt>" + esc(key) + "</dt><dd>" + esc(value) + "</dd>").join("") + "</dl>";
}
function preview(value, limit = 3200) {
  const text = typeof value === "string" ? value : JSON.stringify(value, null, 2) ?? "";
  return esc(text.length > limit ? text.slice(0, limit) + "\n… Preview shortened" : text);
}
function box(label, glyph, value, cls = "") {
  return '<div class="data-box"><h3>' + icon(glyph) + esc(label) + '</h3><pre class="' + cls + '">' + preview(value) + "</pre></div>";
}
function note(heading, message, type = "", glyph = "policy") {
  return '<div class="callout ' + type + '">' + icon(glyph, 18) + "<div><strong>" + esc(heading) +
    "</strong>" + (message ? "<p>" + esc(message) + "</p>" : "") + "</div></div>";
}
function details(title, content) {
  return "<details><summary>" + icon("chevron",14) + esc(title) + "</summary>" + content + "</details>";
}
function patch(ch) {
  const diff = ch.diff;
  let html = '<section class="panel"><div class="file-title">' + icon("file") + "<code>" + esc(ch.path) +
    '</code><span class="spacer"></span><span class="mono">' + esc(ch.status) + "</span>";
  if (diff) html += '<span class="mono green">+' + esc(diff.added) + '</span><span class="mono red">−' + esc(diff.removed) + "</span>";
  html += '</div><div class="patch">';
  if (!diff?.hunks?.length) html += '<div class="empty">File metadata only. No text diff available.</div>';
  for (const h of diff?.hunks ?? []) {
    const mark = h.op === "add" ? "+" : h.op === "del" ? "−" : "";
    html += '<div class="diff ' + esc(h.op) + '"><span>' + esc(h.lineA) + "</span><span>" + esc(h.lineB) +
      "</span><b>" + mark + "</b><code>" + preview(h.op === "gap" ? "…" : h.text, 1000) + "</code></div>";
  }
  return html + "</div></section>";
}
function inspect() {
  const event = bySeq.get(selected);
  const head = $("event-head"), panel = $("inspector");
  panel.parentElement.scrollTop = 0;
  if (!event) {
    head.innerHTML = "<h2>Event inspector</h2>";
    panel.innerHTML = '<div class="empty">' + (events.length ? "Try another search or filter." : "This recording has no events.") + "</div>";
    return;
  }
  const e = event, payload = e.payload ?? {};
  const at = visible.indexOf(e);
  head.innerHTML = '<div class="event-title"><span class="sym green">' + icon(symbol(e), 20) +
    '</span><div><h2>' + esc(title(e)) + '</h2><div class="meta"><span class="mono">#' + e.seq +
    "</span> · " + esc(kind(e)) + (duration(e) ? " · " + duration(e) : "") +
    (e.sourceLine ? " · line " + esc(e.sourceLine) : "") + "</div></div></div>" +
    '<span class="spacer"></span><button class="icon" id="permalink" aria-label="Copy event link" title="Copy event link">' + icon("link") +
    '</button><span class="divider"></span><button class="icon" data-move="-1" title="Previous event (↑)" aria-label="Previous event" ' +
    (at === 0 ? "disabled" : "") + ">" + icon("up") + '</button><button class="icon" data-move="1" title="Next event (↓)" aria-label="Next event" ' +
    (at >= visible.length - 1 ? "disabled" : "") + ">" + icon("down") + "</button>";
  let html = "";
  if (gaps.has(e.seq)) html += note("Incomplete evidence", gaps.get(e.seq).join(" · "), "", "alert");
  for (const o of observations.get(e.seq) ?? []) {
    if (o.kind === "error" || o.kind === "policy" && o.basis === "recorded") {
      const heading = o.basis === "inferred" ? "Inferred from process output" :
        o.kind === "policy" ? "Recorded policy denial" : "Recorded failure";
      html += note(heading, o.text + (o.policyRule ? " Rule " + o.policyRule : ""), "problem", "error");
    } else if (o.kind === "retry") html += note("Inferred retry", o.text, "info", "retry");
  }
  for (const ch of e.workspaceDiffs ?? []) html += patch(ch);
  if (e.concurrent) html += note("Concurrent calls", "Other calls were in progress during this change. The writer is uncertain.", "info", "branch");
  if (e.replay?.verdict) {
    const v = e.replay.verdict;
    const effect = { deny: "Would block", ask: "Would ask", allow: "Would allow" }[v.after] ?? v.after;
    html += note("Policy simulation · " + effect, [v.rule, v.reason].filter(Boolean).join(" — "), v.after === "deny" ? "" : "info");
  } else if (impacted(e)) {
    html += note("Simulation · " + e.replay.status.replaceAll("_"," "), e.replay.note || "This event differs from the recording under the proposed intervention.", "info", "branch");
  }
  for (const f of taint?.findings ?? []) {
    if (![f.sourceSeq, f.viaLlmSeq, f.sinkSeq].includes(e.seq)) continue;
    html += note("Security finding · " + f.severity + " · " + (f.owasp ?? []).join(", "), f.summary, "problem", "alert");
    html += details("Finding evidence", "<pre>" + preview(f) + "</pre>");
  }
  if (e.kind === "mcp.tool_call" || e.kind === "mcp.tool_call.request") {
    let result = payload.result ?? payload.error;
    if (result?.content?.length && result.content.every(b => b?.type === "text")) result = result.content.map(b => b.text).join("\n");
    const pairedRequest = paired.has(e.seq) && e.kind === "mcp.tool_call.request";
    if (pairedRequest) result = "See the paired response at #" + events.find(other => other.parentSeq === e.seq).seq + ".";
    html += '<div class="io">' + box("Arguments", "input", payload.arguments ?? "Arguments unavailable") +
      box(e.isError ? "Error" : "Result", "output", result ?? "No recorded result", e.isError ? "red" : "result") + "</div>";
  } else if (e.payload != null) {
    html += box(kind(e), "message", payload.text ?? payload.response?.text ?? e.payload);
  } else if (!html) html += box("Recorded event", "layers", e.summary || e.kind);
  if (e.replay?.diffs?.length) html += details("Simulation diff", "<pre>" + preview(e.replay.diffs) + "</pre>");
  html += details("Event details", info([
    ["Event", e.kind], ["Recorded", e.ts ?? "Time unavailable"], ["Hash",e.hash], ["Source",e.sourceId],
    ["Turn",e.turnId], ["Call ID", e.causedByToolCallId], ["Request",e.parentSeq == null ? null : "#" + e.parentSeq],
    ["Exit",e.processExitCode == null ? null : e.processExitCode + " · " + e.exitCodeSource],
    ["Policy",e.policyEffect],["Rule",e.policyRule],
    ["Model link", e.causedByLlmSeq == null ? null : (e.correlationMatch === "exact_tool_call" ? "caused by recorded tool request" : "inferred association") + " · #" + e.causedByLlmSeq],
  ]) + (e.parentSeq == null ? "" : '<button class="quiet" data-jump="' + esc(e.parentSeq) + '">View request #' + esc(e.parentSeq) + "</button>"));
  html += '<details id="raw"><summary>' + icon("chevron",14) + "Raw JSON</summary><pre></pre></details>";
  panel.innerHTML = html;
  $("raw").addEventListener("toggle", () => {
    if ($("raw")?.open) $("raw").querySelector("pre").textContent = JSON.stringify(e, null, 2);
  });
}

function select(seq, reset = false, focusRow = false) {
  const e = bySeq.get(seq);
  if (!e) return;
  if (reset || !visible.includes(e)) {
    search.value = "";
    filter.value = "all";
    visible = events;
  }
  selected = seq;
  history.replaceState(null, "", "#event-" + selected);
  draw(true);
  if (focusRow) $("event-" + selected)?.focus({ preventScroll: true });
}
function move(direction) {
  const current = bySeq.get(selected);
  const e = visible[visible.indexOf(current) + direction];
  if (e) select(e.seq, false, true);
}
function jump(key) {
  const candidates = events.filter(tests[key]);
  if (!candidates.length) return;
  select((candidates.find(e => e.seq > selected) ?? candidates[0]).seq, true, true);
}
function toggle(set, id) { if (!set.delete(id)) set.add(id); }

let timer;
function announce(message) {
  clearTimeout(timer);
  $("live").textContent = message;
  timer = setTimeout(() => { $("live").textContent = ""; }, 2500);
}
async function copy(text, trigger) {
  try { await navigator.clipboard.writeText(text); }
  catch {
    const temp = document.createElement("textarea");
    temp.value = text;
    ($("modal").open ? $("body") : document.body).append(temp);
    temp.select();
    const ok = document.execCommand("copy");
    temp.remove();
    if (!ok) {
      if (text.startsWith("file:")) location.hash = "event-" + selected;
      trigger.textContent = "Select and copy manually";
      return;
    }
  }
  if ($("modal").open) trigger.textContent = "Copied";
  else announce("Event link copied");
}

function showModal(name, html, wide = false) {
  $("modal-title").textContent = name;
  $("modal").classList.toggle("wide", wide);
  $("body").innerHTML = html;
  $("modal").showModal();
  $("modal").scrollTop = 0;
}
$("close").onclick = () => $("modal").close();
$("modal").onclick = e => {
  if (e.target === $("modal") && !e.target.contains(e.target.ownerDocument.elementFromPoint(e.clientX, e.clientY))) $("modal").close();
};
$("suggestion").onclick = () => {
  const s = model.suggestion;
  const text = s.spec ? JSON.stringify(s.spec, null, 2) : s.command;
  showModal(s.title, "<p>" + esc(s.detail) + "</p><pre>" + esc(text) + '</pre><button class="primary" id="copy">' +
    icon("copy") + (s.spec ? "Copy check" : "Copy command") + "</button>");
  $("copy").onclick = e => copy(text, e.currentTarget);
};
$("keys").onclick = () => showModal("Keyboard shortcuts", info([
  ["↑ / ↓", "Previous or next event"], ["/", "Search events"], ["F", "Next failure, blocked call or gap"],
  ["C", "Next file change"], ["R", "Next possible retry"], ["?", "Show shortcuts"], ["Escape", "Dismiss or clear search"],
]));
$("details").onclick = () => {
  const sig = DATA.signatureSummary;
  const trust = !sig ? "No signature" : sig.verified ? "SIGNED AND VERIFIED" : sig.matchesRoot ? "Present · unverified" : "Stale or invalid";
  const scope = [...new Set(model.gaps.map(g => g.reason))];
  showModal("Run details", info([
    ["Recording", manifest.runId], ["Source",model.source.label], ["Integrity", DATA.verify.ok ? "Verified" : "Failed"],
    ["Root",DATA.verify.rootHash], ["Signature",trust], ["Key",sig?.publicKeyFingerprint],
    ["Events", events.length], ["Tool calls",model.counts.calls], ["File changes",model.counts.edits],
    ["Blobs",manifest.blobs], ["Redactions",manifest.redactions], ["Estimated cost",DATA.costSummary?.formatted],
    ["Snapshots",model.capabilities.completeWorkspace ? "Start and end captured" : model.capabilities.snapshots ? "Partial" : "Unavailable"],
    ["Replay",replay ? replay.recipe.name + " · " + (replay.diverged ? "diverged" : "unchanged") + " · " + replay.blastRadius.totalImpacted + " impacted events" : null],
    ["Audit",taint?.status?.replaceAll("_"," ")],
  ]) + "<p>" + esc(model.source.limit) + "</p>" + (model.capabilities.snapshots ?
    "<p>Snapshots cover the selected workspace at capture times. Excluded files, concurrent edits and changes between snapshots can limit attribution.</p>" : "") +
    (DATA.importScope ? "<p>" + esc(DATA.importScope) + "</p>" : "") +
    scope.map(s => "<p>" + esc(s) + "</p>").join(""));
};
if (branch) {
  $("compare").hidden = false;
  $("compare").textContent = "Compare · " + branch.summary.different + " different";
  $("compare").onclick = () => {
    const steps = branch.steps.filter(s => s.status !== "identical" || s.ambiguous);
    showModal("Branch comparison", "<p>" + esc(branch.runA.runId) + " → " + esc(branch.runB.runId) +
      " · " + branch.summary.equal + " equal · " + branch.summary.different + " different · " +
      branch.summary.ambiguous + " ambiguous</p>" + steps.map(s => {
        const label = (s.toolA ?? s.toolB ?? s.tool ?? s.kind ?? s.kindA ?? s.kindB) +
          " · " + s.status + (s.ambiguous ? " · ambiguous match" : "") + " · " + s.match;
        const refs = (s.seqA == null ? "—" : "#" + s.seqA) + " → " + (s.seqB == null ? "—" : "#" + s.seqB);
        return '<button class="outline" ' + (s.seqA == null ? "disabled" : 'data-jump="' + s.seqA + '"') +
          ">" + esc(refs + "  " + label) + "</button>" + (s.diffs ? "<pre>" + preview(s.diffs) + "</pre>" : "");
      }).join(""), true);
  };
}
document.addEventListener("click", e => {
  const button = e.target.closest("button");
  if (!button) return;
  const data = button.dataset;
  if (data.jump != null) {
    $("modal").close();
    select(+data.jump, true, true);
  } else if (data.seq != null) select(+data.seq, false, true);
  else if (data.move != null) move(+data.move);
  else if (data.page != null) select(visible[(page + +data.page) * PAGE].seq, false, true);
  else if (data.group != null || data.repeat != null) {
    const key = data.group != null ? "group" : "repeat";
    toggle(key === "group" ? toggled : openRepeats, +data[key]);
    draw();
    tape.querySelector("[data-" + key + '="' + data[key] + '"]')?.focus({preventScroll:true});
  } else if (button.id === "permalink") copy(location.href.split("#")[0] + "#event-" + selected, button);
});
$("expand").onclick = () => {
  expanded = !expanded;
  toggled.clear();
  openRepeats.clear();
  draw(true);
};
search.addEventListener("input", refilter);
filter.addEventListener("change", refilter);
window.addEventListener("hashchange", () => select(fromHash() ?? model.focusSeq, true));
document.addEventListener("keydown", e => {
  if ($("modal").open || e.altKey || e.metaKey || e.ctrlKey) return;
  if (e.key === "Escape") {
    search.value = ""; filter.value = "all"; search.blur(); refilter(); return;
  }
  if (e.target === search || e.target === filter) return;
  const key = e.key.toLowerCase();
  if (key === "/") search.focus();
  else if (key === "?") $("keys").click();
  else if (key === "arrowup" || key === "arrowdown") move(key === "arrowup" ? -1 : 1);
  else {
    const shortcut = jumps.find(j => j[4].toLowerCase() === key);
    if (!shortcut) return;
    jump(shortcut[0]);
  }
  e.preventDefault();
});
visible = events;
draw(true);
