import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { shortHash, truncatePreview } from "./canonical.js";
import { estimateRunCost, formatUsd } from "./cost.js";
import { SIGNATURE_FILE } from "./signing.js";
import { analyzeTaint } from "./taint.js";
import { diffWorkspaceSnapshots, formatUnifiedDiff } from "./workspace.js";

export function formatVerifyText(dir, result) {
  if (result.ok) {
    return [
      `OK  ${dir}`,
      `    events:   ${result.eventCount}`,
      `    blobs:    ${result.blobCount}`,
      `    rootHash: ${result.rootHash}`,
    ].join("\n");
  }
  return [
    `FAIL ${dir}`,
    ...result.errors.map((e) => `    - ${e}`),
  ].join("\n");
}

export function formatInspectText(reader) {
  const m = reader.manifest;
  const events = reader.readEvents();
  const lines = [
    `Cassette: ${m.runId}`,
    `  path:       ${reader.dir}`,
    `  mode:       ${m.mode}`,
    `  started:    ${m.startedAt}`,
    `  finished:   ${m.finishedAt ?? "(open)"}`,
    `  events:     ${m.eventCount}`,
    `  blobs:      ${m.blobs}`,
    `  redactions: ${m.redactions}`,
    `  rootHash:   ${shortHash(m.rootHash, 16)}`,
  ];
  if (m.command) lines.push(`  command:    ${m.command}`);
  if (m.label) lines.push(`  label:      ${m.label}`);
  const cost = estimateRunCost(reader);
  if (cost.estimatedCostUsd !== null) {
    lines.push(`  est. cost:  ${formatUsd(cost.estimatedCostUsd)} (${cost.inputTokens} in / ${cost.outputTokens} out tok)`);
  }
  lines.push("");
  lines.push("Timeline:");
  for (const ev of events) {
    const dur = ev.durationMs !== undefined ? `${ev.durationMs.toFixed(1)}ms` : "";
    const detail = summarizeEvent(ev);
    const errFlag = ev.isError ? " [ERR]" : "";
    const llmFlag = ev.causedByLlmSeq !== undefined ? ` [← llm#${ev.causedByLlmSeq}]` : "";
    const wsFlag = ev.workspaceDelta?.changedCount
      ? ` [Δ ${ev.workspaceDelta.changedCount} file(s)]`
      : "";
    lines.push(
      `  #${String(ev.seq).padStart(3, " ")}  ${ev.kind.padEnd(23, " ")} ${dur.padStart(8, " ")}  ${detail}${llmFlag}${errFlag}${wsFlag}`,
    );
  }
  return lines.join("\n");
}

export function formatReplayText(report) {
  if (!report.ok) {
    return [
      `BASELINE FAILED — replay halted`,
      `  run: ${report.baseline.runId}`,
      ...report.baseline.errors.map((e) => `  - ${e}`),
    ].join("\n");
  }

  const lines = [
    `Replay: ${report.recipe.name}`,
    `  baseline:   ${report.baseline.runId} (verified, ${report.baseline.eventCount} events, root ${shortHash(report.baseline.rootHash)})`,
    `  verdict:    ${report.diverged ? "DIVERGED" : "UNCHANGED"}`,
  ];

  if (report.firstDivergence) {
    const fd = report.firstDivergence;
    lines.push(
      `  first diff: seq #${fd.seq} (${fd.kind}${fd.tool ? `:${fd.tool}` : ""}) -> ${fd.status.toUpperCase()}`,
    );
    for (const d of fd.diffs.slice(0, 6)) {
      lines.push(`    ${d.path}: ${d.kind} ${formatDiffPair(d)}`);
    }
  }

  const br = report.blastRadius;
  lines.push("");
  lines.push(
    `Blast radius: ${br.totalImpacted} impacted (${br.modified} modified, ${br.blocked} blocked, ${br.errored} errored, ${br.cascadedStale} cascaded stale)`,
  );
  if (br.impactedWorkspacePaths.length > 0) {
    lines.push(`Impacted files: ${br.impactedWorkspacePaths.join(", ")}`);
    for (const row of report.timeline) {
      if (!row.workspaceDiffs || row.workspaceDiffs.length === 0) continue;
      for (const ch of row.workspaceDiffs) {
        if (ch.diff) {
          lines.push(`  [seq #${row.seq}] ${ch.status}: ${ch.path}`);
          lines.push(formatUnifiedDiff(ch, "    "));
        }
      }
    }
  }

  if (report.interventionsApplied.length > 0) {
    lines.push("");
    lines.push("Matched interventions:");
    for (const item of report.interventionsApplied) {
      lines.push(`  - seq #${item.seq} [${item.type}] ${item.tool ?? ""} — ${item.detail}`);
    }
  }

  return lines.join("\n");
}

export function formatReplayMarkdown(report) {
  if (!report.ok) {
    return `## Baseline verification failed\n\n${report.baseline.errors.map((e) => `- ${e}`).join("\n")}`;
  }
  const br = report.blastRadius;
  const lines = [
    `## blackbox replay: \`${report.recipe.name}\``,
    "",
    `- **Baseline:** \`${report.baseline.runId}\` (verified, ${report.baseline.eventCount} events, root \`${shortHash(report.baseline.rootHash)}\`)`,
    `- **Verdict:** ${report.diverged ? "**DIVERGED**" : "UNCHANGED"}`,
    `- **Blast radius:** ${br.totalImpacted} impacted (${br.modified} modified, ${br.blocked} blocked, ${br.errored} errored, ${br.cascadedStale} cascaded stale)`,
  ];
  if (report.firstDivergence) {
    const fd = report.firstDivergence;
    lines.push(
      `- **First divergence:** seq \`#${fd.seq}\` (\`${fd.kind}${fd.tool ? `:${fd.tool}` : ""}\`) → \`${fd.status}\``,
    );
  }
  if (br.impactedWorkspacePaths.length > 0) {
    lines.push(`- **Impacted files:** ${br.impactedWorkspacePaths.map((p) => `\`${p}\``).join(", ")}`);
  }
  lines.push("");
  lines.push("| seq | kind | target | status | detail |");
  lines.push("| ---: | --- | --- | --- | --- |");
  for (const row of report.timeline) {
    if (row.status === "unchanged" && row.kind !== "mcp.tool_call" && row.kind !== "llm.call" && row.kind !== "mcp.tools_list") {
      continue;
    }
    const detail = row.diffs.length > 0
      ? row.diffs.slice(0, 2).map((d) => `${d.path}: ${d.kind}`).join("; ")
      : row.note ?? "";
    lines.push(`| ${row.seq} | \`${row.kind}\` | ${row.tool ?? row.model ?? "—"} | \`${row.status}\` | ${detail} |`);
  }
  return lines.join("\n");
}

export function formatDiffText(diff) {
  if (!diff.ok) {
    return [
      "BASELINE FAILED — cannot diff tampered cassette(s)",
      ...(!diff.runA.ok ? diff.runA.errors.map((e) => `  runA: ${e}`) : []),
      ...(!diff.runB.ok ? diff.runB.errors.map((e) => `  runB: ${e}`) : []),
    ].join("\n");
  }
  const lines = [
    `Diff: ${diff.runA.runId}  vs  ${diff.runB.runId}`,
    `  verdict: ${diff.identical ? "IDENTICAL" : "DIFFERENT"} (${diff.summary.equal}/${diff.summary.total} causal events equal)`,
  ];
  if (diff.firstDivergence) {
    const fd = diff.firstDivergence;
    lines.push(`  first divergence: step #${fd.index} (${fd.status})`);
  }
  for (const step of diff.steps) {
    if (step.status === "identical") continue;
    lines.push(`  [${step.status.toUpperCase()}] step #${step.index} ${step.toolA ?? step.toolB ?? step.kind ?? step.kindA ?? step.kindB}`);
    if (step.diffs) {
      for (const d of step.diffs.slice(0, 5)) {
        lines.push(`      ${d.path}: ${d.kind} ${formatDiffPair(d)}`);
      }
    }
  }
  return lines.join("\n");
}

export function formatDiffMarkdown(diff) {
  if (!diff.ok) {
    return "## Cassette diff failed baseline verification";
  }
  const lines = [
    `## blackbox diff: \`${diff.runA.runId}\` vs \`${diff.runB.runId}\``,
    "",
    `- **Verdict:** ${diff.identical ? "IDENTICAL" : "**DIFFERENT**"} (${diff.summary.equal}/${diff.summary.total} causal events equal)`,
  ];
  if (diff.firstDivergence) {
    lines.push(`- **First divergence:** step \`#${diff.firstDivergence.index}\` (\`${diff.firstDivergence.status}\`)`);
  }
  lines.push("");
  lines.push("| step | status | A | B | diffs |");
  lines.push("| ---: | --- | --- | --- | --- |");
  for (const s of diff.steps) {
    lines.push(
      `| ${s.index} | \`${s.status}\` | ${s.toolA ?? s.tool ?? s.kindA ?? "—"} | ${s.toolB ?? s.tool ?? s.kindB ?? "—"} | ${s.diffs ? s.diffs.length : 0} |`,
    );
  }
  return lines.join("\n");
}

/**
 * Generate a self-contained instrument-panel HTML flight-recorder report
 * (zero external requests, monochrome chassis, single phosphor accent).
 */
export function renderHtmlReport(reader, replayReport = null, options = {}) {
  const verify = reader.verify();
  const events = reader.readEvents();
  const taintReport = options.taintReport !== undefined
    ? options.taintReport
    : (verify.ok ? analyzeTaint(reader) : null);
  const branchDiff = options.branchDiff ?? null;

  const enrichedEvents = events.map((ev, idx) => {
    let payload = null;
    try {
      payload = ev.payload !== undefined || ev.payloadRef ? reader.resolvePayload(ev) : null;
    } catch (err) {
      payload = { _loadError: err.message };
    }

    let workspaceDiffs = null;
    if (ev.workspaceDelta?.beforeRef && ev.workspaceDelta?.afterRef) {
      try {
        const before = reader.readBlobJson(ev.workspaceDelta.beforeRef);
        const after = reader.readBlobJson(ev.workspaceDelta.afterRef);
        workspaceDiffs = diffWorkspaceSnapshots(before, after, reader, { includeTextDiff: true });
      } catch {
        workspaceDiffs = null;
      }
    }

    const rRow = replayReport?.timeline?.[idx] ?? null;
    return {
      seq: ev.seq,
      ts: ev.ts,
      kind: ev.kind,
      tool: ev.tool ?? null,
      model: ev.model ?? null,
      durationMs: ev.durationMs ?? null,
      isError: Boolean(ev.isError),
      policyEffect: ev.policyEffect ?? null,
      policyRule: ev.policyRule ?? null,
      causedByLlmSeq: ev.causedByLlmSeq ?? null,
      causedByToolCallId: ev.causedByToolCallId ?? null,
      correlationMatch: ev.correlationMatch ?? null,
      summary: summarizeEvent(ev),
      hash: shortHash(ev.hash ?? "", 12),
      payload,
      workspaceDiffs,
      replay: rRow
        ? {
            status: rRow.status,
            verdict: rRow.verdict,
            diffs: rRow.diffs,
            note: rRow.note ?? null,
          }
        : null,
    };
  });

  const maxDuration = Math.max(
    1,
    ...enrichedEvents.map((e) => (typeof e.durationMs === "number" ? e.durationMs : 0)),
  );

  const cost = estimateRunCost(reader, options.priceTable);
  let signatureSummary = null;
  const sigPath = join(reader.dir, SIGNATURE_FILE);
  if (existsSync(sigPath)) {
    try {
      const sigDoc = JSON.parse(readFileSync(sigPath, "utf8"));
      signatureSummary = {
        algorithm: sigDoc.algorithm ?? "ed25519",
        publicKeyFingerprint: sigDoc.publicKeyFingerprint ?? null,
        signedAt: sigDoc.signedAt ?? null,
        matchesRoot:
          sigDoc.rootHash === verify.rootHash &&
          sigDoc.eventCount === verify.eventCount &&
          sigDoc.runId === reader.manifest.runId,
      };
    } catch {
      signatureSummary = { algorithm: "invalid", publicKeyFingerprint: null, signedAt: null, matchesRoot: false };
    }
  }

  const reportData = {
    manifest: reader.manifest,
    verify,
    maxDuration,
    costSummary: cost.estimatedCostUsd !== null ? { ...cost, formatted: formatUsd(cost.estimatedCostUsd) } : null,
    signatureSummary,
    taintSummary: taintReport && taintReport.ok ? taintReport : null,
    branchDiff: branchDiff && branchDiff.ok ? branchDiff : null,
    replaySummary: replayReport
      ? {
          ok: replayReport.ok,
          recipe: replayReport.recipe,
          diverged: replayReport.diverged,
          firstDivergence: replayReport.firstDivergence,
          blastRadius: replayReport.blastRadius,
          interventionsApplied: replayReport.interventionsApplied,
        }
      : null,
    events: enrichedEvents,
  };

  // Prevent closing </script> tags inside serialized JSON payloads.
  const safeJson = JSON.stringify(reportData).replace(/</g, "\\u003c");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>blackbox // ${escapeHtml(reader.manifest.runId)}</title>
<style>
  :root {
    --bg: #0c0e0f;
    --panel: #121517;
    --panel-2: #171b1e;
    --rule: #252c31;
    --rule-strong: #374147;
    --ink: #e8eef0;
    --muted: #8a98a0;
    --signal: #4af699;
    --warn: #f6c44a;
    --err: #f66a6a;
    --stale: #c792ea;
    --font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
    --font-sans: ui-sans-serif, system-ui, -apple-system, sans-serif;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: var(--font-sans);
    font-size: 13px;
    line-height: 1.45;
  }
  .mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding: 14px 20px;
    border-bottom: 1px solid var(--rule);
    background: var(--panel);
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .dot {
    width: 8px;
    height: 8px;
    background: var(--signal);
    display: inline-block;
  }
  .dot.fail { background: var(--err); }
  h1 {
    margin: 0;
    font-size: 14px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
  }
  .run-id { color: var(--muted); font-size: 12px; }
  .metrics {
    display: flex;
    flex-wrap: wrap;
    gap: 18px;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
  }
  .metrics strong {
    color: var(--ink);
    font-size: 12px;
    margin-left: 4px;
  }
  .banner {
    padding: 10px 20px;
    border-bottom: 1px solid var(--rule);
    background: var(--panel-2);
    display: flex;
    flex-wrap: wrap;
    gap: 16px;
    align-items: center;
    font-size: 12px;
  }
  .badge {
    display: inline-block;
    padding: 2px 6px;
    border: 1px solid var(--rule-strong);
    font-size: 10px;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    font-family: var(--font-mono);
  }
  .badge.ok { border-color: var(--signal); color: var(--signal); }
  .badge.modified { border-color: var(--warn); color: var(--warn); }
  .badge.blocked, .badge.errored { border-color: var(--err); color: var(--err); }
  .badge.cascaded_stale { border-color: var(--stale); color: var(--stale); }
  .controls {
    display: flex;
    gap: 10px;
    padding: 10px 20px;
    border-bottom: 1px solid var(--rule);
    background: var(--bg);
    align-items: center;
  }
  input[type="search"], select {
    background: var(--panel);
    color: var(--ink);
    border: 1px solid var(--rule);
    padding: 6px 10px;
    font-family: var(--font-mono);
    font-size: 12px;
  }
  input[type="search"] { flex: 1; max-width: 360px; }
  main {
    display: grid;
    grid-template-columns: minmax(340px, 46%) 1fr;
    min-height: calc(100vh - 140px);
  }
  @media (max-width: 900px) {
    main { grid-template-columns: 1fr; }
  }
  .tape {
    border-right: 1px solid var(--rule);
    overflow-y: auto;
    max-height: calc(100vh - 140px);
    scrollbar-width: thin;
    scrollbar-color: var(--rule-strong) var(--bg);
  }
  .tape::-webkit-scrollbar, .inspector::-webkit-scrollbar { width: 8px; height: 8px; }
  .tape::-webkit-scrollbar-track, .inspector::-webkit-scrollbar-track { background: var(--bg); }
  .tape::-webkit-scrollbar-thumb, .inspector::-webkit-scrollbar-thumb { background: var(--rule-strong); }
  .row {
    display: grid;
    grid-template-columns: 44px 1fr 78px;
    gap: 8px;
    align-items: center;
    padding: 9px 16px;
    border-bottom: 1px solid var(--rule);
    cursor: pointer;
    transition: background 120ms cubic-bezier(0.2, 0, 0, 1);
  }
  .row:hover { background: var(--panel); }
  .row.active {
    background: var(--panel-2);
    border-left: 2px solid var(--signal);
    padding-left: 14px;
  }
  .seq { color: var(--muted); font-size: 11px; }
  .kind { font-size: 12px; font-weight: 500; }
  .sub { color: var(--muted); font-size: 11px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin-top: 2px; }
  .bar-wrap { text-align: right; }
  .dur { font-size: 11px; color: var(--muted); }
  .bar {
    height: 2px;
    background: var(--rule);
    margin-top: 4px;
    position: relative;
  }
  .bar > i {
    display: block;
    height: 100%;
    background: var(--signal);
  }
  .row.status-blocked .bar > i, .row.status-errored .bar > i { background: var(--err); }
  .row.status-modified .bar > i { background: var(--warn); }
  .row.status-cascaded_stale .bar > i { background: var(--stale); }
  .inspector {
    padding: 18px 22px;
    overflow-y: auto;
    max-height: calc(100vh - 140px);
    scrollbar-width: thin;
    scrollbar-color: var(--rule-strong) var(--bg);
  }
  .section {
    border: 1px solid var(--rule);
    background: var(--panel);
    margin-bottom: 16px;
  }
  .section-head {
    padding: 8px 12px;
    border-bottom: 1px solid var(--rule);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    display: flex;
    justify-content: space-between;
  }
  pre {
    margin: 0;
    padding: 12px;
    overflow-x: auto;
    font-family: var(--font-mono);
    font-size: 12px;
    line-height: 1.5;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .diff-line { display: block; padding: 0 6px; }
  .diff-add { background: rgba(74, 246, 153, 0.12); color: var(--signal); }
  .diff-del { background: rgba(246, 106, 106, 0.12); color: var(--err); }
  .diff-gap { color: var(--muted); }
  .kv {
    display: grid;
    grid-template-columns: 140px 1fr;
    gap: 6px 12px;
    padding: 12px;
    font-size: 12px;
  }
  .kv dt { color: var(--muted); }
  .kv dd { margin: 0; font-family: var(--font-mono); word-break: break-all; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span id="status-dot" class="dot"></span>
    <div>
      <h1>BLACKBOX // FLIGHT RECORDER</h1>
      <div id="run-id" class="run-id mono"></div>
    </div>
  </div>
  <div id="metrics" class="metrics mono"></div>
</header>
<div id="replay-banner" class="banner" style="display:none"></div>
<div id="taint-banner" class="banner" style="display:none"></div>
<div id="branch-panel" class="section" style="display:none; margin:12px 20px 0"></div>
<div class="controls">
  <input id="search" type="search" placeholder="Filter events by kind, tool, payload..." />
  <select id="filter-status">
    <option value="all">All events</option>
    <option value="causal">Causal only</option>
    <option value="impacted">Impacted only</option>
    <option value="errors">Errors only</option>
  </select>
</div>
<main>
  <div id="tape" class="tape"></div>
  <div id="inspector" class="inspector"></div>
</main>
<script>
const DATA = ${safeJson};

const CAUSAL = new Set(["mcp.tools_list", "mcp.tool_call", "llm.call", "hook.event"]);
const dot = document.getElementById("status-dot");
if (!DATA.verify.ok) dot.classList.add("fail");
document.getElementById("run-id").textContent =
  DATA.manifest.runId + " · " + DATA.manifest.mode + " · root " + DATA.verify.rootHash.slice(0, 12);

const metricsEl = document.getElementById("metrics");
const metricItems = [
  ["chain", DATA.verify.ok ? "VERIFIED" : "TAMPERED"],
  ["events", DATA.manifest.eventCount],
  ["blobs", DATA.manifest.blobs],
  ["redacted", DATA.manifest.redactions],
];
if (DATA.costSummary) {
  metricItems.push(["cost", DATA.costSummary.formatted]);
}
if (DATA.signatureSummary) {
  const sigLabel = DATA.signatureSummary.matchesRoot
    ? "SIGNED " + (DATA.signatureSummary.publicKeyFingerprint || "")
    : "SIG STALE";
  metricItems.push(["sig", sigLabel.trim()]);
}
metricsEl.innerHTML = metricItems
  .map(([k, v]) => "<span>" + k + "<strong>" + esc(String(v)) + "</strong></span>")
  .join("");

if (DATA.replaySummary && DATA.replaySummary.ok) {
  const rs = DATA.replaySummary;
  const br = rs.blastRadius;
  const banner = document.getElementById("replay-banner");
  banner.style.display = "flex";
  const badgeCls = rs.diverged ? "modified" : "ok";
  banner.innerHTML =
    '<span class="badge ' + badgeCls + '">' + (rs.diverged ? "DIVERGED" : "UNCHANGED") + "</span>" +
    '<span class="mono">recipe: ' + esc(rs.recipe.name) + "</span>" +
    (rs.firstDivergence
      ? '<span class="mono">first diff: #' + rs.firstDivergence.seq + " (" + esc(rs.firstDivergence.status) + ")</span>"
      : "") +
    '<span class="mono">impacted: ' + br.totalImpacted +
    " (mod " + br.modified + ", blk " + br.blocked + ", err " + br.errored + ", stale " + br.cascadedStale + ")</span>";
}

if (DATA.taintSummary && DATA.taintSummary.tainted) {
  const ts = DATA.taintSummary;
  const tb = document.getElementById("taint-banner");
  tb.style.display = "flex";
  const chips = ts.findings.slice(0, 6).map((f) => {
    const cls = f.severity === "critical" || f.severity === "high" ? "errored" : "modified";
    const owasp = Array.isArray(f.owasp) && f.owasp.length ? " [" + f.owasp.join(",") + "]" : "";
    return '<span class="badge ' + cls + '" style="cursor:pointer" data-jump="' + f.sinkSeq + '">' +
      esc(f.severity + owasp + ": " + f.sourceTool + "#" + f.sourceSeq + (f.viaLlmSeq !== null ? " -> llm#" + f.viaLlmSeq : "") + " -> " + f.sinkTool + "#" + f.sinkSeq) +
      "</span>";
  }).join(" ");
  tb.innerHTML = '<span class="badge errored">TAINT ' + ts.findingCount + "</span> " + chips;
  for (const el of tb.querySelectorAll("[data-jump]")) {
    el.addEventListener("click", () => {
      selectedSeq = Number(el.dataset.jump);
      renderTape();
      renderInspector();
    });
  }
}

if (DATA.branchDiff) {
  const bd = DATA.branchDiff;
  const bp = document.getElementById("branch-panel");
  bp.style.display = "block";
  const rowsHtml = bd.steps.map((s) => {
    const badgeCls = s.status === "identical" ? "ok" : "modified";
    const left = s.toolA ?? s.tool ?? s.kindA ?? s.kind ?? "—";
    const right = s.toolB ?? s.tool ?? s.kindB ?? s.kind ?? "—";
    return '<div style="display:grid;grid-template-columns:52px 92px 1fr 1fr;gap:8px;padding:6px 12px;border-top:1px solid var(--rule);font-size:12px" class="mono">' +
      '<span style="color:var(--muted)">#' + s.index + "</span>" +
      '<span class="badge ' + badgeCls + '" style="text-align:center">' + esc(s.status) + "</span>" +
      "<span>" + esc(left) + "</span>" +
      "<span>" + esc(right) + (s.diffs?.length ? " (" + s.diffs.length + " diff)" : "") + "</span>" +
    "</div>";
  }).join("");
  bp.innerHTML =
    '<div class="section-head"><span>Branch comparison · ' + esc(bd.runA.runId) + " vs " + esc(bd.runB.runId) +
    '</span><span class="mono">' + bd.summary.equal + "/" + bd.summary.total + " identical</span></div>" +
    rowsHtml;
}

let selectedSeq = DATA.replaySummary?.firstDivergence?.seq ?? DATA.events[0]?.seq ?? 0;

function esc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function renderTape() {
  const q = document.getElementById("search").value.trim().toLowerCase();
  const mode = document.getElementById("filter-status").value;
  const tape = document.getElementById("tape");

  const filtered = DATA.events.filter((ev) => {
    if (mode === "causal" && !CAUSAL.has(ev.kind)) return false;
    if (mode === "impacted" && (!ev.replay || ev.replay.status === "unchanged")) return false;
    if (mode === "errors" && !ev.isError && ev.replay?.status !== "errored" && ev.replay?.status !== "blocked") return false;
    if (q) {
      const hay = (ev.kind + " " + (ev.tool || "") + " " + ev.summary + " " + JSON.stringify(ev.payload || "")).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  tape.innerHTML = filtered.map((ev) => {
    const pct = ev.durationMs ? Math.max(4, Math.min(100, (ev.durationMs / DATA.maxDuration) * 100)) : 0;
    const status = ev.replay?.status || (ev.isError ? "errored" : "unchanged");
    const badge = status !== "unchanged"
      ? ' <span class="badge ' + esc(status) + '">' + esc(status.replace("_", " ")) + "</span>"
      : "";
    return (
      '<div class="row status-' + esc(status) + (ev.seq === selectedSeq ? " active" : "") + '" data-seq="' + ev.seq + '">' +
        '<div class="seq mono">#' + String(ev.seq).padStart(3, "0") + "</div>" +
        '<div style="min-width:0">' +
          '<div class="kind mono">' + esc(ev.kind) + badge + "</div>" +
          '<div class="sub">' + esc(ev.summary) + "</div>" +
        "</div>" +
        '<div class="bar-wrap">' +
          '<div class="dur mono">' + (ev.durationMs !== null ? ev.durationMs.toFixed(1) + "ms" : "—") + "</div>" +
          '<div class="bar"><i style="width:' + pct + '%"></i></div>' +
        "</div>" +
      "</div>"
    );
  }).join("");

  for (const el of tape.querySelectorAll(".row")) {
    el.addEventListener("click", () => {
      selectedSeq = Number(el.dataset.seq);
      renderTape();
      renderInspector();
    });
  }
}

function renderInspector() {
  const ev = DATA.events.find((e) => e.seq === selectedSeq);
  const el = document.getElementById("inspector");
  if (!ev) {
    el.innerHTML = '<div class="section"><pre>Select an event on the tape.</pre></div>';
    return;
  }

  let html = '<div class="section"><div class="section-head"><span>Event #' + ev.seq + '</span><span class="mono">' + esc(ev.hash) + '</span></div>' +
    '<dl class="kv">' +
      "<dt>kind</dt><dd>" + esc(ev.kind) + "</dd>" +
      "<dt>timestamp</dt><dd>" + esc(ev.ts) + "</dd>" +
      (ev.tool ? "<dt>tool</dt><dd>" + esc(ev.tool) + "</dd>" : "") +
      (ev.model ? "<dt>model</dt><dd>" + esc(ev.model) + "</dd>" : "") +
      (ev.durationMs !== null ? "<dt>duration</dt><dd>" + ev.durationMs + " ms</dd>" : "") +
      (ev.policyEffect ? "<dt>policy</dt><dd>" + esc(ev.policyEffect + (ev.policyRule ? " (" + ev.policyRule + ")" : "")) + "</dd>" : "") +
      (ev.causedByLlmSeq !== null ? "<dt>caused by</dt><dd>llm.call #" + ev.causedByLlmSeq + (ev.causedByToolCallId ? " (" + esc(ev.causedByToolCallId) + ")" : "") + "</dd>" : "") +
    "</dl></div>";

  if (ev.replay && (ev.replay.status !== "unchanged" || ev.replay.verdict)) {
    html += '<div class="section"><div class="section-head"><span>Counterfactual Replay</span><span class="badge ' +
      esc(ev.replay.status) + '">' + esc(ev.replay.status) + "</span></div>" +
      "<pre>" + esc(JSON.stringify(ev.replay, null, 2)) + "</pre></div>";
  }

  if (DATA.taintSummary && DATA.taintSummary.findings) {
    const related = DATA.taintSummary.findings.filter((f) => f.sourceSeq === ev.seq || f.sinkSeq === ev.seq || f.viaLlmSeq === ev.seq);
    if (related.length > 0) {
      html += '<div class="section"><div class="section-head"><span>Taint Lineage</span><span class="badge errored">' +
        related.length + " flow(s)</span></div><pre>" + esc(JSON.stringify(related, null, 2)) + "</pre></div>";
    }
  }

  if (ev.workspaceDiffs && ev.workspaceDiffs.length > 0) {
    for (const ch of ev.workspaceDiffs) {
      const hunks = (ch.diff?.hunks || []).map((h) => {
        if (h.op === "add") return '<span class="diff-line diff-add">+ ' + esc(h.text) + "</span>";
        if (h.op === "del") return '<span class="diff-line diff-del">- ' + esc(h.text) + "</span>";
        if (h.op === "gap") return '<span class="diff-line diff-gap">  …</span>';
        if (h.op === "note") return '<span class="diff-line diff-gap">' + esc(h.text) + "</span>";
        return '<span class="diff-line">  ' + esc(h.text) + "</span>";
      }).join("");
      html += '<div class="section"><div class="section-head"><span>workspace · ' + esc(ch.path) + "</span><span>" +
        esc(ch.status) + "</span></div><pre>" + (hunks || "(metadata change)") + "</pre></div>";
    }
  }

  if (ev.payload !== null) {
    html += '<div class="section"><div class="section-head"><span>Payload</span><span>JSON</span></div>' +
      "<pre>" + esc(JSON.stringify(ev.payload, null, 2)) + "</pre></div>";
  }

  el.innerHTML = html;
}

document.getElementById("search").addEventListener("input", renderTape);
document.getElementById("filter-status").addEventListener("change", renderTape);
renderTape();
renderInspector();
</script>
</body>
</html>
`;
}

function summarizeEvent(ev) {
  if (ev.kind === "mcp.tool_call" || ev.kind === "mcp.tool_call.request") {
    const policy = ev.policyEffect ? ` [${ev.policyEffect}]` : "";
    return `${ev.tool ?? "unknown"}${policy}`;
  }
  if (ev.kind === "mcp.tools_list") return `${ev.toolCount ?? 0} tool(s)`;
  if (ev.kind === "llm.call") {
    const tc = ev.toolCallCount ? ` · ${ev.toolCallCount} tool call(s)` : "";
    return `${ev.model ?? ev.provider ?? "llm"} · HTTP ${ev.status}${ev.stream ? " SSE" : ""}${tc}`;
  }
  if (ev.kind === "workspace.snapshot") return `${ev.phase} (${ev.fileCount} files)`;
  if (ev.kind === "session.start") return ev.transport ?? "start";
  if (ev.kind === "session.end") return ev.exitCode !== undefined ? `exit ${ev.exitCode}` : "done";
  if (ev.kind === "hook.event") return `${ev.agent ?? "agent"} · ${ev.event ?? "event"}${ev.tool ? ` (${ev.tool})` : ""}`;
  return ev.method ?? ev.message ?? "";
}

function formatDiffPair(d) {
  if (d.kind === "added") return `+ ${truncatePreview(d.after, 80)}`;
  if (d.kind === "removed") return `- ${truncatePreview(d.before, 80)}`;
  return `${truncatePreview(d.before, 50)} -> ${truncatePreview(d.after, 50)}`;
}

/**
 * Generate a PR / GitHub Issue-ready Markdown incident summary containing
 * chain integrity, estimated USD cost, OWASP-tagged taint & rug-pull findings,
 * redacted timeline, and workspace diffs.
 */
export function formatIncidentMarkdown(reader, options = {}) {
  const verify = reader.verify();
  const m = reader.manifest;
  const events = reader.readEvents();
  const cost = estimateRunCost(reader, options.priceTable);
  const taint = options.taintReport !== undefined ? options.taintReport : (verify.ok ? analyzeTaint(reader) : null);

  const lines = [
    `## blackbox incident summary: \`${m.runId}\``,
    "",
    `- **Integrity:** ${verify.ok ? "VERIFIED" : `**TAMPERED** (${verify.errors.join("; ")})`}`,
    `- **Root hash:** \`${shortHash(verify.rootHash ?? m.rootHash, 16)}\``,
    `- **Mode / events / blobs:** \`${m.mode}\` / ${m.eventCount} events / ${m.blobs} blobs / ${m.redactions} redaction(s)`,
  ];
  if (m.command) lines.push(`- **Command:** \`${m.command}\``);
  if (cost.estimatedCostUsd !== null) {
    lines.push(`- **Est. LLM cost:** ${formatUsd(cost.estimatedCostUsd)} (${cost.inputTokens} in / ${cost.outputTokens} out tokens)`);
  }
  if (taint && taint.ok) {
    lines.push(
      `- **Security audit:** ${taint.tainted ? `**${taint.findingCount} finding(s)** (critical ${taint.counts.critical}, high ${taint.counts.high}, medium ${taint.counts.medium})` : "CLEAN"}`,
    );
  }

  if (taint && taint.ok && taint.findings.length > 0) {
    lines.push("");
    lines.push("### Findings");
    lines.push("");
    lines.push("| ID | Severity | OWASP | Summary |");
    lines.push("| --- | --- | --- | --- |");
    for (const f of taint.findings) {
      lines.push(`| \`${f.id}\` | \`${f.severity}\` | ${f.owasp?.join(", ") || "—"} | ${f.summary.replace(/\|/g, "\\|")} |`);
    }
  }

  lines.push("");
  lines.push("### Timeline");
  lines.push("");
  lines.push("| # | Kind | Target | Latency | Flags |");
  lines.push("| ---: | --- | --- | ---: | --- |");
  for (const ev of events) {
    if (ev.kind === "mcp.tool_call.request" || ev.kind === "mcp.initialize.request") continue;
    const dur = ev.durationMs !== undefined ? `${ev.durationMs.toFixed(1)} ms` : "—";
    const flags = [];
    if (ev.isError) flags.push("ERR");
    if (ev.policyEffect) flags.push(ev.policyEffect);
    if (ev.workspaceDelta?.changedCount) flags.push(`Δ ${ev.workspaceDelta.changedCount} file(s)`);
    lines.push(`| ${ev.seq} | \`${ev.kind}\` | ${summarizeEvent(ev).replace(/\|/g, "\\|")} | ${dur} | ${flags.join(", ") || "—"} |`);
  }

  const changedFiles = [];
  for (const ev of events) {
    for (const c of ev.workspaceDelta?.changes ?? []) {
      changedFiles.push(`- seq #${ev.seq} (\`${ev.tool ?? ev.kind}\`): \`${c.status}\` \`${c.path}\``);
    }
  }
  if (changedFiles.length > 0) {
    lines.push("");
    lines.push("### Workspace changes");
    lines.push("");
    lines.push(...changedFiles);
  }

  return lines.join("\n");
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
