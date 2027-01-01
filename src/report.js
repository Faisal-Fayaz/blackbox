import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { shortHash, truncatePreview } from "./canonical.js";
import { estimateRunCost, formatUsd } from "./cost.js";
import { workspaceEvidence } from "./evidence.js";
import { investigate, investigationText, recordedError } from "./investigation.js";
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

export function formatImportScope(summary) {
  if (!summary) return "";
  return [
    summary.records + " records", summary.userMessages + " user messages", summary.paired + " paired calls",
    summary.incomplete + " incomplete", summary.unmatchedRequests + " unmatched requests",
    summary.unmatchedResults + " unmatched results", summary.skipped + " skipped",
    summary.malformed + " malformed", summary.unsupported + " unsupported",
  ].join(" · ") + ".\nNo workspace snapshots. Tool requests alone cannot prove file changes or restore files.";
}

export function formatInspectText(reader, options = {}) {
  const m = reader.manifest;
  const events = reader.readEvents();
  const lines = [
    `Cassette: ${m.runId}`,
    investigationText(investigate(reader, { ...options, events })),
    `  path:       ${reader.dir}`,
    `  mode:       ${m.mode}`,
    `  started:    ${m.startedAt}`,
    `  finished:   ${m.finishedAt ?? "(open)"}`,
    `  events:     ${m.eventCount}`,
    `  blobs:      ${m.blobs}`,
    `  redactions: ${m.redactions}`,
    `  rootHash:   ${shortHash(m.rootHash, 16)}`,
  ];
  const scope = formatImportScope(events.at(-1)?.importSummary);
  if (scope) lines.push(scope);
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
    lines.push(`| ${row.seq} | \`${escapeMdCell(row.kind)}\` | ${escapeMdCell(row.tool ?? row.model ?? "—")} | \`${escapeMdCell(row.status)}\` | ${escapeMdCell(detail)} |`);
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
    if (step.ambiguous) lines.push(`  [AMBIGUOUS] step #${step.index} · repeated or competing inputs`);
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
      `| ${s.index} | \`${escapeMdCell(s.status)}\`${s.ambiguous ? " (ambiguous)" : ""} | ${escapeMdCell(s.toolA ?? s.tool ?? s.kindA ?? "—")} | ${escapeMdCell(s.toolB ?? s.tool ?? s.kindB ?? "—")} | ${s.diffs ? s.diffs.length : 0} |`,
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
  const scope = formatImportScope(events.at(-1)?.importSummary);

  const workspace = workspaceEvidence(reader, events, [/.*/]);
  const investigation = investigate(reader, { events, verify, workspace, replayReport, taintReport });
  const snapshots = new Map();
  for (const span of workspace.spans) {
    const diffs = diffWorkspaceSnapshots(reader.readBlobJson(span.beforeRef), reader.readBlobJson(span.afterRef), reader);
    snapshots.set(span.seq, [...(snapshots.get(span.seq) ?? []), ...diffs]);
  }
  const enrichedEvents = events.map((ev, idx) => {
    let payload = null;
    try {
      payload = ev.payload !== undefined || ev.payloadRef ? reader.resolvePayload(ev) : null;
    } catch (err) {
      payload = { _loadError: err.message };
    }

    const workspaceDiffs = snapshots.get(ev.seq) ?? ev.workspaceDelta?.changes ?? null;

    const rRow = replayReport?.timeline?.[idx] ?? null;
    return {
      seq: ev.seq,
      ts: ev.timestampMissing ? null : ev.ts,
      kind: ev.kind,
      tool: ev.tool ?? null,
      model: ev.model ?? null,
      durationMs: ev.durationMs ?? null,
      isError: recordedError(ev),
      concurrent: Boolean(ev.workspaceDelta?.concurrent),
      turnId: ev.turnId ?? null,
      processExitCode: ev.processExitCode ?? null,
      exitCodeSource: ev.exitCodeSource ?? null,
      incomplete: ev.incomplete ?? null,
      policyEffect: ev.policyEffect ?? null,
      policyRule: ev.policyRule ?? null,
      sourceLine: ev.sourceLine ?? null,
      sourceId: ev.sourceId ?? null,
      parentSeq: ev.parentSeq ?? null,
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

  const maxDuration = enrichedEvents.reduce((n, e) => Math.max(n, e.durationMs ?? 0), 1);

  const cost = estimateRunCost(reader, options.priceTable);
  let signatureSummary = null;
  const sigPath = reader.dir ? join(reader.dir, SIGNATURE_FILE) : null;
  if (sigPath && existsSync(sigPath)) {
    try {
      const sigDoc = JSON.parse(readFileSync(sigPath, "utf8"));
      signatureSummary = {
        verified: options.signature?.ok ?? null,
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
    // The synthetic report also ships as a static page. Keep host paths out of it.
    manifest: options.demo
      ? { runId: reader.manifest.runId, mode: reader.manifest.mode, eventCount: verify.eventCount,
          blobs: reader.manifest.blobs, redactions: reader.manifest.redactions }
      : reader.manifest,
    verify,
    investigation,
    importScope: scope,
    demo: options.demo ?? null,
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

  const asset = name => readFileSync(new URL("./report-view/" + name, import.meta.url), "utf8");
  const slots = {
    TITLE: escapeHtml(reader.manifest.runId), CSS: asset("style.css"), DATA: safeJson, SCRIPT: asset("view.js"),
  };
  return asset("index.html").replace(/@@(TITLE|CSS|DATA|SCRIPT)@@/g, (_, name) => slots[name]);
}

function summarizeEvent(ev) {
  if (ev.kind === "mcp.tool_call" || ev.kind === "mcp.tool_call.request") {
    const policy = ev.policyEffect ? ` [${ev.policyEffect}]` : "";
    const exit = ev.processExitCode != null ? " · exit " + ev.processExitCode + " (" + ev.exitCodeSource + ")" : "";
    const gap = ev.incomplete ? " · incomplete (" + ev.incomplete + ")" : "";
    return (ev.tool ?? "unknown") + policy + exit + gap;
  }
  if (ev.kind === "mcp.tools_list") return `${ev.toolCount ?? 0} tool(s)`;
  if (ev.kind === "llm.call") {
    const tc = ev.toolCallCount ? ` · ${ev.toolCallCount} tool call(s)` : "";
    return (ev.model ?? ev.provider ?? "llm") + (ev.status ? " · HTTP " + ev.status : "") + (ev.stream ? " SSE" : "") + tc;
  }
  if (ev.kind === "user.message") return "User request";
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
    ...(verify.ok ? [investigationText(investigate(reader, { verify, events, taintReport: taint })).replaceAll("\n", "  \n")] : []),
    "",
    `- **Integrity:** ${verify.ok ? "VERIFIED" : `**TAMPERED** (${verify.errors.join("; ")})`}`,
    `- **Root hash:** \`${shortHash(verify.rootHash ?? m.rootHash, 16)}\``,
    `- **Mode / events / blobs:** \`${m.mode}\` / ${m.eventCount} events / ${m.blobs} blobs / ${m.redactions} redaction(s)`,
  ];
  const scope = formatImportScope(events.at(-1)?.importSummary);
  if (scope) lines.push("- " + scope.replace("\n", " "));
  if (m.command) lines.push(`- **Command:** \`${m.command}\``);
  if (cost.estimatedCostUsd !== null) {
    lines.push(`- **Est. LLM cost:** ${formatUsd(cost.estimatedCostUsd)} (${cost.inputTokens} in / ${cost.outputTokens} out tokens)`);
  }
  if (taint && taint.ok) {
    lines.push(
      `- **Security audit:** ${taint.tainted ? `**${taint.findingCount} finding(s)** (critical ${taint.counts.critical}, high ${taint.counts.high}, medium ${taint.counts.medium})` : taint.status === "insufficient_evidence" ? "INSUFFICIENT EVIDENCE" : "CLEAN"}`,
    );
  }

  if (taint && taint.ok && taint.findings.length > 0) {
    lines.push("");
    lines.push("### Findings");
    lines.push("");
    lines.push("| ID | Severity | OWASP | Summary |");
    lines.push("| --- | --- | --- | --- |");
    for (const f of taint.findings) {
      lines.push(`| \`${escapeMdCell(f.id)}\` | \`${escapeMdCell(f.severity)}\` | ${escapeMdCell(f.owasp?.join(", ") || "—")} | ${escapeMdCell(f.summary)} |`);
    }
  }

  lines.push("");
  lines.push("### Timeline");
  lines.push("");
  lines.push("| # | Kind | Target | Latency | Flags |");
  lines.push("| ---: | --- | --- | ---: | --- |");
  for (const ev of events) {
    if ((ev.kind === "mcp.tool_call.request" && !ev.incomplete) || ev.kind === "mcp.initialize.request") continue;
    const dur = ev.durationMs !== undefined ? `${ev.durationMs.toFixed(1)} ms` : "—";
    const flags = [];
    if (ev.isError) flags.push("ERR");
    if (ev.processExitCode) flags.push("PROCESS FAILED");
    if (ev.incomplete) flags.push("INCOMPLETE");
    if (ev.policyEffect) flags.push(ev.policyEffect);
    if (ev.workspaceDelta?.changedCount) flags.push(`Δ ${ev.workspaceDelta.changedCount} file(s)`);
    lines.push(`| ${ev.seq} | \`${escapeMdCell(ev.kind)}\` | ${escapeMdCell(summarizeEvent(ev))} | ${dur} | ${flags.join(", ") || "—"} |`);
  }

  const changedFiles = [];
  for (const ev of events) {
    for (const c of ev.workspaceDelta?.changes ?? []) {
      changedFiles.push(`- seq #${ev.seq} (\`${String(ev.tool ?? ev.kind).replace(/\r?\n/g, " ")}\`): \`${c.status}\` \`${String(c.path).replace(/\r?\n/g, " ")}\``);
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

function escapeMdCell(s) {
  return String(s ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
