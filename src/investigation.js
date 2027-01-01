import { canonicalJson } from "./canonical.js";
import { escapeExactPath, toolEvidence, workspaceEvidence } from "./evidence.js";
import { analyzeTaint } from "./taint.js";

export function recordedError(ev) {
  return Boolean(ev.isError || ev.processExitCode || ev.kind === "mcp.http_error" ||
    ev.kind === "mcp.process_error" || ev.kind === "process.error" ||
    (ev.kind === "session.end" && (ev.exitCode || ev.signal || ev.error)));
}

function sourceInfo(mode) {
  if (mode?.endsWith("-import")) return {
    type: "import", label: ({ "codex-import": "Codex", "claude-code-import": "Claude Code" })[mode] ?? mode.slice(0, -7),
    limit: "A transcript records requests and available results. A write request alone cannot establish a file change.",
  };
  if (mode === "fork") return {
    type: "fork", label: "Live fork",
    limit: "A live fork records a new execution. It can use local credentials, network access and paid services.",
  };
  if (mode === "replay") return {
    type: "replay", label: "Replay",
    limit: "Strict replay needs matching requests and recorded responses. A mismatch or missing response invalidates replay.",
  };
  const labels = { mcp: "MCP stdio", "mcp-http": "MCP HTTP", combined: "MCP + LLM", hook: "Agent hooks", llm: "LLM proxy" };
  return { type: mode ?? "unknown", label: Object.hasOwn(labels, mode) ? labels[mode] : "Recording",
    limit: "Only activity on recorded connections is visible. Other tools and processes may be outside the recording." };
}

function errorText(ev) {
  const label = ev.tool ?? (ev.kind === "session.end" ? "The session" : ev.kind);
  const code = ev.processExitCode || ev.exitCode;
  if (code) return label + " exited with code " + code + " at #" + ev.seq + ".";
  return label + " reported an error at #" + ev.seq + ".";
}

function recommendation(primary, capabilities) {
  if (primary?.path && capabilities.completeWorkspace) {
    const pattern = escapeExactPath(primary.path);
    return { title: "Guard this file", spec: { noWorkspaceChangesMatching: [pattern] },
      detail: "Save as guard.json and run blackbox assert <run> --spec guard.json. This check fails on any captured edit to this path." };
  }
  if (primary?.kind === "error" && capabilities.tools) {
    return { title: "Catch recorded errors", spec: { noErrors: true },
      detail: "Save as guard.json and run blackbox assert <run> --spec guard.json to catch recorded errors and nonzero exits." };
  }
  if (!capabilities.completeWorkspace) return { title: "Capture file changes",
    detail: "Record the next run with --workspace and snapshots enabled. A transcript alone cannot restore files.",
    command: "blackbox rec --workspace . -- <mcp-server>" };
  return { title: "Compare another run", detail: "Compare this recording with a second local cassette.",
    command: "blackbox diff <baseline> <candidate>" };
}

// This model is derived only from the recording and supplied decisions. It never
// launches a process, changes the reader or executes a proposed check.
export function investigate(reader, options = {}) {
  const verify = options.verify ?? reader.verify();
  if (!verify.ok) throw new Error("Cannot investigate a recording that failed integrity verification.");
  const events = options.events ?? reader.readEvents();
  const evidence = options.evidence ?? toolEvidence(reader, events);
  const workspace = options.workspace ?? workspaceEvidence(reader, events, [/.*/]);
  const taint = options.taintReport === undefined ? analyzeTaint(reader) : options.taintReport;
  const source = sourceInfo(reader.manifest.mode);
  const capabilities = {
    tools: evidence.calls.length > 0,
    messages: events.some(e => e.kind === "user.message" || e.kind === "llm.call"),
    snapshots: workspace.hasSnapshots, completeWorkspace: workspace.complete,
    simulation: Boolean(options.replayReport || options.decisions),
    scrubbed: Boolean(reader.manifest.metadata?.scrubbedBodies),
  };
  const gaps = [...evidence.payloadGaps, ...workspace.gaps].map(g => ({
    ruleId: "blackbox/evidence/gap", seqs: Number.isInteger(g.seq) ? [g.seq] : [],
    reason: !workspace.hasSnapshots && g.reason.startsWith("no complete") ?
      "No workspace snapshots. File changes and restoration are unavailable." : g.reason,
  }));
  const observations = [];
  const observe = (kind, seq, text, extra = {}) => {
    observations.push({ ruleId: "blackbox/" + kind, kind, seq, seqs: [seq], basis: "recorded", text, ...extra });
  };
  const previous = new Map();
  const steps = [];
  let turn = 0;
  let turnId;
  const hasPrompts = events.some(e => e.kind === "user.message");
  const retries = new Map();
  for (const ev of evidence.calls) {
    if (capabilities.scrubbed || ev.incomplete === "missing request") continue;
    const args = reader.resolvePayload(ev)?.arguments;
    if (args == null || !ev.tool) continue;
    const key = canonicalJson([ev.tool, args]);
    const before = previous.get(key);
    if (before && before.seq < (ev.parentSeq ?? ev.seq)) retries.set(ev.seq, before.seq);
    previous.set(key, ev);
  }
  for (const ev of events) {
    if (ev.kind === "user.message" || (ev.turnId && turnId && ev.turnId !== turnId) ||
        (!hasPrompts && !ev.turnId && ev.kind === "llm.call")) turn++;
    if (ev.turnId) turnId = ev.turnId;
    const step = { id: "event-" + ev.seq, seq: ev.seq, turn };
    if (retries.has(ev.seq)) {
      step.retryOf = retries.get(ev.seq);
      observe("retry", ev.seq, "Same tool and inputs as #" + step.retryOf + ". This may be a retry.",
        { basis: "inferred", seqs: [step.retryOf, ev.seq] });
    }
    steps.push(step);
    if (ev.policyEffect === "deny") {
      observe("policy", ev.seq, "Recorded policy denied " + (ev.tool ?? "the call") + " at #" + ev.seq + ".",
        { policyRule: ev.policyRule ?? null });
    } else if (recordedError(ev)) {
      observe("error", ev.seq, errorText(ev), { basis: ev.exitCodeSource === "inferred" ? "inferred" : "recorded" });
    }
  }
  for (const { path, seq } of workspace.violations) {
    observe("workspace", seq, path + " changed at #" + seq + ".", { path });
  }
  for (const row of options.decisions ?? options.replayReport?.timeline ?? []) {
    if (row.verdict?.after === "deny") {
      observe("policy", row.seq, "The proposed policy would deny " + row.tool + " at #" + row.seq + ".",
        { basis: "simulated", policyRule: row.verdict.rule, reason: row.verdict.reason });
    }
  }
  for (const f of taint?.findings ?? []) {
    observe("taint", f.sinkSeq, f.summary, { ruleId: "blackbox/" + (f.owasp?.[0] ?? "taint"),
      severity: f.severity ?? null,
      basis: "inferred", seqs: [...new Set([f.sourceSeq, f.viaLlmSeq, f.sinkSeq].filter(Number.isInteger))] });
  }
  observations.sort((a, b) => a.seq - b.seq);
  const firstFailure = observations.find(o => o.kind === "error" || o.kind === "policy" || o.kind === "taint");
  const edit = observations.find(o => o.kind === "workspace");
  const primary = firstFailure?.basis === "simulated" && firstFailure.seq === edit?.seq ? edit : firstFailure ?? edit;
  const missing = gaps.find(g => g.seqs.length);
  const focusSeq = primary?.seq ?? missing?.seqs[0] ?? events.find(e => e.kind === "user.message")?.seq ??
    evidence.calls[0]?.seq ?? events[0]?.seq ?? null;
  const n = evidence.calls.length;
  const summary = primary?.text ?? (missing ? "Incomplete evidence at #" + focusSeq + " · " + missing.reason :
    "Recorded " + events.length + " events and " + n + " tool call" + (n === 1 ? "" : "s") + ".");
  return { source, capabilities, summary, focusSeq, steps, observations, gaps,
    counts: { calls: n, edits: workspace.violations.length, retries: retries.size },
    suggestion: recommendation(primary, capabilities) };
}

export function investigationText(model) {
  const lines = [model.source.label + " · " + model.summary];
  for (const reason of new Set(model.gaps.map(g => g.reason))) lines.push("Coverage · " + reason);
  lines.push("Next · " + model.suggestion.detail);
  return lines.join("\n");
}
