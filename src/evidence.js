import { diffWorkspaceSnapshots } from "./workspace.js";

export function escapeExactPath(filePath) {
  return "^" + String(filePath).replace(/[.*+?^$()|[\]\\]/g, "\\$&") + "$";
}

function hasScrubbedSentinel(value, seen = new Set()) {
  if (!value || typeof value !== "object") return false;
  if (seen.has(value)) return false;
  seen.add(value);
  if (Array.isArray(value)) {
    return value.some((item) => hasScrubbedSentinel(item, seen));
  }
  if (value._scrubbed === true) return true;
  return Object.values(value).some((v) => hasScrubbedSentinel(v, seen));
}

// An incomplete request is still evidence that a tool was invoked. Count it
// once, even when the recording also has a response for other requests.
export function toolEvidence(reader, events) {
  const completed = new Set(events.filter(e => e.kind === "mcp.tool_call").map(e => e.parentSeq));
  const calls = [];
  const gaps = [];
  let sawScrubbedPayload = false;
  if (!reader.manifest.finishedAt) gaps.push({ reason: "recording still open" });
  if (["codex-import", "claude-code-import"].includes(reader.manifest.mode) &&
      !events.some(e => e.kind === "session.end" && e.tracksIncompleteCalls)) {
    gaps.push({ reason: "legacy import without completion tracking, re-import the original transcript" });
  }
  for (const ev of events) {
    if (ev.truncated) gaps.push({ seq: ev.seq, reason: "truncated event" });
    if (ev.kind === "mcp.tool_call.request" && !completed.has(ev.seq)) {
      gaps.push({ seq: ev.seq, reason: (ev.incomplete ?? "missing result") + " for " + ev.tool });
      calls.push(ev);
    } else if (ev.kind === "mcp.tool_call") {
      calls.push(ev);
      if (ev.incomplete) {
        gaps.push({ seq: ev.seq, reason: ev.incomplete });
      } else {
        const payload = reader.resolvePayload(ev);
        if (hasScrubbedSentinel(payload)) {
          sawScrubbedPayload = true;
        } else if (!ev.isError && payload?.result == null && payload?.error == null) {
          gaps.push({ seq: ev.seq, reason: "missing tool outcome" });
        }
      }
    } else if (ev.kind === "mcp.tools_list") {
      const payload = reader.resolvePayload(ev);
      if (hasScrubbedSentinel(payload)) sawScrubbedPayload = true;
    } else if (ev.kind === "session.end" && ev.importSummary?.unsupported) {
      gaps.push({ seq: ev.seq, reason: "unsupported transcript records" });
    } else if (ev.kind === "session.end" && ev.skipped > 0) {
      gaps.push({ seq: ev.seq, reason: "skipped import records" });
    } else if (ev.kind === "import.warning" || ev.kind === "mcp.parse_error") {
      gaps.push({ seq: ev.seq, reason: ev.message ?? "incomplete capture" });
    }
  }
  // Parallel calls can finish in a different order than they were requested.
  calls.sort((a, b) => (a.parentSeq ?? a.seq) - (b.parentSeq ?? b.seq));
  if (!calls.length) gaps.push({ reason: "no recorded tool calls" });
  const scrubbed = Boolean(reader.manifest.metadata?.scrubbedBodies || sawScrubbedPayload);
  const payloadGaps = scrubbed
    ? [...gaps, { reason: "scrubbed payloads" }] : gaps;
  return { calls, gaps, payloadGaps };
}

// Inspect recorded deltas AND snapshot boundaries. In auto mode unchanged
// calls omit deltas, and a final change can occur after the last tool call.
export function workspaceEvidence(reader, events, patterns) {
  const matches = path => patterns.some(re => re.test(path));
  const violations = [];
  const reported = new Set();
  const spans = [];
  let hasSnapshots = false;
  function record(path, seq) {
    const key = seq + ":" + path;
    if (!reported.has(key) && matches(path)) {
      violations.push({ seq, path });
      reported.add(key);
    }
  }
  const gaps = [];
  let previous;
  let previousRef;
  let start = false;
  let end = false;
  function inspect(ref, seq) {
    if (!ref || ref === previousRef) return;
    const snap = reader.readBlobJson(ref);
    if (!snap?.files || typeof snap.files !== "object" || Array.isArray(snap.files)) {
      gaps.push({ seq, reason: "missing file inventory" });
      return;
    }
    hasSnapshots = true;
    if (snap.skipped?.truncated || snap.skipped?.unreadable || snap.source === "none") {
      gaps.push({ seq, reason: "incomplete workspace snapshot" });
    }
    if (snap.skipped?.symlinks > 0) {
      gaps.push({ seq, reason: "workspace snapshot skipped symlink(s)" });
    }
    if (Object.entries(snap.files).some(([path, entry]) => matches(path) && (entry.excluded || !entry.hash))) {
      gaps.push({ seq, reason: "guarded file contents excluded from capture" });
    }
    if (previous) {
      const changes = diffWorkspaceSnapshots(previous, snap);
      if (changes.length) spans.push({ seq, beforeRef: previousRef, afterRef: ref, changes });
      for (const change of changes) record(change.path, seq);
    }
    previous = snap;
    previousRef = ref;
  }
  for (const ev of events) {
    const delta = ev.workspaceDelta;
    if (ev.skipped?.truncated || delta?.truncated || delta?.changedCount > (delta?.changes?.length ?? 0)) {
      gaps.push({ seq: ev.seq, reason: "truncated workspace capture" });
    }
    if (ev.kind === "workspace.snapshot") {
      if (ev.phase === "start" && ev.snapshotRef) start = true;
      if (ev.phase === "end" && start && ev.snapshotRef) end = true;
      inspect(ev.snapshotRef, ev.seq);
    }
    if (!delta) continue;
    inspect(delta.beforeRef, ev.seq);
    inspect(delta.afterRef, ev.seq);
    for (const { path } of delta.changes ?? []) {
      record(path, ev.seq);
    }
  }
  if (!start || !end || !reader.manifest.finishedAt) {
    gaps.push({ reason: "no complete start/end workspace snapshot pair" });
  }
  return { violations, gaps, spans, hasSnapshots, complete: start && end && !gaps.length };
}
