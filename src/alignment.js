import { canonicalJson } from "./canonical.js";
import { toolEvidence, workspaceEvidence } from "./evidence.js";

const CAUSAL = new Set(["mcp.tools_list", "mcp.tool_call", "llm.call", "hook.event"]);
const WINDOW = 32;

export function comparisonStream(reader, positional) {
  const events = reader.readEvents();
  const { spans } = workspaceEvidence(reader, events, [/.*/]);
  const changes = new Map();
  for (const span of spans) {
    const files = changes.get(span.seq) ?? [];
    files.push(...span.changes);
    changes.set(span.seq, files);
  }
  if (positional) {
    return events
      .filter(ev => CAUSAL.has(ev.kind) || changes.has(ev.seq))
      .map(ev => {
        const files = changes.get(ev.seq) ?? ev.workspaceDelta?.changes;
        return files?.length ? { ...ev, fileChanges: files } : ev;
      });
  }
  const { calls } = toolEvidence(reader, events);
  const stream = events.filter(e => e.kind !== "mcp.tool_call" && (CAUSAL.has(e.kind) || changes.has(e.seq)));
  for (const ev of calls) {
    stream.push(ev.kind === "mcp.tool_call.request"
      ? { ...ev, kind: "mcp.tool_call", incomplete: ev.incomplete ?? "missing result" } : ev);
  }
  return stream.sort((a, b) => (a.parentSeq ?? a.seq) - (b.parentSeq ?? b.seq)).map(ev => {
    const files = changes.get(ev.seq) ?? ev.workspaceDelta?.changes;
    return files?.length ? { ...ev, fileChanges: files } : ev;
  });
}

function indexStream(reader, stream) {
  const ids = new Map();
  const lastInput = new Map();
  const rows = stream.map((event, i) => {
    const payload = reader.resolvePayload(event);
    const input = payload?.arguments ?? payload?.request ?? payload?.input ?? payload?.params ?? null;
    const key = canonicalJson([event.kind, event.tool, event.event, input]);
    const row = { event, key, i, payload, ids: [] };
    // Numeric RPC counters restart on each connection. Only use persistent
    // call/message identifiers that occur once on both sides.
    for (const field of ["causedByToolCallId", "toolCallId", "callId", "requestId", "sourceId"]) {
      const id = event[field];
      if (id == null || id === "") continue;
      const token = canonicalJson([event.kind, field, id]);
      ids.set(token, ids.has(token) ? null : row);
      row.ids.push(token);
    }
    const previous = lastInput.get(key);
    if (previous && i - previous.i <= WINDOW) previous.duplicate = row.duplicate = true;
    lastInput.set(key, row);
    return row;
  });
  return { rows, ids };
}

function ahead(rows, start, current, exact) {
  for (let offset = 1; offset <= WINDOW && start + offset < rows.length; offset++) {
    const candidate = rows[start + offset];
    if (candidate.key === current.key && (!exact || sameOutcome(candidate, current))) return offset;
  }
  return Infinity;
}

function sameOutcome(a, b) {
  return a.event.isError === b.event.isError && a.event.processExitCode === b.event.processExitCode &&
    canonicalJson(a.payload) === canonicalJson(b.payload);
}

// Reserve unique shared IDs before aligning independent calls. This allows
// two concurrent calls to finish in either order without consuming each other.
export function alignEvents(readerA, readerB, streamA, streamB, positional) {
  if (positional) {
    return Array.from({ length: Math.max(streamA.length, streamB.length) }, (_, i) =>
      ({ a: streamA[i], b: streamB[i], match: "position" }));
  }
  const left = indexStream(readerA, streamA);
  const right = indexStream(readerB, streamB);
  function pair(a, b, match, ambiguous = false) {
    a.partner = b;
    b.partner = a;
    a.match = match;
    a.ambiguous = ambiguous;
  }
  for (const a of left.rows) {
    for (const id of a.ids) {
      const b = right.ids.get(id);
      if (left.ids.get(id) === a && b && !b.partner) {
        pair(a, b, "id");
        break;
      }
    }
  }

  const l = left.rows.filter(r => !r.partner);
  const r = right.rows.filter(r => !r.partner);
  let i = 0, j = 0;
  while (i < l.length && j < r.length) {
    const a = l[i], b = r[j];
    const same = a.key === b.key;
    const ambiguous = Boolean(a.duplicate || b.duplicate);
    if (!same || (ambiguous && !sameOutcome(a, b))) {
      const insert = ahead(r, j, a, same);
      const remove = ahead(l, i, b, same);
      if (insert < remove) { j++; continue; }
      if (remove < insert) { i++; continue; }
      // Equally good neighbors cannot establish a unique alignment.
      if (Number.isFinite(insert)) { pair(a, b, "uncertain", true); i++; j++; continue; }
    }
    pair(a, b, same ? "inputs" : "substitution", ambiguous);
    i++; j++;
  }

  const pairs = [];
  let additions = [];
  for (const b of right.rows) {
    if (!b.partner) additions.push({ b: b.event, match: "unmatched", ambiguous: Boolean(b.duplicate) });
    else {
      b.partner.before = additions;
      additions = [];
    }
  }
  for (const a of left.rows) {
    if (a.before) for (const addition of a.before) pairs.push(addition);
    pairs.push({ a: a.event, b: a.partner?.event, match: a.match ?? "unmatched", ambiguous: a.ambiguous ?? Boolean(a.duplicate) });
  }
  return pairs.concat(additions);
}
