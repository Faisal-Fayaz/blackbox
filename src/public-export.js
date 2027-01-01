import { existsSync, lstatSync, mkdirSync, readdirSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { gzipSync } from "node:zlib";

import { evaluateAssertions } from "./assert-shrink.js";
import { BUNDLE_FORMAT } from "./bundle.js";
import { canonicalJson, sha256, sha256Json, shortHash } from "./canonical.js";
import { redactString } from "./redact.js";
import { formatIncidentMarkdown, renderHtmlReport } from "./report.js";
import { formatSarif } from "./taint.js";

export const ALLOWED_MODES = new Set([
  "mcp", "mcp-http", "llm", "combined", "hook", "fork", "replay", "codex-import", "claude-code-import", "atif-import", "toolwall-import",
]);
export const ALLOWED_KINDS = new Set([
  "session.start", "session.end", "user.message", "llm.call",
  "mcp.initialize.request", "mcp.initialize.response", "mcp.tools_list",
  "mcp.tool_call.request", "mcp.tool_call", "mcp.notification",
  "mcp.parse_error", "mcp.http_error", "mcp.process_error",
  "process.error", "workspace.snapshot", "hook.event", "import.warning",
]);
export const ALLOWED_EXIT_SOURCES = new Set(["structured", "inferred"]);
export const ALLOWED_INCOMPLETE = new Set(["missing result", "missing request", "interrupted"]);
export const ALLOWED_POLICY_EFFECTS = new Set(["allow", "ask", "deny"]);
export const ALLOWED_PHASES = new Set(["start", "end", "step"]);
export const ALLOWED_WS_STATUS = new Set(["added", "modified", "deleted", "renamed"]);
export const BOOLEAN_ANNOTATIONS = ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"];
const URL_RE = /\b(?:https?|file):\/\/[^\s"'<>)]+/gi;
export const EPOCH_ISO = "1970-01-01T00:00:00.000Z";

function scanStrings(value, visitor, seen = new Set()) {
  if (value == null) return;
  if (typeof value === "string") {
    visitor(value);
    return;
  }
  if (typeof value !== "object") return;
  if (seen.has(value)) return;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) scanStrings(item, visitor, seen);
    return;
  }
  for (const [k, v] of Object.entries(value)) {
    visitor(k);
    scanStrings(v, visitor, seen);
  }
}

function collectAttachments(value, out) {
  if (!value || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) collectAttachments(item, out);
    return;
  }
  if ((value.type === "image" || value.type === "audio") && (typeof value.data === "string" || value.dataRef)) {
    const bytes = typeof value.bytes === "number"
      ? value.bytes
      : typeof value.data === "string"
        ? Math.floor((value.data.length * 3) / 4)
        : 0;
    out.push({ type: value.type, mimeType: typeof value.mimeType === "string" ? value.mimeType : "unknown", bytes });
    return;
  }
  for (const v of Object.values(value)) collectAttachments(v, out);
}

function normalizeApprovals(options = {}) {
  const toSet = (v) => new Set((Array.isArray(v) ? v : v ? [v] : []).filter((s) => typeof s === "string" && s.trim()));
  return {
    allowTools: toSet(options.allowTools),
    allowPaths: toSet(options.allowPaths),
    allowRules: toSet(options.allowRules),
    allowLabel: Boolean(options.allowLabel),
  };
}

/**
 * Inspect exactly which identifying details exist in a recording and which
 * would be retained vs replaced with structural placeholders in a public export.
 */
export function previewPublicExport(reader, options = {}) {
  const verify = reader.verify();
  if (!verify.ok) {
    throw new Error(`Cannot preview an invalid recording: ${verify.errors.join("; ")}`);
  }
  const approvals = normalizeApprovals(options);
  const m = reader.manifest;
  const events = reader.readEvents();

  const paths = new Set();
  const labels = new Set([m.runId, ...(m.label ? [m.label] : [])]);
  const workingDirectory = m.cwd ? [m.cwd] : [];
  const commands = new Set(m.command ? [m.command] : []);
  const sourceIds = new Set();
  const toolNames = new Set();
  const policyRules = new Set();
  const urls = new Set();
  const attachments = [];
  const metadataKeys = new Set(Object.keys(m.metadata ?? {}));
  let snippetCount = 0;
  let snippetBytes = 0;

  const noteUrl = (str) => {
    URL_RE.lastIndex = 0;
    let match;
    while ((match = URL_RE.exec(str))) urls.add(match[0]);
  };

  for (const ev of events) {
    if (ev.tool) toolNames.add(ev.tool);
    if (ev.policyRule) policyRules.add(ev.policyRule);
    if (ev.command) commands.add(String(ev.command));
    if (Array.isArray(ev.args)) commands.add(ev.args.join(" "));
    if (ev.root && !workingDirectory.includes(ev.root)) workingDirectory.push(ev.root);
    if (ev.workspace && !workingDirectory.includes(ev.workspace)) workingDirectory.push(ev.workspace);
    for (const f of ["sourceId", "callId", "toolCallId", "requestId", "sessionId", "turnId", "traceparent", "provider", "model", "agent", "sourcePath"]) {
      if (ev[f] != null && ev[f] !== "") sourceIds.add(`${f}:${ev[f]}`);
    }
    if (ev.workspaceDelta?.changes) {
      for (const ch of ev.workspaceDelta.changes) {
        if (ch.path) paths.add(ch.path);
      }
    }
    if (ev.kind === "workspace.snapshot" && ev.snapshotRef && reader.hasBlob(ev.snapshotRef)) {
      const snap = reader.readBlobJson(ev.snapshotRef);
      for (const p of Object.keys(snap?.files ?? {})) paths.add(p);
    }
    if (ev.payload !== undefined || ev.payloadRef) {
      const payload = reader.resolvePayload(ev);
      if (ev.kind === "mcp.tools_list" && Array.isArray(payload?.tools)) {
        for (const t of payload.tools) if (t?.name) toolNames.add(t.name);
      }
      collectAttachments(payload, attachments);
      scanStrings(payload, (s) => {
        snippetCount++;
        snippetBytes += Buffer.byteLength(s, "utf8");
        noteUrl(s);
      });
    }
  }
  if (m.source) scanStrings(m.source, noteUrl);

  const retained = [];
  for (const t of toolNames) if (approvals.allowTools.has(t)) retained.push(`tool:${t}`);
  for (const p of paths) if (approvals.allowPaths.has(p)) retained.push(`path:${p}`);
  for (const r of policyRules) if (approvals.allowRules.has(r)) retained.push(`rule:${r}`);
  if (approvals.allowLabel && m.label) retained.push(`label:${m.label}`);

  const warnings = [
    "Public exports are view-only and cannot be replayed or run against fresh code.",
    ...(retained.length
      ? [`Approved identifying details retained in output: ${retained.join(", ")}. Review carefully before sharing.`]
      : []),
  ];

  return {
    viewOnly: true,
    runnable: false,
    publicExport: true,
    inventory: {
      paths: [...paths].sort(),
      labels: [...labels],
      workingDirectory,
      commands: [...commands],
      sourceIds: [...sourceIds].sort(),
      toolNames: [...toolNames].sort(),
      policyRules: [...policyRules].sort(),
      urls: [...urls].sort(),
      snippets: { count: snippetCount, bytes: snippetBytes },
      attachments,
      metadataKeys: [...metadataKeys].sort(),
      hasSourceMetadata: Boolean(m.source),
    },
    approvals: {
      allowTools: [...approvals.allowTools].sort(),
      allowPaths: [...approvals.allowPaths].sort(),
      allowRules: [...approvals.allowRules].sort(),
      allowLabel: approvals.allowLabel,
    },
    retained,
    warnings,
  };
}

export function formatExportPreviewText(preview) {
  const inv = preview.inventory;
  const list = (items, approved = []) =>
    items.length
      ? items.map((x) => `${x}${approved.includes(x) ? " [KEEP]" : " [PLACEHOLDER]"}`).join(", ")
      : "none";
  const lines = [
    "Public export preview (view-only, never uploaded automatically):",
    `  paths (${inv.paths.length}):          ${list(inv.paths, preview.approvals.allowPaths)}`,
    `  labels (${inv.labels.length}):         ${preview.approvals.allowLabel ? inv.labels.join(", ") + " [runId replaced, label KEPT]" : list(inv.labels)}`,
    `  working dir (${inv.workingDirectory.length}):    ${inv.workingDirectory.length ? inv.workingDirectory.map((d) => `${d} [OMITTED]`).join(", ") : "none"}`,
    `  commands (${inv.commands.length}):       ${inv.commands.length ? inv.commands.map((c) => `${c} [OMITTED]`).join(", ") : "none"}`,
    `  source IDs (${inv.sourceIds.length}):     ${inv.sourceIds.length ? inv.sourceIds.length + " field(s) [OMITTED]" : "none"}`,
    `  tool names (${inv.toolNames.length}):     ${list(inv.toolNames, preview.approvals.allowTools)}`,
    `  policy rules (${inv.policyRules.length}):   ${list(inv.policyRules, preview.approvals.allowRules)}`,
    `  URLs (${inv.urls.length}):           ${inv.urls.length ? inv.urls.length + " URL(s) [OMITTED]" : "none"}`,
    `  snippets:               ${inv.snippets.count} string(s), ${inv.snippets.bytes} bytes [SCRUBBED]`,
    `  attachments (${inv.attachments.length}):    ${inv.attachments.length ? inv.attachments.map((a) => `${a.type}:${a.bytes}B [SCRUBBED]`).join(", ") : "none"}`,
    `  metadata keys (${inv.metadataKeys.length}):  ${inv.metadataKeys.length ? inv.metadataKeys.join(", ") + " [OMITTED]" : "none"}`,
  ];
  for (const w of preview.warnings) lines.push(`  Warning: ${w}`);
  return lines.join("\n");
}

export function sanitizeAnnotations(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const out = {};
  for (const key of BOOLEAN_ANNOTATIONS) {
    if (typeof raw[key] === "boolean") out[key] = raw[key];
  }
  return Object.keys(out).length ? out : undefined;
}

function sanitizePayload(kind, payload, mapTool) {
  if (payload == null) return undefined;
  if (kind === "mcp.tools_list" && Array.isArray(payload.tools)) {
    return {
      tools: payload.tools.map((t) => {
        const annotations = sanitizeAnnotations(t?.annotations);
        return {
          name: typeof t?.name === "string" ? mapTool(t.name) : "tool_unknown",
          ...(annotations ? { annotations } : {}),
          _scrubbed: true,
        };
      }),
    };
  }
  const attachments = [];
  collectAttachments(payload, attachments);
  const summarizeSide = (side) => {
    if (side === undefined || side === null) return undefined;
    if (Array.isArray(side)) return { _scrubbed: true, type: "array", count: side.length };
    if (typeof side === "object") {
      return {
        _scrubbed: true,
        type: "object",
        keys: Object.keys(side).length,
        bytes: Buffer.byteLength(canonicalJson(side), "utf8"),
      };
    }
    if (typeof side === "boolean" || typeof side === "number") {
      return { _scrubbed: true, type: typeof side };
    }
    return {
      _scrubbed: true,
      type: typeof side,
      bytes: Buffer.byteLength(String(side), "utf8"),
    };
  };
  const out = {};
  if (payload.arguments !== undefined) out.arguments = summarizeSide(payload.arguments);
  if (payload.result !== undefined) out.result = summarizeSide(payload.result);
  if (payload.error !== undefined) out.error = summarizeSide(payload.error);
  if (payload.request !== undefined) out.request = summarizeSide(payload.request);
  if (payload.response !== undefined) out.response = summarizeSide(payload.response);
  if (payload.text !== undefined) out.text = summarizeSide(payload.text);
  if (!Object.keys(out).length) out.body = summarizeSide(payload);
  if (attachments.length) {
    out.attachments = attachments.map((a) => ({ _scrubbed: true, type: a.type, bytes: a.bytes }));
  }
  return out;
}

/**
 * Build an allowlist-only, freshly hash-chained public representation of a cassette.
 * Every field not explicitly allowlisted or user-approved is omitted or replaced
 * with a deterministic structural placeholder (tool_1, file_1, rule_1).
 */
export function buildPublicProjection(reader, options = {}) {
  const verify = reader.verify();
  if (!verify.ok) {
    throw new Error(`Cannot build public export from invalid recording: ${verify.errors.join("; ")}`);
  }
  const approvals = normalizeApprovals(options);
  const preview = previewPublicExport(reader, options);
  const events = reader.readEvents();

  const toolMap = new Map();
  const pathMap = new Map();
  const ruleMap = new Map();
  const legend = { tools: {}, paths: {}, rules: {} };

  const makeMapper = (map, legendBucket, prefix, allowSet) => {
    const used = new Set(allowSet);
    let counter = 1;
    return (value) => {
      if (allowSet.has(value)) return value;
      if (!map.has(value)) {
        let placeholder;
        do {
          placeholder = `${prefix}_${counter++}`;
        } while (used.has(placeholder));
        used.add(placeholder);
        map.set(value, placeholder);
        legendBucket[placeholder] = value;
      }
      return map.get(value);
    };
  };
  const mapTool = makeMapper(toolMap, legend.tools, "tool", approvals.allowTools);
  const mapPath = makeMapper(pathMap, legend.paths, "file", approvals.allowPaths);
  const mapRule = makeMapper(ruleMap, legend.rules, "rule", approvals.allowRules);

  const seqMap = new Map();
  events.forEach((ev, idx) => seqMap.set(ev.seq, idx));

  const publicEvents = [];
  const blobs = {};
  let prevHash = "0".repeat(64);

  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    const kind = ALLOWED_KINDS.has(ev.kind) ? ev.kind : "import.warning";
    const base = { seq: i, kind, ts: EPOCH_ISO, prevHash };

    if (typeof ev.durationMs === "number" && Number.isFinite(ev.durationMs)) base.durationMs = ev.durationMs;
    if (typeof ev.isError === "boolean") base.isError = ev.isError;
    if (typeof ev.processExitCode === "number" && Number.isInteger(ev.processExitCode)) base.processExitCode = ev.processExitCode;
    if (typeof ev.exitCode === "number" && Number.isInteger(ev.exitCode)) base.exitCode = ev.exitCode;
    if (ALLOWED_EXIT_SOURCES.has(ev.exitCodeSource)) base.exitCodeSource = ev.exitCodeSource;
    if (ALLOWED_INCOMPLETE.has(ev.incomplete)) base.incomplete = ev.incomplete;
    if (ALLOWED_POLICY_EFFECTS.has(ev.policyEffect)) base.policyEffect = ev.policyEffect;
    if (typeof ev.policyRule === "string" && ev.policyRule) base.policyRule = mapRule(ev.policyRule);
    if (typeof ev.tool === "string" && ev.tool) base.tool = mapTool(ev.tool);
    if (typeof ev.toolCount === "number" && Number.isInteger(ev.toolCount)) base.toolCount = ev.toolCount;
    if (typeof ev.truncated === "boolean") base.truncated = ev.truncated;
    if (ALLOWED_PHASES.has(ev.phase)) base.phase = ev.phase;
    if (typeof ev.tracksIncompleteCalls === "boolean") base.tracksIncompleteCalls = ev.tracksIncompleteCalls;
    if (typeof ev.status === "number" && Number.isInteger(ev.status)) base.status = ev.status;
    if (typeof ev.stream === "boolean") base.stream = ev.stream;
    if (typeof ev.toolCallCount === "number" && Number.isInteger(ev.toolCallCount)) base.toolCallCount = ev.toolCallCount;
    if (seqMap.has(ev.parentSeq)) base.parentSeq = seqMap.get(ev.parentSeq);
    if (seqMap.has(ev.causedByLlmSeq)) base.causedByLlmSeq = seqMap.get(ev.causedByLlmSeq);

    const annotations = sanitizeAnnotations(ev.annotations);
    if (annotations) base.annotations = annotations;

    if (ev.workspaceDelta && typeof ev.workspaceDelta === "object") {
      base.workspaceDelta = {
        changedCount: Number.isInteger(ev.workspaceDelta.changedCount) ? ev.workspaceDelta.changedCount : 0,
        changes: Array.isArray(ev.workspaceDelta.changes)
          ? ev.workspaceDelta.changes.map((c) => ({
              path: typeof c.path === "string" ? mapPath(c.path) : "file_unknown",
              status: ALLOWED_WS_STATUS.has(c.status) ? c.status : "modified",
              ...(typeof c.sizeBefore === "number" ? { sizeBefore: c.sizeBefore } : {}),
              ...(typeof c.sizeAfter === "number" ? { sizeAfter: c.sizeAfter } : {}),
            }))
          : [],
      };
    }

    if (ev.payload !== undefined || ev.payloadRef) {
      const payload = sanitizePayload(kind, reader.resolvePayload(ev), mapTool);
      if (payload !== undefined) {
        const encoded = canonicalJson(payload);
        if (encoded.length > 4096) {
          const buf = Buffer.from(encoded, "utf8");
          const h = sha256(buf);
          blobs[h] = buf.toString("base64");
          base.payloadRef = `sha256:${h}`;
          base.payloadSize = buf.length;
        } else {
          base.payload = payload;
        }
      }
    }

    const hash = sha256Json(base);
    prevHash = hash;
    publicEvents.push({ ...base, hash });
  }

  const publicMode = ALLOWED_MODES.has(reader.manifest.mode) ? reader.manifest.mode : "mcp";
  const publicManifest = {
    schemaVersion: 1,
    runId: `public-${shortHash(prevHash, 8)}`,
    mode: publicMode,
    startedAt: EPOCH_ISO,
    finishedAt: EPOCH_ISO,
    cwd: null,
    command: null,
    label: approvals.allowLabel && typeof reader.manifest.label === "string"
      ? redactString(reader.manifest.label, undefined, { pii: false })
      : null,
    source: null,
    eventCount: publicEvents.length,
    blobs: Object.keys(blobs).length,
    redactions: reader.manifest.redactions ?? 0,
    rootHash: prevHash,
    redact: true,
    metadata: {
      publicExport: true,
      scrubbedBodies: true,
      viewOnly: true,
      runnable: false,
      retainedIdentifiers: preview.retained.length,
    },
  };

  const blobBuffers = new Map(Object.entries(blobs).map(([h, b64]) => [h, Buffer.from(b64, "base64")]));
  const publicReader = {
    manifest: publicManifest,
    dir: "",
    verify: () => ({ ok: true, eventCount: publicEvents.length, blobCount: blobBuffers.size, rootHash: prevHash, errors: [] }),
    readEvents: () => publicEvents,
    hasBlob: (ref) => blobBuffers.has(String(ref).replace(/^sha256:/, "")),
    readBlobBytes: (ref) => {
      const h = String(ref).replace(/^sha256:/, "");
      if (!blobBuffers.has(h)) throw new Error(`Missing public blob: ${h}`);
      return blobBuffers.get(h);
    },
    readBlobText: (ref) => publicReader.readBlobBytes(ref).toString("utf8"),
    readBlobJson: (ref) => JSON.parse(publicReader.readBlobText(ref)),
    resolvePayload: (ev) => {
      if (ev.payload !== undefined) return ev.payload;
      if (ev.payloadRef) return publicReader.readBlobJson(ev.payloadRef);
      return null;
    },
  };

  return {
    manifest: publicManifest,
    events: publicEvents,
    blobs,
    publicReader,
    preview,
    legend,
  };
}

export function packPublicBundle(reader, outPath, options = {}) {
  const proj = options.projection ?? buildPublicProjection(reader, options);
  const bundle = {
    format: BUNDLE_FORMAT,
    packedAt: EPOCH_ISO,
    scrubbedBodies: true,
    publicExport: true,
    viewOnly: true,
    runnable: false,
    manifest: proj.manifest,
    events: proj.events,
    blobs: proj.blobs,
  };
  const raw = Buffer.from(JSON.stringify(bundle), "utf8");
  const gz = gzipSync(raw, { level: 9 });
  const target = resolve(outPath);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, gz, { mode: 0o600 });
  return {
    outPath: target,
    bytes: gz.length,
    rawBytes: raw.length,
    eventCount: proj.events.length,
    blobCount: Object.keys(proj.blobs).length,
    rootHash: proj.manifest.rootHash,
    viewOnly: true,
    runnable: false,
  };
}

export function renderPublicOutputs(reader, options = {}) {
  const proj = buildPublicProjection(reader, options);
  const checkResult = evaluateAssertions(proj.publicReader, { noErrors: true });
  const banner = [
    "> **VIEW-ONLY PUBLIC EXPORT** — scrubbed structural report; not replayable or runnable.",
    ...proj.preview.warnings.filter((w) => !w.startsWith("Public exports are view-only")).map((w) => `> **Warning:** ${w}`),
  ].join("\n");
  const markdown = `${banner}\n\n${formatIncidentMarkdown(proj.publicReader)}\n`;
  const html = renderHtmlReport(proj.publicReader);
  const sarif = formatSarif(proj.manifest.runId, [], { checkResult });
  sarif.runs[0].properties = {
    ...(sarif.runs[0].properties ?? {}),
    publicExport: true,
    viewOnly: true,
    runnable: false,
    retainedIdentifiers: proj.preview.retained.length,
  };
  return { projection: proj, markdown, html, sarif };
}

export function writePublicExportDir(reader, outDir, options = {}) {
  const dest = resolve(outDir);
  if (existsSync(dest) && readdirSync(dest).length > 0 && !options.force) {
    throw new Error(`Refusing to write public export into non-empty directory ${dest} (pass --force to overwrite).`);
  }
  mkdirSync(dest, { recursive: true });
  if (options.force) {
    for (const name of ["bundle.bbx.gz", "report.html", "summary.md", "report.sarif", "signature.json"]) {
      const p = join(dest, name);
      if (existsSync(p) || (() => { try { return lstatSync(p).isSymbolicLink(); } catch { return false; } })()) {
        unlinkSync(p);
      }
    }
  }
  const outputs = renderPublicOutputs(reader, options);
  const bundle = packPublicBundle(reader, join(dest, "bundle.bbx.gz"), { projection: outputs.projection });
  const htmlPath = join(dest, "report.html");
  const mdPath = join(dest, "summary.md");
  const sarifPath = join(dest, "report.sarif");
  writeFileSync(htmlPath, outputs.html, { mode: 0o600 });
  writeFileSync(mdPath, outputs.markdown, { mode: 0o600 });
  writeFileSync(sarifPath, JSON.stringify(outputs.sarif, null, 2) + "\n", { mode: 0o600 });
  return {
    outDir: dest,
    bundlePath: bundle.outPath,
    htmlPath,
    mdPath,
    sarifPath,
    runId: outputs.projection.manifest.runId,
    viewOnly: true,
    runnable: false,
    warnings: outputs.projection.preview.warnings,
    legend: outputs.projection.legend,
  };
}
