import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";

import { canonicalJson, sha256, sha256Json, shortHash } from "./canonical.js";
import { CassetteReader, CassetteWriter, stripShaPrefix } from "./cassette.js";
import {
  ALLOWED_EXIT_SOURCES,
  ALLOWED_INCOMPLETE,
  ALLOWED_KINDS,
  ALLOWED_MODES,
  ALLOWED_PHASES,
  ALLOWED_POLICY_EFFECTS,
  ALLOWED_WS_STATUS,
  EPOCH_ISO,
  sanitizeAnnotations,
} from "./public-export.js";
import { SIGNATURE_FILE } from "./signing.js";

export const BUNDLE_FORMAT = "blackbox-bundle-v1";
const DEFAULT_MAX_BUNDLE_BYTES = 256 * 1024 * 1024;
const SCRUB_ENVELOPE_KEYS = new Set(["arguments", "result", "error", "request", "response", "text", "tools", "rawSse"]);

/**
 * Pack a verified cassette into a single gzip-compressed portable bundle
 * (`.bbx.gz`). When `scrubBodies: true`, produces a freshly hash-chained
 * structural cassette with private file/payload bodies replaced by SHA-256
 * tombstones. Tool names, relative paths and other metadata can remain.
 */
export function packCassette(cassetteDir, outPath, options = {}) {
  const { scrubBodies = false, allowTampered = false } = options;
  const reader = new CassetteReader(cassetteDir);
  const verify = reader.verify();
  if (!verify.ok && !allowTampered) {
    throw new Error(`Cassette verification failed before pack: ${verify.errors.join("; ")}`);
  }

  let manifest = reader.manifest;
  let events = reader.readEvents();
  const blobs = {};

  if (scrubBodies) {
    // Build a freshly chained scrubbed representation in memory.
    const tmpBlobs = new Map();
    const putTmp = (obj) => {
      const buf = Buffer.from(canonicalJson(obj), "utf8");
      const h = sha256(buf);
      tmpBlobs.set(h, buf.toString("base64"));
      return { ref: `sha256:${h}`, size: buf.length };
    };

    const seqMap = new Map();
    events.forEach((ev, idx) => seqMap.set(ev.seq, idx));

    const scrubbedEvents = [];
    const eventCounts = {};
    let prevHash = "0".repeat(64);
    for (let i = 0; i < events.length; i++) {
      const ev = events[i];
      const kind = ALLOWED_KINDS.has(ev.kind) ? ev.kind : "import.warning";
      eventCounts[kind] = (eventCounts[kind] ?? 0) + 1;

      const scrubbedPayload =
        ev.payload !== undefined || ev.payloadRef
          ? scrubPayloadStructure(reader.resolvePayload(ev))
          : undefined;

      const base = {
        ...pickAllowedScrubbedFields(ev, seqMap),
        seq: i,
        kind,
        ts: EPOCH_ISO,
        prevHash,
        ...(ev.workspaceDelta && typeof ev.workspaceDelta === "object"
          ? {
              workspaceDelta: {
                changedCount: Number.isInteger(ev.workspaceDelta.changedCount) ? ev.workspaceDelta.changedCount : 0,
                changes: Array.isArray(ev.workspaceDelta.changes)
                  ? ev.workspaceDelta.changes.map((c) => ({
                      path: typeof c?.path === "string" ? c.path : "file_unknown",
                      status: ALLOWED_WS_STATUS.has(c?.status) ? c.status : "modified",
                      ...(typeof c?.sizeBefore === "number" ? { sizeBefore: c.sizeBefore } : {}),
                      ...(typeof c?.sizeAfter === "number" ? { sizeAfter: c.sizeAfter } : {}),
                    }))
                  : [],
              },
            }
          : {}),
        ...(scrubbedPayload !== undefined ? { payload: scrubbedPayload } : {}),
      };
      if (scrubbedPayload !== undefined && Buffer.byteLength(canonicalJson(scrubbedPayload), "utf8") > 4096) {
        delete base.payload;
        const stored = putTmp(scrubbedPayload);
        base.payloadRef = stored.ref;
        base.payloadSize = stored.size;
      }
      const hash = sha256Json(base);
      prevHash = hash;
      scrubbedEvents.push({ ...base, hash });
    }

    events = scrubbedEvents;
    for (const [h, b64] of tmpBlobs.entries()) blobs[h] = b64;
    manifest = {
      schemaVersion: 1,
      tool: "blackbox",
      runId: `scrubbed-${shortHash(prevHash, 8)}`,
      mode: ALLOWED_MODES.has(manifest.mode) ? manifest.mode : "mcp",
      redact: true,
      redactPii: Boolean(manifest.redactPii),
      startedAt: EPOCH_ISO,
      finishedAt: EPOCH_ISO,
      eventCount: events.length,
      eventCounts,
      blobs: Object.keys(blobs).length,
      redactions: manifest.redactions ?? 0,
      rootHash: prevHash,
      cwd: null,
      command: null,
      label: null,
      source: null,
      metadata: { scrubbedBodies: true, viewOnly: true, runnable: false },
    };
  } else {
    const refs = new Set();
    const walk = (v) => {
      if (typeof v === "string" && /^sha256:[0-9a-f]{64}$/.test(v)) {
        const h = stripShaPrefix(v);
        if (refs.has(h)) return;
        if (!reader.hasBlob(h)) {
          if (allowTampered) return;
          throw new Error(`Missing referenced blob ${h} during pack`);
        }
        refs.add(h);
        const buf = reader.readBlobBytes(h);
        blobs[h] = buf.toString("base64");
        try {
          walk(JSON.parse(buf.toString("utf8")));
        } catch {
          // non-JSON file blob
        }
      } else if (Array.isArray(v)) {
        for (const item of v) walk(item);
      } else if (v && typeof v === "object") {
        for (const val of Object.values(v)) walk(val);
      }
    };
    walk(events);
  }

  let signature = null;
  if (!scrubBodies) {
    const sigPath = join(reader.dir, SIGNATURE_FILE);
    if (existsSync(sigPath)) {
      try {
        signature = JSON.parse(readFileSync(sigPath, "utf8"));
      } catch {
        signature = null;
      }
    }
  }

  const bundle = {
    format: BUNDLE_FORMAT,
    packedAt: new Date().toISOString(),
    scrubbedBodies: Boolean(scrubBodies),
    manifest,
    events,
    blobs,
    ...(signature ? { signature } : {}),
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
    eventCount: events.length,
    blobCount: Object.keys(blobs).length,
    scrubbedBodies: Boolean(scrubBodies),
    signed: Boolean(signature),
    rootHash: manifest.rootHash,
  };
}

function pickAllowedScrubbedFields(ev, seqMap) {
  const out = {};
  if (typeof ev.durationMs === "number" && Number.isFinite(ev.durationMs)) out.durationMs = ev.durationMs;
  if (typeof ev.isError === "boolean") out.isError = ev.isError;
  if (typeof ev.processExitCode === "number" && Number.isInteger(ev.processExitCode)) out.processExitCode = ev.processExitCode;
  if (typeof ev.exitCode === "number" && Number.isInteger(ev.exitCode)) out.exitCode = ev.exitCode;
  if (ALLOWED_EXIT_SOURCES.has(ev.exitCodeSource)) out.exitCodeSource = ev.exitCodeSource;
  if (ALLOWED_INCOMPLETE.has(ev.incomplete)) out.incomplete = ev.incomplete;
  if (ALLOWED_POLICY_EFFECTS.has(ev.policyEffect)) out.policyEffect = ev.policyEffect;
  if (typeof ev.policyRule === "string" && ev.policyRule) out.policyRule = ev.policyRule;
  if (typeof ev.tool === "string" && ev.tool) out.tool = ev.tool;
  if (typeof ev.toolCount === "number" && Number.isInteger(ev.toolCount)) out.toolCount = ev.toolCount;
  if (typeof ev.truncated === "boolean") out.truncated = ev.truncated;
  if (ALLOWED_PHASES.has(ev.phase)) out.phase = ev.phase;
  if (typeof ev.tracksIncompleteCalls === "boolean") out.tracksIncompleteCalls = ev.tracksIncompleteCalls;
  if (typeof ev.status === "number" && Number.isInteger(ev.status)) out.status = ev.status;
  if (typeof ev.stream === "boolean") out.stream = ev.stream;
  if (typeof ev.toolCallCount === "number" && Number.isInteger(ev.toolCallCount)) out.toolCallCount = ev.toolCallCount;
  if (seqMap.has(ev.parentSeq)) out.parentSeq = seqMap.get(ev.parentSeq);
  if (seqMap.has(ev.causedByLlmSeq)) out.causedByLlmSeq = seqMap.get(ev.causedByLlmSeq);
  const annotations = sanitizeAnnotations(ev.annotations);
  if (annotations) out.annotations = annotations;
  return out;
}

function scrubPayloadStructure(val) {
  if (val === null || val === undefined) return val;
  if (typeof val === "string") {
    return {
      _scrubbed: true,
      type: "string",
      bytes: Buffer.byteLength(val, "utf8"),
    };
  }
  if (typeof val === "number" || typeof val === "boolean") {
    return { _scrubbed: true, type: typeof val };
  }
  if (Array.isArray(val)) return val.map(scrubPayloadStructure);
  if (typeof val === "object") {
    const out = {};
    let idx = 1;
    for (const [k, v] of Object.entries(val)) {
      if (k === "rawSse") {
        out[k] = { _scrubbed: true, type: "sse", bytes: Buffer.byteLength(typeof v === "string" ? v : canonicalJson(v), "utf8") };
      } else if (SCRUB_ENVELOPE_KEYS.has(k)) {
        out[k] = scrubPayloadStructure(v);
      } else {
        out[`key_${idx++}`] = scrubPayloadStructure(v);
      }
    }
    return out;
  }
  return val;
}

function assertNotSymlinkAndWrite(filePath, data, mode = 0o600) {
  try {
    const st = lstatSync(filePath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to write through symlink: ${filePath}`);
    }
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
  }
  writeFileSync(filePath, data, { mode });
}

/**
 * Unpack a `.bbx.gz` bundle into a verified local cassette directory.
 * Rejects malformed blobs, hash mismatches, and non-empty target dirs unless
 * `force: true` is passed.
 */
export function unpackCassette(bundlePath, outDir, options = {}) {
  const { force = false, maxBytes = DEFAULT_MAX_BUNDLE_BYTES } = options;
  const dest = resolve(outDir);
  if (existsSync(dest) && readdirSync(dest).length > 0 && !force) {
    throw new Error(`Refusing to unpack into non-empty directory ${dest} (pass --force to overwrite).`);
  }

  const gz = readFileSync(resolve(bundlePath));
  const raw = gunzipSync(gz, { maxOutputLength: maxBytes });
  const bundle = JSON.parse(raw.toString("utf8"));
  if (bundle?.format !== BUNDLE_FORMAT) {
    throw new Error(`Unsupported bundle format: ${bundle?.format}`);
  }
  if (!bundle.manifest || typeof bundle.manifest !== "object" || Array.isArray(bundle.manifest)) {
    throw new Error("Invalid bundle manifest: expected a JSON object.");
  }
  if (!Array.isArray(bundle.events)) {
    throw new Error("Invalid bundle events: expected an array.");
  }

  const blobsDir = join(dest, "blobs");
  mkdirSync(blobsDir, { recursive: true });
  if (lstatSync(blobsDir).isSymbolicLink()) {
    throw new Error(`Refusing to unpack through symlinked blobs directory: ${blobsDir}`);
  }
  for (const [hash, b64] of Object.entries(bundle.blobs ?? {})) {
    if (!/^[0-9a-f]{64}$/.test(hash)) {
      throw new Error(`Invalid blob hash in bundle: ${hash}`);
    }
    const buf = Buffer.from(b64, "base64");
    const actual = sha256(buf);
    if (actual !== hash) {
      throw new Error(`Bundle blob checksum mismatch: expected ${hash}, got ${actual}`);
    }
    const sub = join(blobsDir, hash.slice(0, 2));
    mkdirSync(sub, { recursive: true });
    if (lstatSync(sub).isSymbolicLink()) {
      throw new Error(`Refusing to unpack through symlinked directory: ${sub}`);
    }
    assertNotSymlinkAndWrite(join(sub, hash), buf, 0o600);
  }

  const tape = bundle.events.map((ev) => canonicalJson(ev)).join("\n");
  assertNotSymlinkAndWrite(join(dest, "tape.jsonl"), tape.length > 0 ? `${tape}\n` : "", 0o600);
  assertNotSymlinkAndWrite(join(dest, "manifest.json"), `${JSON.stringify(bundle.manifest, null, 2)}\n`, 0o600);
  const sigPath = join(dest, SIGNATURE_FILE);
  const hasSig = Boolean(
    bundle.signature && typeof bundle.signature === "object" && !Array.isArray(bundle.signature) && !bundle.scrubbedBodies && !bundle.publicExport,
  );
  if (hasSig) {
    assertNotSymlinkAndWrite(sigPath, `${JSON.stringify(bundle.signature, null, 2)}\n`, 0o600);
  } else {
    try {
      const st = lstatSync(sigPath);
      if (st.isSymbolicLink() || st.isFile()) unlinkSync(sigPath);
    } catch (err) {
      if (err.code !== "ENOENT") throw err;
    }
  }

  const reader = new CassetteReader(dest);
  const verify = reader.verify();
  if (!verify.ok) {
    throw new Error(`Unpacked cassette failed verification: ${verify.errors.join("; ")}`);
  }

  return {
    dir: dest,
    eventCount: verify.eventCount,
    blobCount: Object.keys(bundle.blobs ?? {}).length,
    scrubbedBodies: Boolean(bundle.scrubbedBodies),
    signed: hasSig,
    rootHash: verify.rootHash,
  };
}

function copyReferencedBlobs(value, sourceReader, writer, copied) {
  if (typeof value === "string" && /^sha256:[0-9a-f]{64}$/.test(value)) {
    const h = stripShaPrefix(value);
    if (copied.has(h) || !sourceReader.hasBlob(h)) return;
    copied.add(h);
    const buf = sourceReader.readBlobBytes(h);
    writer.putBytes(buf);
    try {
      copyReferencedBlobs(JSON.parse(buf.toString("utf8")), sourceReader, writer, copied);
    } catch {
      // Binary or non-JSON file blob already copied verbatim.
    }
  } else if (Array.isArray(value)) {
    for (const item of value) copyReferencedBlobs(item, sourceReader, writer, copied);
  } else if (value && typeof value === "object") {
    for (const val of Object.values(value)) copyReferencedBlobs(val, sourceReader, writer, copied);
  }
}

/**
 * Helper to write a subset of events into a brand-new hash-chained cassette,
 * preserving referenced blobs (including snapshots and deltas) and recording
 * distinct derived provenance. Used by `shrinkCassette`.
 */
export function writeDerivedCassette(targetDir, sourceReader, subsetEvents, metadataPatch = {}) {
  const resolvedTarget = resolve(targetDir);
  if (resolvedTarget === resolve(sourceReader.dir)) {
    throw new Error("Refusing to write derived cassette into the source cassette directory.");
  }
  const scrubbed = Boolean(metadataPatch.scrubbedBodies || sourceReader.manifest.metadata?.scrubbedBodies);
  const runId = metadataPatch.runId ?? (scrubbed ? `viewonly-${shortHash(sourceReader.manifest.rootHash, 8)}` : `${sourceReader.manifest.runId}_shrunk`);
  if (runId === sourceReader.manifest.runId) {
    throw new Error("Derived cassette runId must differ from the original recording.");
  }
  const writer = new CassetteWriter(resolvedTarget, {
    runId,
    mode: scrubbed
      ? (ALLOWED_MODES.has(sourceReader.manifest.mode) ? sourceReader.manifest.mode : "mcp")
      : sourceReader.manifest.mode,
    label: scrubbed ? "View-only derived export" : (metadataPatch.label ?? `Derived from ${sourceReader.manifest.runId}`),
    cwd: scrubbed ? null : sourceReader.manifest.cwd,
    command: scrubbed ? null : sourceReader.manifest.command,
    source: scrubbed ? null : sourceReader.manifest.source,
    metadata: {
      ...(scrubbed ? {} : (sourceReader.manifest.metadata ?? {})),
      ...metadataPatch,
      derived: true,
      derivedKind: metadataPatch.derivedKind ?? "shrink",
      derivedFromRunId: scrubbed ? null : sourceReader.manifest.runId,
      derivedFromRootHash: scrubbed ? null : sourceReader.manifest.rootHash,
      ...(scrubbed ? { shrunkFromRunId: null } : {}),
      runnable: metadataPatch.runnable ?? !scrubbed,
      viewOnly: metadataPatch.viewOnly ?? scrubbed,
    },
    redact: sourceReader.manifest.redact !== false,
    redactPii: Boolean(sourceReader.manifest.redactPii),
  });

  const seqMap = new Map();
  subsetEvents.forEach((ev, idx) => seqMap.set(ev.seq, idx));
  const copied = new Set();

  for (const ev of subsetEvents) {
    const { seq: _s, prevHash: _p, hash: _h, kind: _k, payloadRef, payload, parentSeq, causedByLlmSeq, workspaceDelta, ...rest } = ev;
    if (scrubbed) {
      const kind = ALLOWED_KINDS.has(ev.kind) ? ev.kind : "import.warning";
      const meta = {
        ...pickAllowedScrubbedFields(ev, seqMap),
        ...(workspaceDelta && typeof workspaceDelta === "object"
          ? { workspaceDelta: { changedCount: Number.isInteger(workspaceDelta.changedCount) ? workspaceDelta.changedCount : 0 } }
          : {}),
      };
      writer.append(kind, meta, { ts: EPOCH_ISO, durationMs: ev.durationMs });
      continue;
    }
    copyReferencedBlobs(rest, sourceReader, writer, copied);
    const meta = {
      ...rest,
      ...(workspaceDelta ? { workspaceDelta } : {}),
      ...(seqMap.has(parentSeq) ? { parentSeq: seqMap.get(parentSeq) } : {}),
      ...(seqMap.has(causedByLlmSeq) ? { causedByLlmSeq: seqMap.get(causedByLlmSeq) } : {}),
    };
    if (workspaceDelta) copyReferencedBlobs(workspaceDelta, sourceReader, writer, copied);
    if (payloadRef && sourceReader.hasBlob(payloadRef)) {
      copyReferencedBlobs(payloadRef, sourceReader, writer, copied);
      writer.append(ev.kind, { ...meta, payloadRef }, { ts: ev.ts, durationMs: ev.durationMs });
    } else if (payload !== undefined) {
      copyReferencedBlobs(payload, sourceReader, writer, copied);
      writer.append(ev.kind, meta, { ts: ev.ts, durationMs: ev.durationMs, payload });
    } else {
      writer.append(ev.kind, meta, { ts: ev.ts, durationMs: ev.durationMs });
    }
  }
  writer.finalize();
  return writer.manifest;
}
