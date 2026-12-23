import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";

import { canonicalJson, sha256, sha256Json, shortHash } from "./canonical.js";
import { CassetteReader, CassetteWriter, stripShaPrefix } from "./cassette.js";
import { SIGNATURE_FILE } from "./signing.js";

export const BUNDLE_FORMAT = "blackbox-bundle-v1";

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

    const scrubbedEvents = [];
    let prevHash = "0".repeat(64);
    for (let i = 0; i < events.length; i++) {
      const ev = events[i];
      const { hash: _h, prevHash: _p, payload, payloadRef, workspaceDelta, ...rest } = ev;
      // A structural bundle omits the snapshot blobs and local launch context.
      for (const key of ["snapshotRef", "payloadSize", "root", "workspace", "sourcePath", "command", "args", "cwd", "sandboxDir"]) {
        delete rest[key];
      }
      const scrubbedPayload =
        payload !== undefined || payloadRef
          ? scrubPayloadStructure(reader.resolvePayload(ev))
          : undefined;

      const base = {
        ...rest,
        seq: i,
        prevHash,
        ...(workspaceDelta
          ? {
              workspaceDelta: {
                changedCount: workspaceDelta.changedCount,
                changes: (workspaceDelta.changes ?? []).map((c) => ({
                  path: c.path,
                  status: c.status,
                  ...(c.sizeBefore !== undefined ? { sizeBefore: c.sizeBefore } : {}),
                  ...(c.sizeAfter !== undefined ? { sizeAfter: c.sizeAfter } : {}),
                })),
              },
            }
          : {}),
        ...(scrubbedPayload !== undefined ? { payload: scrubbedPayload } : {}),
      };
      if (scrubbedPayload !== undefined && canonicalJson(scrubbedPayload).length > 4096) {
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
      ...manifest,
      eventCount: events.length,
      blobs: Object.keys(blobs).length,
      rootHash: prevHash,
      cwd: null,
      command: null,
      label: null,
      source: null,
      metadata: { scrubbedBodies: true, originalRootHash: verify.rootHash },
    };
  } else {
    const refs = new Set();
    const walk = (v) => {
      if (typeof v === "string" && /^sha256:[0-9a-f]{64}$/.test(v)) {
        const h = stripShaPrefix(v);
        if (refs.has(h) || !reader.hasBlob(h)) return;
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
  writeFileSync(target, gz);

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

function scrubPayloadStructure(val) {
  if (val === null || val === undefined) return val;
  if (typeof val === "string") {
    return {
      _scrubbed: true,
      bytes: Buffer.byteLength(val, "utf8"),
      sha256: sha256(val).slice(0, 16),
    };
  }
  if (typeof val === "number" || typeof val === "boolean") return val;
  if (Array.isArray(val)) return val.map(scrubPayloadStructure);
  if (typeof val === "object") {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      if (k === "rawSse") {
        out[k] = { _scrubbed: true, bytes: Buffer.byteLength(String(v), "utf8"), sha256: sha256(String(v)).slice(0, 16) };
      } else {
        out[k] = scrubPayloadStructure(v);
      }
    }
    return out;
  }
  return val;
}

/**
 * Unpack a `.bbx.gz` bundle into a verified local cassette directory.
 * Rejects malformed blobs, hash mismatches, and non-empty target dirs unless
 * `force: true` is passed.
 */
export function unpackCassette(bundlePath, outDir, options = {}) {
  const { force = false } = options;
  const dest = resolve(outDir);
  if (existsSync(dest) && readdirSync(dest).length > 0 && !force) {
    throw new Error(`Refusing to unpack into non-empty directory ${dest} (pass --force to overwrite).`);
  }

  const gz = readFileSync(resolve(bundlePath));
  const raw = gunzipSync(gz);
  const bundle = JSON.parse(raw.toString("utf8"));
  if (bundle?.format !== BUNDLE_FORMAT) {
    throw new Error(`Unsupported bundle format: ${bundle?.format}`);
  }

  mkdirSync(join(dest, "blobs"), { recursive: true });
  for (const [hash, b64] of Object.entries(bundle.blobs ?? {})) {
    if (!/^[0-9a-f]{64}$/.test(hash)) {
      throw new Error(`Invalid blob hash in bundle: ${hash}`);
    }
    const buf = Buffer.from(b64, "base64");
    const actual = sha256(buf);
    if (actual !== hash) {
      throw new Error(`Bundle blob checksum mismatch: expected ${hash}, got ${actual}`);
    }
    const sub = join(dest, "blobs", hash.slice(0, 2));
    mkdirSync(sub, { recursive: true });
    writeFileSync(join(sub, hash), buf, { mode: 0o600 });
  }

  const tape = (bundle.events ?? []).map((ev) => canonicalJson(ev)).join("\n");
  writeFileSync(join(dest, "tape.jsonl"), tape.length > 0 ? `${tape}\n` : "", { mode: 0o600 });
  writeFileSync(join(dest, "manifest.json"), `${JSON.stringify(bundle.manifest, null, 2)}\n`, { mode: 0o600 });
  const hasSig = Boolean(bundle.signature && typeof bundle.signature === "object" && !bundle.scrubbedBodies);
  if (hasSig) {
    writeFileSync(join(dest, SIGNATURE_FILE), `${JSON.stringify(bundle.signature, null, 2)}\n`, { mode: 0o600 });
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
  const scrubbed = Boolean(metadataPatch.scrubbedBodies || sourceReader.manifest.metadata?.scrubbedBodies);
  const runId = metadataPatch.runId ?? (scrubbed ? `viewonly-${shortHash(sourceReader.manifest.rootHash, 8)}` : `${sourceReader.manifest.runId}_shrunk`);
  if (runId === sourceReader.manifest.runId) {
    throw new Error("Derived cassette runId must differ from the original recording.");
  }
  const writer = new CassetteWriter(targetDir, {
    runId,
    mode: sourceReader.manifest.mode,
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
  });

  const seqMap = new Map();
  subsetEvents.forEach((ev, idx) => seqMap.set(ev.seq, idx));
  const copied = new Set();

  for (const ev of subsetEvents) {
    const { seq: _s, prevHash: _p, hash: _h, kind: _k, payloadRef, payload, parentSeq, causedByLlmSeq, workspaceDelta, ...rest } = ev;
    if (scrubbed) {
      for (const k of ["snapshotRef", "payloadSize", "root", "workspace", "sourcePath", "command", "args", "cwd", "sandboxDir"]) {
        delete rest[k];
      }
      const meta = {
        ...rest,
        ...(seqMap.has(parentSeq) ? { parentSeq: seqMap.get(parentSeq) } : {}),
        ...(seqMap.has(causedByLlmSeq) ? { causedByLlmSeq: seqMap.get(causedByLlmSeq) } : {}),
        ...(workspaceDelta ? { workspaceDelta: { changedCount: workspaceDelta.changedCount } } : {}),
      };
      writer.append(ev.kind, meta, { ts: "1970-01-01T00:00:00.000Z", durationMs: ev.durationMs });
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
