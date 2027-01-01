import {
  appendFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { basename, join, resolve, sep } from "node:path";
import { randomBytes } from "node:crypto";

import { canonicalJson, sha256, sha256Json } from "./canonical.js";
import { redactValue } from "./redact.js";

export const SCHEMA_VERSION = 1;
export const GENESIS_HASH = "0".repeat(64);
const INLINE_BLOB_THRESHOLD = 4096;

export function generateRunId(prefix = "run") {
  const ts = new Date().toISOString().replace(/[:.]/g, "-").replace("T", "_").slice(0, 19);
  const rand = randomBytes(3).toString("hex");
  return `${prefix}_${ts}_${rand}`;
}

export function blobPathFor(dir, hash) {
  return join(dir, "blobs", hash.slice(0, 2), hash);
}

/**
 * Append-only, content-addressed, hash-chained flight-recorder cassette.
 *
 * Layout:
 *   <dir>/manifest.json   metadata, counts, rootHash, redaction stats, workspace refs
 *   <dir>/tape.jsonl      canonical JSONL events chained via prevHash -> hash
 *   <dir>/blobs/<xx>/<sha256>   deduplicated payload & file snapshots
 */
export class CassetteWriter {
  constructor(dir, options = {}) {
    this.dir = resolve(dir);
    this.blobsDir = join(this.dir, "blobs");
    this.tapePath = join(this.dir, "tape.jsonl");
    this.manifestPath = join(this.dir, "manifest.json");
    this.redact = options.redact !== false;
    this.redactPii = Boolean(options.redactPii);
    this.inlineThreshold = options.inlineThreshold ?? INLINE_BLOB_THRESHOLD;
    this.redactionStats = { count: 0 };

    mkdirSync(this.blobsDir, { recursive: true });

    this.isNew = true;
    this.seq = 0;
    this.prevHash = GENESIS_HASH;
    this.startedAt = new Date().toISOString();
    this.counts = {};
    this.blobsWritten = 0;
    this.manifest = {
      schemaVersion: SCHEMA_VERSION,
      tool: "blackbox",
      runId: options.runId ?? basename(this.dir),
      mode: options.mode ?? "generic",
      label: options.label ?? null,
      cwd: options.cwd ?? process.cwd(),
      command: options.command ?? null,
      source: options.source ?? null,
      redact: this.redact,
      redactPii: this.redactPii,
      startedAt: this.startedAt,
      finishedAt: null,
      eventCount: 0,
      eventCounts: {},
      blobs: 0,
      redactions: 0,
      rootHash: GENESIS_HASH,
      metadata: options.metadata ?? {},
    };
    this._writeManifest();
  }

  /**
   * Open an existing cassette for hash-chained appending, or create a new one
   * if `manifest.json` does not exist yet. Refuses to append to a tampered tape.
   */
  static openOrCreate(dir, options = {}) {
    const resolved = resolve(dir);
    const manifestPath = join(resolved, "manifest.json");
    if (!existsSync(manifestPath)) {
      return new CassetteWriter(resolved, options);
    }

    const reader = new CassetteReader(resolved);
    const verify = reader.verify();
    if (!verify.ok) {
      throw new Error(
        `Refusing to append to tampered cassette ${resolved}: ${verify.errors.join("; ")}`,
      );
    }

    const writer = Object.create(CassetteWriter.prototype);
    writer.dir = resolved;
    writer.blobsDir = join(resolved, "blobs");
    writer.tapePath = join(resolved, "tape.jsonl");
    writer.manifestPath = manifestPath;
    writer.redact = options.redact !== undefined ? options.redact !== false : reader.manifest.redact !== false;
    writer.redactPii = options.redactPii !== undefined ? Boolean(options.redactPii) : Boolean(reader.manifest.redactPii);
    writer.inlineThreshold = options.inlineThreshold ?? INLINE_BLOB_THRESHOLD;
    writer.redactionStats = { count: reader.manifest.redactions ?? 0 };
    writer.isNew = false;
    writer.seq = verify.eventCount;
    writer.prevHash = verify.rootHash;
    writer.startedAt = reader.manifest.startedAt;
    writer.counts = { ...(reader.manifest.eventCounts ?? {}) };
    writer.blobsWritten = reader.manifest.blobs ?? verify.blobCount;
    writer.manifest = { ...reader.manifest };
    mkdirSync(writer.blobsDir, { recursive: true });
    return writer;
  }

  putBytes(buf) {
    const data = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
    const hash = sha256(data);
    const dest = blobPathFor(this.dir, hash);
    if (!existsSync(dest)) {
      mkdirSync(join(this.blobsDir, hash.slice(0, 2)), { recursive: true });
      writeFileSync(dest, data, { mode: 0o600 });
      this.blobsWritten++;
    }
    return { hash, size: data.length };
  }

  putJson(value) {
    const safe = redactValue(value, { enabled: this.redact, pii: this.redactPii, stats: this.redactionStats });
    const serialized = canonicalJson(safe);
    const buf = Buffer.from(serialized, "utf8");
    const { hash, size } = this.putBytes(buf);
    return { ref: `sha256:${hash}`, hash, size, value: safe };
  }

  /**
   * Append one event to tape.jsonl. Large `payload` values are stored as
   * content-addressed blobs with a compact `payloadRef` while small payloads
   * stay inline for easy grep and debugging.
   */
  append(kind, data = {}, options = {}) {
    const safeData = redactValue(data, { enabled: this.redact, pii: this.redactPii, stats: this.redactionStats });
    let payloadField = {};

    if (options.payload !== undefined) {
      const safePayload = redactValue(options.payload, {
        enabled: this.redact,
        pii: this.redactPii,
        stats: this.redactionStats,
      });
      const serialized = canonicalJson(safePayload);
      if (Buffer.byteLength(serialized, "utf8") > this.inlineThreshold || options.forceBlob) {
        const { hash, size } = this.putBytes(Buffer.from(serialized, "utf8"));
        payloadField = { payloadRef: `sha256:${hash}`, payloadSize: size };
      } else {
        payloadField = { payload: safePayload };
      }
    }

    const eventBase = {
      seq: this.seq,
      ts: options.ts ?? new Date().toISOString(),
      kind,
      ...(options.durationMs !== undefined ? { durationMs: options.durationMs } : {}),
      ...(options.parentSeq !== undefined ? { parentSeq: options.parentSeq } : {}),
      ...safeData,
      ...payloadField,
      prevHash: this.prevHash,
    };

    const hash = sha256Json(eventBase);
    const event = { ...eventBase, hash };

    appendFileSync(this.tapePath, `${canonicalJson(event)}\n`, { encoding: "utf8", mode: 0o600 });

    this.seq++;
    this.prevHash = hash;
    this.counts[kind] = (this.counts[kind] ?? 0) + 1;
    this._writeManifest();
    return event;
  }

  setMetadata(patch) {
    this.manifest.metadata = { ...this.manifest.metadata, ...patch };
    this._writeManifest();
  }

  finalize(extra = {}) {
    this.manifest.finishedAt = new Date().toISOString();
    if (extra.metadata) {
      this.manifest.metadata = { ...this.manifest.metadata, ...extra.metadata };
    }
    this._writeManifest();
    return this.manifest;
  }

  _writeManifest() {
    this.manifest.eventCount = this.seq;
    this.manifest.eventCounts = { ...this.counts };
    this.manifest.blobs = this.blobsWritten;
    this.manifest.redactions = this.redactionStats.count;
    this.manifest.rootHash = this.prevHash;
    writeFileSync(this.manifestPath, `${JSON.stringify(this.manifest, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
  }
}

/**
 * Read-only handle to a recorded cassette.
 */
export class CassetteReader {
  constructor(dir) {
    this.dir = resolve(dir);
    this.manifestPath = join(this.dir, "manifest.json");
    this.tapePath = join(this.dir, "tape.jsonl");
    if (!existsSync(this.manifestPath)) {
      throw new Error(`Not a blackbox cassette (missing manifest.json): ${this.dir}`);
    }
    const parsedManifest = JSON.parse(readFileSync(this.manifestPath, "utf8"));
    if (!parsedManifest || typeof parsedManifest !== "object" || Array.isArray(parsedManifest)) {
      throw new Error(`Invalid manifest.json in cassette ${this.dir}: expected a JSON object`);
    }
    this.manifest = parsedManifest;
  }

  readEvents() {
    if (!existsSync(this.tapePath)) return [];
    const raw = readFileSync(this.tapePath, "utf8");
    const lines = raw.split(/\r?\n/).filter((l) => l.length > 0);
    return lines.map((line, idx) => {
      try {
        return JSON.parse(line);
      } catch (err) {
        throw new Error(`Corrupt JSON on tape.jsonl line ${idx + 1}: ${err.message}`);
      }
    });
  }

  hasBlob(refOrHash) {
    const hash = stripShaPrefix(refOrHash);
    return /^[0-9a-f]{64}$/.test(hash) && existsSync(blobPathFor(this.dir, hash));
  }

  readBlobBytes(refOrHash) {
    const hash = stripShaPrefix(refOrHash);
    if (!/^[0-9a-f]{64}$/.test(hash)) {
      throw new Error(`Invalid blob reference: ${refOrHash}`);
    }
    const p = blobPathFor(this.dir, hash);
    if (!existsSync(p)) {
      throw new Error(`Missing blob ${hash} in cassette ${this.dir}`);
    }
    const buf = readFileSync(p);
    const actual = sha256(buf);
    if (actual !== hash) {
      throw new Error(`Blob checksum mismatch: expected ${hash}, got ${actual}`);
    }
    return buf;
  }

  readBlobJson(refOrHash) {
    const buf = this.readBlobBytes(refOrHash);
    return JSON.parse(buf.toString("utf8"));
  }

  readBlobText(refOrHash) {
    return this.readBlobBytes(refOrHash).toString("utf8");
  }

  resolvePayload(event) {
    if (Object.hasOwn(event, "payload")) return event.payload;
    if (event.payloadRef) return this.readBlobJson(event.payloadRef);
    return undefined;
  }

  /**
   * Verify event hash chain, sequential numbering, manifest rootHash/count,
   * and every referenced content-addressed blob hash.
   */
  verify() {
    const errors = [];
    let events = [];

    try {
      events = this.readEvents();
    } catch (err) {
      return { ok: false, eventCount: 0, blobCount: 0, rootHash: null, errors: [err.message] };
    }

    let expectedPrev = GENESIS_HASH;
    const checkedBlobs = new Set();

    for (let i = 0; i < events.length; i++) {
      const ev = events[i];
      if (!ev || typeof ev !== "object" || Array.isArray(ev)) {
        errors.push(`Event ${i}: expected a JSON object`);
        continue;
      }
      if (ev.seq !== i) {
        errors.push(`Event ${i}: expected seq=${i}, got seq=${ev.seq}`);
      }
      if (ev.prevHash !== expectedPrev) {
        errors.push(
          `Event ${i}: prevHash mismatch (expected ${expectedPrev.slice(0, 12)}, got ${String(ev.prevHash).slice(0, 12)})`,
        );
      }
      const { hash, ...withoutHash } = ev;
      const computed = sha256Json(withoutHash);
      if (hash !== computed) {
        errors.push(
          `Event ${i}: hash mismatch (expected ${computed.slice(0, 12)}, got ${String(hash).slice(0, 12)})`,
        );
      }
      expectedPrev = hash ?? computed;

      const queue = collectBlobRefs(ev);
      while (queue.length > 0) {
        const ref = queue.pop();
        if (checkedBlobs.has(ref)) continue;
        checkedBlobs.add(ref);
        try {
          const buf = this.readBlobBytes(ref);
          const nested = tryParseJsonContainer(buf);
          if (nested !== null) {
            for (const nestedRef of collectBlobRefs(nested)) {
              if (!checkedBlobs.has(nestedRef)) queue.push(nestedRef);
            }
          }
        } catch (err) {
          errors.push(`Event ${i}: ${err.message}`);
        }
      }
    }

    if (this.manifest.eventCount !== events.length) {
      errors.push(
        `Manifest eventCount mismatch (manifest=${this.manifest.eventCount}, tape=${events.length})`,
      );
    }
    if (this.manifest.rootHash !== expectedPrev) {
      errors.push(
        `Manifest rootHash mismatch (manifest=${String(this.manifest.rootHash).slice(0, 12)}, computed=${expectedPrev.slice(0, 12)})`,
      );
    }

    return {
      ok: errors.length === 0,
      eventCount: events.length,
      blobCount: checkedBlobs.size,
      rootHash: expectedPrev,
      errors,
    };
  }
}

export function stripShaPrefix(refOrHash) {
  return String(refOrHash).startsWith("sha256:") ? String(refOrHash).slice(7) : String(refOrHash);
}

/**
 * Deduplicate large base64 MCP `image` / `audio` content blocks into raw
 * binary cassette blobs referenced via `dataRef: "sha256:..."` so screenshot-
 * heavy sessions keep `tape.jsonl` compact and verifiable.
 */
export function externalizeMediaBlocks(result, writer, minBase64Chars = 1024) {
  if (!result || typeof result !== "object" || !Array.isArray(result.content)) {
    return result;
  }
  let changed = false;
  const content = result.content.map((block) => {
    if (
      block &&
      typeof block === "object" &&
      (block.type === "image" || block.type === "audio") &&
      typeof block.data === "string" &&
      block.data.length >= minBase64Chars
    ) {
      changed = true;
      const buf = Buffer.from(block.data, "base64");
      const { hash, size } = writer.putBytes(buf);
      const { data: _d, ...meta } = block;
      return { ...meta, dataRef: `sha256:${hash}`, bytes: size, encoding: "base64-externalized" };
    }
    return block;
  });
  return changed ? { ...result, content } : result;
}

function collectBlobRefs(value, out = []) {
  if (typeof value === "string") {
    if (/^sha256:[0-9a-f]{64}$/.test(value)) out.push(value);
    return out;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectBlobRefs(item, out);
    return out;
  }
  if (value && typeof value === "object") {
    for (const v of Object.values(value)) collectBlobRefs(v, out);
  }
  return out;
}

function tryParseJsonContainer(buf) {
  let i = 0;
  while (i < buf.length && (buf[i] === 0x20 || buf[i] === 0x09 || buf[i] === 0x0a || buf[i] === 0x0d)) {
    i++;
  }
  if (i >= buf.length || (buf[i] !== 0x7b && buf[i] !== 0x5b)) return null;
  try {
    return JSON.parse(buf.toString("utf8"));
  } catch {
    return null;
  }
}

export function listCassettes(rootDir) {
  const resolved = resolve(rootDir);
  if (!existsSync(resolved)) return [];
  const rootReal = realpathSync(resolved);
  const norm = (p) => (process.platform === "win32" ? p.toLowerCase() : p);
  const entries = readdirSync(resolved);
  const runs = [];
  for (const name of entries) {
    const dir = join(resolved, name);
    try {
      const lst = lstatSync(dir);
      if (lst.isSymbolicLink()) {
        const real = realpathSync(dir);
        if (norm(real) !== norm(rootReal) && !norm(real).startsWith(norm(rootReal + sep))) {
          continue;
        }
      }
      if (!statSync(dir).isDirectory()) continue;
      if (!existsSync(join(dir, "manifest.json"))) continue;
      const reader = new CassetteReader(dir);
      runs.push({ dir, manifest: reader.manifest });
    } catch {
      // skip unreadable entries
    }
  }
  runs.sort((a, b) => String(b.manifest.startedAt).localeCompare(String(a.manifest.startedAt)));
  return runs;
}
