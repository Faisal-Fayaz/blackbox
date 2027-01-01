import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, existsSync, lstatSync, mkdirSync, openSync, readFileSync, readSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

import { diffLines, sha256 } from "./canonical.js";
import { isSensitiveFile, redactString } from "./redact.js";

const DEFAULT_IGNORED_DIRS = new Set([
  ".git",
  ".blackbox",
  "node_modules",
  ".venv",
  "__pycache__",
  "dist",
  "build",
  "target",
  ".next",
  ".cache",
]);

const DEFAULT_MAX_FILES = 2000;
const DEFAULT_MAX_FILE_BYTES = 512 * 1024;

/**
 * List workspace files honoring `.gitignore` when inside a git repository,
 * falling back to a safe recursive walk otherwise.
 */
function listCandidateFiles(root, ignoredDirs, maxFiles) {
  try {
    // Only use git ls-files when `root` itself is not ignored by an enclosing
    // repository (e.g., sandboxes living under `.blackbox/` or `tmp/`).
    const top = execFileSync("git", ["-C", root, "rev-parse", "--show-toplevel"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 5000,
    }).trim();
    if (resolve(top) !== resolve(root)) {
      let ignoredByParent = false;
      try {
        execFileSync("git", ["-C", top, "check-ignore", "-q", root], {
          stdio: "ignore",
          timeout: 5000,
        });
        ignoredByParent = true;
      } catch {
        ignoredByParent = false;
      }
      if (ignoredByParent) throw new Error("workspace ignored by parent git repo");
    }

    const out = execFileSync(
      "git",
      ["-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
      { encoding: "buffer", stdio: ["ignore", "pipe", "ignore"], timeout: 5000 },
    );
    const items = out
      .toString("utf8")
      .split("\0")
      .filter((rel) => rel.length > 0 && !rel.startsWith(".blackbox/"));
    items.sort();
    return { source: "git", files: items.slice(0, maxFiles), truncated: items.length > maxFiles };
  } catch {
    const files = [];
    let truncated = false;
    let unreadable = 0;
    function walk(dir) {
      if (files.length >= maxFiles) {
        truncated = true;
        return;
      }
      let entries;
      try {
        entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
          a.name.localeCompare(b.name),
        );
      } catch {
        unreadable++;
        return;
      }
      for (const entry of entries) {
        if (files.length >= maxFiles) {
          truncated = true;
          return;
        }
        const full = join(dir, entry.name);
        if (entry.isDirectory()) {
          if (ignoredDirs.has(entry.name)) continue;
          walk(full);
          continue;
        }
        files.push(relative(root, full).replace(/\\/g, "/"));
      }
    }
    walk(root);
    return { source: "walk", files, truncated, unreadable };
  }
}

/**
 * Capture a lightweight, content-addressed snapshot of a workspace directory.
 * Uses `git ls-files` (respecting `.gitignore`) when available and supports an
 * optional `statCache` Map so unchanged files skip re-reading and re-hashing
 * across sequential tool calls.
 */
export function captureWorkspaceSnapshot(workspaceDir, writer, options = {}) {
  const root = resolve(workspaceDir);
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const ignoredDirs = options.ignoredDirs ?? DEFAULT_IGNORED_DIRS;
  const statCache = options.statCache ?? null;

  const files = {};
  const skipped = { sensitive: 0, binary: 0, large: 0, symlinks: 0, truncated: false };
  let cacheHits = 0;
  let source = "none";

  if (!existsSync(root)) {
    return { root, source, fileCount: 0, cacheHits, files, skipped };
  }

  const listing = listCandidateFiles(root, ignoredDirs, maxFiles);
  source = listing.source;
  if (listing.truncated) skipped.truncated = true;
  if (listing.unreadable) skipped.unreadable = listing.unreadable;

  let count = 0;
  for (const rel of listing.files) {
    const normalized = rel.replace(/\\/g, "/");
    const fullPath = join(root, rel);
    let st;
    try {
      st = lstatSync(fullPath, { bigint: true });
    } catch (err) {
      // A tracked deletion is expected in a git workspace.
      if (err.code !== "ENOENT") skipped.unreadable = (skipped.unreadable ?? 0) + 1;
      continue;
    }
    if (st.isSymbolicLink()) {
      skipped.symlinks++;
      continue;
    }
    if (!st.isFile()) continue;

    const fileSize = Number(st.size);
    if (isSensitiveFile(normalized)) {
      skipped.sensitive++;
      files[normalized] = { excluded: "sensitive", size: fileSize };
      count++;
      continue;
    }

    if (statCache) {
      const cached = statCache.get(normalized);
      if (
        cached &&
        cached.dev === st.dev &&
        cached.ino === st.ino &&
        cached.size === st.size &&
        cached.mtimeNs === st.mtimeNs &&
        cached.ctimeNs === st.ctimeNs
      ) {
        files[normalized] = cached.entry;
        if (cached.entry.reason === "large") skipped.large++;
        if (cached.entry.reason === "binary") skipped.binary++;
        cacheHits++;
        count++;
        continue;
      }
    }

    let entry;
    if (fileSize > maxFileBytes) {
      skipped.large++;
      entry = { hash: sha256FileStream(fullPath), size: fileSize, stored: false, reason: "large" };
    } else {
      const buf = readFileSync(fullPath);
      if (looksBinary(buf)) {
        skipped.binary++;
        entry = { hash: sha256(buf), size: fileSize, stored: false, reason: "binary" };
      } else {
        let text = buf.toString("utf8");
        let redacted = false;
        if (writer.redact) {
          const before = writer.redactionStats.count;
          const scrubbed = redactString(text, writer.redactionStats);
          if (writer.redactionStats.count > before) {
            text = scrubbed;
            redacted = true;
          }
        }
        const storedBuf = Buffer.from(text, "utf8");
        const { hash, size } = writer.putBytes(storedBuf);
        entry = {
          ref: `sha256:${hash}`,
          hash,
          size,
          stored: true,
          ...(redacted ? { redacted: true } : {}),
        };
      }
    }

    files[normalized] = entry;
    if (statCache) {
      statCache.set(normalized, {
        dev: st.dev,
        ino: st.ino,
        size: st.size,
        mtimeNs: st.mtimeNs,
        ctimeNs: st.ctimeNs,
        entry,
      });
    }
    count++;
  }

  const snapshot = {
    root,
    source,
    fileCount: count,
    files,
    skipped,
  };
  const stored = writer.putJson(snapshot);
  return {
    snapshotRef: stored.ref,
    snapshotHash: stored.hash,
    source,
    cacheHits,
    fileCount: count,
    files,
    skipped,
  };
}

/**
 * Find the snapshot reference representing the workspace at event `seq`
 * (or right before `seq` when `before: true`).
 */
export function findSnapshotRefForSeq(reader, seq = null, options = {}) {
  const { before = false } = options;
  const events = reader.readEvents();
  let targetSeq;
  if (seq === null || seq === undefined) {
    targetSeq = events.at(-1)?.seq ?? 0;
  } else {
    targetSeq = Number(seq);
    if (!Number.isSafeInteger(targetSeq) || targetSeq < 0) {
      throw new Error(`Invalid snapshot seq: ${seq} (expected a non-negative integer).`);
    }
  }

  let chosen = null;
  for (const ev of events) {
    if (ev.seq > targetSeq) break;
    if (before && ev.seq === targetSeq && ev.workspaceDelta?.beforeRef) {
      return { seq: ev.seq, snapshotRef: ev.workspaceDelta.beforeRef, source: "delta.before" };
    }
    if (before && ev.seq === targetSeq) {
      break;
    }
    if (ev.kind === "workspace.snapshot" && ev.snapshotRef) {
      chosen = { seq: ev.seq, snapshotRef: ev.snapshotRef, source: `workspace.snapshot:${ev.phase}` };
    } else if (ev.workspaceDelta?.afterRef) {
      chosen = { seq: ev.seq, snapshotRef: ev.workspaceDelta.afterRef, source: "delta.after" };
    }
  }

  if (!chosen) {
    throw new Error(`No workspace snapshot found at or before seq=${targetSeq} in ${reader.dir}`);
  }
  return chosen;
}

/**
 * Materialize a recorded workspace snapshot into a clean directory (jailed
 * against path traversal). Refuses to write into a non-empty directory unless
 * `force: true` is passed.
 */
export function restoreWorkspaceSnapshot(reader, options = {}) {
  const {
    seq = null,
    before = false,
    outDir,
    force = false,
    allowTampered = false,
  } = options;

  if (!outDir) throw new Error("restore requires --out <dir>.");
  const verify = reader.verify();
  if (!verify.ok && !allowTampered) {
    throw new Error(`Cassette verification failed before restore: ${verify.errors.join("; ")}`);
  }

  const dest = resolve(outDir);
  if (existsSync(dest)) {
    const existing = readdirSync(dest);
    if (existing.length > 0 && !force) {
      throw new Error(`Refusing to restore into non-empty directory ${dest} (pass --force to overwrite).`);
    }
  } else {
    mkdirSync(dest, { recursive: true });
  }

  const refInfo = findSnapshotRefForSeq(reader, seq, { before });
  const snap = reader.readBlobJson(refInfo.snapshotRef);
  const files = snap?.files ?? {};

  const restored = [];
  const skipped = [];

  const destReal = realpathSync(dest);
  const normPath = (p) => (process.platform === "win32" ? p.toLowerCase() : p);
  const insideDest = (p) => normPath(p) === normPath(destReal) || normPath(p).startsWith(normPath(destReal + sep));

  for (const [rel, meta] of Object.entries(files).sort(([a], [b]) => a.localeCompare(b))) {
    if (
      typeof rel !== "string" ||
      !rel.length ||
      isAbsolute(rel) ||
      /^[A-Za-z]:/.test(rel) ||
      rel.split(/[\\/]/).includes("..")
    ) {
      throw new Error(`Unsafe snapshot path rejected during restore: ${rel}`);
    }
    const targetPath = resolve(join(destReal, rel));
    if (normPath(targetPath) === normPath(destReal) || !normPath(targetPath).startsWith(normPath(destReal + sep))) {
      throw new Error(`Snapshot path escapes target directory: ${rel}`);
    }

    if (!meta?.stored || !meta?.ref) {
      skipped.push({ path: rel, reason: meta?.excluded ?? meta?.reason ?? "not_stored" });
      continue;
    }

    // Refuse to traverse or overwrite any symlink segment inside dest.
    const parts = rel.split(/[\\/]/).filter(Boolean);
    let walk = destReal;
    for (const part of parts) {
      walk = join(walk, part);
      try {
        if (lstatSync(walk).isSymbolicLink()) {
          throw new Error(`Refusing to restore through symlink: ${rel}`);
        }
      } catch (err) {
        if (err.code !== "ENOENT") throw err;
        break;
      }
    }

    const bytes = reader.readBlobBytes(meta.ref);
    mkdirSync(dirname(targetPath), { recursive: true });
    const parentReal = realpathSync(dirname(targetPath));
    if (!insideDest(parentReal)) {
      throw new Error(`Snapshot parent directory escapes target directory: ${rel}`);
    }
    try {
      if (lstatSync(targetPath).isSymbolicLink()) {
        throw new Error(`Refusing to overwrite symlink during restore: ${rel}`);
      }
    } catch (err) {
      if (err.code !== "ENOENT") throw err;
    }
    writeFileSync(targetPath, bytes);
    restored.push(rel);
  }

  return {
    outDir: dest,
    snapshotSeq: refInfo.seq,
    snapshotRef: refInfo.snapshotRef,
    source: refInfo.source,
    restoredCount: restored.length,
    restored,
    skipped,
  };
}

/**
 * Compute file-level delta between two snapshot objects (added, modified,
 * removed). Includes unified-style line diffs when both blobs are readable.
 */
export function diffWorkspaceSnapshots(beforeSnap, afterSnap, reader = null, options = {}) {
  const beforeFiles = beforeSnap?.files ?? {};
  const afterFiles = afterSnap?.files ?? {};
  const allPaths = [...new Set([...Object.keys(beforeFiles), ...Object.keys(afterFiles)])].sort();
  const includeTextDiff = options.includeTextDiff !== false && reader !== null;

  const changes = [];
  for (const rel of allPaths) {
    const a = beforeFiles[rel];
    const b = afterFiles[rel];

    if (!a && b) {
      const entry = { path: rel, status: "added", sizeAfter: b.size, refAfter: b.ref ?? null };
      if (includeTextDiff && b.stored && b.ref && reader.hasBlob(b.ref)) {
        entry.diff = diffLines(null, reader.readBlobText(b.ref));
      }
      changes.push(entry);
      continue;
    }

    if (a && !b) {
      const entry = { path: rel, status: "removed", sizeBefore: a.size, refBefore: a.ref ?? null };
      if (includeTextDiff && a.stored && a.ref && reader.hasBlob(a.ref)) {
        entry.diff = diffLines(reader.readBlobText(a.ref), null);
      }
      changes.push(entry);
      continue;
    }

    if (a.excluded || b.excluded) continue;
    if (a.hash !== b.hash) {
      const entry = {
        path: rel,
        status: "modified",
        sizeBefore: a.size,
        sizeAfter: b.size,
        refBefore: a.ref ?? null,
        refAfter: b.ref ?? null,
      };
      if (
        includeTextDiff &&
        a.stored &&
        b.stored &&
        a.ref &&
        b.ref &&
        reader.hasBlob(a.ref) &&
        reader.hasBlob(b.ref)
      ) {
        entry.diff = diffLines(reader.readBlobText(a.ref), reader.readBlobText(b.ref));
      }
      changes.push(entry);
    }
  }

  return changes;
}

export function formatUnifiedDiff(change, indent = "    ") {
  const lines = [`${indent}--- a/${change.path}`, `${indent}+++ b/${change.path}`];
  const hunks = change.diff?.hunks ?? [];
  for (const h of hunks) {
    if (h.op === "add") lines.push(`${indent}+ ${h.text}`);
    else if (h.op === "del") lines.push(`${indent}- ${h.text}`);
    else if (h.op === "gap") lines.push(`${indent}  …`);
    else if (h.op === "note") lines.push(`${indent}  ${h.text}`);
    else lines.push(`${indent}  ${h.text}`);
  }
  return lines.join("\n");
}

function sha256FileStream(filePath) {
  const hash = createHash("sha256");
  const fd = openSync(filePath, "r");
  const chunk = Buffer.allocUnsafe(64 * 1024);
  try {
    let bytesRead;
    while ((bytesRead = readSync(fd, chunk, 0, chunk.length, null)) > 0) {
      hash.update(chunk.subarray(0, bytesRead));
    }
  } finally {
    closeSync(fd);
  }
  return hash.digest("hex");
}

function looksBinary(buf) {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}
