import { existsSync, lstatSync, readFileSync, readdirSync } from "node:fs";
import { join, relative, resolve } from "node:path";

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
 * Capture a lightweight, content-addressed snapshot of a workspace directory.
 * Stores text blobs in the cassette (redacted at write time unless disabled)
 * and records hashes/sizes for every included file. Sensitive files (.env*,
 * private keys, credential stores) are excluded from content capture.
 */
export function captureWorkspaceSnapshot(workspaceDir, writer, options = {}) {
  const root = resolve(workspaceDir);
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const ignoredDirs = options.ignoredDirs ?? DEFAULT_IGNORED_DIRS;

  const files = {};
  const skipped = { sensitive: 0, binary: 0, large: 0, symlinks: 0, truncated: false };
  let count = 0;

  if (!existsSync(root)) {
    return { root, fileCount: 0, files, skipped };
  }

  function walk(currentDir) {
    if (count >= maxFiles) {
      skipped.truncated = true;
      return;
    }
    let entries;
    try {
      entries = readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
        a.name.localeCompare(b.name),
      );
    } catch {
      return;
    }

    for (const entry of entries) {
      if (count >= maxFiles) {
        skipped.truncated = true;
        return;
      }
      const fullPath = join(currentDir, entry.name);
      const rel = relative(root, fullPath).replace(/\\/g, "/");

      if (entry.isDirectory()) {
        if (ignoredDirs.has(entry.name)) continue;
        walk(fullPath);
        continue;
      }

      let st;
      try {
        st = lstatSync(fullPath);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        skipped.symlinks++;
        continue;
      }
      if (!st.isFile()) continue;

      if (isSensitiveFile(rel)) {
        skipped.sensitive++;
        files[rel] = { excluded: "sensitive", size: st.size };
        count++;
        continue;
      }

      if (st.size > maxFileBytes) {
        skipped.large++;
        const buf = readFileSync(fullPath);
        files[rel] = { hash: sha256(buf), size: st.size, stored: false, reason: "large" };
        count++;
        continue;
      }

      const buf = readFileSync(fullPath);
      if (looksBinary(buf)) {
        skipped.binary++;
        files[rel] = { hash: sha256(buf), size: st.size, stored: false, reason: "binary" };
        count++;
        continue;
      }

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
      files[rel] = {
        ref: `sha256:${hash}`,
        hash,
        size,
        stored: true,
        ...(redacted ? { redacted: true } : {}),
      };
      count++;
    }
  }

  walk(root);

  const snapshot = {
    root,
    fileCount: count,
    files,
    skipped,
  };
  const stored = writer.putJson(snapshot);
  return {
    snapshotRef: stored.ref,
    snapshotHash: stored.hash,
    fileCount: count,
    files,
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

function looksBinary(buf) {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}
