import { createHash } from "node:crypto";

/**
 * Deterministic canonical JSON serialization (sorted object keys, undefined
 * object properties omitted just like JSON.stringify).
 */
export function canonicalJson(value) {
  return JSON.stringify(sortValue(value));
}

function sortValue(value) {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : sortValue(item)));
  }
  if (typeof value.toJSON === "function") {
    return sortValue(value.toJSON());
  }
  const out = {};
  for (const key of Object.keys(value).sort()) {
    const v = value[key];
    if (v !== undefined) {
      out[key] = sortValue(v);
    }
  }
  return out;
}

export function sha256(input) {
  const hash = createHash("sha256");
  hash.update(input);
  return hash.digest("hex");
}

export function sha256Json(value) {
  return sha256(canonicalJson(value));
}

export function shortHash(hex, len = 12) {
  return String(hex).slice(0, len);
}

export function deepEqual(a, b) {
  if (Object.is(a, b)) return true;
  return canonicalJson(a) === canonicalJson(b);
}

/**
 * Produce a compact list of structural differences between two JSON values.
 * Bounded so massive payloads stay readable in terminal and HTML reports.
 */
export function diffJson(before, after, path = "$", limit = 40, out = []) {
  if (out.length >= limit) return out;
  if (Object.is(before, after)) return out;

  const tBefore = valueType(before);
  const tAfter = valueType(after);

  if (tBefore !== tAfter) {
    out.push({ path, kind: "type", before, after });
    return out;
  }

  if (tBefore === "primitive") {
    if (before !== after) {
      out.push({ path, kind: "changed", before, after });
    }
    return out;
  }

  if (tBefore === "array") {
    const maxLen = Math.max(before.length, after.length);
    for (let i = 0; i < maxLen && out.length < limit; i++) {
      const childPath = `${path}[${i}]`;
      if (i >= before.length) {
        out.push({ path: childPath, kind: "added", after: after[i] });
      } else if (i >= after.length) {
        out.push({ path: childPath, kind: "removed", before: before[i] });
      } else {
        diffJson(before[i], after[i], childPath, limit, out);
      }
    }
    return out;
  }

  const keys = new Set([...Object.keys(before), ...Object.keys(after)]);
  for (const key of [...keys].sort()) {
    if (out.length >= limit) break;
    const childPath = /^[A-Za-z_][A-Za-z0-9_]*$/.test(key)
      ? `${path}.${key}`
      : `${path}[${JSON.stringify(key)}]`;
    const hasA = Object.hasOwn(before, key) && before[key] !== undefined;
    const hasB = Object.hasOwn(after, key) && after[key] !== undefined;
    if (!hasA && hasB) {
      out.push({ path: childPath, kind: "added", after: after[key] });
    } else if (hasA && !hasB) {
      out.push({ path: childPath, kind: "removed", before: before[key] });
    } else {
      diffJson(before[key], after[key], childPath, limit, out);
    }
  }
  return out;
}

function valueType(v) {
  if (v === null || typeof v !== "object") return "primitive";
  if (Array.isArray(v)) return "array";
  return "object";
}

export function truncatePreview(value, maxLen = 160) {
  const str = typeof value === "string" ? value : JSON.stringify(value);
  if (str === undefined) return "undefined";
  if (str.length <= maxLen) return str;
  return `${str.slice(0, maxLen - 1)}…`;
}

/**
 * Simple deterministic line diff using Myers-style LCS table bounded for size.
 * Falls back to full replace summary if either file exceeds maxLines.
 */
export function diffLines(beforeText, afterText, maxLines = 400) {
  const a = beforeText === null ? [] : beforeText.split(/\r?\n/);
  const b = afterText === null ? [] : afterText.split(/\r?\n/);

  if (a.length > maxLines || b.length > maxLines) {
    let added = 0;
    let removed = 0;
    const aSet = new Map();
    for (const line of a) aSet.set(line, (aSet.get(line) ?? 0) + 1);
    for (const line of b) {
      const count = aSet.get(line) ?? 0;
      if (count > 0) aSet.set(line, count - 1);
      else added++;
    }
    for (const count of aSet.values()) removed += count;
    return {
      truncated: true,
      added,
      removed,
      hunks: [
        { op: "note", text: `Diff truncated (${a.length} -> ${b.length} lines; +${added} -${removed})` },
      ],
    };
  }

  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) dp[i][j] = dp[i + 1][j + 1] + 1;
      else dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
    }
  }

  const ops = [];
  let i = 0;
  let j = 0;
  let added = 0;
  let removed = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      ops.push({ op: "same", text: a[i], lineA: i + 1, lineB: j + 1 });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ op: "del", text: a[i], lineA: i + 1 });
      removed++;
      i++;
    } else {
      ops.push({ op: "add", text: b[j], lineB: j + 1 });
      added++;
      j++;
    }
  }
  while (i < m) {
    ops.push({ op: "del", text: a[i], lineA: i + 1 });
    removed++;
    i++;
  }
  while (j < n) {
    ops.push({ op: "add", text: b[j], lineB: j + 1 });
    added++;
    j++;
  }

  // Keep 2 lines of context around edits.
  const keep = new Uint8Array(ops.length);
  for (let k = 0; k < ops.length; k++) {
    if (ops[k].op !== "same") {
      for (let c = Math.max(0, k - 2); c <= Math.min(ops.length - 1, k + 2); c++) {
        keep[c] = 1;
      }
    }
  }

  const hunks = [];
  let skipping = false;
  for (let k = 0; k < ops.length; k++) {
    if (keep[k]) {
      skipping = false;
      hunks.push(ops[k]);
    } else if (!skipping) {
      skipping = true;
      hunks.push({ op: "gap", text: "…" });
    }
  }

  return { truncated: false, added, removed, hunks };
}
