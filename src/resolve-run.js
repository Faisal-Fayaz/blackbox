import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { listCassettes } from "./cassette.js";

export function defaultRunsRoot(rootOverride) {
  return resolve(rootOverride ?? join(process.cwd(), ".blackbox", "runs"));
}

/**
 * Resolve a human-friendly run reference:
 *   - omitted / "last" / "latest" -> most recent run in runsRoot
 *   - positive integer ("1", "2") -> 1-based index from `blackbox ls`
 *   - existing path               -> resolved path directly
 *   - runId or unique substring   -> matched inside runsRoot
 */
export function resolveRunRef(ref, rootOverride = null) {
  const root = defaultRunsRoot(rootOverride);

  if (ref && existsSync(resolve(ref))) {
    return resolve(ref);
  }

  const runs = listCassettes(root);

  if (!ref || ref === "last" || ref === "latest") {
    if (runs.length === 0) {
      throw new Error(
        `No recorded runs in ${root}. Try blackbox demo or record with blackbox rec -- <mcp-cmd>`,
      );
    }
    return runs[0].dir;
  }

  if (/^[1-9]\d*$/.test(String(ref))) {
    const idx = Number(ref) - 1;
    if (idx < runs.length) return runs[idx].dir;
    throw new Error(`Run #${ref} not found (${runs.length} run(s) in ${root}).`);
  }

  const exact = runs.find((r) => r.manifest.runId === ref);
  if (exact) return exact.dir;

  const matches = runs.filter((r) => r.manifest.runId.toLowerCase().includes(String(ref).toLowerCase()));
  if (matches.length === 1) return matches[0].dir;
  if (matches.length > 1) {
    throw new Error(
      `Ambiguous run "${ref}" matched: ${matches.slice(0, 5).map((m) => m.manifest.runId).join(", ")}`,
    );
  }

  throw new Error(`Run "${ref}" not found in ${root}. Run \`blackbox ls\` to see saved runs.`);
}

/**
 * Auto-detect whether a JSON file is a declarative policy, an assertion spec,
 * or a counterfactual intervention recipe.
 */
export function classifyJsonFile(filePath) {
  const full = resolve(filePath);
  const data = JSON.parse(readFileSync(full, "utf8"));
  if (Array.isArray(data) || Array.isArray(data?.interventions) || (data && typeof data === "object" && data.type)) {
    return { kind: "recipe", path: full, data };
  }
  if (data && typeof data === "object" && Array.isArray(data.rules)) {
    return { kind: "policy", path: full, data };
  }
  return { kind: "assertions", path: full, data };
}
