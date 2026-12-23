import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { loadPolicy } from "./interop.js";
import { classifyJsonFile } from "./resolve-run.js";

const fields = {
  verifyIntegrity: "boolean", noErrors: "boolean", noTaint: "boolean",
  requiredTools: "list", forbiddenTools: "list", expectedToolOrder: "list",
  noWorkspaceChangesMatching: "list", requiredWorkspaceChangesMatching: "list", maxToolCalls: "count", maxDenied: "count",
  policy: "object", policyPath: "string", policyCmd: "string", minTaintSeverity: "severity",
};

const isString = (s) => typeof s === "string" && Boolean(s.trim());
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

const validators = {
  boolean: value => typeof value === "boolean",
  string: isString,
  count: value => Number.isSafeInteger(value) && value >= 0,
  list: value => Array.isArray(value) && value.every(isString),
  object: isObject,
  severity: value => ["medium", "high", "critical"].includes(value),
};

// Only an explicit CLI option or a trusted programmatic caller can request a command.
export function resolveAssertions(input, { policyPath, policyCmd, check = false } = {}) {
  const file = typeof input === "string" ? resolve(input) : null;
  const raw = file ? JSON.parse(readFileSync(file, "utf8")) : input;
  if (!isObject(raw)) throw new Error("Expected an assertion spec object.");
  for (const [key, value] of Object.entries(raw)) {
    const type = Object.hasOwn(fields, key) && fields[key];
    if (!type) throw new Error("Unknown assertion field: " + key);
    if (!validators[type](value)) throw new Error("Invalid assertion value for " + key + " (expected " + type + ").");
  }
  if (file && raw.policyCmd) throw new Error("Commands in assertion files are disabled. Use a trusted --policy-cmd explicitly.");
  const sources = [policyPath, policyCmd, raw.policy, raw.policyPath, raw.policyCmd].filter(Boolean);
  if (sources.length > 1) throw new Error("Conflicting policy sources. Supply exactly one policy or policy command.");
  if (!sources.length && raw.maxDenied !== undefined) throw new Error("maxDenied requires a policy.");
  const spec = { ...raw, verifyIntegrity: true };
  if (check) spec.noTaint = true;
  if (policyCmd) spec.policyCmd = policyCmd;
  const path = policyPath ?? (raw.policyPath && resolve(file ? dirname(file) : process.cwd(), raw.policyPath));
  if (path || raw.policy) spec.policy = loadPolicy(path ?? raw.policy);
  return spec;
}

// The positional file is the only input whose type is inferred.
export function checkInputs(positional, flags) {
  let spec = flags.spec;
  let policyPath = flags.policy;
  const policyCmd = flags["policy-cmd"];
  if (positional) {
    const { kind, path } = classifyJsonFile(positional);
    if (kind === "recipe") {
      if (spec || policyPath || policyCmd) throw new Error("A replay recipe cannot be combined with a policy or assertion spec.");
      if (flags.format === "sarif") throw new Error("Replay recipes do not support SARIF.");
      return { recipe: path };
    }
    if (kind === "policy") {
      if (policyPath) throw new Error("Duplicate policy. Use a positional policy or --policy.");
      policyPath = path;
    } else {
      if (spec) throw new Error("Duplicate spec. Use a positional spec or --spec.");
      spec = path;
    }
  }
  return { spec: spec ?? {}, options: { policyPath, policyCmd, check: true } };
}
