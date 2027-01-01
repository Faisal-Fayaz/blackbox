import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";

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

function resolveJailedFile(rawRel, baseDir, baseJail, label) {
  const normalized = rawRel.replaceAll("\\", "/");
  if (isAbsolute(rawRel) || /^[A-Za-z]:/.test(normalized) || normalized.startsWith("//") || normalized.split("/").includes("..")) {
    throw new Error(`${label} must stay inside the allowed directory: ${rawRel}`);
  }
  const jailReal = realpathSync(baseJail);
  const full = resolve(baseDir, rawRel);
  if (existsSync(full)) {
    if (lstatSync(full).isSymbolicLink()) {
      throw new Error(`Symlinks are not allowed for ${label}: ${rawRel}`);
    }
    const targetReal = realpathSync(full);
    const sep = process.platform === "win32" ? "\\" : "/";
    const a = process.platform === "win32" ? jailReal.toLowerCase() : jailReal;
    const b = process.platform === "win32" ? targetReal.toLowerCase() : targetReal;
    const prefix = a.endsWith(sep) ? a : a + sep;
    if (b !== a && !b.startsWith(prefix)) {
      throw new Error(`${label} escapes the allowed directory: ${rawRel}`);
    }
    return targetReal;
  }
  return full;
}

// Only an explicit CLI option or a trusted programmatic caller can request a command.
export function resolveAssertions(input, { policyPath, policyCmd, check = false, baseJail = null } = {}) {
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
  const baseDir = file ? dirname(file) : process.cwd();
  const resolvedFromSpec = raw.policyPath
    ? (baseJail ? resolveJailedFile(raw.policyPath, baseDir, baseJail, "policyPath") : resolve(baseDir, raw.policyPath))
    : null;
  const path = policyPath ?? resolvedFromSpec;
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
