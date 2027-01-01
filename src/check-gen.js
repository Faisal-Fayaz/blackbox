import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";

import { evaluateAssertions } from "./assert-shrink.js";
import { resolveAssertions } from "./check-inputs.js";
import { escapeExactPath } from "./evidence.js";
import { investigate } from "./investigation.js";
import { redactString } from "./redact.js";

const VALID_RULES = new Set(["workspace", "error", "tool", "taint"]);
const CONTROL_RE = /[\x00-\x1f\x7f]/;

function assertSafeValue(value, label) {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`Invalid ${label}: expected a non-empty string.`);
  }
  if (CONTROL_RE.test(value)) {
    throw new Error(`Invalid ${label}: control characters are not allowed.`);
  }
  if (redactString(value, undefined, { pii: true }) !== value) {
    throw new Error(`Refusing to embed a secret-like value in ${label}.`);
  }
  return value.trim();
}

function assertPortablePath(value, label) {
  const clean = assertSafeValue(value, label).replaceAll("\\", "/");
  if (isAbsolute(clean) || /^[A-Za-z]:/.test(clean) || clean.startsWith("//") || clean.split("/").includes("..")) {
    throw new Error(`Invalid ${label}: use a repository-relative path without '..'.`);
  }
  return clean;
}

function normalizeList(input, label, validator) {
  if (!input) return [];
  const list = Array.isArray(input) ? input : [input];
  return [...new Set(list.map((item) => validator(item, label)))];
}

function chooseTarget(events, model, options) {
  const hasSeq = options.seq !== undefined;
  if (hasSeq && (typeof options.seq === "string" && !options.seq.trim())) {
    throw new Error("Invalid --seq value: expected a non-negative integer.");
  }
  let seq = hasSeq ? Number(options.seq) : model.focusSeq;
  if (hasSeq && (!Number.isSafeInteger(seq) || seq < 0)) {
    throw new Error("Invalid --seq value: expected a non-negative integer.");
  }
  const event = seq != null ? events.find((e) => e.seq === seq) : null;
  if (options.seq !== undefined && !event) {
    throw new Error(`Event #${seq} was not found in this recording.`);
  }

  let rule = options.rule ? String(options.rule).trim() : null;
  if (rule && !VALID_RULES.has(rule)) {
    throw new Error(`Unsupported --rule '${rule}' (expected workspace, error, tool, or taint).`);
  }
  if (!rule && options.path) rule = "workspace";

  const observations = model.observations.filter((o) => seq != null && o.seq === seq);
  const wsObs = observations.find((o) => o.kind === "workspace") ?? (options.path ? null : model.observations.find((o) => o.kind === "workspace" && seq == null));
  const errObs = observations.find((o) => o.kind === "error");
  const taintObs = observations.find((o) => o.kind === "taint");

  if (!rule) {
    if (wsObs?.path) rule = "workspace";
    else if (errObs) rule = "error";
    else if (taintObs) rule = "taint";
    else if (event?.tool) rule = "tool";
    else throw new Error("Could not infer a narrow rule for this step. Pass --rule <workspace|error|tool|taint>.");
  }

  return { seq, event, rule, wsObs, taintObs };
}

/**
 * Propose the narrowest plain-JSON assertion spec from a recorded event or file
 * diff and verify whether it actually catches the original run.
 * Never embeds commands, credentials, or raw transcript fragments.
 */
export function generateCheckSpec(reader, options = {}) {
  const verify = reader.verify();
  if (!verify.ok) {
    return {
      ok: false,
      status: "integrity_failed",
      baselineStatus: "fail",
      verify,
      spec: null,
      rule: null,
      guardName: null,
      targetSeq: null,
      catches: null,
      warnings: [],
      nextStep: "Verify the original recording or record it again before generating a check.",
      baselineEvaluation: null,
    };
  }

  const events = reader.readEvents();
  const model = investigate(reader, { verify, events });
  const target = chooseTarget(events, model, options);
  const requireTools = normalizeList(options.requireTools, "--require-tool", assertSafeValue);
  const requireChanges = normalizeList(options.requireChanges, "--require-change", assertPortablePath);

  const spec = { verifyIntegrity: true };
  let guardName;
  let catches;
  let targetPath = null;
  let targetTool = null;

  if (target.rule === "workspace") {
    const rawPath = options.path ?? target.wsObs?.path ?? target.event?.workspaceDelta?.changes?.[0]?.path;
    if (!rawPath) {
      throw new Error("Workspace guard requires a changed file path. Pass --path <relative/file> or select a file-change step with --seq.");
    }
    targetPath = assertPortablePath(rawPath, "--path");
    guardName = "noWorkspaceChangesMatching";
    spec.noWorkspaceChangesMatching = [escapeExactPath(targetPath)];
    catches = `Any captured modification to ${targetPath}.`;
  } else if (target.rule === "error") {
    guardName = "noErrors";
    spec.noErrors = true;
    catches = "Any recorded tool error, nonzero process exit code, or failed session end.";
  } else if (target.rule === "tool") {
    const rawTool = options.tool ?? target.event?.tool;
    if (!rawTool) {
      throw new Error("Tool guard requires a tool name. Pass --tool <name> or select a tool call with --seq.");
    }
    targetTool = assertSafeValue(rawTool, "--tool");
    guardName = "forbiddenTools";
    spec.forbiddenTools = [targetTool];
    catches = `Any invocation of tool '${targetTool}'.`;
  } else if (target.rule === "taint") {
    guardName = "taint";
    spec.noTaint = true;
    const obsSeverity = ["medium", "high", "critical"].includes(target.taintObs?.severity)
      ? target.taintObs.severity
      : "medium";
    const severity = options.minSeverity ?? obsSeverity;
    if (!["medium", "high", "critical"].includes(severity)) {
      throw new Error(`Invalid --min-severity '${severity}' (expected medium, high, or critical).`);
    }
    spec.minTaintSeverity = severity;
    catches = `Any indirect prompt-injection, secret exfiltration, or rug-pull finding at severity '${severity}' or higher.`;
  }

  if (requireTools.length) spec.requiredTools = requireTools;
  if (requireChanges.length) spec.requiredWorkspaceChangesMatching = requireChanges.map(escapeExactPath);

  // Enforce the exact same schema boundary as `blackbox assert`.
  resolveAssertions(spec);
  if (Object.hasOwn(spec, "policyCmd") || Object.hasOwn(spec, "policy") || Object.hasOwn(spec, "policyPath")) {
    throw new Error("Generated check specs may not contain policies or executable commands.");
  }

  const warnings = [];
  if (!requireTools.length && !requireChanges.length) {
    warnings.push(
      "This guard checks only what must not happen, so doing nothing can satisfy it. Pair it with --require-tool <tool> or --require-change <path> to verify the intended fix.",
    );
  }
  if (target.rule === "workspace" && !model.capabilities.completeWorkspace) {
    warnings.push("This recording lacks complete start/end workspace snapshots; record with --workspace and snapshots enabled.");
  }

  const baselineEvaluation = evaluateAssertions(reader, spec);
  const guardCheck = baselineEvaluation.checks.find((c) => c.name === guardName);
  const baselineStatus = guardCheck?.status ?? (baselineEvaluation.ok ? "pass" : "fail");

  let status;
  let nextStep;
  if (baselineStatus === "fail") {
    status = "verified_repro";
    nextStep = "Review the JSON check, commit it with a regression case, and run it against fresh code with blackbox regress.";
  } else if (baselineStatus === "insufficient_evidence") {
    status = "insufficient_evidence";
    nextStep = guardCheck?.nextStep ?? "Record a complete run with workspace snapshots and tool results before relying on this check.";
  } else {
    status = "needs_revision";
    nextStep = "The primary guard passed on the original recording. Narrow or revise the rule/target so it fails on the bug before saving it.";
  }

  return {
    ok: status === "verified_repro",
    status,
    baselineStatus,
    executionMode: "audit",
    executedFresh: false,
    runId: reader.manifest.runId,
    targetSeq: target.seq ?? null,
    rule: target.rule,
    guardName,
    targetPath,
    targetTool,
    catches,
    warnings,
    nextStep,
    spec,
    baselineEvaluation,
  };
}

export function writeGeneratedCheck(outPath, result, { force = false, allowDraft = false } = {}) {
  if (!result.spec) throw new Error("No check spec available to write.");
  if (!result.ok && !allowDraft) {
    throw new Error(
      `Refusing to save check (${result.status}). ${result.nextStep} Pass --allow-draft to write the draft anyway.`,
    );
  }
  const dest = resolve(outPath);
  if (existsSync(dest) && !force) {
    throw new Error(`Refusing to overwrite existing file: ${dest}. Pass --force to replace it.`);
  }
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, JSON.stringify(result.spec, null, 2) + "\n", { flag: force ? "w" : "wx" });
  return dest;
}

export function formatGeneratedCheckText(result) {
  const lines = [
    `Generated check (${result.status}) — run: ${result.runId ?? "unknown"}`,
  ];
  if (result.verify && !result.verify.ok) {
    lines.push(`  Integrity failed: ${result.verify.errors.join("; ")}`);
    lines.push(`  Next: ${result.nextStep}`);
    return lines.join("\n");
  }
  lines.push(`  Target:   ${result.rule}${result.targetSeq != null ? ` (#${result.targetSeq})` : ""}`);
  lines.push(`  Catches:  ${result.catches}`);
  lines.push(`  Baseline: ${result.baselineStatus} (static audit of past run)`);
  if (result.spec.requiredTools?.length) {
    lines.push(`  Requires tools:   ${result.spec.requiredTools.join(", ")}`);
  }
  if (result.spec.requiredWorkspaceChangesMatching?.length) {
    lines.push(`  Requires changes: ${result.spec.requiredWorkspaceChangesMatching.join(", ")}`);
  }
  for (const w of result.warnings) lines.push(`  Warning:  ${w}`);
  lines.push(`  Next:     ${result.nextStep}`);
  lines.push("");
  lines.push(JSON.stringify(result.spec, null, 2));
  return lines.join("\n");
}
