import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { writeDerivedCassette } from "./bundle.js";
import { CassetteReader } from "./cassette.js";
import { evaluateExternalPolicy, evaluatePolicy, loadPolicy } from "./interop.js";
import { runCounterfactualReplay } from "./replay-engine.js";
import { analyzeTaint } from "./taint.js";

/**
 * Evaluate declarative CI regression assertions against a recorded cassette.
 */
export function evaluateAssertions(reader, specInput) {
  const spec =
    typeof specInput === "string"
      ? { ...JSON.parse(readFileSync(resolve(specInput), "utf8")), _baseDir: dirname(resolve(specInput)) }
      : { ...specInput, _baseDir: process.cwd() };

  const checks = [];
  const addCheck = (name, ok, detail) => checks.push({ name, ok: Boolean(ok), detail });

  // 1. Chain & blob integrity
  const verify = reader.verify();
  if (spec.verifyIntegrity !== false) {
    addCheck(
      "integrity",
      verify.ok,
      verify.ok ? `verified (${verify.eventCount} events)` : verify.errors.join("; "),
    );
  }
  if (!verify.ok && spec.verifyIntegrity !== false) {
    return summarizeChecks(reader.manifest.runId, checks);
  }

  const events = reader.readEvents();
  const toolCalls = events.filter((e) => e.kind === "mcp.tool_call");
  const calledTools = toolCalls.map((e) => e.tool);

  // 2. Max tool calls
  if (spec.maxToolCalls !== undefined) {
    addCheck(
      "maxToolCalls",
      toolCalls.length <= spec.maxToolCalls,
      `${toolCalls.length} <= ${spec.maxToolCalls}`,
    );
  }

  // 3. No errors
  if (spec.noErrors) {
    const errs = toolCalls.filter((e) => e.isError);
    addCheck(
      "noErrors",
      errs.length === 0,
      errs.length === 0 ? "0 error tool calls" : `${errs.length} error(s): ${errs.map((e) => `${e.tool}#${e.seq}`).join(", ")}`,
    );
  }

  // 4. Forbidden / required / exact tool sequence
  if (Array.isArray(spec.forbiddenTools)) {
    const hits = calledTools.filter((t) => spec.forbiddenTools.includes(t));
    addCheck(
      "forbiddenTools",
      hits.length === 0,
      hits.length === 0 ? "none called" : `forbidden tool(s) called: ${[...new Set(hits)].join(", ")}`,
    );
  }
  if (Array.isArray(spec.requiredTools)) {
    const missing = spec.requiredTools.filter((t) => !calledTools.includes(t));
    addCheck(
      "requiredTools",
      missing.length === 0,
      missing.length === 0 ? "all present" : `missing required tool(s): ${missing.join(", ")}`,
    );
  }
  if (Array.isArray(spec.expectedToolOrder)) {
    const ok = JSON.stringify(calledTools) === JSON.stringify(spec.expectedToolOrder);
    addCheck(
      "expectedToolOrder",
      ok,
      ok
        ? `matched [${calledTools.join(" -> ")}]`
        : `expected [${spec.expectedToolOrder.join(" -> ")}], got [${calledTools.join(" -> ")}]`,
    );
  }

  // 5. Workspace mutation guardrails
  if (Array.isArray(spec.noWorkspaceChangesMatching)) {
    const regexes = spec.noWorkspaceChangesMatching.map((p) => new RegExp(p));
    const violations = [];
    for (const ev of toolCalls) {
      for (const ch of ev.workspaceDelta?.changes ?? []) {
        if (regexes.some((re) => re.test(ch.path))) violations.push(`${ch.path}#${ev.seq}`);
      }
    }
    addCheck(
      "noWorkspaceChangesMatching",
      violations.length === 0,
      violations.length === 0 ? "no guarded files modified" : `modified: ${violations.join(", ")}`,
    );
  }

  // 6. Taint lineage check
  if (spec.noTaint || spec.minTaintSeverity) {
    const taint = analyzeTaint(reader, { minSeverity: spec.minTaintSeverity ?? "medium" });
    addCheck(
      "taint",
      !taint.tainted,
      taint.tainted
        ? `${taint.findingCount} tainted flow(s): ${taint.findings[0].summary}`
        : "clean (0 tainted flows)",
    );
  }

  // 7. Policy check
  if (spec.policy || spec.policyPath || spec.policyCmd) {
    const policyObj = spec.policy
      ? spec.policy
      : spec.policyPath
        ? loadPolicy(resolve(spec._baseDir, spec.policyPath))
        : null;
    const denied = [];
    for (const ev of toolCalls) {
      const payload = reader.resolvePayload(ev) ?? {};
      const call = { tool: ev.tool, arguments: payload.arguments ?? {}, annotations: ev.annotations ?? {} };
      const decision = spec.policyCmd
        ? evaluateExternalPolicy(spec.policyCmd, call)
        : evaluatePolicy(policyObj, call);
      if (decision.effect === "deny") denied.push(`${ev.tool}#${ev.seq} (${decision.rule})`);
    }
    const limit = spec.maxDenied ?? 0;
    addCheck(
      "policy",
      denied.length <= limit,
      denied.length <= limit
        ? `${denied.length} denied (limit ${limit})`
        : `${denied.length} denied (> ${limit}): ${denied.join(", ")}`,
    );
  }

  return summarizeChecks(reader.manifest.runId, checks);
}

function summarizeChecks(runId, checks) {
  const passed = checks.filter((c) => c.ok).length;
  const failed = checks.length - passed;
  return { ok: failed === 0, runId, passed, failed, total: checks.length, checks };
}

export function formatAssertionsText(res) {
  const lines = [
    `Assertions: ${res.runId} — ${res.ok ? "PASS" : "FAIL"} (${res.passed}/${res.total} passed)`,
  ];
  for (const c of res.checks) {
    lines.push(`  [${c.ok ? "PASS" : "FAIL"}] ${c.name}: ${c.detail}`);
  }
  return lines.join("\n");
}

/**
 * Delta-debugging reducer (`blackbox shrink`): finds the minimal subset of
 * `mcp.tool_call` events that still reproduces a target condition (`policy`,
 * `policyCmd`, `taint`, or `error`) and writes a verified reduced cassette.
 */
export function shrinkCassette(reader, options = {}) {
  const {
    outDir,
    policy = null,
    policyPath = null,
    policyCmd = null,
    taint = false,
    error = false,
    minSeverity = "medium",
  } = options;

  const verify = reader.verify();
  if (!verify.ok) {
    throw new Error(`Cassette verification failed before shrink: ${verify.errors.join("; ")}`);
  }

  const allEvents = reader.readEvents();
  const toolCalls = allEvents.filter((e) => e.kind === "mcp.tool_call");
  const contextEvents = allEvents.filter((e) => e.kind === "mcp.tools_list");
  const resolvedPolicy = policy ?? (policyPath ? loadPolicy(policyPath) : null);

  const testSubset = (subset) => {
    const resolvedItems = subset.map((ev) => ({
      ev,
      payload: reader.resolvePayload(ev) ?? {},
    }));

    if (taint) {
      // Fast exact check via in-memory derived mini-cassette semantics: reuse analyzeTaint logic on a subset
      const memReader = makeInMemoryReader(reader.manifest, [...contextEvents, ...subset], reader);
      return analyzeTaint(memReader, { minSeverity }).tainted;
    }

    if (resolvedPolicy || policyCmd) {
      return resolvedItems.some(({ ev, payload }) => {
        const call = { tool: ev.tool, arguments: payload.arguments ?? {}, annotations: ev.annotations ?? {} };
        const d = policyCmd
          ? evaluateExternalPolicy(policyCmd, call)
          : evaluatePolicy(resolvedPolicy, call);
        return d.effect === "deny";
      });
    }

    if (error) {
      return subset.some((ev) => Boolean(ev.isError));
    }

    // Default: reproduce any counterfactual divergence if nothing specified.
    return runCounterfactualReplay(reader, null).diverged;
  };

  if (!testSubset(toolCalls)) {
    throw new Error("Target condition does not reproduce on the full cassette; nothing to shrink.");
  }

  // ddmin-style reduction over toolCalls.
  let current = [...toolCalls];
  let n = 2;
  while (current.length >= 2) {
    const chunkSize = Math.ceil(current.length / n);
    let reduced = false;
    for (let i = 0; i < current.length; i += chunkSize) {
      const candidate = [...current.slice(0, i), ...current.slice(i + chunkSize)];
      if (candidate.length === 0) continue;
      if (testSubset(candidate)) {
        current = candidate;
        n = Math.max(n - 1, 2);
        reduced = true;
        break;
      }
    }
    if (!reduced) {
      if (n >= current.length) break;
      n = Math.min(n * 2, current.length);
    }
  }

  const finalEvents = [...contextEvents, ...current].sort((a, b) => a.seq - b.seq);
  let manifest = null;
  if (outDir) {
    manifest = writeDerivedCassette(resolve(outDir), reader, finalEvents, {
      shrunkFromRunId: reader.manifest.runId,
      shrunkFromCalls: toolCalls.length,
      shrunkToCalls: current.length,
    });
  }

  return {
    originalCalls: toolCalls.length,
    reducedCalls: current.length,
    keptSeqs: current.map((e) => e.seq),
    keptTools: current.map((e) => `${e.tool}#${e.seq}`),
    outDir: outDir ? resolve(outDir) : null,
    manifest,
  };
}

function makeInMemoryReader(manifest, events, backingReader) {
  return {
    manifest,
    dir: backingReader.dir,
    verify: () => ({ ok: true, eventCount: events.length, rootHash: manifest.rootHash, errors: [] }),
    readEvents: () => events,
    resolvePayload: (ev) => backingReader.resolvePayload(ev),
    hasBlob: (ref) => backingReader.hasBlob(ref),
    readBlobBytes: (ref) => backingReader.readBlobBytes(ref),
    readBlobJson: (ref) => backingReader.readBlobJson(ref),
    readBlobText: (ref) => backingReader.readBlobText(ref),
  };
}
