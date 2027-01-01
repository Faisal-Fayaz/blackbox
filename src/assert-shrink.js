import { existsSync, readdirSync } from "node:fs";
import { resolve } from "node:path";

import { CassetteReader } from "./cassette.js";
import { writeDerivedCassette } from "./bundle.js";
import { resolveAssertions } from "./check-inputs.js";
import { toolEvidence, workspaceEvidence } from "./evidence.js";
import { investigate, recordedError } from "./investigation.js";
import { evaluateExternalPolicy, evaluatePolicy, loadPolicy } from "./interop.js";
import { runCounterfactualReplay } from "./replay-engine.js";
import { analyzeTaint } from "./taint.js";

/**
 * Evaluate declarative CI regression assertions against a recorded cassette.
 */
export function evaluateAssertions(reader, specInput, options = {}) {
  const spec = resolveAssertions(specInput, options);
  const checks = [];
  const add = (name, status, detail, seqs = [], nextStep = null) => {
    checks.push({ name, ruleId: "blackbox/check/" + name, ok: status === "pass", status, detail, seqs: [...new Set(seqs)], nextStep });
  };
  const verify = reader.verify();
  if (!verify.ok) {
    add("integrity", "fail", verify.errors.join("; "), [], "Verify the original recording or record it again.");
    return summarizeChecks(reader.manifest.runId, checks);
  }
  add("integrity", "pass", "verified (" + verify.eventCount + " events)");

  const events = reader.readEvents();
  const evidence = toolEvidence(reader, events);
  const { calls, gaps, payloadGaps } = evidence;
  const names = calls.map(e => e.tool);
  const seqs = list => list.map(e => e.seq).filter(Number.isInteger);
  const callSeqs = seqs(calls);
  const finish = (name, ok, detail, relevant, nextStep, missing = gaps) => {
    // A known violation still matters when other evidence is incomplete.
    if (!ok) add(name, "fail", detail, relevant, nextStep);
    else if (missing.length) {
      add(name, "insufficient_evidence", [...new Set(missing.map(g => g.reason))].join("; "),
        seqs(missing), (name === "noWorkspaceChangesMatching" || name === "requiredWorkspaceChangesMatching")
          ? "Record the complete workspace with --workspace and snapshots enabled."
          : "Record or import a complete session with tool requests and results.");
    } else add(name, "pass", detail, relevant);
  };

  if (spec.maxToolCalls !== undefined) {
    finish("maxToolCalls", calls.length <= spec.maxToolCalls, calls.length + " calls, limit " + spec.maxToolCalls,
      callSeqs, "Review repeated tool calls.");
  }
  if (spec.noErrors) {
    const errors = events.filter(recordedError);
    const detail = errors.map(e => {
      const event = (e.tool ?? e.kind) + "#" + e.seq;
      if (e.processExitCode) return event + " (exit " + e.processExitCode + ", " + e.exitCodeSource + ")";
      if (e.exitCode) return event + " (exit " + e.exitCode + ")";
      return event + " (" + (e.signal ?? "error") + ")";
    });
    finish("noErrors", !errors.length, errors.length ? detail.join(", ") : "no observed errors",
      errors.length ? seqs(errors) : callSeqs, "Inspect the failed call and its process output.");
  }
  if (spec.forbiddenTools) {
    const hits = calls.filter(e => spec.forbiddenTools.includes(e.tool));
    finish("forbiddenTools", !hits.length, hits.length ? "forbidden tools: " + hits.map(e => e.tool).join(", ") : "none called",
      hits.length ? seqs(hits) : callSeqs, "Remove the forbidden calls.");
  }
  if (spec.requiredTools) {
    const missing = spec.requiredTools.filter(tool => !names.includes(tool));
    finish("requiredTools", !missing.length || gaps.length > 0, missing.length ? "missing: " + missing.join(", ") : "all present",
      callSeqs, "Check why the required tools did not run.");
  }
  if (spec.expectedToolOrder) {
    const ok = JSON.stringify(names) === JSON.stringify(spec.expectedToolOrder);
    finish("expectedToolOrder", ok || gaps.length > 0, "expected [" + spec.expectedToolOrder.join(", ") + "], got [" + names.join(", ") + "]",
      callSeqs, "Review the first out-of-order call.");
  }

  const compilePattern = (p) => {
    if (p.length > 512) {
      throw new Error(`Workspace regex pattern too long (max 512 chars): ${p.slice(0, 40)}...`);
    }
    if (/\([^)]*[+*][^)]*\)[+*]/.test(p)) {
      throw new Error(`Refusing potentially catastrophic regex pattern: ${p}`);
    }
    try {
      return new RegExp(p);
    } catch (err) {
      throw new Error(`Invalid workspace regex pattern '${p}': ${err.message}`);
    }
  };
  const relevantWorkspaceGaps = (wsGaps) => [
    ...wsGaps,
    ...gaps.filter((g) => g.seq !== undefined || /legacy import/i.test(g.reason)),
  ];

  if (spec.noWorkspaceChangesMatching) {
    const { violations, gaps: workspaceGaps } = workspaceEvidence(reader, events, spec.noWorkspaceChangesMatching.map(compilePattern));
    finish("noWorkspaceChangesMatching", !violations.length,
      violations.length ? "modified: " + violations.map(v => v.path + "#" + v.seq).join(", ") : "no guarded files modified",
      seqs(violations), "Inspect the workspace diff at the reported step.",
      relevantWorkspaceGaps(workspaceGaps));
  }
  if (spec.requiredWorkspaceChangesMatching) {
    const missing = [];
    const matched = [];
    const workspaceGaps = [];
    for (const pattern of spec.requiredWorkspaceChangesMatching) {
      const res = workspaceEvidence(reader, events, [compilePattern(pattern)]);
      if (res.violations.length) matched.push(...res.violations);
      else {
        missing.push(pattern);
        workspaceGaps.push(...res.gaps);
      }
    }
    const detail = missing.length
      ? "missing expected changes: " + missing.join(", ")
      : "observed: " + matched.map(v => v.path + "#" + v.seq).join(", ");
    finish("requiredWorkspaceChangesMatching", !missing.length || relevantWorkspaceGaps(workspaceGaps).length > 0, detail,
      seqs(matched), "Verify the intended implementation edits the required file.", relevantWorkspaceGaps(workspaceGaps));
  }

  let taint = null;
  let decisions;
  let findings = [];
  if (spec.noTaint || spec.minTaintSeverity) {
    taint = analyzeTaint(reader, { minSeverity: spec.minTaintSeverity ?? "medium" });
    findings = taint.findings ?? [];
    finish("taint", taint.ok && !taint.tainted,
      !taint.ok ? taint.errors.join("; ") : taint.tainted ? findings[0].summary : "clean (0 tainted flows)",
      findings.flatMap(f => [f.sourceSeq, f.sinkSeq]).filter(Number.isInteger), "Inspect the source and sink events.", payloadGaps);
  }
  if (spec.policy || spec.policyCmd) {
    decisions = [];
    const denied = [];
    for (const ev of calls) {
      const payload = reader.resolvePayload(ev) ?? {};
      const call = { tool: ev.tool, arguments: payload.arguments ?? {}, annotations: ev.annotations ?? {} };
      const decision = spec.policyCmd ? evaluateExternalPolicy(spec.policyCmd, call) : evaluatePolicy(spec.policy, call);
      if (decision.effect === "deny") decisions.push({ seq: ev.seq, tool: ev.tool, verdict: { ...decision, after: decision.effect } });
      if (decision.effect === "deny") denied.push({ seq: ev.seq, label: ev.tool + "#" + ev.seq + " (" + decision.rule + ")" });
    }
    const limit = spec.maxDenied ?? 0;
    finish("policy", denied.length <= limit, denied.length + " denied (limit " + limit + ")" +
      (denied.length ? ": " + denied.map(d => d.label).join(", ") : ""),
      denied.length ? seqs(denied) : callSeqs, "Review the denied tool arguments and policy rule.", payloadGaps);
  }
  const investigation = investigate(reader, { verify, events, evidence, taintReport: taint, decisions });
  return { ...summarizeChecks(reader.manifest.runId, checks, findings), investigation };
}

function summarizeChecks(runId, checks, findings = []) {
  const passed = checks.filter(c => c.ok).length;
  const failed = checks.length - passed;
  const insufficient = checks.filter(c => c.status === "insufficient_evidence").length;
  return { ok: failed === 0, runId, passed, failed, insufficient, total: checks.length, checks, findings };
}

export function formatAssertionsText(res) {
  const lines = [
    "Assertions: " + res.runId + " — " + (res.ok ? "PASS" : "FAIL") + " (" + res.passed + "/" + res.total + " passed)",
  ];
  for (const c of res.checks) {
    lines.push("  [" + c.status.toUpperCase() + "] " + c.name + ": " + c.detail);
    if (c.nextStep) lines.push("    " + c.nextStep);
  }
  return lines.join("\n");
}

/**
 * Delta-debugging reducer (`blackbox shrink`): finds the minimal subset of
 * `mcp.tool_call` events (plus required prerequisite snapshots, tool listings,
 * requests, and session lifecycle events) that still reproduces a target
 * condition (`spec`, `policy`, `policyCmd`, `taint`, or `error`), writes a
 * derived cassette with distinct provenance, and re-verifies the same check on
 * the written cassette.
 */
export function shrinkCassette(reader, options = {}) {
  const {
    outDir,
    spec = null,
    specPath = null,
    policy = null,
    policyPath = null,
    policyCmd = null,
    taint = false,
    error = false,
    minSeverity = "medium",
    scrubBodies = false,
  } = options;

  const verify = reader.verify();
  if (!verify.ok) {
    throw new Error(`Cassette verification failed before shrink: ${verify.errors.join("; ")}`);
  }

  const allEvents = reader.readEvents();
  const toolCalls = allEvents.filter((e) => e.kind === "mcp.tool_call");
  const resolvedPolicy = policy ?? (policyPath ? loadPolicy(policyPath) : null);
  const resolvedSpec = spec || specPath ? resolveAssertions(spec ?? specPath, { policyPath, policyCmd }) : null;

  const needsSnapshots = Boolean(
    resolvedSpec?.noWorkspaceChangesMatching?.length || resolvedSpec?.requiredWorkspaceChangesMatching?.length,
  );
  const needsToolsList = Boolean(
    taint || resolvedSpec?.noTaint || resolvedSpec?.minTaintSeverity || resolvedSpec?.policy || resolvedSpec?.policyCmd || resolvedPolicy || policyCmd,
  );
  const requestsBySeq = new Map(
    allEvents.filter((e) => e.kind === "mcp.tool_call.request").map((e) => [e.seq, e]),
  );

  const buildSubsetEvents = (subset) => {
    const keep = new Set(subset);
    for (const ev of allEvents) {
      if (ev.kind === "session.start" || ev.kind === "session.end") keep.add(ev);
      else if (needsToolsList && ev.kind === "mcp.tools_list") keep.add(ev);
      else if (needsSnapshots && ev.kind === "workspace.snapshot") keep.add(ev);
    }
    for (const call of subset) {
      if (requestsBySeq.has(call.parentSeq)) keep.add(requestsBySeq.get(call.parentSeq));
    }
    return allEvents.filter((e) => keep.has(e));
  };

  let targetFailNames = [];
  if (resolvedSpec) {
    const baselineEval = evaluateAssertions(reader, resolvedSpec);
    targetFailNames = baselineEval.checks.filter((c) => c.status === "fail").map((c) => c.name);
    if (!targetFailNames.length) {
      throw new Error(
        baselineEval.insufficient > 0
          ? "Spec returned insufficient_evidence on the full cassette; cannot shrink without complete coverage."
          : "Assertion spec passes on the full cassette; nothing to shrink.",
      );
    }
  }

  const testAgainstReader = (targetReader) => {
    if (resolvedSpec) {
      const res = evaluateAssertions(targetReader, resolvedSpec);
      return targetFailNames.every((name) => res.checks.some((c) => c.name === name && c.status === "fail"));
    }
    if (taint) {
      return analyzeTaint(targetReader, { minSeverity }).tainted;
    }
    if (resolvedPolicy || policyCmd) {
      const calls = targetReader.readEvents().filter((e) => e.kind === "mcp.tool_call");
      return calls.some((ev) => {
        const payload = targetReader.resolvePayload(ev) ?? {};
        const call = { tool: ev.tool, arguments: payload.arguments ?? {}, annotations: ev.annotations ?? {} };
        const d = policyCmd
          ? evaluateExternalPolicy(policyCmd, call)
          : evaluatePolicy(resolvedPolicy, call);
        return d.effect === "deny";
      });
    }
    if (error) {
      return targetReader.readEvents().some(recordedError);
    }
    return runCounterfactualReplay(targetReader, null).diverged;
  };

  const testSubset = (subset) => {
    const events = buildSubsetEvents(subset);
    return testAgainstReader(makeInMemoryReader(reader.manifest, events, reader));
  };

  if (!testSubset(toolCalls)) {
    throw new Error("Target condition does not reproduce on the full cassette; nothing to shrink.");
  }

  const derivedOut = outDir ? resolve(outDir) : null;
  if (derivedOut) {
    if (derivedOut === resolve(reader.dir)) {
      throw new Error(`Refusing to overwrite source cassette in place: ${derivedOut}`);
    }
    if (existsSync(derivedOut) && readdirSync(derivedOut).length > 0) {
      throw new Error(`Refusing to write shrunk cassette into non-empty directory: ${derivedOut}`);
    }
  }

  // ddmin-style reduction over toolCalls while keeping prerequisite events intact.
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

  const finalEvents = buildSubsetEvents(current);
  let manifest = null;
  let roundTripVerified = false;
  let checkResult = null;
  const viewOnly = Boolean(scrubBodies || reader.manifest.metadata?.scrubbedBodies);
  const runnable = !viewOnly;

  if (derivedOut) {
    manifest = writeDerivedCassette(derivedOut, reader, finalEvents, {
      derivedKind: "shrink",
      shrunkFromRunId: viewOnly ? null : reader.manifest.runId,
      shrunkFromCalls: toolCalls.length,
      shrunkToCalls: current.length,
      scrubbedBodies: viewOnly,
      viewOnly,
      runnable,
    });
    const derivedReader = new CassetteReader(derivedOut);
    const derivedVerify = derivedReader.verify();
    if (!derivedVerify.ok) {
      throw new Error(`Derived shrunk cassette failed integrity verification: ${derivedVerify.errors.join("; ")}`);
    }
    if (runnable) {
      if (!testAgainstReader(derivedReader)) {
        throw new Error("Round-trip verification failed: target condition did not reproduce on the written shrunk cassette.");
      }
      roundTripVerified = true;
    }
    if (resolvedSpec) {
      checkResult = evaluateAssertions(derivedReader, resolvedSpec);
    }
  }

  return {
    originalCalls: toolCalls.length,
    reducedCalls: current.length,
    keptSeqs: current.map((e) => e.seq),
    keptEvents: finalEvents.length,
    keptTools: current.map((e) => `${e.tool}#${e.seq}`),
    outDir: derivedOut,
    manifest,
    derivedFromRunId: viewOnly ? null : reader.manifest.runId,
    derivedFromRootHash: viewOnly ? null : reader.manifest.rootHash,
    viewOnly,
    runnable,
    roundTripVerified,
    ...(checkResult ? { checkResult } : {}),
    explanation: viewOnly
      ? "Body scrubbing removed payload/snapshot contents required to re-evaluate or run this case; labeled view-only."
      : roundTripVerified
        ? "Derived cassette verified intact and reproduces the same check on disk."
        : "Minimal reproducing subset identified; pass --out <dir> to write and round-trip verify it.",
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
