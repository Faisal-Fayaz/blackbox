import { resolve } from "node:path";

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

  if (spec.noWorkspaceChangesMatching) {
    const { violations, gaps: workspaceGaps } = workspaceEvidence(reader, events, spec.noWorkspaceChangesMatching.map(p => new RegExp(p)));
    finish("noWorkspaceChangesMatching", !violations.length,
      violations.length ? "modified: " + violations.map(v => v.path + "#" + v.seq).join(", ") : "no guarded files modified",
      seqs(violations), "Inspect the workspace diff at the reported step.",
      [...workspaceGaps, ...gaps.filter(g => g.seq !== undefined)]);
  }
  if (spec.requiredWorkspaceChangesMatching) {
    const missing = [];
    const matched = [];
    const workspaceGaps = [];
    for (const pattern of spec.requiredWorkspaceChangesMatching) {
      const res = workspaceEvidence(reader, events, [new RegExp(pattern)]);
      if (res.violations.length) matched.push(...res.violations);
      else {
        missing.push(pattern);
        workspaceGaps.push(...res.gaps);
      }
    }
    const detail = missing.length
      ? "missing expected changes: " + missing.join(", ")
      : "observed: " + matched.map(v => v.path + "#" + v.seq).join(", ");
    const gapList = [...workspaceGaps, ...gaps.filter(g => g.seq !== undefined)];
    finish("requiredWorkspaceChangesMatching", !missing.length || gapList.length > 0, detail,
      seqs(matched), "Verify the intended implementation edits the required file.", gapList);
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
