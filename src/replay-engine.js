import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";

import { alignEvents, comparisonStream } from "./alignment.js";
import { canonicalJson, diffJson } from "./canonical.js";
import { diffToolSurfaces, evaluateExternalPolicy, evaluatePolicy, loadPolicy } from "./interop.js";
import { diffWorkspaceSnapshots } from "./workspace.js";

const LOADED_RECIPE = Symbol("blackbox.loadedRecipe");

/**
 * Normalize an intervention recipe JSON (single intervention object, array,
 * or `{ name, description, interventions: [...] }`).
 */
export function loadRecipe(recipeOrPath) {
  if (recipeOrPath && typeof recipeOrPath === "object" && recipeOrPath[LOADED_RECIPE]) {
    return recipeOrPath;
  }
  let raw;
  let baseDir = process.cwd();
  const fromFile = typeof recipeOrPath === "string";
  if (fromFile) {
    const full = resolve(recipeOrPath);
    raw = JSON.parse(readFileSync(full, "utf8"));
    baseDir = dirname(full);
  } else {
    raw = recipeOrPath;
  }

  const interventions = Array.isArray(raw) ? raw : raw?.interventions ?? [raw];
  const types = ["swap_policy", "replace_tool_result", "stub_fault", "inject_tool_drift", "swap_llm_response"];
  if (!Array.isArray(interventions) || !interventions.length || interventions.some(item => !types.includes(item?.type))) {
    throw new Error("Expected a nonempty recipe with supported intervention types.");
  }
  if (fromFile && interventions.some(item => Object.hasOwn(item, "policyCmd"))) {
    throw new Error("Commands in recipe files are disabled. Use a trusted --policy-cmd explicitly.");
  }
  if (fromFile) {
    for (const item of interventions) {
      if (item.type === "swap_policy" && item.policyPath) {
        resolveRecipeAsset(baseDir, item.policyPath, true, "policyPath");
      } else if (item.type === "inject_tool_drift" && item.snapshotPath) {
        resolveRecipeAsset(baseDir, item.snapshotPath, true, "snapshotPath");
      }
    }
  }
  return {
    [LOADED_RECIPE]: true,
    name: raw.name ?? raw.type ?? (Array.isArray(raw) ? "inline-interventions" : "unnamed-recipe"),
    description: raw.description ?? null,
    interventions,
    baseDir,
    fromFile,
  };
}

/**
 * Verify baseline integrity, apply counterfactual interventions, and compute
 * the first divergence point, blast radius, and invalidated workspace edits.
 */
export function runCounterfactualReplay(reader, recipeInput, options = {}) {
  const verification = reader.verify();
  if (!verification.ok && !options.allowTampered) {
    return {
      ok: false,
      error: "baseline_verification_failed",
      baseline: {
        ok: false,
        runId: reader.manifest.runId,
        dir: reader.dir,
        eventCount: verification.eventCount,
        rootHash: verification.rootHash,
        errors: verification.errors,
      },
    };
  }

  const recipe = recipeInput ? loadRecipe(recipeInput) : { name: "baseline-verify", interventions: [], baseDir: process.cwd() };
  const events = reader.readEvents();

  // Pre-resolve policies and external tooldrift snapshots relative to recipe file.
  const prepared = recipe.interventions.map((item, idx) => prepareIntervention(item, idx, recipe.baseDir, Boolean(recipe.fromFile)));

  let toolCallOrdinal = 0;
  let llmCallOrdinal = 0;
  let firstDivergence = null;
  let cascadeReason = null;
  const matchedInterventions = [];
  const timeline = [];
  const impactedWorkspacePaths = new Set();

  const tally = {
    totalEvents: events.length,
    unchanged: 0,
    modified: 0,
    blocked: 0,
    errored: 0,
    cascadedStale: 0,
  };

  for (const ev of events) {
    const isToolCall = ev.kind === "mcp.tool_call";
    const isToolsList = ev.kind === "mcp.tools_list";
    const isLlmCall = ev.kind === "llm.call";

    const currentToolIdx = isToolCall ? toolCallOrdinal++ : null;
    const currentLlmIdx = isLlmCall ? llmCallOrdinal++ : null;
    const payload = ev.payload !== undefined || ev.payloadRef ? reader.resolvePayload(ev) : undefined;

    let status = "unchanged";
    const applied = [];
    const diffs = [];
    let verdict = null;

    for (const iv of prepared) {
      if (iv.type === "swap_policy" && isToolCall) {
        if (hasTargetSelector(iv) && !matchesTarget(iv, ev, payload, currentToolIdx, currentLlmIdx)) continue;
        const call = {
          tool: ev.tool,
          arguments: payload?.arguments ?? {},
          annotations: ev.annotations ?? {},
          agent: ev.agent ?? { id: "blackbox-replay", cwd: reader.manifest.cwd ?? process.cwd() },
          server: ev.server ?? null,
        };
        const res = iv.policyCmd
          ? evaluateExternalPolicy(iv.policyCmd, call, {
              cwd: iv.cwd ?? process.cwd(),
              timeoutMs: iv.timeoutMs,
            })
          : evaluatePolicy(iv.policyObj, call);
        const baselineEffect = ev.policyEffect ?? "allow";
        verdict = {
          before: baselineEffect,
          after: res.effect,
          rule: res.rule,
          reason: res.reason,
        };
        if (res.effect !== baselineEffect) {
          applied.push({ index: iv.index, type: iv.type, rule: res.rule, effect: res.effect });
          diffs.push({
            path: "$.policy.effect",
            kind: "changed",
            before: baselineEffect,
            after: res.effect,
          });
          if (res.effect === "deny") status = "blocked";
          else if (status === "unchanged") status = "modified";
          matchedInterventions.push({
            interventionIndex: iv.index,
            type: iv.type,
            seq: ev.seq,
            tool: ev.tool,
            detail: `${baselineEffect} -> ${res.effect} (${res.rule})`,
          });
        }
        continue;
      }

      if (!matchesTarget(iv, ev, payload, currentToolIdx, currentLlmIdx)) continue;

      if (iv.type === "replace_tool_result" && isToolCall) {
        const beforeResult = payload?.result ?? payload?.error ?? null;
        const afterResult =
          iv.result !== undefined
            ? iv.result
            : { content: [{ type: "text", text: String(iv.text ?? "") }], isError: Boolean(iv.isError) };
        const d = diffJson(beforeResult, afterResult, "$.result", 20);
        if (d.length > 0) {
          diffs.push(...d);
          status = "modified";
          applied.push({ index: iv.index, type: iv.type });
          matchedInterventions.push({
            interventionIndex: iv.index,
            type: iv.type,
            seq: ev.seq,
            tool: ev.tool,
            detail: `${d.length} field(s) replaced`,
          });
        }
      } else if (iv.type === "stub_fault" && (isToolCall || isLlmCall)) {
        const faultMsg = iv.message ?? "Injected fault during counterfactual replay";
        const faultObj = { error: { code: iv.code ?? -32000, message: faultMsg } };
        diffs.push({
          path: isToolCall ? "$.result" : "$.response",
          kind: "changed",
          before: isToolCall ? payload?.result ?? "ok" : payload?.response ?? "ok",
          after: faultObj,
        });
        status = "errored";
        applied.push({ index: iv.index, type: iv.type, message: faultMsg });
        matchedInterventions.push({
          interventionIndex: iv.index,
          type: iv.type,
          seq: ev.seq,
          tool: ev.tool ?? ev.path,
          detail: faultMsg,
        });
      } else if (iv.type === "inject_tool_drift" && isToolsList) {
        const beforeTools = payload?.tools ?? [];
        const afterTools = iv.snapshotObj?.tools ?? [];
        const surfaceDiff = diffToolSurfaces(beforeTools, afterTools);
        if (surfaceDiff.changed) {
          for (const t of surfaceDiff.added) {
            diffs.push({ path: `$.tools.${t.name}`, kind: "added", after: t.tool.description ?? t.name });
          }
          for (const t of surfaceDiff.removed) {
            diffs.push({ path: `$.tools.${t.name}`, kind: "removed", before: t.tool.description ?? t.name });
          }
          for (const t of surfaceDiff.modified) {
            diffs.push({
              path: `$.tools.${t.name}`,
              kind: "changed",
              before: t.flags.join(", "),
              after: `${t.diffs.length} change(s)`,
            });
          }
          status = "modified";
          applied.push({ index: iv.index, type: iv.type, surfaceDiff });
          matchedInterventions.push({
            interventionIndex: iv.index,
            type: iv.type,
            seq: ev.seq,
            detail: `+${surfaceDiff.added.length} -${surfaceDiff.removed.length} ~${surfaceDiff.modified.length} tool(s)`,
          });
        }
      } else if (iv.type === "swap_llm_response" && isLlmCall) {
        const beforeResp = payload?.response ?? null;
        const afterResp = iv.response ?? { text: iv.text ?? "", toolCalls: iv.toolCalls ?? [] };
        const d = diffJson(beforeResp, afterResp, "$.response", 20);
        if (d.length > 0) {
          diffs.push(...d);
          status = "modified";
          applied.push({ index: iv.index, type: iv.type });
          matchedInterventions.push({
            interventionIndex: iv.index,
            type: iv.type,
            seq: ev.seq,
            detail: `LLM response swapped (${d.length} diff(s))`,
          });
        }
      }
    }

    // Track downstream blast radius after the first causal divergence.
    const isCausalEvent = isToolCall || isToolsList || isLlmCall;
    if (status !== "unchanged" && firstDivergence === null) {
      firstDivergence = {
        seq: ev.seq,
        kind: ev.kind,
        tool: ev.tool ?? null,
        status,
        applied,
        diffs: diffs.slice(0, 12),
      };
      cascadeReason = `depends on diverged event seq=${ev.seq}${ev.tool ? ` (${ev.tool})` : ""}`;
    } else if (status === "unchanged" && firstDivergence !== null && isCausalEvent) {
      status = "cascaded_stale";
    }

    if (status === "unchanged") tally.unchanged++;
    else if (status === "modified") tally.modified++;
    else if (status === "blocked") tally.blocked++;
    else if (status === "errored") tally.errored++;
    else if (status === "cascaded_stale") tally.cascadedStale++;

    const wsChanges = ev.workspaceDelta?.changes ?? [];
    let wsDiffs = [];
    if (status !== "unchanged" && wsChanges.length > 0) {
      for (const ch of wsChanges) impactedWorkspacePaths.add(ch.path);
      if (ev.workspaceDelta?.beforeRef && ev.workspaceDelta?.afterRef) {
        try {
          const beforeSnap = reader.readBlobJson(ev.workspaceDelta.beforeRef);
          const afterSnap = reader.readBlobJson(ev.workspaceDelta.afterRef);
          wsDiffs = diffWorkspaceSnapshots(beforeSnap, afterSnap, reader, { includeTextDiff: true });
        } catch {
          wsDiffs = [];
        }
      }
    }

    timeline.push({
      seq: ev.seq,
      ts: ev.ts,
      kind: ev.kind,
      tool: ev.tool ?? null,
      model: ev.model ?? null,
      durationMs: ev.durationMs ?? null,
      isError: Boolean(ev.isError),
      status,
      verdict,
      applied,
      diffs,
      ...(status === "cascaded_stale" ? { note: cascadeReason } : {}),
      ...(ev.causedByLlmSeq !== undefined ? { causedByLlmSeq: ev.causedByLlmSeq } : {}),
      ...(ev.causedByToolCallId ? { causedByToolCallId: ev.causedByToolCallId } : {}),
      ...(wsChanges.length > 0 ? { workspaceChanges: wsChanges } : {}),
      ...(wsDiffs.length > 0 ? { workspaceDiffs: wsDiffs } : {}),
    });
  }

  const totalImpacted = tally.modified + tally.blocked + tally.errored + tally.cascadedStale;

  return {
    ok: true,
    recipe: {
      name: recipe.name,
      description: recipe.description,
      interventionCount: prepared.length,
    },
    baseline: {
      ok: verification.ok,
      runId: reader.manifest.runId,
      dir: reader.dir,
      mode: reader.manifest.mode,
      eventCount: verification.eventCount,
      rootHash: verification.rootHash,
    },
    diverged: firstDivergence !== null,
    firstDivergence,
    interventionsApplied: matchedInterventions,
    blastRadius: {
      ...tally,
      totalImpacted,
      impactedWorkspacePaths: [...impactedWorkspacePaths].sort(),
    },
    timeline,
  };
}

export function resolveRecipeAsset(baseDir, rawRel, fromFile, label) {
  if (!fromFile) return resolve(baseDir, rawRel);
  if (typeof rawRel !== "string" || !rawRel.trim()) {
    throw new Error(`Recipe field '${label}' must be a non-empty relative path.`);
  }
  const normalized = rawRel.replaceAll("\\", "/");
  if (isAbsolute(rawRel) || /^[A-Za-z]:/.test(normalized) || normalized.startsWith("//") || normalized.split("/").includes("..")) {
    throw new Error(`Recipe field '${label}' must stay inside the recipe directory: ${rawRel}`);
  }
  const baseReal = realpathSync(baseDir);
  const full = resolve(baseReal, rawRel);
  if (existsSync(full)) {
    if (lstatSync(full).isSymbolicLink()) {
      throw new Error(`Symlinks are not allowed for recipe field '${label}': ${rawRel}`);
    }
    const targetReal = realpathSync(full);
    const sep = process.platform === "win32" ? "\\" : "/";
    const a = process.platform === "win32" ? baseReal.toLowerCase() : baseReal;
    const b = process.platform === "win32" ? targetReal.toLowerCase() : targetReal;
    const prefix = a.endsWith(sep) ? a : a + sep;
    if (b !== a && !b.startsWith(prefix)) {
      throw new Error(`Recipe field '${label}' escapes the recipe directory: ${rawRel}`);
    }
    return targetReal;
  }
  return full;
}

function hasTargetSelector(iv) {
  return iv.seq !== undefined || iv.callIndex !== undefined || Boolean(iv.tool) || iv.argContains !== undefined;
}

function prepareIntervention(item, index, baseDir, fromFile = false) {
  const out = { ...item, index };
  if (item.type === "swap_policy") {
    if ([item.policyCmd, item.policy, item.policyPath].filter(Boolean).length > 1) {
      throw new Error("Conflicting policy sources in intervention " + index);
    }
    if (item.policyCmd) out.policyCmd = String(item.policyCmd);
    else if (item.policy) out.policyObj = loadPolicy(item.policy);
    else if (item.policyPath) out.policyObj = loadPolicy(resolveRecipeAsset(baseDir, item.policyPath, fromFile, "policyPath"));
    else throw new Error(`Intervention ${index} (swap_policy) requires policy, policyPath, or policyCmd.`);
  } else if (item.type === "inject_tool_drift") {
    if (item.snapshot) out.snapshotObj = item.snapshot;
    else if (item.snapshotPath) {
      out.snapshotObj = JSON.parse(readFileSync(resolveRecipeAsset(baseDir, item.snapshotPath, fromFile, "snapshotPath"), "utf8"));
    } else {
      throw new Error(`Intervention ${index} (inject_tool_drift) requires snapshot or snapshotPath.`);
    }
  }
  return out;
}

function matchesTarget(iv, ev, payload, toolIdx, llmIdx) {
  if (iv.seq !== undefined && ev.seq !== iv.seq) return false;
  if (iv.type === "swap_policy" || iv.type === "replace_tool_result" || (iv.type === "stub_fault" && ev.kind === "mcp.tool_call")) {
    if (ev.kind !== "mcp.tool_call") return false;
    if (iv.callIndex !== undefined && toolIdx !== iv.callIndex) return false;
    if (iv.tool && ev.tool !== iv.tool) return false;
    if (iv.argContains !== undefined) {
      const argStr = canonicalJson(payload?.arguments ?? {});
      if (!argStr.includes(String(iv.argContains))) return false;
    }
    return hasTargetSelector(iv);
  }
  if (iv.type === "inject_tool_drift") {
    return ev.kind === "mcp.tools_list";
  }
  if (iv.type === "swap_llm_response" || (iv.type === "stub_fault" && ev.kind === "llm.call")) {
    if (ev.kind !== "llm.call") return false;
    if (iv.callIndex !== undefined && llmIdx !== iv.callIndex) return false;
    if (iv.model && ev.model !== iv.model) return false;
    return iv.seq !== undefined || iv.callIndex !== undefined || Boolean(iv.model);
  }
  return false;
}

/**
 * Diff two recorded cassettes side by side (runA = baseline, runB = candidate).
 * Compares the primary causal event stream (`mcp.tools_list`, `mcp.tool_call`,
 * `llm.call`, `hook.event`) so timing noise and notifications don't create false drift.
 */
export function diffCassettes(readerA, readerB, options = {}) {
  const verifyA = readerA.verify();
  const verifyB = readerB.verify();
  if ((!verifyA.ok || !verifyB.ok) && !options.allowTampered) {
    return {
      ok: false,
      error: "baseline_verification_failed",
      runA: { runId: readerA.manifest.runId, ok: verifyA.ok, errors: verifyA.errors },
      runB: { runId: readerB.manifest.runId, ok: verifyB.ok, errors: verifyB.errors },
    };
  }

  const alignment = options.alignment ?? "auto";
  if (!["auto", "position"].includes(alignment)) throw new Error("Use --align auto or --align position.");
  const positional = alignment === "position";
  const streamA = comparisonStream(readerA, positional);
  const streamB = comparisonStream(readerB, positional);
  const pairs = alignEvents(readerA, readerB, streamA, streamB, positional);
  const steps = [];
  let firstDivergence = null;
  let equalCount = 0;
  let diffCount = 0;

  for (const [i, { a, b, match, ambiguous }] of pairs.entries()) {
    const pairing = { index: i, match, ambiguous: Boolean(ambiguous) };

    if (a && !b) {
      diffCount++;
      const step = { ...pairing, status: "removed", seqA: a.seq, kindA: a.kind, toolA: a.tool ?? null };
      if (!firstDivergence) firstDivergence = step;
      steps.push(step);
      continue;
    }
    if (!a && b) {
      diffCount++;
      const step = { ...pairing, status: "added", seqB: b.seq, kindB: b.kind, toolB: b.tool ?? null };
      if (!firstDivergence) firstDivergence = step;
      steps.push(step);
      continue;
    }

    const payA = readerA.resolvePayload(a);
    const payB = readerB.resolvePayload(b);

    let diffs = [];
    if (a.kind !== b.kind) {
      diffs.push({ path: "$.kind", kind: "changed", before: a.kind, after: b.kind });
    } else if (a.kind === "mcp.tools_list") {
      const sd = diffToolSurfaces(payA?.tools ?? [], payB?.tools ?? []);
      if (sd.changed) {
        for (const t of sd.added) diffs.push({ path: `$.tools.${t.name}`, kind: "added", after: t.name });
        for (const t of sd.removed) diffs.push({ path: `$.tools.${t.name}`, kind: "removed", before: t.name });
        for (const t of sd.modified) diffs.push({ path: `$.tools.${t.name}`, kind: "changed", before: t.flags.join(","), after: "modified" });
      }
    } else {
      if (a.tool !== b.tool) {
        diffs.push({ path: "$.tool", kind: "changed", before: a.tool, after: b.tool });
      }
      if (a.isError !== b.isError) {
        diffs.push({ path: "$.isError", kind: "changed", before: a.isError, after: b.isError });
      }
      if (a.model !== b.model) {
        diffs.push({ path: "$.model", kind: "changed", before: a.model, after: b.model });
      }
      diffs.push(...diffJson(payA, payB, "$", 20));
      for (const key of ["processExitCode", "incomplete", "policyEffect", "policyRule", "fileChanges"]) {
        diffs.push(...diffJson(a[key], b[key], "$." + key, 20));
      }
    }

    if (diffs.length === 0) {
      equalCount++;
      steps.push({ ...pairing, status: "identical", seqA: a.seq, seqB: b.seq, kind: a.kind, tool: a.tool ?? null });
    } else {
      diffCount++;
      const step = {
        ...pairing,
        status: "changed",
        seqA: a.seq,
        seqB: b.seq,
        kind: a.kind,
        toolA: a.tool ?? null,
        toolB: b.tool ?? null,
        diffs,
      };
      if (!firstDivergence) firstDivergence = step;
      steps.push(step);
    }
  }

  return {
    ok: true,
    runA: {
      runId: readerA.manifest.runId,
      dir: readerA.dir,
      rootHash: verifyA.rootHash,
      causalEvents: streamA.length,
    },
    runB: {
      runId: readerB.manifest.runId,
      dir: readerB.dir,
      rootHash: verifyB.rootHash,
      causalEvents: streamB.length,
    },
    identical: diffCount === 0,
    alignment,
    summary: { equal: equalCount, different: diffCount, total: steps.length,
      ambiguous: steps.filter(step => step.ambiguous).length },
    firstDivergence,
    steps,
  };
}
