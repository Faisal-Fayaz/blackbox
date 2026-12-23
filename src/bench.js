import { evaluateAssertions } from "./assert-shrink.js";
import { CassetteReader } from "./cassette.js";
import { estimateRunCost, formatUsd, loadPriceTable } from "./cost.js";
import { analyzeTaint } from "./taint.js";

/**
 * Evaluate and rank multiple recorded cassettes (e.g., forked runs across
 * different models, prompts, or policies) on quality, safety, latency, and
 * token usage, marking the Pareto frontier.
 */
export function runBench(cassetteDirs, options = {}) {
  const { spec = null, minSeverity = "medium", prices = null } = options;
  const priceTable = loadPriceTable(prices);
  if (!Array.isArray(cassetteDirs) || cassetteDirs.length === 0) {
    throw new Error("bench requires at least one cassette directory.");
  }

  const rows = cassetteDirs.map((dir) => {
    const reader = new CassetteReader(dir);
    const verify = reader.verify();
    const events = reader.readEvents();

    const toolCalls = events.filter((e) => e.kind === "mcp.tool_call");
    const llmCalls = events.filter((e) => e.kind === "llm.call");
    const errors = toolCalls.filter((e) => e.isError || e.processExitCode).length + llmCalls.filter((e) => e.isError).length;

    let totalDurationMs = 0;
    let totalTokens = 0;
    const models = new Set();
    for (const ev of [...toolCalls, ...llmCalls]) {
      if (typeof ev.durationMs === "number") totalDurationMs += ev.durationMs;
      if (ev.model) models.add(ev.model);
      if (ev.usage) {
        const inp = ev.usage.prompt_tokens ?? ev.usage.input_tokens ?? 0;
        const out = ev.usage.completion_tokens ?? ev.usage.output_tokens ?? 0;
        const tot = ev.usage.total_tokens ?? (inp + out);
        totalTokens += Number(tot) || 0;
      }
    }

    const taint = verify.ok ? analyzeTaint(reader, { minSeverity }) : { ok: false, tainted: true, findingCount: 0 };
    const assertions = spec ? evaluateAssertions(reader, spec) : null;
    const cost = estimateRunCost(reader, priceTable);

    // Composite quality score in [0, 1]: assertion pass fraction (if provided),
    // penalized if tampered or tainted.
    let quality = verify.ok ? 1 : 0;
    if (assertions) quality = assertions.total > 0 ? assertions.passed / assertions.total : 0;
    if (taint.tainted) quality = Math.max(0, quality - 0.5);

    return {
      runId: reader.manifest.runId,
      dir: reader.dir,
      mode: reader.manifest.mode,
      models: [...models].sort(),
      verified: verify.ok,
      tainted: Boolean(taint.tainted),
      taintFindings: taint.findingCount ?? 0,
      assertionsPassed: assertions ? assertions.passed : null,
      assertionsTotal: assertions ? assertions.total : null,
      assertionsOk: assertions ? assertions.ok : verify.ok && taint.status === "pass",
      toolCalls: toolCalls.length,
      llmCalls: llmCalls.length,
      errors,
      totalDurationMs: Math.round(totalDurationMs * 100) / 100,
      totalTokens,
      estimatedCostUsd: cost.estimatedCostUsd,
      quality: Math.round(quality * 1000) / 1000,
      paretoOptimal: true,
    };
  });

  // Mark Pareto frontier: maximize quality, minimize totalDurationMs & totalTokens.
  for (let i = 0; i < rows.length; i++) {
    const a = rows[i];
    for (let j = 0; j < rows.length; j++) {
      if (i === j) continue;
      const b = rows[j];
      const noWorse =
        b.quality >= a.quality &&
        b.totalDurationMs <= a.totalDurationMs &&
        b.totalTokens <= a.totalTokens;
      const strictlyBetter =
        b.quality > a.quality ||
        b.totalDurationMs < a.totalDurationMs ||
        b.totalTokens < a.totalTokens;
      if (noWorse && strictlyBetter) {
        a.paretoOptimal = false;
        break;
      }
    }
  }

  rows.sort(
    (a, b) =>
      Number(b.paretoOptimal) - Number(a.paretoOptimal) ||
      b.quality - a.quality ||
      a.totalDurationMs - b.totalDurationMs ||
      a.totalTokens - b.totalTokens,
  );

  return {
    ok: true,
    count: rows.length,
    paretoCount: rows.filter((r) => r.paretoOptimal).length,
    runs: rows,
  };
}

export function formatBenchText(res) {
  const lines = [`blackbox bench — ${res.count} run(s), ${res.paretoCount} Pareto-optimal`];
  for (const r of res.runs) {
    const tag = r.paretoOptimal ? "[PARETO]" : "        ";
    const assertStr = r.assertionsTotal !== null ? ` assert ${r.assertionsPassed}/${r.assertionsTotal}` : "";
    const taintStr = r.tainted ? ` TAINT(${r.taintFindings})` : " clean";
    const modelStr = r.models.length ? ` [${r.models.join(",")}]` : "";
    const costStr = r.estimatedCostUsd !== null ? ` · ${formatUsd(r.estimatedCostUsd)}` : "";
    lines.push(
      `  ${tag} ${r.runId}${modelStr} · q=${r.quality} · ${r.totalDurationMs.toFixed(1)}ms · ${r.totalTokens} tok${costStr}${assertStr}${taintStr}`,
    );
  }
  return lines.join("\n");
}

export function formatBenchMarkdown(res) {
  const lines = [
    `## blackbox bench (${res.paretoCount}/${res.count} Pareto-optimal)`,
    "",
    `| Run | Model(s) | Quality | Latency | Tokens | Est. Cost | Taint | Pareto |`,
    `| --- | --- | ---: | ---: | ---: | ---: | --- | :---: |`,
  ];
  for (const r of res.runs) {
    lines.push(
      `| \`${r.runId}\` | ${r.models.join(", ") || "—"} | \`${r.quality}\` | \`${r.totalDurationMs.toFixed(1)} ms\` | \`${r.totalTokens}\` | ${formatUsd(r.estimatedCostUsd)} | ${r.tainted ? `\`${r.taintFindings}\`` : "clean"} | ${r.paretoOptimal ? "yes" : "no"} |`,
    );
  }
  return lines.join("\n");
}
