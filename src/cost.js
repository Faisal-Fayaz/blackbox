import { readFileSync } from "node:fs";
import { resolve } from "node:path";

/**
 * Approximate USD per-1M-token pricing table (input / output) for quick
 * triage in `show` and `bench`. Override via `--prices <json>` for exact
 * contract or provider rates. Unknown/local models return `null`.
 */
export const DEFAULT_PRICES_PER_MTOK = {
  "gpt-4o-mini": { input: 0.15, output: 0.6 },
  "gpt-4o": { input: 2.5, output: 10.0 },
  "gpt-5-mini": { input: 0.25, output: 2.0 },
  "gpt-5": { input: 1.25, output: 10.0 },
  "o3-mini": { input: 1.1, output: 4.4 },
  "claude-opus": { input: 15.0, output: 75.0 },
  "claude-sonnet": { input: 3.0, output: 15.0 },
  "claude-haiku": { input: 0.8, output: 4.0 },
  "gemini-2.5-pro": { input: 1.25, output: 10.0 },
  "gemini-2.5-flash": { input: 0.3, output: 2.5 },
};

export function loadPriceTable(pricesPathOrObj = null) {
  if (!pricesPathOrObj) return DEFAULT_PRICES_PER_MTOK;
  const custom =
    typeof pricesPathOrObj === "string"
      ? JSON.parse(readFileSync(resolve(pricesPathOrObj), "utf8"))
      : pricesPathOrObj;
  return { ...DEFAULT_PRICES_PER_MTOK, ...custom };
}

export function lookupModelPrice(model, table = DEFAULT_PRICES_PER_MTOK) {
  if (!model || typeof model !== "string") return null;
  const lower = model.toLowerCase();
  const keys = Object.keys(table).sort((a, b) => b.length - a.length);
  for (const key of keys) {
    if (lower.includes(key.toLowerCase())) return table[key];
  }
  return null;
}

export function estimateEventCost(ev, table = DEFAULT_PRICES_PER_MTOK) {
  if (ev?.kind !== "llm.call" || !ev.usage) return null;
  const rate = lookupModelPrice(ev.model, table);
  if (!rate) return null;
  const inTok = Number(ev.usage.prompt_tokens ?? ev.usage.input_tokens ?? 0) || 0;
  const cachedIn = Number(ev.usage.cache_read_input_tokens ?? ev.usage.cached_input_tokens ?? 0) || 0;
  const cacheWrite = Number(ev.usage.cache_creation_input_tokens ?? ev.usage.cache_write_input_tokens ?? 0) || 0;
  const outTok = Number(ev.usage.completion_tokens ?? ev.usage.output_tokens ?? 0) || 0;
  // Standard prompt-caching multipliers when cache tokens are broken out separately
  const effectiveIn = ev.usage.cached_input_tokens !== undefined
    ? Math.max(0, inTok - cachedIn - cacheWrite) + cachedIn * 0.1 + cacheWrite * 1.25
    : inTok + cachedIn * 0.1 + cacheWrite * 1.25;
  const usd = (effectiveIn * rate.input + outTok * rate.output) / 1_000_000;
  return Math.round(usd * 1_000_000) / 1_000_000;
}

export function estimateRunCost(reader, table = DEFAULT_PRICES_PER_MTOK) {
  const events = reader.readEvents();
  let totalUsd = 0;
  let pricedCalls = 0;
  let unpricedCalls = 0;
  let inputTokens = 0;
  let outputTokens = 0;
  const byModel = {};

  for (const ev of events) {
    if (ev.kind !== "llm.call") continue;
    const inTok = Number(ev.usage?.prompt_tokens ?? ev.usage?.input_tokens ?? 0) || 0;
    const outTok = Number(ev.usage?.completion_tokens ?? ev.usage?.output_tokens ?? 0) || 0;
    inputTokens += inTok;
    outputTokens += outTok;

    const c = estimateEventCost(ev, table);
    if (c === null) {
      unpricedCalls++;
      continue;
    }
    pricedCalls++;
    totalUsd += c;
    const m = ev.model ?? "unknown";
    if (!byModel[m]) byModel[m] = { calls: 0, inputTokens: 0, outputTokens: 0, usd: 0 };
    byModel[m].calls++;
    byModel[m].inputTokens += inTok;
    byModel[m].outputTokens += outTok;
    byModel[m].usd = Math.round((byModel[m].usd + c) * 1_000_000) / 1_000_000;
  }

  return {
    estimatedCostUsd: pricedCalls > 0 ? Math.round(totalUsd * 1_000_000) / 1_000_000 : null,
    pricedCalls,
    unpricedCalls,
    inputTokens,
    outputTokens,
    byModel,
  };
}

export function formatUsd(usd) {
  if (usd === null || usd === undefined) return "n/a";
  if (usd === 0) return "$0.00";
  if (usd < 0.01) return `$${usd.toFixed(5)}`;
  return `$${usd.toFixed(4)}`;
}
