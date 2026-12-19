import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

import { CassetteWriter, generateRunId } from "./cassette.js";
import { importToolwallLog } from "./hook-recorder.js";
import { BLACKBOX_VERSION } from "./version.js";

/**
 * Auto-detect an external agent log format from its parsed JSON lines.
 */
export function detectSessionFormat(rawText) {
  const trimmed = String(rawText ?? "").trim();
  if (!trimmed) throw new Error("Empty input file.");

  if (trimmed.startsWith("{")) {
    try {
      const obj = JSON.parse(trimmed);
      if (obj && (Array.isArray(obj.steps) || String(obj.schema_version ?? "").startsWith("ATIF"))) {
        return "atif-json";
      }
    } catch {
      // JSONL below
    }
  }

  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
  for (const line of lines.slice(0, 200)) {
    let rec;
    try {
      rec = JSON.parse(line);
    } catch {
      continue;
    }
    if (!rec || typeof rec !== "object") continue;
    if (
      rec.type === "session_meta" ||
      rec.type === "response_item" ||
      rec.type === "turn_context" ||
      rec.type === "token_usage_record" ||
      rec.type === "event_msg"
    ) {
      return "codex";
    }
    if (
      (rec.message && (rec.type === "assistant" || rec.type === "user")) ||
      rec.type === "file-history-snapshot" ||
      rec.type === "permission-mode" ||
      rec.type === "ai-title" ||
      rec.type === "atis-latch"
    ) {
      return "claude-code";
    }
    if (rec.step_id !== undefined && rec.source) return "atif-jsonl";
    if (rec.effect && rec.rule && rec.tool) return "toolwall";
  }

  throw new Error("Could not detect format (supported: claude-code, codex, atif, toolwall).");
}

/**
 * Locate the most recently modified local Claude Code or Codex CLI JSONL
 * session transcript so users can run `blackbox import --latest`.
 */
export function findLatestLocalSession(agent = "auto", options = {}) {
  const home = options.homeDir ?? homedir();
  const roots = [];
  if (agent === "auto" || agent === "claude-code" || agent === "claude") {
    roots.push({ dir: join(home, ".claude", "projects"), format: "claude-code" });
  }
  if (agent === "auto" || agent === "codex") {
    roots.push({ dir: join(home, ".codex", "sessions"), format: "codex" });
  }
  if (roots.length === 0) {
    throw new Error(`Unsupported agent for --latest: ${agent} (expected auto|claude-code|codex).`);
  }

  const walk = (dir, out, depth = 0) => {
    if (depth > 6 || !existsSync(dir)) return;
    let entries = [];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      const full = join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full, out, depth + 1);
      } else if (ent.isFile() && ent.name.endsWith(".jsonl")) {
        try {
          const st = statSync(full);
          out.push({ path: full, mtimeMs: st.mtimeMs, size: st.size });
        } catch {
          // ignore unreadable entries
        }
      }
    }
  };

  let best = null;
  for (const r of roots) {
    const found = [];
    walk(r.dir, found);
    for (const item of found) {
      if (!best || item.mtimeMs > best.mtimeMs) {
        best = { ...item, format: r.format };
      }
    }
  }
  if (!best) {
    throw new Error(`No local ${agent} session transcripts found under ${roots.map((r) => r.dir).join(", ")}.`);
  }
  return best;
}

/**
 * Import Claude Code, Codex CLI, ATIF, or toolwall session files into a
 * verified, hash-chained blackbox cassette.
 */
export function importSessionFile(options) {
  const {
    filePath,
    format = "auto",
    outDir,
    runId = null,
    label = null,
    redact = true,
    redactPii = false,
  } = options;

  const fullPath = resolve(filePath);
  const raw = readFileSync(fullPath, "utf8");
  let detected = format === "auto" ? detectSessionFormat(raw) : format;
  if (detected === "atif") {
    detected = raw.trim().startsWith("{") ? "atif-json" : "atif-jsonl";
  }

  if (detected === "toolwall") {
    return {
      format: "toolwall",
      ...importToolwallLog({ logPath: fullPath, outDir, runId: runId ?? generateRunId("toolwall"), label, redact, redactPii }),
    };
  }

  const effectiveRunId = runId ?? generateRunId(detected.replace("-json", "").replace("-jsonl", ""));
  const targetDir = outDir ? resolve(outDir) : join(process.cwd(), ".blackbox", "runs", effectiveRunId);
  const writer = new CassetteWriter(targetDir, {
    runId: effectiveRunId,
    mode: `${detected}-import`,
    label: label ?? `Imported ${detected} from ${fullPath}`,
    source: { format: detected, path: fullPath },
    redact,
    redactPii,
  });

  writer.append("session.start", { transport: `${detected}-import`, sourcePath: fullPath });

  let imported = 0;
  if (detected === "claude-code") {
    imported = ingestClaudeCode(raw, writer);
  } else if (detected === "codex") {
    imported = ingestCodex(raw, writer);
  } else if (detected === "atif-json" || detected === "atif-jsonl") {
    imported = ingestAtif(raw, detected === "atif-json", writer);
  } else {
    throw new Error(`Unsupported import format: ${detected}`);
  }

  writer.append("session.end", { imported });
  writer.finalize();
  return { format: detected, dir: targetDir, imported, manifest: writer.manifest };
}

function extractBlockText(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((item) => {
        if (typeof item === "string") return item;
        if (item && typeof item === "object" && typeof item.text === "string") return item.text;
        return JSON.stringify(item ?? "");
      })
      .join("\n");
  }
  return JSON.stringify(content ?? "");
}

function ingestClaudeCode(raw, writer) {
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const pendingTools = new Map();
  let lastLlmSeq = null;
  let count = 0;

  for (const line of lines) {
    let rec;
    try {
      rec = JSON.parse(line);
    } catch {
      continue;
    }
    const ts = rec.timestamp ?? undefined;
    const msg = rec.message;
    if (!msg) continue;

    if (rec.type === "assistant") {
      const blocks = Array.isArray(msg.content) ? msg.content : [{ type: "text", text: String(msg.content ?? "") }];
      const text = blocks.filter((b) => b?.type === "text").map((b) => b.text).join("\n");
      const toolCalls = blocks
        .filter((b) => b?.type === "tool_use")
        .map((b) => ({ id: b.id ?? null, name: b.name ?? "unknown", arguments: b.input ?? {} }));

      // Skip pure thinking-only split blocks unless they carry token usage.
      if (!text && toolCalls.length === 0 && !msg.usage) continue;

      const ev = writer.append(
        "llm.call",
        {
          provider: "anthropic",
          model: msg.model ?? null,
          status: 200,
          toolCallCount: toolCalls.length,
          ...(rec.requestId ? { requestId: rec.requestId } : {}),
          ...(msg.usage ? { usage: msg.usage } : {}),
        },
        { ts, payload: { response: { text }, toolCalls } },
      );
      lastLlmSeq = ev.seq;
      count++;
      for (const tc of toolCalls) {
        if (tc.id) pendingTools.set(tc.id, { ...tc, causedByLlmSeq: ev.seq });
      }
    } else if (rec.type === "user" && Array.isArray(msg.content)) {
      for (const b of msg.content) {
        if (b?.type !== "tool_result") continue;
        const call = pendingTools.get(b.tool_use_id) ?? {
          id: b.tool_use_id ?? null,
          name: "unknown",
          arguments: {},
          causedByLlmSeq: lastLlmSeq,
        };
        pendingTools.delete(b.tool_use_id);
        const resultText = extractBlockText(b.content);
        writer.append(
          "mcp.tool_call",
          {
            tool: call.name,
            isError: Boolean(b.is_error),
            ...(call.causedByLlmSeq !== null ? { causedByLlmSeq: call.causedByLlmSeq } : {}),
            ...(call.id ? { causedByToolCallId: call.id } : {}),
          },
          {
            ts,
            payload: {
              arguments: call.arguments,
              result: { content: [{ type: "text", text: resultText }], isError: Boolean(b.is_error) },
            },
          },
        );
        count++;
      }
    }
  }
  return count;
}

function ingestCodex(raw, writer) {
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const parsed = [];
  const usageQueue = [];
  for (const line of lines) {
    try {
      const rec = JSON.parse(line);
      parsed.push(rec);
      if (rec?.type === "token_usage_record" && rec.payload?.usage) {
        usageQueue.push({
          model: rec.payload.model ?? null,
          usage: rec.payload.usage,
          consumed: false,
        });
      }
    } catch {
      continue;
    }
  }

  const pendingCalls = new Map();
  let lastLlmSeq = null;
  let currentModel = null;
  let count = 0;

  for (const rec of parsed) {
    const ts = rec.timestamp ?? undefined;
    const p = rec.payload ?? rec;
    if (rec.type === "session_meta") {
      if (p.model) currentModel = p.model;
      writer.setMetadata({
        codexSessionId: p.id ?? p.session_id ?? null,
        model: currentModel,
        ...(p.cli_version ? { cliVersion: p.cli_version } : {}),
      });
      continue;
    }
    if (rec.type === "turn_context") {
      if (p.model) currentModel = p.model;
      continue;
    }
    if (rec.type === "token_usage_record") {
      if (p.model) currentModel = p.model;
      continue;
    }
    if (p.type === "message" && p.role === "assistant") {
      const text = Array.isArray(p.content)
        ? p.content.map((c) => c.text ?? "").join("\n")
        : String(p.content ?? "");
      const model = p.model ?? currentModel;
      const usageSlot = usageQueue.find((u) => !u.consumed && (!u.model || !model || u.model === model));
      if (usageSlot) usageSlot.consumed = true;
      const ev = writer.append(
        "llm.call",
        {
          provider: "openai",
          model,
          status: 200,
          toolCallCount: 0,
          ...(usageSlot ? { usage: usageSlot.usage } : {}),
        },
        { ts, payload: { response: { text }, toolCalls: [] } },
      );
      lastLlmSeq = ev.seq;
      count++;
    } else if (p.type === "function_call" || p.type === "custom_tool_call") {
      let args = p.arguments ?? p.input ?? {};
      if (typeof args === "string") {
        try { args = JSON.parse(args); } catch { args = { raw: args }; }
      }
      pendingCalls.set(p.call_id, { id: p.call_id, name: p.name ?? "unknown", arguments: args, causedByLlmSeq: lastLlmSeq });
    } else if (p.type === "function_call_output" || p.type === "custom_tool_call_output") {
      const call = pendingCalls.get(p.call_id) ?? { id: p.call_id, name: "unknown", arguments: {}, causedByLlmSeq: lastLlmSeq };
      pendingCalls.delete(p.call_id);
      const outText = extractBlockText(p.output);
      writer.append(
        "mcp.tool_call",
        {
          tool: call.name,
          isError: false,
          ...(call.causedByLlmSeq !== null ? { causedByLlmSeq: call.causedByLlmSeq } : {}),
          ...(call.id ? { causedByToolCallId: call.id } : {}),
        },
        {
          ts,
          payload: { arguments: call.arguments, result: { content: [{ type: "text", text: outText }] } },
        },
      );
      count++;
    }
  }
  return count;
}

function ingestAtif(raw, isJsonObj, writer) {
  const steps = isJsonObj
    ? (JSON.parse(raw).steps ?? [])
    : raw.split(/\r?\n/).filter((l) => l.trim()).map((l) => JSON.parse(l));
  let count = 0;

  for (const step of steps) {
    const toolCalls = Array.isArray(step.tool_calls) ? step.tool_calls : [];
    const resultsById = new Map();
    for (const r of step.observation?.results ?? []) {
      if (r.source_call_id) resultsById.set(r.source_call_id, r);
    }

    let llmSeq = null;
    if (step.source === "agent" || step.model_name || toolCalls.length > 0) {
      const usage = step.metrics
        ? {
            input_tokens: step.metrics.prompt_tokens ?? 0,
            output_tokens: step.metrics.completion_tokens ?? 0,
          }
        : undefined;
      const ev = writer.append(
        "llm.call",
        {
          provider: "atif",
          model: step.model_name ?? null,
          status: 200,
          toolCallCount: toolCalls.length,
          ...(usage ? { usage } : {}),
        },
        {
          ts: step.timestamp,
          payload: {
            response: { text: step.message ?? "" },
            toolCalls: toolCalls.map((tc) => ({
              id: tc.tool_call_id ?? null,
              name: tc.function_name ?? tc.name ?? "unknown",
              arguments: tc.arguments ?? {},
            })),
          },
        },
      );
      llmSeq = ev.seq;
      count++;
    }

    for (const tc of toolCalls) {
      const id = tc.tool_call_id ?? null;
      const obs = id ? resultsById.get(id) : null;
      writer.append(
        "mcp.tool_call",
        {
          tool: tc.function_name ?? tc.name ?? "unknown",
          isError: Boolean(obs?.is_error),
          ...(llmSeq !== null ? { causedByLlmSeq: llmSeq } : {}),
          ...(id ? { causedByToolCallId: id } : {}),
        },
        {
          ts: step.timestamp,
          payload: {
            arguments: tc.arguments ?? {},
            result: { content: [{ type: "text", text: String(obs?.content ?? "") }] },
          },
        },
      );
      count++;
    }
  }
  return count;
}

/**
 * Export a cassette in Agent Trajectory Interchange Format (ATIF) compatible
 * with Harbor, Arize Phoenix, and VS Code ATIF Preview.
 */
export function exportAtif(reader) {
  const events = reader.readEvents();
  const steps = [];
  let promptTokens = 0;
  let completionTokens = 0;
  let stepId = 1;

  for (const ev of events) {
    if (ev.kind === "llm.call") {
      const pay = reader.resolvePayload(ev) ?? {};
      const inTok = ev.usage?.prompt_tokens ?? ev.usage?.input_tokens ?? 0;
      const outTok = ev.usage?.completion_tokens ?? ev.usage?.output_tokens ?? 0;
      promptTokens += inTok;
      completionTokens += outTok;
      steps.push({
        step_id: stepId++,
        timestamp: ev.ts,
        source: "agent",
        ...(ev.model ? { model_name: ev.model } : {}),
        message: pay.response?.assembled?.text ?? pay.response?.text ?? pay.response?.choices?.[0]?.message?.content ?? "",
        ...(Array.isArray(pay.toolCalls) && pay.toolCalls.length > 0
          ? {
              tool_calls: pay.toolCalls.map((tc, i) => ({
                tool_call_id: tc.id ?? `call_${ev.seq}_${i}`,
                function_name: tc.name ?? "unknown",
                arguments: tc.arguments ?? {},
              })),
            }
          : {}),
        ...(ev.usage ? { metrics: { prompt_tokens: inTok, completion_tokens: outTok } } : {}),
      });
    } else if (ev.kind === "mcp.tool_call") {
      const pay = reader.resolvePayload(ev) ?? {};
      const resultText =
        pay.result?.content?.map((c) => c.text ?? "").filter(Boolean).join("\n") ??
        JSON.stringify(pay.result ?? pay.error ?? "");
      steps.push({
        step_id: stepId++,
        timestamp: ev.ts,
        source: "tool",
        tool_calls: [
          {
            tool_call_id: ev.causedByToolCallId ?? `mcp_${ev.seq}`,
            function_name: ev.tool ?? "unknown",
            arguments: pay.arguments ?? {},
          },
        ],
        observation: {
          results: [
            {
              source_call_id: ev.causedByToolCallId ?? `mcp_${ev.seq}`,
              content: resultText,
              ...(ev.isError ? { is_error: true } : {}),
            },
          ],
        },
      });
    }
  }

  return {
    schema_version: "ATIF-v1.5",
    session_id: reader.manifest.runId,
    agent: { name: "blackbox", version: BLACKBOX_VERSION },
    steps,
    final_metrics: {
      total_prompt_tokens: promptTokens,
      total_completion_tokens: completionTokens,
      total_steps: steps.length,
    },
  };
}

/**
 * Export cassette events as eval dataset JSONL items compatible with Langfuse
 * Datasets and Braintrust Experiments.
 */
export function exportEvalsJsonl(reader) {
  const events = reader.readEvents();
  const rows = [];
  for (const ev of events) {
    if (ev.kind !== "mcp.tool_call" && ev.kind !== "llm.call") continue;
    const pay = reader.resolvePayload(ev) ?? {};
    const row =
      ev.kind === "mcp.tool_call"
        ? {
            id: `${reader.manifest.runId}:${ev.seq}`,
            input: { kind: "tool_call", tool: ev.tool, arguments: pay.arguments ?? {} },
            expected_output: null,
            actual_output: pay.result ?? pay.error ?? null,
            metadata: {
              runId: reader.manifest.runId,
              seq: ev.seq,
              isError: Boolean(ev.isError),
              durationMs: ev.durationMs ?? null,
              policyEffect: ev.policyEffect ?? null,
              rootHash: String(reader.manifest.rootHash).slice(0, 12),
            },
          }
        : {
            id: `${reader.manifest.runId}:${ev.seq}`,
            input: { kind: "llm_call", model: ev.model ?? null, request: pay.request ?? null },
            expected_output: null,
            actual_output: pay.response?.assembled ?? pay.response ?? null,
            metadata: {
              runId: reader.manifest.runId,
              seq: ev.seq,
              model: ev.model ?? null,
              usage: ev.usage ?? null,
              durationMs: ev.durationMs ?? null,
            },
          };
    rows.push(JSON.stringify(row));
  }
  return { count: rows.length, jsonl: rows.length ? `${rows.join("\n")}\n` : "" };
}
