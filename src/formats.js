import { closeSync, existsSync, fstatSync, openSync, readdirSync, readFileSync, readSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, resolve, sep } from "node:path";

import { CassetteWriter, generateRunId } from "./cassette.js";
import { importToolwallLog } from "./hook-recorder.js";
import { ingestTranscript } from "./transcripts.js";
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

// Discovery reads a bounded header only (expanding for oversized first lines).
// Never include transcript text in the preview.
const PREVIEW_READ_CAPS = [128 * 1024, 512 * 1024, 2 * 1024 * 1024, 8 * 1024 * 1024];

export function sessionPreview(filePath) {
  const path = resolve(filePath);
  const fd = openSync(path, "r");
  try {
    const { size, mtimeMs } = fstatSync(fd);
    let format = null;
    let project = null;
    let lastError = null;
    for (const cap of PREVIEW_READ_CAPS) {
      const len = Math.min(size, cap);
      const buf = Buffer.alloc(len);
      const bytesRead = readSync(fd, buf, 0, len, 0);
      let header = buf.toString("utf8", 0, bytesRead);
      if (bytesRead < size) {
        const lastNl = header.lastIndexOf("\n");
        if (lastNl !== -1) header = header.slice(0, lastNl + 1);
      }
      if (!format) {
        try {
          format = detectSessionFormat(header);
        } catch (err) {
          lastError = err;
          if (bytesRead < size) continue;
          throw err;
        }
        if (!["codex", "claude-code"].includes(format)) {
          throw new Error("Expected a Codex or Claude Code transcript. Use blackbox import for other formats.");
        }
      }
      for (const line of header.split(/\r?\n/)) {
        let rec;
        try { rec = JSON.parse(line); } catch { continue; }
        const dir = format === "claude-code" ? rec?.cwd :
          ["session_meta", "turn_context"].includes(rec?.type) ? rec.payload?.cwd ?? rec.cwd : null;
        if (typeof dir === "string" && isAbsolute(dir)) {
          project = resolve(dir);
          break;
        }
      }
      if (project || bytesRead >= size) break;
    }
    if (!format) throw lastError ?? new Error("Could not detect format.");
    return { path, mtimeMs, size, format, project };
  } finally {
    closeSync(fd);
  }
}

export function describeSession(session) {
  const { format, project, mtimeMs, path, size } = session;
  return format + " · " + JSON.stringify(project ?? "unknown project") +
    " · modified " + new Date(mtimeMs).toISOString() + " · " + size + " bytes\n  " + JSON.stringify(path);
}

export function findLatestLocalSession(agent = "auto", options = {}) {
  const home = options.homeDir ?? homedir();
  const roots = [];
  if (["auto", "claude-code", "claude"].includes(agent)) {
    roots.push({ dir: join(home, ".claude", "projects"), format: "claude-code" });
  }
  if (["auto", "codex"].includes(agent)) {
    roots.push({ dir: join(home, ".codex", "sessions"), format: "codex" });
  }
  if (!roots.length) throw new Error("Unsupported agent for --latest. Choose auto, codex or claude-code.");

  const found = [];
  function walk(dir, format, depth = 0) {
    if (depth > 6) return;
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of entries) {
      const path = join(dir, ent.name);
      if (ent.isDirectory() && ent.name !== "subagents") {
        walk(path, format, depth + 1);
      } else if (ent.isFile() && ent.name.endsWith(".jsonl")) {
        try {
          const item = sessionPreview(path);
          if (item.format === format) found.push(item);
        } catch {
          // Ignore unreadable files and unrelated JSONL logs.
        }
      }
    }
  }
  for (const root of roots) walk(root.dir, root.format);
  if (!found.length) {
    throw new Error("No readable local " + agent + " sessions found. Try blackbox demo or open an explicit transcript.");
  }
  found.sort((a, b) => b.mtimeMs - a.mtimeMs || a.path.localeCompare(b.path));
  // Preserve the chronological lookup for callers without a project context.
  if (!options.cwd && !options.project) return found[0];

  const canonicalDir = (dir) => {
    try { return realpathSync(dir); } catch { return resolve(dir); }
  };
  const cwd = canonicalDir(options.cwd ?? process.cwd());
  const byCanonical = new Map(found.map(s => [s, s.project ? canonicalDir(s.project) : null]));
  const nearest = [...byCanonical.values()]
    .filter(p => p && (cwd === p || cwd.startsWith(p + sep)))
    .sort((a, b) => b.length - a.length)[0];
  const target = options.project ? canonicalDir(resolve(cwd, options.project)) : nearest;
  const candidates = target ? found.filter(s => byCanonical.get(s) === target) : found;
  if (!candidates.length) throw new Error("No matching transcripts in " + JSON.stringify(target) + ". Try blackbox demo.");
  const projects = new Map();
  for (const item of candidates) {
    const key = item.project ?? item.path;
    if (!projects.has(key)) projects.set(key, item);
  }
  if (options.cwd && !options.project && !nearest && projects.size === 1 && byCanonical.get(candidates[0])) {
    throw new Error(
      "No matching transcripts for " + JSON.stringify(cwd) +
      ". Select --project " + JSON.stringify(candidates[0].project) +
      " or pass the exact file path, or try blackbox demo.",
    );
  }
  const tied = candidates.filter(s => s.mtimeMs === candidates[0].mtimeMs);
  if (projects.size > 1 || tied.length > 1) {
    const choices = projects.size > 1 ? [...projects.values()] : tied;
    throw new Error("Ambiguous sessions. Select --project <directory> or pass the exact file path.\n" +
      choices.slice(0, 10).map(describeSession).join("\n") +
      (choices.length > 10 ? "\n… and " + (choices.length - 10) + " more" : ""));
  }
  return candidates[0];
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
    runsRoot,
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

  if (!["claude-code", "codex", "atif-json", "atif-jsonl"].includes(detected)) {
    throw new Error("Unsupported import format: " + detected);
  }
  const effectiveRunId = runId ?? generateRunId(detected.replace("-json", "").replace("-jsonl", ""));
  const targetDir = outDir ? resolve(outDir) : resolve(runsRoot ?? ".blackbox/runs", effectiveRunId);
  if (existsSync(join(targetDir, "manifest.json")) || existsSync(join(targetDir, "tape.jsonl"))) {
    throw new Error("Recording already exists. Choose a fresh import directory.");
  }
  const writer = new CassetteWriter(targetDir, {
    runId: effectiveRunId,
    mode: `${detected}-import`,
    label: label ?? `Imported ${detected} from ${fullPath}`,
    source: { format: detected, path: fullPath },
    redact,
    redactPii,
  });

  writer.append("session.start", { transport: `${detected}-import`, sourcePath: fullPath });

  const { imported, summary } = detected === "claude-code" || detected === "codex"
    ? ingestTranscript(raw, detected, writer)
    : { imported: ingestAtif(raw, detected === "atif-json", writer) };
  const tracksIncompleteCalls = detected === "claude-code" || detected === "codex";
  writer.append("session.end", { imported, tracksIncompleteCalls, ...(summary ? { importSummary: summary } : {}) });
  writer.finalize();
  return { format: detected, dir: targetDir, imported, manifest: writer.manifest, summary };
}

function ingestAtif(raw, isJsonObj, writer) {
  const steps = isJsonObj
    ? (JSON.parse(raw).steps ?? [])
    : raw.split(/\r?\n/).filter((l) => l.trim()).map((l) => JSON.parse(l));
  const globalResultsById = new Map();
  for (const step of steps) {
    for (const r of step.observation?.results ?? []) {
      if (r?.source_call_id) globalResultsById.set(r.source_call_id, r);
    }
  }
  const emittedCallIds = new Set();
  let count = 0;

  for (const step of steps) {
    if (step.source === "user") {
      const text = typeof step.message === "string" ? step.message : JSON.stringify(step.message ?? "");
      if (text) {
        writer.append("user.message", {}, { ts: step.timestamp, payload: { text } });
        count++;
      }
      continue;
    }

    const toolCalls = Array.isArray(step.tool_calls) ? step.tool_calls : [];
    const resultsById = new Map(globalResultsById);
    for (const r of step.observation?.results ?? []) {
      if (r?.source_call_id) resultsById.set(r.source_call_id, r);
    }

    let llmSeq = null;
    if (step.source === "agent" || (step.source !== "tool" && (step.model_name || toolCalls.length > 0))) {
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
      if (id && emittedCallIds.has(id)) continue;
      if (id) emittedCallIds.add(id);
      const obs = id ? resultsById.get(id) : null;
      writer.append(
        "mcp.tool_call",
        {
          tool: tc.function_name ?? tc.name ?? "unknown",
          isError: Boolean(obs?.is_error),
          ...(!obs ? { incomplete: "missing result" } : {}),
          ...(llmSeq !== null ? { causedByLlmSeq: llmSeq } : {}),
          ...(id ? { causedByToolCallId: id } : {}),
        },
        {
          ts: step.timestamp,
          payload: {
            arguments: tc.arguments ?? {},
            ...(obs ? { result: { content: [{ type: "text", text: String(obs.content ?? "") }] } } : {}),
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
  const completedParentSeqs = new Set(
    events.filter((e) => e.kind === "mcp.tool_call" && e.parentSeq != null).map((e) => e.parentSeq),
  );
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
    } else if (ev.kind === "mcp.tool_call.request" && !completedParentSeqs.has(ev.seq)) {
      const pay = reader.resolvePayload(ev) ?? {};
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
        observation: { results: [] },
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
          results: ev.incomplete || (pay.result == null && pay.error == null) ? [] : [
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
