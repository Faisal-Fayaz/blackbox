import { redactValue } from "./redact.js";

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

function processStatus(name, content, record, text) {
  const shell = /^(exec_command|shell|shell_command|bash|write_stdin|run_command|terminal)$/i.test(name);
  let output = content;
  if (shell && typeof content === "string" && content.trimStart().startsWith("{")) {
    try { output = JSON.parse(content); } catch { /* ordinary terminal text */ }
  }
  const codes = [record, output, output?.metadata].flatMap(o => [o?.exit_code, o?.exitCode]);
  const code = codes.find(n => Number.isInteger(n) || (typeof n === "string" && /^-?\d+$/.test(n)));
  if (code !== undefined) return { processExitCode: Number(code), exitCodeSource: "structured" };
  // Only infer an exit status from a shell tool's header, never arbitrary file contents.
  if (!shell) return {};
  const header = text.slice(0, 512).split(/^Output:\s*$/m, 1)[0];
  const match = header.match(/^(?:Process exited with code|Exit code:?)\s+(-?\d+)\s*$/im);
  return match ? { processExitCode: Number(match[1]), exitCodeSource: "inferred" } : {};
}

const validId = value => typeof value === "string" && value.length > 0 || Number.isSafeInteger(value);
const interrupted = obj => obj?.interrupted === true || /^(interrupted|cancelled|canceled|aborted)$/.test(obj?.status);
const failed = obj => Boolean(obj?.is_error || obj?.isError || obj?.error || obj?.status === "failed" || obj?.status === "error");
const userText = content => Array.isArray(content)
  ? content.filter(b => b?.type === "text" || b?.type === "input_text").map(b => b.text).join("\n")
  : typeof content === "string" ? content : "";

// Buffer normalized events until all calls are paired. An unfinished request
// belongs on its original line, even if later calls returned successfully.
export function ingestTranscript(raw, format, writer) {
  const rows = [];
  const usage = [];
  const codex = format === "codex";
  const summary = {
    records: 0, skipped: 0, malformed: 0, unsupported: 0, paired: 0,
    unmatchedRequests: 0, unmatchedResults: 0, incomplete: 0, userMessages: 0,
  };
  for (const [index, line] of raw.split(/\r?\n/).entries()) {
    if (!line.trim()) continue;
    let rec;
    try { rec = JSON.parse(line); } catch { /* count below, omit raw text */ }
    if (!rec || typeof rec !== "object" || Array.isArray(rec)) rec = null;
    rows.push({ rec, line: index + 1 });
    if (codex && rec?.type === "token_usage_record" && rec.payload?.usage) {
      usage.push({ model: rec.payload.model, value: rec.payload.usage });
    }
  }
  summary.records = rows.length;
  const events = [];
  const pending = new Map();
  const metadata = {};
  let source, ts;
  let lastLlmSeq, model, turnId, lastPrompt;
  const redaction = { enabled: writer.redact, pii: writer.redactPii, stats: writer.redactionStats };
  let imported = 0;
  function emit(kind, fields, payload, parentSeq) {
    const event = { kind, data: { ...source, ...fields }, options: { ts, payload, parentSeq }, seq: writer.seq + events.length };
    events.push(event);
    return event;
  }
  function warning(message) {
    summary.malformed++;
    emit("import.warning", { message });
  }
  function prompt(text) {
    if (!text) return;
    emit("user.message", {}, { text });
    lastLlmSeq = undefined;
    summary.userMessages++;
    imported++;
  }
  function assistant(text, toolCalls, fields) {
    const llm = emit("llm.call", {
      provider: codex ? "openai" : "anthropic", toolCallCount: toolCalls.length, ...fields,
    }, { response: { text }, toolCalls });
    lastLlmSeq = llm.seq;
    imported++;
  }
  function start(id, name, args) {
    if (typeof name !== "string" || !name.trim()) {
      warning("Missing tool name");
      name = "unknown";
    }
    const info = {
      tool: name, ...(validId(id) ? { causedByToolCallId: id } : {}),
      ...(lastLlmSeq != null ? { causedByLlmSeq: lastLlmSeq } : {}),
    };
    const request = emit("mcp.tool_call.request", { ...info, incomplete: "missing result" }, { arguments: args });
    imported++;
    summary.unmatchedRequests++;
    if (validId(id)) {
      if (pending.has(id)) pending.get(id).request.data.incomplete = "duplicate call ID";
      pending.set(id, { info, request, args });
    }
  }
  function finish(id, content, record) {
    const call = pending.get(id);
    pending.delete(id);
    if (call) {
      delete call.request.data.incomplete;
      delete call.request.data.processExitCode;
      delete call.request.data.exitCodeSource;
      summary.paired++;
      summary.unmatchedRequests--;
    } else {
      summary.unmatchedResults++;
      imported++;
    }
    const info = call?.info ?? { tool: "unknown", ...(validId(id) ? { causedByToolCallId: id } : {}) };
    const isError = failed(record) || failed(content) || call?.request.data.isError === true;
    if (call) delete call.request.data.isError;
    const incomplete = !call ? "missing request"
      : interrupted(record) || interrupted(content) || interrupted(call.status) ? "interrupted"
      : content == null && !isError ? "missing result" : null;
    if (incomplete) summary.incomplete++;
    const text = extractBlockText(typeof content === "object" ? redactValue(content, redaction) : content);
    const cleanedRecord = Object.fromEntries(
      Object.entries(record ?? {}).filter(([, v]) => v !== null && v !== undefined),
    );
    const mergedRecord = { ...call?.status, ...cleanedRecord };
    const validExitCode = v => Number.isInteger(v) || (typeof v === "string" && /^-?\d+$/.test(v));
    if (validExitCode(call?.status?.exit_code) && !validExitCode(mergedRecord.exit_code)) {
      mergedRecord.exit_code = call.status.exit_code;
    }
    if (validExitCode(call?.status?.exitCode) && !validExitCode(mergedRecord.exitCode)) {
      mergedRecord.exitCode = call.status.exitCode;
    }
    emit("mcp.tool_call", {
      ...info, isError, ...processStatus(info.tool, content, mergedRecord, text),
      ...(incomplete ? { incomplete } : {}),
    }, {
      ...(call ? { arguments: call.args } : {}),
      ...(content != null ? { result: { content: [{ type: "text", text }], isError } } : {}),
      ...(record.error ? { error: record.error } : {}),
    }, call?.request.seq);
  }

  function claudeRow(rec) {
    if (rec.sessionId) metadata.claudeSessionId ??= rec.sessionId;
    const msg = rec.message;
    if (!["assistant", "user"].includes(rec.type)) {
      if (["permission-mode", "file-history-snapshot", "ai-title", "atis-latch", "system", "progress",
        "queue-operation", "summary", "last-prompt"].includes(rec.type)) summary.skipped++;
      else summary.unsupported++;
      return;
    }
    if (!msg || msg.content == null) return warning("Missing message content");
    const blocks = Array.isArray(msg.content) ? msg.content : [{ type: "text", text: msg.content }];
    if (rec.type === "assistant") {
      const text = userText(blocks);
      const tools = blocks.filter(b => b?.type === "tool_use")
        .map(b => ({ id: b.id ?? null, name: b.name ?? null, arguments: b.input ?? {} }));
      if (!text && !tools.length && !msg.usage && !rec.isApiErrorMessage) {
        if (blocks.every(b => ["thinking", "redacted_thinking"].includes(b?.type))) summary.skipped++;
        else summary.unsupported++;
        return;
      }
      assistant(text, tools, {
        model: msg.model ?? null, ...(rec.requestId ? { requestId: rec.requestId } : {}),
        ...(msg.usage ? { usage: msg.usage } : {}),
        ...(rec.isApiErrorMessage || failed(msg) ? { isError: true } : {}),
      });
      for (const tool of tools) start(tool.id, tool.name, tool.arguments);
    } else {
      const results = blocks.filter(b => b?.type === "tool_result");
      let used = false;
      for (const b of blocks) {
        if (b?.type === "tool_result") {
          const status = results.length === 1 ? rec.toolUseResult : undefined;
          finish(b.tool_use_id, b.content, { ...status, ...b });
          used = true;
        } else if (!rec.isMeta && b?.type === "text" && typeof b.text === "string") {
          prompt(b.text);
          used = true;
        }
      }
      if (!used) rec.isMeta ? summary.skipped++ : summary.unsupported++;
    }
  }

  function codexRow(rec, p) {
    if (["session_meta", "turn_context", "token_usage_record"].includes(rec.type)) {
      model = p.model ?? model;
      if (rec.type === "session_meta") {
        metadata.codexSessionId = p.id ?? p.session_id ?? null;
        if (p.cli_version) metadata.cliVersion = p.cli_version;
      }
      if (model) metadata.model = model;
      if (rec.type === "turn_context") {
        if (p.turn_id !== turnId) lastLlmSeq = undefined;
        turnId = p.turn_id;
      }
      summary.skipped++;
      return;
    }
    if (rec.type === "event_msg") {
      if (p.type === "user_message" && p.message && p.message !== lastPrompt) {
        prompt(p.message);
        lastPrompt = p.message;
      } else if (p.type === "exec_command_end") {
        const call = pending.get(p.call_id);
        if (call) {
          call.status = p;
          Object.assign(call.request.data, processStatus(call.info.tool, null, p, ""));
          if (failed(p) && call.request.data.processExitCode == null) call.request.data.isError = true;
        } else {
          summary.unmatchedResults++;
          emit("import.warning", { message: "Unmatched command status" });
        }
      } else if (p.type === "turn_aborted" || p.type === "error") {
        lastPrompt = null;
        for (const call of pending.values()) call.request.data.incomplete = "interrupted";
        pending.clear();
        emit("import.warning", { message: p.type === "error" ? "Agent reported an error" : "Turn interrupted",
          ...(p.type === "error" ? { isError: true } : {}) });
      } else summary.skipped++;
      return;
    }
    if (p.type === "message") {
      const text = userText(p.content) || (Array.isArray(p.content)
        ? p.content.map(b => b?.text).filter(Boolean).join("\n") : "");
      if (p.role === "user") {
        if (text && text !== lastPrompt) prompt(text);
        else summary.skipped++;
        lastPrompt = text;
      } else if (p.role === "assistant") {
        lastPrompt = null;
        const currentModel = p.model ?? model ?? null;
        const slot = usage.find(u => !u.used && (!u.model || !currentModel || u.model === currentModel));
        if (slot) slot.used = true;
        assistant(text, [], { model: currentModel, ...(slot ? { usage: slot.value } : {}),
          ...(failed(p) ? { isError: true } : {}) });
      } else summary.skipped++;
    } else if (p.type === "function_call" || p.type === "custom_tool_call") {
      lastPrompt = null;
      let args = p.arguments ?? p.input ?? {};
      if (typeof args === "string") {
        try { args = JSON.parse(args); }
        catch { args = { raw: args }; if (p.type === "function_call") warning("Malformed function arguments"); }
      }
      start(p.call_id, p.name, args);
    } else if (p.type === "function_call_output" || p.type === "custom_tool_call_output") {
      finish(p.call_id, p.output, p);
    } else if (["reasoning", "compacted", "context_compaction"].includes(p.type)) summary.skipped++;
    else summary.unsupported++;
  }

  for (const { rec, line } of rows) {
    const p = rec?.payload ?? rec;
    ts = typeof rec?.timestamp === "string" ? rec.timestamp : undefined;
    source = { sourceLine: line, ...(!ts ? { timestampMissing: true } : {}) };
    if (!rec || typeof rec.type !== "string") {
      warning("Malformed transcript line " + line);
      continue;
    }
    const ids = codex
      ? { sourceId: p.id ?? rec.id, turnId: p.turn_id ?? turnId }
      : { sourceId: rec.uuid, parentUuid: rec.parentUuid, messageId: rec.message?.id };
    for (const [key, value] of Object.entries(ids)) if (validId(value)) source[key] = value;
    if (codex) codexRow(rec, p);
    else claudeRow(rec);
  }
  summary.incomplete += summary.unmatchedRequests;
  for (const ev of events) writer.append(ev.kind, ev.data, ev.options);
  writer.setMetadata(redactValue(metadata, redaction));
  return { imported, summary };
}
