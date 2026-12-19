import { randomBytes } from "node:crypto";

import { BLACKBOX_VERSION } from "./version.js";

/**
 * OpenTelemetry GenAI + MCP Semantic Conventions exporter (OTLP/JSON).
 * Emits standard `resourceSpans` JSON accepted by Langfuse, Laminar,
 * Arize Phoenix, Honeycomb, Datadog, MLflow, and OpenObserve.
 */

const TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;

export function parseTraceparent(headerOrMeta) {
  if (typeof headerOrMeta !== "string") return null;
  const m = TRACEPARENT_RE.exec(headerOrMeta.trim().toLowerCase());
  if (!m) return null;
  if (/^0+$/.test(m[1]) || /^0+$/.test(m[2])) return null;
  return { traceId: m[1], spanId: m[2], flags: m[3] };
}

function deterministicTraceId(seed) {
  const clean = String(seed ?? "").replace(/[^0-9a-f]/gi, "").toLowerCase();
  if (clean.length >= 32) return clean.slice(0, 32);
  return randomBytes(16).toString("hex");
}

function spanIdFor(seq) {
  return (seq + 1).toString(16).padStart(16, "0").slice(-16);
}

function toNano(iso, addMs = 0) {
  const ms = Date.parse(iso ?? new Date().toISOString()) + addMs;
  return `${BigInt(Math.max(0, Math.round(ms))) * 1000000n}`;
}

function kv(key, value) {
  if (value === null || value === undefined) return null;
  if (typeof value === "boolean") return { key, value: { boolValue: value } };
  if (typeof value === "number") {
    return Number.isInteger(value)
      ? { key, value: { intValue: String(value) } }
      : { key, value: { doubleValue: value } };
  }
  return { key, value: { stringValue: String(value) } };
}

export function exportOtelOtlp(reader) {
  const events = reader.readEvents();
  const rootTp = events.find((e) => e.traceparent)?.traceparent ?? null;
  const parsedTp = parseTraceparent(rootTp);
  const traceId = parsedTp?.traceId ?? deterministicTraceId(reader.manifest.rootHash);
  const rootSpanId = "1000000000000000";

  const startIso = reader.manifest.startedAt ?? events[0]?.ts ?? new Date().toISOString();
  const endIso = reader.manifest.finishedAt ?? events.at(-1)?.ts ?? startIso;

  const spans = [
    {
      traceId,
      spanId: rootSpanId,
      ...(parsedTp ? { parentSpanId: parsedTp.spanId } : {}),
      name: `blackbox.session ${reader.manifest.runId}`,
      kind: 1, // INTERNAL
      startTimeUnixNano: toNano(startIso),
      endTimeUnixNano: toNano(endIso),
      attributes: [
        kv("blackbox.run_id", reader.manifest.runId),
        kv("blackbox.mode", reader.manifest.mode),
        kv("blackbox.root_hash", reader.manifest.rootHash),
        kv("blackbox.event_count", reader.manifest.eventCount),
        kv("mcp.protocol.version", reader.manifest.metadata?.protocolVersion ?? null),
      ].filter(Boolean),
      status: { code: 1 }, // OK
    },
  ];

  for (const ev of events) {
    if (ev.kind === "llm.call") {
      const inTok = ev.usage?.prompt_tokens ?? ev.usage?.input_tokens ?? null;
      const outTok = ev.usage?.completion_tokens ?? ev.usage?.output_tokens ?? null;
      spans.push({
        traceId,
        spanId: spanIdFor(ev.seq),
        parentSpanId: rootSpanId,
        name: `chat ${ev.model ?? ev.provider ?? "llm"}`,
        kind: 3, // CLIENT
        startTimeUnixNano: toNano(ev.ts),
        endTimeUnixNano: toNano(ev.ts, ev.durationMs ?? 1),
        attributes: [
          kv("gen_ai.operation.name", "chat"),
          kv("gen_ai.provider.name", ev.provider ?? null),
          kv("gen_ai.request.model", ev.model ?? null),
          kv("gen_ai.usage.input_tokens", inTok),
          kv("gen_ai.usage.output_tokens", outTok),
          kv("http.response.status_code", ev.status ?? null),
          kv("error.type", ev.isError ? `http_${ev.status ?? "error"}` : null),
        ].filter(Boolean),
        status: ev.isError ? { code: 2, message: `HTTP ${ev.status}` } : { code: 1 },
      });
    } else if (ev.kind === "mcp.tool_call" || ev.kind === "mcp.tools_list") {
      const method = ev.kind === "mcp.tools_list" ? "tools/list" : "tools/call";
      const target = ev.tool ?? method;
      const evTp = ev.traceparent ? parseTraceparent(ev.traceparent) : null;
      const parentSpanId =
        ev.causedByLlmSeq !== undefined
          ? spanIdFor(ev.causedByLlmSeq)
          : (evTp?.spanId ?? rootSpanId);

      spans.push({
        traceId: evTp?.traceId ?? traceId,
        spanId: spanIdFor(ev.seq),
        parentSpanId,
        name: ev.kind === "mcp.tool_call" ? `${method} ${target}` : method,
        kind: 3, // CLIENT
        startTimeUnixNano: toNano(ev.ts),
        endTimeUnixNano: toNano(ev.ts, ev.durationMs ?? 1),
        attributes: [
          kv("gen_ai.operation.name", ev.kind === "mcp.tool_call" ? "execute_tool" : null),
          kv("gen_ai.tool.name", ev.tool ?? null),
          kv("mcp.method.name", method),
          kv("mcp.protocol.version", reader.manifest.metadata?.protocolVersion ?? null),
          kv("blackbox.workspace_changes", ev.workspaceDelta?.changedCount ?? 0),
          kv("error.type", ev.isError ? (ev.hasRpcError ? "jsonrpc_error" : "tool_error") : null),
        ].filter(Boolean),
        status: ev.isError ? { code: 2, message: "tool_error" } : { code: 1 },
      });
    }
  }

  return {
    resourceSpans: [
      {
        resource: {
          attributes: [
            kv("service.name", "blackbox"),
            kv("service.version", BLACKBOX_VERSION),
          ],
        },
        scopeSpans: [
          {
            scope: { name: "blackbox.otlp", version: BLACKBOX_VERSION },
            spans,
          },
        ],
      },
    ],
  };
}

export async function pushOtelOtlp(reader, endpoint, headers = {}) {
  const payload = exportOtelOtlp(reader);
  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    throw new Error(`OTLP push failed: HTTP ${res.status} ${await res.text().catch(() => "")}`);
  }
  return { ok: true, status: res.status, spanCount: payload.resourceSpans[0].scopeSpans[0].spans.length };
}
