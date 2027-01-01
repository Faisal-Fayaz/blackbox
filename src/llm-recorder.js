import http from "node:http";
import https from "node:https";
import { join } from "node:path";

import { CassetteWriter, generateRunId } from "./cassette.js";
import { redactHeaders } from "./redact.js";

/**
 * Local HTTP reverse proxy that records OpenAI-compatible and Anthropic LLM
 * traffic into a blackbox cassette, including real-time SSE streaming
 * pass-through (reassembling text + tool calls without buffering the client).
 */
export async function startLlmRecorder(options) {
  const {
    target,
    port = 0,
    host = "127.0.0.1",
    outDir,
    runId = generateRunId("llm"),
    label = null,
    redact = true,
    redactPii = false,
    writer: sharedWriter = null,
    manageLifecycle = sharedWriter === null,
    onLlmCall = null,
    diag = (msg) => process.stderr.write(`[blackbox] ${msg}\n`),
  } = options;

  const targetUrl = new URL(target);
  const targetDir = sharedWriter ? sharedWriter.dir : (outDir ?? join(process.cwd(), ".blackbox", "runs", runId));
  const writer =
    sharedWriter ??
    new CassetteWriter(targetDir, {
      runId,
      mode: "llm",
      label,
      source: { transport: "http-proxy", target: targetUrl.origin },
      redact,
      redactPii,
    });

  if (manageLifecycle) {
    writer.append("session.start", {
      transport: "llm-http-proxy",
      target: targetUrl.origin,
    });
  }

  const server = http.createServer((req, res) => {
    const startMs = performance.now();
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const reqBodyBuf = Buffer.concat(chunks);
      const reqPath = req.url ?? "/";
      const upstreamUrl = new URL(reqPath, targetUrl);
      const isHttps = upstreamUrl.protocol === "https:";
      const transport = isHttps ? https : http;

      const forwardHeaders = { ...req.headers, host: upstreamUrl.host };
      delete forwardHeaders["content-length"];
      if (reqBodyBuf.length > 0) {
        forwardHeaders["content-length"] = String(reqBodyBuf.length);
      }
      // Avoid compressed responses we cannot transparently parse into the cassette.
      delete forwardHeaders["accept-encoding"];

      let reqJson = null;
      try {
        if (reqBodyBuf.length > 0) reqJson = JSON.parse(reqBodyBuf.toString("utf8"));
      } catch {
        reqJson = null;
      }

      const proxyReq = transport.request(
        upstreamUrl,
        {
          method: req.method,
          headers: forwardHeaders,
        },
        (proxyRes) => {
          const contentType = String(proxyRes.headers["content-type"] ?? "");
          const isSse = contentType.includes("text/event-stream");
          const status = proxyRes.statusCode ?? 502;

          res.writeHead(status, proxyRes.headers);

          const resChunks = [];
          proxyRes.on("data", (chunk) => {
            res.write(chunk);
            resChunks.push(chunk);
          });

          proxyRes.on("end", () => {
            res.end();
            const durationMs = Math.round((performance.now() - startMs) * 100) / 100;
            const rawRes = Buffer.concat(resChunks).toString("utf8");
            const provider = detectProvider(reqPath, reqJson);
            const safeReqHeaders = redactHeaders(req.headers, {
              enabled: writer.redact,
              pii: writer.redactPii,
              stats: writer.redactionStats,
            });
            const safeResHeaders = redactHeaders(proxyRes.headers, {
              enabled: writer.redact,
              pii: writer.redactPii,
              stats: writer.redactionStats,
            });

            let resPayload;
            let usage = null;
            let model = reqJson?.model ?? null;
            let toolCalls = [];

            if (isSse) {
              const assembled = assembleSse(rawRes, provider);
              resPayload = {
                stream: true,
                rawSse: rawRes,
                assembled,
              };
              usage = assembled.usage ?? null;
              if (assembled.model) model = assembled.model;
              toolCalls = assembled.toolCalls ?? [];
            } else {
              try {
                const parsed = JSON.parse(rawRes);
                resPayload = parsed;
                usage = parsed?.usage ?? null;
                if (parsed?.model) model = parsed.model;
                toolCalls = extractToolCalls(parsed, provider);
              } catch {
                resPayload = { raw: rawRes };
              }
            }

            const ev = writer.append(
              "llm.call",
              {
                provider,
                method: req.method,
                path: reqPath,
                status,
                stream: isSse,
                model,
                isError: status >= 400,
                toolCallCount: toolCalls.length,
                ...(usage ? { usage } : {}),
              },
              {
                durationMs,
                forceBlob: true,
                payload: {
                  requestHeaders: safeReqHeaders,
                  request: reqJson ?? reqBodyBuf.toString("utf8"),
                  responseHeaders: safeResHeaders,
                  response: resPayload,
                  toolCalls,
                },
              },
            );
            if (typeof onLlmCall === "function") {
              onLlmCall(ev, toolCalls);
            }
          });
        },
      );

      proxyReq.on("error", (err) => {
        const durationMs = Math.round((performance.now() - startMs) * 100) / 100;
        writer.append("llm.error", { path: reqPath, message: err.message }, { durationMs });
        if (!res.headersSent) {
          res.writeHead(502, { "content-type": "application/json" });
        }
        res.end(JSON.stringify({ error: { message: `blackbox upstream error: ${err.message}` } }));
      });

      if (reqBodyBuf.length > 0) proxyReq.write(reqBodyBuf);
      proxyReq.end();
    });
  });

  await new Promise((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(port, host, resolveListen);
  });

  const addr = server.address();
  const listenUrl = `http://${host}:${addr.port}`;
  diag(`recording LLM traffic on ${listenUrl} -> ${targetUrl.origin}`);

  return {
    dir: targetDir,
    url: listenUrl,
    port: addr.port,
    server,
    async close() {
      await new Promise((resolveClose) => server.close(resolveClose));
      if (manageLifecycle) {
        writer.append("session.end", { exitCode: 0 });
        writer.finalize();
      }
      return writer.manifest;
    },
  };
}

function detectProvider(reqPath, reqJson) {
  if (reqPath.includes("/messages")) return "anthropic";
  if (reqPath.includes("/chat/completions") || reqPath.includes("/responses")) return "openai";
  if (Array.isArray(reqJson?.messages)) return "openai";
  return "http";
}

function extractToolCalls(parsed, provider) {
  if (!parsed || typeof parsed !== "object") return [];
  if (provider === "anthropic" && Array.isArray(parsed.content)) {
    return parsed.content
      .filter((b) => b && b.type === "tool_use")
      .map((b) => ({ id: b.id, name: b.name, arguments: b.input ?? {} }));
  }
  // OpenAI Responses API (/v1/responses)
  if (Array.isArray(parsed.output)) {
    return parsed.output
      .filter((item) => item && item.type === "function_call")
      .map((item) => {
        let args = item.arguments ?? {};
        if (typeof args === "string") {
          try {
            args = JSON.parse(args);
          } catch {
            // keep raw string
          }
        }
        return { id: item.call_id ?? item.id ?? null, name: item.name ?? null, arguments: args };
      });
  }
  const msg = parsed.choices?.[0]?.message;
  if (Array.isArray(msg?.tool_calls)) {
    return msg.tool_calls.map((tc) => {
      let args = tc.function?.arguments ?? {};
      if (typeof args === "string") {
        try {
          args = JSON.parse(args);
        } catch {
          // keep raw string
        }
      }
      return { id: tc.id, name: tc.function?.name, arguments: args };
    });
  }
  return [];
}

/**
 * Reassemble OpenAI (Chat Completions + Responses API) or Anthropic SSE chunks
 * into a structured summary while preserving the exact raw SSE text for
 * byte-faithful offline replay.
 */
export function assembleSse(rawSse, provider) {
  const lines = rawSse.split(/\r?\n/);
  let text = "";
  let model = null;
  let usage = null;
  let finishReason = null;
  const openaiTools = new Map();
  const responsesTools = new Map();
  const anthropicBlocks = new Map();

  for (const line of lines) {
    if (!line.startsWith("data:")) continue;
    const data = line.slice(5).trim();
    if (!data || data === "[DONE]") continue;
    let ev;
    try {
      ev = JSON.parse(data);
    } catch {
      continue;
    }

    if (provider === "anthropic") {
      if (ev.type === "message_start") {
        model = ev.message?.model ?? model;
        usage = ev.message?.usage ?? usage;
      } else if (ev.type === "content_block_start" && ev.content_block?.type === "tool_use") {
        anthropicBlocks.set(ev.index, {
          id: ev.content_block.id,
          name: ev.content_block.name,
          rawArgs: "",
        });
      } else if (ev.type === "content_block_delta") {
        if (ev.delta?.type === "text_delta" && typeof ev.delta.text === "string") {
          text += ev.delta.text;
        } else if (ev.delta?.type === "input_json_delta" && anthropicBlocks.has(ev.index)) {
          anthropicBlocks.get(ev.index).rawArgs += ev.delta.partial_json ?? "";
        }
      } else if (ev.type === "message_delta") {
        finishReason = ev.delta?.stop_reason ?? finishReason;
        if (ev.usage) usage = { ...(usage ?? {}), ...ev.usage };
      }
      continue;
    }

    // OpenAI Responses API SSE events
    if (typeof ev.type === "string" && ev.type.startsWith("response.")) {
      if (ev.type === "response.output_text.delta" && typeof ev.delta === "string") {
        text += ev.delta;
      } else if (ev.type === "response.output_item.added" && ev.item?.type === "function_call") {
        const key = ev.item.id ?? ev.output_index ?? 0;
        responsesTools.set(key, {
          id: ev.item.call_id ?? ev.item.id ?? null,
          name: ev.item.name ?? null,
          rawArgs: typeof ev.item.arguments === "string" ? ev.item.arguments : "",
        });
      } else if (ev.type === "response.function_call_arguments.delta") {
        const key = ev.item_id ?? ev.output_index ?? 0;
        if (!responsesTools.has(key)) {
          responsesTools.set(key, { id: ev.item_id ?? null, name: null, rawArgs: "" });
        }
        if (typeof ev.delta === "string") {
          responsesTools.get(key).rawArgs += ev.delta;
        }
      } else if (ev.type === "response.output_item.done" && ev.item?.type === "function_call") {
        const key = ev.item.id ?? ev.output_index ?? 0;
        responsesTools.set(key, {
          id: ev.item.call_id ?? ev.item.id ?? null,
          name: ev.item.name ?? null,
          rawArgs: typeof ev.item.arguments === "string" ? ev.item.arguments : JSON.stringify(ev.item.arguments ?? {}),
        });
      } else if (ev.type === "response.completed") {
        model = ev.response?.model ?? model;
        usage = ev.response?.usage ?? usage;
        finishReason = ev.response?.status ?? finishReason;
      }
      continue;
    }

    // OpenAI Chat Completions SSE events
    if (ev.model) model = ev.model;
    if (ev.usage) usage = ev.usage;
    const choice = ev.choices?.[0];
    if (!choice) continue;
    if (choice.finish_reason) finishReason = choice.finish_reason;
    const delta = choice.delta;
    if (typeof delta?.content === "string") text += delta.content;
    if (Array.isArray(delta?.tool_calls)) {
      for (const tc of delta.tool_calls) {
        const idx = tc.index ?? 0;
        if (!openaiTools.has(idx)) {
          openaiTools.set(idx, { id: tc.id ?? null, name: tc.function?.name ?? null, rawArgs: "" });
        }
        const entry = openaiTools.get(idx);
        if (tc.id) entry.id = tc.id;
        if (tc.function?.name) entry.name = tc.function.name;
        if (typeof tc.function?.arguments === "string") {
          entry.rawArgs += tc.function.arguments;
        }
      }
    }
  }

  const toolCalls = [];
  for (const raw of [...openaiTools.values(), ...responsesTools.values(), ...anthropicBlocks.values()]) {
    let args = {};
    if (raw.rawArgs) {
      try {
        args = JSON.parse(raw.rawArgs);
      } catch {
        args = raw.rawArgs;
      }
    }
    toolCalls.push({ id: raw.id, name: raw.name, arguments: args });
  }

  return { model, text, finishReason, usage, toolCalls };
}
