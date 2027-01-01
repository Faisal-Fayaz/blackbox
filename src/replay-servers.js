import http from "node:http";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";

import { canonicalJson, diffJson } from "./canonical.js";
import { toolEvidence } from "./evidence.js";
import { loadRecipe, resolveRecipeAsset } from "./replay-engine.js";

/**
 * Offline deterministic stdio MCP replay server.
 *
 * Serves a recorded cassette back to any MCP client with zero side effects.
 * Modes:
 *   - "strict": next `tools/call` must match the next recorded call (tool name
 *               + canonical arguments), otherwise returns a JSON-RPC error with
 *               a structural diff.
 *   - "fuzzy":  matches by (tool, canonical arguments) anywhere unconsumed,
 *               falling back to the next unconsumed call for the same tool.
 */
export async function runReplayMcpServer(reader, options = {}) {
  const {
    mode = "strict",
    intervene = null,
    inputStream = process.stdin,
    outputStream = process.stdout,
    allowTampered = false,
  } = options;

  if (!["strict", "fuzzy"].includes(mode)) {
    throw new Error(`Invalid MCP replay mode '${mode}' (expected strict or fuzzy).`);
  }

  const verify = reader.verify();
  if (!verify.ok && !allowTampered) {
    throw new Error(`Cassette verification failed before replay: ${verify.errors.join("; ")}`);
  }

  const recipe = intervene ? loadRecipe(intervene) : null;
  const events = reader.readEvents();

  const initEvent = events.find((e) => e.kind === "mcp.initialize.response" && !e.isError);
  const initPayload = initEvent ? reader.resolvePayload(initEvent) : {
    protocolVersion: "2024-11-05",
    capabilities: { tools: {} },
    serverInfo: { name: "blackbox-replay", version: "0.1.0" },
  };

  let toolsPayload = { tools: [] };
  const toolsEvent = [...events].reverse().find((e) => e.kind === "mcp.tools_list" && !e.isError);
  if (toolsEvent) {
    const resolved = reader.resolvePayload(toolsEvent);
    toolsPayload = { tools: resolved?.tools ?? [] };
  }

  // Match request order, including calls that never produced a usable response.
  const calls = toolEvidence(reader, events).calls
    .map((e, callIndex) => {
      const p = reader.resolvePayload(e) ?? {};
      return {
        callIndex,
        seq: e.seq,
        tool: e.tool,
        arguments: p.arguments ?? {},
        argsKey: canonicalJson(p.arguments ?? {}),
        result: p.result,
        error: e.incomplete || p.result == null && !p.error
          ? { code: -32003, message: "Incomplete recording at #" + e.seq + " (" + (e.incomplete ?? "missing result") + ")" }
          : p.error,
        consumed: false,
      };
    });

  // Apply recipe-level interventions upfront for live replay injection.
  if (recipe) {
    for (const iv of recipe.interventions) {
      if (iv.type === "inject_tool_drift") {
        const snap = iv.snapshot
          ? iv.snapshot
          : JSON.parse(readFileSync(resolveRecipeAsset(recipe.baseDir, iv.snapshotPath, Boolean(recipe.fromFile), "snapshotPath"), "utf8"));
        toolsPayload = { tools: snap.tools ?? [] };
      } else if (iv.type === "replace_tool_result") {
        for (const call of calls) {
          if (matchesCall(iv, call)) {
            call.result =
              iv.result !== undefined
                ? iv.result
                : { content: [{ type: "text", text: String(iv.text ?? "") }], isError: Boolean(iv.isError) };
            call.error = undefined;
          }
        }
      } else if (iv.type === "stub_fault") {
        for (const call of calls) {
          if (matchesCall(iv, call)) {
            call.error = { code: iv.code ?? -32000, message: iv.message ?? "Injected replay fault" };
            call.result = undefined;
          }
        }
      }
    }
  }

  let strictCursor = 0;
  const rl = createInterface({ input: inputStream, crlfDelay: Infinity });

  const writeMsg = (msg) => {
    if (outputStream.writable) outputStream.write(`${JSON.stringify(msg)}\n`);
  };

  await new Promise((resolveDone) => {
    rl.on("line", (line) => {
      if (!line.trim()) return;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        writeMsg({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
        return;
      }

      if (msg.id === undefined) return; // notifications ignored during replay

      if (msg.method === "initialize") {
        writeMsg({ jsonrpc: "2.0", id: msg.id, result: initPayload });
        return;
      }

      if (msg.method === "ping") {
        writeMsg({ jsonrpc: "2.0", id: msg.id, result: {} });
        return;
      }

      if (msg.method === "tools/list") {
        writeMsg({ jsonrpc: "2.0", id: msg.id, result: toolsPayload });
        return;
      }

      if (msg.method === "tools/call") {
        const name = msg.params?.name ?? "";
        const args = msg.params?.arguments ?? {};
        const argsKey = canonicalJson(args);

        let match = null;
        if (mode === "strict") {
          const expected = calls[strictCursor];
          if (!expected) {
            writeMsg({
              jsonrpc: "2.0",
              id: msg.id,
              error: {
                code: -32001,
                message: `Replay exhausted: unexpected call to '${name}' after ${calls.length} recorded call(s)`,
              },
            });
            return;
          }
          if (expected.tool !== name || expected.argsKey !== argsKey) {
            const diffs = [
              ...(expected.tool !== name ? [{ path: "$.tool", before: expected.tool, after: name }] : []),
              ...diffJson(expected.arguments, args, "$.arguments", 10),
            ];
            writeMsg({
              jsonrpc: "2.0",
              id: msg.id,
              error: {
                code: -32002,
                message: `Strict replay mismatch at call #${strictCursor} (seq=${expected.seq}): expected '${expected.tool}', got '${name}'`,
                data: { diffs },
              },
            });
            return;
          }
          expected.consumed = true;
          strictCursor++;
          match = expected;
        } else {
          match = calls.find((c) => !c.consumed && c.tool === name && c.argsKey === argsKey);
          if (!match) {
            match = calls.find((c) => !c.consumed && c.tool === name);
          }
          if (!match) {
            writeMsg({
              jsonrpc: "2.0",
              id: msg.id,
              error: {
                code: -32001,
                message: `Fuzzy replay found no remaining recorded call for tool '${name}'`,
              },
            });
            return;
          }
          match.consumed = true;
        }

        if (match.error) {
          writeMsg({ jsonrpc: "2.0", id: msg.id, error: match.error });
        } else {
          writeMsg({ jsonrpc: "2.0", id: msg.id, result: hydrateMediaBlocks(match.result, reader) });
        }
        return;
      }

      writeMsg({
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32601, message: `Method not replayed: ${msg.method}` },
      });
    });

    rl.on("close", resolveDone);
  });
}

function hydrateMediaBlocks(result, reader) {
  if (!result || typeof result !== "object" || !Array.isArray(result.content)) return result;
  let changed = false;
  const content = result.content.map((block) => {
    if (block && block.encoding === "base64-externalized" && block.dataRef && reader.hasBlob(block.dataRef)) {
      changed = true;
      const { dataRef, bytes: _b, encoding: _e, ...meta } = block;
      return { ...meta, data: reader.readBlobBytes(dataRef).toString("base64") };
    }
    return block;
  });
  return changed ? { ...result, content } : result;
}

function matchesCall(iv, call) {
  if (iv.seq !== undefined && call.seq !== iv.seq) return false;
  if (iv.callIndex !== undefined && call.callIndex !== iv.callIndex) return false;
  if (iv.tool && call.tool !== iv.tool) return false;
  if (iv.argContains !== undefined && !call.argsKey.includes(String(iv.argContains))) return false;
  return iv.seq !== undefined || iv.callIndex !== undefined || Boolean(iv.tool) || iv.argContains !== undefined;
}

/**
 * Offline HTTP stub server that replays recorded `llm.call` responses
 * (including byte-faithful SSE streaming responses) with zero upstream API spend.
 */
export async function startReplayLlmServer(reader, options = {}) {
  const {
    port = 0,
    host = "127.0.0.1",
    mode = "fifo", // "fifo" | "strict"
    allowTampered = false,
  } = options;

  if (!["fifo", "strict"].includes(mode)) {
    throw new Error(`Invalid LLM replay mode '${mode}' (expected fifo or strict).`);
  }

  const verify = reader.verify();
  if (!verify.ok && !allowTampered) {
    throw new Error(`Cassette verification failed before replay: ${verify.errors.join("; ")}`);
  }

  const llmCalls = reader
    .readEvents()
    .filter((e) => e.kind === "llm.call")
    .map((e, idx) => ({
      idx,
      seq: e.seq,
      path: e.path,
      status: e.status ?? 200,
      stream: Boolean(e.stream),
      payload: reader.resolvePayload(e) ?? {},
    }));

  let cursor = 0;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const next = llmCalls[cursor];
      if (!next) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { message: `blackbox LLM replay exhausted after ${llmCalls.length} call(s)` } }));
        return;
      }

      if (mode === "strict") {
        let reqBody = null;
        try {
          reqBody = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        } catch {
          reqBody = Buffer.concat(chunks).toString("utf8");
        }
        const recordedBody = next.payload.request;
        if (canonicalJson(reqBody) !== canonicalJson(recordedBody)) {
          res.writeHead(409, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              error: {
                message: `Strict LLM replay mismatch at call #${cursor} (seq=${next.seq})`,
                diffs: diffJson(recordedBody, reqBody, "$", 10),
              },
            }),
          );
          return;
        }
      }

      cursor++;
      if (next.stream && typeof next.payload.response?.rawSse === "string") {
        res.writeHead(next.status, {
          "content-type": "text/event-stream; charset=utf-8",
          "cache-control": "no-cache",
        });
        res.end(next.payload.response.rawSse);
      } else {
        res.writeHead(next.status, { "content-type": "application/json" });
        res.end(JSON.stringify(next.payload.response ?? {}));
      }
    });
  });

  await new Promise((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(port, host, resolveListen);
  });

  const addr = server.address();
  return {
    url: `http://${host}:${addr.port}`,
    port: addr.port,
    server,
    getServedCount: () => cursor,
    async close() {
      await new Promise((resolveClose) => server.close(resolveClose));
    },
  };
}
