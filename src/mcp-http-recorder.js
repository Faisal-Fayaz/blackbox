import http from "node:http";
import https from "node:https";
import { join } from "node:path";

import { CassetteWriter, externalizeMediaBlocks, generateRunId } from "./cassette.js";
import { parseTraceparent } from "./otel.js";
import { redactHeaders } from "./redact.js";
import { captureWorkspaceSnapshot, diffWorkspaceSnapshots } from "./workspace.js";

/**
 * Transparent HTTP reverse proxy for Streamable HTTP / SSE MCP servers.
 *
 * Forwards JSON-RPC requests/responses (including `text/event-stream` SSE
 * responses and `Mcp-Session-Id` headers) without buffering SSE chunks while
 * recording `initialize`, `tools/list`, `tools/call`, notifications, latency,
 * and optional workspace deltas.
 */
export async function startMcpHttpRecorder(options) {
  const {
    target,
    port = 0,
    host = "127.0.0.1",
    outDir,
    runId = generateRunId("mcp-http"),
    label = null,
    workspace = null,
    snapshotMode = "auto",
    redact = true,
    redactPii = false,
    writer: sharedWriter = null,
    manageLifecycle = sharedWriter === null,
    getCorrelation = null,
    diag = (msg) => process.stderr.write(`[blackbox] ${msg}\n`),
  } = options;

  const targetUrl = new URL(target);
  const targetDir = sharedWriter ? sharedWriter.dir : (outDir ?? join(process.cwd(), ".blackbox", "runs", runId));
  const writer =
    sharedWriter ??
    new CassetteWriter(targetDir, {
      runId,
      mode: "mcp-http",
      label,
      cwd: workspace ?? process.cwd(),
      command: targetUrl.href,
      source: { transport: "streamable-http", target: targetUrl.href },
      redact,
      redactPii,
    });

  const statCache = new Map();
  let latestSnapshot = null;
  if (workspace && snapshotMode !== "none") {
    latestSnapshot = captureWorkspaceSnapshot(workspace, writer, { statCache });
    if (manageLifecycle) {
      writer.append("workspace.snapshot", {
        phase: "start",
        root: workspace,
        snapshotRef: latestSnapshot.snapshotRef,
        fileCount: latestSnapshot.fileCount,
        skipped: latestSnapshot.skipped,
      });
    }
  }

  if (manageLifecycle) {
    writer.append("session.start", {
      transport: "mcp-streamable-http",
      target: targetUrl.href,
      workspace,
      snapshotMode,
    });
  }

  let lastToolsByName = new Map();
  let lastServerInfo = null;
  let lastInstructions = null;

  const server = http.createServer((req, res) => {
    const startMs = performance.now();
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const reqBodyBuf = Buffer.concat(chunks);
      const reqPath = req.url ?? "/";
      const upstreamUrl = new URL(reqPath, targetUrl);
      const transport = upstreamUrl.protocol === "https:" ? https : http;

      const forwardHeaders = { ...req.headers, host: upstreamUrl.host };
      delete forwardHeaders["content-length"];
      delete forwardHeaders["accept-encoding"];
      if (reqBodyBuf.length > 0) forwardHeaders["content-length"] = String(reqBodyBuf.length);

      let rpcReq = null;
      try {
        if (reqBodyBuf.length > 0) rpcReq = JSON.parse(reqBodyBuf.toString("utf8"));
      } catch {
        rpcReq = null;
      }

      const httpTp = parseTraceparent(req.headers.traceparent)
        ? String(req.headers.traceparent).trim().toLowerCase()
        : null;
      const rpcReqList = Array.isArray(rpcReq) ? rpcReq : rpcReq ? [rpcReq] : [];
      const reqById = new Map();
      for (const m of rpcReqList) {
        if (m && m.id !== undefined && typeof m.method === "string") {
          const metaTp = parseTraceparent(m.params?._meta?.traceparent)
            ? String(m.params._meta.traceparent).trim().toLowerCase()
            : httpTp;
          const correlation =
            m.method === "tools/call" && typeof getCorrelation === "function"
              ? getCorrelation(m.params?.name ?? "unknown", m.params?.arguments ?? {})
              : null;
          reqById.set(m.id, { msg: m, correlation, traceparent: metaTp });
          if (m.method === "tools/call") {
            const name = m.params?.name ?? "unknown";
            const toolMeta = lastToolsByName.get(name);
            const ev = writer.append(
              "mcp.tool_call.request",
              {
                rpcId: m.id,
                tool: name,
                transport: "streamable-http",
                ...(toolMeta?.annotations ? { annotations: toolMeta.annotations } : {}),
                ...(metaTp ? { traceparent: metaTp } : {}),
                ...(correlation ?? {}),
              },
              { payload: { arguments: m.params?.arguments ?? {} } },
            );
            reqById.get(m.id).callEventSeq = ev.seq;
          }
        } else if (m && typeof m.method === "string") {
          writer.append(
            "mcp.notification",
            { direction: "client_to_server", method: m.method, transport: "streamable-http" },
            { payload: m.params ?? {} },
          );
        }
      }

      const proxyReq = transport.request(
        upstreamUrl,
        { method: req.method, headers: forwardHeaders },
        (proxyRes) => {
          const status = proxyRes.statusCode ?? 502;
          const contentType = String(proxyRes.headers["content-type"] ?? "");
          const isSse = contentType.includes("text/event-stream");
          const safeReqHeaders = redactHeaders(req.headers, {
            enabled: writer.redact,
            pii: writer.redactPii,
            stats: writer.redactionStats,
          });
          const sessionId = proxyRes.headers["mcp-session-id"] ?? req.headers["mcp-session-id"] ?? null;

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
            const rpcResponses = parseRpcResponses(rawRes, isSse);

            if (rpcResponses.length === 0 && status >= 400) {
              writer.append(
                "mcp.http_error",
                { path: reqPath, status, ...(sessionId ? { sessionId } : {}) },
                { durationMs, payload: { requestHeaders: safeReqHeaders, body: rawRes.slice(0, 4096) } },
              );
              return;
            }

            for (const msg of rpcResponses) {
              if (!msg || typeof msg !== "object") continue;
              if (msg.id !== undefined && reqById.has(msg.id)) {
                const entry = reqById.get(msg.id);
                const pending = entry.msg;
                recordRpcOutcome(msg, pending, entry, {
                  durationMs,
                  sessionId,
                  writer,
                  workspace,
                  snapshotMode,
                  statCache,
                  getLatestSnapshot: () => latestSnapshot,
                  setLatestSnapshot: (s) => { latestSnapshot = s; },
                  getToolsByName: () => lastToolsByName,
                  setToolsByName: (m) => { lastToolsByName = m; },
                  getServerInfo: () => lastServerInfo,
                  setServerInfo: (s) => { lastServerInfo = s; },
                  getInstructions: () => lastInstructions,
                  setInstructions: (s) => { lastInstructions = s; },
                });
              } else if (typeof msg.method === "string") {
                writer.append(
                  "mcp.notification",
                  { direction: "server_to_client", method: msg.method, transport: "streamable-http" },
                  { payload: msg.params ?? {} },
                );
              }
            }
          });
        },
      );

      proxyReq.on("error", (err) => {
        const durationMs = Math.round((performance.now() - startMs) * 100) / 100;
        writer.append("mcp.http_error", { path: reqPath, message: err.message }, { durationMs });
        if (!res.headersSent) res.writeHead(502, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message: err.message }, id: null }));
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
  diag(`recording Streamable HTTP MCP on ${listenUrl} -> ${targetUrl.href}`);

  return {
    dir: targetDir,
    url: listenUrl,
    port: addr.port,
    server,
    async close() {
      await new Promise((resolveClose) => server.close(resolveClose));
      if (manageLifecycle) {
        if (workspace && snapshotMode !== "none") {
          const endSnap = captureWorkspaceSnapshot(workspace, writer);
          writer.append("workspace.snapshot", {
            phase: "end",
            root: workspace,
            snapshotRef: endSnap.snapshotRef,
            fileCount: endSnap.fileCount,
            skipped: endSnap.skipped,
          });
        }
        writer.append("session.end", { exitCode: 0 });
        writer.finalize();
      }
      return writer.manifest;
    },
  };
}

function parseRpcResponses(rawRes, isSse) {
  if (!rawRes.trim()) return [];
  if (!isSse) {
    try {
      const parsed = JSON.parse(rawRes);
      return Array.isArray(parsed) ? parsed : [parsed];
    } catch {
      return [];
    }
  }
  const messages = [];
  for (const line of rawRes.split(/\r?\n/)) {
    if (!line.startsWith("data:")) continue;
    const data = line.slice(5).trim();
    if (!data || data === "[DONE]") continue;
    try {
      const parsed = JSON.parse(data);
      if (Array.isArray(parsed)) messages.push(...parsed);
      else messages.push(parsed);
    } catch {
      // ignore non-JSON SSE keepalives
    }
  }
  return messages;
}

function recordRpcOutcome(msg, pending, entry, ctx) {
  const { durationMs, sessionId, writer, workspace, snapshotMode, statCache } = ctx;
  const sessionMeta = sessionId ? { sessionId } : {};

  if (pending.method === "initialize") {
    if (msg.result) {
      ctx.setServerInfo(msg.result.serverInfo ?? null);
      ctx.setInstructions(msg.result.instructions ?? null);
      writer.setMetadata({
        server: msg.result.serverInfo ?? null,
        protocolVersion: msg.result.protocolVersion ?? null,
      });
    }
    writer.append(
      "mcp.initialize.response",
      { rpcId: msg.id, isError: Boolean(msg.error), transport: "streamable-http", ...sessionMeta },
      { durationMs, payload: msg.error ? { error: msg.error } : msg.result ?? {} },
    );
    return;
  }

  if (pending.method === "tools/list") {
    const tools = Array.isArray(msg.result?.tools) ? msg.result.tools : [];
    ctx.setToolsByName(new Map(tools.map((t) => [t.name, t])));
    const serverInfo = ctx.getServerInfo();
    const instructions = ctx.getInstructions();
    writer.append(
      "mcp.tools_list",
      {
        rpcId: msg.id,
        toolCount: tools.length,
        isError: Boolean(msg.error),
        transport: "streamable-http",
        ...sessionMeta,
        ...(serverInfo ? { server: serverInfo } : {}),
        ...(instructions !== null ? { instructions } : {}),
      },
      {
        durationMs,
        forceBlob: true,
        payload: msg.error ? { error: msg.error } : { tools },
      },
    );
    return;
  }

  if (pending.method === "tools/call") {
    const toolName = pending.params?.name ?? "unknown";
    const toolMeta = ctx.getToolsByName().get(toolName);
    const isError = Boolean(msg.error || msg.result?.isError);
    let workspaceDelta = null;
    const latest = ctx.getLatestSnapshot();
    if (workspace && snapshotMode !== "none" && latest) {
      const nextSnap = captureWorkspaceSnapshot(workspace, writer, { statCache });
      const changes = diffWorkspaceSnapshots(latest, nextSnap, null, { includeTextDiff: false });
      if (changes.length > 0 || snapshotMode === "always") {
        workspaceDelta = {
          beforeRef: latest.snapshotRef,
          afterRef: nextSnap.snapshotRef,
          changedCount: changes.length,
          changes: changes.map((c) => ({
            path: c.path,
            status: c.status,
            ...(c.sizeBefore !== undefined ? { sizeBefore: c.sizeBefore } : {}),
            ...(c.sizeAfter !== undefined ? { sizeAfter: c.sizeAfter } : {}),
          })),
        };
      }
      ctx.setLatestSnapshot(nextSnap);
    }

    writer.append(
      "mcp.tool_call",
      {
        rpcId: msg.id,
        tool: toolName,
        isError,
        hasRpcError: Boolean(msg.error),
        transport: "streamable-http",
        ...sessionMeta,
        ...(toolMeta?.annotations ? { annotations: toolMeta.annotations } : {}),
        ...(entry.traceparent ? { traceparent: entry.traceparent } : {}),
        ...(entry.correlation ?? {}),
        ...(workspaceDelta ? { workspaceDelta } : {}),
      },
      {
        durationMs,
        parentSeq: entry.callEventSeq,
        payload: {
          arguments: pending.params?.arguments ?? {},
          ...(msg.error ? { error: msg.error } : { result: externalizeMediaBlocks(msg.result ?? {}, writer) }),
        },
      },
    );
    return;
  }

  writer.append(
    "mcp.rpc",
    { rpcId: msg.id, method: pending.method, isError: Boolean(msg.error), transport: "streamable-http", ...sessionMeta },
    { durationMs, payload: { params: pending.params ?? {}, ...(msg.error ? { error: msg.error } : { result: msg.result ?? {} }) } },
  );
}
