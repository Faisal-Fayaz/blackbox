import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

import { CassetteWriter, externalizeMediaBlocks, generateRunId } from "./cassette.js";
import { parseTraceparent } from "./otel.js";
import { captureWorkspaceSnapshot, diffWorkspaceSnapshots } from "./workspace.js";
import { join } from "node:path";

/**
 * Transparent stdio JSON-RPC 2.0 flight recorder for MCP servers.
 *
 * Sits between any MCP client (stdin/stdout) and an upstream MCP server
 * subprocess. Every raw JSON-RPC frame is forwarded unmodified while the
 * cassette captures `initialize`, `tools/list`, `tools/call` (request + result
 * + latency + optional workspace delta), notifications, and stderr.
 */
export async function recordMcpStdio(options) {
  const {
    command,
    args = [],
    outDir,
    runId = generateRunId("mcp"),
    label = null,
    workspace = null,
    snapshotMode = "auto", // "auto" | "always" | "none"
    redact = true,
    redactPii = false,
    writer: sharedWriter = null,
    manageLifecycle = sharedWriter === null,
    getCorrelation = null,
    env = process.env,
    inputStream = process.stdin,
    outputStream = process.stdout,
    diag = (msg) => process.stderr.write(`[blackbox] ${msg}\n`),
  } = options;

  const targetDir = sharedWriter ? sharedWriter.dir : (outDir ?? join(process.cwd(), ".blackbox", "runs", runId));
  const writer =
    sharedWriter ??
    new CassetteWriter(targetDir, {
      runId,
      mode: "mcp",
      label,
      cwd: workspace ?? process.cwd(),
      command: [command, ...args].join(" "),
      source: { transport: "stdio", command, args },
      redact,
      redactPii,
    });

  const statCache = new Map();
  let latestSnapshot = null;
  let initialSnapshotRef = null;
  if (manageLifecycle && workspace && snapshotMode !== "none") {
    latestSnapshot = captureWorkspaceSnapshot(workspace, writer, { statCache });
    initialSnapshotRef = latestSnapshot.snapshotRef;
    writer.append("workspace.snapshot", {
      phase: "start",
      root: workspace,
      snapshotRef: latestSnapshot.snapshotRef,
      source: latestSnapshot.source,
      fileCount: latestSnapshot.fileCount,
      skipped: latestSnapshot.skipped,
    });
  } else if (workspace && snapshotMode !== "none") {
    latestSnapshot = captureWorkspaceSnapshot(workspace, writer, { statCache });
    initialSnapshotRef = latestSnapshot.snapshotRef;
  }

  if (manageLifecycle) {
    writer.append("session.start", {
      transport: "mcp-stdio",
      command,
      args,
      workspace,
      snapshotMode,
      ...(initialSnapshotRef ? { snapshotRef: initialSnapshotRef } : {}),
    });
  }

  const child = spawn(command, args, {
    stdio: ["pipe", "pipe", "pipe"],
    env,
  });

  const pendingCalls = new Map();
  let lastToolsByName = new Map();
  let lastServerInfo = null;
  let lastInstructions = null;
  let lastStderr = "";
  let closed = false;

  const clientRl = createInterface({ input: inputStream, crlfDelay: Infinity });
  const serverRl = createInterface({ input: child.stdout, crlfDelay: Infinity });

  // Forward client -> upstream server
  clientRl.on("line", (line) => {
    if (!line.trim()) return;
    if (!child.stdin.destroyed && child.stdin.writable) {
      child.stdin.write(`${line}\n`);
    }
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      writer.append("mcp.parse_error", { direction: "client_to_server", raw: line.slice(0, 1024) });
      return;
    }

    const now = performance.now();
    if (msg.id !== undefined && typeof msg.method === "string") {
      const traceparent = parseTraceparent(msg.params?._meta?.traceparent)
        ? String(msg.params._meta.traceparent).trim().toLowerCase()
        : null;
      pendingCalls.set(msg.id, {
        method: msg.method,
        params: msg.params ?? {},
        startedAtMs: now,
        startedIso: new Date().toISOString(),
        callEventSeq: null,
        traceparent,
      });

      if (msg.method === "tools/call") {
        const name = msg.params?.name ?? "unknown";
        const toolMeta = lastToolsByName.get(name);
        const correlation =
          typeof getCorrelation === "function"
            ? getCorrelation(name, msg.params?.arguments ?? {})
            : null;
        const ev = writer.append(
          "mcp.tool_call.request",
          {
            rpcId: msg.id,
            tool: name,
            ...(toolMeta?.annotations ? { annotations: toolMeta.annotations } : {}),
            ...(traceparent ? { traceparent } : {}),
            ...(correlation ?? {}),
          },
          { payload: { arguments: msg.params?.arguments ?? {} } },
        );
        const pending = pendingCalls.get(msg.id);
        pending.callEventSeq = ev.seq;
        pending.correlation = correlation;
      } else if (msg.method === "initialize") {
        writer.append(
          "mcp.initialize.request",
          { rpcId: msg.id },
          { payload: msg.params ?? {} },
        );
      }
    } else if (typeof msg.method === "string") {
      writer.append(
        "mcp.notification",
        { direction: "client_to_server", method: msg.method },
        { payload: msg.params ?? {} },
      );
    }
  });

  // Forward upstream server -> client
  serverRl.on("line", (line) => {
    if (!line.trim()) return;
    if (outputStream.writable) {
      outputStream.write(`${line}\n`);
    }

    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      writer.append("mcp.parse_error", { direction: "server_to_client", raw: line.slice(0, 1024) });
      return;
    }

    if (msg.id !== undefined && pendingCalls.has(msg.id)) {
      const pending = pendingCalls.get(msg.id);
      pendingCalls.delete(msg.id);
      const durationMs = Math.round((performance.now() - pending.startedAtMs) * 100) / 100;

      if (pending.method === "initialize") {
        if (msg.result) {
          lastServerInfo = msg.result.serverInfo ?? null;
          lastInstructions = msg.result.instructions ?? null;
          writer.setMetadata({
            server: lastServerInfo,
            protocolVersion: msg.result.protocolVersion ?? null,
          });
        }
        writer.append(
          "mcp.initialize.response",
          { rpcId: msg.id, isError: Boolean(msg.error) },
          {
            durationMs,
            payload: msg.error ? { error: msg.error } : msg.result ?? {},
          },
        );
      } else if (pending.method === "tools/list") {
        const tools = Array.isArray(msg.result?.tools) ? msg.result.tools : [];
        lastToolsByName = new Map(tools.map((t) => [t.name, t]));
        writer.append(
          "mcp.tools_list",
          {
            rpcId: msg.id,
            toolCount: tools.length,
            isError: Boolean(msg.error),
            ...(lastServerInfo ? { server: lastServerInfo } : {}),
            ...(lastInstructions !== null ? { instructions: lastInstructions } : {}),
          },
          {
            durationMs,
            forceBlob: true,
            payload: msg.error ? { error: msg.error } : { tools },
          },
        );
      } else if (pending.method === "tools/call") {
        const toolName = pending.params?.name ?? "unknown";
        const toolMeta = lastToolsByName.get(toolName);
        const isError = Boolean(msg.error || msg.result?.isError);

        let workspaceDelta = null;
        if (workspace && snapshotMode !== "none" && latestSnapshot) {
          const nextSnap = captureWorkspaceSnapshot(workspace, writer, { statCache });
          const changes = diffWorkspaceSnapshots(latestSnapshot, nextSnap, null, {
            includeTextDiff: false,
          });
          if (changes.length > 0 || snapshotMode === "always") {
            const overlapping = [...pendingCalls.values()].some((p) => p.method === "tools/call");
            workspaceDelta = {
              beforeRef: latestSnapshot.snapshotRef,
              afterRef: nextSnap.snapshotRef,
              changedCount: changes.length,
              ...(overlapping ? { concurrent: true } : {}),
              changes: changes.map((c) => ({
                path: c.path,
                status: c.status,
                ...(c.sizeBefore !== undefined ? { sizeBefore: c.sizeBefore } : {}),
                ...(c.sizeAfter !== undefined ? { sizeAfter: c.sizeAfter } : {}),
              })),
            };
          }
          latestSnapshot = nextSnap;
        }

        writer.append(
          "mcp.tool_call",
          {
            rpcId: msg.id,
            tool: toolName,
            isError,
            hasRpcError: Boolean(msg.error),
            ...(toolMeta?.annotations ? { annotations: toolMeta.annotations } : {}),
            ...(pending.traceparent ? { traceparent: pending.traceparent } : {}),
            ...(pending.correlation ?? {}),
            ...(workspaceDelta ? { workspaceDelta } : {}),
          },
          {
            durationMs,
            parentSeq: pending.callEventSeq ?? undefined,
            payload: {
              arguments: pending.params?.arguments ?? {},
              ...(msg.error ? { error: msg.error } : { result: externalizeMediaBlocks(msg.result ?? {}, writer) }),
            },
          },
        );
      } else {
        writer.append(
          "mcp.rpc",
          {
            rpcId: msg.id,
            method: pending.method,
            isError: Boolean(msg.error),
          },
          {
            durationMs,
            payload: {
              params: pending.params,
              ...(msg.error ? { error: msg.error } : { result: msg.result ?? {} }),
            },
          },
        );
      }
    } else if (typeof msg.method === "string") {
      writer.append(
        "mcp.notification",
        { direction: "server_to_client", method: msg.method },
        { payload: msg.params ?? {} },
      );
    } else if (msg.id !== undefined) {
      writer.append(
        "mcp.orphan_response",
        { rpcId: msg.id, isError: Boolean(msg.error) },
        { payload: msg.error ? { error: msg.error } : msg.result ?? {} },
      );
    }
  });

  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => {
    process.stderr.write(chunk);
    lastStderr += chunk;
    if (lastStderr.length > 65536) {
      writer.append("mcp.stderr", { bytes: lastStderr.length }, { payload: { text: lastStderr } });
      lastStderr = "";
    }
  });

  let exitCode = 0;
  let exitSignal = null;

  await new Promise((resolveDone) => {
    const finish = (code, signal) => {
      if (closed) return;
      closed = true;
      exitCode = code ?? (signal ? 1 : 0);
      exitSignal = signal ?? null;
      clientRl.close();
      serverRl.close();
      resolveDone();
    };

    clientRl.on("close", () => {
      if (!child.stdin.destroyed) {
        child.stdin.end();
      }
    });

    child.on("error", (err) => {
      writer.append("mcp.process_error", { message: err.message });
      diag(`upstream process error: ${err.message}`);
      finish(1, null);
    });

    child.on("close", (code, signal) => {
      finish(code, signal);
    });
  });

  if (lastStderr.length > 0) {
    writer.append("mcp.stderr", { bytes: lastStderr.length }, { payload: { text: lastStderr } });
  }

  let finalSnapshotRef = null;
  if (manageLifecycle) {
    if (workspace && snapshotMode !== "none") {
      const endSnap = captureWorkspaceSnapshot(workspace, writer, { statCache });
      finalSnapshotRef = endSnap.snapshotRef;
      writer.append("workspace.snapshot", {
        phase: "end",
        root: workspace,
        snapshotRef: endSnap.snapshotRef,
        fileCount: endSnap.fileCount,
        skipped: endSnap.skipped,
      });
    }

    writer.append("session.end", {
      exitCode,
      signal: exitSignal,
      ...(finalSnapshotRef ? { snapshotRef: finalSnapshotRef } : {}),
    });
    writer.finalize();
  }

  return { dir: targetDir, exitCode, signal: exitSignal, manifest: writer.manifest };
}
