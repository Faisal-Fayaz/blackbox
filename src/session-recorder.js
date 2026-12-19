import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import { canonicalJson } from "./canonical.js";
import { CassetteWriter, generateRunId } from "./cassette.js";
import { startLlmRecorder } from "./llm-recorder.js";
import { recordMcpStdio } from "./mcp-recorder.js";
import { captureWorkspaceSnapshot } from "./workspace.js";

/**
 * Combined flight recorder that correlates LLM HTTP/SSE turns and MCP stdio
 * tool calls onto a single hash-chained cassette.
 *
 * Each `mcp.tool_call` is stamped with `causedByLlmSeq` (the most recent
 * recorded `llm.call` sequence number) and, when tool name and canonical
 * arguments match an LLM-emitted tool call, `causedByToolCallId`.
 */
export async function recordCombinedSession(options) {
  const {
    llmTarget,
    llmPort = 0,
    llmHost = "127.0.0.1",
    llmUrlFile = null,
    command,
    args = [],
    outDir,
    runId = generateRunId("session"),
    label = null,
    workspace = null,
    snapshotMode = "auto",
    redact = true,
    redactPii = false,
    env = process.env,
    inputStream = process.stdin,
    outputStream = process.stdout,
    diag = (msg) => process.stderr.write(`[blackbox] ${msg}\n`),
    onReady = null,
  } = options;

  const targetDir = outDir ? resolve(outDir) : join(process.cwd(), ".blackbox", "runs", runId);
  const targetUrl = new URL(llmTarget);
  const writer = new CassetteWriter(targetDir, {
    runId,
    mode: "combined",
    label,
    cwd: workspace ?? process.cwd(),
    command: [command, ...args].join(" "),
    source: {
      transport: "combined-llm-mcp",
      llmTarget: targetUrl.origin,
      mcpCommand: command,
      mcpArgs: args,
    },
    redact,
    redactPii,
  });

  let startSnapshotRef = null;
  if (workspace && snapshotMode !== "none") {
    const startSnap = captureWorkspaceSnapshot(workspace, writer);
    startSnapshotRef = startSnap.snapshotRef;
    writer.append("workspace.snapshot", {
      phase: "start",
      root: workspace,
      snapshotRef: startSnap.snapshotRef,
      fileCount: startSnap.fileCount,
      skipped: startSnap.skipped,
    });
  }

  let lastLlmTurn = null;

  const llmProxy = await startLlmRecorder({
    target: llmTarget,
    port: llmPort,
    host: llmHost,
    writer,
    manageLifecycle: false,
    redact,
    redactPii,
    diag,
    onLlmCall(ev, toolCalls) {
      lastLlmTurn = {
        seq: ev.seq,
        toolCalls: (toolCalls ?? []).map((tc) => ({
          id: tc.id ?? null,
          name: tc.name ?? null,
          argsKey: canonicalJson(tc.arguments ?? {}),
          used: false,
        })),
      };
    },
  });

  if (llmUrlFile) {
    const full = resolve(llmUrlFile);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, `${llmProxy.url}\n`, "utf8");
  }

  writer.append("session.start", {
    transport: "combined-llm-mcp",
    llmProxyUrl: llmProxy.url,
    llmTarget: targetUrl.origin,
    command,
    args,
    workspace,
    snapshotMode,
    ...(startSnapshotRef ? { snapshotRef: startSnapshotRef } : {}),
  });

  if (typeof onReady === "function") {
    onReady({ llmUrl: llmProxy.url, dir: targetDir });
  }

  let mcpRes;
  try {
    mcpRes = await recordMcpStdio({
      command,
      args,
      workspace,
      snapshotMode,
      writer,
      manageLifecycle: false,
      redact,
      env,
      inputStream,
      outputStream,
      diag,
      getCorrelation(toolName, toolArgs) {
        if (!lastLlmTurn) return null;
        const argsKey = canonicalJson(toolArgs ?? {});
        const exact = lastLlmTurn.toolCalls.find(
          (tc) => !tc.used && tc.name === toolName && tc.argsKey === argsKey,
        );
        if (exact) {
          exact.used = true;
          return {
            causedByLlmSeq: lastLlmTurn.seq,
            ...(exact.id ? { causedByToolCallId: exact.id } : {}),
            correlationMatch: "exact_tool_call",
          };
        }
        return {
          causedByLlmSeq: lastLlmTurn.seq,
          correlationMatch: "latest_turn",
        };
      },
    });
  } finally {
    await llmProxy.close();
  }

  let endSnapshotRef = null;
  if (workspace && snapshotMode !== "none") {
    const endSnap = captureWorkspaceSnapshot(workspace, writer);
    endSnapshotRef = endSnap.snapshotRef;
    writer.append("workspace.snapshot", {
      phase: "end",
      root: workspace,
      snapshotRef: endSnap.snapshotRef,
      fileCount: endSnap.fileCount,
      skipped: endSnap.skipped,
    });
  }

  writer.append("session.end", {
    exitCode: mcpRes?.exitCode ?? 0,
    signal: mcpRes?.signal ?? null,
    ...(endSnapshotRef ? { snapshotRef: endSnapshotRef } : {}),
  });
  writer.finalize();

  return {
    dir: targetDir,
    llmUrl: llmProxy.url,
    exitCode: mcpRes?.exitCode ?? 0,
    signal: mcpRes?.signal ?? null,
    manifest: writer.manifest,
  };
}
