import http from "node:http";
import https from "node:https";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";

import { canonicalJson } from "./canonical.js";
import { CassetteReader, CassetteWriter, generateRunId } from "./cassette.js";
import { loadRecipe } from "./replay-engine.js";
import { captureWorkspaceSnapshot, diffWorkspaceSnapshots, findSnapshotRefForSeq, restoreWorkspaceSnapshot } from "./workspace.js";

/**
 * Fork-and-resume counterfactual replay.
 *
 * 1. Verifies the parent cassette.
 * 2. Copies every prefix event (`seq < atSeq`) and its referenced blobs into a
 *    new self-contained child cassette marked with `parentRunId`, `parentRootHash`,
 *    and `forkSeq`.
 * 3. Restores the parent's workspace snapshot from right before `atSeq` into an
 *    isolated sandbox directory (when snapshots exist).
 * 4. Serves prefix MCP/LLM calls verbatim from the parent, applies any
 *    intervention at `atSeq`, then hands off live to the supplied MCP server
 *    and/or LLM target for subsequent calls.
 */
export async function forkReplaySession(options) {
  const {
    parentDir,
    atSeq,
    outDir,
    runId = generateRunId("fork"),
    label = null,
    intervene = null,
    command = null,
    args = [],
    llmTarget = null,
    sandboxDir = null,
    redact = true,
    env = process.env,
    inputStream = process.stdin,
    outputStream = process.stdout,
    allowTampered = false,
    diag = (msg) => process.stderr.write(`[blackbox] ${msg}\n`),
  } = options;

  const reader = new CassetteReader(parentDir);
  const verify = reader.verify();
  if (!verify.ok && !allowTampered) {
    throw new Error(`Parent cassette verification failed before fork: ${verify.errors.join("; ")}`);
  }

  const forkSeq = Number(atSeq);
  if (!Number.isInteger(forkSeq) || forkSeq < 0) {
    throw new Error(`Invalid --at sequence number: ${atSeq}`);
  }

  const parentEvents = reader.readEvents();
  const recipe = intervene ? loadRecipe(intervene) : { name: "fork-live", interventions: [], baseDir: process.cwd() };
  const targetDir = outDir ? resolve(outDir) : join(process.cwd(), ".blackbox", "runs", runId);

  const writer = new CassetteWriter(targetDir, {
    runId,
    mode: "fork",
    label: label ?? `Fork of ${reader.manifest.runId} @ #${forkSeq}`,
    cwd: reader.manifest.cwd,
    command: command ? [command, ...args].join(" ") : reader.manifest.command,
    source: {
      transport: "fork-replay",
      parentDir: reader.dir,
      parentRunId: reader.manifest.runId,
      forkSeq,
    },
    metadata: {
      parentRunId: reader.manifest.runId,
      parentRootHash: verify.rootHash,
      parentDir: reader.dir,
      forkSeq,
      recipe: recipe.name,
      ...(reader.manifest.metadata?.server ? { server: reader.manifest.metadata.server } : {}),
    },
    redact,
  });

  // Restore workspace snapshot right before `forkSeq` into an isolated sandbox.
  let activeSandbox = null;
  let hasSnapshot = false;
  try {
    findSnapshotRefForSeq(reader, forkSeq, { before: true });
    hasSnapshot = true;
  } catch {
    hasSnapshot = false;
  }

  if (hasSnapshot) {
    activeSandbox = sandboxDir
      ? resolve(sandboxDir)
      : mkdtempSync(join(tmpdir(), `blackbox-fork-${runId}-`));
    restoreWorkspaceSnapshot(reader, {
      seq: forkSeq,
      before: true,
      outDir: activeSandbox,
      force: true,
      allowTampered,
    });
  }

  // Copy prefix events (< forkSeq) verbatim so the child cassette is self-contained.
  let replayedEvents = 0;
  for (const ev of parentEvents) {
    if (ev.seq >= forkSeq) break;
    copyBlobsIntoWriter(ev, reader, writer);
    const { seq: _s, prevHash: _p, hash: _h, payloadRef, payload, ...rest } = ev;
    const opts = { ts: ev.ts, durationMs: ev.durationMs, parentSeq: ev.parentSeq };
    if (payload !== undefined) {
      writer.append(ev.kind, { ...rest, replayedFromParent: true }, { ...opts, payload });
    } else if (payloadRef) {
      writer.append(ev.kind, { ...rest, payloadRef, replayedFromParent: true }, opts);
    } else {
      writer.append(ev.kind, { ...rest, replayedFromParent: true }, opts);
    }
    replayedEvents++;
  }

  writer.append("fork.point", {
    parentRunId: reader.manifest.runId,
    parentSeq: forkSeq,
    recipe: recipe.name,
    ...(activeSandbox ? { sandboxDir: activeSandbox } : {}),
  });

  // Prepare live snapshot baseline from sandbox (if restored).
  const statCache = new Map();
  let latestSnapshot = activeSandbox ? captureWorkspaceSnapshot(activeSandbox, writer, { statCache }) : null;

  // Prepare prefix replay maps for MCP and LLM.
  const initEv = parentEvents.find((e) => e.kind === "mcp.initialize.response" && !e.isError);
  const initPayload = initEv
    ? reader.resolvePayload(initEv)
    : { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "blackbox-fork", version: "0.1.0" } };

  let toolsPayload = { tools: [] };
  const lastList = [...parentEvents].reverse().find((e) => e.kind === "mcp.tools_list" && !e.isError);
  if (lastList) {
    toolsPayload = { tools: reader.resolvePayload(lastList)?.tools ?? [] };
  }

  for (const iv of recipe.interventions) {
    if (iv.type === "inject_tool_drift") {
      const snap = iv.snapshot
        ? iv.snapshot
        : JSON.parse(readFileSync(resolve(recipe.baseDir, iv.snapshotPath), "utf8"));
      toolsPayload = { tools: snap.tools ?? [] };
    }
  }

  // Optional hybrid LLM proxy for fork-and-resume LLM handoff.
  let llmProxy = null;
  if (llmTarget) {
    llmProxy = await startHybridLlmProxy({
      reader,
      parentEvents,
      forkSeq,
      recipe,
      writer,
      target: llmTarget,
      diag,
    });
  }

  // Hybrid MCP stdio execution: serve prefix calls (< forkSeq) verbatim, apply
  // intervention at forkSeq, then forward live to `command` if supplied.
  const prefixCalls = parentEvents
    .filter((e) => e.kind === "mcp.tool_call" && e.seq < forkSeq)
    .map((e) => {
      const p = reader.resolvePayload(e) ?? {};
      return { seq: e.seq, tool: e.tool, argsKey: canonicalJson(p.arguments ?? {}), result: p.result, error: p.error, used: false };
    });

  const atSeqEvent = parentEvents.find((e) => e.seq === forkSeq && e.kind === "mcp.tool_call") ?? null;
  let atSeqIntervention = null;
  if (atSeqEvent) {
    for (const iv of recipe.interventions) {
      if (iv.type === "replace_tool_result" || iv.type === "stub_fault") {
        const matches =
          (iv.seq !== undefined && iv.seq === forkSeq) ||
          (iv.tool && iv.tool === atSeqEvent.tool);
        if (matches) {
          atSeqIntervention = iv;
          break;
        }
      }
    }
  }
  let atSeqConsumed = false;

  let liveChild = null;
  let liveRl = null;
  const livePending = new Map();
  let liveEvents = 0;

  const ensureLiveChild = () => {
    if (liveChild || !command) return liveChild;
    const childEnv = {
      ...env,
      ...(activeSandbox ? { BLACKBOX_SANDBOX_DIR: activeSandbox } : {}),
      ...(llmProxy ? { OPENAI_BASE_URL: `${llmProxy.url}/v1`, ANTHROPIC_BASE_URL: llmProxy.url } : {}),
    };
    liveChild = spawn(command, args, {
      stdio: ["pipe", "pipe", "pipe"],
      cwd: activeSandbox ?? process.cwd(),
      env: childEnv,
    });
    liveChild.stderr.on("data", (chunk) => process.stderr.write(chunk));
    liveRl = createInterface({ input: liveChild.stdout, crlfDelay: Infinity });
    liveRl.on("line", (line) => {
      if (!line.trim()) return;
      if (outputStream.writable) outputStream.write(`${line}\n`);
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        return;
      }
      if (msg.id !== undefined && livePending.has(msg.id)) {
        const pending = livePending.get(msg.id);
        livePending.delete(msg.id);
        const durationMs = Math.round((performance.now() - pending.startedAtMs) * 100) / 100;
        if (pending.internal) {
          pending.resolve?.(msg);
          return;
        }
        if (pending.method === "tools/call") {
          let workspaceDelta = null;
          if (activeSandbox && latestSnapshot) {
            const nextSnap = captureWorkspaceSnapshot(activeSandbox, writer, { statCache });
            const changes = diffWorkspaceSnapshots(latestSnapshot, nextSnap, null, { includeTextDiff: false });
            if (changes.length > 0) {
              workspaceDelta = {
                beforeRef: latestSnapshot.snapshotRef,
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
            latestSnapshot = nextSnap;
          }
          writer.append(
            "mcp.tool_call",
            {
              rpcId: msg.id,
              tool: pending.params?.name ?? "unknown",
              isError: Boolean(msg.error || msg.result?.isError),
              liveAfterFork: true,
              ...(workspaceDelta ? { workspaceDelta } : {}),
            },
            {
              durationMs,
              payload: {
                arguments: pending.params?.arguments ?? {},
                ...(msg.error ? { error: msg.error } : { result: msg.result ?? {} }),
              },
            },
          );
          liveEvents++;
        } else if (pending.method === "tools/list") {
          writer.append(
            "mcp.tools_list",
            { rpcId: msg.id, toolCount: msg.result?.tools?.length ?? 0, liveAfterFork: true },
            { durationMs, forceBlob: true, payload: { tools: msg.result?.tools ?? [] } },
          );
          liveEvents++;
        }
      }
    });
    return liveChild;
  };

  const forwardLive = (msg) => {
    const child = ensureLiveChild();
    if (!child) {
      writeMsg({
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32001, message: "Fork reached live phase without a live MCP command" },
      });
      return;
    }
    livePending.set(msg.id, { method: msg.method, params: msg.params ?? {}, startedAtMs: performance.now() });
    child.stdin.write(`${JSON.stringify(msg)}\n`);
  };

  const writeMsg = (msg) => {
    if (outputStream.writable) outputStream.write(`${JSON.stringify(msg)}\n`);
  };

  const rl = createInterface({ input: inputStream, crlfDelay: Infinity });
  let exitCode = 0;

  // If MCP client input stream is provided (interactive/piped fork), run hybrid loop.
  await new Promise((resolveDone) => {
    rl.on("line", (line) => {
      if (!line.trim()) return;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        return;
      }
      if (msg.id === undefined) {
        if (liveChild && !liveChild.stdin.destroyed) liveChild.stdin.write(`${line}\n`);
        return;
      }

      if (msg.method === "initialize") {
        writeMsg({ jsonrpc: "2.0", id: msg.id, result: initPayload });
        return;
      }

      if (msg.method === "tools/list") {
        writeMsg({ jsonrpc: "2.0", id: msg.id, result: toolsPayload });
        return;
      }

      if (msg.method === "tools/call") {
        const name = msg.params?.name ?? "";
        const callArgs = msg.params?.arguments ?? {};
        const argsKey = canonicalJson(callArgs);

        // 1. Check frozen prefix calls before forkSeq.
        const prefixMatch = prefixCalls.find((c) => !c.used && c.tool === name && c.argsKey === argsKey);
        if (prefixMatch) {
          prefixMatch.used = true;
          if (prefixMatch.error) writeMsg({ jsonrpc: "2.0", id: msg.id, error: prefixMatch.error });
          else writeMsg({ jsonrpc: "2.0", id: msg.id, result: prefixMatch.result ?? { content: [] } });
          return;
        }

        // 2. Apply intervention at forkSeq if configured.
        if (!atSeqConsumed && atSeqIntervention && atSeqEvent && name === atSeqEvent.tool) {
          atSeqConsumed = true;
          if (atSeqIntervention.type === "stub_fault") {
            const errObj = { code: atSeqIntervention.code ?? -32000, message: atSeqIntervention.message ?? "Injected fork fault" };
            writer.append(
              "mcp.tool_call",
              { rpcId: msg.id, tool: name, isError: true, intervenedAtFork: true },
              { payload: { arguments: callArgs, error: errObj } },
            );
            liveEvents++;
            writeMsg({ jsonrpc: "2.0", id: msg.id, error: errObj });
            return;
          }
          const resultObj =
            atSeqIntervention.result !== undefined
              ? atSeqIntervention.result
              : { content: [{ type: "text", text: String(atSeqIntervention.text ?? "") }], isError: Boolean(atSeqIntervention.isError) };
          writer.append(
            "mcp.tool_call",
            { rpcId: msg.id, tool: name, isError: Boolean(resultObj.isError), intervenedAtFork: true },
            { payload: { arguments: callArgs, result: resultObj } },
          );
          liveEvents++;
          writeMsg({ jsonrpc: "2.0", id: msg.id, result: resultObj });
          return;
        }

        // 3. Hand off live after forkSeq.
        forwardLive(msg);
        return;
      }

      forwardLive(msg);
    });

    rl.on("close", async () => {
      if (liveChild) {
        if (!liveChild.stdin.destroyed) liveChild.stdin.end();
        exitCode = await new Promise((resolveExit) => {
          liveChild.on("close", (code) => resolveExit(code ?? 0));
          liveChild.on("error", () => resolveExit(1));
        });
        liveRl?.close();
      }
      resolveDone();
    });
  });

  if (llmProxy) {
    await llmProxy.close();
  }

  if (activeSandbox) {
    const endSnap = captureWorkspaceSnapshot(activeSandbox, writer, { statCache });
    writer.append("workspace.snapshot", {
      phase: "end",
      root: activeSandbox,
      snapshotRef: endSnap.snapshotRef,
      fileCount: endSnap.fileCount,
      skipped: endSnap.skipped,
    });
  }

  writer.append("session.end", { exitCode, replayedEvents, liveEvents });
  writer.finalize();

  return {
    dir: targetDir,
    sandboxDir: activeSandbox,
    llmUrl: llmProxy?.url ?? null,
    parentRunId: reader.manifest.runId,
    forkSeq,
    replayedEvents,
    liveEvents,
    exitCode,
    manifest: writer.manifest,
  };
}

async function startHybridLlmProxy({ reader, parentEvents, forkSeq, recipe, writer, target, diag }) {
  const targetUrl = new URL(target);
  const prefixLlm = parentEvents
    .filter((e) => e.kind === "llm.call" && e.seq < forkSeq)
    .map((e) => ({ seq: e.seq, status: e.status ?? 200, stream: Boolean(e.stream), payload: reader.resolvePayload(e) ?? {} }));
  const swapAtFork = recipe.interventions.find((iv) => iv.type === "swap_llm_response") ?? null;
  let llmCursor = 0;
  let swapUsed = false;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      if (llmCursor < prefixLlm.length) {
        const next = prefixLlm[llmCursor++];
        if (next.stream && typeof next.payload.response?.rawSse === "string") {
          res.writeHead(next.status, { "content-type": "text/event-stream; charset=utf-8" });
          res.end(next.payload.response.rawSse);
        } else {
          res.writeHead(next.status, { "content-type": "application/json" });
          res.end(JSON.stringify(next.payload.response ?? {}));
        }
        return;
      }

      if (swapAtFork && !swapUsed) {
        swapUsed = true;
        const body = swapAtFork.response ?? {
          id: "fork-swap",
          choices: [{ index: 0, message: { role: "assistant", content: swapAtFork.text ?? "" } }],
        };
        writer.append("llm.call", { provider: "fork-swap", status: 200, intervenedAtFork: true }, { forceBlob: true, payload: { response: body } });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(body));
        return;
      }

      // Live handoff to upstream LLM endpoint
      const reqBodyBuf = Buffer.concat(chunks);
      const upstreamUrl = new URL(req.url ?? "/", targetUrl);
      const transport = upstreamUrl.protocol === "https:" ? https : http;
      const forwardHeaders = { ...req.headers, host: upstreamUrl.host };
      delete forwardHeaders["content-length"];
      delete forwardHeaders["accept-encoding"];
      if (reqBodyBuf.length > 0) forwardHeaders["content-length"] = String(reqBodyBuf.length);

      const proxyReq = transport.request(upstreamUrl, { method: req.method, headers: forwardHeaders }, (proxyRes) => {
        res.writeHead(proxyRes.statusCode ?? 502, proxyRes.headers);
        const resChunks = [];
        proxyRes.on("data", (c) => { res.write(c); resChunks.push(c); });
        proxyRes.on("end", () => {
          res.end();
          const raw = Buffer.concat(resChunks).toString("utf8");
          let parsed = { raw };
          try { parsed = JSON.parse(raw); } catch { /* keep raw */ }
          writer.append(
            "llm.call",
            { provider: "live-after-fork", path: req.url, status: proxyRes.statusCode ?? 502, liveAfterFork: true },
            { forceBlob: true, payload: { response: parsed } },
          );
        });
      });
      proxyReq.on("error", (err) => {
        if (!res.headersSent) res.writeHead(502, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { message: err.message } }));
      });
      if (reqBodyBuf.length > 0) proxyReq.write(reqBodyBuf);
      proxyReq.end();
    });
  });

  await new Promise((r, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", r);
  });
  const url = `http://127.0.0.1:${server.address().port}`;
  diag(`hybrid LLM proxy on ${url} -> ${targetUrl.origin}`);
  return { url, close: () => new Promise((r) => server.close(r)) };
}

function copyBlobsIntoWriter(value, reader, writer) {
  if (typeof value === "string" && /^sha256:[0-9a-f]{64}$/.test(value)) {
    if (reader.hasBlob(value)) {
      const buf = reader.readBlobBytes(value);
      writer.putBytes(buf);
      // Recursively copy nested refs (e.g., workspace snapshot -> file blobs).
      try {
        const parsed = JSON.parse(buf.toString("utf8"));
        copyBlobsIntoWriter(parsed, reader, writer);
      } catch {
        // non-JSON file blob
      }
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) copyBlobsIntoWriter(item, reader, writer);
    return;
  }
  if (value && typeof value === "object") {
    for (const v of Object.values(value)) copyBlobsIntoWriter(v, reader, writer);
  }
}

/**
 * Build a trajectory branch graph connecting parent cassettes to forked child
 * cassettes via `manifest.metadata.parentRunId` and `forkSeq`.
 */
export function buildBranchTree(runs) {
  const byId = new Map();
  const childrenByParent = new Map();

  for (const r of runs) {
    const id = r.manifest.runId;
    byId.set(id, r);
    const parentId = r.manifest.metadata?.parentRunId ?? null;
    if (parentId) {
      if (!childrenByParent.has(parentId)) childrenByParent.set(parentId, []);
      childrenByParent.get(parentId).push(r);
    }
  }

  for (const list of childrenByParent.values()) {
    list.sort((a, b) => (a.manifest.metadata?.forkSeq ?? 0) - (b.manifest.metadata?.forkSeq ?? 0));
  }

  const roots = runs.filter((r) => {
    const parentId = r.manifest.metadata?.parentRunId ?? null;
    return !parentId || !byId.has(parentId);
  });

  function toNode(run) {
    const id = run.manifest.runId;
    return {
      runId: id,
      dir: run.dir,
      mode: run.manifest.mode,
      eventCount: run.manifest.eventCount,
      forkSeq: run.manifest.metadata?.forkSeq ?? null,
      recipe: run.manifest.metadata?.recipe ?? null,
      rootHash: String(run.manifest.rootHash ?? "").slice(0, 12),
      children: (childrenByParent.get(id) ?? []).map(toNode),
    };
  }

  return roots.map(toNode);
}

export function formatBranchTreeText(nodes, indent = "") {
  const lines = [];
  for (let i = 0; i < nodes.length; i++) {
    const n = nodes[i];
    const isLast = i === nodes.length - 1;
    const prefix = indent ? `${indent}${isLast ? "└─ " : "├─ "}` : "";
    const forkTag = n.forkSeq !== null ? ` (fork @ #${n.forkSeq}${n.recipe ? `, ${n.recipe}` : ""})` : "";
    lines.push(`${prefix}${n.runId} [${n.mode}] ${n.eventCount} events · ${n.rootHash}${forkTag}`);
    const nextIndent = indent ? `${indent}${isLast ? "   " : "│  "}` : "  ";
    if (n.children.length > 0) {
      lines.push(formatBranchTreeText(n.children, nextIndent));
    }
  }
  return lines.join("\n");
}
