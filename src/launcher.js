import { spawn } from "node:child_process";
import { join, resolve } from "node:path";

import { CassetteWriter, generateRunId } from "./cassette.js";
import { startLlmRecorder } from "./llm-recorder.js";
import { captureWorkspaceSnapshot } from "./workspace.js";

/**
 * One-command launcher (`blackbox run`): starts a local LLM proxy (and
 * optional workspace snapshots), injects proxy base URLs into the child agent
 * command's environment, records the session onto one hash-chained cassette,
 * and tears down cleanly when the child exits.
 */
export async function runWithRecording(options) {
  const {
    command,
    args = [],
    llmTarget = null,
    openaiTarget = null,
    anthropicTarget = null,
    outDir,
    runId = generateRunId("run"),
    label = null,
    workspace = process.cwd(),
    snapshotMode = "auto",
    redact = true,
    redactPii = false,
    env = process.env,
    diag = (msg) => process.stderr.write(`[blackbox] ${msg}\n`),
  } = options;

  const targetDir = outDir ? resolve(outDir) : join(process.cwd(), ".blackbox", "runs", runId);
  const resolvedWorkspace = workspace ? resolve(workspace) : null;

  const writer = new CassetteWriter(targetDir, {
    runId,
    mode: "run",
    label,
    cwd: resolvedWorkspace ?? process.cwd(),
    command: [command, ...args].join(" "),
    source: {
      transport: "run-launcher",
      command,
      args,
      ...(llmTarget ? { llmTarget } : {}),
      ...(openaiTarget ? { openaiTarget } : {}),
      ...(anthropicTarget ? { anthropicTarget } : {}),
    },
    redact,
    redactPii,
  });

  if (resolvedWorkspace && snapshotMode !== "none") {
    const startSnap = captureWorkspaceSnapshot(resolvedWorkspace, writer);
    writer.append("workspace.snapshot", {
      phase: "start",
      root: resolvedWorkspace,
      snapshotRef: startSnap.snapshotRef,
      fileCount: startSnap.fileCount,
      skipped: startSnap.skipped,
    });
  }

  const proxies = [];
  const childEnv = {
    ...env,
    BLACKBOX_CASSETTE_DIR: targetDir,
  };

  try {
    const oaTarget = openaiTarget ?? llmTarget;
    const anTarget = anthropicTarget ?? llmTarget;

    if (oaTarget && anTarget && oaTarget === anTarget) {
      const proxy = await startLlmRecorder({
        target: oaTarget,
        writer,
        manageLifecycle: false,
        redact,
        redactPii,
        diag,
      });
      proxies.push(proxy);
      childEnv.OPENAI_BASE_URL = `${proxy.url}/v1`;
      childEnv.OPENAI_API_BASE = `${proxy.url}/v1`;
      childEnv.ANTHROPIC_BASE_URL = proxy.url;
      childEnv.BLACKBOX_LLM_PROXY_URL = proxy.url;
    } else {
      if (oaTarget) {
        const oaProxy = await startLlmRecorder({
          target: oaTarget,
          writer,
          manageLifecycle: false,
          redact,
          diag,
        });
        proxies.push(oaProxy);
        childEnv.OPENAI_BASE_URL = `${oaProxy.url}/v1`;
        childEnv.OPENAI_API_BASE = `${oaProxy.url}/v1`;
        childEnv.BLACKBOX_LLM_PROXY_URL = oaProxy.url;
      }
      if (anTarget) {
        const anProxy = await startLlmRecorder({
          target: anTarget,
          writer,
          manageLifecycle: false,
          redact,
          diag,
        });
        proxies.push(anProxy);
        childEnv.ANTHROPIC_BASE_URL = anProxy.url;
        if (!childEnv.BLACKBOX_LLM_PROXY_URL) {
          childEnv.BLACKBOX_LLM_PROXY_URL = anProxy.url;
        }
      }
    }

    writer.append("session.start", {
      transport: "run-launcher",
      command,
      args,
      workspace: resolvedWorkspace,
      proxies: proxies.map((p) => p.url),
    });

    const { exitCode, signal } = await new Promise((resolveDone) => {
      const child = spawn(command, args, {
        stdio: "inherit",
        cwd: resolvedWorkspace ?? process.cwd(),
        env: childEnv,
      });
      child.on("error", (err) => {
        writer.append("process.error", { message: err.message });
        resolveDone({ exitCode: 1, signal: null });
      });
      child.on("close", (code, sig) => {
        resolveDone({ exitCode: code ?? (sig ? 1 : 0), signal: sig ?? null });
      });
    });

    for (const p of proxies) {
      await p.close();
    }

    if (resolvedWorkspace && snapshotMode !== "none") {
      const endSnap = captureWorkspaceSnapshot(resolvedWorkspace, writer);
      writer.append("workspace.snapshot", {
        phase: "end",
        root: resolvedWorkspace,
        snapshotRef: endSnap.snapshotRef,
        fileCount: endSnap.fileCount,
        skipped: endSnap.skipped,
      });
    }

    writer.append("session.end", { exitCode, signal });
    writer.finalize();
    return { dir: targetDir, exitCode, signal, manifest: writer.manifest };
  } catch (err) {
    for (const p of proxies) {
      await p.close();
    }
    writer.append("session.end", { exitCode: 1, error: err.message });
    writer.finalize();
    throw err;
  }
}
