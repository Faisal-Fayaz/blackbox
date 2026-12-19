import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { CassetteWriter, generateRunId } from "./cassette.js";

/**
 * Import an existing toolwall JSONL decision log (one or more rotated files)
 * into a hash-chained blackbox cassette so existing history can be inspected,
 * diffed, replayed against candidate policies, and rendered on a timeline.
 */
export function importToolwallLog(options) {
  const {
    logPath,
    outDir,
    runId = generateRunId("toolwall"),
    label = null,
    redact = true,
    redactPii = false,
  } = options;

  const resolvedLog = resolve(logPath);
  const raw = readFileSync(resolvedLog, "utf8");
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const targetDir = outDir ?? join(process.cwd(), ".blackbox", "runs", runId);

  const writer = new CassetteWriter(targetDir, {
    runId,
    mode: "toolwall-import",
    label: label ?? `Imported from ${resolvedLog}`,
    source: { format: "toolwall-decision-log", path: resolvedLog },
    redact,
    redactPii,
  });

  writer.append("session.start", {
    transport: "toolwall-import",
    sourcePath: resolvedLog,
  });

  let imported = 0;
  let skipped = 0;
  for (const line of lines) {
    let rec;
    try {
      rec = JSON.parse(line);
    } catch {
      skipped++;
      continue;
    }

    const toolName = rec.tool?.name ?? rec.tool ?? "unknown";
    const annotations = rec.tool?.annotations;
    writer.append(
      "mcp.tool_call",
      {
        tool: toolName,
        isError: rec.effect === "deny",
        policyEffect: rec.effect ?? null,
        policyRule: rec.rule ?? null,
        ...(rec.reason ? { policyReason: rec.reason } : {}),
        ...(rec.agent ? { agent: rec.agent } : {}),
        ...(rec.server ? { server: rec.server } : {}),
        ...(annotations ? { annotations } : {}),
      },
      {
        ts: rec.ts,
        durationMs: rec.evalMs,
        payload: {
          arguments: rec.arguments ?? {},
          result: {
            importedFromToolwall: true,
            effect: rec.effect ?? null,
            rule: rec.rule ?? null,
            reason: rec.reason ?? null,
          },
        },
      },
    );
    imported++;
  }

  writer.append("session.end", { imported, skipped });
  writer.finalize();
  return { dir: targetDir, imported, skipped, manifest: writer.manifest };
}

/**
 * Normalize a single hook event (Claude Code / Codex / Cursor / generic JSON)
 * and write or append it to a blackbox cassette.
 *
 * When `append` is true (or `sessionId` is supplied), events are grouped onto
 * a single hash-chained cassette instead of creating a new cassette per hook
 * invocation.
 */
export function recordHookEvent(options) {
  const {
    payload,
    agent = "generic",
    outDir,
    sessionId = null,
    append = false,
    runId = null,
    redact = true,
    redactPii = false,
  } = options;

  const detectedSession =
    sessionId ??
    (typeof payload?.session_id === "string" && payload.session_id.trim()
      ? payload.session_id.trim()
      : null);
  const safeSession = detectedSession
    ? detectedSession.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 64)
    : null;
  const shouldAppend = Boolean(append || sessionId);

  const effectiveRunId =
    runId ?? (safeSession && shouldAppend ? `hook_${safeSession}` : generateRunId("hook"));
  const targetDir = outDir
    ? resolve(outDir)
    : join(process.cwd(), ".blackbox", "runs", effectiveRunId);

  const writer = shouldAppend
    ? CassetteWriter.openOrCreate(targetDir, {
        runId: effectiveRunId,
        mode: "hook",
        source: { transport: "hook", agent, ...(detectedSession ? { sessionId: detectedSession } : {}) },
        redact,
        redactPii,
      })
    : new CassetteWriter(targetDir, {
        runId: effectiveRunId,
        mode: "hook",
        source: { transport: "hook", agent, ...(detectedSession ? { sessionId: detectedSession } : {}) },
        redact,
        redactPii,
      });

  if (writer.isNew) {
    writer.append("session.start", {
      transport: "hook",
      agent,
      ...(detectedSession ? { sessionId: detectedSession } : {}),
    });
  }

  const eventName = payload?.hook_event_name ?? payload?.event ?? "tool_event";
  const toolName = payload?.tool_name ?? payload?.tool ?? null;

  const event = writer.append(
    "hook.event",
    {
      agent,
      event: eventName,
      ...(detectedSession ? { sessionId: detectedSession } : {}),
      ...(toolName ? { tool: toolName } : {}),
    },
    { payload },
  );

  if (!shouldAppend) {
    writer.append("session.end", { exitCode: 0 });
  }
  writer.finalize({
    metadata: {
      ...(detectedSession ? { sessionId: detectedSession } : {}),
      lastHookEvent: eventName,
    },
  });
  return { dir: targetDir, appended: !writer.isNew, seq: event.seq, manifest: writer.manifest };
}
