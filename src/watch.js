import { existsSync, readFileSync, watch } from "node:fs";
import { join, resolve } from "node:path";

/**
 * Live tail a recording cassette's `tape.jsonl` as events are appended,
 * highlighting errors, workspace deltas, and mid-session rug pulls in real time.
 */
export async function watchCassette(targetDir, options = {}) {
  const {
    fromStart = false,
    intervalMs = 250,
    onEvent = (line) => process.stdout.write(`${line}\n`),
    signal = null,
    maxEvents = null,
  } = options;

  const dir = resolve(targetDir);
  const tapePath = join(dir, "tape.jsonl");
  let offsetBytes = 0;
  let seenLines = 0;
  let emitted = 0;
  let lastToolCount = null;
  let ended = false;

  if (!fromStart && existsSync(tapePath)) {
    const initial = readFileSync(tapePath, "utf8");
    const lines = initial.split(/\r?\n/).filter(Boolean);
    seenLines = lines.length;
    offsetBytes = Buffer.byteLength(initial, "utf8");
  }

  const formatLine = (ev) => {
    const dur = ev.durationMs !== undefined ? `${ev.durationMs.toFixed(1)}ms` : "";
    const detail =
      ev.kind === "mcp.tool_call" || ev.kind === "mcp.tool_call.request"
        ? ev.tool ?? "unknown"
        : ev.kind === "mcp.tools_list"
          ? `${ev.toolCount ?? 0} tool(s)`
          : ev.kind === "llm.call"
            ? `${ev.model ?? ev.provider ?? "llm"} HTTP ${ev.status ?? "?"}`
            : ev.kind === "workspace.snapshot"
              ? `${ev.phase} (${ev.fileCount} files)`
              : ev.method ?? ev.transport ?? "";
    const flags = [];
    if (ev.isError) flags.push("ERR");
    if (ev.workspaceDelta?.changedCount) flags.push(`Δ${ev.workspaceDelta.changedCount}`);
    if (ev.kind === "mcp.tools_list") {
      if (lastToolCount !== null && ev.toolCount !== lastToolCount) {
        flags.push(`RUG_PULL?(${lastToolCount}->${ev.toolCount})`);
      }
      lastToolCount = ev.toolCount ?? lastToolCount;
    }
    const suffix = flags.length ? ` [${flags.join(" ")}]` : "";
    return `#${String(ev.seq).padStart(3, " ")}  ${String(ev.kind).padEnd(23, " ")} ${dur.padStart(8, " ")}  ${detail}${suffix}`;
  };

  const drain = () => {
    if (!existsSync(tapePath)) return;
    const raw = readFileSync(tapePath, "utf8");
    const bytes = Buffer.byteLength(raw, "utf8");
    if (bytes < offsetBytes) {
      // Truncated / replaced tape
      offsetBytes = 0;
      seenLines = 0;
    }
    const lines = raw.split(/\r?\n/).filter(Boolean);
    for (let i = seenLines; i < lines.length; i++) {
      let ev;
      try {
        ev = JSON.parse(lines[i]);
      } catch {
        break; // wait for complete newline
      }
      seenLines = i + 1;
      onEvent(formatLine(ev), ev);
      emitted++;
      if (ev.kind === "session.end") ended = true;
      if (maxEvents !== null && emitted >= maxEvents) {
        ended = true;
        break;
      }
    }
    offsetBytes = bytes;
  };

  drain();
  if (ended) return { emitted, ended: true };

  return new Promise((resolveDone) => {
    let watcher = null;
    let timer = null;
    let done = false;

    const cleanup = () => {
      if (done) return;
      done = true;
      if (watcher) watcher.close();
      if (timer) clearInterval(timer);
      if (signal) signal.removeEventListener("abort", cleanup);
      process.off("SIGINT", cleanup);
      process.off("SIGTERM", cleanup);
      resolveDone({ emitted, ended });
    };

    try {
      watcher = watch(dir, (_eventType, filename) => {
        if (!filename || filename === "tape.jsonl") {
          drain();
          if (ended) cleanup();
        }
      });
    } catch {
      // Fall back to polling only
    }

    timer = setInterval(() => {
      drain();
      if (ended) cleanup();
    }, intervalMs);

    if (signal) {
      if (signal.aborted) {
        cleanup();
        return;
      }
      signal.addEventListener("abort", cleanup, { once: true });
    }
    process.on("SIGINT", cleanup);
    process.on("SIGTERM", cleanup);
  });
}
