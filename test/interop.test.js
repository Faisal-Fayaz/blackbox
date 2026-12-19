import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { CassetteReader, CassetteWriter } from "../src/cassette.js";
import { importToolwallLog, recordHookEvent } from "../src/hook-recorder.js";
import {
  evaluateExternalPolicy,
  exportTooldriftSnapshot,
  exportToolwallLog,
} from "../src/interop.js";
import { runCounterfactualReplay } from "../src/replay-engine.js";

test("exportTooldriftSnapshot emits canonical schemaVersion 1 JSON", () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-interop-"));
  try {
    const casDir = join(tmp, "cas");
    const writer = new CassetteWriter(casDir, {
      runId: "td-test",
      mode: "mcp",
      command: "node demo.mjs",
      metadata: { server: { name: "demo", version: "1.0.0" } },
    });
    writer.append(
      "mcp.tools_list",
      { toolCount: 2, instructions: "Test instructions" },
      {
        payload: {
          tools: [
            { name: "z_tool", description: "Last", inputSchema: { type: "object" } },
            { name: "a_tool", description: "First", inputSchema: { type: "object" } },
          ],
        },
      },
    );
    writer.finalize();

    const snap = exportTooldriftSnapshot(new CassetteReader(casDir));
    assert.equal(snap.schemaVersion, 1);
    assert.equal(snap.tool, "tooldrift");
    assert.equal(snap.server.name, "demo");
    assert.deepEqual(
      snap.tools.map((t) => t.name),
      ["a_tool", "z_tool"],
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("importToolwallLog converts DecisionRecord JSONL into a verified cassette", () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-tw-"));
  try {
    const logPath = join(tmp, "decisions.jsonl");
    const records = [
      {
        ts: "2026-12-19T06:00:00.000Z",
        agent: { id: "claude-code", cwd: "/repo" },
        tool: { name: "read_file", annotations: { readOnlyHint: true } },
        arguments: { path: "README.md" },
        effect: "allow",
        rule: "default",
        evalMs: 1.2,
      },
      {
        ts: "2026-12-19T06:00:01.000Z",
        agent: { id: "claude-code", cwd: "/repo" },
        tool: { name: "read_file", annotations: { readOnlyHint: true } },
        arguments: { path: ".env" },
        effect: "deny",
        rule: "deny-env",
        reason: "blocked secret file",
        evalMs: 0.8,
      },
    ];
    writeFileSync(logPath, records.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");

    const res = importToolwallLog({ logPath, outDir: join(tmp, "cas") });
    assert.equal(res.imported, 2);
    assert.equal(res.skipped, 0);

    const reader = new CassetteReader(res.dir);
    assert.equal(reader.verify().ok, true);
    const calls = reader.readEvents().filter((e) => e.kind === "mcp.tool_call");
    assert.equal(calls[0].policyEffect, "allow");
    assert.equal(calls[1].policyEffect, "deny");
    assert.equal(calls[1].isError, true);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("recordHookEvent writes a verified hook cassette", () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-hook-"));
  try {
    const res = recordHookEvent({
      agent: "claude-code",
      outDir: join(tmp, "hook-cas"),
      payload: { hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" } },
    });
    const reader = new CassetteReader(res.dir);
    assert.equal(reader.verify().ok, true);
    const ev = reader.readEvents().find((e) => e.kind === "hook.event");
    assert.equal(ev.tool, "Bash");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("swap_policy evaluates external policyCmd and exportToolwallLog round-trips", () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-polcmd-"));
  try {
    const casDir = join(tmp, "cas");
    const writer = new CassetteWriter(casDir, {
      runId: "polcmd-test",
      mode: "mcp",
      metadata: { server: { name: "fs-demo", version: "1.0.0" } },
    });
    writer.append("session.start", { transport: "mcp-stdio" });
    writer.append(
      "mcp.tool_call",
      { tool: "read_file", isError: false, annotations: { readOnlyHint: true } },
      { payload: { arguments: { path: "README.md" }, result: { content: [] } } },
    );
    writer.append(
      "mcp.tool_call",
      { tool: "read_file", isError: false, annotations: { readOnlyHint: true } },
      { payload: { arguments: { path: ".env" }, result: { content: [] } } },
    );
    writer.append("session.end", { exitCode: 0 });
    writer.finalize();

    const scriptPath = join(tmp, "policy.mjs");
    writeFileSync(
      scriptPath,
      [
        `import { readFileSync } from "node:fs";`,
        `const call = JSON.parse(readFileSync(0, "utf8"));`,
        `if (String(call.arguments?.path ?? "").includes(".env")) {`,
        `  console.log(JSON.stringify({ effect: "deny", rule: "ext-deny-env", reason: "secret file" }));`,
        `} else {`,
        `  console.log(JSON.stringify({ effect: "allow", rule: "ext-allow", reason: "ok" }));`,
        `}`,
      ].join("\n"),
      "utf8",
    );

    const reader = new CassetteReader(casDir);
    const direct = evaluateExternalPolicy(`node ${JSON.stringify(scriptPath)}`, {
      tool: "read_file",
      arguments: { path: ".env" },
    });
    assert.equal(direct.effect, "deny");
    assert.equal(direct.rule, "ext-deny-env");

    const replay = runCounterfactualReplay(reader, {
      type: "swap_policy",
      policyCmd: `node ${JSON.stringify(scriptPath)}`,
    });
    assert.equal(replay.diverged, true);
    assert.equal(replay.firstDivergence.seq, 2);
    assert.equal(replay.firstDivergence.status, "blocked");
    assert.equal(replay.interventionsApplied[0].detail, "allow -> deny (ext-deny-env)");

    // Invalid output from policyCmd fails loudly instead of silently allowing.
    assert.throws(
      () => evaluateExternalPolicy(`node -e 'console.log("not-json")'`, { tool: "x", arguments: {} }),
      /invalid JSON/,
    );

    // exportToolwallLog matches toolwall DecisionRecord shape and round-trips.
    const exported = exportToolwallLog(reader);
    assert.equal(exported.count, 2);
    const first = JSON.parse(exported.jsonl.trim().split("\n")[0]);
    assert.equal(first.server.name, "fs-demo");
    assert.equal(first.tool.name, "read_file");
    assert.equal(typeof first.reason, "string");

    const logPath = join(tmp, "exported.jsonl");
    writeFileSync(logPath, exported.jsonl, "utf8");
    const reimported = importToolwallLog({ logPath, outDir: join(tmp, "roundtrip") });
    assert.equal(reimported.imported, 2);
    assert.equal(new CassetteReader(reimported.dir).verify().ok, true);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
