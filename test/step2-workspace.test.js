import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { CassetteReader, CassetteWriter } from "../src/cassette.js";
import { runCounterfactualReplay } from "../src/replay-engine.js";
import { formatReplayText } from "../src/report.js";
import { captureWorkspaceSnapshot, restoreWorkspaceSnapshot } from "../src/workspace.js";

test("git-aware snapshot honors .gitignore and statCache skips unchanged files", () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-ws-git-"));
  const ws = join(tmp, "repo");
  const casDir = join(tmp, "cas");
  mkdirSync(ws, { recursive: true });
  try {
    execFileSync("git", ["init", "-b", "main"], { cwd: ws, stdio: "ignore" });
    writeFileSync(join(ws, ".gitignore"), "ignored_dir/\n*.tmp\n", "utf8");
    writeFileSync(join(ws, "tracked.js"), "export const v = 1;\n", "utf8");
    writeFileSync(join(ws, "scratch.tmp"), "ignore me\n", "utf8");
    mkdirSync(join(ws, "ignored_dir"), { recursive: true });
    writeFileSync(join(ws, "ignored_dir/big.txt"), "skip me\n", "utf8");

    const writer = new CassetteWriter(casDir, { runId: "git-ws" });
    const statCache = new Map();
    const s1 = captureWorkspaceSnapshot(ws, writer, { statCache });
    assert.equal(s1.source, "git");
    assert.ok(s1.files["tracked.js"]);
    assert.equal(s1.files["scratch.tmp"], undefined);
    assert.equal(s1.files["ignored_dir/big.txt"], undefined);
    assert.equal(s1.cacheHits, 0);

    // Second snapshot with no edits hits statCache for all files.
    const s2 = captureWorkspaceSnapshot(ws, writer, { statCache });
    assert.equal(s2.cacheHits, s1.fileCount);

    // Subdirectory ignored by parent .gitignore falls back to walk instead of returning 0 files.
    const nestedIgnored = join(ws, "ignored_dir", "sandbox");
    mkdirSync(nestedIgnored, { recursive: true });
    writeFileSync(join(nestedIgnored, "auth.json"), '{"mode":"strict"}\n', "utf8");
    const sNested = captureWorkspaceSnapshot(nestedIgnored, writer);
    assert.equal(sNested.source, "walk");
    assert.ok(sNested.files["auth.json"]);

    writer.finalize();
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("restoreWorkspaceSnapshot restores exact state at seq and --before, rejects non-empty dir and traversal", () => {
  const tmp = mkdtempSync(join(tmpdir(), "blackbox-restore-"));
  const ws = join(tmp, "ws");
  const casDir = join(tmp, "cas");
  mkdirSync(join(ws, "config"), { recursive: true });
  try {
    writeFileSync(join(ws, "config/auth.json"), '{\n  "mode": "strict"\n}\n', "utf8");
    const writer = new CassetteWriter(casDir, { runId: "res-1" });
    const s0 = captureWorkspaceSnapshot(ws, writer);
    writer.append("workspace.snapshot", { phase: "start", root: ws, snapshotRef: s0.snapshotRef, fileCount: s0.fileCount });

    writeFileSync(join(ws, "config/auth.json"), '{\n  "mode": "permissive"\n}\n', "utf8");
    const s1 = captureWorkspaceSnapshot(ws, writer);
    writer.append(
      "mcp.tool_call",
      {
        tool: "write_file",
        isError: false,
        workspaceDelta: {
          beforeRef: s0.snapshotRef,
          afterRef: s1.snapshotRef,
          changedCount: 1,
          changes: [{ path: "config/auth.json", status: "modified" }],
        },
      },
      { payload: { arguments: { path: "config/auth.json" }, result: { ok: true } } },
    );
    writer.append("workspace.snapshot", { phase: "end", root: ws, snapshotRef: s1.snapshotRef, fileCount: s1.fileCount });
    writer.finalize();

    const reader = new CassetteReader(casDir);

    // Restore --before seq 1 -> strict
    const outBefore = join(tmp, "out-before");
    const rBefore = restoreWorkspaceSnapshot(reader, { seq: 1, before: true, outDir: outBefore });
    assert.equal(rBefore.restoredCount, 1);
    assert.match(readFileSync(join(outBefore, "config/auth.json"), "utf8"), /strict/);

    // Restore at seq 1 -> permissive
    const outAfter = join(tmp, "out-after");
    const rAfter = restoreWorkspaceSnapshot(reader, { seq: 1, outDir: outAfter });
    assert.match(readFileSync(join(outAfter, "config/auth.json"), "utf8"), /permissive/);

    // Non-empty target refused without force
    assert.throws(
      () => restoreWorkspaceSnapshot(reader, { seq: 1, outDir: outAfter }),
      /non-empty/,
    );

    // CLI unified diff shows actual line edits for impacted files
    const replay = runCounterfactualReplay(reader, {
      type: "swap_policy",
      policy: {
        defaultEffect: "allow",
        rules: [{ id: "deny-cfg", effect: "deny", tool: "write_file", argMatch: { path: "^config/" } }],
      },
    });
    const text = formatReplayText(replay);
    assert.match(text, /--- a\/config\/auth\.json/);
    assert.match(text, /-   "mode": "strict"/);
    assert.match(text, /\+   "mode": "permissive"/);

    // Path traversal inside snapshot is rejected
    const badDir = join(tmp, "bad-cas");
    const badWriter = new CassetteWriter(badDir, { runId: "bad" });
    const evilBlob = badWriter.putBytes(Buffer.from("evil"));
    const evilSnap = badWriter.putJson({
      root: "/x",
      fileCount: 1,
      files: { "../escape.txt": { ref: `sha256:${evilBlob.hash}`, hash: evilBlob.hash, size: 4, stored: true } },
    });
    badWriter.append("workspace.snapshot", { phase: "start", snapshotRef: evilSnap.ref, fileCount: 1 });
    badWriter.finalize();

    const trap = join(tmp, "trap");
    assert.throws(
      () => restoreWorkspaceSnapshot(new CassetteReader(badDir), { outDir: trap }),
      /Unsafe snapshot path/,
    );
    assert.equal(existsSync(join(tmp, "escape.txt")), false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
