import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { CassetteReader, CassetteWriter } from "../src/cassette.js";
import { diffLines } from "../src/canonical.js";
import { redactValue } from "../src/redact.js";
import { captureWorkspaceSnapshot, diffWorkspaceSnapshots } from "../src/workspace.js";

function withTmp(fn) {
  const dir = mkdtempSync(join(tmpdir(), "blackbox-cas-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("cassette verifies hash chain and deduplicates blobs", () => {
  withTmp((dir) => {
    const casDir = join(dir, "run1");
    const writer = new CassetteWriter(casDir, { runId: "run1", mode: "test", inlineThreshold: 16 });
    const bigPayload = { data: "x".repeat(64) };
    const e0 = writer.append("session.start", { ok: true });
    const e1 = writer.append("mcp.tool_call", { tool: "a" }, { payload: bigPayload });
    const e2 = writer.append("mcp.tool_call", { tool: "b" }, { payload: bigPayload });
    writer.finalize();

    assert.equal(e0.seq, 0);
    assert.equal(e1.payloadRef, e2.payloadRef);
    assert.equal(writer.manifest.blobs, 1);

    const reader = new CassetteReader(casDir);
    const verify = reader.verify();
    assert.equal(verify.ok, true);
    assert.equal(verify.eventCount, 3);
    assert.equal(verify.blobCount, 1);
    assert.deepEqual(reader.resolvePayload(e1), bigPayload);
  });
});

test("cassette verify detects tampered tape and tampered blob", () => {
  withTmp((dir) => {
    const casDir = join(dir, "run1");
    const writer = new CassetteWriter(casDir, { runId: "run1", inlineThreshold: 10 });
    writer.append("session.start", { note: "clean" });
    const ev = writer.append("mcp.tool_call", { tool: "read" }, { payload: { body: "hello world payload" } });
    writer.finalize();

    // Tamper with tape.jsonl
    const tapePath = join(casDir, "tape.jsonl");
    const origTape = readFileSync(tapePath, "utf8");
    writeFileSync(tapePath, origTape.replace("clean", "dirty"), "utf8");
    const badTape = new CassetteReader(casDir).verify();
    assert.equal(badTape.ok, false);
    assert.ok(badTape.errors.some((e) => e.includes("hash mismatch")));

    // Restore tape, tamper with blob
    writeFileSync(tapePath, origTape, "utf8");
    const hash = ev.payloadRef.slice(7);
    const blobPath = join(casDir, "blobs", hash.slice(0, 2), hash);
    writeFileSync(blobPath, "corrupted bytes", "utf8");
    const badBlob = new CassetteReader(casDir).verify();
    assert.equal(badBlob.ok, false);
    assert.ok(badBlob.errors.some((e) => e.includes("Blob checksum mismatch")));
  });
});

test("write-time redaction uses deterministic placeholder hashes", () => {
  const secret = "sk-proj-1234567890abcdefghijklmnop";
  const a = redactValue({ headers: { Authorization: `Bearer ${secret}` }, text: `key=${secret}` });
  const b = redactValue({ text: secret });
  assert.ok(!JSON.stringify(a).includes(secret));
  assert.ok(a.headers.Authorization.startsWith("Bearer <REDACTED:"));
  const matchA = a.text.match(/<REDACTED:[0-9a-f]{8}>/)?.[0];
  assert.ok(matchA);
  assert.equal(matchA, b.text);
});

test("workspace snapshot excludes sensitive files and computes line diffs", () => {
  withTmp((dir) => {
    const ws = join(dir, "ws");
    const casDir = join(dir, "cas");
    const writer = new CassetteWriter(casDir, { runId: "ws1" });
    writeFileSync(join(dir, "noop"), "");

    mkdirSync(ws, { recursive: true });
    writeFileSync(join(ws, "app.js"), "const retry = 1;\nexport default retry;\n", "utf8");
    writeFileSync(join(ws, ".env"), "OPENAI_API_KEY=sk-proj-verysecretkeyvalue123456\n", "utf8");

    const snap1 = captureWorkspaceSnapshot(ws, writer);
    assert.equal(snap1.files[".env"].excluded, "sensitive");
    assert.equal(snap1.files[".env"].ref, undefined);

    writeFileSync(join(ws, "app.js"), "const retry = 3;\nexport default retry;\n", "utf8");
    writeFileSync(join(ws, "added.txt"), "new file\n", "utf8");

    const snap2 = captureWorkspaceSnapshot(ws, writer);
    writer.finalize();

    const reader = new CassetteReader(casDir);
    const changes = diffWorkspaceSnapshots(snap1, snap2, reader);
    assert.equal(changes.length, 2);
    assert.equal(changes[0].path, "added.txt");
    assert.equal(changes[0].status, "added");
    assert.equal(changes[1].path, "app.js");
    assert.equal(changes[1].status, "modified");
    assert.equal(changes[1].diff.added, 1);
    assert.equal(changes[1].diff.removed, 1);

    const d = diffLines("a\nb\nc", "a\nB\nc");
    assert.equal(d.added, 1);
    assert.equal(d.removed, 1);
  });
});
