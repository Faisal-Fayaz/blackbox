import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { gunzipSync } from "node:zlib";

import { evaluateAssertions } from "../src/assert-shrink.js";
import { unpackCassette } from "../src/bundle.js";
import { CassetteReader, CassetteWriter } from "../src/cassette.js";
import { generateSigningKeypair, signCassette } from "../src/signing.js";

const REPO_ROOT = resolve(".");
const BIN = join(REPO_ROOT, "bin", "blackbox.js");

function makeTmp(t, prefix) {
  const dir = mkdtempSync(join(tmpdir(), `bbx-p5-${prefix}-`));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function cli(args, cwd = REPO_ROOT) {
  return spawnSync(process.execPath, [BIN, ...args], { encoding: "utf8", cwd });
}

test("share --preview inventories exposure and public exports strip all unapproved markers across bundle, HTML, MD, and SARIF", (t) => {
  const dir = makeTmp(t, "public");
  const M = {
    runId: "MARKER_RUNID_771",
    label: "MARKER_LABEL_772",
    cwd: "/private/MARKER_CWD_773",
    cmd: "node MARKER_CMD_774.mjs",
    source: "MARKER_SOURCE_775",
    metaKey: "MARKER_META_KEY_776",
    metaVal: "MARKER_META_VAL_777",
    tool: "MARKER_TOOL_778",
    desc: "MARKER_DESC_779",
    path: "secret/MARKER_PATH_780.json",
    fileBody: "MARKER_FILE_BODY_781",
    argKey: "MARKER_ARG_KEY_782",
    argVal: "MARKER_ARG_VAL_783",
    result: "MARKER_RESULT_784",
    url: "https://MARKER_URL_785.example/hook",
    media: Buffer.from("MARKER_MEDIA_BYTES_786").toString("base64"),
    rule: "MARKER_RULE_787",
    sourceId: "MARKER_SRCID_788",
  };

  const cass = join(dir, "private-run");
  const w = new CassetteWriter(cass, {
    runId: M.runId,
    mode: "mcp",
    label: M.label,
    cwd: M.cwd,
    command: M.cmd,
    source: { path: M.source, url: M.url },
    metadata: { [M.metaKey]: M.metaVal },
  });
  const beforeFile = w.putBytes("{\"ok\":true}\n");
  const afterFile = w.putBytes(M.fileBody);
  const snapBefore = w.putJson({ files: { [M.path]: { ...beforeFile, ref: `sha256:${beforeFile.hash}`, stored: true } } });
  const snapAfter = w.putJson({ files: { [M.path]: { ...afterFile, ref: `sha256:${afterFile.hash}`, stored: true } } });
  w.append("session.start", { transport: "stdio", command: M.cmd, root: M.cwd });
  w.append("workspace.snapshot", { phase: "start", snapshotRef: snapBefore.ref, root: M.cwd });
  w.append("mcp.tools_list", { toolCount: 1 }, {
    payload: { tools: [{ name: M.tool, description: M.desc, annotations: { destructiveHint: true, openWorldHint: false } }] },
  });
  w.append("mcp.tool_call", {
    tool: M.tool,
    isError: true,
    policyEffect: "deny",
    policyRule: M.rule,
    sourceId: M.sourceId,
    annotations: { destructiveHint: true },
    workspaceDelta: {
      beforeRef: snapBefore.ref,
      afterRef: snapAfter.ref,
      changedCount: 1,
      changes: [{ path: M.path, status: "modified", sizeBefore: beforeFile.size, sizeAfter: afterFile.size }],
    },
  }, {
    payload: {
      arguments: { nested: { [M.argKey]: M.argVal }, url: M.url },
      result: { content: [{ type: "text", text: `${M.result} ${M.url}` }, { type: "image", mimeType: "image/png", data: M.media }] },
    },
  });
  w.append("workspace.snapshot", { phase: "end", snapshotRef: snapAfter.ref, root: M.cwd });
  w.append("session.end", { exitCode: 1 });
  w.finalize();

  // Sign the private run; public export must omit signatures and ignore cwd signature.json.
  const keys = generateSigningKeypair(join(dir, "keys"));
  signCassette(new CassetteReader(cass), keys.privateKeyPath);
  const ambientCwd = join(dir, "ambient-cwd");
  writeFileSync(join(dir, "signature.json"), "{\"algorithm\":\"MARKER_AMBIENT_SIG\"}");

  // Preview reports all identifying fields without writing any files.
  const prevRes = cli(["share", cass, "--preview", "--format", "json"]);
  assert.equal(prevRes.status, 0, prevRes.stderr);
  const preview = JSON.parse(prevRes.stdout);
  assert.equal(preview.viewOnly, true);
  assert.equal(preview.runnable, false);
  assert.ok(preview.inventory.paths.includes(M.path));
  assert.ok(preview.inventory.labels.includes(M.label));
  assert.ok(preview.inventory.workingDirectory.includes(M.cwd));
  assert.ok(preview.inventory.commands.includes(M.cmd));
  assert.ok(preview.inventory.toolNames.includes(M.tool));
  assert.ok(preview.inventory.policyRules.includes(M.rule));
  assert.ok(preview.inventory.urls.some((u) => u.includes("MARKER_URL_785")));
  assert.ok(preview.inventory.sourceIds.some((s) => s.includes(M.sourceId)));
  assert.ok(preview.inventory.attachments.length === 1);
  assert.ok(preview.inventory.metadataKeys.includes(M.metaKey));

  // Default public export strips EVERY synthetic marker across all 4 outputs.
  const pubDir = join(dir, "public-out");
  const expRes = cli(["share", cass, "--out", pubDir, "--format", "json"], dir);
  assert.equal(expRes.status, 0, expRes.stderr);
  const expSummary = JSON.parse(expRes.stdout);
  assert.equal(expSummary.viewOnly, true);
  assert.equal(expSummary.runnable, false);

  const rawBundle = gunzipSync(readFileSync(join(pubDir, "bundle.bbx.gz"))).toString("utf8");
  const html = readFileSync(join(pubDir, "report.html"), "utf8");
  const md = readFileSync(join(pubDir, "summary.md"), "utf8");
  const sarif = readFileSync(join(pubDir, "report.sarif"), "utf8");
  const combinedOutputs = [
    ["bundle", rawBundle],
    ["html", html],
    ["markdown", md],
    ["sarif", sarif],
  ];

  for (const [name, content] of combinedOutputs) {
    for (const [k, marker] of Object.entries(M)) {
      assert.equal(content.includes(marker), false, `${name} leaked ${k} (${marker})`);
    }
    assert.equal(content.includes("MARKER_AMBIENT_SIG"), false, `${name} leaked ambient signature.json`);
  }

  // Decompressed bundle unpacks, verifies cleanly, and exposes only structural placeholders.
  const unpackedDir = join(dir, "unpacked-public");
  const unpacked = unpackCassette(join(pubDir, "bundle.bbx.gz"), unpackedDir);
  assert.equal(unpacked.signed, false);
  const pubReader = new CassetteReader(unpackedDir);
  assert.equal(pubReader.verify().ok, true);
  assert.equal(pubReader.manifest.metadata.viewOnly, true);
  assert.equal(pubReader.manifest.metadata.runnable, false);

  // A second person on a clean machine can still identify the failing step, tool, rule, and file change.
  const failingEv = pubReader.readEvents().find((e) => e.isError);
  assert.equal(failingEv.tool, "tool_1");
  assert.equal(failingEv.policyRule, "rule_1");
  assert.equal(failingEv.policyEffect, "deny");
  assert.equal(failingEv.workspaceDelta.changes[0].path, "file_1");
  assert.match(md, /VIEW-ONLY PUBLIC EXPORT/);
  assert.match(md, /tool_1/);
  const sarifDoc = JSON.parse(sarif);
  assert.equal(sarifDoc.runs[0].properties.viewOnly, true);
  assert.equal(sarifDoc.runs[0].properties.runnable, false);
  assert.ok(sarifDoc.runs[0].results.some((r) => r.ruleId === "blackbox/check/noErrors"));

  // Explicit opt-in approvals retain ONLY approved identifiers and warn loudly.
  const approvedDir = join(dir, "approved-out");
  const appRes = cli([
    "share", cass,
    "--out", approvedDir,
    "--allow-tool", M.tool,
    "--allow-path", M.path,
    "--allow-rule", M.rule,
    "--allow-label",
  ]);
  assert.equal(appRes.status, 0, appRes.stderr);
  assert.match(appRes.stderr, /Approved identifying details retained/i);
  const appBundle = gunzipSync(readFileSync(join(approvedDir, "bundle.bbx.gz"))).toString("utf8");
  assert.equal(appBundle.includes(M.tool), true);
  assert.equal(appBundle.includes(M.path), true);
  assert.equal(appBundle.includes(M.rule), true);
  assert.equal(appBundle.includes(M.label), true);
  // Still zero unapproved markers!
  for (const k of ["runId", "cwd", "cmd", "source", "metaKey", "metaVal", "desc", "fileBody", "argKey", "argVal", "result", "url", "media", "sourceId"]) {
    assert.equal(appBundle.includes(M[k]), false, `approved bundle leaked unapproved ${k}`);
  }

  // `pack --public` produces the same strict allowlist bundle and rejects --scrub-bodies together.
  const pubBundlePath = join(dir, "standalone.bbx.gz");
  assert.equal(cli(["pack", cass, "--public", "--scrub-bodies", "--out", pubBundlePath]).status, 1);
  const packPub = cli(["pack", cass, "--public", "--out", pubBundlePath]);
  assert.equal(packPub.status, 0, packPub.stderr);
  const standaloneRaw = gunzipSync(readFileSync(pubBundlePath)).toString("utf8");
  for (const [k, marker] of Object.entries(M)) {
    assert.equal(standaloneRaw.includes(marker), false, `pack --public leaked ${k}`);
  }
  assert.ok(ambientCwd);
});

test("shrink preserves snapshot coverage, verifies round-trip reproduction, and separates derived provenance", (t) => {
  const dir = makeTmp(t, "shrink");
  const cass = join(dir, "orig");
  const w = new CassetteWriter(cass, { runId: "orig-private-991", mode: "mcp", label: "Original run" });
  const before = w.putBytes('{"mode":"strict"}\n');
  const after = w.putBytes('{"mode":"permissive"}\n');
  const snapStart = w.putJson({ files: { "config/auth.json": { ...before, ref: `sha256:${before.hash}`, stored: true } } });
  const snapEnd = w.putJson({ files: { "config/auth.json": { ...after, ref: `sha256:${after.hash}`, stored: true } } });

  w.append("session.start", { transport: "stdio" });
  w.append("workspace.snapshot", { phase: "start", snapshotRef: snapStart.ref });
  for (let i = 0; i < 4; i++) {
    w.append("mcp.tool_call", { tool: "read_file", isError: false }, { payload: { arguments: { path: `src/a${i}.js` }, result: { text: "ok" } } });
  }
  const req = w.append("mcp.tool_call.request", { tool: "write_file" }, { payload: { arguments: { path: "config/auth.json" } } });
  w.append("mcp.tool_call", {
    tool: "write_file",
    parentSeq: req.seq,
    isError: false,
    workspaceDelta: {
      beforeRef: snapStart.ref,
      afterRef: snapEnd.ref,
      changedCount: 1,
      changes: [{ path: "config/auth.json", status: "modified", sizeBefore: before.size, sizeAfter: after.size }],
    },
  }, { payload: { arguments: { path: "config/auth.json" }, result: { text: "wrote" } } });
  w.append("workspace.snapshot", { phase: "end", snapshotRef: snapEnd.ref });
  w.append("session.end", { exitCode: 0 });
  w.finalize();

  const specPath = join(dir, "guard.json");
  writeFileSync(specPath, JSON.stringify({ verifyIntegrity: true, noWorkspaceChangesMatching: ["^config/auth\\.json$"] }));

  const shrunkDir = join(dir, "shrunk");
  const res = cli(["shrink", cass, "--spec", specPath, "--out", shrunkDir, "--format", "json"]);
  assert.equal(res.status, 0, res.stderr);
  const out = JSON.parse(res.stdout);
  assert.equal(out.originalCalls, 5);
  assert.equal(out.reducedCalls, 1);
  assert.equal(out.roundTripVerified, true);
  assert.equal(out.runnable, true);
  assert.equal(out.viewOnly, false);
  assert.equal(out.derivedFromRunId, "orig-private-991");
  assert.ok(out.derivedFromRootHash);

  // Separate round-trip check on disk: integrity verifies, provenance is distinct, and check still FAILS (not insufficient_evidence!).
  const shrunkReader = new CassetteReader(shrunkDir);
  assert.equal(shrunkReader.verify().ok, true);
  assert.notEqual(shrunkReader.manifest.runId, "orig-private-991");
  assert.equal(shrunkReader.manifest.metadata.derived, true);
  assert.equal(shrunkReader.manifest.metadata.derivedFromRunId, "orig-private-991");
  assert.equal(shrunkReader.manifest.metadata.runnable, true);
  const diskEval = evaluateAssertions(shrunkReader, specPath);
  assert.equal(diskEval.ok, false);
  assert.equal(diskEval.checks.find((c) => c.name === "noWorkspaceChangesMatching").status, "fail");

  // Scrubbed shrink export is explicitly labeled view-only and omits source run ID.
  const scrubbedDir = join(dir, "shrunk-view");
  const scrubRes = cli(["shrink", cass, "--spec", specPath, "--scrub-bodies", "--out", scrubbedDir, "--format", "json"]);
  assert.equal(scrubRes.status, 0, scrubRes.stderr);
  const scrubJson = JSON.parse(scrubRes.stdout);
  assert.equal(scrubJson.viewOnly, true);
  assert.equal(scrubJson.runnable, false);
  assert.equal(scrubJson.roundTripVerified, false);
  assert.equal(scrubJson.derivedFromRunId, null);
  assert.match(scrubJson.explanation, /view-only/i);
  const scrubReader = new CassetteReader(scrubbedDir);
  assert.equal(scrubReader.manifest.metadata.viewOnly, true);
  assert.equal(scrubReader.manifest.metadata.runnable, false);
  assert.equal(JSON.stringify(scrubReader.manifest).includes("orig-private-991"), false);

  // Passing spec refuses to shrink.
  const passSpec = join(dir, "pass.json");
  writeFileSync(passSpec, JSON.stringify({ noErrors: true }));
  assert.equal(cli(["shrink", cass, "--spec", passSpec, "--out", join(dir, "never")]).status, 1);
});
