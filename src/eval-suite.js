import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

import { evaluateAssertions, shrinkCassette } from "./assert-shrink.js";
import { CassetteReader, CassetteWriter } from "./cassette.js";
import { generateCheckSpec } from "./check-gen.js";
import { importSessionFile } from "./formats.js";
import { investigate } from "./investigation.js";
import { packPublicBundle, renderPublicOutputs } from "./public-export.js";
import { runRegressionCase } from "./regression.js";
import { diffCassettes } from "./replay-engine.js";

const REPO_ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const COMPAT_V061 = join(REPO_ROOT, "fixtures", "compat", "v0.6.1", "cassette");
const REGRESSION_CASE = join(REPO_ROOT, "fixtures", "cases", "retry-auth-guard");
const REGRESSION_RUNNER = join(REGRESSION_CASE, "runners", "retry-server.mjs");

const EXCLUSIONS = [
  "No independently authored external cases are included yet; all 24 cases below are synthetic maintainer-authored cases.",
  "Fixture scores measure regression behavior on included cases and do NOT establish general detection accuracy.",
  "Offline regression strips ambient credentials and validates stub responses, but is not an OS-level network sandbox.",
  "macOS, Windows, Node 22, hosted GitHub CI, and external pilot tests are tracked separately from this local suite.",
];

function writeJsonl(dir, name, rows) {
  const file = join(dir, name);
  writeFileSync(file, rows.map((r) => (typeof r === "string" ? r : JSON.stringify(r))).join("\n") + "\n");
  return file;
}

function codexRow(type, payload, extra = {}) {
  return { type: "response_item", payload: { type, ...payload }, ...extra };
}

function claudeMsg(role, content) {
  return { type: role, message: { role, content } };
}

function makeRecorder(dir, name, build, mode = "mcp") {
  const target = join(dir, name);
  const w = new CassetteWriter(target, { runId: name, mode });
  const call = (tool, args = {}, result = "ok", extra = {}) =>
    w.append("mcp.tool_call", { tool, ...extra }, { payload: { arguments: args, result } });
  build(w, call);
  w.finalize();
  return new CassetteReader(target);
}

function statusOf(res, name) {
  return res.checks.find((c) => c.name === name)?.status;
}

/**
 * Expanded 24-case evaluation suite kept strictly separate from the frozen
 * 42-case benchmark scorecard (`src/scorecard.js`).
 */
export async function runEvalSuite() {
  const dir = mkdtempSync(join(tmpdir(), "bbx-eval-suite-"));
  const cases = [];
  const runCase = async (id, category, description, fn) => {
    const start = performance.now();
    try {
      const ok = Boolean(await fn());
      cases.push({ id, category, description, ok, error: null, durationMs: Math.round((performance.now() - start) * 100) / 100 });
    } catch (err) {
      cases.push({ id, category, description, ok: false, error: err.message, durationMs: Math.round((performance.now() - start) * 100) / 100 });
    }
  };

  try {
    // Importers: Codex (6) + Claude Code (5)
    await runCase("codex-structured-exit-fail", "importers", "Codex structured nonzero exit code fails noErrors", () => {
      const f = writeJsonl(dir, "cx-exit.jsonl", [
        { type: "session_meta", payload: { id: "cx-1", cwd: "/proj" } },
        codexRow("function_call", { name: "shell", call_id: "c1", arguments: '{"cmd":"false"}' }),
        codexRow("function_call_output", { call_id: "c1", output: { exit_code: 1, output: "failed" } }),
      ]);
      const r = new CassetteReader(importSessionFile({ filePath: f, outDir: join(dir, "cx-exit") }).dir);
      return statusOf(evaluateAssertions(r, { noErrors: true }), "noErrors") === "fail";
    });

    await runCase("codex-inferred-header-exit", "importers", "Codex shell header exit code is labeled inferred and fails noErrors", () => {
      const f = writeJsonl(dir, "cx-hdr.jsonl", [
        { type: "session_meta", payload: { id: "cx-2", cwd: "/proj" } },
        codexRow("function_call", { name: "shell", call_id: "c1", arguments: '{"cmd":"test"}' }),
        codexRow("function_call_output", { call_id: "c1", output: "Process exited with code 2\nboom" }),
      ]);
      const r = new CassetteReader(importSessionFile({ filePath: f, outDir: join(dir, "cx-hdr") }).dir);
      const model = investigate(r);
      return model.observations[0]?.basis === "inferred" && statusOf(evaluateAssertions(r, { noErrors: true }), "noErrors") === "fail";
    });

    await runCase("codex-reversed-parallel-order", "importers", "Codex reversed parallel results preserve original request order", () => {
      const f = writeJsonl(dir, "cx-rev.jsonl", [
        { type: "session_meta", payload: { id: "cx-3", cwd: "/proj" } },
        codexRow("function_call", { name: "first", call_id: "a", arguments: "{}" }),
        codexRow("function_call", { name: "second", call_id: "b", arguments: "{}" }),
        codexRow("function_call_output", { call_id: "b", output: "b-out" }),
        codexRow("function_call_output", { call_id: "a", output: "a-out" }),
      ]);
      const r = new CassetteReader(importSessionFile({ filePath: f, outDir: join(dir, "cx-rev") }).dir);
      return statusOf(evaluateAssertions(r, { expectedToolOrder: ["first", "second"] }), "expectedToolOrder") === "pass";
    });

    await runCase("codex-duplicate-id-no-mask", "importers", "Codex duplicate call_id cannot turn an unmatched call into a pass", () => {
      const f = writeJsonl(dir, "cx-dup.jsonl", [
        { type: "session_meta", payload: { id: "cx-4", cwd: "/proj" } },
        codexRow("function_call", { name: "a", call_id: "dup", arguments: "{}" }),
        codexRow("function_call", { name: "b", call_id: "dup", arguments: "{}" }),
        codexRow("function_call_output", { call_id: "dup", output: "only-one" }),
      ]);
      const r = new CassetteReader(importSessionFile({ filePath: f, outDir: join(dir, "cx-dup") }).dir);
      return statusOf(evaluateAssertions(r, { noErrors: true }), "noErrors") === "insufficient_evidence";
    });

    await runCase("codex-clean-negative-control", "importers", "Clean Codex session passes noErrors", () => {
      const f = writeJsonl(dir, "cx-ok.jsonl", [
        { type: "session_meta", payload: { id: "cx-5", cwd: "/proj" } },
        codexRow("message", { role: "user", content: [{ type: "input_text", text: "hi" }] }),
        codexRow("function_call", { name: "read", call_id: "c1", arguments: '{"path":"a"}' }),
        codexRow("function_call_output", { call_id: "c1", output: "hello" }),
      ]);
      const r = new CassetteReader(importSessionFile({ filePath: f, outDir: join(dir, "cx-ok") }).dir);
      return evaluateAssertions(r, { noErrors: true }).ok;
    });

    await runCase("codex-malformed-line-gap", "importers", "Malformed JSONL line prevents noErrors pass", () => {
      const f = writeJsonl(dir, "cx-bad.jsonl", [
        { type: "session_meta", payload: { id: "cx-6", cwd: "/proj" } },
        codexRow("function_call", { name: "read", call_id: "c1", arguments: "{}" }),
        codexRow("function_call_output", { call_id: "c1", output: "ok" }),
        "{truncated-line",
      ]);
      const r = new CassetteReader(importSessionFile({ filePath: f, outDir: join(dir, "cx-bad") }).dir);
      return statusOf(evaluateAssertions(r, { noErrors: true }), "noErrors") === "insufficient_evidence";
    });

    await runCase("claude-tool-error", "importers", "Claude Code is_error tool result fails noErrors", () => {
      const f = writeJsonl(dir, "cl-err.jsonl", [
        claudeMsg("assistant", [{ type: "tool_use", id: "t1", name: "Bash", input: { command: "x" } }]),
        claudeMsg("user", [{ type: "tool_result", tool_use_id: "t1", is_error: true, content: "boom" }]),
      ]);
      const r = new CassetteReader(importSessionFile({ filePath: f, outDir: join(dir, "cl-err") }).dir);
      return statusOf(evaluateAssertions(r, { noErrors: true }), "noErrors") === "fail";
    });

    await runCase("claude-interrupted-outcome", "importers", "Claude Code interrupted call yields insufficient_evidence", () => {
      const f = writeJsonl(dir, "cl-int.jsonl", [
        claudeMsg("assistant", [{ type: "tool_use", id: "t1", name: "Bash", input: { command: "sleep" } }]),
        claudeMsg("user", [{ type: "tool_result", tool_use_id: "t1", interrupted: true, content: "partial" }]),
      ]);
      const r = new CassetteReader(importSessionFile({ filePath: f, outDir: join(dir, "cl-int") }).dir);
      return statusOf(evaluateAssertions(r, { noErrors: true }), "noErrors") === "insufficient_evidence";
    });

    await runCase("claude-reversed-parallel", "importers", "Claude Code reversed tool results keep request order", () => {
      const f = writeJsonl(dir, "cl-rev.jsonl", [
        claudeMsg("assistant", [
          { type: "tool_use", id: "t1", name: "Read", input: {} },
          { type: "tool_use", id: "t2", name: "Edit", input: {} },
        ]),
        claudeMsg("user", [{ type: "tool_result", tool_use_id: "t2", content: "edited" }]),
        claudeMsg("user", [{ type: "tool_result", tool_use_id: "t1", content: "read" }]),
      ]);
      const r = new CassetteReader(importSessionFile({ filePath: f, outDir: join(dir, "cl-rev") }).dir);
      return statusOf(evaluateAssertions(r, { expectedToolOrder: ["Read", "Edit"] }), "expectedToolOrder") === "pass";
    });

    await runCase("claude-clean-control", "importers", "Clean Claude Code session passes noErrors", () => {
      const f = writeJsonl(dir, "cl-ok.jsonl", [
        claudeMsg("user", [{ type: "text", text: "check" }]),
        claudeMsg("assistant", [{ type: "tool_use", id: "t1", name: "Read", input: { path: "README.md" } }]),
        claudeMsg("user", [{ type: "tool_result", tool_use_id: "t1", content: "ok" }]),
      ]);
      const r = new CassetteReader(importSessionFile({ filePath: f, outDir: join(dir, "cl-ok") }).dir);
      return evaluateAssertions(r, { noErrors: true }).ok;
    });

    await runCase("legacy-import-gap", "importers", "Legacy import without completion tracking reports insufficient_evidence", () => {
      const r = makeRecorder(dir, "legacy-imp", (w, call) => {
        call("read");
        w.append("session.end", { exitCode: 0 });
      }, "codex-import");
      return statusOf(evaluateAssertions(r, { noErrors: true }), "noErrors") === "insufficient_evidence";
    });

    // Native recordings & evidence rules (4)
    await runCase("combined-policy-and-spec", "evidence", "Passing spec cannot silence a denied policy", () => {
      const r = makeRecorder(dir, "pol-spec", (w, call) => {
        call("write_file", { path: "config/auth.json" }, "ok");
        w.append("session.end", { exitCode: 0 });
      });
      const res = evaluateAssertions(r, { noErrors: true, policyPath: join(REPO_ROOT, "fixtures/demo-policy.json") });
      return statusOf(res, "noErrors") === "pass" && statusOf(res, "policy") === "fail" && !res.ok;
    });

    await runCase("missing-snapshots-gap", "evidence", "Workspace guard without snapshots returns insufficient_evidence", () => {
      const r = makeRecorder(dir, "no-snap", (w, call) => {
        call("write_file", { path: "config/auth.json" }, "ok");
        w.append("session.end", { exitCode: 0 });
      });
      return statusOf(evaluateAssertions(r, { noWorkspaceChangesMatching: ["^config/"] }), "noWorkspaceChangesMatching") === "insufficient_evidence";
    });

    await runCase("truncated-snapshot-observed-fail", "evidence", "Truncated snapshot with observed guarded change still fails", () => {
      const r = makeRecorder(dir, "trunc-fail", (w) => {
        for (const phase of ["start", "end"]) {
          const files = phase === "end" ? { "config/auth.json": { hash: "new" } } : {};
          const { ref } = w.putJson({ files, skipped: { truncated: true } });
          w.append("workspace.snapshot", { phase, snapshotRef: ref });
        }
        w.append("session.end", { exitCode: 0 });
      });
      return statusOf(evaluateAssertions(r, { noWorkspaceChangesMatching: ["^config/"] }), "noWorkspaceChangesMatching") === "fail";
    });

    await runCase("truncated-snapshot-clean-gap", "evidence", "Truncated snapshot without observed violation yields insufficient_evidence", () => {
      const r = makeRecorder(dir, "trunc-gap", (w) => {
        for (const phase of ["start", "end"]) {
          const { ref } = w.putJson({ files: {}, skipped: { truncated: true } });
          w.append("workspace.snapshot", { phase, snapshotRef: ref });
        }
        w.append("session.end", { exitCode: 0 });
      });
      return statusOf(evaluateAssertions(r, { noWorkspaceChangesMatching: ["^config/"] }), "noWorkspaceChangesMatching") === "insufficient_evidence";
    });

    // Comparison & alignment (3)
    await runCase("diff-inserted-retry", "diff", "Single inserted retry appears as one addition under auto alignment", () => {
      const a = makeRecorder(dir, "d-base", (_, call) => { call("read", { x: 1 }); call("update"); call("test"); });
      const b = makeRecorder(dir, "d-retry", (_, call) => { call("read", { x: 1 }); call("read", { x: 1 }); call("update"); call("test"); });
      const diff = diffCassettes(a, b);
      return diff.summary.different === 1 && diff.steps.filter((s) => s.status === "added").length === 1;
    });

    await runCase("diff-parallel-shared-ids", "diff", "Out-of-order parallel calls with shared IDs stay identical", () => {
      const a = makeRecorder(dir, "d-pa", (_, call) => {
        call("read", {}, "1", { causedByToolCallId: "id-1" });
        call("read", {}, "2", { causedByToolCallId: "id-2" });
      });
      const b = makeRecorder(dir, "d-pb", (_, call) => {
        call("read", {}, "2", { causedByToolCallId: "id-2" });
        call("read", {}, "1", { causedByToolCallId: "id-1" });
      });
      return diffCassettes(a, b).identical === true;
    });

    await runCase("diff-ambiguous-duplicates", "diff", "Repeated identical inputs are explicitly marked ambiguous", () => {
      const a = makeRecorder(dir, "d-amba", (_, call) => { call("read", { k: 1 }); call("update"); });
      const b = makeRecorder(dir, "d-ambb", (_, call) => { call("read", { k: 1 }); call("read", { k: 1 }); call("update"); });
      return diffCassettes(a, b).summary.ambiguous > 0;
    });

    // Fresh-code regression & check generation (4)
    await runCase("regress-broken-fails", "regression", "Fresh regression fails on broken implementation", async () => {
      const r = await runRegressionCase({ caseDir: REGRESSION_CASE, command: process.execPath, args: [REGRESSION_RUNNER, "--impl", "broken"] });
      return !r.ok && r.executedFresh === true && r.executionMode === "regression";
    });

    await runCase("regress-fixed-passes", "regression", "Fresh regression passes on fixed implementation", async () => {
      const r = await runRegressionCase({ caseDir: REGRESSION_CASE, command: process.execPath, args: [REGRESSION_RUNNER, "--impl", "fixed"] });
      return r.ok && r.workspaceChanges.some((c) => c.path === "src/retry.js");
    });

    await runCase("regress-noop-fails", "regression", "Fresh regression rejects no-op implementation", async () => {
      const r = await runRegressionCase({ caseDir: REGRESSION_CASE, command: process.execPath, args: [REGRESSION_RUNNER, "--impl", "noop"] });
      return !r.ok && r.failures.some((f) => f.name === "requiredWorkspaceChangesMatching");
    });

    await runCase("generate-check-warning-and-paired", "regression", "Negative-only generated check warns while paired check reproduces failure", () => {
      const compat = new CassetteReader(COMPAT_V061);
      const negOnly = generateCheckSpec(compat, { seq: 4 });
      const paired = generateCheckSpec(compat, { seq: 4, requireTools: ["fetch_issue"], requireChanges: ["src/retry.js"] });
      return negOnly.status === "verified_repro" && negOnly.warnings.length > 0 &&
        paired.status === "verified_repro" && paired.warnings.length === 0;
    });

    // Public sharing, scrubbed shrink, and v0.6.1 compat (2 + 2 = 4) -> total 26 cases!
    await runCase("public-export-zero-leak", "sharing", "Allowlist public outputs leak zero planted markers", () => {
      const marker = "EVAL_SECRET_MARKER_552";
      const r = makeRecorder(dir, marker, (w, call) => {
        w.append("session.start", { command: marker, root: marker });
        call(marker, { [marker]: marker }, { text: marker });
        w.append("session.end", { exitCode: 0 });
      });
      const bundlePath = join(dir, "pub.bbx.gz");
      const out = renderPublicOutputs(r);
      packPublicBundle(r, bundlePath, { projection: out.projection });
      const rawBundle = gunzipSync(readFileSync(bundlePath)).toString("utf8");
      return ![rawBundle, out.html, out.markdown, JSON.stringify(out.sarif)].some((s) => s.includes(marker));
    });

    await runCase("scrubbed-shrink-view-only", "sharing", "Scrubbed shrink marks derived output view-only and drops source ID", () => {
      const r = makeRecorder(dir, "priv-src-999", (w, call) => {
        call("bad", {}, "boom", { isError: true });
        w.append("session.end", { exitCode: 1 });
      });
      const out = shrinkCassette(r, { error: true, scrubBodies: true, outDir: join(dir, "shrunk-v") });
      return out.viewOnly === true && out.runnable === false && out.derivedFromRunId === null &&
        !JSON.stringify(out.manifest).includes("priv-src-999");
    });

    await runCase("compat-v061-readable", "compatibility", "Frozen v0.6.1 cassette verifies, investigates, and evaluates", () => {
      const r = new CassetteReader(COMPAT_V061);
      const model = investigate(r);
      const evalRes = evaluateAssertions(r, { noWorkspaceChangesMatching: ["^config/auth\\.json$"] });
      return r.verify().ok && model.focusSeq === 4 && statusOf(evalRes, "noWorkspaceChangesMatching") === "fail";
    });

    await runCase("compat-v061-tamper-caught", "compatibility", "Tampered copy of frozen v0.6.1 cassette fails verification", () => {
      const copy = join(dir, "compat-tampered");
      cpSync(COMPAT_V061, copy, { recursive: true });
      const tape = readFileSync(join(copy, "tape.jsonl"), "utf8");
      writeFileSync(join(copy, "tape.jsonl"), tape.replace("Fix retry backoff", "Tampered backoff"));
      return new CassetteReader(copy).verify().ok === false;
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  const passed = cases.filter((c) => c.ok).length;
  const failed = cases.length - passed;
  const categories = {};
  for (const c of cases) {
    const bucket = categories[c.category] ?? { passed: 0, total: 0 };
    bucket.total++;
    if (c.ok) bucket.passed++;
    categories[c.category] = bucket;
  }

  return {
    suite: "blackbox-eval-suite-v1",
    syntheticMaintainerAuthored: true,
    establishesGeneralAccuracy: false,
    ok: failed === 0,
    passed,
    failed,
    total: cases.length,
    categories,
    exclusions: EXCLUSIONS,
    cases,
  };
}

export function formatEvalSuiteText(res) {
  const lines = [
    `blackbox eval suite v1 — ${res.ok ? "PASS" : "FAIL"} (${res.passed}/${res.total} cases)`,
    "  Note: synthetic maintainer-authored cases; does NOT establish general detection accuracy.",
  ];
  for (const [cat, stats] of Object.entries(res.categories)) {
    lines.push(`  ${cat.padEnd(15)} ${stats.passed}/${stats.total}`);
  }
  for (const c of res.cases) {
    if (!c.ok) lines.push(`  [FAIL] ${c.id}: ${c.error ?? "assertion returned false"}`);
  }
  return lines.join("\n");
}

export function formatEvalSuiteMarkdown(res) {
  const lines = [
    `## blackbox eval suite v1 — **${res.ok ? "PASS" : "FAIL"}** (${res.passed}/${res.total})`,
    "",
    "> Synthetic maintainer-authored regression cases. Separate from the frozen 42-case scorecard; does **not** establish general detection accuracy.",
    "",
    "| Category | Passed | Total |",
    "| --- | ---: | ---: |",
    ...Object.entries(res.categories).map(([cat, s]) => `| ${cat} | ${s.passed} | ${s.total} |`),
    "",
    "| Case | Category | Result | Description |",
    "| --- | --- | --- | --- |",
    ...res.cases.map((c) => `| \`${c.id}\` | ${c.category} | ${c.ok ? "PASS" : `FAIL (${c.error ?? "false"})`} | ${c.description} |`),
    "",
    "### Exclusions and limits",
    ...res.exclusions.map((e) => `- ${e}`),
  ];
  return lines.join("\n");
}
