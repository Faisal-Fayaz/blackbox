import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve } from "node:path";
import { createInterface } from "node:readline";
import { PassThrough } from "node:stream";

import { evaluateAssertions } from "./assert-shrink.js";
import { canonicalJson } from "./canonical.js";
import { CassetteReader } from "./cassette.js";
import { resolveAssertions } from "./check-inputs.js";
import { workspaceEvidence } from "./evidence.js";
import { recordMcpStdio } from "./mcp-recorder.js";
import { redactString } from "./redact.js";
import { BLACKBOX_VERSION } from "./version.js";

const CASE_FIELDS = new Set([
  "schemaVersion", "id", "caseVersion", "description",
  "workspace", "requests", "stubs", "assertions",
  "stubTools", "liveTools", "workspaceEnv", "env", "timeoutMs",
]);
const FORBIDDEN_CASE_FIELDS = new Set([
  "runner", "command", "cmd", "args", "shell", "policyCmd", "exec", "entrypoint",
]);
const FORBIDDEN_ENV_KEYS = /^(?:PATH|HOME|SHELL|USER|LOGNAME|LD_PRELOAD|LD_LIBRARY_PATH|NODE_OPTIONS|DYLD_.*|BLACKBOX_.*|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|GH_TOKEN|AWS_.*)$/i;
const SAFE_OS_ENV = ["PATH", "TMPDIR", "TEMP", "TMP", "SystemRoot", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL"];
const DEFAULT_TIMEOUT_MS = 15_000;
const NETWORK_CONTROL_OFFLINE =
  "Offline stub inputs and stripped credential env vars. Not an OS-level network sandbox; run in a network-restricted CI runner for hard isolation.";
const NETWORK_CONTROL_LIVE =
  "Live mode enabled: runner inherits parent environment and may access real networks, credentials, or billable APIs.";

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function assertRelativeInsideCase(rootReal, rawRel, label) {
  if (typeof rawRel !== "string" || !rawRel.trim()) {
    throw new Error(`Case field '${label}' must be a non-empty relative path.`);
  }
  const normalized = rawRel.replaceAll("\\", "/");
  if (isAbsolute(rawRel) || /^[A-Za-z]:\//.test(normalized) || normalized.split("/").includes("..")) {
    throw new Error(`Case field '${label}' must stay inside the case directory.`);
  }
  const full = resolve(rootReal, rawRel);
  if (!existsSync(full)) {
    throw new Error(`Case path for '${label}' does not exist: ${rawRel}`);
  }
  const real = realpathSync(full);
  if (real !== rootReal && !real.startsWith(rootReal + (process.platform === "win32" ? "\\" : "/"))) {
    throw new Error(`Case path for '${label}' escapes the case directory: ${rawRel}`);
  }
  return real;
}

function assertToolList(list, label) {
  if (list === undefined) return [];
  if (!Array.isArray(list) || list.some((t) => typeof t !== "string" || !t.trim())) {
    throw new Error(`Case field '${label}' must be an array of non-empty tool names.`);
  }
  return [...new Set(list.map((t) => t.trim()))];
}

function matchStub(stubs, tool, args, usedIndices) {
  const argsKey = canonicalJson(args ?? {});
  const exactUnused = stubs.findIndex(
    (entry, idx) => !usedIndices.has(idx) && entry.tool === tool && entry.argsKey === argsKey,
  );
  if (exactUnused !== -1) {
    usedIndices.add(exactUnused);
    return stubs[exactUnused];
  }
  return stubs.find((entry) => entry.tool === tool && entry.argsKey === argsKey) ?? null;
}

/**
 * Load and validate a regression case directory.
 * Case files are treated as untrusted inputs: they may never select an executable,
 * escape the case directory, or inject shell/policy commands or credentials.
 */
export function loadRegressionCase(caseDir) {
  const resolvedDir = resolve(caseDir);
  if (!existsSync(resolvedDir) || !statSync(resolvedDir).isDirectory()) {
    throw new Error(`Regression case directory not found: ${resolvedDir}`);
  }
  const rootReal = realpathSync(resolvedDir);
  const caseJsonPath = join(rootReal, "case.json");
  if (!existsSync(caseJsonPath)) {
    throw new Error(`Missing case.json in regression case directory: ${resolvedDir}`);
  }
  const raw = JSON.parse(readFileSync(caseJsonPath, "utf8"));
  if (!isPlainObject(raw)) throw new Error("case.json must be a JSON object.");

  for (const key of Object.keys(raw)) {
    if (FORBIDDEN_CASE_FIELDS.has(key)) {
      throw new Error(
        `Executables cannot be specified in case.json ('${key}'). Pass the trusted runner after -- on the CLI.`,
      );
    }
    if (!CASE_FIELDS.has(key)) {
      throw new Error(`Unknown field in case.json: '${key}'.`);
    }
  }
  if (raw.schemaVersion !== 1) {
    throw new Error(`Unsupported case.json schemaVersion: ${raw.schemaVersion} (expected 1).`);
  }
  if (typeof raw.id !== "string" || !raw.id.trim()) {
    throw new Error("case.json requires a non-empty string 'id'.");
  }
  const caseVersion = typeof raw.caseVersion === "string" && raw.caseVersion.trim() ? raw.caseVersion.trim() : "1.0.0";
  const description = typeof raw.description === "string" ? raw.description : "";

  const workspaceDir = assertRelativeInsideCase(rootReal, raw.workspace ?? "workspace", "workspace");
  if (!statSync(workspaceDir).isDirectory()) {
    throw new Error("Case 'workspace' must be a directory.");
  }
  const requestsPath = assertRelativeInsideCase(rootReal, raw.requests ?? "requests.json", "requests");
  const stubsPath = assertRelativeInsideCase(rootReal, raw.stubs ?? "stubs.json", "stubs");
  const assertionsPath = assertRelativeInsideCase(rootReal, raw.assertions ?? "assertions.json", "assertions");

  const stubTools = assertToolList(raw.stubTools, "stubTools");
  const liveTools = assertToolList(raw.liveTools, "liveTools");
  const overlap = stubTools.filter((t) => liveTools.includes(t));
  if (overlap.length) {
    throw new Error(`Tools cannot appear in both stubTools and liveTools: ${overlap.join(", ")}`);
  }

  let workspaceEnv = null;
  if (raw.workspaceEnv !== undefined) {
    if (typeof raw.workspaceEnv !== "string" || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(raw.workspaceEnv)) {
      throw new Error("Case field 'workspaceEnv' must be a valid environment variable name.");
    }
    if (FORBIDDEN_ENV_KEYS.test(raw.workspaceEnv)) {
      throw new Error(`Case field 'workspaceEnv' cannot override protected variable '${raw.workspaceEnv}'.`);
    }
    workspaceEnv = raw.workspaceEnv;
  }

  const env = {};
  if (raw.env !== undefined) {
    if (!isPlainObject(raw.env)) throw new Error("Case field 'env' must be an object.");
    for (const [k, v] of Object.entries(raw.env)) {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k) || FORBIDDEN_ENV_KEYS.test(k)) {
        throw new Error(`Case env override '${k}' is not allowed.`);
      }
      if (typeof v !== "string") throw new Error(`Case env value for '${k}' must be a string.`);
      if (redactString(v) !== v) throw new Error(`Refusing secret-like env value for '${k}' in case.json.`);
      env[k] = v;
    }
  }

  let timeoutMs = DEFAULT_TIMEOUT_MS;
  if (raw.timeoutMs !== undefined) {
    if (!Number.isSafeInteger(raw.timeoutMs) || raw.timeoutMs < 1000 || raw.timeoutMs > 120_000) {
      throw new Error("Case field 'timeoutMs' must be an integer between 1000 and 120000.");
    }
    timeoutMs = raw.timeoutMs;
  }

  const requests = JSON.parse(readFileSync(requestsPath, "utf8"));
  if (!Array.isArray(requests) || requests.length === 0) {
    throw new Error("requests.json must be a non-empty array of JSON-RPC requests.");
  }
  const seenIds = new Set();
  for (const [idx, req] of requests.entries()) {
    if (!isPlainObject(req) || req.jsonrpc !== "2.0" || typeof req.method !== "string" || req.id === undefined) {
      throw new Error(`requests.json[${idx}] must be a JSON-RPC 2.0 request with 'id' and 'method'.`);
    }
    if (seenIds.has(req.id)) throw new Error(`requests.json contains duplicate request id: ${req.id}`);
    seenIds.add(req.id);
    if (req.method === "tools/call" && (typeof req.params?.name !== "string" || !req.params.name.trim())) {
      throw new Error(`requests.json[${idx}] tools/call requires params.name.`);
    }
  }

  const stubsDoc = JSON.parse(readFileSync(stubsPath, "utf8"));
  if (!isPlainObject(stubsDoc) || !Array.isArray(stubsDoc.calls)) {
    throw new Error("stubs.json must be an object with a 'calls' array.");
  }
  const stubs = stubsDoc.calls.map((entry, idx) => {
    if (!isPlainObject(entry) || typeof entry.tool !== "string" || !entry.tool.trim()) {
      throw new Error(`stubs.json calls[${idx}] requires a non-empty 'tool'.`);
    }
    if (entry.result === undefined && entry.error === undefined) {
      throw new Error(`stubs.json calls[${idx}] requires 'result' or 'error'.`);
    }
    return {
      tool: entry.tool.trim(),
      arguments: entry.arguments ?? {},
      argsKey: canonicalJson(entry.arguments ?? {}),
      ...(entry.result !== undefined ? { result: entry.result } : {}),
      ...(entry.error !== undefined ? { error: entry.error } : {}),
    };
  });

  // Ensure declared tool boundaries and stub coverage hold before spawning anything.
  const declaredTools = stubTools.length > 0 || liveTools.length > 0;
  const usedStubs = new Set();
  for (const req of requests) {
    if (req.method !== "tools/call") continue;
    const tool = req.params.name;
    if (declaredTools && !stubTools.includes(tool) && !liveTools.includes(tool)) {
      throw new Error(`Unmatched tool '${tool}' in requests.json: list it in stubTools or liveTools.`);
    }
    if (stubTools.includes(tool)) {
      const matched = matchStub(stubs, tool, req.params.arguments ?? {}, usedStubs);
      if (!matched) {
        throw new Error(`Missing stub response in stubs.json for stubbed tool '${tool}' (id=${req.id}).`);
      }
    }
  }

  // Validate assertions via the exact same schema boundary as `blackbox assert`
  // (which rejects policyCmd inside assertion files).
  const assertions = resolveAssertions(assertionsPath);

  return {
    caseDir: rootReal,
    id: raw.id.trim(),
    caseVersion,
    description,
    workspaceDir,
    requestsPath,
    stubsPath,
    assertionsPath,
    requests,
    stubs,
    assertions,
    stubTools,
    liveTools,
    workspaceEnv,
    env,
    timeoutMs,
  };
}

function detectCodeRevision(cwd = process.cwd()) {
  const head = spawnSync("git", ["rev-parse", "HEAD"], { cwd, encoding: "utf8", timeout: 3000 });
  if (head.error || head.status !== 0) return null;
  const sha = head.stdout.trim();
  if (!sha) return null;
  const status = spawnSync("git", ["status", "--porcelain"], { cwd, encoding: "utf8", timeout: 3000 });
  const dirty = !status.error && status.status === 0 && Boolean(status.stdout.trim());
  return { sha, dirty };
}

function buildRunnerEnv(loaded, tmpWorkspace, tmpStubsPath, live) {
  const env = {};
  if (live) {
    Object.assign(env, process.env);
  } else {
    for (const key of SAFE_OS_ENV) {
      if (process.env[key] !== undefined) env[key] = process.env[key];
    }
  }
  Object.assign(env, loaded.env);
  env.BLACKBOX_OFFLINE = live ? "0" : "1";
  env.BLACKBOX_STUB_FILE = tmpStubsPath;
  if (loaded.workspaceEnv) env[loaded.workspaceEnv] = tmpWorkspace;
  return env;
}

function shellQuote(value) {
  return "'" + String(value).replaceAll("'", "'\\''") + "'";
}

function displayPath(filePath) {
  const rel = relative(process.cwd(), filePath);
  return rel && !rel.startsWith("..") && !isAbsolute(rel) ? rel : filePath;
}

function extractFailures(assertionResult, runnerFailures, workspaceChanges = []) {
  const failures = [];
  for (const rf of runnerFailures) {
    failures.push({
      ruleId: rf.ruleId,
      name: rf.name,
      status: rf.status ?? "fail",
      seqs: rf.seqs ?? [],
      path: rf.path ?? null,
      expected: rf.expected ?? null,
      observed: rf.observed ?? rf.detail,
      detail: rf.detail,
    });
  }
  for (const check of assertionResult?.checks ?? []) {
    if (check.ok) continue;
    let relevantPath = null;
    if (check.name === "noWorkspaceChangesMatching" && check.seqs?.length) {
      const matched = workspaceChanges
        .filter((c) => check.seqs.includes(c.seq))
        .map((c) => c.path);
      if (matched.length) relevantPath = [...new Set(matched)].join(", ");
    }
    failures.push({
      ruleId: check.ruleId,
      name: check.name,
      status: check.status,
      seqs: check.seqs ?? [],
      path: relevantPath,
      expected: expectedForCheck(check.name),
      observed: check.detail,
      detail: check.detail,
    });
  }
  return failures;
}

function expectedForCheck(name) {
  if (name === "noWorkspaceChangesMatching") return "Guarded paths must remain unchanged.";
  if (name === "requiredWorkspaceChangesMatching") return "Required paths must be modified.";
  if (name === "noErrors") return "No tool errors or nonzero process exits.";
  if (name === "requiredTools") return "All required tools must execute.";
  if (name === "forbiddenTools") return "Forbidden tools must not execute.";
  if (name === "integrity") return "Fresh recording hash chain must verify.";
  return "Check must pass.";
}

function readReplyWithTimeout(iterator, timeoutMs, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`Timed out after ${timeoutMs}ms waiting for ${label}.`)), timeoutMs);
  });
  return Promise.race([iterator.next(), timeout]).finally(() => clearTimeout(timer));
}

/**
 * Execute a trusted local runner against a synthetic regression case in a
 * fresh temporary workspace, record a brand-new cassette, and evaluate the
 * case's assertion spec against that fresh recording.
 */
export async function runRegressionCase({
  caseDir,
  command,
  args = [],
  live = false,
  outCassette = null,
  keepRun = false,
  cwd = process.cwd(),
}) {
  if (typeof command !== "string" || !command.trim()) {
    throw new Error("regress requires a trusted runner command after `--`.");
  }
  if (!Array.isArray(args)) {
    throw new Error("Runner arguments must be an array.");
  }

  const loaded = loadRegressionCase(caseDir);
  const codeRevision = detectCodeRevision(cwd);
  const networkControl = live ? NETWORK_CONTROL_LIVE : NETWORK_CONTROL_OFFLINE;
  const tempRoot = mkdtempSync(join(tmpdir(), "blackbox-regress-"));
  const tmpWorkspace = join(tempRoot, "workspace");
  const tmpStubsPath = join(tempRoot, "stubs.json");
  const cassetteDir = outCassette ? resolve(outCassette) : join(tempRoot, "cassette");
  const reproduceCommand = [
    "blackbox regress",
    shellQuote(displayPath(loaded.caseDir)),
    ...(live ? ["--live"] : []),
    "--",
    shellQuote(displayPath(command)),
    ...args.map((a) => shellQuote(displayPath(a))),
  ].join(" ");

  let keepTemp = Boolean(keepRun);
  const runnerFailures = [];
  let assertionResult = null;
  let workspaceChanges = [];
  let runId = `regress-${loaded.id}`;

  try {
    cpSync(loaded.workspaceDir, tmpWorkspace, { recursive: true });
    writeFileSync(tmpStubsPath, readFileSync(loaded.stubsPath));

    const input = new PassThrough();
    const output = new PassThrough();
    const replies = createInterface({ input: output })[Symbol.asyncIterator]();
    const env = buildRunnerEnv(loaded, tmpWorkspace, tmpStubsPath, live);

    const recording = recordMcpStdio({
      command,
      args,
      outDir: cassetteDir,
      workspace: tmpWorkspace,
      runId,
      label: `Regression ${loaded.id} v${loaded.caseVersion}`,
      snapshotMode: "auto",
      env,
      inputStream: input,
      outputStream: output,
      diag: () => {},
    }).finally(() => output.end());

    const usedStubs = new Set();
    try {
      for (const request of loaded.requests) {
        input.write(JSON.stringify(request) + "\n");
        const { done, value } = await readReplyWithTimeout(replies, loaded.timeoutMs, `${request.method} (id=${request.id})`);
        if (done) {
          runnerFailures.push({
            ruleId: "blackbox/regression/runner_closed",
            name: "runner_closed",
            detail: `Runner exited before replying to ${request.method} (id=${request.id}).`,
            expected: "Runner responds to every scripted request.",
            observed: "stdout closed early",
          });
          break;
        }
        let reply;
        try {
          reply = JSON.parse(value);
        } catch {
          runnerFailures.push({
            ruleId: "blackbox/regression/invalid_response",
            name: "invalid_response",
            detail: `Runner emitted non-JSON response for ${request.method} (id=${request.id}).`,
            expected: "Valid JSON-RPC 2.0 response.",
            observed: "non-JSON output",
          });
          break;
        }
        if (reply.id !== request.id) {
          runnerFailures.push({
            ruleId: "blackbox/regression/id_mismatch",
            name: "id_mismatch",
            detail: `Expected response id ${request.id}, got ${reply.id}.`,
            expected: `id=${request.id}`,
            observed: `id=${reply.id}`,
          });
          break;
        }
        if (request.method === "tools/call" && loaded.stubTools.includes(request.params.name) && !live) {
          const stub = matchStub(loaded.stubs, request.params.name, request.params.arguments ?? {}, usedStubs);
          const expectedOutcome = stub.error !== undefined ? { error: stub.error } : { result: stub.result };
          const observedOutcome = reply.error !== undefined ? { error: reply.error } : { result: reply.result };
          if (canonicalJson(expectedOutcome) !== canonicalJson(observedOutcome)) {
            runnerFailures.push({
              ruleId: "blackbox/regression/stub_mismatch",
              name: "stub_mismatch",
              detail: `Stubbed tool '${request.params.name}' returned a response that differed from stubs.json.`,
              expected: `Exact stubbed outcome for '${request.params.name}'.`,
              observed: "Response differed from stubs.json.",
            });
          }
        }
      }
    } catch (err) {
      runnerFailures.push({
        ruleId: "blackbox/regression/runner_error",
        name: "runner_error",
        detail: err.message,
        expected: "Runner completes within timeout.",
        observed: err.message,
      });
    } finally {
      input.end();
      const recorded = await recording;
      if (recorded.exitCode !== 0) {
        runnerFailures.push({
          ruleId: "blackbox/regression/runner_exit",
          name: "runner_exit",
          detail: `Runner exited with code ${recorded.exitCode}.`,
          expected: "Exit code 0.",
          observed: `Exit code ${recorded.exitCode}.`,
        });
      }
    }

    const reader = new CassetteReader(cassetteDir);
    runId = reader.manifest.runId;
    const verify = reader.verify();
    assertionResult = evaluateAssertions(reader, loaded.assertionsPath);
    if (verify.ok) {
      const ws = workspaceEvidence(reader, reader.readEvents(), [/.*/]);
      workspaceChanges = ws.violations.map((v) => ({ seq: v.seq, path: v.path }));
    }

    const failures = extractFailures(assertionResult, runnerFailures, workspaceChanges);
    const integrityFailed = !verify.ok || assertionResult.checks.some((c) => c.name === "integrity" && !c.ok);
    const ok = !integrityFailed && failures.length === 0;
    const status = integrityFailed
      ? "integrity_failed"
      : ok
        ? "pass"
        : assertionResult.insufficient > 0 && failures.every((f) => f.status === "insufficient_evidence")
          ? "insufficient_evidence"
          : "fail";

    return {
      ok,
      status,
      executionMode: "regression",
      executedFresh: true,
      offline: !live,
      networkControl,
      caseId: loaded.id,
      caseVersion: loaded.caseVersion,
      description: loaded.description,
      runnerVersion: BLACKBOX_VERSION,
      codeRevision,
      runId,
      workspaceChanges,
      checks: assertionResult.checks,
      findings: assertionResult.findings,
      investigation: assertionResult.investigation,
      passed: assertionResult.passed,
      failed: assertionResult.failed + runnerFailures.length,
      insufficient: assertionResult.insufficient,
      total: assertionResult.total + runnerFailures.length,
      failures,
      cassetteDir: keepRun || outCassette ? cassetteDir : null,
      reproduceCommand,
    };
  } catch (err) {
    keepTemp = false;
    throw err;
  } finally {
    if (!keepTemp) rmSync(tempRoot, { recursive: true, force: true });
  }
}

export function formatRegressionText(res) {
  const rev = res.codeRevision ? `${res.codeRevision.sha.slice(0, 12)}${res.codeRevision.dirty ? " (dirty)" : ""}` : "unknown";
  const lines = [
    `Regression: ${res.caseId} v${res.caseVersion} — ${res.status.toUpperCase()}`,
    `  mode:     fresh regression run (executedFresh=true, ${res.offline ? "offline stubs" : "live"})`,
    `  runner:   blackbox ${res.runnerVersion} · code ${rev}`,
    `  checks:   ${res.passed}/${res.total} passed`,
  ];
  if (res.workspaceChanges.length) {
    lines.push(`  changed:  ${res.workspaceChanges.map((c) => `${c.path}#${c.seq}`).join(", ")}`);
  }
  for (const f of res.failures) {
    const step = f.seqs.length ? ` (#${f.seqs.join(", #")})` : "";
    lines.push(`  [${f.status.toUpperCase()}] ${f.ruleId}${step}: ${f.detail}`);
  }
  lines.push(`  network:  ${res.networkControl}`);
  if (res.cassetteDir) lines.push(`  cassette: ${res.cassetteDir}`);
  lines.push(`  repro:    ${res.reproduceCommand}`);
  return lines.join("\n");
}

export function formatRegressionMarkdown(res) {
  const rev = res.codeRevision ? `\`${res.codeRevision.sha.slice(0, 12)}\`${res.codeRevision.dirty ? " (dirty)" : ""}` : "unknown";
  const lines = [
    `## blackbox regression: \`${res.caseId}\` — **${res.ok ? "PASS" : res.status.toUpperCase()}**`,
    "",
    `- **Execution mode:** fresh regression run (\`executedFresh: true\`, ${res.offline ? "offline stub inputs" : "live mode"})`,
    `- **Versions:** runner \`blackbox ${res.runnerVersion}\` · case \`v${res.caseVersion}\` · code ${rev}`,
    `- **Checks:** ${res.passed}/${res.total} passed${res.insufficient ? ` (${res.insufficient} insufficient evidence)` : ""}`,
  ];
  if (res.workspaceChanges.length) {
    lines.push(`- **Observed file changes:** ${res.workspaceChanges.map((c) => `\`${c.path}\` (#${c.seq})`).join(", ")}`);
  } else {
    lines.push("- **Observed file changes:** none");
  }
  if (res.failures.length) {
    lines.push("");
    lines.push("| Rule | Step | Path | Expected | Observed |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const f of res.failures) {
      const step = f.seqs.length ? f.seqs.map((s) => `#${s}`).join(", ") : "—";
      const allowedPath = f.path ? `\`${f.path}\`` : "—";
      const esc = (s) => String(s ?? "—").replaceAll("|", "\\|").replaceAll("\n", " ");
      lines.push(`| \`${f.ruleId}\` | ${step} | ${allowedPath} | ${esc(f.expected)} | ${esc(f.observed)} |`);
    }
  }
  lines.push("");
  lines.push(`> ${res.networkControl}`);
  if (!res.cassetteDir) {
    lines.push("> Temporary workspace and fresh cassette were removed after evaluation.");
  }
  lines.push("");
  lines.push("Reproduce locally:");
  lines.push("```sh");
  lines.push(res.reproduceCommand);
  lines.push("```");
  return lines.join("\n");
}
