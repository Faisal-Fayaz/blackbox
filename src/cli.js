import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import { evaluateAssertions, formatAssertionsText, shrinkCassette } from "./assert-shrink.js";
import { formatBenchMarkdown, formatBenchText, runBench } from "./bench.js";
import { packCassette, unpackCassette } from "./bundle.js";
import { CassetteReader, listCassettes } from "./cassette.js";
import { generateCompletions } from "./completions.js";
import { generateHookConfig, wrapMcpConfig } from "./config-wrap.js";
import { formatDoctorText, runDoctor } from "./doctor.js";
import { buildBranchTree, forkReplaySession, formatBranchTreeText } from "./fork-engine.js";
import { exportAtif, exportEvalsJsonl, findLatestLocalSession, importSessionFile } from "./formats.js";
import { importToolwallLog, recordHookEvent } from "./hook-recorder.js";
import { exportTooldriftSnapshot, exportToolwallLog } from "./interop.js";
import { runWithRecording } from "./launcher.js";
import { startLlmRecorder } from "./llm-recorder.js";
import { startMcpHttpRecorder } from "./mcp-http-recorder.js";
import { recordMcpStdio } from "./mcp-recorder.js";
import { runBlackboxMcpServer } from "./mcp-server.js";
import { exportOtelOtlp, pushOtelOtlp } from "./otel.js";
import { diffCassettes, runCounterfactualReplay } from "./replay-engine.js";
import { runReplayMcpServer, startReplayLlmServer } from "./replay-servers.js";
import { classifyJsonFile, defaultRunsRoot, resolveRunRef } from "./resolve-run.js";
import { recordCombinedSession } from "./session-recorder.js";
import { generateSigningKeypair, signCassette, verifyCassetteSignature } from "./signing.js";
import {
  formatDiffMarkdown,
  formatDiffText,
  formatIncidentMarkdown,
  formatInspectText,
  formatReplayMarkdown,
  formatReplayText,
  formatVerifyText,
  renderHtmlReport,
} from "./report.js";
import { analyzeTaint, formatSarif, formatTaintMarkdown, formatTaintText } from "./taint.js";
import { formatScorecardMarkdown, formatScorecardText, runScorecard } from "./scorecard.js";
import { watchCassette } from "./watch.js";
import { restoreWorkspaceSnapshot } from "./workspace.js";

const HELP = `blackbox — Record, inspect, check, and replay AI agent runs

Everyday commands:
  blackbox rec -- <cmd> [args...]        Record an MCP server (auto-saves run)
  blackbox rec --llm <url> -- <cmd>      Record an agent with LLM proxy injected
  blackbox ls                            List recorded runs (numbered)
  blackbox show [run]                    Timeline + integrity + taint (default: last)
  blackbox check [run] [policy.json]     Pass/fail gate (integrity + taint + optional policy)
  blackbox replay [run] [file.json]      Replay with a policy or intervention recipe
  blackbox open [run] [file.json]        Generate HTML report (add --launch to open browser)
  blackbox setup                         Check environment and show MCP/hook setup

Tip: [run] defaults to \`last\`, or takes a number from \`ls\`, a run ID prefix, or a path.
Run \`blackbox help all\` for fork, diff, shrink, pack, bench, mcp, export, and more.
`;

const HELP_ALL = `${HELP}
Advanced commands:
  blackbox run [--llm-target <url>] [--openai-target <url>] [--anthropic-target <url>] [--workspace <dir>] [--snapshot auto|none] [--out <dir>] [--label <text>] [--no-redact] [--redact-pii] -- <agent-cmd> [args...]
  blackbox record --llm-target <url> [--llm-port <n>] [--llm-url-file <path>] [--workspace <dir>] [--snapshot auto|always|none] [--out <dir>] [--label <text>] [--no-redact] [--redact-pii] -- <mcp-cmd> [args...]
  blackbox record-mcp [--out <dir>] [--workspace <dir>] [--snapshot auto|always|none] [--label <text>] [--no-redact] [--redact-pii] -- <cmd> [args...]
  blackbox record-mcp-http --target <url> [--port <n>] [--host <addr>] [--workspace <dir>] [--snapshot auto|always|none] [--out <dir>] [--label <text>] [--no-redact] [--redact-pii]
  blackbox record-llm --target <url> [--port <n>] [--host <addr>] [--out <dir>] [--label <text>] [--no-redact] [--redact-pii]
  blackbox record-hook [--agent <name>] [--out <dir>] [--session <id>] [--append] [--no-redact] [--redact-pii]
  blackbox wrap-config <mcp.json> [--out <file> | --in-place] [--workspace <dir>] [--out-root <dir>] [--only <a,b>] [--unwrap]
  blackbox install-hooks --agent <claude-code|cursor|codex> [--out <file>] [--session <id>]
  blackbox import <file> | --latest [auto|claude-code|codex] [--format auto|claude-code|codex|atif|toolwall] [--out <dir>] [--label <text>] [--no-redact] [--redact-pii]
  blackbox export <atif|otel|evals|md|tooldrift|toolwall> [run] [--out <file>] [--push <otlp-url>] [--header k=v]
  blackbox keygen [--out <dir>]
  blackbox sign [run] --key <priv.pem>
  blackbox watch [run] [--from-start]
  blackbox fork [run] --at <seq> [--intervene <recipe.json>] [--out <dir>] [--sandbox <dir>] [--llm-target <url>] [-- <live-mcp-cmd> [args...]]
  blackbox branches [--root <dir>] [--format text|json]
  blackbox replay-mcp [run] [--mode strict|fuzzy] [--intervene <recipe.json>]
  blackbox replay-llm [run] [--port <n>] [--host <addr>] [--mode fifo|strict]
  blackbox diff <runA> <runB> [--format text|markdown|json] [--fail-on-diff]
  blackbox taint [run] [--format text|markdown|json|sarif] [--min-severity medium|high|critical] [--fail-on-taint]
  blackbox assert [run] --spec <assertions.json> [--format text|json]
  blackbox shrink [run] [--policy <policy.json>] [--policy-cmd <cmd>] [--taint] [--error] [--out <dir>]
  blackbox pack [run] --out <bundle.bbx.gz> [--scrub-bodies]
  blackbox unpack <bundle.bbx.gz> --out <dir> [--force]
  blackbox verify [run] [--pubkey <pub.pem>]
  blackbox inspect [run] [--format text|json]
  blackbox restore [run] [--seq <n>] [--before] --out <dir> [--force]
  blackbox report [run] [--intervene <recipe.json>] [--policy <policy.json>] [--policy-cmd <cmd>] [--branch <runB>] [--out <report.html>]
  blackbox export-tooldrift [run] [--which first|last|<seq>] [--out <snapshot.json>]
  blackbox export-toolwall [run] [--out <decisions.jsonl>]
  blackbox bench <run1> [run2...] [--spec <assertions.json>] [--prices <prices.json>] [--format text|markdown|json]
  blackbox mcp [--root <runs-dir>]
  blackbox scorecard [--format text|markdown|json]
  blackbox doctor [--root <dir>] [--format text|json]
  blackbox completions <bash|zsh|fish>
  blackbox list [--root <dir>]
`;

export function parseArgs(argv) {
  const dashIdx = argv.indexOf("--");
  const head = dashIdx === -1 ? argv : argv.slice(0, dashIdx);
  const rest = dashIdx === -1 ? [] : argv.slice(dashIdx + 1);

  const positionals = [];
  const flags = {};
  const setFlag = (key, val) => {
    if (key === "header") {
      if (!Array.isArray(flags.header)) flags.header = [];
      flags.header.push(val);
    } else {
      flags[key] = val;
    }
  };
  for (let i = 0; i < head.length; i++) {
    const tok = head[i];
    if (tok.startsWith("--")) {
      const eq = tok.indexOf("=");
      if (eq !== -1) {
        setFlag(tok.slice(2, eq), tok.slice(eq + 1));
      } else {
        const key = tok.slice(2);
        const next = head[i + 1];
        if (next !== undefined && !next.startsWith("--")) {
          setFlag(key, next);
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (tok === "-h") {
      flags.help = true;
    } else {
      positionals.push(tok);
    }
  }
  return { command: positionals[0] ?? null, args: positionals.slice(1), flags, rest };
}

export async function main(argv) {
  const parsed = parseArgs(argv);
  if (!parsed.command || parsed.flags.help || parsed.command === "help") {
    const showAll = parsed.args[0] === "all" || Boolean(parsed.flags.all);
    process.stdout.write(showAll ? HELP_ALL : HELP);
    return parsed.command || parsed.flags.help ? 0 : 1;
  }

  try {
    switch (parsed.command) {
      case "rec":
        return await cmdRec(parsed);
      case "ls":
      case "list":
        return cmdList(parsed);
      case "show":
        return cmdShow(parsed);
      case "check":
        return cmdCheck(parsed);
      case "open":
        return cmdOpen(parsed);
      case "setup":
        return cmdSetup(parsed);
      case "watch":
        return await cmdWatch(parsed);
      case "export":
        return await cmdExport(parsed);
      case "keygen":
        return cmdKeygen(parsed);
      case "sign":
        return cmdSign(parsed);
      case "run":
        return await cmdRun(parsed);
      case "record":
        return await cmdRecord(parsed);
      case "record-mcp":
        return await cmdRecordMcp(parsed);
      case "record-mcp-http":
        return await cmdRecordMcpHttp(parsed);
      case "record-llm":
        return await cmdRecordLlm(parsed);
      case "record-hook":
        return await cmdRecordHook(parsed);
      case "wrap-config":
        return cmdWrapConfig(parsed);
      case "install-hooks":
        return cmdInstallHooks(parsed);
      case "import":
        return cmdImport(parsed);
      case "verify":
        return cmdVerify(parsed);
      case "inspect":
        return cmdInspect(parsed);
      case "restore":
        return cmdRestore(parsed);
      case "replay":
        return cmdReplay(parsed);
      case "fork":
        return await cmdFork(parsed);
      case "branches":
        return cmdBranches(parsed);
      case "replay-mcp":
        return await cmdReplayMcp(parsed);
      case "replay-llm":
        return await cmdReplayLlm(parsed);
      case "diff":
        return cmdDiff(parsed);
      case "taint":
        return cmdTaint(parsed);
      case "assert":
        return cmdAssert(parsed);
      case "shrink":
        return cmdShrink(parsed);
      case "pack":
        return cmdPack(parsed);
      case "unpack":
        return cmdUnpack(parsed);
      case "report":
        return cmdReport(parsed);
      case "export-tooldrift":
        return cmdExportTooldrift(parsed);
      case "export-toolwall":
        return cmdExportToolwall(parsed);
      case "bench":
        return cmdBench(parsed);
      case "mcp":
        return await cmdMcp(parsed);
      case "scorecard":
        return cmdScorecard(parsed);
      case "doctor":
        return cmdDoctor(parsed);
      case "completions":
        return cmdCompletions(parsed);
      default:
        process.stderr.write(`Unknown command: ${parsed.command}\n\n${HELP}`);
        return 1;
    }
  } catch (err) {
    process.stderr.write(`[blackbox] error: ${err.message}\n`);
    return 1;
  }
}

async function cmdRun({ flags, rest }) {
  if (rest.length === 0) throw new Error("run requires a command after `--`.");
  const result = await runWithRecording({
    command: rest[0],
    args: rest.slice(1),
    llmTarget: strFlag(flags["llm-target"]),
    openaiTarget: strFlag(flags["openai-target"]),
    anthropicTarget: strFlag(flags["anthropic-target"]),
    outDir: strFlag(flags.out),
    workspace: strFlag(flags.workspace) ?? process.cwd(),
    snapshotMode: strFlag(flags.snapshot) ?? "auto",
    label: strFlag(flags.label),
    redact: !flags["no-redact"],
    redactPii: Boolean(flags["redact-pii"]),
  });
  process.stderr.write(
    `[blackbox] saved cassette: ${result.dir} (${result.manifest.eventCount} events, root ${result.manifest.rootHash.slice(0, 12)})\n`,
  );
  return result.exitCode;
}

async function cmdRecordMcpHttp({ flags }) {
  const target = strFlag(flags.target);
  if (!target) throw new Error("record-mcp-http requires --target <url>.");
  const proxy = await startMcpHttpRecorder({
    target,
    port: flags.port !== undefined ? Number(flags.port) : 0,
    host: strFlag(flags.host) ?? "127.0.0.1",
    outDir: strFlag(flags.out),
    workspace: strFlag(flags.workspace),
    snapshotMode: strFlag(flags.snapshot) ?? "auto",
    label: strFlag(flags.label),
    redact: !flags["no-redact"],
    redactPii: Boolean(flags["redact-pii"]),
  });
  process.stdout.write(`${proxy.url}\n`);
  await waitForSignal();
  const manifest = await proxy.close();
  process.stderr.write(
    `[blackbox] saved MCP HTTP cassette: ${proxy.dir} (${manifest.eventCount} events, root ${manifest.rootHash.slice(0, 12)})\n`,
  );
  return 0;
}

function cmdWrapConfig({ args, flags }) {
  const configPath = args[0];
  if (!configPath) throw new Error("wrap-config requires <mcp.json>.");
  const full = resolve(configPath);
  const original = JSON.parse(readFileSync(full, "utf8"));
  const result = wrapMcpConfig(original, {
    outRoot: strFlag(flags["out-root"]) ?? ".blackbox/runs",
    workspace: strFlag(flags.workspace),
    only: strFlag(flags.only),
    unwrap: Boolean(flags.unwrap),
  });
  const json = `${JSON.stringify(result.config, null, 2)}\n`;
  if (flags["in-place"]) {
    writeFileSync(full, json, "utf8");
    process.stderr.write(`[blackbox] updated ${full} (${result.changes.length} server(s) checked)\n`);
  } else if (flags.out) {
    const outPath = resolve(strFlag(flags.out));
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, json, "utf8");
    process.stderr.write(`[blackbox] wrote ${outPath} (${result.changes.length} server(s) checked)\n`);
  } else {
    process.stdout.write(json);
  }
  return 0;
}

function cmdInstallHooks({ flags }) {
  const agent = strFlag(flags.agent) ?? "claude-code";
  const snippet = generateHookConfig(agent, {
    outDir: strFlag(flags.out),
    session: strFlag(flags.session),
  });
  process.stdout.write(`${JSON.stringify(snippet, null, 2)}\n`);
  return 0;
}

async function cmdRecord({ flags, rest }) {
  const llmTarget = strFlag(flags["llm-target"]);
  if (!llmTarget) throw new Error("record requires --llm-target <url>.");
  if (rest.length === 0) throw new Error("record requires an MCP command after `--`.");

  const result = await recordCombinedSession({
    llmTarget,
    llmPort: flags["llm-port"] !== undefined ? Number(flags["llm-port"]) : 0,
    llmHost: strFlag(flags["llm-host"]) ?? "127.0.0.1",
    llmUrlFile: strFlag(flags["llm-url-file"]),
    command: rest[0],
    args: rest.slice(1),
    outDir: strFlag(flags.out),
    workspace: strFlag(flags.workspace),
    snapshotMode: strFlag(flags.snapshot) ?? "auto",
    label: strFlag(flags.label),
    redact: !flags["no-redact"],
    redactPii: Boolean(flags["redact-pii"]),
  });
  process.stderr.write(
    `[blackbox] saved combined cassette: ${result.dir} (${result.manifest.eventCount} events, root ${result.manifest.rootHash.slice(0, 12)})\n`,
  );
  return result.exitCode;
}

async function cmdRecordMcp({ flags, rest }) {
  if (rest.length === 0) {
    throw new Error("record-mcp requires an upstream command after `--`.");
  }
  const result = await recordMcpStdio({
    command: rest[0],
    args: rest.slice(1),
    outDir: strFlag(flags.out),
    workspace: strFlag(flags.workspace),
    snapshotMode: strFlag(flags.snapshot) ?? "auto",
    label: strFlag(flags.label),
    redact: !flags["no-redact"],
    redactPii: Boolean(flags["redact-pii"]),
  });
  process.stderr.write(
    `[blackbox] saved cassette: ${result.dir} (${result.manifest.eventCount} events, root ${result.manifest.rootHash.slice(0, 12)})\n`,
  );
  return result.exitCode;
}

async function cmdRecordLlm({ flags }) {
  const target = strFlag(flags.target);
  if (!target) throw new Error("record-llm requires --target <url>.");
  const proxy = await startLlmRecorder({
    target,
    port: flags.port !== undefined ? Number(flags.port) : 0,
    host: strFlag(flags.host) ?? "127.0.0.1",
    outDir: strFlag(flags.out),
    label: strFlag(flags.label),
    redact: !flags["no-redact"],
    redactPii: Boolean(flags["redact-pii"]),
  });
  process.stdout.write(`${proxy.url}\n`);
  await waitForSignal();
  const manifest = await proxy.close();
  process.stderr.write(
    `[blackbox] saved cassette: ${proxy.dir} (${manifest.eventCount} events, root ${manifest.rootHash.slice(0, 12)})\n`,
  );
  return 0;
}

async function cmdRecordHook({ flags }) {
  const raw = readFileSync(0, "utf8");
  const payload = JSON.parse(raw);
  const res = recordHookEvent({
    payload,
    agent: strFlag(flags.agent) ?? "generic",
    outDir: strFlag(flags.out),
    sessionId: strFlag(flags.session),
    append: Boolean(flags.append),
    redact: !flags["no-redact"],
    redactPii: Boolean(flags["redact-pii"]),
  });
  process.stderr.write(
    `[blackbox] ${res.appended ? "appended hook event" : "saved hook cassette"}: ${res.dir} (seq #${res.seq})\n`,
  );
  return 0;
}

function cmdImport({ args, flags }) {
  const toolwallPath = strFlag(flags.toolwall);
  if (toolwallPath) {
    const res = importToolwallLog({
      logPath: toolwallPath,
      outDir: strFlag(flags.out),
      label: strFlag(flags.label),
      redact: !flags["no-redact"],
      redactPii: Boolean(flags["redact-pii"]),
    });
    process.stdout.write(
      `Imported ${res.imported} decision(s) (${res.skipped} skipped) -> ${res.dir}\n`,
    );
    return 0;
  }
  let filePath = args[0] ?? strFlag(flags.file);
  let format = strFlag(flags.format) ?? "auto";
  if (flags.latest) {
    const agent = typeof flags.latest === "string" ? flags.latest : (format !== "auto" ? format : "auto");
    const found = findLatestLocalSession(agent);
    filePath = found.path;
    if (format === "auto") format = found.format;
    process.stderr.write(`[blackbox] found latest ${found.format} session: ${filePath}\n`);
  }
  if (!filePath) {
    throw new Error("import requires <file> (claude-code, codex, atif, toolwall), --latest, or --toolwall <log.jsonl>.");
  }
  const res = importSessionFile({
    filePath,
    format,
    outDir: strFlag(flags.out),
    label: strFlag(flags.label),
    redact: !flags["no-redact"],
    redactPii: Boolean(flags["redact-pii"]),
  });
  process.stdout.write(`Imported ${res.imported} ${res.format} event(s) -> ${res.dir}\n`);
  return 0;
}

async function cmdExport({ args, flags }) {
  const kind = args[0];
  if (!kind) {
    throw new Error("export requires <atif|otel|evals|md|tooldrift|toolwall> [run].");
  }
  const runRef = args[1] ?? strFlag(flags.cassette);
  const reader = openRun(runRef, flags);
  const outPath = strFlag(flags.out) ? resolve(strFlag(flags.out)) : null;

  const writeOut = (text, note) => {
    if (outPath) {
      mkdirSync(dirname(outPath), { recursive: true });
      writeFileSync(outPath, text, "utf8");
      process.stderr.write(`[blackbox] ${note} -> ${outPath}\n`);
    } else {
      process.stdout.write(text);
    }
  };

  if (kind === "atif") {
    const doc = exportAtif(reader);
    writeOut(`${JSON.stringify(doc, null, 2)}\n`, `exported ATIF (${doc.steps.length} steps)`);
    return 0;
  }
  if (kind === "otel") {
    const pushUrl = strFlag(flags.push);
    if (pushUrl) {
      const headers = parseHeadersList(flags.header);
      const res = await pushOtelOtlp(reader, pushUrl, headers);
      process.stdout.write(`Pushed ${res.spanCount} span(s) to ${pushUrl} (HTTP ${res.status})\n`);
      return 0;
    }
    const doc = exportOtelOtlp(reader);
    writeOut(`${JSON.stringify(doc, null, 2)}\n`, `exported OTLP (${doc.resourceSpans[0].scopeSpans[0].spans.length} spans)`);
    return 0;
  }
  if (kind === "evals") {
    const doc = exportEvalsJsonl(reader);
    writeOut(doc.jsonl, `exported ${doc.count} eval row(s)`);
    return 0;
  }
  if (kind === "md" || kind === "markdown") {
    const md = `${formatIncidentMarkdown(reader)}\n`;
    writeOut(md, "exported incident summary");
    return 0;
  }
  if (kind === "tooldrift") {
    return cmdExportTooldrift({ args: runRef ? [runRef] : [], flags });
  }
  if (kind === "toolwall") {
    return cmdExportToolwall({ args: runRef ? [runRef] : [], flags });
  }
  throw new Error(`Unsupported export format: ${kind} (expected atif|otel|evals|md|tooldrift|toolwall).`);
}

function cmdKeygen({ flags }) {
  const res = generateSigningKeypair(strFlag(flags.out) ?? ".blackbox/keys");
  process.stdout.write(
    `Generated Ed25519 keypair (fingerprint ${res.fingerprint}):\n  private: ${res.privateKeyPath}\n  public:  ${res.publicKeyPath}\n`,
  );
  return 0;
}

function cmdSign({ args, flags }) {
  const key = strFlag(flags.key);
  if (!key) throw new Error("sign requires --key <private.pem>.");
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const res = signCassette(reader, key);
  process.stdout.write(
    `Signed ${res.runId} (root ${res.rootHash.slice(0, 12)}, key ${res.publicKeyFingerprint}) -> ${res.sigPath}\n`,
  );
  return 0;
}

async function cmdWatch({ args, flags }) {
  const dir = resolveRunRef(args[0] ?? strFlag(flags.cassette), strFlag(flags.root));
  await watchCassette(dir, { fromStart: Boolean(flags["from-start"]) });
  return 0;
}

function openRun(ref, flags = {}) {
  return new CassetteReader(resolveRunRef(ref, strFlag(flags.root)));
}

async function cmdRec({ flags, rest }) {
  const httpUrl = strFlag(flags.http);
  const llmUrl = strFlag(flags.llm) ?? strFlag(flags["llm-target"]);
  const ws = strFlag(flags.ws) ?? strFlag(flags.workspace);

  if (httpUrl) {
    return cmdRecordMcpHttp({
      flags: { ...flags, target: httpUrl, ...(ws ? { workspace: ws } : {}) },
    });
  }
  if (llmUrl && rest.length === 0) {
    return cmdRecordLlm({ flags: { ...flags, target: llmUrl } });
  }
  if (llmUrl && rest.length > 0) {
    return cmdRun({
      flags: { ...flags, "llm-target": llmUrl, ...(ws ? { workspace: ws } : {}) },
      rest,
    });
  }
  if (rest.length === 0) {
    throw new Error(
      "Usage: blackbox rec -- <mcp-cmd> [args...]  (or --http <url>, or --llm <url> [-- <agent-cmd>])",
    );
  }
  return cmdRecordMcp({ flags: { ...flags, ...(ws ? { workspace: ws } : {}) }, rest });
}

function cmdShow({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  if (flags.html) {
    return cmdOpen({ args, flags });
  }
  const format = flags.md ? "markdown" : (strFlag(flags.format) ?? "text");
  if (format === "markdown" || format === "md") {
    process.stdout.write(`${formatIncidentMarkdown(reader)}\n`);
    return reader.verify().ok ? 0 : 2;
  }
  const verify = reader.verify();
  if (format === "json") {
    const taint = verify.ok ? analyzeTaint(reader) : null;
    process.stdout.write(
      `${JSON.stringify({ manifest: reader.manifest, verify, taint, events: reader.readEvents() }, null, 2)}\n`,
    );
    return verify.ok ? 0 : 2;
  }
  process.stdout.write(`${formatInspectText(reader)}\n\n`);
  process.stdout.write(`Integrity: ${verify.ok ? "VERIFIED" : `TAMPERED (${verify.errors.join("; ")})`}\n`);
  if (verify.ok) {
    const taint = analyzeTaint(reader);
    process.stdout.write(
      `Taint:     ${taint.tainted ? `TAINTED (${taint.findingCount} finding(s))` : "CLEAN"}\n`,
    );
    for (const f of taint.findings.slice(0, 5)) {
      const owaspTag = f.owasp?.length ? ` [${f.owasp.join(",")}]` : "";
      process.stdout.write(`  [${f.severity.toUpperCase()}]${owaspTag} ${f.summary}\n`);
    }
  }
  return verify.ok ? 0 : 2;
}

function cmdCheck({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const specFile = args[1] ?? strFlag(flags.spec) ?? strFlag(flags.policy);
  const spec = { verifyIntegrity: true, noTaint: true };
  if (specFile) {
    const classified = classifyJsonFile(specFile);
    if (classified.kind === "policy") {
      spec.policyPath = classified.path;
    } else if (classified.kind === "assertions") {
      Object.assign(spec, classified.data);
    } else {
      const report = runCounterfactualReplay(reader, classified.path);
      process.stdout.write(`${formatReplayText(report)}\n`);
      if (!report.ok) return 2;
      return report.diverged ? 3 : 0;
    }
  }
  if (strFlag(flags["policy-cmd"])) spec.policyCmd = strFlag(flags["policy-cmd"]);
  const res = evaluateAssertions(reader, spec);
  const format = strFlag(flags.format) ?? "text";
  if (format === "json") {
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  } else if (format === "sarif") {
    const taint = reader.verify().ok ? analyzeTaint(reader) : { findings: [] };
    process.stdout.write(
      `${JSON.stringify(formatSarif(reader.manifest.runId, taint.findings ?? [], { checkResult: res }), null, 2)}\n`,
    );
  } else {
    process.stdout.write(`${formatAssertionsText(res)}\n`);
  }
  return res.ok ? 0 : 5;
}

function cmdOpen({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const recipeInput = buildRecipeInput(flags, args[1]);
  const replayReport = recipeInput ? runCounterfactualReplay(reader, recipeInput) : null;
  const html = renderHtmlReport(reader, replayReport);
  const outPath = resolve(strFlag(flags.out) ?? join(reader.dir, "report.html"));
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, html, "utf8");
  process.stdout.write(`${outPath}\n`);
  if (flags.launch) {
    const opener = process.platform === "darwin" ? "open" : process.platform === "win32" ? "cmd" : "xdg-open";
    const openArgs = process.platform === "win32" ? ["/c", "start", "", outPath] : [outPath];
    spawnSync(opener, openArgs, { stdio: "ignore" });
  }
  return 0;
}

function cmdSetup({ flags }) {
  const doc = runDoctor({ rootDir: strFlag(flags.root) });
  process.stdout.write(`${formatDoctorText(doc)}\n\n`);
  const candidates = [".mcp.json", ".cursor/mcp.json", "mcp.json"].filter((p) => existsSync(resolve(p)));
  if (candidates.length > 0) {
    process.stdout.write("Detected MCP config(s):\n");
    for (const c of candidates) {
      process.stdout.write(`  blackbox wrap-config ${c} --in-place\n`);
    }
  } else {
    process.stdout.write("Wrap any MCP config:\n  blackbox wrap-config .mcp.json --in-place\n");
  }
  process.stdout.write("\nAgent hook snippets:\n  blackbox install-hooks --agent claude-code\n  blackbox install-hooks --agent cursor\n  blackbox install-hooks --agent codex\n");
  return doc.ok ? 0 : 1;
}

function cmdVerify({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const pubkey = strFlag(flags.pubkey);
  if (pubkey) {
    const sigRes = verifyCassetteSignature(reader, pubkey);
    if (sigRes.ok) {
      process.stdout.write(
        `OK  ${reader.dir} (signed)\n    events:      ${sigRes.eventCount}\n    rootHash:    ${sigRes.rootHash}\n    fingerprint: ${sigRes.publicKeyFingerprint}\n`,
      );
      return 0;
    }
    process.stdout.write(`FAIL ${reader.dir}\n${sigRes.errors.map((e) => `    - ${e}`).join("\n")}\n`);
    return 2;
  }
  const result = reader.verify();
  process.stdout.write(`${formatVerifyText(reader.dir, result)}\n`);
  return result.ok ? 0 : 2;
}

function cmdInspect({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const format = strFlag(flags.format) ?? "text";
  if (format === "json") {
    process.stdout.write(
      `${JSON.stringify({ manifest: reader.manifest, verify: reader.verify(), events: reader.readEvents() }, null, 2)}\n`,
    );
  } else {
    process.stdout.write(`${formatInspectText(reader)}\n`);
  }
  return 0;
}

function buildRecipeInput(flags, positionalFile = null) {
  const intervene = strFlag(flags.intervene);
  const policyPath = strFlag(flags.policy);
  const policyCmd = strFlag(flags["policy-cmd"]);
  if (intervene) return intervene;
  if (policyCmd) {
    return {
      name: `policy-cmd:${policyCmd.slice(0, 48)}`,
      interventions: [{ type: "swap_policy", policyCmd }],
    };
  }
  if (policyPath) {
    return {
      name: `policy:${policyPath}`,
      interventions: [{ type: "swap_policy", policyPath: resolve(policyPath) }],
    };
  }
  if (positionalFile) {
    const classified = classifyJsonFile(positionalFile);
    if (classified.kind === "policy") {
      return {
        name: `policy:${positionalFile}`,
        interventions: [{ type: "swap_policy", policyPath: classified.path }],
      };
    }
    return classified.path;
  }
  return null;
}

function cmdRestore({ args, flags }) {
  const outDir = strFlag(flags.out);
  if (!outDir) throw new Error("restore requires --out <dir>.");
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const seq = flags.seq !== undefined ? Number(flags.seq) : null;
  const res = restoreWorkspaceSnapshot(reader, {
    seq,
    before: Boolean(flags.before),
    outDir,
    force: Boolean(flags.force),
  });
  process.stdout.write(
    `Restored ${res.restoredCount} file(s) from seq #${res.snapshotSeq} (${res.source}) -> ${res.outDir}\n`,
  );
  if (res.skipped.length > 0) {
    process.stdout.write(`Skipped ${res.skipped.length} excluded/unstored file(s)\n`);
  }
  return 0;
}

function cmdReplay({ args, flags }) {
  const hasCassetteFlag = Boolean(strFlag(flags.cassette));
  const runRef = strFlag(flags.cassette) ?? args[0];
  const positionalSpec = hasCassetteFlag ? args[0] : args[1];
  const reader = openRun(runRef, flags);
  const recipeInput = buildRecipeInput(flags, positionalSpec);
  const report = runCounterfactualReplay(reader, recipeInput);
  const format = strFlag(flags.format) ?? "text";

  if (format === "json") process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  else if (format === "markdown") process.stdout.write(`${formatReplayMarkdown(report)}\n`);
  else process.stdout.write(`${formatReplayText(report)}\n`);

  if (!report.ok) return 2;
  if (flags["fail-on-divergence"] && report.diverged) return 3;
  return 0;
}

async function cmdFork({ args, flags, rest }) {
  const parentDir = resolveRunRef(strFlag(flags.cassette) ?? args[0], strFlag(flags.root));
  if (flags.at === undefined) throw new Error("fork requires --at <seq>.");
  const res = await forkReplaySession({
    parentDir,
    atSeq: Number(flags.at),
    outDir: strFlag(flags.out),
    sandboxDir: strFlag(flags.sandbox),
    intervene: strFlag(flags.intervene),
    llmTarget: strFlag(flags["llm-target"]),
    label: strFlag(flags.label),
    command: rest[0] ?? null,
    args: rest.slice(1),
    redact: !flags["no-redact"],
  });
  process.stderr.write(
    `[blackbox] saved fork: ${res.dir} (replayed ${res.replayedEvents}, live ${res.liveEvents}${res.sandboxDir ? `, sandbox ${res.sandboxDir}` : ""})\n`,
  );
  return res.exitCode;
}

function cmdBranches({ flags }) {
  const root = strFlag(flags.root) ?? join(process.cwd(), ".blackbox", "runs");
  const runs = listCassettes(root);
  const tree = buildBranchTree(runs);
  if ((strFlag(flags.format) ?? "text") === "json") {
    process.stdout.write(`${JSON.stringify(tree, null, 2)}\n`);
  } else if (tree.length === 0) {
    process.stdout.write(`No cassettes found in ${root}\n`);
  } else {
    process.stdout.write(`${formatBranchTreeText(tree)}\n`);
  }
  return 0;
}

async function cmdReplayMcp({ args, flags }) {
  const reader = openRun(strFlag(flags.cassette) ?? args[0], flags);
  await runReplayMcpServer(reader, {
    mode: strFlag(flags.mode) ?? "strict",
    intervene: strFlag(flags.intervene),
  });
  return 0;
}

async function cmdReplayLlm({ args, flags }) {
  const reader = openRun(strFlag(flags.cassette) ?? args[0], flags);
  const server = await startReplayLlmServer(reader, {
    port: flags.port !== undefined ? Number(flags.port) : 0,
    host: strFlag(flags.host) ?? "127.0.0.1",
    mode: strFlag(flags.mode) ?? "fifo",
  });
  process.stdout.write(`${server.url}\n`);
  await waitForSignal();
  await server.close();
  return 0;
}

function cmdDiff({ args, flags }) {
  const [dirA, dirB] = args;
  if (!dirA || !dirB) throw new Error("diff requires <runA> <runB>.");
  const readerA = openRun(dirA, flags);
  const readerB = openRun(dirB, flags);
  const diff = diffCassettes(readerA, readerB);
  const format = strFlag(flags.format) ?? "text";

  if (format === "json") process.stdout.write(`${JSON.stringify(diff, null, 2)}\n`);
  else if (format === "markdown") process.stdout.write(`${formatDiffMarkdown(diff)}\n`);
  else process.stdout.write(`${formatDiffText(diff)}\n`);

  if (!diff.ok) return 2;
  if (flags["fail-on-diff"] && !diff.identical) return 3;
  return 0;
}

function cmdTaint({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const report = analyzeTaint(reader, {
    minSeverity: strFlag(flags["min-severity"]) ?? "medium",
  });
  const format = strFlag(flags.format) ?? "text";
  if (format === "json") process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  else if (format === "markdown") process.stdout.write(`${formatTaintMarkdown(report)}\n`);
  else if (format === "sarif") process.stdout.write(`${JSON.stringify(formatSarif(reader.manifest.runId, report.findings ?? []), null, 2)}\n`);
  else process.stdout.write(`${formatTaintText(report)}\n`);

  if (!report.ok) return 2;
  if (flags["fail-on-taint"] && report.tainted) return 4;
  return 0;
}

function cmdAssert({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const spec = strFlag(flags.spec);
  if (!spec) throw new Error("assert requires --spec <assertions.json>.");
  const res = evaluateAssertions(reader, spec);
  if ((strFlag(flags.format) ?? "text") === "json") {
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  } else {
    process.stdout.write(`${formatAssertionsText(res)}\n`);
  }
  return res.ok ? 0 : 5;
}

function cmdShrink({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const res = shrinkCassette(reader, {
    outDir: strFlag(flags.out),
    policyPath: strFlag(flags.policy),
    policyCmd: strFlag(flags["policy-cmd"]),
    taint: Boolean(flags.taint),
    error: Boolean(flags.error),
    minSeverity: strFlag(flags["min-severity"]) ?? "medium",
  });
  process.stdout.write(
    `Shrunk ${res.originalCalls} -> ${res.reducedCalls} tool call(s): [${res.keptTools.join(", ")}]${res.outDir ? ` -> ${res.outDir}` : ""}\n`,
  );
  return 0;
}

function cmdPack({ args, flags }) {
  const dir = resolveRunRef(args[0] ?? strFlag(flags.cassette), strFlag(flags.root));
  const out = strFlag(flags.out);
  if (!out) throw new Error("pack requires --out <bundle.bbx.gz>.");
  const res = packCassette(dir, out, { scrubBodies: Boolean(flags["scrub-bodies"]) });
  process.stdout.write(
    `Packed ${res.eventCount} events / ${res.blobCount} blob(s) (${res.bytes} bytes${res.scrubbedBodies ? ", scrubbed" : ""}${res.signed ? ", signed" : ""}) -> ${res.outPath}\n`,
  );
  return 0;
}

function cmdUnpack({ args, flags }) {
  const bundlePath = args[0];
  if (!bundlePath) throw new Error("unpack requires <bundle.bbx.gz>.");
  const out = strFlag(flags.out);
  if (!out) throw new Error("unpack requires --out <dir>.");
  const res = unpackCassette(bundlePath, out, { force: Boolean(flags.force) });
  process.stdout.write(
    `Unpacked ${res.eventCount} events / ${res.blobCount} blob(s) (verified${res.signed ? ", signed" : ""}, root ${res.rootHash.slice(0, 12)}) -> ${res.dir}\n`,
  );
  return 0;
}

function cmdReport({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const recipeInput = buildRecipeInput(flags);
  const replayReport = recipeInput ? runCounterfactualReplay(reader, recipeInput) : null;
  const branchPath = strFlag(flags.branch);
  const branchDiff = branchPath ? diffCassettes(reader, openRun(branchPath, flags)) : null;
  const html = renderHtmlReport(reader, replayReport, { branchDiff });
  const outPath = resolve(strFlag(flags.out) ?? join(reader.dir, "report.html"));
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, html, "utf8");
  process.stdout.write(`${outPath}\n`);
  return 0;
}

function cmdExportTooldrift({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  let which = strFlag(flags.which) ?? "last";
  if (/^\d+$/.test(which)) which = Number(which);
  const snap = exportTooldriftSnapshot(reader, { which });
  const json = `${JSON.stringify(snap, null, 2)}\n`;
  if (flags.out) {
    const outPath = resolve(strFlag(flags.out));
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, json, "utf8");
    process.stderr.write(`[blackbox] exported tooldrift snapshot -> ${outPath}\n`);
  } else {
    process.stdout.write(json);
  }
  return 0;
}

function cmdExportToolwall({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const exported = exportToolwallLog(reader);
  if (flags.out) {
    const outPath = resolve(strFlag(flags.out));
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, exported.jsonl, "utf8");
    process.stderr.write(`[blackbox] exported ${exported.count} toolwall decision record(s) -> ${outPath}\n`);
  } else {
    process.stdout.write(exported.jsonl);
  }
  return 0;
}

function cmdBench({ args, flags }) {
  if (args.length === 0) throw new Error("bench requires one or more cassette directories.");
  const res = runBench(args, {
    spec: strFlag(flags.spec),
    prices: strFlag(flags.prices),
    minSeverity: strFlag(flags["min-severity"]) ?? "medium",
  });
  const format = strFlag(flags.format) ?? "text";
  if (format === "json") process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  else if (format === "markdown") process.stdout.write(`${formatBenchMarkdown(res)}\n`);
  else process.stdout.write(`${formatBenchText(res)}\n`);
  return 0;
}

async function cmdMcp({ flags }) {
  await runBlackboxMcpServer({
    rootDir: strFlag(flags.root) ?? join(process.cwd(), ".blackbox", "runs"),
  });
  return 0;
}

function cmdScorecard({ flags }) {
  const res = runScorecard();
  const format = strFlag(flags.format) ?? "text";
  if (format === "json") process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  else if (format === "markdown") process.stdout.write(`${formatScorecardMarkdown(res)}\n`);
  else process.stdout.write(`${formatScorecardText(res)}\n`);
  return res.ok ? 0 : 1;
}

function cmdDoctor({ flags }) {
  const res = runDoctor({ rootDir: strFlag(flags.root) });
  if ((strFlag(flags.format) ?? "text") === "json") {
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  } else {
    process.stdout.write(`${formatDoctorText(res)}\n`);
  }
  return res.ok ? 0 : 1;
}

function cmdCompletions({ args }) {
  const shell = args[0];
  if (!shell) throw new Error("completions requires <bash|zsh|fish>.");
  process.stdout.write(generateCompletions(shell));
  return 0;
}

function cmdList({ flags }) {
  const root = defaultRunsRoot(strFlag(flags.root));
  const runs = listCassettes(root);
  if (runs.length === 0) {
    process.stdout.write(`No runs yet in ${root}. Record one with: blackbox rec -- <mcp-cmd>\n`);
    return 0;
  }
  runs.forEach((r, i) => {
    const m = r.manifest;
    const tag = i === 0 ? "  (last)" : "";
    process.stdout.write(
      `${String(i + 1).padStart(2)}  ${m.runId}  [${m.mode}]  ${m.eventCount} events  root:${String(m.rootHash).slice(0, 12)}${tag}\n`,
    );
  });
  return 0;
}

function strFlag(v) {
  return typeof v === "string" ? v : undefined;
}

function parseHeadersList(raw) {
  const headers = {};
  const list = Array.isArray(raw) ? raw : typeof raw === "string" ? [raw] : [];
  for (const item of list) {
    const eq = item.indexOf("=");
    if (eq > 0) headers[item.slice(0, eq).trim()] = item.slice(eq + 1).trim();
  }
  return headers;
}

function waitForSignal() {
  return new Promise((resolveDone) => {
    const handler = () => {
      process.off("SIGINT", handler);
      process.off("SIGTERM", handler);
      resolveDone();
    };
    process.on("SIGINT", handler);
    process.on("SIGTERM", handler);
  });
}
