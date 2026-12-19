import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import { evaluateAssertions, formatAssertionsText, shrinkCassette } from "./assert-shrink.js";
import { formatBenchMarkdown, formatBenchText, runBench } from "./bench.js";
import { packCassette, unpackCassette } from "./bundle.js";
import { CassetteReader, listCassettes } from "./cassette.js";
import { generateCompletions } from "./completions.js";
import { generateHookConfig, wrapMcpConfig } from "./config-wrap.js";
import { formatDoctorText, runDoctor } from "./doctor.js";
import { buildBranchTree, forkReplaySession, formatBranchTreeText } from "./fork-engine.js";
import { importToolwallLog, recordHookEvent } from "./hook-recorder.js";
import { exportTooldriftSnapshot, exportToolwallLog } from "./interop.js";
import { runWithRecording } from "./launcher.js";
import { startLlmRecorder } from "./llm-recorder.js";
import { startMcpHttpRecorder } from "./mcp-http-recorder.js";
import { recordMcpStdio } from "./mcp-recorder.js";
import { runBlackboxMcpServer } from "./mcp-server.js";
import { diffCassettes, runCounterfactualReplay } from "./replay-engine.js";
import { runReplayMcpServer, startReplayLlmServer } from "./replay-servers.js";
import { recordCombinedSession } from "./session-recorder.js";
import {
  formatDiffMarkdown,
  formatDiffText,
  formatInspectText,
  formatReplayMarkdown,
  formatReplayText,
  formatVerifyText,
  renderHtmlReport,
} from "./report.js";
import { analyzeTaint, formatTaintMarkdown, formatTaintText } from "./taint.js";
import { formatScorecardMarkdown, formatScorecardText, runScorecard } from "./scorecard.js";
import { restoreWorkspaceSnapshot } from "./workspace.js";

const HELP = `blackbox — Flight recorder & counterfactual replay harness for AI agents

Usage:
  blackbox run [--llm-target <url>] [--openai-target <url>] [--anthropic-target <url>] [--workspace <dir>] [--snapshot auto|none] [--out <dir>] [--label <text>] [--no-redact] -- <agent-cmd> [args...]
  blackbox record --llm-target <url> [--llm-port <n>] [--llm-url-file <path>] [--workspace <dir>] [--snapshot auto|always|none] [--out <dir>] [--label <text>] [--no-redact] -- <mcp-cmd> [args...]
  blackbox record-mcp [--out <dir>] [--workspace <dir>] [--snapshot auto|always|none] [--label <text>] [--no-redact] -- <cmd> [args...]
  blackbox record-mcp-http --target <url> [--port <n>] [--host <addr>] [--workspace <dir>] [--snapshot auto|always|none] [--out <dir>] [--label <text>] [--no-redact]
  blackbox record-llm --target <url> [--port <n>] [--host <addr>] [--out <dir>] [--label <text>] [--no-redact]
  blackbox record-hook [--agent <name>] [--out <dir>] [--session <id>] [--append] [--no-redact]    (reads hook JSON on stdin)
  blackbox wrap-config <mcp.json> [--out <file> | --in-place] [--workspace <dir>] [--out-root <dir>] [--only <a,b>] [--unwrap]
  blackbox install-hooks --agent <claude-code|cursor|codex> [--out <file>] [--session <id>]
  blackbox import --toolwall <log.jsonl> [--out <dir>] [--label <text>] [--no-redact]

  blackbox replay --cassette <dir> [--intervene <recipe.json>] [--policy <policy.json>] [--policy-cmd <cmd>] [--format text|markdown|json] [--fail-on-divergence]
  blackbox fork --cassette <dir> --at <seq> [--intervene <recipe.json>] [--out <dir>] [--sandbox <dir>] [--llm-target <url>] [--label <text>] [-- <live-mcp-cmd> [args...]]
  blackbox branches [--root <dir>] [--format text|json]
  blackbox replay-mcp --cassette <dir> [--mode strict|fuzzy] [--intervene <recipe.json>]
  blackbox replay-llm --cassette <dir> [--port <n>] [--host <addr>] [--mode fifo|strict]

  blackbox diff <runA> <runB> [--format text|markdown|json] [--fail-on-diff]
  blackbox taint <cassette> [--format text|markdown|json] [--min-severity medium|high|critical] [--fail-on-taint]
  blackbox assert <cassette> --spec <assertions.json> [--format text|json]
  blackbox shrink <cassette> [--policy <policy.json>] [--policy-cmd <cmd>] [--taint] [--error] [--out <dir>]
  blackbox pack <cassette> --out <bundle.bbx.gz> [--scrub-bodies]
  blackbox unpack <bundle.bbx.gz> --out <dir> [--force]
  blackbox verify <cassette>
  blackbox inspect <cassette> [--format text|json]
  blackbox restore <cassette> [--seq <n>] [--before] --out <dir> [--force]
  blackbox report <cassette> [--intervene <recipe.json>] [--policy <policy.json>] [--policy-cmd <cmd>] [--branch <cassetteB>] [--out <report.html>]
  blackbox export-tooldrift <cassette> [--which first|last|<seq>] [--out <snapshot.json>]
  blackbox export-toolwall <cassette> [--out <decisions.jsonl>]
  blackbox bench <run1> [run2...] [--spec <assertions.json>] [--format text|markdown|json]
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
  for (let i = 0; i < head.length; i++) {
    const tok = head[i];
    if (tok.startsWith("--")) {
      const eq = tok.indexOf("=");
      if (eq !== -1) {
        flags[tok.slice(2, eq)] = tok.slice(eq + 1);
      } else {
        const key = tok.slice(2);
        const next = head[i + 1];
        if (next !== undefined && !next.startsWith("--")) {
          flags[key] = next;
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
    process.stdout.write(HELP);
    return parsed.command ? 0 : 1;
  }

  try {
    switch (parsed.command) {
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
      case "list":
        return cmdList(parsed);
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
  });
  process.stderr.write(
    `[blackbox] ${res.appended ? "appended hook event" : "saved hook cassette"}: ${res.dir} (seq #${res.seq})\n`,
  );
  return 0;
}

function cmdImport({ flags }) {
  const toolwallPath = strFlag(flags.toolwall);
  if (!toolwallPath) throw new Error("import requires --toolwall <log.jsonl>.");
  const res = importToolwallLog({
    logPath: toolwallPath,
    outDir: strFlag(flags.out),
    label: strFlag(flags.label),
    redact: !flags["no-redact"],
  });
  process.stdout.write(
    `Imported ${res.imported} decision(s) (${res.skipped} skipped) -> ${res.dir}\n`,
  );
  return 0;
}

function cmdVerify({ args }) {
  const dir = args[0];
  if (!dir) throw new Error("verify requires <cassette>.");
  const reader = new CassetteReader(dir);
  const result = reader.verify();
  process.stdout.write(`${formatVerifyText(reader.dir, result)}\n`);
  return result.ok ? 0 : 2;
}

function cmdInspect({ args, flags }) {
  const dir = args[0];
  if (!dir) throw new Error("inspect requires <cassette>.");
  const reader = new CassetteReader(dir);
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

function buildRecipeInput(flags) {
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
  return null;
}

function cmdRestore({ args, flags }) {
  const dir = args[0] ?? strFlag(flags.cassette);
  if (!dir) throw new Error("restore requires <cassette>.");
  const outDir = strFlag(flags.out);
  if (!outDir) throw new Error("restore requires --out <dir>.");
  const reader = new CassetteReader(dir);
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
  const dir = strFlag(flags.cassette) ?? args[0];
  if (!dir) throw new Error("replay requires --cassette <dir>.");
  const reader = new CassetteReader(dir);
  const recipeInput = buildRecipeInput(flags);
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
  const parentDir = strFlag(flags.cassette) ?? args[0];
  if (!parentDir) throw new Error("fork requires --cassette <dir>.");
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
  const dir = strFlag(flags.cassette) ?? args[0];
  if (!dir) throw new Error("replay-mcp requires --cassette <dir>.");
  const reader = new CassetteReader(dir);
  await runReplayMcpServer(reader, {
    mode: strFlag(flags.mode) ?? "strict",
    intervene: strFlag(flags.intervene),
  });
  return 0;
}

async function cmdReplayLlm({ args, flags }) {
  const dir = strFlag(flags.cassette) ?? args[0];
  if (!dir) throw new Error("replay-llm requires --cassette <dir>.");
  const reader = new CassetteReader(dir);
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
  const readerA = new CassetteReader(dirA);
  const readerB = new CassetteReader(dirB);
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
  const dir = args[0] ?? strFlag(flags.cassette);
  if (!dir) throw new Error("taint requires <cassette>.");
  const reader = new CassetteReader(dir);
  const report = analyzeTaint(reader, {
    minSeverity: strFlag(flags["min-severity"]) ?? "medium",
  });
  const format = strFlag(flags.format) ?? "text";
  if (format === "json") process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  else if (format === "markdown") process.stdout.write(`${formatTaintMarkdown(report)}\n`);
  else process.stdout.write(`${formatTaintText(report)}\n`);

  if (!report.ok) return 2;
  if (flags["fail-on-taint"] && report.tainted) return 4;
  return 0;
}

function cmdAssert({ args, flags }) {
  const dir = args[0] ?? strFlag(flags.cassette);
  if (!dir) throw new Error("assert requires <cassette>.");
  const spec = strFlag(flags.spec);
  if (!spec) throw new Error("assert requires --spec <assertions.json>.");
  const res = evaluateAssertions(new CassetteReader(dir), spec);
  if ((strFlag(flags.format) ?? "text") === "json") {
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  } else {
    process.stdout.write(`${formatAssertionsText(res)}\n`);
  }
  return res.ok ? 0 : 5;
}

function cmdShrink({ args, flags }) {
  const dir = args[0] ?? strFlag(flags.cassette);
  if (!dir) throw new Error("shrink requires <cassette>.");
  const res = shrinkCassette(new CassetteReader(dir), {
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
  const dir = args[0] ?? strFlag(flags.cassette);
  if (!dir) throw new Error("pack requires <cassette>.");
  const out = strFlag(flags.out);
  if (!out) throw new Error("pack requires --out <bundle.bbx.gz>.");
  const res = packCassette(dir, out, { scrubBodies: Boolean(flags["scrub-bodies"]) });
  process.stdout.write(
    `Packed ${res.eventCount} events / ${res.blobCount} blob(s) (${res.bytes} bytes${res.scrubbedBodies ? ", scrubbed" : ""}) -> ${res.outPath}\n`,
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
    `Unpacked ${res.eventCount} events / ${res.blobCount} blob(s) (verified, root ${res.rootHash.slice(0, 12)}) -> ${res.dir}\n`,
  );
  return 0;
}

function cmdReport({ args, flags }) {
  const dir = args[0] ?? strFlag(flags.cassette);
  if (!dir) throw new Error("report requires <cassette>.");
  const reader = new CassetteReader(dir);
  const recipeInput = buildRecipeInput(flags);
  const replayReport = recipeInput ? runCounterfactualReplay(reader, recipeInput) : null;
  const branchPath = strFlag(flags.branch);
  const branchDiff = branchPath ? diffCassettes(reader, new CassetteReader(branchPath)) : null;
  const html = renderHtmlReport(reader, replayReport, { branchDiff });
  const outPath = resolve(strFlag(flags.out) ?? join(reader.dir, "report.html"));
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, html, "utf8");
  process.stdout.write(`${outPath}\n`);
  return 0;
}

function cmdExportTooldrift({ args, flags }) {
  const dir = args[0] ?? strFlag(flags.cassette);
  if (!dir) throw new Error("export-tooldrift requires <cassette>.");
  const reader = new CassetteReader(dir);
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
  const dir = args[0] ?? strFlag(flags.cassette);
  if (!dir) throw new Error("export-toolwall requires <cassette>.");
  const reader = new CassetteReader(dir);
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
  const root = strFlag(flags.root) ?? join(process.cwd(), ".blackbox", "runs");
  const runs = listCassettes(root);
  if (runs.length === 0) {
    process.stdout.write(`No cassettes found in ${root}\n`);
    return 0;
  }
  for (const r of runs) {
    const m = r.manifest;
    process.stdout.write(
      `${m.runId}  [${m.mode}]  ${m.eventCount} events  root:${String(m.rootHash).slice(0, 12)}  ${m.startedAt}\n`,
    );
  }
  return 0;
}

function strFlag(v) {
  return typeof v === "string" ? v : undefined;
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
