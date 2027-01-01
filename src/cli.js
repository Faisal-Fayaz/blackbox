import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import { evaluateAssertions, formatAssertionsText, shrinkCassette } from "./assert-shrink.js";
import { formatBenchMarkdown, formatBenchText, runBench } from "./bench.js";
import { packCassette, unpackCassette } from "./bundle.js";
import { CassetteReader, listCassettes } from "./cassette.js";
import { formatGeneratedCheckText, generateCheckSpec, writeGeneratedCheck } from "./check-gen.js";
import { checkInputs } from "./check-inputs.js";
import { generateCompletions } from "./completions.js";
import { generateHookConfig, wrapMcpConfig } from "./config-wrap.js";
import { runDemo } from "./demo.js";
import { formatDoctorText, runDoctor } from "./doctor.js";
import { buildBranchTree, forkReplaySession, formatBranchTreeText } from "./fork-engine.js";
import { describeSession, exportAtif, exportEvalsJsonl, findLatestLocalSession, importSessionFile, sessionPreview } from "./formats.js";
import { importToolwallLog, recordHookEvent } from "./hook-recorder.js";
import { exportTooldriftSnapshot, exportToolwallLog } from "./interop.js";
import { investigate } from "./investigation.js";
import { runWithRecording } from "./launcher.js";
import { startLlmRecorder } from "./llm-recorder.js";
import { startMcpHttpRecorder } from "./mcp-http-recorder.js";
import { recordMcpStdio } from "./mcp-recorder.js";
import { runBlackboxMcpServer } from "./mcp-server.js";
import { exportOtelOtlp, pushOtelOtlp } from "./otel.js";
import { formatEvalSuiteMarkdown, formatEvalSuiteText, runEvalSuite } from "./eval-suite.js";
import { formatExportPreviewText, packPublicBundle, previewPublicExport, writePublicExportDir } from "./public-export.js";
import { formatRegressionMarkdown, formatRegressionText, runRegressionCase } from "./regression.js";
import { diffCassettes, runCounterfactualReplay } from "./replay-engine.js";
import { runReplayMcpServer, startReplayLlmServer } from "./replay-servers.js";
import { classifyJsonFile, defaultRunsRoot, resolveRunRef } from "./resolve-run.js";
import { recordCombinedSession } from "./session-recorder.js";
import { generateSigningKeypair, signCassette, verifyCassetteSignature } from "./signing.js";
import {
  formatDiffMarkdown,
  formatDiffText,
  formatIncidentMarkdown,
  formatImportScope,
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
  blackbox demo [--launch]               Investigate a synthetic file edit offline
  blackbox import <file>                 Import a transcript with secret redaction
  blackbox open --latest codex|claude-code [--launch]   Inspect a local transcript
  blackbox rec -- <cmd> [args...]        Record an MCP server (auto-saves run)
  blackbox rec --llm <url> -- <cmd>      Record an agent with LLM proxy injected
  blackbox ls                            List recorded runs (numbered)
  blackbox show [run]                    Timeline + integrity + taint (default: last)
  blackbox check [run] [--policy file] [--spec file]   Run all requested checks
  blackbox replay [run] [file.json]      Replay with a policy or intervention recipe
  blackbox open [run] [file.json]        Local HTML report (--launch, --pubkey <file>)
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
  blackbox show [run] [--format text|markdown|json] [--md] [--html [--pubkey <file>]]
  blackbox replay [run] [file.json] [--policy <file> | --policy-cmd <trusted-cmd> | --intervene <recipe.json>] [--format text|markdown|json] [--fail-on-divergence]
  blackbox open <transcript.jsonl> | --latest [auto|claude-code|codex] [--project <directory>] [--preview] [--redact-pii] [--launch]
  blackbox import <file> | --latest [auto|claude-code|codex] [--project <directory>] | --toolwall <log.jsonl> [--format auto|claude-code|codex|atif|toolwall] [--out <dir>] [--label <text>] [--no-redact] [--redact-pii]
  blackbox export <atif|otel|evals|md|tooldrift|toolwall> [run] [--out <file>] [--push <otlp-url>] [--header k=v]
  blackbox keygen [--out <dir>]
  blackbox sign [run] --key <priv.pem>
  blackbox watch [run] [--from-start]
  blackbox fork [run] --at <seq> [--intervene <recipe.json>] [--out <dir>] [--sandbox <dir>] [--llm-target <url>] [-- <live-mcp-cmd> [args...]]
  blackbox branches [--root <dir>] [--format text|json]
  blackbox replay-mcp [run] [--mode strict|fuzzy] [--intervene <recipe.json>]
  blackbox replay-llm [run] [--port <n>] [--host <addr>] [--mode fifo|strict]
  blackbox diff <runA> <runB> [--align auto|position] [--format text|markdown|json] [--fail-on-diff]
  blackbox taint [run] [--format text|markdown|json|sarif] [--min-severity medium|high|critical] [--fail-on-taint]
  blackbox check [run] [--policy <file> | --policy-cmd <trusted-cmd>] [--spec <file>] [--format text|json|sarif]
  blackbox assert [run] --spec <assertions.json> [--format text|json|sarif]
  blackbox generate-check [run] [--seq <n>] [--path <rel>] [--rule workspace|error|tool|taint] [--tool <t>] [--min-severity medium|high|critical] [--require-tool <t>] [--require-change <p>] [--out <spec.json>] [--force] [--allow-draft] [--format text|json]
  blackbox regress <caseDir> [--format text|markdown|json|sarif] [--sarif-out <file>] [--md-out <file>] [--live] [--keep-run] [--out-cassette <dir>] -- <runner-cmd> [args...]
  blackbox shrink [run] [--spec <assertions.json>] [--policy <policy.json>] [--policy-cmd <cmd>] [--taint] [--error] [--min-severity medium|high|critical] [--scrub-bodies] [--format text|json] [--out <dir>]
  blackbox pack [run] --out <bundle.bbx.gz> [--scrub-bodies | --public] [--allow-tool <t>] [--allow-path <p>] [--allow-rule <r>] [--allow-label]
  blackbox share [run] [--preview | --out <dir>] [--allow-tool <t>] [--allow-path <p>] [--allow-rule <r>] [--allow-label] [--force] [--format text|json]
  blackbox unpack <bundle.bbx.gz> --out <dir> [--force]
  blackbox verify [run] [--pubkey <pub.pem>]
  blackbox inspect [run] [--format text|json]
  blackbox restore [run] [--seq <n>] [--before] --out <dir> [--force]
  blackbox report [run] [--pubkey <file>] [--intervene <recipe.json>] [--policy <policy.json>] [--policy-cmd <cmd>] [--branch <runB>] [--align auto|position] [--out <report.html>]
  blackbox export-tooldrift [run] [--which first|last|<seq>] [--out <snapshot.json>]
  blackbox export-toolwall [run] [--out <decisions.jsonl>]
  blackbox bench <run1> [run2...] [--spec <assertions.json>] [--prices <prices.json>] [--format text|markdown|json]
  blackbox mcp [--root <runs-dir>]
  blackbox scorecard [--format text|markdown|json]
  blackbox eval-suite [--format text|markdown|json]
  blackbox doctor [--root <dir>] [--format text|json]
  blackbox completions <bash|zsh|fish>
  blackbox list [--root <dir>]
`;

const BOOLEAN_FLAGS = new Set([
  "fail-on-taint", "fail-on-divergence", "fail-on-diff", "launch", "md", "html",
  "preview", "redact-pii", "no-redact", "force", "allow-draft", "live",
  "keep-run", "public", "allow-label", "scrub-bodies",
  "before", "error", "taint", "in-place", "unwrap", "from-start", "append",
  "all", "help",
]);
const REPEATABLE_FLAGS = new Set([
  "header", "require-tool", "require-change", "allow-tool", "allow-path", "allow-rule",
]);

export function parseArgs(argv) {
  const dashIdx = argv.indexOf("--");
  const head = dashIdx === -1 ? argv : argv.slice(0, dashIdx);
  const rest = dashIdx === -1 ? [] : argv.slice(dashIdx + 1);

  const positionals = [];
  const flags = Object.create(null);
  const setFlag = (key, val) => {
    if (REPEATABLE_FLAGS.has(key)) {
      if (!Array.isArray(flags[key])) flags[key] = [];
      flags[key].push(val);
    } else {
      if (Object.hasOwn(flags, key)) throw new Error("Duplicate option --" + key);
      flags[key] = val;
    }
  };
  for (let i = 0; i < head.length; i++) {
    const tok = head[i];
    if (tok.startsWith("--")) {
      const eq = tok.indexOf("=");
      if (eq !== -1) {
        const key = tok.slice(2, eq);
        const raw = tok.slice(eq + 1);
        if (BOOLEAN_FLAGS.has(key)) {
          if (raw === "true") setFlag(key, true);
          else if (raw === "false") setFlag(key, false);
          else throw new Error(`Option --${key} takes a boolean value (true or false).`);
        } else {
          setFlag(key, raw);
        }
      } else {
        const key = tok.slice(2);
        const next = head[i + 1];
        if (BOOLEAN_FLAGS.has(key)) {
          setFlag(key, true);
        } else if (next !== undefined && !next.startsWith("--")) {
          setFlag(key, next);
          i++;
        } else {
          setFlag(key, true);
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

const gateFormats = {
  check: ["text", "json", "sarif"],
  assert: ["text", "json", "sarif"],
  "generate-check": ["text", "json"],
  regress: ["text", "markdown", "json", "sarif"],
  verify: ["text"],
  taint: ["text", "markdown", "json", "sarif"],
  replay: ["text", "markdown", "json"],
};
const gateOptions = {
  check: ["spec", "policy", "policy-cmd"],
  assert: ["spec"],
  "generate-check": ["seq", "path", "rule", "tool", "min-severity", "require-tool", "require-change", "out", "force", "allow-draft"],
  regress: ["sarif-out", "md-out", "live", "keep-run", "out-cassette"],
  verify: ["pubkey"],
  taint: ["min-severity", "fail-on-taint"],
  replay: ["policy", "policy-cmd", "intervene", "fail-on-divergence"],
};

function validateGate({ command, flags, args, rest }) {
  if (["latest", "project", "preview"].some(k => Object.hasOwn(flags, k))) {
    if (!["open", "import", "share"].includes(command)) throw new Error("Session selection requires open, import or share.");
    if (flags.project && !flags.latest) throw new Error("--project requires --latest.");
    if (flags.latest !== undefined && flags.latest !== true && !flags.latest.trim()) throw new Error("Empty --latest selector.");
    if (flags.preview !== undefined && (flags.preview !== true || flags.launch || (command !== "share" && flags.out))) {
      throw new Error("--preview cannot launch a browser or write output.");
    }
    if (command === "share" && flags.preview && flags.out) {
      throw new Error("share --preview cannot be combined with --out.");
    }
    if (command === "share" && (flags.latest || flags.project)) {
      throw new Error("share accepts a recorded cassette ref, not --latest or --project.");
    }
  }
  for (const key of ["project", "file", "pubkey", "spec", "policy", "policy-cmd", "cassette", "intervene", "branch", "format", "out", "root", "sarif-out", "md-out", "out-cassette", "toolwall", "tool"]) {
    if (Object.hasOwn(flags, key) && !strFlag(flags[key])?.trim()) throw new Error("--" + key + " requires a value.");
  }
  for (const key of REPEATABLE_FLAGS) {
    if (Object.hasOwn(flags, key)) {
      const list = Array.isArray(flags[key]) ? flags[key] : [flags[key]];
      if (list.some((item) => !strFlag(item)?.trim())) throw new Error("--" + key + " requires a value.");
    }
  }
  if (flags.align !== undefined && (!["auto", "position"].includes(flags.align) ||
      !(command === "diff" || (flags.branch && ["report", "open"].includes(command))))) {
    throw new Error("--align auto|position requires diff or a report with --branch.");
  }
  if (flags.launch !== undefined && flags.launch !== true) throw new Error("--launch takes no value.");
  if (flags.pubkey && !["verify", "open", "report"].includes(command) && !(command === "show" && flags.html)) {
    throw new Error("--pubkey requires verify, open, report or show --html.");
  }
  if (!Object.hasOwn(gateOptions, command)) return;
  for (const key of Object.keys(flags)) {
    if (!["format", "root", "cassette", ...gateOptions[command]].includes(key)) {
      throw new Error("Unsupported option for " + command + ": --" + key);
    }
  }
  if (flags.format && !gateFormats[command].includes(flags.format)) throw new Error("Unsupported " + command + " format: " + flags.format);
  if (flags["min-severity"] !== undefined && !["medium", "high", "critical"].includes(flags["min-severity"])) {
    throw new Error("--min-severity must be medium, high or critical.");
  }
  if (command === "regress") {
    if (args.length !== 1) throw new Error("regress requires <caseDir> and a trusted runner after `--`.");
    if (!rest.length) throw new Error("regress requires a trusted runner command after `--`.");
    if (flags["sarif-out"] && flags.format && flags.format !== "sarif") {
      throw new Error("--sarif-out conflicts with --format " + flags.format + ".");
    }
    return;
  }
  const count = (flags.cassette ? 0 : 1) + (["check", "replay"].includes(command) ? 1 : 0);
  if (args.length > count || rest.length) throw new Error("Unexpected extra arguments to " + command);
}

export async function main(argv) {
  try {
    const parsed = parseArgs(argv);
    if (!parsed.command || parsed.flags.help || parsed.command === "help") {
      const showAll = parsed.args[0] === "all" || Boolean(parsed.flags.all);
      process.stdout.write(showAll ? HELP_ALL : HELP);
      return parsed.command || parsed.flags.help ? 0 : 1;
    }
    validateGate(parsed);
    switch (parsed.command) {
      case "demo":
        return await cmdDemo(parsed);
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
      case "generate-check":
        return cmdGenerateCheck(parsed);
      case "regress":
        return await cmdRegress(parsed);
      case "shrink":
        return cmdShrink(parsed);
      case "pack":
        return cmdPack(parsed);
      case "share":
        return cmdShare(parsed);
      case "unpack":
        return cmdUnpack(parsed);
      case "report":
        return cmdOpen(parsed);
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
      case "eval-suite":
        return await cmdEvalSuite(parsed);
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

function chooseTranscript(args, flags) {
  if (args.length + [flags.file, flags.latest, flags.toolwall, flags.cassette].filter(Boolean).length !== 1) {
    throw new Error("Choose one transcript path or --latest [codex|claude-code].");
  }
  const format = strFlag(flags.format) ?? "auto";
  const selected = flags.latest
    ? findLatestLocalSession(flags.latest === true ? format : flags.latest, {
        cwd: process.cwd(), project: flags.project,
      })
    : sessionPreview(args[0] ?? flags.file);
  if (format !== "auto" && format !== selected.format) throw new Error("Transcript does not match --format " + format);
  const preview = describeSession(selected) + "\nImport scope · User messages, assistant text and tool activity. No workspace snapshots.\n";
  (flags.preview ? process.stdout : process.stderr).write(preview);
  return selected;
}

function cmdImport({ args, flags, rest }) {
  if (rest.length || args.length + [flags.file, flags.latest, flags.toolwall].filter(Boolean).length !== 1) {
    throw new Error("import requires one file, --latest [codex|claude-code] or --toolwall <log.jsonl>.");
  }
  const toolwallPath = strFlag(flags.toolwall);
  if (toolwallPath) {
    if (flags.preview) throw new Error("--preview requires a Codex or Claude Code transcript.");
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
  const selected = flags.latest || flags.preview ? chooseTranscript(args, flags) : null;
  if (flags.preview) return 0;
  const res = importSessionFile({
    filePath: selected?.path ?? args[0] ?? flags.file,
    format: selected?.format ?? strFlag(flags.format) ?? "auto",
    outDir: strFlag(flags.out),
    label: strFlag(flags.label),
    redact: !flags["no-redact"],
    redactPii: Boolean(flags["redact-pii"]),
  });
  process.stdout.write(`Imported ${res.imported} ${res.format} event(s) -> ${res.dir}\n`);
  if (res.summary) process.stdout.write(formatImportScope(res.summary) + "\n");
  return 0;
}

async function cmdExport({ args, flags }) {
  const kind = args[0];
  if (!kind) {
    throw new Error("export requires <atif|otel|evals|md|tooldrift|toolwall> [run].");
  }
  const runRef = args[1] ?? strFlag(flags.cassette);
  const reader = openRun(runRef, flags);
  const verify = reader.verify();
  if (!verify.ok) return reportIntegrityError(reader, verify, flags);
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
  const format = flags.md ? "markdown" : validateFormat("show", flags.format, ["text", "markdown", "md", "json"]);
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  if (flags.html) return cmdOpen({ args, flags });
  const verify = reader.verify();
  if (!verify.ok) return reportIntegrityError(reader, verify, flags);
  if (format === "markdown" || format === "md") {
    process.stdout.write(`${formatIncidentMarkdown(reader)}\n`);
    return 0;
  }
  const taint = analyzeTaint(reader);
  if (format === "json") {
    process.stdout.write(JSON.stringify({ manifest: reader.manifest, verify, taint, investigation: investigate(reader, { verify, taintReport: taint }), events: reader.readEvents() }, null, 2) + "\n");
    return 0;
  }
  process.stdout.write(formatInspectText(reader, { verify, taintReport: taint }) + "\n\nIntegrity: VERIFIED\n");
  const verdict = taint.tainted ? "TAINTED (" + taint.findingCount + " finding(s))"
    : taint.gaps.length ? "INSUFFICIENT EVIDENCE" : "CLEAN";
  process.stdout.write("Taint:     " + verdict + "\n");
  for (const f of taint.findings.slice(0, 5)) {
    const owaspTag = f.owasp?.length ? ` [${f.owasp.join(",")}]` : "";
    process.stdout.write(`  [${f.severity.toUpperCase()}]${owaspTag} ${f.summary}\n`);
  }
  return 0;
}

function printChecks(res, format) {
  if (format === "json") {
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } else if (format === "sarif") {
    const sarif = formatSarif(res.runId, res.findings, { checkResult: res });
    process.stdout.write(JSON.stringify(sarif, null, 2) + "\n");
  } else {
    process.stdout.write(formatAssertionsText(res) + "\n");
  }
  if (res.checks.some(c => c.name === "integrity" && !c.ok)) return 2;
  return res.ok ? 0 : 5;
}

function cmdCheck({ args, flags }) {
  const input = checkInputs(args[flags.cassette ? 0 : 1], flags);
  if (input.recipe) return cmdReplay({ args, flags: { ...flags, "fail-on-divergence": true } });
  const reader = openRun(flags.cassette ?? args[0], flags);
  return printChecks(evaluateAssertions(reader, input.spec, input.options), flags.format);
}

function launchReport(file) {
  const opener = process.platform === "darwin" ? "open" : process.platform === "win32" ? "explorer.exe" : "xdg-open";
  const result = spawnSync(opener, [file], { stdio: "ignore", timeout: 5000 });
  // On Windows, explorer.exe commonly returns exit code 1 even when opening succeeds.
  const ok = process.platform === "win32"
    ? result.status === 0 || result.status === 1
    : result.status === 0;
  if (result.error || !ok) {
    process.stderr.write("Could not launch a browser. Open the printed report path manually.\n");
  }
}

function shellQuote(s) {
  return "'" + s.replaceAll("'", "'\\''") + "'";
}

async function cmdDemo({ args, flags, rest }) {
  if (args.length || rest.length || Object.keys(flags).some(k => k !== "launch" || flags[k] !== true)) {
    throw new Error("Usage: blackbox demo [--launch]");
  }
  const demo = await runDemo();
  process.stdout.write([
    "Synthetic demo · Issue #42 requested a retry fix.",
    demo.incident, demo.simulation, "",
    "Report  " + demo.report,
    "Reproduce the denial with blackbox check (expected exit 5)",
    "  node " + shellQuote(process.argv[1]) + " check " + shellQuote(demo.cassette) + " --policy " + shellQuote(demo.policy), "",
  ].join("\n"));
  if (flags.launch) launchReport(demo.report);
  return 0;
}

function cmdOpen({ args, flags, rest = [] }) {
  const transcript = flags.latest || flags.file || flags.preview || (!flags.cassette && /\.jsonl$/i.test(args[0]) && !existsSync(join(args[0], "manifest.json")));
  let reader;
  if (transcript) {
    const allowed = ["latest", "file", "project", "preview", "redact-pii", "launch", "out", "root"];
    if (rest.length || Object.keys(flags).some(k => !allowed.includes(k))) {
      throw new Error("Use one transcript, optionally with --preview, --redact-pii, --root, --out or --launch.");
    }
    if (flags.out && existsSync(flags.out)) throw new Error("Choose a new report path. File already exists.");
    const selected = chooseTranscript(args, flags);
    if (flags.preview) return 0;
    const result = importSessionFile({
      filePath: selected.path, format: selected.format, runsRoot: flags.root,
      redactPii: Boolean(flags["redact-pii"]),
    });
    process.stderr.write(formatImportScope(result.summary) + "\n");
    reader = new CassetteReader(result.dir);
  } else {
    reader = openRun(flags.cassette ?? args[0], flags);
  }
  const verify = reader.verify();
  if (!verify.ok) return reportIntegrityError(reader, verify, flags);
  const signature = flags.pubkey ? verifyCassetteSignature(reader, flags.pubkey) : null;
  if (signature && !signature.ok) {
    process.stderr.write("Signature verification failed: " + signature.errors.join("; ") + "\n");
    return 2;
  }
  const recipeInput = buildRecipeInput(flags, args[flags.cassette ? 0 : 1]);
  const replayReport = recipeInput ? runCounterfactualReplay(reader, recipeInput) : null;
  const branchDiff = flags.branch ? diffCassettes(reader, openRun(flags.branch, flags), { alignment: flags.align }) : null;
  if ((branchDiff && !branchDiff.ok) || (replayReport && !replayReport.ok)) {
    process.stderr.write("Baseline or comparison integrity check failed.\n");
    return 2;
  }
  const html = renderHtmlReport(reader, replayReport, { branchDiff, signature });
  process.stderr.write("Review before sharing. Local HTML can contain prompts, file contents, paths and metadata.\n");
  const outPath = resolve(strFlag(flags.out) ?? join(reader.dir, "report.html"));
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, html, { flag: transcript ? "wx" : "w", mode: 0o600 });
  process.stdout.write(`${outPath}\n`);
  if (flags.launch) launchReport(outPath);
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

function reportIntegrityError(reader, verify, flags) {
  if (flags.format === "json") {
    process.stdout.write(JSON.stringify({ manifest: reader.manifest, verify, events: [] }, null, 2) + "\n");
  } else {
    process.stderr.write(formatVerifyText(reader.dir, verify) + "\n");
  }
  return 2;
}

function cmdInspect({ args, flags }) {
  const format = validateFormat("inspect", flags.format, ["text", "json"]);
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const verify = reader.verify();
  if (!verify.ok) return reportIntegrityError(reader, verify, flags);
  if (format === "json") {
    process.stdout.write(
      `${JSON.stringify({ manifest: reader.manifest, verify, investigation: investigate(reader, { verify }), events: reader.readEvents() }, null, 2)}\n`,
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
  if ([intervene, policyPath, policyCmd, positionalFile].filter(Boolean).length > 1) {
    throw new Error("Conflicting inputs. Choose one policy, recipe or trusted policy command.");
  }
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
  let seq = null;
  if (flags.seq !== undefined) {
    const rawSeq = strFlag(flags.seq)?.trim();
    if (!rawSeq || !/^\d+$/.test(rawSeq) || !Number.isSafeInteger(Number(rawSeq))) {
      throw new Error("--seq must be a non-negative integer.");
    }
    seq = Number(rawSeq);
  }
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const verify = reader.verify();
  if (!verify.ok) return reportIntegrityError(reader, verify, flags);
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
  const format = validateFormat("branches", flags.format, ["text", "json"]);
  const root = strFlag(flags.root) ?? join(process.cwd(), ".blackbox", "runs");
  const runs = listCassettes(root);
  const tree = buildBranchTree(runs);
  if (format === "json") {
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
  const format = validateFormat("diff", flags.format, ["text", "markdown", "json"]);
  const [dirA, dirB] = args;
  if (!dirA || !dirB) throw new Error("diff requires <runA> <runB>.");
  const readerA = openRun(dirA, flags);
  const readerB = openRun(dirB, flags);
  const diff = diffCassettes(readerA, readerB, { alignment: flags.align });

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
  else if (format === "sarif") {
    let checkResult = null;
    if (!report.ok) {
      checkResult = { ok: false, checks: [{ name: "integrity", status: "fail", detail: report.errors.join("; ") }] };
    } else if (report.status === "insufficient_evidence") {
      checkResult = { ok: false, checks: [{ name: "taint", status: report.status, detail: report.gaps.map(g => g.reason).join("; ") }] };
    }
    process.stdout.write(JSON.stringify(formatSarif(reader.manifest.runId, report.findings ?? [], { checkResult }), null, 2) + "\n");
  }
  else process.stdout.write(`${formatTaintText(report)}\n`);

  if (!report.ok) return 2;
  if (flags["fail-on-taint"] && report.tainted) return 4;
  if (flags["fail-on-taint"] && report.status === "insufficient_evidence") return 5;
  return 0;
}

function cmdAssert({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const spec = strFlag(flags.spec);
  if (!spec) throw new Error("assert requires --spec <assertions.json>.");
  return printChecks(evaluateAssertions(reader, spec), flags.format);
}

function cmdGenerateCheck({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const res = generateCheckSpec(reader, {
    seq: strFlag(flags.seq),
    path: strFlag(flags.path),
    rule: strFlag(flags.rule),
    tool: strFlag(flags.tool),
    minSeverity: strFlag(flags["min-severity"]),
    requireTools: flags["require-tool"],
    requireChanges: flags["require-change"],
  });
  let outPath = null;
  if (flags.out && res.status !== "integrity_failed") {
    outPath = writeGeneratedCheck(strFlag(flags.out), res, {
      force: Boolean(flags.force),
      allowDraft: Boolean(flags["allow-draft"]),
    });
  }
  const format = strFlag(flags.format) ?? "text";
  if (format === "json") {
    process.stdout.write(JSON.stringify({ ...res, ...(outPath ? { outPath } : {}) }, null, 2) + "\n");
  } else {
    process.stdout.write(formatGeneratedCheckText(res) + "\n");
    if (outPath) process.stdout.write(`\nSaved check spec -> ${outPath}\n`);
  }
  if (res.status === "integrity_failed") return 2;
  return res.ok ? 0 : 5;
}

async function cmdRegress({ args, flags, rest }) {
  const sarifOut = strFlag(flags["sarif-out"]);
  const mdOut = strFlag(flags["md-out"]);
  const res = await runRegressionCase({
    caseDir: args[0],
    command: rest[0],
    args: rest.slice(1),
    live: Boolean(flags.live),
    keepRun: Boolean(flags["keep-run"]),
    outCassette: strFlag(flags["out-cassette"]),
  });
  const format = strFlag(flags.format) ?? (sarifOut ? "sarif" : "text");
  const sarifDoc = (format === "sarif" || sarifOut)
    ? formatSarif(res.runId, res.findings, {
        checkResult: { ok: res.ok, checks: res.failures.length ? res.failures : res.checks, investigation: res.investigation },
        regression: res,
      })
    : null;
  if (sarifOut) {
    const dest = resolve(sarifOut);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, JSON.stringify(sarifDoc, null, 2) + "\n", "utf8");
  }
  if (mdOut) {
    const dest = resolve(mdOut);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, formatRegressionMarkdown(res) + "\n", "utf8");
  }
  if (format === "json") process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  else if (format === "markdown") process.stdout.write(formatRegressionMarkdown(res) + "\n");
  else if (format === "sarif") process.stdout.write(JSON.stringify(sarifDoc, null, 2) + "\n");
  else process.stdout.write(formatRegressionText(res) + "\n");

  if (res.status === "integrity_failed") return 2;
  return res.ok ? 0 : 5;
}

function cmdShrink({ args, flags }) {
  const format = validateFormat("shrink", flags.format, ["text", "json"]);
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const verify = reader.verify();
  if (!verify.ok) return reportIntegrityError(reader, verify, flags);
  const res = shrinkCassette(reader, {
    outDir: strFlag(flags.out),
    specPath: strFlag(flags.spec),
    policyPath: strFlag(flags.policy),
    policyCmd: strFlag(flags["policy-cmd"]),
    taint: Boolean(flags.taint),
    error: Boolean(flags.error),
    minSeverity: strFlag(flags["min-severity"]) ?? "medium",
    scrubBodies: Boolean(flags["scrub-bodies"]),
  });
  if (format === "json") {
    process.stdout.write(JSON.stringify(res, null, 2) + "\n");
  } else {
    process.stdout.write(
      `Shrunk ${res.originalCalls} -> ${res.reducedCalls} tool call(s): [${res.keptTools.join(", ")}]${res.outDir ? ` -> ${res.outDir}` : ""}\n` +
      `  mode: ${res.viewOnly ? "VIEW-ONLY" : "RUNNABLE"} · round-trip verified: ${res.roundTripVerified ? "yes" : "no"}\n` +
      `  ${res.explanation}\n`,
    );
  }
  return 0;
}

function shareApprovals(flags) {
  return {
    allowTools: flags["allow-tool"],
    allowPaths: flags["allow-path"],
    allowRules: flags["allow-rule"],
    allowLabel: Boolean(flags["allow-label"]),
  };
}

function cmdShare({ args, flags }) {
  const format = validateFormat("share", flags.format, ["text", "json"]);
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const verify = reader.verify();
  if (!verify.ok) return reportIntegrityError(reader, verify, flags);
  const approvals = shareApprovals(flags);
  if (flags.preview || !flags.out) {
    const preview = previewPublicExport(reader, approvals);
    if (format === "json") process.stdout.write(JSON.stringify(preview, null, 2) + "\n");
    else process.stdout.write(formatExportPreviewText(preview) + "\n");
    return 0;
  }
  const exported = writePublicExportDir(reader, strFlag(flags.out), { ...approvals, force: Boolean(flags.force) });
  for (const w of exported.warnings) process.stderr.write(`[blackbox] warning: ${w}\n`);
  const summary = {
    outDir: exported.outDir,
    runId: exported.runId,
    bundlePath: exported.bundlePath,
    htmlPath: exported.htmlPath,
    mdPath: exported.mdPath,
    sarifPath: exported.sarifPath,
    viewOnly: true,
    runnable: false,
    warnings: exported.warnings,
  };
  if (format === "json") {
    process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
  } else {
    process.stdout.write([
      `Exported view-only public incident report (${exported.runId}) -> ${exported.outDir}`,
      `  bundle: ${exported.bundlePath}`,
      `  html:   ${exported.htmlPath}`,
      `  md:     ${exported.mdPath}`,
      `  sarif:  ${exported.sarifPath}`,
      "Nothing was uploaded. Placeholder mapping was kept out of the export directory.",
    ].join("\n") + "\n");
  }
  return 0;
}

function cmdPack({ args, flags }) {
  const dir = resolveRunRef(args[0] ?? strFlag(flags.cassette), strFlag(flags.root));
  const out = strFlag(flags.out);
  if (!out) throw new Error("pack requires --out <bundle.bbx.gz>.");
  if (flags.public && flags["scrub-bodies"]) {
    throw new Error("Choose either --public or --scrub-bodies.");
  }
  const reader = new CassetteReader(dir);
  const verify = reader.verify();
  if (!verify.ok) return reportIntegrityError(reader, verify, flags);
  if (flags.public) {
    const res = packPublicBundle(reader, out, shareApprovals(flags));
    process.stderr.write("View-only public bundle written using structural allowlist. Nothing was uploaded.\n");
    process.stdout.write(
      `Packed public view-only bundle: ${res.eventCount} events / ${res.blobCount} blob(s) (${res.bytes} bytes) -> ${res.outPath}\n`,
    );
    return 0;
  }
  const res = packCassette(dir, out, { scrubBodies: Boolean(flags["scrub-bodies"]) });
  process.stderr.write("Review before sharing. Bundles can contain paths and identifying metadata even with --scrub-bodies.\n");
  process.stdout.write(
    `Packed ${res.eventCount} events / ${res.blobCount} blob(s) (${res.bytes} bytes${res.scrubbedBodies ? ", scrubbed" : ""}${res.signed ? ", signature present (unverified)" : ""}) -> ${res.outPath}\n`,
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
    `Unpacked ${res.eventCount} events / ${res.blobCount} blob(s) (verified${res.signed ? ", signature present (unverified)" : ""}, root ${res.rootHash.slice(0, 12)}) -> ${res.dir}\n`,
  );
  return 0;
}

function cmdExportTooldrift({ args, flags }) {
  const reader = openRun(args[0] ?? strFlag(flags.cassette), flags);
  const verify = reader.verify();
  if (!verify.ok) return reportIntegrityError(reader, verify, flags);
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
  const verify = reader.verify();
  if (!verify.ok) return reportIntegrityError(reader, verify, flags);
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
  const format = validateFormat("bench", flags.format, ["text", "markdown", "json"]);
  if (args.length === 0) throw new Error("bench requires one or more cassette directories.");
  const res = runBench(args, {
    spec: strFlag(flags.spec),
    prices: strFlag(flags.prices),
    minSeverity: strFlag(flags["min-severity"]) ?? "medium",
  });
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
  const format = validateFormat("scorecard", flags.format, ["text", "markdown", "json"]);
  const res = runScorecard();
  if (format === "json") process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  else if (format === "markdown") process.stdout.write(`${formatScorecardMarkdown(res)}\n`);
  else process.stdout.write(`${formatScorecardText(res)}\n`);
  return res.ok ? 0 : 1;
}

async function cmdEvalSuite({ flags }) {
  const format = validateFormat("eval-suite", flags.format, ["text", "markdown", "json"]);
  const res = await runEvalSuite();
  if (format === "json") process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  else if (format === "markdown") process.stdout.write(`${formatEvalSuiteMarkdown(res)}\n`);
  else process.stdout.write(`${formatEvalSuiteText(res)}\n`);
  return res.ok ? 0 : 1;
}

function cmdDoctor({ flags }) {
  const format = validateFormat("doctor", flags.format, ["text", "json"]);
  const res = runDoctor({ rootDir: strFlag(flags.root) });
  if (format === "json") {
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

function validateFormat(command, rawFormat, allowed) {
  if (rawFormat === undefined) return "text";
  const format = strFlag(rawFormat);
  if (!format || !allowed.includes(format)) {
    throw new Error(`Unsupported ${command} format: ${rawFormat} (expected ${allowed.join("|")}).`);
  }
  return format;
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
