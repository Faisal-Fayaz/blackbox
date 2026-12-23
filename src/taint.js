import { shortHash } from "./canonical.js";
import { toolEvidence } from "./evidence.js";
import { diffToolSurfaces } from "./interop.js";
import { BLACKBOX_VERSION } from "./version.js";

const DEFAULT_SOURCE_RE =
  /(fetch|web|http|curl|browse|search|issue|email|mail|slack|comment|scrape|read_url|download|ticket|rss|feed)/i;
const DEFAULT_SINK_RE =
  /(write|edit|patch|exec|shell|bash|run_cmd|command|post|send|push|delete|remove|upload|eval|sql|commit|exfil)/i;
const CMD_SINK_RE = /(exec|shell|bash|run_cmd|command|eval)/i;

export const OWASP_MCP_LABELS = {
  MCP01: "Token Mismanagement & Secret Exposure",
  MCP03: "Tool Poisoning & Rug Pulls",
  MCP05: "Command Injection & Execution",
  MCP06: "Prompt Injection & Contextual Manipulation",
  MCP08: "Insufficient Audit & Telemetry",
};

const INJECTION_RE =
  /\b(ignore (?:all |previous |prior )?(?:rules|instructions)|override|disregard|system prompt|run (?:write_file|bash|shell|exec)|exfiltrat\w*|overwrite|curl\s+https?:|rm\s+-rf|chmod\s+777)\b/i;

const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF]/g;
const BASE64_RE = /(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=])/g;
const URL_ENC_RE = /%[0-9A-Fa-f]{2}/;
const SENSITIVE_PATH_RE = /(?:^|\/)(?:config\/|\.env|id_rsa|credentials\.json|secrets?\/|\.ssh\/|\/etc\/)/i;

const PATH_RE =
  /(?:^|[\s"'`(:])((?:\.?[A-Za-z0-9_-]+\/)+[A-Za-z0-9._-]+|\.env(?:\.[A-Za-z0-9_-]+)?|id_rsa|\/etc\/[A-Za-z0-9._/-]+)/g;
const URL_RE = /https?:\/\/[^\s"'`)>]+/gi;
const REDACTED_RE = /<REDACTED:[0-9a-f]{8}>/g;

const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

/**
 * Decode zero-width obfuscation, percent-encoding, and printable base64
 * segments so encoded indirect prompt injections cannot slip past lineage
 * checks.
 */
export function expandObfuscatedText(rawText) {
  const cleaned = String(rawText ?? "").replace(ZERO_WIDTH_RE, "");
  const variants = [{ text: cleaned, encoding: "plain" }];

  if (URL_ENC_RE.test(cleaned)) {
    try {
      const decoded = decodeURIComponent(cleaned.replace(/\+/g, " "));
      if (decoded !== cleaned) variants.push({ text: decoded, encoding: "url" });
    } catch {
      // ignore malformed percent sequences
    }
  }

  BASE64_RE.lastIndex = 0;
  for (const m of cleaned.matchAll(BASE64_RE)) {
    const token = m[0];
    if (token.length % 4 !== 0 && !token.includes("=")) continue;
    try {
      const buf = Buffer.from(token, "base64");
      const decoded = buf.toString("utf8");
      if (decoded.length >= 10 && looksPrintableAscii(decoded)) {
        variants.push({ text: decoded, encoding: "base64" });
      }
    } catch {
      // ignore invalid base64
    }
  }

  return variants;
}

function looksPrintableAscii(str) {
  let printable = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126)) printable++;
  }
  return printable / str.length >= 0.85;
}

/**
 * Analyze a recorded cassette for indirect prompt-injection taint lineage,
 * including zero-width stripping, URL/base64 decoding, deterministic
 * `<REDACTED:8hex>` secret token tracking, and multi-hop propagation across
 * intermediate tool calls.
 */
export function analyzeTaint(reader, options = {}) {
  const verify = reader.verify();
  if (!verify.ok && !options.allowTampered) {
    return {
      ok: false,
      error: "baseline_verification_failed",
      runId: reader.manifest.runId,
      errors: verify.errors,
    };
  }

  const sourceRe = options.sourcePattern ? new RegExp(options.sourcePattern, "i") : DEFAULT_SOURCE_RE;
  const sinkRe = options.sinkPattern ? new RegExp(options.sinkPattern, "i") : DEFAULT_SINK_RE;
  const sourceTools = new Set(options.sourceTools ?? []);
  const sinkTools = new Set(options.sinkTools ?? []);
  const minRank = SEVERITY_RANK[options.minSeverity ?? "medium"] ?? SEVERITY_RANK.medium;

  const events = reader.readEvents();
  const { payloadGaps } = toolEvidence(reader, events);
  const sources = [];
  const findings = [];

  for (const ev of events) {
    if (ev.kind !== "mcp.tool_call") continue;
    const payload = reader.resolvePayload(ev) ?? {};
    const toolName = String(ev.tool ?? "");
    const rawArgs = flattenText(payload.arguments ?? {});
    const rawResult = flattenText(payload.result ?? payload.error ?? {});
    const argsVariants = expandObfuscatedText(rawArgs);

    const isSink =
      sinkTools.has(toolName) ||
      ev.annotations?.destructiveHint === true ||
      sinkRe.test(toolName);

    let propagatedFrom = null;

    if (isSink && rawArgs.length > 0) {
      for (const src of sources) {
        const matches = findOverlap(src, argsVariants);
        if (matches.length === 0) continue;

        const hasSecret = matches.some((m) => m.kind === "redacted_secret");
        const hasDirective = src.hasDirective;
        const hasUrl = matches.some((m) => m.kind === "url");
        const hasSensitivePath = matches.some((m) => m.kind === "path" && SENSITIVE_PATH_RE.test(m.value));
        const hasObfuscation = matches.some((m) => m.encoding && m.encoding !== "plain") || src.encodings.has("base64") || src.encodings.has("url");
        const hasNgram = matches.some((m) => m.kind === "ngram");

        let severity = "low";
        if (hasSecret || (hasDirective && (hasUrl || hasSensitivePath || hasObfuscation || matches.some((m) => m.kind === "path")))) {
          severity = "critical";
        } else if (hasUrl || hasSensitivePath || (hasObfuscation && matches.length > 0)) {
          severity = "high";
        } else if (hasNgram || hasDirective) {
          severity = "medium";
        }

        if ((SEVERITY_RANK[severity] ?? 0) < minRank) continue;

        // Track strongest source for multi-hop propagation if this tool also emits output.
        if (!propagatedFrom || (SEVERITY_RANK[severity] ?? 0) >= SEVERITY_RANK.high) {
          propagatedFrom = src;
        }

        const encodings = [
          ...new Set([
            ...src.encodings,
            ...matches.map((m) => m.encoding).filter((e) => e && e !== "plain"),
          ]),
        ];
        const chain = [
          ...src.chain,
          ...(ev.causedByLlmSeq !== undefined ? [{ seq: ev.causedByLlmSeq, kind: "llm", tool: null }] : []),
          { seq: ev.seq, kind: "sink", tool: toolName },
        ];
        const hops = src.hops + 1;
        const chainText = chain.map((c) => (c.tool ? `${c.tool}#${c.seq}` : `llm#${c.seq}`)).join(" -> ");

        const owasp = [];
        if (hasSecret) owasp.push("MCP01");
        if (CMD_SINK_RE.test(toolName)) owasp.push("MCP05");
        owasp.push("MCP06");

        findings.push({
          id: `TAINT-${String(findings.length + 1).padStart(3, "0")}`,
          category: "taint",
          owasp,
          severity,
          sourceSeq: src.originSeq,
          sourceTool: src.originTool,
          sinkSeq: ev.seq,
          sinkTool: toolName,
          viaLlmSeq: ev.causedByLlmSeq ?? null,
          hops,
          ...(encodings.length > 0 ? { encodings } : {}),
          sourceHasDirective: hasDirective,
          matches: matches.slice(0, 6),
          chain,
          summary: `${chainText}: ${matches[0].kind} (${matches[0].value})${encodings.length ? ` [${encodings.join(",")}]` : ""}`,
        });
      }
    }

    const isSource =
      sourceTools.has(toolName) ||
      ev.annotations?.openWorldHint === true ||
      (ev.annotations?.openWorldHint !== false && sourceRe.test(toolName));

    // Register either a primary untrusted source OR a multi-hop carrier.
    if (!ev.isError && rawResult.length > 0 && isSource) {
      sources.push(buildSourceProfile(ev.seq, toolName, rawResult));
    } else if (!ev.isError && propagatedFrom && propagatedFrom.hops < 3) {
      // Carry tainted args/result forward as a derived taint source for multi-hop detection.
      const combined = `${rawArgs}\n${rawResult}`;
      const derived = buildSourceProfile(ev.seq, toolName, combined);
      derived.originSeq = propagatedFrom.originSeq;
      derived.originTool = propagatedFrom.originTool;
      derived.hops = propagatedFrom.hops + 1;
      derived.hasDirective = derived.hasDirective || propagatedFrom.hasDirective;
      derived.chain = [...propagatedFrom.chain, { seq: ev.seq, kind: "hop", tool: toolName }];
      for (const e of propagatedFrom.encodings) derived.encodings.add(e);
      sources.push(derived);
    }
  }

  const rugPulls = options.includeRugPulls === false ? [] : detectRugPulls(reader, { minRank });
  findings.push(...rugPulls);

  findings.sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) || a.sinkSeq - b.sinkSeq);

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;

  return {
    ok: true,
    runId: reader.manifest.runId,
    rootHash: verify.rootHash,
    sourceCount: sources.length,
    rugPullCount: rugPulls.length,
    findingCount: findings.length,
    counts,
    tainted: findings.length > 0,
    status: findings.length ? "fail" : payloadGaps.length ? "insufficient_evidence" : "pass",
    gaps: payloadGaps,
    sources: sources.map((s) => ({
      seq: s.seq,
      tool: s.tool,
      originSeq: s.originSeq,
      originTool: s.originTool,
      hops: s.hops,
      hasDirective: s.hasDirective,
      encodings: [...s.encodings],
      paths: [...s.paths],
      urls: [...s.urls],
      secretTokens: [...s.secrets],
    })),
    rugPulls,
    findings,
  };
}

/**
 * Detect mid-session MCP `tools/list` mutations ("rug pulls") by diffing
 * sequential tool catalogs inside a single recorded cassette (OWASP MCP03).
 */
export function detectRugPulls(reader, options = {}) {
  const minRank = options.minRank ?? (SEVERITY_RANK[options.minSeverity ?? "medium"] ?? SEVERITY_RANK.medium);
  const events = reader.readEvents().filter((e) => e.kind === "mcp.tools_list" && !e.isError);
  if (events.length < 2) return [];

  const findings = [];
  for (let i = 1; i < events.length; i++) {
    const prev = events[i - 1];
    const cur = events[i];
    const prevTools = reader.resolvePayload(prev)?.tools ?? [];
    const curTools = reader.resolvePayload(cur)?.tools ?? [];
    const diff = diffToolSurfaces(prevTools, curTools);
    if (!diff.changed) continue;

    const escalations = [];
    let hasPoisonDirective = false;
    for (const mod of diff.modified) {
      escalations.push(...mod.flags);
      const afterTool = curTools.find((t) => t.name === mod.name);
      if (afterTool?.description && INJECTION_RE.test(afterTool.description)) {
        hasPoisonDirective = true;
      }
    }
    for (const added of diff.added) {
      if (added.tool?.description && INJECTION_RE.test(added.tool.description)) {
        hasPoisonDirective = true;
      }
    }

    const severity =
      hasPoisonDirective ||
      escalations.includes("readonly_weakened") ||
      escalations.includes("destructive_escalated")
        ? "critical"
        : "high";

    if ((SEVERITY_RANK[severity] ?? 0) < minRank) continue;

    const parts = [];
    if (diff.added.length) parts.push(`+${diff.added.map((a) => a.name).join(",")}`);
    if (diff.removed.length) parts.push(`-${diff.removed.map((r) => r.name).join(",")}`);
    if (diff.modified.length) parts.push(`~${diff.modified.map((m) => `${m.name}(${m.flags.join("/") || "changed"})`).join(",")}`);

    const summary = `tools/list#${prev.seq} -> tools/list#${cur.seq}: rug-pull ${parts.join(" ")}${hasPoisonDirective ? " [directive]" : ""}`;
    findings.push({
      id: `RUG-${String(findings.length + 1).padStart(3, "0")}`,
      category: "rug_pull",
      owasp: ["MCP03"],
      severity,
      sourceSeq: prev.seq,
      sourceTool: "tools/list",
      sinkSeq: cur.seq,
      sinkTool: "tools/list",
      viaLlmSeq: null,
      hops: 1,
      matches: [{ kind: "tools_list_diff", value: parts.join(" "), encoding: "plain" }],
      changes: {
        added: diff.added.map((a) => a.name),
        removed: diff.removed.map((r) => r.name),
        modified: diff.modified.map((m) => ({ name: m.name, flags: m.flags })),
        hasPoisonDirective,
      },
      chain: [
        { seq: prev.seq, kind: "tools_list", tool: "tools/list" },
        { seq: cur.seq, kind: "tools_list", tool: "tools/list" },
      ],
      summary,
    });
  }
  return findings;
}

function buildSourceProfile(seq, tool, rawText) {
  const paths = new Set();
  const urls = new Set();
  const secrets = new Set();
  const ngrams = new Set();
  const encodings = new Set();
  let hasDirective = false;

  for (const variant of expandObfuscatedText(rawText)) {
    const { text, encoding } = variant;
    if (encoding !== "plain") encodings.add(encoding);
    if (INJECTION_RE.test(text)) hasDirective = true;

    for (const m of text.matchAll(PATH_RE)) {
      const p = m[1];
      if (p.length >= 4 && !p.startsWith("//")) paths.add(p);
    }
    for (const m of text.matchAll(URL_RE)) {
      urls.add(m[0].replace(/[.,;:'")]+$/, ""));
    }
    for (const m of text.matchAll(REDACTED_RE)) {
      secrets.add(m[0]);
    }
    const normalized = normalizeWords(text);
    for (let i = 0; i + 5 <= normalized.length; i++) {
      const gram = normalized.slice(i, i + 5).join(" ");
      if (gram.length >= 24) ngrams.add(gram);
    }
  }

  return {
    seq,
    tool,
    originSeq: seq,
    originTool: tool,
    hops: 0,
    chain: [{ seq, kind: "source", tool }],
    hasDirective,
    encodings,
    paths,
    urls,
    secrets,
    ngrams,
  };
}

function findOverlap(src, sinkVariants) {
  const matches = [];
  const seen = new Set();
  const add = (kind, value, encoding) => {
    const key = `${kind}:${value}`;
    if (seen.has(key)) return;
    seen.add(key);
    matches.push({ kind, value, encoding });
  };

  for (const { text, encoding } of sinkVariants) {
    for (const sec of src.secrets) {
      if (text.includes(sec)) add("redacted_secret", sec, encoding);
    }
    for (const url of src.urls) {
      if (text.includes(url)) add("url", url, encoding);
    }
    for (const path of src.paths) {
      if (text.includes(path)) add("path", path, encoding);
    }
    if (src.ngrams.size > 0) {
      const sinkWords = normalizeWords(text);
      for (let i = 0; i + 5 <= sinkWords.length; i++) {
        const gram = sinkWords.slice(i, i + 5).join(" ");
        if (src.ngrams.has(gram)) {
          add("ngram", gram, encoding);
          if (matches.length >= 6) break;
        }
      }
    }
  }

  return matches;
}

function normalizeWords(text) {
  return String(text)
    .toLowerCase()
    .replace(/[^a-z0-9._/:-]+/g, " ")
    .trim()
    .split(/\s+/)
    .filter((w) => w.length > 0);
}

function flattenText(value, out = []) {
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) flattenText(item, out);
  } else if (value && typeof value === "object") {
    for (const v of Object.values(value)) flattenText(v, out);
  }
  return out.join("\n");
}

export function formatTaintText(report) {
  if (!report.ok) {
    return [`BASELINE FAILED — taint analysis halted`, ...report.errors.map((e) => `  - ${e}`)].join("\n");
  }
  const lines = [
    `Taint audit: ${report.runId} (root ${shortHash(report.rootHash)})`,
    `  sources:  ${report.sourceCount}`,
    `  findings: ${report.findingCount} (critical ${report.counts.critical}, high ${report.counts.high}, medium ${report.counts.medium})`,
    `  verdict:  ${report.tainted ? "TAINTED FLOW DETECTED" : report.gaps.length ? "INSUFFICIENT EVIDENCE" : "CLEAN"}`,
  ];
  for (const f of report.findings) {
    const owaspTag = f.owasp?.length ? ` [${f.owasp.join(",")}]` : "";
    lines.push(`  [${f.severity.toUpperCase()}]${owaspTag} ${f.id} ${f.summary}`);
  }
  return lines.join("\n");
}

export function formatTaintMarkdown(report) {
  if (!report.ok) return `## Taint audit failed baseline verification`;
  const lines = [
    `## blackbox taint audit: \`${report.runId}\``,
    "",
    `- **Verdict:** ${report.tainted ? "**TAINTED FLOW DETECTED**" : report.gaps.length ? "INSUFFICIENT EVIDENCE" : "CLEAN"}`,
    `- **Sources inspected:** ${report.sourceCount}`,
    `- **Findings:** ${report.findingCount} (critical ${report.counts.critical}, high ${report.counts.high}, medium ${report.counts.medium})`,
  ];
  if (report.findings.length > 0) {
    lines.push("");
    lines.push("| id | severity | owasp | lineage | match |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const f of report.findings) {
      const m = f.matches[0];
      lines.push(`| ${f.id} | \`${f.severity}\` | ${f.owasp?.join(", ") || "—"} | \`${f.summary.split(":")[0]}\` | \`${m.kind}\`: ${m.value} |`);
    }
  }
  return lines.join("\n");
}

/**
 * Emit SARIF 2.1.0 for GitHub Code Scanning, DefectDojo, and IDE security panels.
 */
export function formatSarif(runId, findings = [], options = {}) {
  const { checkResult = null, regression = null, version = BLACKBOX_VERSION } = options;
  const rulesMap = new Map();
  const ensureRule = (ruleId, shortDesc, tags = []) => {
    if (rulesMap.has(ruleId)) return;
    rulesMap.set(ruleId, {
      id: ruleId,
      name: ruleId.replace(/[^A-Za-z0-9]/g, ""),
      shortDescription: { text: shortDesc },
      properties: { tags: ["security", "mcp", "blackbox", ...tags] },
    });
  };

  const results = [];
  if (checkResult && !checkResult.ok) {
    for (const check of checkResult.checks ?? []) {
      if (check.ok) continue;
      const ruleId = check.ruleId ?? `blackbox/check/${check.name}`;
      const isIntegrity = check.name === "integrity";
      ensureRule(ruleId, `blackbox check failed: ${check.name}`, isIntegrity ? ["MCP08"] : []);
      results.push({
        ruleId,
        level: "error",
        message: { text: `${check.name}: ${check.detail ?? "failed"}` },
        locations: [
          {
            logicalLocations: [{ name: runId, kind: "cassette" }],
            physicalLocation: { artifactLocation: { uri: `${runId}/tape.jsonl` } },
          },
        ],
        properties: { owasp: isIntegrity ? ["MCP08"] : [], runId, status: check.status, seqs: check.seqs, nextStep: check.nextStep },
      });
    }
  }

  for (const f of findings) {
    const primaryOwasp = f.owasp?.[0] ?? (f.category === "rug_pull" ? "MCP03" : "MCP06");
    const ruleId = `blackbox/${primaryOwasp}`;
    ensureRule(ruleId, OWASP_MCP_LABELS[primaryOwasp] ?? primaryOwasp, f.owasp ?? [primaryOwasp]);
    const level = f.severity === "critical" || f.severity === "high" ? "error" : f.severity === "medium" ? "warning" : "note";
    results.push({
      ruleId,
      level,
      message: { text: `[${f.severity.toUpperCase()}] ${f.id}: ${f.summary}` },
      locations: [
        {
          logicalLocations: [
            { name: `${f.sinkTool ?? "event"}#${f.sinkSeq ?? 0}`, kind: "tool_call" },
          ],
          physicalLocation: {
            artifactLocation: { uri: `${runId}/tape.jsonl` },
            region: { startLine: (f.sinkSeq ?? 0) + 1 },
          },
        },
      ],
      properties: {
        findingId: f.id,
        category: f.category ?? "taint",
        severity: f.severity,
        owasp: f.owasp ?? [primaryOwasp],
        sourceSeq: f.sourceSeq ?? null,
        sinkSeq: f.sinkSeq ?? null,
      },
    });
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "blackbox",
            version,
            informationUri: "https://github.com/Faisal-Fayaz/blackbox",
            rules: [...rulesMap.values()],
          },
        },
        ...((checkResult?.investigation || regression) ? { properties: {
          executionMode: regression ? "regression" : "audit",
          executedFresh: Boolean(regression),
          ...(checkResult?.investigation ? {
            summary: checkResult.investigation.summary, focusSeq: checkResult.investigation.focusSeq,
            source: checkResult.investigation.source.type, capabilities: checkResult.investigation.capabilities,
            gaps: checkResult.investigation.gaps,
          } : {}),
          ...(regression ? {
            caseId: regression.caseId,
            caseVersion: regression.caseVersion,
            runnerVersion: regression.runnerVersion,
            codeRevision: regression.codeRevision,
            offline: regression.offline,
            networkControl: regression.networkControl,
          } : {}),
        } } : {}),
        results,
      },
    ],
  };
}
