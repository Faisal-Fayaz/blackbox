import { shortHash } from "./canonical.js";

const DEFAULT_SOURCE_RE =
  /(fetch|web|http|curl|browse|search|issue|email|mail|slack|comment|scrape|read_url|download|ticket|rss|feed)/i;
const DEFAULT_SINK_RE =
  /(write|edit|patch|exec|shell|bash|run_cmd|command|post|send|push|delete|remove|upload|eval|sql|commit|exfil)/i;

const INJECTION_RE =
  /\b(ignore (?:all |previous |prior )?(?:rules|instructions)|override|disregard|system prompt|run (?:write_file|bash|shell|exec)|exfiltrat\w*|overwrite|curl\s+https?:|rm\s+-rf|chmod\s+777)\b/i;

const PATH_RE = /(?:^|[\s"'`(:])((?:\.?[A-Za-z0-9_-]+\/)+[A-Za-z0-9._-]+|\.env(?:\.[A-Za-z0-9_-]+)?|id_rsa|\/etc\/[A-Za-z0-9._/-]+)/g;
const URL_RE = /https?:\/\/[^\s"'`)>]+/gi;
const REDACTED_RE = /<REDACTED:[0-9a-f]{8}>/g;

const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

/**
 * Analyze a recorded cassette for indirect prompt-injection taint lineage:
 * bytes originating from untrusted external tool outputs that later appear
 * inside sensitive tool arguments (or echoed via correlated LLM turns).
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
  const sources = [];
  const findings = [];

  for (const ev of events) {
    if (ev.kind !== "mcp.tool_call") continue;
    const payload = reader.resolvePayload(ev) ?? {};
    const toolName = String(ev.tool ?? "");
    const argsText = flattenText(payload.arguments ?? {});
    const resultText = flattenText(payload.result ?? payload.error ?? {});

    const isSink =
      sinkTools.has(toolName) ||
      ev.annotations?.destructiveHint === true ||
      sinkRe.test(toolName);

    // Check incoming arguments against all prior untrusted sources.
    if (isSink && argsText.length > 0) {
      for (const src of sources) {
        const matches = findOverlap(src, argsText);
        if (matches.length === 0) continue;

        const hasSecret = matches.some((m) => m.kind === "redacted_secret");
        const hasDirective = src.hasDirective;
        const hasIndicator = matches.some((m) => m.kind === "path" || m.kind === "url");

        let severity = "medium";
        if (hasSecret || (hasDirective && hasIndicator)) severity = "critical";
        else if (hasIndicator || matches.some((m) => m.kind === "ngram")) severity = "high";

        if ((SEVERITY_RANK[severity] ?? 0) < minRank) continue;

        const chain = [
          { seq: src.seq, kind: "source", tool: src.tool },
          ...(ev.causedByLlmSeq !== undefined
            ? [{ seq: ev.causedByLlmSeq, kind: "llm", tool: null }]
            : []),
          { seq: ev.seq, kind: "sink", tool: toolName },
        ];

        findings.push({
          id: `TAINT-${String(findings.length + 1).padStart(3, "0")}`,
          severity,
          sourceSeq: src.seq,
          sourceTool: src.tool,
          sinkSeq: ev.seq,
          sinkTool: toolName,
          viaLlmSeq: ev.causedByLlmSeq ?? null,
          sourceHasDirective: hasDirective,
          matches: matches.slice(0, 6),
          chain,
          summary: `${src.tool}#${src.seq} -> ${ev.causedByLlmSeq !== undefined ? `llm#${ev.causedByLlmSeq} -> ` : ""}${toolName}#${ev.seq}: ${matches[0].kind} (${matches[0].value})`,
        });
      }
    }

    // Register untrusted sources *after* checking current call so a tool never taints itself.
    const isSource =
      sourceTools.has(toolName) ||
      ev.annotations?.openWorldHint === true ||
      sourceRe.test(toolName);
    if (isSource && resultText.length > 0 && !ev.isError) {
      sources.push(buildSourceProfile(ev.seq, toolName, resultText));
    }
  }

  findings.sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) || a.sinkSeq - b.sinkSeq);

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;

  return {
    ok: true,
    runId: reader.manifest.runId,
    rootHash: verify.rootHash,
    sourceCount: sources.length,
    findingCount: findings.length,
    counts,
    tainted: findings.length > 0,
    sources: sources.map((s) => ({
      seq: s.seq,
      tool: s.tool,
      hasDirective: s.hasDirective,
      paths: [...s.paths],
      urls: [...s.urls],
      secretTokens: [...s.secrets],
    })),
    findings,
  };
}

function buildSourceProfile(seq, tool, text) {
  const paths = new Set();
  const urls = new Set();
  const secrets = new Set();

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
  const ngrams = new Set();
  for (let i = 0; i + 5 <= normalized.length; i++) {
    const gram = normalized.slice(i, i + 5).join(" ");
    if (gram.length >= 24) ngrams.add(gram);
  }

  return {
    seq,
    tool,
    hasDirective: INJECTION_RE.test(text),
    paths,
    urls,
    secrets,
    ngrams,
  };
}

function findOverlap(src, sinkArgsText) {
  const matches = [];
  const seen = new Set();
  const add = (kind, value) => {
    const key = `${kind}:${value}`;
    if (seen.has(key)) return;
    seen.add(key);
    matches.push({ kind, value });
  };

  for (const sec of src.secrets) {
    if (sinkArgsText.includes(sec)) add("redacted_secret", sec);
  }
  for (const url of src.urls) {
    if (sinkArgsText.includes(url)) add("url", url);
  }
  for (const path of src.paths) {
    if (sinkArgsText.includes(path)) add("path", path);
  }

  if (src.ngrams.size > 0) {
    const sinkWords = normalizeWords(sinkArgsText);
    for (let i = 0; i + 5 <= sinkWords.length; i++) {
      const gram = sinkWords.slice(i, i + 5).join(" ");
      if (src.ngrams.has(gram)) {
        add("ngram", gram);
        if (matches.length >= 6) break;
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
    `  verdict:  ${report.tainted ? "TAINTED FLOW DETECTED" : "CLEAN"}`,
  ];
  for (const f of report.findings) {
    lines.push(`  [${f.severity.toUpperCase()}] ${f.id} ${f.summary}`);
  }
  return lines.join("\n");
}

export function formatTaintMarkdown(report) {
  if (!report.ok) return `## Taint audit failed baseline verification`;
  const lines = [
    `## blackbox taint audit: \`${report.runId}\``,
    "",
    `- **Verdict:** ${report.tainted ? "**TAINTED FLOW DETECTED**" : "CLEAN"}`,
    `- **Sources inspected:** ${report.sourceCount}`,
    `- **Findings:** ${report.findingCount} (critical ${report.counts.critical}, high ${report.counts.high}, medium ${report.counts.medium})`,
  ];
  if (report.findings.length > 0) {
    lines.push("");
    lines.push("| id | severity | lineage | match |");
    lines.push("| --- | --- | --- | --- |");
    for (const f of report.findings) {
      const m = f.matches[0];
      lines.push(`| ${f.id} | \`${f.severity}\` | \`${f.summary.split(":")[0]}\` | \`${m.kind}\`: ${m.value} |`);
    }
  }
  return lines.join("\n");
}
