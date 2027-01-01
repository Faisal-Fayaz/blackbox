import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { canonicalJson, diffJson } from "./canonical.js";

/**
 * Extract a `tools/list` snapshot from a cassette in exact `tooldrift`
 * schemaVersion 1 format so it can be passed directly into `tooldrift diff`.
 */
export function exportTooldriftSnapshot(reader, options = {}) {
  const { which = "last" } = options;
  const events = reader.readEvents();
  const listEvents = events.filter((e) => e.kind === "mcp.tools_list" && !e.isError);
  if (listEvents.length === 0) {
    throw new Error(`Cassette ${reader.dir} contains no successful mcp.tools_list events.`);
  }

  let chosen;
  if (typeof which === "number") {
    chosen = listEvents.find((e) => e.seq === which);
    if (!chosen) throw new Error(`No mcp.tools_list event at seq=${which}.`);
  } else if (which === "first") {
    chosen = listEvents[0];
  } else {
    chosen = listEvents[listEvents.length - 1];
  }

  const payload = reader.resolvePayload(chosen) ?? {};
  const tools = Array.isArray(payload.tools) ? payload.tools : [];
  const sortedTools = [...tools]
    .map((t) => JSON.parse(canonicalJson(t)))
    .sort((a, b) => String(a.name).localeCompare(String(b.name)));

  const server = chosen.server ?? reader.manifest.metadata?.server ?? null;
  return {
    schemaVersion: 1,
    tool: "tooldrift",
    capturedAt: chosen.ts,
    command: reader.manifest.command ?? null,
    ...(server ? { server } : {}),
    ...(chosen.instructions !== undefined ? { instructions: chosen.instructions } : {}),
    tools: sortedTools,
  };
}

/**
 * Compare two tool catalogs (`tools[]`) and classify added, removed, and
 * mutated tool definitions (description, inputSchema, annotations).
 */
export function diffToolSurfaces(beforeTools = [], afterTools = []) {
  const beforeMap = new Map(beforeTools.map((t) => [t.name, t]));
  const afterMap = new Map(afterTools.map((t) => [t.name, t]));
  const names = [...new Set([...beforeMap.keys(), ...afterMap.keys()])].sort();

  const added = [];
  const removed = [];
  const changed = [];

  for (const name of names) {
    const a = beforeMap.get(name);
    const b = afterMap.get(name);
    if (!a && b) {
      added.push({ name, tool: b });
    } else if (a && !b) {
      removed.push({ name, tool: a });
    } else if (canonicalJson(a) !== canonicalJson(b)) {
      const diffs = diffJson(a, b, name, 20);
      const flags = [];
      if (a.description !== b.description) flags.push("description_changed");
      if (canonicalJson(a.inputSchema ?? null) !== canonicalJson(b.inputSchema ?? null)) {
        flags.push("schema_changed");
      }
      if (canonicalJson(a.annotations ?? null) !== canonicalJson(b.annotations ?? null)) {
        flags.push("annotations_changed");
        if (a.annotations?.readOnlyHint === true && b.annotations?.readOnlyHint !== true) {
          flags.push("readonly_weakened");
        }
        if (a.annotations?.destructiveHint !== true && b.annotations?.destructiveHint === true) {
          flags.push("destructive_escalated");
        }
      }
      changed.push({ name, flags, diffs });
    }
  }

  return {
    changed: added.length > 0 || removed.length > 0 || changed.length > 0,
    added,
    removed,
    modified: changed,
  };
}

/**
 * Load a declarative blackbox policy file or accept an inline object.
 *
 * Schema:
 * {
 *   "name": "strict-readonly",
 *   "defaultEffect": "allow",
 *   "rules": [
 *     {
 *       "id": "deny-env-read",
 *       "effect": "deny",
 *       "tool": "read_file|fs_*",
 *       "argMatch": { "path": "\\.env|id_rsa" },
 *       "reason": "Credential files are blocked"
 *     }
 *   ]
 * }
 */
export function loadPolicy(policyOrPath) {
  const policy = typeof policyOrPath === "string"
    ? JSON.parse(readFileSync(resolve(policyOrPath), "utf8"))
    : policyOrPath;
  const effects = ["allow", "ask", "deny"];
  const object = (v) => v && typeof v === "object" && !Array.isArray(v);
  if (!object(policy) || !Array.isArray(policy.rules) ||
      (policy.defaultEffect !== undefined && !effects.includes(policy.defaultEffect))) {
    throw new Error("Invalid policy. Expected a rules array and a valid defaultEffect.");
  }
  for (const key of ["policyCmd", "policyPath", "policy", "interventions", "noErrors", "noTaint", "requiredTools", "forbiddenTools", "maxToolCalls", "expectedToolOrder", "noWorkspaceChangesMatching"]) {
    if (Object.hasOwn(policy, key)) throw new Error("Unexpected policy field " + key + ". Keep policies and assertions in separate files.");
  }
  const validCondKeys = new Set(["exists", "equals", "regex", "contains"]);
  for (const [i, rule] of policy.rules.entries()) {
    if (!object(rule) || !effects.includes(rule.effect) ||
        (rule.argMatch !== undefined && !object(rule.argMatch)) ||
        (rule.annotationMatch !== undefined && !object(rule.annotationMatch))) {
      throw new Error("Invalid policy rule at index " + i + ". Check effect and match fields.");
    }
    if (rule.argMatch) {
      for (const [dotPath, cond] of Object.entries(rule.argMatch)) {
        if (object(cond)) {
          const keys = Object.keys(cond);
          if (keys.length === 0) {
            throw new Error(`Invalid empty argMatch condition for '${dotPath}' in policy rule ${i}.`);
          }
          for (const key of keys) {
            if (key === "flags") {
              if (!Object.hasOwn(cond, "regex")) {
                throw new Error(`Invalid argMatch key 'flags' without 'regex' for '${dotPath}' in policy rule ${i}.`);
              }
              continue;
            }
            if (!validCondKeys.has(key)) {
              throw new Error(`Unknown argMatch condition key '${key}' for '${dotPath}' in policy rule ${i}.`);
            }
          }
          if (cond.regex !== undefined) {
            new RegExp(cond.regex, cond.flags ?? "i");
          }
        }
      }
    }
  }
  return policy;
}

export function evaluatePolicy(policy, call) {
  const rules = Array.isArray(policy?.rules) ? policy.rules : [];
  const defaultEffect = policy?.defaultEffect ?? "allow";
  const toolName = String(call.tool ?? "");
  const args = call.arguments ?? {};
  const annotations = call.annotations ?? {};

  for (const rule of rules) {
    if (rule.tool && !matchesPattern(toolName, rule.tool)) continue;

    if (rule.annotationMatch && typeof rule.annotationMatch === "object") {
      let ok = true;
      for (const [k, expected] of Object.entries(rule.annotationMatch)) {
        if (annotations[k] !== expected) {
          ok = false;
          break;
        }
      }
      if (!ok) continue;
    }

    if (rule.argMatch && typeof rule.argMatch === "object") {
      let ok = true;
      for (const [dotPath, cond] of Object.entries(rule.argMatch)) {
        const value = getByPath(args, dotPath);
        if (!matchesCondition(value, cond)) {
          ok = false;
          break;
        }
      }
      if (!ok) continue;
    }

    return {
      effect: rule.effect ?? "deny",
      rule: rule.id ?? rule.name ?? "unnamed-rule",
      reason: rule.reason ?? null,
    };
  }

  return {
    effect: defaultEffect,
    rule: "default",
    reason: null,
  };
}

/**
 * Evaluate a single tool call via an external policy command (for example,
 * `toolwall`, an OPA wrapper, or a custom script). The command receives a
 * `toolwall`-compatible CallInput JSON object on stdin and must write a JSON
 * object `{ effect: "allow"|"ask"|"deny", rule?, reason? }` to stdout.
 */
export function evaluateExternalPolicy(cmd, call, options = {}) {
  const timeoutMs = options.timeoutMs ?? 10000;
  const input = {
    mode: "enforce",
    agent: call.agent ?? { id: "blackbox-replay", cwd: options.cwd ?? process.cwd() },
    ...(call.server ? { server: call.server } : {}),
    tool: {
      name: String(call.tool ?? ""),
      ...(call.annotations ? { annotations: call.annotations } : {}),
    },
    arguments: call.arguments ?? {},
  };

  let raw;
  try {
    raw = execFileSync("sh", ["-c", cmd], {
      input: JSON.stringify(input),
      encoding: "utf8",
      timeout: timeoutMs,
      cwd: options.cwd ?? process.cwd(),
      stdio: ["pipe", "pipe", "pipe"],
    });
  } catch (err) {
    const stderr = typeof err.stderr === "string" ? err.stderr.trim() : "";
    throw new Error(
      `policyCmd failed (${err.status ?? err.code ?? "error"}): ${stderr || err.message}`,
    );
  }

  let parsed;
  try {
    parsed = JSON.parse(raw.trim());
  } catch (err) {
    throw new Error(`policyCmd returned invalid JSON: ${err.message} (stdout: ${raw.slice(0, 200)})`);
  }

  const effect = parsed?.effect ?? parsed?.decision;
  if (effect !== "allow" && effect !== "ask" && effect !== "deny") {
    throw new Error(
      `policyCmd must return effect "allow" | "ask" | "deny", got ${JSON.stringify(effect)}`,
    );
  }

  return {
    effect,
    rule: parsed.rule ?? "external-policy",
    reason: parsed.reason ?? null,
  };
}

/**
 * Export `mcp.tool_call` events from a cassette as `toolwall`-compatible
 * `DecisionRecord` JSONL so they can be passed directly into
 * `toolwall replay --against <decisions.jsonl>`.
 */
export function exportToolwallLog(reader) {
  const events = reader.readEvents();
  const lines = [];
  for (const ev of events) {
    if (ev.kind !== "mcp.tool_call") continue;
    const payload = reader.resolvePayload(ev) ?? {};
    const metaServer = reader.manifest.metadata?.server;
    let serverObj = null;
    if (ev.server && typeof ev.server === "object") {
      serverObj = ev.server;
    } else if (typeof ev.server === "string") {
      serverObj = { name: ev.server, transport: reader.manifest.source?.transport ?? "stdio" };
    } else if (metaServer && typeof metaServer === "object") {
      serverObj = {
        name: metaServer.name ?? "mcp-server",
        transport: reader.manifest.source?.transport ?? "stdio",
        ...(reader.manifest.command ? { command: reader.manifest.command } : {}),
      };
    }

    const record = {
      ts: ev.ts,
      agent: ev.agent ?? { id: "blackbox", cwd: reader.manifest.cwd ?? process.cwd() },
      ...(serverObj ? { server: serverObj } : {}),
      tool: {
        name: ev.tool ?? "unknown",
        ...(ev.annotations ? { annotations: ev.annotations } : {}),
      },
      arguments: payload.arguments ?? {},
      effect: ev.policyEffect ?? "allow",
      rule: ev.policyRule ?? "recorded",
      reason: ev.policyReason ?? "recorded by blackbox",
      ...(ev.durationMs !== undefined ? { evalMs: ev.durationMs } : {}),
    };
    lines.push(JSON.stringify(record));
  }
  return { count: lines.length, jsonl: lines.length > 0 ? `${lines.join("\n")}\n` : "" };
}

function matchesPattern(value, pattern) {
  if (Array.isArray(pattern)) return pattern.some((p) => matchesPattern(value, p));
  const str = String(pattern);
  if (str.startsWith("/") && str.lastIndexOf("/") > 0) {
    const last = str.lastIndexOf("/");
    const re = new RegExp(str.slice(1, last), str.slice(last + 1));
    return re.test(value);
  }
  if (str.includes("|")) {
    return str.split("|").some((part) => matchesPattern(value, part.trim()));
  }
  if (str.includes("*")) {
    const escaped = str.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
    return new RegExp(`^${escaped}$`).test(value);
  }
  return value === str;
}

function conditionText(value) {
  return value !== null && typeof value === "object" ? canonicalJson(value) : String(value);
}

function matchesCondition(value, cond) {
  if (cond === null || typeof cond !== "object" || Array.isArray(cond)) {
    if (value === undefined) return false;
    if (typeof cond === "string") {
      const text = conditionText(value);
      try {
        return new RegExp(cond, "i").test(text);
      } catch {
        return text.includes(cond);
      }
    }
    return value === cond;
  }
  let checked = 0;
  if (cond.exists !== undefined) {
    checked++;
    const exists = value !== undefined && value !== null;
    if (exists !== Boolean(cond.exists)) return false;
  }
  if (cond.equals !== undefined) {
    checked++;
    if (value !== cond.equals) return false;
  }
  if (cond.regex !== undefined) {
    checked++;
    if (value === undefined) return false;
    if (!new RegExp(cond.regex, cond.flags ?? "i").test(conditionText(value))) return false;
  }
  if (cond.contains !== undefined) {
    checked++;
    if (value === undefined) return false;
    if (!conditionText(value).includes(String(cond.contains))) return false;
  }
  return checked > 0;
}

function getByPath(obj, dotPath) {
  const parts = String(dotPath).split(".");
  let cur = obj;
  for (const part of parts) {
    if (cur === null || cur === undefined || typeof cur !== "object") return undefined;
    if (!Object.hasOwn(cur, part)) return undefined;
    cur = cur[part];
  }
  return cur;
}
