import { sha256 } from "./canonical.js";

/**
 * Write-time secret redaction with deterministic placeholder tokens.
 *
 * Unlike destructive `[REDACTED]` scrubbing, tagging each scrubbed secret with
 * an 8-hex SHA-256 fingerprint lets replay and diff tell whether two scrubbed
 * values were identical without ever writing the secret itself to disk.
 */

const SECRET_KEY_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[-_]?key|anthropic-api-key|openai-api-key|access[-_]?token|refresh[-_]?token|auth[-_]?token|id[-_]?token|bearer|secret|client[-_]?secret|password|passwd|private[-_]?key|github[-_]?token|gh[-_]?token|aws[-_]?secret[-_]?access[-_]?key|aws[-_]?session[-_]?token)$/i;

const SECRET_VALUE_PATTERNS = [
  // OpenAI / Anthropic style keys
  /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
  // GitHub tokens
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  // AWS access key IDs
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  // Slack tokens
  /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g,
  // Google API keys
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  // JWT tokens echoed outside auth headers
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{5,})?\b/g,
  // PEM private key blocks
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  // Bearer tokens in arbitrary text
  /(Bearer\s+)([A-Za-z0-9._~+/-]{16,}=*)/gi,
];

function tag(secret) {
  return `<REDACTED:${sha256(String(secret)).slice(0, 8)}>`;
}

export function redactString(input, stats) {
  if (typeof input !== "string" || input.length === 0) return input;
  let out = input;

  for (const pattern of SECRET_VALUE_PATTERNS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, (...args) => {
      const match = args[0];
      // Preserve `Bearer ` prefix for readability when matched by group.
      if (args.length >= 4 && typeof args[1] === "string" && typeof args[2] === "string" && /^bearer\s+$/i.test(args[1])) {
        if (stats) stats.count++;
        return `${args[1]}${tag(args[2])}`;
      }
      if (stats) stats.count++;
      return tag(match);
    });
  }

  return out;
}

export function redactValue(value, options = {}) {
  const { enabled = true, stats = { count: 0 }, keyHint = null } = options;
  if (!enabled) return value;

  if (keyHint && SECRET_KEY_RE.test(keyHint)) {
    if (typeof value === "string" && value.length > 0 && !value.startsWith("<REDACTED:")) {
      // Preserve "Bearer " scheme label if present.
      const m = /^(Bearer\s+)(.+)$/i.exec(value);
      stats.count++;
      return m ? `${m[1]}${tag(m[2])}` : tag(value);
    }
    if (Array.isArray(value)) {
      return value.map((item) => redactValue(item, { enabled, stats, keyHint }));
    }
  }

  if (typeof value === "string") {
    return redactString(value, stats);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, { enabled, stats }));
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactValue(v, { enabled, stats, keyHint: k });
    }
    return out;
  }
  return value;
}

export function redactHeaders(headers, options = {}) {
  const { enabled = true, stats = { count: 0 } } = options;
  if (!headers || typeof headers !== "object") return {};
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k] = redactValue(v, { enabled, stats, keyHint: k });
  }
  return out;
}

export function isSensitiveFile(relPath) {
  const base = relPath.split("/").pop() ?? relPath;
  if (/^\.env(?:\..+)?$/i.test(base) && !/\.env\.(?:example|sample|template)$/i.test(base)) {
    return true;
  }
  if (/\.(?:pem|key|p12|pfx|keystore|jks|kdbx)$/i.test(base)) return true;
  if (/^(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|\.npmrc|\.pypirc|credentials\.json)$/i.test(base)) {
    return true;
  }
  return false;
}
