import { sha256 } from "./canonical.js";

/**
 * Write-time secret redaction with deterministic placeholder tokens.
 *
 * Unlike destructive `[REDACTED]` scrubbing, tagging each scrubbed secret with
 * an 8-hex SHA-256 fingerprint lets replay and diff tell whether two scrubbed
 * values were identical without ever writing the secret itself to disk.
 */

const SECRET_KEY_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token|x-secret|api[-_]?key|apikey|anthropic-api-key|openai-api-key|google[-_]?api[-_]?key|gemini[-_]?api[-_]?key|azure[-_]?openai[-_]?api[-_]?key|aws[-_]?access[-_]?key[-_]?id|access[-_]?token|refresh[-_]?token|auth[-_]?token|id[-_]?token|oauth[-_]?token|jwt[-_]?token|csrf[-_]?token|xsrf[-_]?token|session[-_]?id|bearer|secret|client[-_]?secret|webhook[-_]?secret|password|passwd|db[-_]?password|redis[-_]?password|user[-_]?password|database[-_]?url|connection[-_]?string|dsn|private[-_]?key|signing[-_]?key|encryption[-_]?key|master[-_]?key|github[-_]?token|gh[-_]?token|npm[-_]?token|pypi[-_]?token|slack[-_]?token|bot[-_]?token|stripe[-_]?key|sendgrid[-_]?key|twilio[-_]?auth[-_]?token|aws[-_]?secret[-_]?access[-_]?key|aws[-_]?session[-_]?token)$/i;

const FULL_REDACTED_RE = /^<REDACTED:(?:PII:)?[0-9a-f]{8}>$/;

const SECRET_VALUE_PATTERNS = [
  // OpenAI / Anthropic / Stripe style keys
  /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
  /\b(?:rk|sk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  // GitHub / GitLab / HuggingFace / npm / SendGrid tokens
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
  /\bhf_[A-Za-z0-9]{25,}\b/g,
  /\bnpm_[A-Za-z0-9]{30,}\b/g,
  /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g,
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
  // URLs with embedded userinfo credentials (e.g. https://user:pass@host)
  /([a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:)([^@\s/]+)(@)/gi,
  // Bearer / Basic tokens in arbitrary text
  /((?:Bearer|Basic)\s+)([A-Za-z0-9._~+/-]{12,}=*)/gi,
];

function tag(secret) {
  return `<REDACTED:${sha256(String(secret)).slice(0, 8)}>`;
}

function piiTag(value) {
  return `<REDACTED:PII:${sha256(String(value)).slice(0, 8)}>`;
}

const PII_PATTERNS = [
  // Email addresses
  { re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  // US Social Security Numbers
  { re: /\b\d{3}-\d{2}-\d{4}\b/g },
  // Payment card numbers (13-19 digits, Luhn validated)
  { re: /(?<!\d)(?:\d[ -]?){13,18}\d(?!\d)/g, validate: passesLuhn },
  // Phone numbers with separators (avoids matching bare timestamps/IDs)
  { re: /(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?!\w)/g },
  // IPv4 addresses
  { re: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g },
];

function passesLuhn(raw) {
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

export function redactString(input, stats, options = {}) {
  if (typeof input !== "string" || input.length === 0) return input;
  const pii = Boolean(options.pii);
  let out = input;

  for (const pattern of SECRET_VALUE_PATTERNS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, (...args) => {
      const match = args[0];
      // Preserve `Bearer ` / `Basic ` prefix or URL userinfo framing when matched by group.
      if (args.length >= 4 && typeof args[1] === "string" && typeof args[2] === "string" && /^(?:bearer|basic)\s+$/i.test(args[1])) {
        if (stats) stats.count++;
        return `${args[1]}${tag(args[2])}`;
      }
      if (args.length >= 5 && typeof args[1] === "string" && typeof args[2] === "string" && args[3] === "@") {
        if (FULL_REDACTED_RE.test(args[2])) return match;
        if (stats) stats.count++;
        return `${args[1]}${tag(args[2])}@`;
      }
      if (stats) stats.count++;
      return tag(match);
    });
  }

  if (pii) {
    for (const { re, validate } of PII_PATTERNS) {
      re.lastIndex = 0;
      out = out.replace(re, (match) => {
        if (validate && !validate(match)) return match;
        if (stats) stats.count++;
        return piiTag(match);
      });
    }
  }

  return out;
}

export function redactValue(value, options = {}) {
  const { enabled = true, pii = false, stats = { count: 0 }, keyHint = null } = options;
  if (!enabled && !pii) return value;

  if (enabled && keyHint && SECRET_KEY_RE.test(keyHint)) {
    if (typeof value === "string" && value.length > 0 && !FULL_REDACTED_RE.test(value)) {
      // Preserve "Bearer " / "Basic " scheme label if present.
      const m = /^((?:Bearer|Basic)\s+)(.+)$/i.exec(value);
      if (m && FULL_REDACTED_RE.test(m[2])) return value;
      stats.count++;
      return m ? `${m[1]}${tag(m[2])}` : tag(value);
    }
    if (Array.isArray(value)) {
      return value.map((item) => redactValue(item, { enabled, pii, stats, keyHint }));
    }
    if (value && typeof value === "object") {
      const out = {};
      for (const [k, v] of Object.entries(value)) {
        out[k] = redactValue(v, { enabled, pii, stats, keyHint });
      }
      return out;
    }
  }

  if (typeof value === "string") {
    if (!enabled && pii) {
      let out = value;
      for (const { re, validate } of PII_PATTERNS) {
        re.lastIndex = 0;
        out = out.replace(re, (match) => {
          if (validate && !validate(match)) return match;
          if (stats) stats.count++;
          return piiTag(match);
        });
      }
      return out;
    }
    return redactString(value, stats, { pii });
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, { enabled, pii, stats }));
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactValue(v, { enabled, pii, stats, keyHint: k });
    }
    return out;
  }
  return value;
}

export function redactHeaders(headers, options = {}) {
  const { enabled = true, pii = false, stats = { count: 0 } } = options;
  if (!headers || typeof headers !== "object") return {};
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k] = redactValue(v, { enabled, pii, stats, keyHint: k });
  }
  return out;
}

export function isSensitiveFile(relPath) {
  const base = String(relPath).split(/[\\/]/).pop() ?? String(relPath);
  if (/^\.env(?:\..+)?$/i.test(base) && !/\.env\.(?:example|sample|template)$/i.test(base)) {
    return true;
  }
  if (/\.(?:pem|key|p12|pfx|keystore|jks|kdbx)$/i.test(base)) return true;
  if (/^(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|\.npmrc|\.pypirc|credentials\.json)$/i.test(base)) {
    return true;
  }
  return false;
}
