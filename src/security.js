import fs from "node:fs";
import path from "node:path";

export const MAX_PAYLOAD_BYTES = 2 * 1024 * 1024; // 2 MB
export const MAX_JSON_DEPTH = 64;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export class SecurityError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "SecurityError";
    this.code = code;
  }
}

/**
 * Recursively sanitize parsed JSON values to prevent prototype pollution
 * and enforce maximum nesting depth.
 */
export function sanitizeValue(value, depth = 0, maxDepth = MAX_JSON_DEPTH) {
  if (depth > maxDepth) {
    throw new SecurityError("JSON_DEPTH_EXCEEDED", `JSON nesting depth exceeds limit of ${maxDepth}`);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    const out = new Array(value.length);
    for (let i = 0; i < value.length; i += 1) {
      out[i] = sanitizeValue(value[i], depth + 1, maxDepth);
    }
    return out;
  }
  const out = Object.create(null);
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new SecurityError("PROTOTYPE_POLLUTION_KEY", `Forbidden key "${key}" rejected`);
    }
    out[key] = sanitizeValue(value[key], depth + 1, maxDepth);
  }
  return out;
}

/**
 * Parse JSON with strict size, null-byte, nesting-depth, and prototype-pollution guards.
 */
export function safeJsonParse(raw, { maxBytes = MAX_PAYLOAD_BYTES, maxDepth = MAX_JSON_DEPTH } = {}) {
  if (typeof raw !== "string") {
    throw new SecurityError("INVALID_INPUT", "JSON input must be a string");
  }
  const byteLen = Buffer.byteLength(raw, "utf8");
  if (byteLen > maxBytes) {
    throw new SecurityError("PAYLOAD_TOO_LARGE", `Payload size ${byteLen} bytes exceeds limit of ${maxBytes} bytes`);
  }
  if (raw.includes("\u0000")) {
    throw new SecurityError("NULL_BYTE", "Null byte rejected in JSON input");
  }
  // Quick pre-check for raw __proto__ key before JSON.parse so even V8 special handling is caught
  if (/"(?:__proto__|constructor|prototype)"\s*:/.test(raw)) {
    throw new SecurityError("PROTOTYPE_POLLUTION_KEY", "Forbidden prototype key rejected in JSON input");
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new SecurityError("MALFORMED_JSON", "Malformed JSON");
  }
  return sanitizeValue(parsed, 0, maxDepth);
}

/**
 * Resolve a target path and verify it stays strictly within rootDir after symlink resolution.
 */
export function safeResolvePath(targetPath, rootDir = process.cwd()) {
  if (typeof targetPath !== "string" || targetPath.trim() === "") {
    throw new SecurityError("INVALID_PATH", "Path must be a non-empty string");
  }
  if (targetPath.includes("\u0000")) {
    throw new SecurityError("NULL_BYTE", "Null byte rejected in path");
  }
  const canonicalRoot = fs.realpathSync(path.resolve(rootDir));
  const candidate = path.resolve(canonicalRoot, targetPath);

  // Check lexical containment before hitting the filesystem
  const relLex = path.relative(canonicalRoot, candidate);
  if (relLex.startsWith("..") || path.isAbsolute(relLex)) {
    throw new SecurityError("PATH_TRAVERSAL", `Path "${targetPath}" escapes allowed root`);
  }

  if (!fs.existsSync(candidate)) {
    throw new SecurityError("PATH_NOT_FOUND", `Path does not exist: ${targetPath}`);
  }

  // Resolve symlinks and re-verify containment
  const canonicalTarget = fs.realpathSync(candidate);
  const relReal = path.relative(canonicalRoot, canonicalTarget);
  if (relReal.startsWith("..") || path.isAbsolute(relReal)) {
    throw new SecurityError("SYMLINK_ESCAPE", `Resolved path for "${targetPath}" escapes allowed root`);
  }
  return canonicalTarget;
}

/**
 * Read a UTF-8 file safely within rootDir and size limit.
 */
export function safeReadTextFile(targetPath, { rootDir = process.cwd(), maxBytes = MAX_PAYLOAD_BYTES } = {}) {
  const resolved = safeResolvePath(targetPath, rootDir);
  const stat = fs.statSync(resolved);
  if (!stat.isFile()) {
    throw new SecurityError("NOT_A_FILE", `Target is not a regular file: ${targetPath}`);
  }
  if (stat.size > maxBytes) {
    throw new SecurityError("FILE_TOO_LARGE", `File size ${stat.size} bytes exceeds limit of ${maxBytes} bytes`);
  }
  return { path: resolved, content: fs.readFileSync(resolved, "utf8") };
}

/**
 * Redact bearer tokens, JWTs, client_secret values, and any explicit secret values from text.
 */
export function redactSecrets(text, knownSecrets = []) {
  if (typeof text !== "string") return "";
  let out = text;
  for (const s of knownSecrets) {
    if (typeof s === "string" && s.length >= 6) {
      out = out.split(s).join("[REDACTED]");
    }
  }
  out = out.replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, "Bearer [REDACTED]");
  out = out.replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "[REDACTED_JWT]");
  out = out.replace(/(client_secret|access_token|authorization)["'\s:=]+[^\s"',}&]+/gi, "$1=[REDACTED]");
  return out;
}

// CFG2-02: C0 except tab/newline, DEL, C1, bidi controls, zero-width chars, and line/paragraph separators.
const DISPLAY_UNSAFE_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/g;

export function sanitizeForDisplay(text) {
  return String(text).replace(DISPLAY_UNSAFE_RE, (ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
}
