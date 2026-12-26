import fs from "node:fs";
import path from "node:path";
import { safeResolvePath, MAX_PAYLOAD_BYTES } from "./security.js";

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".venv", "__pycache__", "_work"]);
const ALLOWED_EXTS = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".json", ".yml", ".yaml", ".env", ".toml", ".sh", ".cs", ".go", ".rb", ".md"]);
const MAX_FILES = 200;
const MAX_FILE_BYTES = 512 * 1024;
const SEV_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };

/**
 * Audit a map of { [filename]: text } for documented Corti API integration traps (P1, P2, P3, P6, P7).
 */
export function auditCortiText(filesMap) {
  const findings = [];
  const add = (severity, ruleId, file, message, remediation) => {
    findings.push({ severity, ruleId, file, message, remediation });
  };

  let sawCortiApi = false;
  let sawRetentionNone = false;
  let sawTenantHeader = false;
  let sawProactiveRefresh = false;
  let saw401WwwAuth = false;
  const regionsSeen = new Set();
  let sawEuOnlyModel = false;
  let sawWsEndpoint = false;
  let sawWsConfigTimeout = false;
  let sawWsChunkGuard = false;
  let sawWsReconnect = false;

  for (const [file, content] of Object.entries(filesMap)) {
    if (typeof content !== "string") continue;

    const hasCortiHost = /(?:api|auth)\.(us|eu|fr|dk)\.corti\.app|corti\.app\/v2\/|@corti\/sdk/i.test(content);
    if (hasCortiHost) sawCortiApi = true;

    for (const m of content.matchAll(/(?:api|auth)\.(us|eu|fr|dk)\.corti\.app/gi)) {
      regionsSeen.add(m[1].toLowerCase());
    }
    if (/CORTI_ENV\s*[:=]\s*["']?(us|eu|fr|dk)["']?/i.test(content)) {
      const m = /CORTI_ENV\s*[:=]\s*["']?(us|eu|fr|dk)["']?/i.exec(content);
      if (m) regionsSeen.add(m[1].toLowerCase());
    }

    // P1: Token logging to stdout
    if (/(?:console\.log|print\s*\(|Console\.WriteLine)[^\n]*(?:access_token|accessToken|Bearer\s*\$|client_secret)/i.test(content)) {
      add(
        "CRITICAL",
        "CORTI-P1-TOKEN-LOG",
        file,
        "Code appears to print access_token, Bearer token, or client_secret to stdout (known trap in quickstart samples).",
        "Remove all token/secret logging and redact Authorization headers in error handlers."
      );
    }

    // P1: Token cache TTL >= 300s
    const ttlMatch = /(?:tokenTtl|TOKEN_TTL|cacheTtl|expiresIn|REFRESH_INTERVAL)\s*[:=]\s*(\d{3,})/i.exec(content);
    if (ttlMatch && Number(ttlMatch[1]) >= 300 && Number(ttlMatch[1]) < 10000) {
      add(
        "HIGH",
        "CORTI-P1-TOKEN-TTL",
        file,
        `Token TTL/refresh interval ${ttlMatch[1]}s is >= Corti's 300s access token lifetime (no refresh token is issued for client_credentials).`,
        "Refresh proactively before 300s (e.g. at 240-255s) and re-exchange client credentials on 401."
      );
    }
    if (/expires_in|expiresIn|255|240|refresh.*token|re-?exchange/i.test(content)) {
      sawProactiveRefresh = true;
    }
    if (/WWW-Authenticate|www-authenticate/i.test(content)) {
      saw401WwwAuth = true;
    }

    // P2: Tenant-Name header
    if (/Tenant-Name|tenant-name|tenantName/i.test(content)) {
      sawTenantHeader = true;
    }

    // P2: EU-only models
    if (/\b(?:mammoth-1|joey-1)\b/i.test(content)) {
      sawEuOnlyModel = true;
    }

    // P2/P3: WebSocket /transcribe or /streams
    if (/wss?:\/\/[^\s"']*corti\.app[^\s"']*\/(?:transcribe|streams)|\/(?:transcribe|streams)\b/i.test(content) && hasCortiHost) {
      sawWsEndpoint = true;
      if (/10_?000|10\s*\*\s*1000|CONFIG_TIMEOUT|CONFIG_NOT_PROVIDED/i.test(content)) sawWsConfigTimeout = true;
      if (/1024\s*\*\s*1024|1_?048_?576|1\s*MB|maxChunk|MAX_CHUNK/i.test(content)) sawWsChunkGuard = true;
      if (/reconnect|onclose|backoff/i.test(content)) sawWsReconnect = true;
      if (/browser|window\.|WebSocket\s*\(/i.test(content) && !/openid\s+(?:transcribe|streams)/i.test(content)) {
        add(
          "HIGH",
          "CORTI-P2-WS-SCOPE",
          file,
          "Browser WebSocket connection to Corti /transcribe or /streams without limited-scope token ('openid transcribe' / 'openid streams').",
          "Mint a narrow-scope token ('openid transcribe' or 'openid streams') server-side for browser WebSocket clients."
        );
      }
    }

    // P6: Retention policy
    if (/X-Corti-Retention-Policy[\s"']*[:=][\s"']*none/i.test(content) || /retentionPolicy[\s"']*[:=][\s"']*none/i.test(content)) {
      sawRetentionNone = true;
    }

    // P5: Live-verified Corti FHIR doc bug (context_type returns HTTP 400; live API requires camelCase contextType)
    if (/"context_type"\s*:|context_type\s*:/.test(content) && (/\/v2\/tools\/fhir/i.test(content) || hasCortiHost)) {
      add(
        "HIGH",
        "CORTI-P5-CONTEXT-TYPE-SNAKE",
        file,
        'Request uses snake_case "context_type" for Corti FHIR Extraction, which fails with HTTP 400 (.Context.ContextType required) on the live API.',
        'Use camelCase "contextType": "other" (or "clinicalNote") instead of "context_type".'
      );
    }

    // P7: Deprecated Documents Classic (Jan 18, 2027 shutdown)
    if (/\/documents\/classic|documents-classic|documentsClassic/i.test(content)) {
      add(
        "HIGH",
        "CORTI-P7-DOCUMENTS-CLASSIC",
        file,
        "Deprecated Documents Classic endpoint reference detected (shuts down January 18, 2027).",
        "Migrate to Guided Documents POST /documents."
      );
    }

    // P7: Legacy Agentic COMPLETED status message parsing
    if (/status\s*===?\s*["']COMPLETED["']|\.COMPLETED\b/.test(content) && !/lastChunk/.test(content) && hasCortiHost) {
      add(
        "MEDIUM",
        "CORTI-P7-AGENTIC-COMPLETED",
        file,
        "Reading Agentic streaming output from legacy COMPLETED status message without lastChunk handling.",
        "Switch to reading the final answer from the 'lastChunk' artifact (Corti Sep 24, 2026 migration)."
      );
    }
  }

  if (sawCortiApi) {
    if (!sawTenantHeader) {
      add(
        "HIGH",
        "CORTI-P2-TENANT-HEADER",
        "(project)",
        "Corti API usage detected without a 'Tenant-Name' header.",
        "Send 'Tenant-Name: <tenant>' (e.g. 'base') on every Corti API request."
      );
    }
    if (regionsSeen.size > 1) {
      add(
        "HIGH",
        "CORTI-P2-REGION-MISMATCH",
        "(project)",
        `Multiple Corti regions (${[...regionsSeen].join(", ")}) mixed in one project — tokens from one region cannot be used in another.`,
        "Pin a single region matching your Corti Console project (us, eu, fr, or dk)."
      );
    }
    if (sawEuOnlyModel && regionsSeen.has("us")) {
      add(
        "HIGH",
        "CORTI-P2-EU-ONLY-MODEL",
        "(project)",
        "EU-only decision model (mammoth-1 / joey-1) referenced in a US region configuration.",
        "Use a US-supported model or deploy against an EU Corti project."
      );
    }
    if (!sawRetentionNone) {
      add(
        "HIGH",
        "CORTI-P6-RETENTION-DEFAULT",
        "(project)",
        "No 'X-Corti-Retention-Policy: none' or 'retentionPolicy: none' found — Corti defaults to 'retain' (storing generated output/PHI).",
        "Add header 'X-Corti-Retention-Policy: none' (or retentionPolicy: 'none') for zero-retention PHI workflows."
      );
    }
    if (!sawProactiveRefresh) {
      add(
        "MEDIUM",
        "CORTI-P1-NO-PROACTIVE-REFRESH",
        "(project)",
        "No proactive <300s token refresh logic detected (Corti client_credentials tokens expire in 300s with no refresh_token).",
        "Cache tokens in memory and re-exchange client credentials ~45s before expiry."
      );
    }
    if (!saw401WwwAuth) {
      add(
        "LOW",
        "CORTI-P1-NO-401-WWWAUTH",
        "(project)",
        "No 401 WWW-Authenticate header inspection or retry detected (Corti SDKs do not retry 401 and 401 details live in WWW-Authenticate).",
        "Inspect WWW-Authenticate on 401 and perform a single bounded credential re-exchange."
      );
    }
    if (sawWsEndpoint) {
      if (!sawWsConfigTimeout) {
        add(
          "MEDIUM",
          "CORTI-P3-WS-CONFIG-TIMEOUT",
          "(project)",
          "WebSocket /transcribe or /streams detected without 10s config timeout handling (CONFIG_TIMEOUT / CONFIG_NOT_PROVIDED).",
          "Send config immediately on open and enforce a <10s CONFIG_ACCEPTED timeout."
        );
      }
      if (!sawWsChunkGuard) {
        add(
          "MEDIUM",
          "CORTI-P3-WS-CHUNK-LIMIT",
          "(project)",
          "WebSocket streaming detected without a 1 MB max message size guard.",
          "Enforce <=1 MB WebSocket frames (recommended 250 ms audio chunks) to avoid dropped transcript segments."
        );
      }
      if (!sawWsReconnect) {
        add(
          "MEDIUM",
          "CORTI-P3-WS-RECONNECT",
          "(project)",
          "WebSocket streaming detected without client-side reconnect handling (Corti does not auto-restore dropped sockets).",
          "Implement reconnect handling and account for new recording/session state on /streams and /transcribe."
        );
      }
    }
  }

  findings.sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9));
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity.toLowerCase()] += 1;

  return {
    ok: true,
    passed: counts.critical === 0 && counts.high === 0,
    filesScanned: Object.keys(filesMap).length,
    cortiUsageDetected: sawCortiApi,
    summary: counts,
    findings,
  };
}

function relName(root, full) {
  const rel = path.relative(root, full);
  return rel === "" ? path.basename(full) : rel;
}

function markIncomplete(skipped, file, reason) {
  skipped.push({ file, reason });
}

/**
 * CFG2-01: an incomplete scan must never report PASS.
 */
function finishAudit(filesMap, skipped) {
  const result = auditCortiText(filesMap);
  if (skipped.length === 0) {
    return { ...result, complete: true, filesSkipped: 0, skipped: [] };
  }
  const reasons = skipped.map((s) => `${s.file}: ${s.reason}`).join("; ");
  const findings = [
    ...result.findings,
    {
      severity: "HIGH",
      ruleId: "CORTI-PREFLIGHT-INCOMPLETE",
      file: skipped[0].file || "(scan)",
      message: `Preflight scan incomplete (${skipped.length} skipped or unscanned): ${reasons}`,
      remediation: "Make every source file readable and within the size and file-count limits, then rerun preflight. An incomplete scan cannot PASS.",
    },
  ];
  findings.sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9));
  const summary = { ...result.summary, high: result.summary.high + 1 };
  return {
    ...result,
    passed: false,
    complete: false,
    filesSkipped: skipped.length,
    skipped,
    summary,
    findings,
  };
}

/**
 * Audit a file or directory on disk (with safe path containment inside rootDir).
 * CFG2-01: skipped files, unreadable entries, skipped symlinks, and a reached file-count cap fail closed.
 */
export function auditCortiConfig(targetPath, { rootDir = process.cwd() } = {}) {
  const resolved = safeResolvePath(targetPath, rootDir);
  const stat = fs.statSync(resolved);
  const filesMap = Object.create(null);
  const skipped = [];

  if (stat.isFile()) {
    if (stat.size > MAX_PAYLOAD_BYTES) {
      markIncomplete(skipped, path.basename(resolved), `file exceeds ${MAX_PAYLOAD_BYTES} byte scan limit`);
    } else {
      try {
        filesMap[path.basename(resolved)] = fs.readFileSync(resolved, "utf8");
      } catch (err) {
        markIncomplete(skipped, path.basename(resolved), `unreadable file (${err && err.code ? err.code : "read error"})`);
      }
    }
    return finishAudit(filesMap, skipped);
  }

  const queue = [resolved];
  let count = 0;
  let capped = false;
  while (queue.length > 0 && !capped) {
    const dir = queue.shift();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      markIncomplete(skipped, relName(resolved, dir), `unreadable directory (${err && err.code ? err.code : "read error"})`);
      continue;
    }
    for (let i = 0; i < entries.length; i++) {
      const ent = entries[i];
      if (SKIP_DIRS.has(ent.name)) continue;
      const full = path.join(dir, ent.name);
      if (ent.isSymbolicLink()) {
        markIncomplete(skipped, relName(resolved, full), "symlink skipped and not scanned");
        continue;
      }
      if (ent.isDirectory()) {
        queue.push(full);
        continue;
      }
      if (!ent.isFile()) continue;
      const ext = path.extname(ent.name).toLowerCase();
      if (!ALLOWED_EXTS.has(ext) && ent.name !== ".env.example") continue;
      if (count >= MAX_FILES) {
        capped = true;
        markIncomplete(skipped, relName(resolved, full), `file-count cap of ${MAX_FILES} reached with files left unscanned`);
        break;
      }
      let st;
      try {
        st = fs.statSync(full);
      } catch (err) {
        markIncomplete(skipped, relName(resolved, full), `unreadable file (${err && err.code ? err.code : "stat error"})`);
        continue;
      }
      if (st.size > MAX_FILE_BYTES) {
        markIncomplete(skipped, relName(resolved, full), `file exceeds ${MAX_FILE_BYTES} byte directory scan limit`);
        continue;
      }
      try {
        filesMap[relName(resolved, full)] = fs.readFileSync(full, "utf8");
        count += 1;
      } catch (err) {
        markIncomplete(skipped, relName(resolved, full), `unreadable file (${err && err.code ? err.code : "read error"})`);
      }
    }
  }
  if (capped && queue.length > 0) {
    markIncomplete(skipped, relName(resolved, queue[0]), `file-count cap of ${MAX_FILES} reached with directories left unscanned`);
  }

  return finishAudit(filesMap, skipped);
}
