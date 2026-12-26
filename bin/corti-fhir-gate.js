#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import {
  validateFhirBundle,
  proposeFhirFixes,
  auditCortiConfig,
  CortiClient,
  getCortiConfig,
  safeJsonParse,
  safeReadTextFile,
  redactSecrets,
  sanitizeForDisplay,
} from "../src/index.js";


function writeOut(text) {
  process.stdout.write(sanitizeForDisplay(text));
}
function writeErr(text) {
  process.stderr.write(sanitizeForDisplay(text));
}
function ignorePipeClose(err) {
  if (!err || err.code !== "EPIPE") throw err;
}
process.stdout.on("error", ignorePipeClose);
process.stderr.on("error", ignorePipeClose);


function finish(code) {
  // CFG2-03: set exitCode instead of process.exit() so piped stdout can drain fully.
  process.exitCode = code;
}

const VERSION = "0.1.0";

const HELP = `corti-fhir-gate v${VERSION}
Review gate for Corti Beta FHIR Extraction bundles and Corti API integrations.

Usage:
  corti-fhir-gate validate <bundle.json> [--context <ctx.json>] [--json] [--propose-fixes]
  corti-fhir-gate review <bundle.json> [--context <ctx.json>] [--json]
  corti-fhir-gate propose <bundle.json> [--context <ctx.json>] [--json]
  corti-fhir-gate preflight <dir-or-file> [--json]
  corti-fhir-gate auth-check [--live] [--json]
  corti-fhir-gate extract-and-review --note <text-or-file> [--context <ctx.json>] [--live] [--json] [--propose-fixes]

Exit codes:
  0  Pass (0 CRITICAL / 0 HIGH findings)
  2  Blocked (CRITICAL or HIGH findings require clinician/developer review)
  1  Usage or runtime error
`;

function parseArgs(argv) {
  const args = [];
  const flags = Object.create(null);
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--json" || a === "--live" || a === "--propose-fixes" || a === "--help" || a === "-h" || a === "--version" || a === "-v") {
      flags[a.replace(/^-+/, "")] = true;
    } else if (a === "--context" || a === "--note" || a === "--root") {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${a}`);
      flags[a.replace(/^-+/, "")] = argv[i + 1];
      i += 1;
    } else if (a.startsWith("-")) {
      throw new Error(`Unknown flag: ${a}`);
    } else {
      args.push(a);
    }
  }
  return { args, flags };
}

function loadJsonFile(filePath, rootDir) {
  const { content } = safeReadTextFile(filePath, { rootDir });
  return safeJsonParse(content);
}

async function main() {
  const { args, flags } = parseArgs(process.argv.slice(2));
  if (flags.help || flags.h || args.length === 0) {
    writeOut(HELP);
    return finish(0);
  }
  if (flags.version || flags.v) {
    writeOut(`${VERSION}\n`);
    return finish(0);
  }

  const cmd = args[0];
  const rootDir = flags.root ? path.resolve(flags.root) : process.cwd();
  const context = flags.context ? loadJsonFile(flags.context, rootDir) : undefined;

  if (cmd === "validate" || cmd === "review") {
    const target = args[1];
    if (!target) throw new Error(`${cmd} requires <bundle.json>`);
    const bundle = loadJsonFile(target, rootDir);
    const report = validateFhirBundle(bundle, { context });
    const out = flags["propose-fixes"] ? { ...report, fixes: proposeFhirFixes(bundle, { context }) } : report;
    if (flags.json) {
      writeOut(JSON.stringify(out, null, 2) + "\n");
    } else {
      writeOut(report.clinicianSummary + "\n");
      if (flags["propose-fixes"] && out.fixes.proposals.length > 0) {
        writeOut(`\nProposed fixes (${out.fixes.proposals.length}, clinician confirmation required):\n`);
        for (const p of out.fixes.proposals) {
          writeOut(`- [${p.severity}] ${p.ruleId} @ ${p.path}: ${JSON.stringify(p.currentValue)} -> ${JSON.stringify(p.proposedValue)} (${p.reason})\n`);
        }
      }
    }
    return finish(report.passed ? 0 : 2);
  }

  if (cmd === "propose") {
    const target = args[1];
    if (!target) throw new Error("propose requires <bundle.json>");
    const bundle = loadJsonFile(target, rootDir);
    const result = proposeFhirFixes(bundle, { context });
    if (flags.json) {
      writeOut(JSON.stringify(result, null, 2) + "\n");
    } else {
      writeOut(`Fix proposals: ${result.proposalCount} (requiresClinicianConfirmation=true, mutatedInput=false)\n`);
      for (const p of result.proposals) {
        writeOut(`- [${p.severity}] ${p.ruleId} @ ${p.path}: ${JSON.stringify(p.currentValue)} -> ${JSON.stringify(p.proposedValue)}\n`);
      }
    }
    return finish(result.passed ? 0 : 2);
  }

  if (cmd === "preflight") {
    const target = args[1] || ".";
    const result = auditCortiConfig(target, { rootDir });
    if (flags.json) {
      writeOut(JSON.stringify(result, null, 2) + "\n");
    } else {
      writeOut(`Corti Preflight: ${result.passed ? "PASS" : "BLOCKED"} (files=${result.filesScanned}, CRITICAL=${result.summary.critical} HIGH=${result.summary.high} MEDIUM=${result.summary.medium} LOW=${result.summary.low})\n`);
      for (const f of result.findings) {
        writeOut(`- [${f.severity}] ${f.ruleId} (${f.file}): ${f.message}\n`);
      }
    }
    return finish(result.passed ? 0 : 2);
  }

  if (cmd === "auth-check") {
    const cfg = getCortiConfig(process.env);
    const client = new CortiClient(cfg);
    const health = await client.checkAuthHealth({ live: Boolean(flags.live) });
    if (flags.json) {
      writeOut(JSON.stringify(health, null, 2) + "\n");
    } else {
      writeOut(`Corti Auth Check (${health.mode}): ${health.ok ? "OK" : "NOT READY"} env=${health.env} tenant=${health.tenant}${health.latencyMs !== undefined ? ` http=${health.httpStatus} latency=${health.latencyMs}ms expiresIn=${health.expiresIn}s refreshToken=${health.hasRefreshToken}` : ""}\n`);
    }
    return finish(health.ok ? 0 : 2);
  }

  if (cmd === "extract-and-review") {
    if (!flags.live) {
      throw new Error("extract-and-review requires --live to call the Corti FHIR Extraction API (zero-retention header X-Corti-Retention-Policy: none is sent by default).");
    }
    if (!flags.note) {
      throw new Error("extract-and-review requires --note <text-or-file>");
    }
    let noteText = flags.note;
    if (fs.existsSync(path.resolve(rootDir, flags.note)) && fs.statSync(path.resolve(rootDir, flags.note)).isFile()) {
      noteText = safeReadTextFile(flags.note, { rootDir }).content;
    }
    const cfg = getCortiConfig(process.env);
    const client = new CortiClient(cfg);
    const extracted = await client.extractFhir({
      noteText,
      patient: context && context.patient,
      encounter: context && context.encounter,
      retentionPolicy: "none",
    });
    const report = validateFhirBundle(extracted.response, { context });
    const out = {
      live: {
        httpStatus: extracted.httpStatus,
        latencyMs: extracted.latencyMs,
        retriedOn401: extracted.retriedOn401,
        retentionPolicy: extracted.retentionPolicy,
        usageInfo: extracted.response && extracted.response.usageInfo ? extracted.response.usageInfo : null,
      },
      report,
      ...(flags["propose-fixes"] ? { fixes: proposeFhirFixes(extracted.response, { context }) } : {}),
    };
    if (flags.json) {
      writeOut(JSON.stringify(out, null, 2) + "\n");
    } else {
      writeOut(`Live Corti FHIR Extraction: HTTP ${extracted.httpStatus} (${extracted.latencyMs}ms, retention=${extracted.retentionPolicy})\n`);
      writeOut(report.clinicianSummary + "\n");
    }
    return finish(report.passed ? 0 : 2);
  }

  throw new Error(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  const safeMsg = redactSecrets(err && err.message ? err.message : String(err), [process.env.CORTI_CLIENT_SECRET || ""]);
  writeErr(`Error: ${safeMsg}\n`);
  return finish(1);
});
