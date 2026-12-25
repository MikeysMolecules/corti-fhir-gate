import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

import {
  validateFhirBundle,
  proposeFhirFixes,
  auditCortiText,
  auditCortiConfig,
  CortiClient,
  safeJsonParse,
  safeResolvePath,
  redactSecrets,
} from "../src/index.js";
import { handleMcpRequest } from "../src/mcpServer.js";

function makeCleanBundle() {
  return {
    resourceType: "Bundle",
    type: "transaction",
    entry: [
      {
        fullUrl: "urn:uuid:pat-1",
        request: { method: "POST", url: "Patient", ifNoneExist: "identifier=MRN-1001" },
        resource: {
          resourceType: "Patient",
          identifier: [{ value: "MRN-1001" }],
          name: [{ text: "Anna Miller" }],
          birthDate: "1968-04-02",
        },
      },
      {
        fullUrl: "urn:uuid:enc-1",
        request: { method: "POST", url: "Encounter", ifNoneExist: "identifier=ENC-2002" },
        resource: {
          resourceType: "Encounter",
          identifier: [{ value: "ENC-2002" }],
          status: "finished",
          class: { code: "IMP" },
          period: {
            start: "2026-04-03T14:20:00-05:00",
            end: "2026-04-08T10:00:00-05:00",
          },
          subject: { reference: "urn:uuid:pat-1", display: "Anna Miller" },
        },
      },
      {
        fullUrl: "urn:uuid:cond-1",
        request: { method: "POST", url: "Condition" },
        resource: {
          resourceType: "Condition",
          subject: { reference: "urn:uuid:pat-1", display: "Anna Miller" },
          encounter: { reference: "urn:uuid:enc-1" },
          code: {
            coding: [
              { system: "http://hl7.org/fhir/sid/icd-10-cm", code: "M75.1", display: "Rotator cuff tear" },
            ],
          },
          onsetDateTime: "2026-03-15",
        },
      },
    ],
  };
}

test("clean FHIR R4 bundle passes with 0 CRITICAL / 0 HIGH", () => {
  const report = validateFhirBundle(makeCleanBundle(), {
    context: {
      patient: { identifier: "MRN-1001", name: "Anna Miller", birthDate: "1968-04-02" },
      encounter: { identifier: "ENC-2002", status: "finished" },
    },
  });
  assert.equal(report.passed, true);
  assert.equal(report.summary.critical, 0);
  assert.equal(report.summary.high, 0);
  assert.equal(report.summary.totalResources, 3);
});

test("Corti { bundle, usageInfo } wrapper is unwrapped cleanly", () => {
  const report = validateFhirBundle({ bundle: makeCleanBundle(), usageInfo: { creditsConsumed: 0.01 } });
  assert.equal(report.passed, true);
  assert.equal(report.summary.totalResources, 3);
});

test("detects all 6 Corti FHIR Beta trap categories and proposes non-destructive fixes", () => {
  const messy = {
    resourceType: "Bundle",
    type: "transaction",
    entry: [
      {
        fullUrl: "urn:uuid:p1",
        request: { method: "POST", url: "Patient" },
        resource: {
          resourceType: "Patient",
          identifier: [{ value: "patient-1" }],
          name: [{ text: "John Miller" }],
        },
      },
      {
        fullUrl: "urn:uuid:e1",
        request: { method: "POST", url: "Encounter" },
        resource: {
          resourceType: "Encounter",
          identifier: [{ value: "550e8400-e29b-41d4-a716-446655440000" }],
          status: "in-progress",
          class: {
            extension: [{ url: "http://hl7.org/fhir/StructureDefinition/data-absent-reason", valueCode: "unknown" }],
          },
          period: { start: "03/04/2026", end: "2026-04-08T10:00:00" },
        },
      },
      {
        fullUrl: "urn:uuid:c1",
        request: { method: "POST", url: "Condition" },
        resource: {
          resourceType: "Condition",
          subject: { reference: "urn:uuid:missing-patient", display: "Jane Doe" },
          code: {
            coding: [
              { system: "http://hl7.org/fhir/sid/icd-10-cm", code: "M751" },
              { system: "http://snomed.info/sct", code: "86699002" },
            ],
          },
        },
      },
      {
        fullUrl: "urn:uuid:dr1",
        request: { method: "POST", url: "DiagnosticReport" },
        resource: {
          resourceType: "DiagnosticReport",
          status: "preliminary",
          subject: { reference: "urn:uuid:p1" },
        },
      },
    ],
  };

  const snapshot = JSON.stringify(messy);
  const ctx = {
    patient: { identifier: "MRN-999", name: "Anna Miller", birthDate: "1968-04-02" },
    encounter: { identifier: "ENC-888", status: "finished" },
    knownRelatives: ["John Miller"],
    noteFinalized: true,
  };

  const report = validateFhirBundle(messy, { context: ctx });
  assert.equal(report.passed, false);
  const ids = new Set(report.findings.map(f => f.ruleId));
  assert.ok(ids.has("DATE_AMBIGUOUS"));
  assert.ok(ids.has("DATE_MISSING_TIMEZONE"));
  assert.ok(ids.has("NAME_MISMATCH_CONTEXT"));
  assert.ok(ids.has("NAME_WRONG_PERSON"));
  assert.ok(ids.has("STATUS_DEFAULT_IN_PROGRESS"));
  assert.ok(ids.has("STATUS_PRELIMINARY"));
  assert.ok(ids.has("ID_EHR_MISMATCH"));
  assert.ok(ids.has("REF_DANGLING"));
  assert.ok(ids.has("CODE_ICD10_MISSING_DECIMAL"));
  assert.ok(ids.has("CODE_NEGATED_CONCEPT"));

  const fixes = proposeFhirFixes(messy, { context: ctx });
  assert.equal(fixes.mutatedInput, false);
  assert.equal(fixes.requiresClinicianConfirmation, true);
  assert.ok(fixes.proposals.length >= 6);
  assert.ok(fixes.proposals.every(p => p.requiresClinicianConfirmation === true));
  assert.equal(JSON.stringify(messy), snapshot, "input bundle must never be mutated");
});

test("preflight detects P1, P2, P3, P6, and P7 Corti integration traps", () => {
  const res = auditCortiText({
    "client.js": `
      const tokenTtl = 360;
      const authUrl = "https://auth.us.corti.app/realms/base/protocol/openid-connect/token";
      const apiUrl = "https://api.eu.corti.app/v2/documents/classic";
      const model = "mammoth-1";
      console.log("token:", access_token);
      const ws = new WebSocket("wss://api.us.corti.app/v2/transcribe");
      if (msg.status === "COMPLETED") return msg.answer;
    `,
  });
  assert.equal(res.passed, false);
  const rules = new Set(res.findings.map(f => f.ruleId));
  assert.ok(rules.has("CORTI-P1-TOKEN-LOG"));
  assert.ok(rules.has("CORTI-P1-TOKEN-TTL"));
  assert.ok(rules.has("CORTI-P2-TENANT-HEADER"));
  assert.ok(rules.has("CORTI-P2-REGION-MISMATCH"));
  assert.ok(rules.has("CORTI-P2-EU-ONLY-MODEL"));
  assert.ok(rules.has("CORTI-P2-WS-SCOPE"));
  assert.ok(rules.has("CORTI-P3-WS-CONFIG-TIMEOUT"));
  assert.ok(rules.has("CORTI-P6-RETENTION-DEFAULT"));
  assert.ok(rules.has("CORTI-P7-DOCUMENTS-CLASSIC"));
  assert.ok(rules.has("CORTI-P7-AGENTIC-COMPLETED"));
});

test("CortiClient caches token <300s, retries once on 401 with WWW-Authenticate, sends zero-retention header, and redacts secrets", async () => {
  let tokenCalls = 0;
  let fhirCalls = 0;
  let clock = 1_700_000_000_000;
  const seenHeaders = [];

  const mockFetch = async (url, init) => {
    if (url.includes("/protocol/openid-connect/token")) {
      tokenCalls += 1;
      return new Response(JSON.stringify({ access_token: `tok-${tokenCalls}-secretvalue`, expires_in: 300, refresh_expires_in: 0 }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.includes("/v2/tools/fhir/")) {
      fhirCalls += 1;
      seenHeaders.push(init.headers);
      if (fhirCalls === 1) {
        return new Response("", {
          status: 401,
          headers: { "www-authenticate": 'Bearer error="invalid_token", error_description="expired"' },
        });
      }
      return new Response(JSON.stringify({ bundle: makeCleanBundle(), usageInfo: { creditsConsumed: 0.01 } }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const client = new CortiClient(
    { env: "us", tenant: "base", clientId: "cid", clientSecret: "super-secret-value-123" },
    { fetchImpl: mockFetch, nowImpl: () => clock }
  );

  // First call caches token
  const t1 = await client.getAccessToken();
  const t2 = await client.getAccessToken();
  assert.equal(tokenCalls, 1);
  assert.equal(t1.fromCache, false);
  assert.equal(t2.fromCache, true);

  // Advance past 255s -> proactive refresh
  clock += 260_000;
  const t3 = await client.getAccessToken();
  assert.equal(tokenCalls, 2);
  assert.equal(t3.fromCache, false);

  // FHIR extraction gets 401 once, re-exchanges token, succeeds with X-Corti-Retention-Policy: none
  const ex = await client.extractFhir({ noteText: "Synthetic note" });
  assert.equal(ex.httpStatus, 200);
  assert.equal(ex.retriedOn401, true);
  assert.equal(tokenCalls, 3);
  assert.equal(seenHeaders[1]["X-Corti-Retention-Policy"], "none");
  assert.equal(seenHeaders[1]["Tenant-Name"], "base");

  // Redaction check
  const leaked = redactSecrets("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456 super-secret-value-123", ["super-secret-value-123"]);
  assert.ok(!leaked.includes("super-secret-value-123"));
  assert.ok(!leaked.includes("eyJhbGci"));
});

test("security guards reject prototype pollution, deep nesting, oversized payloads, null bytes, and path traversal", () => {
  assert.throws(() => safeJsonParse('{"__proto__":{"polluted":true}}'), /Forbidden/);
  assert.throws(() => safeJsonParse('{"constructor":{"prototype":{"x":1}}}'), /Forbidden/);
  assert.throws(() => safeJsonParse('{"a":"\u0000"}'), /Null byte/);
  assert.throws(() => safeJsonParse("a".repeat(3 * 1024 * 1024)), /exceeds limit/);

  let deep = "1";
  for (let i = 0; i < 70; i += 1) deep = `{"a":${deep}}`;
  assert.throws(() => safeJsonParse(deep), /depth exceeds/);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cfg-sec-"));
  try {
    assert.throws(() => safeResolvePath("../../etc/passwd", tmp), /escapes allowed root/);
    assert.throws(() => safeResolvePath("foo\u0000bar", tmp), /Null byte/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("MCP server handles initialize, ping, tools/list, tools/call, and rejects adversarial inputs", async () => {
  const init = await handleMcpRequest(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }));
  assert.equal(init.result.serverInfo.name, "corti-fhir-gate");

  const list = await handleMcpRequest(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }));
  assert.equal(list.result.tools.length, 4);

  const val = await handleMcpRequest(JSON.stringify({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "validate_fhir_bundle", arguments: { bundle: makeCleanBundle() } },
  }));
  assert.equal(val.result.isError, false);
  const parsed = JSON.parse(val.result.content[0].text);
  assert.equal(parsed.passed, true);

  const proto = await handleMcpRequest('{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"__proto__":{"p":1}}}');
  assert.ok(proto.error);

  const badJson = await handleMcpRequest("{not-json");
  assert.equal(badJson.error.code, -32700);
});

test("MCP stdio binary responds cleanly over real child_process stdio", () => {
  const binPath = path.resolve(import.meta.dirname, "../bin/corti-fhir-gate-mcp.js");
  const input = [
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }),
    JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
  ].join("\n") + "\n";

  const proc = spawnSync(process.execPath, [binPath], { input, encoding: "utf8", timeout: 5000 });
  assert.equal(proc.status, 0);
  const lines = proc.stdout.trim().split("\n").map(l => JSON.parse(l));
  assert.equal(lines.length, 3);
  assert.equal(lines[0].id, 1);
  assert.equal(lines[1].id, 2);
  assert.equal(lines[2].result.tools.length, 4);
});

test("detects ambiguous onsetString date (03/04/2026) as HIGH and snake_case context_type in preflight", () => {
  const b = makeCleanBundle();
  b.entry[2].resource.onsetString = "03/04/2026";
  const r = validateFhirBundle(b);
  assert.equal(r.passed, false);
  assert.ok(r.findings.some(f => f.ruleId === "DATE_AMBIGUOUS" && f.path.endsWith(".onsetString")));

  const pre = auditCortiText({
    "fhir.js": 'fetch("https://api.us.corti.app/v2/tools/fhir/", { body: JSON.stringify({ context: { context_type: "other", data: "x" } }) })',
  });
  assert.ok(pre.findings.some(f => f.ruleId === "CORTI-P5-CONTEXT-TYPE-SNAKE"));
});

test("CFG-01: 200 KB crafted retention ReDoS string finishes in <50 ms", () => {
  const payload1 = "https://api.us.corti.app/v2/ X-Corti-Retention-Policy" + " ".repeat(200_000) + "x";
  const payload2 = "https://api.us.corti.app/v2/ retentionPolicy" + " ".repeat(200_000) + "x";
  const t0 = performance.now();
  const r = auditCortiText({ "a.js": payload1, "b.js": payload2 });
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 50, `Expected <50ms, took ${elapsedMs.toFixed(2)}ms`);
  assert.ok(r.findings.some(f => f.ruleId === "CORTI-P6-RETENTION-DEFAULT"));
});

test("CFG-02: CortiClient rejects oversized Content-Length and chunked stream >2 MB", async () => {
  const clFetch = async () => new Response("{}", {
    status: 200,
    headers: { "content-length": String(3 * 1024 * 1024) },
  });
  const c1 = new CortiClient(
    { env: "us", tenant: "base", clientId: "cid", clientSecret: "sec" },
    { fetchImpl: clFetch }
  );
  await assert.rejects(() => c1.getAccessToken(), /exceeds limit/);

  const streamFetch = async () => {
    const chunk = new Uint8Array(512 * 1024);
    let sent = 0;
    const stream = new ReadableStream({
      pull(controller) {
        if (sent >= 5) { controller.close(); return; }
        sent += 1;
        controller.enqueue(chunk);
      },
    });
    return new Response(stream, { status: 200 });
  };
  const c2 = new CortiClient(
    { env: "us", tenant: "base", clientId: "cid", clientSecret: "sec" },
    { fetchImpl: streamFetch }
  );
  await assert.rejects(() => c2.getAccessToken(), /exceeds limit/);
});

test("CFG-03: malformed JSON throws fixed 'Malformed JSON' without leaking canary input", () => {
  const canary = "SENSITIVE_CANARY_TOKEN_998877";
  assert.throws(
    () => safeJsonParse(`{"bad": ${canary}`),
    (err) => err && err.code === "MALFORMED_JSON" && err.message === "Malformed JSON" && !err.message.includes(canary)
  );
});

test("CFG-04: MCP check_corti_auth_health rejects non-boolean live values", async () => {
  const badStr = await handleMcpRequest(JSON.stringify({
    jsonrpc: "2.0",
    id: 41,
    method: "tools/call",
    params: { name: "check_corti_auth_health", arguments: { live: "true" } },
  }));
  assert.equal(badStr.error.code, -32602);

  const badNum = await handleMcpRequest(JSON.stringify({
    jsonrpc: "2.0",
    id: 42,
    method: "tools/call",
    params: { name: "check_corti_auth_health", arguments: { live: 1 } },
  }));
  assert.equal(badNum.error.code, -32602);

  const okFalse = await handleMcpRequest(JSON.stringify({
    jsonrpc: "2.0",
    id: 43,
    method: "tools/call",
    params: { name: "check_corti_auth_health", arguments: { live: false } },
  }));
  assert.equal(okFalse.result.isError, false);
});
