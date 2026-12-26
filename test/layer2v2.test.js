import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { auditCortiConfig } from "../src/index.js";
import { handleMcpRequest } from "../src/mcpServer.js";

const CLI = path.resolve(import.meta.dirname, "../bin/corti-fhir-gate.js");
const MCP = path.resolve(import.meta.dirname, "../bin/corti-fhir-gate-mcp.js");
const TRAP = 'console.log(access_token);\nfetch("https://api.us.corti.app/v2/documents/classic");\n';

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "cfg2-"));
}

function runCli(args, opts = {}) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 20000, ...opts });
}

test("CFG2-01: incomplete preflight scans fail closed on CLI and MCP", async () => {
  const root = tmp();

  const bigDir = path.join(root, "big1");
  fs.mkdirSync(bigDir);
  const big = path.join(bigDir, "big.js");
  fs.writeFileSync(big, TRAP + "// " + "a".repeat(2 * 1024 * 1024 + 10) + "\n");
  const single = runCli(["preflight", "big1/big.js", "--json", "--root", root]);
  assert.equal(single.status, 2, single.stdout + single.stderr);
  const singleJson = JSON.parse(single.stdout);
  assert.equal(singleJson.passed, false);
  assert.equal(singleJson.complete, false);
  assert.ok(singleJson.filesSkipped >= 1);
  assert.ok(singleJson.findings.some((f) => f.ruleId === "CORTI-PREFLIGHT-INCOMPLETE"));

  const mcp = await handleMcpRequest(JSON.stringify({
    jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: "audit_corti_config", arguments: { path: "big1/big.js" } }
  }), { rootDir: root });
  const mcpData = JSON.parse(mcp.result.content[0].text);
  assert.equal(mcpData.passed, false);
  assert.equal(mcpData.complete, false);
  assert.ok(mcpData.findings.some((f) => f.ruleId === "CORTI-PREFLIGHT-INCOMPLETE"));

  const mix = path.join(root, "mix");
  fs.mkdirSync(mix);
  fs.writeFileSync(path.join(mix, "clean.js"), "const ok = true;\n");
  fs.writeFileSync(path.join(mix, "huge.js"), TRAP + "// " + "b".repeat(600 * 1024) + "\n");
  const mixed = runCli(["preflight", "mix", "--json", "--root", root]);
  assert.equal(mixed.status, 2, mixed.stdout + mixed.stderr);
  const mixedJson = JSON.parse(mixed.stdout);
  assert.equal(mixedJson.passed, false);
  assert.ok(mixedJson.findings.some((f) => f.ruleId === "CORTI-PREFLIGHT-INCOMPLETE"));

  const only = path.join(root, "only");
  fs.mkdirSync(only);
  fs.writeFileSync(path.join(only, "huge.js"), TRAP + "// " + "c".repeat(600 * 1024) + "\n");
  const onlyRes = auditCortiConfig("only", { rootDir: root });
  assert.equal(onlyRes.passed, false);
  assert.equal(onlyRes.complete, false);

  const many = path.join(root, "many");
  fs.mkdirSync(many);
  for (let i = 0; i < 210; i++) {
    fs.writeFileSync(path.join(many, "a" + String(i).padStart(3, "0") + ".js"), "const ok = true;\n");
  }
  fs.writeFileSync(path.join(many, "zzz_bad.js"), TRAP);
  const capped = runCli(["preflight", "many", "--json", "--root", root]);
  assert.equal(capped.status, 2, capped.stdout + capped.stderr);
  const cappedJson = JSON.parse(capped.stdout);
  assert.equal(cappedJson.passed, false);
  assert.ok(cappedJson.findings.some((f) => f.ruleId === "CORTI-PREFLIGHT-INCOMPLETE"));

  const linkDir = path.join(root, "links");
  fs.mkdirSync(linkDir);
  fs.writeFileSync(path.join(linkDir, "clean.js"), "const ok = true;\n");
  fs.writeFileSync(path.join(root, "outside.js"), TRAP);
  fs.symlinkSync(path.join(root, "outside.js"), path.join(linkDir, "linked.js"));
  const linked = auditCortiConfig("links", { rootDir: root });
  assert.equal(linked.passed, false);
  assert.ok(linked.findings.some((f) => f.ruleId === "CORTI-PREFLIGHT-INCOMPLETE"));

  if (typeof process.getuid === "function" && process.getuid() !== 0) {
    const unread = path.join(root, "unread");
    fs.mkdirSync(unread);
    fs.writeFileSync(path.join(unread, "clean.js"), "const ok = true;\n");
    const secret = path.join(unread, "secret.js");
    fs.writeFileSync(secret, TRAP);
    fs.chmodSync(secret, 0);
    const unreadRes = runCli(["preflight", "unread", "--json", "--root", root]);
    fs.chmodSync(secret, 0o644);
    assert.equal(unreadRes.status, 2, unreadRes.stdout + unreadRes.stderr);
    const unreadJson = JSON.parse(unreadRes.stdout);
    assert.equal(unreadJson.passed, false);
    assert.ok(unreadJson.findings.some((f) => f.ruleId === "CORTI-PREFLIGHT-INCOMPLETE"));
  }

  const clean = path.join(root, "clean");
  fs.mkdirSync(clean);
  fs.writeFileSync(path.join(clean, "ok.js"), "const ok = true;\n");
  const cleanRes = runCli(["preflight", "clean", "--json", "--root", root]);
  assert.equal(cleanRes.status, 0, cleanRes.stdout + cleanRes.stderr);
  const cleanJson = JSON.parse(cleanRes.stdout);
  assert.equal(cleanJson.passed, true);
  assert.equal(cleanJson.complete, true);
});

test("CFG2-02: DEL, C1, ANSI, bidi, zero-width and line separators are escaped", () => {
  const root = tmp();
  const badName = "birth\u007f\u009b\u001b[31m\u202e\u200b\u2028\u2029\u0007\u2066";
  const bundle = {
    resourceType: "Bundle",
    type: "collection",
    entry: [{
      resource: {
        resourceType: "Patient",
        id: "p1",
        name: [{ family: badName, given: ["Ann"] }],
        birthDate: badName,
        gender: "female"
      }
    }]
  };
  const file = path.join(root, "bundle.json");
  fs.writeFileSync(file, JSON.stringify(bundle));
  const human = spawnSync(process.execPath, [CLI, "validate", "bundle.json", "--root", root], { encoding: null, timeout: 10000 });
  const json = spawnSync(process.execPath, [CLI, "validate", "bundle.json", "--json", "--root", root], { encoding: null, timeout: 10000 });
  const unknown = spawnSync(process.execPath, [CLI, "--\u001b[31mnope"], { encoding: null, timeout: 10000 });
  const missing = spawnSync(process.execPath, [CLI, "validate", "missing\u001b.json", "--root", root], { encoding: null, timeout: 10000 });

  const pre = path.join(root, "pre");
  fs.mkdirSync(pre);
  fs.writeFileSync(path.join(pre, "bad\u001bname.js"), TRAP);
  const preOut = spawnSync(process.execPath, [CLI, "preflight", "pre", "--root", root], { encoding: null, timeout: 10000 });

  const req = JSON.stringify({ jsonrpc: "2.0", id: "id\u202e\u007f", method: "nope\u001b" }) + "\n";
  const mcp = spawnSync(process.execPath, [MCP], { input: req, encoding: null, timeout: 10000, env: { ...process.env, CORTI_GATE_ROOT: root } });

  assert.match(json.stdout.toString("utf8"), /\\u007f/);
  assert.match(human.stdout.toString("utf8"), /\\u001b/);
  const bufs = [human.stdout, human.stderr, json.stdout, json.stderr, unknown.stdout, unknown.stderr, missing.stdout, missing.stderr, preOut.stdout, preOut.stderr, mcp.stdout];
  for (const buf of bufs) {
    assert.equal(buf.includes(0x1b), false, "raw ESC");
    assert.equal(buf.includes(0x7f), false, "raw DEL");
    assert.equal(buf.includes(0x07), false, "raw BEL");
    const text = buf.toString("utf8");
    for (const ch of ["\u009b", "\u202e", "\u200b", "\u2028", "\u2029", "\u2066"]) {
      assert.equal(text.includes(ch), false, "raw U+" + ch.charCodeAt(0).toString(16));
    }
  }
});

test("CFG2-03: piped CLI stdout is not truncated by process.exit", () => {
  const root = tmp();
  const entries = [];
  for (let i = 0; i < 400; i++) {
    entries.push({
      resource: {
        resourceType: "Patient",
        id: "p" + i,
        name: [{ family: "Family" + i + "-" + "n".repeat(40), given: ["Given"] }],
        birthDate: "03/04/2026",
        gender: "female"
      }
    });
  }
  const file = path.join(root, "many.json");
  fs.writeFileSync(file, JSON.stringify({ resourceType: "Bundle", type: "collection", entry: entries }));
  const direct = spawnSync(process.execPath, [CLI, "validate", "many.json", "--json", "--root", root], { encoding: null, timeout: 20000, maxBuffer: 30 * 1024 * 1024 });
  const piped = spawnSync("bash", ["-c", 'set -o pipefail; "$0" "$1" validate many.json --json --root "$2" | cat', process.execPath, CLI, root], { encoding: null, timeout: 20000, maxBuffer: 30 * 1024 * 1024 });
  assert.ok(direct.stdout.length > 131072, "fixture must exceed pipe buffer, got " + direct.stdout.length);
  assert.equal(piped.stdout.length, direct.stdout.length);
  assert.equal(piped.status, direct.status);
  JSON.parse(piped.stdout.toString("utf8"));
});

test("CFG2-05: MCP server exits cleanly when stdout closes early (EPIPE)", async () => {
  const child = spawn("bash", ["-c", "yes '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}' | \"$0\" \"$1\" | head -c 50", process.execPath, MCP], {
    stdio: ["ignore", "pipe", "pipe"]
  });
  let stderr = "";
  child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
  const code = await new Promise((resolve) => child.on("close", resolve));
  assert.equal(code, 0, "stderr: " + stderr);
  assert.equal(stderr.includes("EPIPE"), false, stderr);
  assert.equal(/Error/.test(stderr), false, stderr);
});
