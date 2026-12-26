#!/usr/bin/env node
import { handleMcpRequest } from "../src/mcpServer.js";
import { MAX_PAYLOAD_BYTES, redactSecrets, sanitizeForDisplay } from "../src/security.js";

// CFG2-05: a closed stdout pipe must not crash the MCP server.
process.stdout.on("error", (err) => {
  if (err && err.code === "EPIPE") process.exit(0);
});

const rootDir = process.env.CORTI_GATE_ROOT || process.cwd();
let buffer = "";

process.stdin.setEncoding("utf8");

function send(obj) {
  if (!obj) return;
  process.stdout.write(sanitizeForDisplay(JSON.stringify(obj)) + "\n");
}

async function processLine(line) {
  const trimmed = line.trim();
  if (!trimmed) return;
  const resp = await handleMcpRequest(trimmed, { rootDir });
  send(resp);
}

let chain = Promise.resolve();

process.stdin.on("data", (chunk) => {
  buffer += chunk;
  if (Buffer.byteLength(buffer, "utf8") > MAX_PAYLOAD_BYTES + 4096) {
    buffer = "";
    send({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Payload exceeds 2 MB limit" } });
    return;
  }
  let idx;
  while ((idx = buffer.indexOf("\n")) !== -1) {
    const line = buffer.slice(0, idx);
    buffer = buffer.slice(idx + 1);
    chain = chain.then(() => processLine(line)).catch((err) => {
      send({ jsonrpc: "2.0", id: null, error: { code: -32603, message: redactSecrets(String(err)) } });
    });
  }
});

process.stdin.on("end", () => {
  if (buffer.trim()) {
    const rem = buffer;
    buffer = "";
    chain = chain.then(() => processLine(rem)).catch(() => {});
  }
});
