import {
  validateFhirBundle,
  proposeFhirFixes,
  auditCortiConfig,
  auditCortiText,
  CortiClient,
  getCortiConfig,
  safeJsonParse,
  safeReadTextFile,
  redactSecrets,
  SecurityError,
  MAX_PAYLOAD_BYTES,
} from "./index.js";

export const MCP_PROTOCOL_VERSION = "2024-11-05";
export const SERVER_INFO = { name: "corti-fhir-gate", version: "0.1.0" };

export const TOOLS = [
  {
    name: "validate_fhir_bundle",
    description: "Read-only review gate for a FHIR R4 Bundle (or Corti POST /v2/tools/fhir/ response). Detects ambiguous dates, dropped timezones, wrong/mismatched patient names, default in-progress statuses, synthetic EHR IDs, broken references, and ICD-10 decimal traps.",
    inputSchema: {
      type: "object",
      properties: {
        bundle: { type: "object", description: "FHIR R4 Bundle object or Corti { bundle, usageInfo } wrapper." },
        bundlePath: { type: "string", description: "Optional path to a JSON file within the workspace root (alternative to inline bundle)." },
        context: { type: "object", description: "Optional EHR context ({ patient, encounter, practitioner, ehrIdMap, knownRelatives, excludedCodes, noteFinalized })." },
      },
    },
  },
  {
    name: "propose_fhir_fixes",
    description: "Generate non-destructive, clinician-reviewable fix proposals for a FHIR R4 Bundle. Never mutates clinical data; every proposal carries requiresClinicianConfirmation: true.",
    inputSchema: {
      type: "object",
      properties: {
        bundle: { type: "object", description: "FHIR R4 Bundle object or Corti { bundle, usageInfo } wrapper." },
        bundlePath: { type: "string", description: "Optional path to a JSON file within the workspace root." },
        context: { type: "object", description: "Optional EHR context." },
      },
    },
  },
  {
    name: "audit_corti_config",
    description: "Read-only preflight audit of a directory, file, or inline code snippet for documented Corti API traps (300s token lifetime, missing Tenant-Name, US/EU region mismatch, default retain PHI policy, deprecated Documents Classic).",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "File or directory path within the workspace root." },
        files: { type: "object", description: "Alternative inline map of { filename: content } to audit." },
      },
    },
  },
  {
    name: "check_corti_auth_health",
    description: "Inspect Corti OAuth environment configuration and optionally perform a live token exchange check (when live: true). Never returns or logs secrets or bearer tokens.",
    inputSchema: {
      type: "object",
      properties: {
        live: { type: "boolean", description: "Set true to perform a live OAuth client_credentials exchange against auth.<env>.corti.app (default false)." },
      },
    },
  },
];

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id, error: { code, message } };
}

function loadBundleFromArgs(args, rootDir) {
  if (args.bundle && typeof args.bundle === "object") {
    return args.bundle;
  }
  if (typeof args.bundlePath === "string" && args.bundlePath.trim()) {
    const { content } = safeReadTextFile(args.bundlePath, { rootDir });
    return safeJsonParse(content);
  }
  throw new SecurityError("MISSING_BUNDLE", "Provide either 'bundle' object or 'bundlePath' string.");
}

export async function handleMcpRequest(rawMessage, { rootDir = process.cwd(), env = process.env, fetchImpl = globalThis.fetch } = {}) {
  let msg;
  if (typeof rawMessage === "string") {
    try {
      msg = safeJsonParse(rawMessage, { maxBytes: MAX_PAYLOAD_BYTES });
    } catch (err) {
      const code = err instanceof SecurityError && err.code === "MALFORMED_JSON" ? -32700 : -32600;
      return jsonRpcError(null, code, redactSecrets(err.message));
    }
  } else if (rawMessage && typeof rawMessage === "object") {
    msg = rawMessage;
  } else {
    return jsonRpcError(null, -32600, "Invalid Request");
  }

  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return jsonRpcError(msg && msg.id !== undefined ? msg.id : null, -32600, "Invalid JSON-RPC 2.0 request");
  }

  const id = msg.id !== undefined ? msg.id : null;
  const method = msg.method;
  const params = msg.params && typeof msg.params === "object" ? msg.params : {};

  // Notifications have no id and require no response
  if (method === "notifications/initialized" || (msg.id === undefined && method.startsWith("notifications/"))) {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: { tools: {} },
      serverInfo: SERVER_INFO,
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOLS });
  }

  if (method === "tools/call") {
    const toolName = typeof params.name === "string" ? params.name : "";
    const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
    try {
      let data;
      if (toolName === "validate_fhir_bundle") {
        const bundle = loadBundleFromArgs(args, rootDir);
        data = validateFhirBundle(bundle, { context: args.context });
      } else if (toolName === "propose_fhir_fixes") {
        const bundle = loadBundleFromArgs(args, rootDir);
        data = proposeFhirFixes(bundle, { context: args.context });
      } else if (toolName === "audit_corti_config") {
        if (args.files && typeof args.files === "object") {
          data = auditCortiText(args.files);
        } else if (typeof args.path === "string" && args.path.trim()) {
          data = auditCortiConfig(args.path, { rootDir });
        } else {
          throw new SecurityError("MISSING_TARGET", "Provide either 'path' or 'files' to audit_corti_config.");
        }
      } else if (toolName === "check_corti_auth_health") {
        if (args.live !== undefined && typeof args.live !== "boolean") {
          return jsonRpcError(id, -32602, "Invalid params: 'live' must be a boolean");
        }
        const cfg = getCortiConfig(env);
        const client = new CortiClient(cfg, { fetchImpl });
        data = await client.checkAuthHealth({ live: args.live === true });
      } else {
        return jsonRpcError(id, -32601, `Unknown tool: ${toolName}`);
      }

      return jsonRpcResult(id, {
        content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        isError: false,
      });
    } catch (err) {
      const safeMsg = redactSecrets(err && err.message ? err.message : String(err), [env.CORTI_CLIENT_SECRET || ""]);
      return jsonRpcResult(id, {
        content: [{ type: "text", text: JSON.stringify({ ok: false, error: safeMsg, code: err.code || "TOOL_ERROR" }) }],
        isError: true,
      });
    }
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
