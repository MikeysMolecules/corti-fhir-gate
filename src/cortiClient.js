import { redactSecrets, safeJsonParse, SecurityError, MAX_PAYLOAD_BYTES } from "./security.js";

async function readBoundedText(resp, maxBytes = MAX_PAYLOAD_BYTES) {
  const clHeader = resp.headers && resp.headers.get ? resp.headers.get("content-length") : null;
  if (clHeader !== null && clHeader !== "") {
    const cl = Number(clHeader);
    if (Number.isFinite(cl) && cl > maxBytes) {
      if (resp.body && typeof resp.body.cancel === "function") {
        try { await resp.body.cancel(); } catch {}
      }
      throw new SecurityError("RESPONSE_TOO_LARGE", `Corti response Content-Length ${cl} exceeds limit of ${maxBytes} bytes`);
    }
  }
  if (resp.body && typeof resp.body.getReader === "function") {
    const reader = resp.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
        total += bytes.byteLength;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch {}
          throw new SecurityError("RESPONSE_TOO_LARGE", `Corti response body exceeds limit of ${maxBytes} bytes`);
        }
        chunks.push(bytes);
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    return new TextDecoder("utf-8").decode(merged);
  }
  const text = await resp.text();
  if (Buffer.byteLength(text, "utf8") > maxBytes) {
    throw new SecurityError("RESPONSE_TOO_LARGE", `Corti response body exceeds limit of ${maxBytes} bytes`);
  }
  return text;
}


const ALLOWED_ENVS = new Set(["us", "eu", "fr", "dk"]);
const TENANT_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/i;
const DEFAULT_TIMEOUT_MS = 25000;
const PROACTIVE_REFRESH_MARGIN_SEC = 45;

export function getCortiConfig(envSource = process.env) {
  const env = String(envSource.CORTI_ENV || "us").trim().toLowerCase();
  const tenant = String(envSource.CORTI_TENANT || "base").trim();
  const clientId = String(envSource.CORTI_CLIENT_ID || "").trim();
  const clientSecret = String(envSource.CORTI_CLIENT_SECRET || "").trim();

  if (!ALLOWED_ENVS.has(env)) {
    throw new SecurityError("INVALID_CORTI_ENV", `CORTI_ENV must be one of us, eu, fr, dk (got "${env}")`);
  }
  if (!TENANT_RE.test(tenant)) {
    throw new SecurityError("INVALID_CORTI_TENANT", "CORTI_TENANT contains invalid characters");
  }

  return {
    env,
    tenant,
    clientId,
    clientSecret,
    hasCredentials: Boolean(clientId && clientSecret),
    tokenHost: `auth.${env}.corti.app`,
    apiHost: `api.${env}.corti.app`,
  };
}

export class CortiClient {
  constructor(config = getCortiConfig(), { fetchImpl = globalThis.fetch, nowImpl = () => Date.now() } = {}) {
    if (!ALLOWED_ENVS.has(config.env)) {
      throw new SecurityError("INVALID_CORTI_ENV", `Invalid Corti env "${config.env}"`);
    }
    if (!TENANT_RE.test(config.tenant)) {
      throw new SecurityError("INVALID_CORTI_TENANT", "Invalid Corti tenant");
    }
    this._env = config.env;
    this._tenant = config.tenant;
    this._clientId = config.clientId || "";
    this._clientSecret = config.clientSecret || "";
    this._fetch = fetchImpl;
    this._now = nowImpl;
    this._cachedToken = null;
    this._tokenExpiresAtMs = 0;
    this._lastExpiresIn = 0;
    this._lastHasRefreshToken = false;
  }

  _knownSecrets() {
    const list = [];
    if (this._clientSecret) list.push(this._clientSecret);
    if (this._cachedToken) list.push(this._cachedToken);
    return list;
  }

  _tokenUrl() {
    return `https://auth.${this._env}.corti.app/realms/${encodeURIComponent(this._tenant)}/protocol/openid-connect/token`;
  }

  _fhirUrl() {
    return `https://api.${this._env}.corti.app/v2/tools/fhir/`;
  }

  invalidateToken() {
    this._cachedToken = null;
    this._tokenExpiresAtMs = 0;
  }

  async getAccessToken({ forceRefresh = false, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    if (!this._clientId || !this._clientSecret) {
      throw new Error("Missing CORTI_CLIENT_ID or CORTI_CLIENT_SECRET environment variables.");
    }
    const now = this._now();
    if (!forceRefresh && this._cachedToken && now < this._tokenExpiresAtMs) {
      return {
        token: this._cachedToken,
        fromCache: true,
        expiresIn: this._lastExpiresIn,
        hasRefreshToken: this._lastHasRefreshToken,
        latencyMs: 0,
      };
    }

    const body = new URLSearchParams({
      grant_type: "client_credentials",
      client_id: this._clientId,
      client_secret: this._clientSecret,
    });

    const t0 = this._now();
    const resp = await this._fetch(this._tokenUrl(), {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body.toString(),
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
    const latencyMs = Math.max(0, this._now() - t0);

    if (resp.status >= 300 && resp.status < 400) {
      throw new Error(`Unexpected redirect HTTP ${resp.status} from Corti token endpoint`);
    }
    const text = await readBoundedText(resp);
    if (!resp.ok) {
      const wwwAuth = resp.headers && resp.headers.get ? resp.headers.get("www-authenticate") : null;
      const detail = redactSecrets(wwwAuth || text.slice(0, 200), this._knownSecrets());
      throw new Error(`Corti token exchange failed (HTTP ${resp.status}): ${detail}`);
    }

    const data = safeJsonParse(text);
    if (!data || typeof data.access_token !== "string" || !data.access_token) {
      throw new Error("Corti token response missing access_token");
    }
    const expiresIn = Number(data.expires_in) || 300;
    const refreshAfterSec = Math.max(30, expiresIn - PROACTIVE_REFRESH_MARGIN_SEC);
    this._cachedToken = data.access_token;
    this._tokenExpiresAtMs = this._now() + refreshAfterSec * 1000;
    this._lastExpiresIn = expiresIn;
    this._lastHasRefreshToken = Boolean(data.refresh_token);

    return {
      token: this._cachedToken,
      fromCache: false,
      expiresIn,
      hasRefreshToken: this._lastHasRefreshToken,
      proactiveRefreshAtSec: refreshAfterSec,
      latencyMs,
    };
  }

  async checkAuthHealth({ live = false, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    const base = {
      ok: true,
      mode: live ? "live" : "config-only",
      env: this._env,
      tenant: this._tenant,
      tokenHost: `auth.${this._env}.corti.app`,
      apiHost: `api.${this._env}.corti.app`,
      hasCredentials: Boolean(this._clientId && this._clientSecret),
      retentionDefault: "none",
    };

    if (!live) {
      return {
        ...base,
        ok: base.hasCredentials,
        note: base.hasCredentials
          ? "Credentials present in env (pass --live to verify token exchange)."
          : "CORTI_CLIENT_ID and/or CORTI_CLIENT_SECRET not set.",
      };
    }

    const info = await this.getAccessToken({ forceRefresh: true, timeoutMs });
    return {
      ...base,
      ok: true,
      httpStatus: 200,
      latencyMs: info.latencyMs,
      expiresIn: info.expiresIn,
      hasRefreshToken: info.hasRefreshToken,
      proactiveRefreshAtSec: info.proactiveRefreshAtSec,
      tokenRedacted: true,
    };
  }

  async extractFhir({ noteText, sections, patient, encounter, resourceGroups, filters, retentionPolicy = "none", timeoutMs = 45000 } = {}) {
    const payload = {};
    if (Array.isArray(sections) && sections.length > 0) {
      payload.context = { contextType: "clinicalNote", data: sections };
    } else if (typeof noteText === "string" && noteText.trim()) {
      payload.context = { contextType: "other", data: noteText.trim() };
    } else {
      throw new Error("extractFhir requires noteText or sections");
    }
    if (patient && typeof patient === "object") payload.patient = patient;
    if (encounter && typeof encounter === "object") payload.encounter = encounter;
    if (Array.isArray(resourceGroups)) payload.resourceGroups = resourceGroups;
    if (Array.isArray(filters)) payload.filters = filters;

    const doRequest = async (forceRefresh) => {
      const { token } = await this.getAccessToken({ forceRefresh, timeoutMs });
      const t0 = this._now();
      const resp = await this._fetch(this._fhirUrl(), {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${token}`,
          "Tenant-Name": this._tenant,
          "Content-Type": "application/json",
          "X-Corti-Retention-Policy": retentionPolicy === "retain" ? "retain" : "none",
        },
        body: JSON.stringify(payload),
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
      });
      const latencyMs = Math.max(0, this._now() - t0);
      return { resp, latencyMs };
    };

    let { resp, latencyMs } = await doRequest(false);
    let retriedOn401 = false;
    let wwwAuthenticate = null;

    if (resp.status === 401) {
      wwwAuthenticate = resp.headers && resp.headers.get ? resp.headers.get("www-authenticate") : null;
      this.invalidateToken();
      retriedOn401 = true;
      ({ resp, latencyMs } = await doRequest(true));
    }

    if (resp.status >= 300 && resp.status < 400) {
      throw new Error(`Unexpected redirect HTTP ${resp.status} from Corti FHIR endpoint`);
    }

    const rawText = await readBoundedText(resp);
    if (!resp.ok) {
      const hdr = resp.headers && resp.headers.get ? resp.headers.get("www-authenticate") : null;
      const detail = redactSecrets(hdr || rawText.slice(0, 300), this._knownSecrets());
      throw new Error(`Corti FHIR extraction failed (HTTP ${resp.status}): ${detail}`);
    }

    const parsed = safeJsonParse(rawText);
    return {
      httpStatus: resp.status,
      latencyMs,
      retriedOn401,
      wwwAuthenticate: wwwAuthenticate ? redactSecrets(wwwAuthenticate, this._knownSecrets()) : null,
      retentionPolicy: retentionPolicy === "retain" ? "retain" : "none",
      response: parsed,
    };
  }
}
