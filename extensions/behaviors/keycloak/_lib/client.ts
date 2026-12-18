/**
 * A small HTTP client for the Keycloak Admin REST API.
 *
 * It gets an access token (client credentials for a service account, or a
 * password grant for an admin user), renews it before it expires and once
 * after a 401, applies a per-request timeout, retries rate-limited requests
 * (and, for reads, gateway errors and dropped connections), turns Keycloak's
 * error bodies into {@link KeycloakApiError}, and pages through list
 * endpoints with `first` / `max`.
 *
 * @module
 */

/** HTTP verbs the client sends. */
export type HttpMethod = "GET" | "POST" | "PUT" | "DELETE";

/** How the client signs in. */
export interface Credentials {
  /** Realm the credentials belong to, usually `master`. */
  authRealm: string;
  /** Client to request the token from, e.g. a service-account client or `admin-cli`. */
  clientId: string;
  /** Client secret, for confidential clients. */
  clientSecret?: string;
  /** Admin user name, for the password grant. */
  username?: string;
  /** Admin user password, for the password grant. */
  password?: string;
}

/** Options for {@link KeycloakClient}. */
export interface ClientOptions extends Credentials {
  /** Server address, e.g. `https://sso.example.com` (with `/auth` for Keycloak 16 and older). */
  baseUrl: string;
  /** Realm the admin calls act on. */
  realm: string;
  /** Per-attempt timeout in milliseconds. */
  timeoutMs?: number;
  /** How many times a retryable failure is retried. */
  maxRetries?: number;
  /** Aborts every request when the run is cancelled. */
  signal?: AbortSignal;
  /** Replaces the delay between retries; tests pass a no-op. */
  sleep?: (ms: number) => Promise<void>;
}

/** One request's options. */
export interface RequestOptions {
  /** Query string parameters; `undefined` values are left out, arrays repeat the parameter. */
  query?: Record<string, string | number | boolean | string[] | undefined>;
  /** JSON request body. */
  body?: unknown;
}

/** A successful response. */
export interface ApiResponse<T> {
  /** HTTP status code. */
  status: number;
  /** Parsed JSON body (`null` for an empty body). */
  body: T;
  /** Response headers. */
  headers: Headers;
}

/** An error response from Keycloak, or a request that never got one. */
export class KeycloakApiError extends Error {
  /** HTTP status, or 0 when no response arrived. */
  readonly status: number;
  /** The field Keycloak's validation blamed, when it named one. */
  readonly field: string | null;

  /** Builds the error from a failed request. */
  constructor(method: HttpMethod, path: string, status: number, detail: string, field: string | null = null) {
    const code = status === 0 ? "no response" : `HTTP ${status}`;
    super(`Keycloak ${method} ${path} failed (${code}): ${detail}`);
    this.name = "KeycloakApiError";
    this.status = status;
    this.field = field;
  }
}

/** True when `err` is a {@link KeycloakApiError} with the given status. */
export function isApiStatus(err: unknown, status: number): boolean {
  return err instanceof KeycloakApiError && err.status === status;
}

/** Page size for list endpoints. */
export const PAGE_SIZE = 100;

const RETRYABLE_READ_STATUSES = new Set([502, 503, 504]);
const MAX_RETRY_DELAY_MS = 30_000;
/** Renew the token this long before Keycloak says it expires. */
const TOKEN_MARGIN_MS = 15_000;

/** Normalises a server address: no trailing slash, no `/admin` suffix. */
export function serverRoot(baseUrl: string): string {
  return baseUrl.trim().replace(/\/+$/, "").replace(/\/admin$/, "");
}

/** Encodes one path segment. */
export const enc = (s: string) => encodeURIComponent(s);

/** What the token says about the account it was issued to. */
export interface TokenIdentity {
  /** The account's user id (`sub`). */
  userId: string | null;
  /** The account's user name, lower case (`preferred_username`, or the configured one). */
  username: string;
  /** The client the token was issued to (`azp`). */
  clientId: string | null;
}

/** Sends requests to one Keycloak server, acting on one realm. */
export class KeycloakClient {
  readonly #root: string;
  readonly #realm: string;
  readonly #creds: Credentials;
  readonly #timeoutMs: number;
  readonly #maxRetries: number;
  readonly #signal?: AbortSignal;
  readonly #sleep: (ms: number) => Promise<void>;
  #token: string | null = null;
  #tokenExpiresAt = 0;
  readonly #secrets: string[];

  /** Creates a client for the server, realm and credentials in `opts`. */
  constructor(opts: ClientOptions) {
    if (!opts.clientSecret && !(opts.username && opts.password)) {
      throw new Error(
        "Keycloak credentials are missing: set clientSecret (client credentials), or username and password (password grant)",
      );
    }
    if ((opts.username && !opts.password) || (!opts.username && opts.password)) {
      throw new Error("Keycloak credentials: username and password go together; set both or neither");
    }
    this.#root = serverRoot(opts.baseUrl);
    this.#realm = opts.realm;
    this.#creds = {
      authRealm: opts.authRealm,
      clientId: opts.clientId,
      clientSecret: opts.clientSecret,
      username: opts.username,
      password: opts.password,
    };
    this.#timeoutMs = opts.timeoutMs ?? 30_000;
    this.#maxRetries = opts.maxRetries ?? 3;
    this.#signal = opts.signal;
    this.#sleep = opts.sleep ?? ((ms) => abortableSleep(ms, opts.signal));
    this.#secrets = [opts.clientSecret, opts.password].filter((s): s is string => !!s && s.length >= 6);
  }

  /** The realm admin calls act on. */
  get realm(): string {
    return this.#realm;
  }

  /** The realm the credentials sign in to. */
  get authRealm(): string {
    return this.#creds.authRealm;
  }

  /** The server address, normalised. */
  get root(): string {
    return this.#root;
  }

  /** Which grant the client uses. */
  get grant(): "client_credentials" | "password" {
    return this.#creds.username ? "password" : "client_credentials";
  }

  /** Removes the token and secrets from text that may end up in errors, logs or records. */
  redact(text: string): string {
    let out = text;
    for (const s of [this.#token, ...this.#secrets]) {
      if (s && s.length >= 6) out = out.split(s).join("[redacted]");
    }
    return out;
  }

  /** Forgets the token, so the next request gets a new one (e.g. after creating a realm). */
  invalidateToken(): void {
    this.#token = null;
    this.#tokenExpiresAt = 0;
  }

  /** Returns a valid access token, getting a new one when needed. */
  async token(): Promise<string> {
    if (this.#token && Date.now() < this.#tokenExpiresAt - TOKEN_MARGIN_MS) return this.#token;
    const path = `/realms/${enc(this.#creds.authRealm)}/protocol/openid-connect/token`;
    const form = new URLSearchParams({ client_id: this.#creds.clientId });
    if (this.#creds.username) {
      form.set("grant_type", "password");
      form.set("username", this.#creds.username);
      form.set("password", this.#creds.password!);
    } else {
      form.set("grant_type", "client_credentials");
    }
    if (this.#creds.clientSecret) form.set("client_secret", this.#creds.clientSecret);
    const res = await this.#send("POST", path, new URL(this.#root + path), {
      headers: { "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json" },
      body: form.toString(),
      retryable: false,
    });
    const text = await this.#readText("POST", path, res);
    if (!res.ok) {
      const err = errorFromBody("POST", path, res.status, res.statusText, text);
      const hint = this.grant === "password"
        ? ` — check username, password and that client ${this.#creds.clientId} allows direct access grants`
        : ` — check clientId, clientSecret and that client ${this.#creds.clientId} has service accounts enabled`;
      throw new KeycloakApiError("POST", path, res.status, `could not get an access token: ${err.detail}${hint}`);
    }
    let body: Record<string, unknown>;
    try {
      body = JSON.parse(text);
    } catch {
      throw new KeycloakApiError("POST", path, res.status, "token response is not JSON");
    }
    if (typeof body.access_token !== "string") {
      throw new KeycloakApiError("POST", path, res.status, "token response has no access_token");
    }
    this.#token = body.access_token;
    const lifetime = typeof body.expires_in === "number" ? body.expires_in * 1000 : 60_000;
    this.#tokenExpiresAt = Date.now() + lifetime;
    return this.#token;
  }

  /**
   * Who the token belongs to. The claims are read unverified (the server
   * checks the token); lightweight tokens, such as admin-cli's since
   * Keycloak 25, leave out `sub` and `preferred_username`, so the username
   * falls back to the configured one, or `service-account-<clientId>`.
   */
  async identity(): Promise<TokenIdentity> {
    const claims = decodeJwtPayload(await this.token());
    const s = (k: string) => (typeof claims[k] === "string" ? claims[k] as string : null);
    const fallback = this.#creds.username ?? `service-account-${this.#creds.clientId}`;
    return {
      userId: s("sub"),
      username: (s("preferred_username") ?? fallback).toLowerCase(),
      clientId: s("azp") ?? this.#creds.clientId,
    };
  }

  /** Sends a GET to an admin path relative to the realm, and returns the parsed body. */
  async get<T>(path: string, query?: RequestOptions["query"]): Promise<T> {
    return (await this.request<T>("GET", this.realmPath(path), { query })).body;
  }

  /** Sends a POST to an admin path relative to the realm. */
  async post<T>(path: string, body?: unknown, query?: RequestOptions["query"]): Promise<ApiResponse<T>> {
    return await this.request<T>("POST", this.realmPath(path), { body, query });
  }

  /** Sends a PUT to an admin path relative to the realm. */
  async put<T>(path: string, body?: unknown): Promise<ApiResponse<T>> {
    return await this.request<T>("PUT", this.realmPath(path), { body });
  }

  /** Sends a DELETE (with an optional JSON body) to an admin path relative to the realm. */
  async delete<T>(path: string, body?: unknown): Promise<ApiResponse<T>> {
    return await this.request<T>("DELETE", this.realmPath(path), { body });
  }

  /** `/admin/realms/<realm><path>`. */
  realmPath(path: string): string {
    return `/admin/realms/${enc(this.#realm)}${path}`;
  }

  /**
   * Sends one authenticated request to a path under the server root. 429 is
   * retried for every verb, since the server did not act on it; 502/503/504
   * and dropped connections only for GET, where a repeat cannot act twice. A
   * 401 gets one retry with a new token.
   */
  async request<T>(method: HttpMethod, path: string, opts: RequestOptions = {}): Promise<ApiResponse<T>> {
    const url = new URL(this.#root + path);
    for (const [key, value] of Object.entries(opts.query ?? {})) {
      if (Array.isArray(value)) { for (const v of value) url.searchParams.append(key, v); }
      else if (value !== undefined) url.searchParams.set(key, String(value));
    }
    for (let renewed = false;; renewed = true) {
      const headers: Record<string, string> = {
        "Authorization": `Bearer ${await this.token()}`,
        "Accept": "application/json",
      };
      if (opts.body !== undefined) headers["Content-Type"] = "application/json";
      const res = await this.#send(method, path, url, {
        headers,
        body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
        retryable: method === "GET",
      });
      if (res.status === 401 && !renewed) {
        await res.body?.cancel();
        this.invalidateToken();
        continue;
      }
      const text = await this.#readText(method, path, res);
      if (!res.ok) {
        const e = errorFromBody(method, path, res.status, res.statusText, text);
        let detail = e.detail;
        if (res.status === 403) {
          detail += ` — the ${
            this.grant === "password" ? "user" : "service account"
          } lacks a realm-management role for this`;
        }
        throw new KeycloakApiError(method, path, res.status, detail, e.field);
      }
      let body: unknown = null;
      if (text.length > 0) {
        try {
          body = JSON.parse(text);
        } catch {
          throw new KeycloakApiError(method, path, res.status, `response is not JSON: ${text.slice(0, 200)}`);
        }
      }
      return { status: res.status, body: body as T, headers: res.headers };
    }
  }

  /** Sends without authentication (discovery, health); returns status and parsed body. */
  async getPublic(url: string): Promise<{ status: number; body: unknown }> {
    const u = new URL(url);
    const res = await this.#send("GET", u.pathname, u, { headers: { Accept: "application/json" }, retryable: false });
    const text = await this.#readText("GET", u.pathname, res);
    let body: unknown = text;
    try {
      body = JSON.parse(text);
    } catch {
      // Leave non-JSON bodies as text.
    }
    return { status: res.status, body };
  }

  /**
   * Reads a `first` / `max` paged list endpoint (relative to the realm) until
   * a short page or `limit` items. `truncated` is true when the limit stopped
   * the read with more items left.
   */
  async paginate<T>(
    path: string,
    query: RequestOptions["query"],
    limit: number,
  ): Promise<{ items: T[]; truncated: boolean }> {
    const items: T[] = [];
    for (let first = 0;; first += PAGE_SIZE) {
      // Ask for one more than the limit needs, so a full last page tells us whether more exist.
      const max = Math.min(PAGE_SIZE, limit - items.length + 1);
      const batch = await this.get<T[] | null>(path, { ...query, first, max });
      if (!Array.isArray(batch)) {
        throw new KeycloakApiError("GET", this.realmPath(path), 200, "expected a JSON array of results");
      }
      items.push(...batch);
      if (items.length > limit) return { items: items.slice(0, limit), truncated: true };
      if (batch.length < max) return { items, truncated: false };
    }
  }

  async #send(
    method: HttpMethod,
    path: string,
    url: URL,
    init: { headers: Record<string, string>; body?: string; retryable: boolean },
  ): Promise<Response> {
    for (let attempt = 0;; attempt++) {
      this.#signal?.throwIfAborted();
      const timeout = AbortSignal.timeout(this.#timeoutMs);
      const signal = this.#signal ? AbortSignal.any([this.#signal, timeout]) : timeout;
      let res: Response;
      try {
        res = await fetch(url, { method, headers: init.headers, body: init.body, signal });
      } catch (err) {
        if (this.#signal?.aborted) throw err;
        const detail = timeout.aborted
          ? `timed out after ${this.#timeoutMs} ms`
          : `request failed: ${this.redact(err instanceof Error ? err.message : String(err))}`;
        if (init.retryable && attempt < this.#maxRetries) {
          await this.#sleep(backoff(attempt));
          continue;
        }
        throw new KeycloakApiError(method, path, 0, detail);
      }
      const retry = res.status === 429 || (init.retryable && RETRYABLE_READ_STATUSES.has(res.status));
      if (retry && attempt < this.#maxRetries) {
        await res.body?.cancel();
        await this.#sleep(retryDelay(res.headers, attempt));
        continue;
      }
      return res;
    }
  }

  async #readText(method: HttpMethod, path: string, res: Response): Promise<string> {
    try {
      return this.redact(await res.text());
    } catch (err) {
      if (this.#signal?.aborted) throw err;
      throw new KeycloakApiError(
        method,
        path,
        res.status,
        `reading the response failed: ${this.redact(err instanceof Error ? err.message : String(err))}`,
      );
    }
  }
}

/** The id at the end of a 201 response's `Location` header. */
export function createdId(headers: Headers): string | null {
  const loc = headers.get("Location");
  if (!loc) return null;
  const last = loc.replace(/\/+$/, "").split("/").pop();
  return last ? decodeURIComponent(last) : null;
}

/** Decodes a JWT's payload without verifying it. */
export function decodeJwtPayload(jwt: string): Record<string, unknown> {
  const part = jwt.split(".")[1];
  if (!part) return {};
  try {
    const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const bytes = Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
    const claims = JSON.parse(new TextDecoder().decode(bytes));
    return claims && typeof claims === "object" ? claims : {};
  } catch {
    return {};
  }
}

function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason);
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal!.reason);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function backoff(attempt: number): number {
  return Math.min(500 * 2 ** attempt, MAX_RETRY_DELAY_MS);
}

function retryDelay(headers: Headers, attempt: number): number {
  const seconds = Number(headers.get("Retry-After"));
  if (Number.isFinite(seconds) && seconds > 0) return Math.min(seconds * 1000, MAX_RETRY_DELAY_MS);
  return backoff(attempt);
}

/**
 * Keycloak answers errors as `{"errorMessage": ...}` (admin API, sometimes
 * with `field` and `params`), `{"error": ..., "error_description": ...}`
 * (token endpoint, and some admin errors), or `{"errors": [...]}` for several
 * validation failures.
 */
function errorFromBody(
  _method: HttpMethod,
  _path: string,
  status: number,
  statusText: string,
  text: string,
): { detail: string; field: string | null } {
  let detail = text.trim().slice(0, 500) || statusText || "empty response";
  let field: string | null = null;
  try {
    const p = JSON.parse(text) as Record<string, unknown>;
    const one = (o: Record<string, unknown>): string | null => {
      const msg = typeof o.errorMessage === "string"
        ? o.errorMessage
        : typeof o.error_description === "string"
        ? o.error_description
        : typeof o.error === "string"
        ? o.error
        : null;
      if (msg === null) return null;
      const params = Array.isArray(o.params) && o.params.length ? ` (${o.params.join(", ")})` : "";
      return `${msg}${params}`;
    };
    if (Array.isArray(p.errors) && p.errors.length) {
      detail = p.errors.map((e) => (e && typeof e === "object" ? one(e as Record<string, unknown>) : String(e)))
        .filter(Boolean).join("; ");
    } else {
      detail = one(p) ?? detail;
    }
    if (typeof p.field === "string") field = p.field;
  } catch {
    // Not JSON (a proxy's HTML error page, say): keep the raw text.
  }
  if (status === 0) detail ||= "no response";
  return { detail, field };
}
