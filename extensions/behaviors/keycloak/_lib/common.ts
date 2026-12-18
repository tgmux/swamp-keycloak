/**
 * What the Keycloak behaviors share: connection settings, the method context
 * they use, record naming, and small helpers.
 *
 * @module
 */
import { z } from "npm:zod@4";
import { KeycloakClient } from "./client.ts";

/** The definition's connection settings, the same for every Keycloak behavior type. */
export const GlobalArgsSchema = z.object({
  url: z.string().url().refine((u) => !/^[a-z]+:\/\/[^/]*@/i.test(u), {
    message: "url must not contain a user name or password; use clientSecret or username/password",
  }).describe(
    "Server address, e.g. https://sso.example.com (add /auth for Keycloak 16 and older). Use https: credentials and tokens go over it",
  ),
  realm: z.string().min(1).describe("Realm the methods act on"),
  authRealm: z.string().min(1).default("master").describe(
    "Realm the credentials belong to: master for a server-wide admin, or the target realm for a realm-scoped service account",
  ),
  clientId: z.string().min(1).default("admin-cli").describe(
    "Client to get the token from: a confidential client with a service account (client credentials), or admin-cli (password grant)",
  ),
  clientSecret: z.string().min(1).optional().meta({ sensitive: true }).describe(
    "Secret of a confidential client with service accounts enabled. Supply it as ${{ vault.get(<vault>, KEYCLOAK_CLIENT_SECRET) }}. With no username, the client credentials grant is used",
  ),
  username: z.string().min(1).optional().describe(
    "Admin user name, for the password grant (bootstrapping before a service account exists). Takes precedence over client credentials",
  ),
  password: z.string().min(1).optional().meta({ sensitive: true }).describe(
    "Admin user's password, with username. Supply it as ${{ vault.get(<vault>, KEYCLOAK_ADMIN_PASSWORD) }}",
  ),
  timeoutMs: z.number().int().positive().default(30_000).describe("Per-request timeout in milliseconds"),
  maxRetries: z.number().int().min(0).max(10).default(3).describe(
    "Retries for rate-limited requests, and for reads that hit a gateway error or dropped connection",
  ),
});

/** Parsed connection settings. */
export type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

type LogFn = (message: string, properties?: Record<string, unknown>) => void;

/** The parts of the method context these methods use. */
export type Ctx = {
  globalArgs: GlobalArgs;
  signal?: AbortSignal;
  logger: { info: LogFn; warning: LogFn; debug: LogFn };
  writeResource: (specName: string, name: string, data: Record<string, unknown>) => Promise<{ name: string }>;
  createFileWriter: (specName: string, name: string) => { writeText: (text: string) => Promise<{ name: string }> };
};

/** The parts of the check context checks use. */
export type CheckCtx = { globalArgs: GlobalArgs; signal?: AbortSignal };

/** Builds a client from the definition's settings, optionally for another realm. */
export function clientFor(ctx: { globalArgs: GlobalArgs; signal?: AbortSignal }, realm?: string): KeycloakClient {
  const g = ctx.globalArgs;
  return new KeycloakClient({
    baseUrl: g.url,
    realm: realm ?? g.realm,
    authRealm: g.authRealm ?? "master",
    clientId: g.clientId ?? "admin-cli",
    clientSecret: g.clientSecret,
    username: g.username,
    password: g.password,
    timeoutMs: g.timeoutMs ?? 30_000,
    maxRetries: g.maxRetries ?? 3,
    signal: ctx.signal,
  });
}

/** The `credentials-valid` check: a token can be had and the realm read with it. */
export async function checkCredentials(ctx: CheckCtx): Promise<{ pass: boolean; errors?: string[] }> {
  try {
    const client = clientFor(ctx);
    const realm = await client.get<Record<string, unknown>>("");
    if (typeof realm?.realm !== "string") {
      return {
        pass: false,
        errors: [`${ctx.globalArgs.url} did not answer /admin/realms/${client.realm} like Keycloak`],
      };
    }
    return { pass: true };
  } catch (err) {
    return { pass: false, errors: [errorText(err)] };
  }
}

/** Current time, ISO-8601. */
export const now = (): string => new Date().toISOString();

/** Lifetime settings for records that describe the current state of something. */
export const LONG = { lifetime: "infinite" as const, garbageCollection: 10 };

/** Lifetime settings for listings. */
export const LISTING = { lifetime: "7d" as const, garbageCollection: 5 };

/** An error's message. */
export function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/**
 * One part of a record name. Lower-case letters, digits and `_` stay;
 * everything else (including `.` and `-`, which the names use as separators,
 * and upper-case letters, which case-insensitive file systems would fold) is
 * %-escaped, so names stay unique and safe as file names on every platform.
 */
export function seg(s: string): string {
  return Array.from(new TextEncoder().encode(s), (b) => {
    const c = String.fromCharCode(b);
    return /[a-z0-9_]/.test(c) ? c : `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
  }).join("");
}

/**
 * A single-part record name: keeps the characters usernames and realm names
 * usually have (lower-case letters, digits, `.`, `_`, `@`, `-`) and %-escapes
 * the rest, upper-case letters included,
 * and a trailing `.`, which Windows does not allow at the end of a file name.
 */
export function name1(s: string): string {
  const out = Array.from(new TextEncoder().encode(s), (b) => {
    const c = String.fromCharCode(b);
    return /[a-z0-9._@-]/.test(c) ? c : `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
  }).join("");
  return out.replace(/\.$/, "%2E");
}

/** A record noting something was deleted. */
export const DeletionSchema = z.object({
  kind: z.enum(["user", "group", "role"]),
  id: z.string(),
  name: z.string().describe("Username, group path, or role name (clientId/role for a client role)"),
  realm: z.string(),
  deletedAt: z.string(),
});

/** Drops `undefined` entries. */
export function defined<T extends Record<string, unknown>>(o: T): Partial<T> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>;
}

/** Throws a clear error unless a destructive call names the thing it deletes. */
export function requireConfirm(confirm: string | undefined, expected: string, what: string): void {
  if (confirm !== expected) {
    throw new Error(
      `Refusing to delete ${what} ${JSON.stringify(expected)}: deletion cannot be undone. Pass confirm: ${
        JSON.stringify(expected)
      } to go ahead`,
    );
  }
}
