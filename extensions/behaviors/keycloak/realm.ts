/**
 * Manage Keycloak realms through the Admin REST API: list, read and create
 * realms, patch realm settings with a recorded before/after, configure
 * login and admin event capture, read events, export a realm, and check
 * server and realm health.
 *
 * Methods act on the definition's realm unless their `realm` argument names
 * another one. Secrets (SMTP password and anything else that looks like
 * one) are redacted from every record.
 *
 * @module
 */
import { z } from "npm:zod@4";
import { enc, isApiStatus, type KeycloakClient } from "./_lib/client.ts";
import {
  checkCredentials,
  clientFor,
  type Ctx,
  defined,
  errorText,
  GlobalArgsSchema,
  LISTING,
  name1,
  now,
} from "./_lib/common.ts";
import {
  type ApiObject,
  EventListSchema,
  HealthSchema,
  isObject,
  RealmChangeSchema,
  RealmListSchema,
  RealmSchema,
  redactSecrets,
  requireObject,
  toAdminEvent,
  toRealm,
  toUserEvent,
} from "./_lib/records.ts";
import { resolveUser } from "./_lib/resolve.ts";

// ---------------------------------------------------------------- arguments

const realmArg = z.string().min(1).optional().describe("Realm to act on; the definition's realm when left out");

const RealmArgs = z.object({ realmName: realmArg });

const CreateRealmArgs = z.object({
  realmName: z.string().min(1).regex(/^[A-Za-z0-9_.-]+$/, "letters, digits, '.', '_' and '-'").describe(
    "Name of the realm to create",
  ),
  displayName: z.string().optional(),
  enabled: z.boolean().default(true),
});

/** Top-level realm keys a patch may not touch: identity, and collections with their own endpoints. */
const FORBIDDEN_KEYS = new Set([
  "id",
  "realm",
  "users",
  "federatedUsers",
  "clients",
  "clientScopes",
  "roles",
  "groups",
  "identityProviders",
  "identityProviderMappers",
  "components",
  "authenticationFlows",
  "authenticatorConfig",
  "requiredActions",
  "scopeMappings",
  "clientScopeMappings",
  "organizations",
]);

/**
 * Realm keys that choose a login flow. Keycloak accepts a flow of the wrong
 * kind, or one that lets users in without a password, so they are set with
 * the authentication type's bind_flow, which checks.
 */
const FLOW_BINDING_KEYS = new Set([
  "browserFlow",
  "directGrantFlow",
  "registrationFlow",
  "resetCredentialsFlow",
  "clientAuthenticationFlow",
  "dockerAuthenticationFlow",
  "firstBrokerLoginFlow",
]);

const PatchRealmArgs = z.object({
  realmName: realmArg,
  patch: z.record(z.string(), z.unknown()).describe(
    'Settings to change, as in the realm representation, e.g. {"bruteForceProtected": true, "passwordPolicy": "length(12) and notUsername", "smtpServer": {"host": "smtp.example.com"}}. Nested objects are merged. Use vault.get for secret values',
  ),
  dryRun: z.boolean().default(false).describe("Validate and record what would change, without changing it"),
  allowUnknownKeys: z.boolean().default(false).describe(
    "Send top-level settings the realm does not report, e.g. ones that are unset (null) or from a newer version",
  ),
  allowSelf: z.boolean().default(false).describe(
    "Allow disabling the realm the credentials sign in to, or requiring https on it while url is http, which locks this definition out",
  ),
});

const SetEventsConfigArgs = z.object({
  realmName: realmArg,
  eventsEnabled: z.boolean().optional().describe("Store login (user) events"),
  eventsExpirationSeconds: z.number().int().positive().optional().describe(
    "Delete stored login events after this long",
  ),
  enabledEventTypes: z.array(z.string().min(1)).optional().describe(
    'Login event types to store, e.g. ["LOGIN", "LOGIN_ERROR", "UPDATE_PASSWORD"]; [] means Keycloak\'s defaults',
  ),
  eventsListeners: z.array(z.string().min(1)).optional().describe('Event listeners, e.g. ["jboss-logging", "email"]'),
  adminEventsEnabled: z.boolean().optional().describe("Store admin events"),
  adminEventsDetailsEnabled: z.boolean().optional().describe(
    "Include the changed representation in admin events (can contain personal data)",
  ),
});

const dateArg = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "a date like 2026-12-01");

const ListEventsArgs = z.object({
  realmName: realmArg,
  kind: z.enum(["user", "admin"]).default("user").describe(
    "user: logins and account actions; admin: admin API changes",
  ),
  types: z.array(z.string().min(1)).optional().describe(
    'Event types (user, e.g. ["LOGIN_ERROR"]) or operation types (admin, e.g. ["DELETE", "UPDATE"])',
  ),
  user: z.string().optional().describe("User events only: the user's id, username or email"),
  client: z.string().optional().describe("User events only: clientId"),
  resourceTypes: z.array(z.string().min(1)).optional().describe(
    'Admin events only, e.g. ["USER", "REALM_ROLE_MAPPING"]',
  ),
  dateFrom: dateArg.optional(),
  dateTo: dateArg.optional(),
  limit: z.number().int().positive().max(100_000).default(500),
});

const ExportRealmArgs = z.object({
  realmName: realmArg,
  includeClients: z.boolean().default(false).describe("Include clients (their secrets are masked by Keycloak)"),
  includeGroupsAndRoles: z.boolean().default(true),
});

const HealthArgs = z.object({
  realmName: realmArg,
  managementUrl: z.string().url().optional().describe(
    "Keycloak's management interface (port 9000 since 25.0, with health enabled), e.g. http://keycloak:9000, to read /health/ready",
  ),
  failIfUnhealthy: z.boolean().default(false).describe("Fail the run after recording an unhealthy result"),
});

// ---------------------------------------------------------------- helpers

const realmInstance = (realm: string) => `realm-${name1(realm)}`;

async function readRealm(client: KeycloakClient): Promise<{ rep: ApiObject; events: ApiObject | null }> {
  const rep = requireObject(await client.get(""), "realm");
  const events = await client.get<ApiObject>("/events/config").catch(() => null);
  return { rep, events: isObject(events) ? events : null };
}

async function writeRealm(ctx: Ctx, client: KeycloakClient) {
  const { rep, events } = await readRealm(client);
  const record = toRealm(rep, events, now());
  const handle = await ctx.writeResource("realm", realmInstance(record.realm), record);
  ctx.logger.info("Recorded realm {realm} (enabled: {enabled})", { realm: record.realm, enabled: record.enabled });
  return handle;
}

type Leaf = { path: string[]; value: unknown };

function leaves(patch: unknown, prefix: string[] = []): Leaf[] {
  if (!isObject(patch) || Object.keys(patch).length === 0) return [{ path: prefix, value: patch }];
  return Object.entries(patch).flatMap(([k, v]) => leaves(v, [...prefix, k]));
}

function getPath(o: unknown, path: string[]): unknown {
  let cur = o;
  for (const p of path) {
    if (!isObject(cur)) return undefined;
    cur = cur[p];
  }
  return cur;
}

function deepMerge(base: unknown, patch: unknown): unknown {
  if (!isObject(patch) || !isObject(base)) return structuredClone(patch);
  const out: ApiObject = structuredClone(base);
  for (const [k, v] of Object.entries(patch)) out[k] = deepMerge(out[k], v);
  return out;
}

const SECRET_PATH = /(password|secret|credentials?|private_?key)$/i;
const MASK = "**********";

function shown(path: string[], v: unknown): unknown {
  if (path.some((p) => SECRET_PATH.test(p)) && v !== undefined && v !== null && v !== "") return "[redacted]";
  return redactSecrets(v);
}

// ---------------------------------------------------------------- behavior

/** The Keycloak realm behavior: realm settings, events, export and health. */
export const behavior = {
  type: "@dodgy-cloud/keycloak/realm",
  version: "2026.12.18.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    realm: {
      description: "A realm's settings, secrets redacted",
      schema: RealmSchema,
      lifetime: "infinite" as const,
      garbageCollection: 20,
    },
    realmList: { description: "The realms the credentials can see", schema: RealmListSchema, ...LISTING },
    realmChange: {
      description: "What a realm patch changed, secrets redacted",
      schema: RealmChangeSchema,
      lifetime: "infinite" as const,
      garbageCollection: 100,
    },
    events: { description: "Login or admin events", schema: EventListSchema, ...LISTING },
    health: {
      description: "Server and realm health",
      schema: HealthSchema,
      lifetime: "30d" as const,
      garbageCollection: 200,
    },
  },
  files: {
    export: {
      description: "A partial realm export (JSON); Keycloak masks secrets in it",
      contentType: "application/json",
      lifetime: "30d" as const,
      garbageCollection: 10,
    },
  },
  checks: {
    "credentials-valid": {
      description: "Keycloak answers, issues a token, and lets it read the realm",
      labels: ["live"],
      execute: checkCredentials,
    },
  },
  methods: {
    list_realms: {
      description: "List the realms these credentials can see",
      kind: "list",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const list = await client.request<ApiObject[]>("GET", "/admin/realms", {
          query: { briefRepresentation: true },
        });
        const realms = (Array.isArray(list.body) ? list.body : []).map((r) => ({
          id: String(r.id),
          realm: String(r.realm),
          displayName: typeof r.displayName === "string" ? r.displayName : null,
          enabled: r.enabled === true,
        }));
        const handle = await ctx.writeResource("realmList", "realms-list", {
          count: realms.length,
          realms,
          fetchedAt: now(),
        });
        ctx.logger.info("Found {count} realms", { count: realms.length });
        return { dataHandles: [handle] };
      },
    },
    get_realm: {
      description: "Read a realm's settings, events configuration and full representation (secrets redacted)",
      kind: "read",
      arguments: RealmArgs,
      execute: async (args: z.infer<typeof RealmArgs>, ctx: Ctx) => {
        return { dataHandles: [await writeRealm(ctx, clientFor(ctx, args.realmName))] };
      },
    },
    create_realm: {
      description: "Create a realm; an existing realm is recorded unchanged",
      arguments: CreateRealmArgs,
      execute: async (args: z.infer<typeof CreateRealmArgs>, ctx: Ctx) => {
        const client = clientFor(ctx, args.realmName);
        try {
          await client.get("");
          ctx.logger.info("Realm {realm} already exists; not creating it", { realm: args.realmName });
          return { dataHandles: [await writeRealm(ctx, client)] };
        } catch (err) {
          // A 403 can mean the realm exists but these credentials may not see it; creating will tell.
          if (!isApiStatus(err, 404) && !isApiStatus(err, 403)) throw err;
        }
        ctx.logger.info("Creating realm {realm}", { realm: args.realmName });
        await client.request("POST", "/admin/realms", {
          body: defined({ realm: args.realmName, displayName: args.displayName, enabled: args.enabled ?? true }),
        });
        // The old token predates the new realm, so it carries no roles for it.
        client.invalidateToken();
        return { dataHandles: [await writeRealm(ctx, client)] };
      },
    },
    patch_realm: {
      description:
        "Change realm settings (login options, brute force, password policy, tokens, SMTP, ...) after checking each against the realm, recording before and after",
      arguments: PatchRealmArgs,
      execute: async (args: z.infer<typeof PatchRealmArgs>, ctx: Ctx) => {
        const client = clientFor(ctx, args.realmName);
        const keys = Object.keys(args.patch);
        if (!keys.length) throw new Error("patch_realm: the patch is empty");
        const forbidden = keys.filter((k) => FORBIDDEN_KEYS.has(k));
        if (forbidden.length) {
          throw new Error(
            `patch_realm cannot change ${
              forbidden.join(", ")
            }: realm identity and collections (users, clients, roles, groups, ...) have their own methods`,
          );
        }
        const flowKeys = keys.filter((k) => FLOW_BINDING_KEYS.has(k));
        if (flowKeys.length) {
          throw new Error(
            `patch_realm cannot change ${
              flowKeys.join(", ")
            }: use bind_flow of @dodgy-cloud/keycloak/authentication, which checks the flow is of the right kind and cannot let users in without a password`,
          );
        }
        const { rep } = await readRealm(client);
        const unknown = keys.filter((k) => !(k in rep));
        if (unknown.length && !args.allowUnknownKeys) {
          throw new Error(
            `Realm ${client.realm} does not report setting(s) ${
              unknown.join(", ")
            }; check the spelling, or pass allowUnknownKeys: true for settings that are unset or new`,
          );
        }
        const problems: string[] = [];
        for (const leaf of leaves(args.patch)) {
          const before = getPath(rep, leaf.path);
          if (before === undefined || before === null || leaf.value === null) continue;
          const tb = Array.isArray(before) ? "array" : typeof before;
          const ta = Array.isArray(leaf.value) ? "array" : typeof leaf.value;
          // Objects being merged are compared leaf by leaf; only plain mismatches are errors.
          if (tb !== ta && !(tb === "object" && ta === "object")) {
            problems.push(`${leaf.path.join(".")} is ${tb}, not ${ta}`);
          }
        }
        if (problems.length) throw new Error(`patch_realm: wrong types: ${problems.join("; ")}`);
        const clears = leaves(args.patch).filter((l) =>
          l.value === null || (isObject(l.value) && Object.keys(l.value).length === 0)
        );
        if (clears.length) {
          throw new Error(
            `patch_realm cannot clear ${
              clears.map((l) => l.path.join(".")).join(", ")
            }: Keycloak ignores null in a realm update and keeps nested objects it is not sent. Set an explicit value instead, such as "" or false`,
          );
        }
        if (!args.allowSelf && client.realm === client.authRealm) {
          const lockout = args.patch.enabled === false
            ? "disable the realm the credentials sign in to"
            : args.patch.sslRequired === "all" && ctx.globalArgs.url.startsWith("http:")
            ? "require https on the realm the credentials sign in to while url is http"
            : null;
          if (lockout) {
            throw new Error(
              `Refusing to ${lockout}: it would lock this definition out. Pass allowSelf: true to do it anyway`,
            );
          }
        }

        const changes = leaves(args.patch)
          .map((l) => ({ l, before: getPath(rep, l.path) }))
          .filter(({ l, before }) => {
            // A masked secret cannot be compared, so a given one always counts as a change.
            if (before === MASK) return true;
            return JSON.stringify(before ?? null) !== JSON.stringify(l.value ?? null);
          })
          .map(({ l, before }) => ({
            path: l.path.join("."),
            before: shown(l.path, before ?? null),
            after: shown(l.path, l.value ?? null),
          }));

        let notKept: string[] = [];
        if (changes.length && !args.dryRun) {
          const body: ApiObject = {};
          for (const k of keys) body[k] = deepMerge(rep[k], args.patch[k]);
          ctx.logger.info("Changing {count} setting(s) of realm {realm}: {paths}", {
            count: changes.length,
            realm: client.realm,
            paths: changes.map((c) => c.path).join(", "),
          });
          await client.put("", body);
          const after = requireObject(await client.get(""), "realm");
          const ignored = leaves(args.patch).filter((l) =>
            !l.path.some((p) => SECRET_PATH.test(p)) &&
            JSON.stringify(getPath(after, l.path) ?? null) !== JSON.stringify(l.value ?? null)
          );
          notKept = ignored.map((l) => l.path.join("."));
          if (notKept.length) {
            ctx.logger.warning("Keycloak did not keep {paths} as sent; check the recorded realm", {
              paths: notKept.join(", "),
            });
          }
        } else if (!changes.length) {
          ctx.logger.info("Realm {realm} already has these settings", { realm: client.realm });
        } else {
          ctx.logger.info("Dry run: would change {paths}", { paths: changes.map((c) => c.path).join(", ") });
        }
        const handles = [
          await ctx.writeResource("realmChange", `change-${name1(client.realm)}`, {
            realm: client.realm,
            dryRun: args.dryRun ?? false,
            changed: changes.length > notKept.length && !args.dryRun,
            changes,
            notKept,
            fetchedAt: now(),
          }),
        ];
        if (!args.dryRun) handles.push(await writeRealm(ctx, client));
        return { dataHandles: handles };
      },
    },
    set_events_config: {
      description: "Turn storage of login and admin events on or off, and choose event types, expiry and listeners",
      arguments: SetEventsConfigArgs,
      execute: async (args: z.infer<typeof SetEventsConfigArgs>, ctx: Ctx) => {
        const client = clientFor(ctx, args.realmName);
        const wanted = defined({
          eventsEnabled: args.eventsEnabled,
          eventsExpiration: args.eventsExpirationSeconds,
          enabledEventTypes: args.enabledEventTypes,
          eventsListeners: args.eventsListeners,
          adminEventsEnabled: args.adminEventsEnabled,
          adminEventsDetailsEnabled: args.adminEventsDetailsEnabled,
        });
        if (!Object.keys(wanted).length) throw new Error("set_events_config: pass at least one setting to change");
        const current = requireObject(await client.get("/events/config"), "events config");
        // Lists are sets to Keycloak, so compare them sorted. An empty type list means "the defaults",
        // which Keycloak reports as the full list, so it cannot be compared and is always sent.
        const norm = (v: unknown) =>
          Array.isArray(v) ? JSON.stringify([...v].map(String).sort()) : JSON.stringify(v ?? null);
        const differs = Object.entries(wanted).some(([k, v]) =>
          (k === "enabledEventTypes" && Array.isArray(v) && v.length === 0) || norm(current[k]) !== norm(v)
        );
        if (differs) {
          ctx.logger.info("Updating event settings of realm {realm}: {keys}", {
            realm: client.realm,
            keys: Object.keys(wanted).join(", "),
          });
          await client.put("/events/config", { ...current, ...wanted });
        } else {
          ctx.logger.info("Realm {realm} event settings already match", { realm: client.realm });
        }
        return { dataHandles: [await writeRealm(ctx, client)] };
      },
    },
    list_events: {
      description: "Read stored login (user) events or admin events, newest first",
      kind: "list",
      arguments: ListEventsArgs,
      execute: async (args: z.infer<typeof ListEventsArgs>, ctx: Ctx) => {
        const client = clientFor(ctx, args.realmName);
        const kind = args.kind ?? "user";
        if (kind === "admin" && (args.user || args.client)) {
          throw new Error("list_events: user and client filter login events; use them with kind: user");
        }
        if (kind === "user" && args.resourceTypes) {
          throw new Error("list_events: resourceTypes filters admin events; use it with kind: admin");
        }
        const userId = args.user ? String((await resolveUser(client, args.user)).id) : undefined;
        const lim = args.limit ?? 500;
        const page = kind === "user"
          ? await client.paginate<ApiObject>("/events", {
            type: args.types,
            user: userId,
            client: args.client,
            dateFrom: args.dateFrom,
            dateTo: args.dateTo,
          }, lim)
          : await client.paginate<ApiObject>("/admin-events", {
            operationTypes: args.types,
            resourceTypes: args.resourceTypes,
            dateFrom: args.dateFrom,
            dateTo: args.dateTo,
          }, lim);
        if (page.truncated) ctx.logger.warning("Stopped at {limit} events; raise limit to read more", { limit: lim });
        const handle = await ctx.writeResource("events", `events-${kind}-${name1(client.realm)}`, {
          realm: client.realm,
          kind,
          filter: defined({
            types: args.types,
            user: args.user,
            client: args.client,
            resourceTypes: args.resourceTypes,
            dateFrom: args.dateFrom,
            dateTo: args.dateTo,
          }),
          count: page.items.length,
          truncated: page.truncated,
          userEvents: kind === "user" ? page.items.map(toUserEvent) : [],
          adminEvents: kind === "admin" ? page.items.map(toAdminEvent) : [],
          fetchedAt: now(),
        });
        ctx.logger.info("Found {count} {kind} events", { count: page.items.length, kind });
        return { dataHandles: [handle] };
      },
    },
    export_realm: {
      description:
        "Export a realm's settings, and optionally groups, roles and clients, to a JSON file (secrets masked)",
      arguments: ExportRealmArgs,
      execute: async (args: z.infer<typeof ExportRealmArgs>, ctx: Ctx) => {
        const client = clientFor(ctx, args.realmName);
        ctx.logger.info("Exporting realm {realm}", { realm: client.realm });
        const res = await client.post<ApiObject>("/partial-export", undefined, {
          exportClients: args.includeClients ?? false,
          exportGroupsAndRoles: args.includeGroupsAndRoles ?? true,
        });
        const body = requireObject(res.body, "realm export");
        const count = (k: string) => (Array.isArray(body[k]) ? (body[k] as unknown[]).length : 0);
        const roles = isObject(body.roles) && Array.isArray(body.roles.realm) ? body.roles.realm.length : 0;
        const handle = await ctx.createFileWriter("export", `export-${name1(client.realm)}`).writeText(
          JSON.stringify(body, null, 2),
        );
        ctx.logger.info("Exported {realm}: {groups} top-level groups, {roles} realm roles, {clients} clients", {
          realm: client.realm,
          groups: count("groups"),
          roles,
          clients: count("clients"),
        });
        return { dataHandles: [handle] };
      },
    },
    health_check: {
      description:
        "Check that the realm's OpenID discovery answers, a token can be had, the admin API works, and (optionally) the server reports ready",
      arguments: HealthArgs,
      execute: async (args: z.infer<typeof HealthArgs>, ctx: Ctx) => {
        const client = clientFor({ ...ctx, globalArgs: { ...ctx.globalArgs, maxRetries: 0 } }, args.realmName);
        const record = {
          healthy: false,
          url: ctx.globalArgs.url,
          realm: client.realm,
          discovery: { ok: false, issuer: null as string | null, error: null as string | null },
          token: { ok: false, grant: client.grant, error: null as string | null },
          admin: { ok: false, error: null as string | null },
          ready: { checked: false, status: null as string | null, error: null as string | null },
          version: null as string | null,
          responseTimeMs: null as number | null,
          checkedAt: now(),
        };
        const started = performance.now();
        try {
          const d = await client.getPublic(
            `${client.root}/realms/${enc(client.realm)}/.well-known/openid-configuration`,
          );
          if (d.status === 200 && isObject(d.body) && typeof d.body.issuer === "string") {
            record.discovery = { ok: true, issuer: d.body.issuer, error: null };
          } else {
            record.discovery.error = `HTTP ${d.status}`;
          }
        } catch (err) {
          record.discovery.error = errorText(err);
        }
        record.responseTimeMs = Math.round(performance.now() - started);
        try {
          await client.token();
          record.token.ok = true;
          try {
            await client.get("");
            record.admin.ok = true;
          } catch (err) {
            record.admin.error = errorText(err);
          }
          try {
            const info = await client.request<ApiObject>("GET", "/admin/serverinfo");
            const sys = isObject(info.body) && isObject(info.body.systemInfo) ? info.body.systemInfo : null;
            if (sys && typeof sys.version === "string") record.version = sys.version;
          } catch (err) {
            ctx.logger.debug("Could not read the server version: {error}", { error: errorText(err) });
          }
        } catch (err) {
          record.token.error = errorText(err);
        }
        if (args.managementUrl) {
          record.ready.checked = true;
          try {
            const r = await client.getPublic(`${args.managementUrl.replace(/\/+$/, "")}/health/ready`);
            record.ready.status = isObject(r.body) && typeof r.body.status === "string"
              ? r.body.status
              : `HTTP ${r.status}`;
            if (r.status !== 200) record.ready.error = `HTTP ${r.status}`;
          } catch (err) {
            record.ready.error = errorText(err);
          }
        }
        record.healthy = record.discovery.ok && record.token.ok && record.admin.ok &&
          (!record.ready.checked || record.ready.status === "UP");
        const handle = await ctx.writeResource("health", `health-${name1(client.realm)}`, record);
        if (record.healthy) {
          ctx.logger.info("Keycloak healthy (version {version}, discovery {ms} ms)", {
            version: record.version ?? "unknown",
            ms: record.responseTimeMs,
          });
        } else {
          const why = [
            record.discovery.error && `discovery: ${record.discovery.error}`,
            record.token.error && `token: ${record.token.error}`,
            record.admin.error && `admin API: ${record.admin.error}`,
            record.ready.checked && record.ready.status !== "UP" &&
            `ready: ${record.ready.error ?? record.ready.status}`,
          ].filter(Boolean).join("; ");
          ctx.logger.warning("Keycloak unhealthy: {why}", { why });
          if (args.failIfUnhealthy) {
            throw new Error(`Keycloak realm ${client.realm} at ${ctx.globalArgs.url} is unhealthy: ${why}`);
          }
        }
        return { dataHandles: [handle] };
      },
    },
  },
};
