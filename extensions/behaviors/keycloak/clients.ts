/**
 * Manage the applications of one Keycloak realm through the Admin REST
 * API: OpenID Connect and SAML clients, their redirect URIs and flows,
 * client secrets (read and rotate, stored in a vault), default and optional
 * client scopes, and protocol mappers.
 *
 * One definition targets one realm. Every method records what it read or
 * changed; client secrets are written only to vault-backed fields, and the
 * secret Keycloak returns with every client is never recorded. Creating a
 * client that exists records it unchanged; scope and mapper changes are
 * no-ops when already in place.
 *
 * @module
 */
import { z } from "npm:zod@4";
import { createdId, enc, isApiStatus, KeycloakApiError, type KeycloakClient } from "./_lib/client.ts";
import {
  checkCredentials,
  clientFor,
  type Ctx,
  defined,
  type GlobalArgs,
  GlobalArgsSchema,
  LISTING,
  LONG,
  name1,
  now,
  requireConfirm,
} from "./_lib/common.ts";
import { type ApiObject, isObject, requireObject } from "./_lib/records.ts";
import { looksLikeId, roleMappings } from "./_lib/resolve.ts";

// ---------------------------------------------------------------- records

const str = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/** Attribute keys whose values are secrets (client secrets, private keys, passwords). */
const SECRET_ATTR = /secret|password|private[._]?key/i;

/** Keycloak's own clients, which other parts of the realm depend on. */
const BUILT_IN = new Set([
  "account",
  "account-console",
  "admin-cli",
  "admin-permissions",
  "broker",
  "realm-management",
  "security-admin-console",
]);

/** A protocol mapper on a client. */
const MapperSchema = z.object({
  id: z.string(),
  name: z.string(),
  mapperType: z.string().describe("Mapper provider id, e.g. oidc-usermodel-attribute-mapper"),
  protocol: z.string().nullable(),
  config: z.record(z.string(), z.string()),
});

/** A client, without its secret. */
export const ClientSchema = z.object({
  id: z.string(),
  clientId: z.string(),
  name: z.string().nullable(),
  description: z.string().nullable(),
  protocol: z.string(),
  enabled: z.boolean(),
  publicClient: z.boolean(),
  bearerOnly: z.boolean(),
  builtIn: z.boolean().describe("One of Keycloak's own clients, which the realm depends on"),
  flows: z.object({
    standardFlowEnabled: z.boolean(),
    implicitFlowEnabled: z.boolean(),
    directAccessGrantsEnabled: z.boolean(),
    serviceAccountsEnabled: z.boolean(),
    deviceAuthorizationEnabled: z.boolean(),
  }),
  rootUrl: z.string().nullable(),
  baseUrl: z.string().nullable(),
  adminUrl: z.string().nullable(),
  redirectUris: z.array(z.string()),
  webOrigins: z.array(z.string()),
  postLogoutRedirectUris: z.array(z.string()),
  pkceMethod: z.string().nullable().describe("S256, plain, or null when PKCE is not required"),
  defaultClientScopes: z.array(z.string()),
  optionalClientScopes: z.array(z.string()),
  protocolMappers: z.array(MapperSchema),
  serviceAccount: z.object({
    userId: z.string(),
    username: z.string(),
    realmRoles: z.array(z.string()),
    clientRoles: z.record(z.string(), z.array(z.string())),
  }).nullable().describe("The client's service-account user and its direct roles, when service accounts are on"),
  attributes: z.record(z.string(), z.string()).describe("Client attributes; secret-looking ones are [redacted]"),
  fetchedAt: z.string(),
});

type ClientRecord = z.infer<typeof ClientSchema>;

/** The result of `list_clients`. */
const ClientListSchema = z.object({
  search: z.string().nullable(),
  count: z.number(),
  truncated: z.boolean(),
  clients: z.array(z.object({
    id: z.string(),
    clientId: z.string(),
    name: z.string().nullable(),
    protocol: z.string(),
    enabled: z.boolean(),
    publicClient: z.boolean(),
    builtIn: z.boolean(),
  })),
  fetchedAt: z.string(),
});

/** A client's secret; the value is kept in a vault, never in the record itself. */
const ClientSecretSchema = z.object({
  clientId: z.string(),
  secret: z.string().meta({ sensitive: true }).describe("The client secret, stored in the vault"),
  rotated: z.boolean().describe("true when this run made a new secret"),
  fetchedAt: z.string(),
});

/** A note that a client was deleted. */
const ClientDeletionSchema = z.object({
  id: z.string(),
  clientId: z.string(),
  realm: z.string(),
  deletedAt: z.string(),
});

function isBuiltIn(c: ApiObject): boolean {
  const attrs = isObject(c.attributes) ? c.attributes : {};
  return BUILT_IN.has(String(c.clientId)) || attrs.realm_client === "true";
}

function attrsOf(c: ApiObject): Record<string, string> {
  return isObject(c.attributes) ? Object.fromEntries(Object.entries(c.attributes).map(([k, v]) => [k, String(v)])) : {};
}

function toClient(c: ApiObject, serviceAccount: ClientRecord["serviceAccount"], fetchedAt: string): ClientRecord {
  const attrs = attrsOf(c);
  const mappers = Array.isArray(c.protocolMappers) ? c.protocolMappers as ApiObject[] : [];
  return {
    id: String(c.id),
    clientId: String(c.clientId),
    name: str(c.name),
    description: str(c.description),
    protocol: str(c.protocol) ?? "openid-connect",
    enabled: c.enabled === true,
    publicClient: c.publicClient === true,
    bearerOnly: c.bearerOnly === true,
    builtIn: isBuiltIn(c),
    flows: {
      standardFlowEnabled: c.standardFlowEnabled === true,
      implicitFlowEnabled: c.implicitFlowEnabled === true,
      directAccessGrantsEnabled: c.directAccessGrantsEnabled === true,
      serviceAccountsEnabled: c.serviceAccountsEnabled === true,
      deviceAuthorizationEnabled: attrs["oauth2.device.authorization.grant.enabled"] === "true",
    },
    rootUrl: str(c.rootUrl),
    baseUrl: str(c.baseUrl),
    adminUrl: str(c.adminUrl),
    redirectUris: strings(c.redirectUris),
    webOrigins: strings(c.webOrigins),
    postLogoutRedirectUris: splitUris(attrs["post.logout.redirect.uris"]),
    pkceMethod: str(attrs["pkce.code.challenge.method"]),
    defaultClientScopes: strings(c.defaultClientScopes).sort(),
    optionalClientScopes: strings(c.optionalClientScopes).sort(),
    protocolMappers: mappers.map((m) => ({
      id: String(m.id),
      name: String(m.name),
      mapperType: String(m.protocolMapper),
      protocol: str(m.protocol),
      config: isObject(m.config) ? Object.fromEntries(Object.entries(m.config).map(([k, v]) => [k, String(v)])) : {},
    })).sort((a, b) => a.name.localeCompare(b.name)),
    serviceAccount,
    attributes: Object.fromEntries(
      Object.entries(attrs).sort().map(([k, v]) => [k, SECRET_ATTR.test(k) && v !== "" ? "[redacted]" : v]),
    ),
    fetchedAt,
  };
}

/** Keycloak keeps post-logout redirect URIs in one attribute, separated by `##`. */
function splitUris(v: string | undefined): string[] {
  return v ? v.split("##").filter(Boolean) : [];
}

// ---------------------------------------------------------------- arguments

const clientRef = z.string().min(1).describe("The client's clientId, or its internal id");
const uris = z.array(z.string().min(1));
const allowSelf = z.boolean().default(false).describe(
  "Allow the change on the client this definition signs in with, which can lock it out",
);

const ListClientsArgs = z.object({
  search: z.string().optional().describe("Only clients whose clientId contains this"),
  limit: z.number().int().positive().max(100_000).default(1000).describe(
    "Most clients to read; the record's truncated flag says when more were left",
  ),
});

const ClientArgs = z.object({ client: clientRef });

/** Settings that create_client and update_client share. */
const settings = {
  name: z.string().optional().describe("Display name"),
  description: z.string().optional(),
  enabled: z.boolean().optional(),
  publicClient: z.boolean().optional().describe("true for browser and mobile apps that cannot keep a secret"),
  standardFlowEnabled: z.boolean().optional().describe("Authorization code flow"),
  implicitFlowEnabled: z.boolean().optional(),
  directAccessGrantsEnabled: z.boolean().optional().describe("Resource owner password grant"),
  serviceAccountsEnabled: z.boolean().optional().describe("Client credentials grant (confidential clients only)"),
  deviceAuthorizationEnabled: z.boolean().optional().describe("OAuth 2.0 device authorization grant"),
  rootUrl: z.string().optional(),
  baseUrl: z.string().optional(),
  adminUrl: z.string().optional(),
  redirectUris: uris.optional().describe('Valid redirect URIs, e.g. ["https://app.example.com/*"]; replaces the list'),
  webOrigins: uris.optional().describe(
    'Allowed CORS origins, e.g. ["https://app.example.com"] or ["+"]; replaces the list',
  ),
  postLogoutRedirectUris: uris.optional().describe("Valid post-logout redirect URIs; replaces the list"),
  pkceMethod: z.enum(["S256", "plain", "none"]).optional().describe("Require PKCE with this method; none turns it off"),
  attributes: z.record(z.string(), z.string()).optional().describe(
    'Other client attributes to set, e.g. {"access.token.lifespan": "600"}; others are kept',
  ),
};

/**
 * Keycloak's REST API makes a new client public with direct access grants on
 * unless told otherwise, so create_client states safer defaults: a
 * confidential client with only the authorization code flow.
 */
const CreateClientArgs = z.object({
  client: z.string().min(1).describe("clientId of the client to create"),
  protocol: z.enum(["openid-connect", "saml"]).default("openid-connect"),
  ...settings,
  enabled: settings.enabled.default(true),
  publicClient: settings.publicClient.default(false),
  standardFlowEnabled: settings.standardFlowEnabled.default(true),
  implicitFlowEnabled: settings.implicitFlowEnabled.default(false),
  directAccessGrantsEnabled: settings.directAccessGrantsEnabled.default(false),
  serviceAccountsEnabled: settings.serviceAccountsEnabled.default(false),
});

const UpdateClientArgs = z.object({
  client: clientRef,
  ...settings,
  addRedirectUris: uris.optional().describe("Redirect URIs to add to the current list"),
  removeRedirectUris: uris.optional().describe("Redirect URIs to remove from the current list"),
  removeAttributes: z.array(z.string().min(1)).optional().describe("Attribute names to remove"),
  allowSelf,
});

const DeleteClientArgs = z.object({
  client: clientRef,
  confirm: z.string().optional().describe("Repeat the clientId to confirm; deletion cannot be undone"),
  allowSelf,
});

const RotateSecretArgs = z.object({ client: clientRef, allowSelf });

const SetScopeArgs = z.object({
  client: clientRef,
  allowSelf,
  scope: z.string().min(1).describe("Client scope name, e.g. email, offline_access or a custom scope"),
  type: z.enum(["default", "optional", "none"]).describe(
    "default: always in tokens; optional: when the client asks for it; none: remove it from the client",
  ),
});

const SetMapperArgs = z.object({
  client: clientRef,
  allowSelf,
  name: z.string().min(1).describe("Mapper name, unique on the client"),
  mapperType: z.string().min(1).describe(
    "Mapper provider id, e.g. oidc-usermodel-attribute-mapper, oidc-hardcoded-claim-mapper, oidc-group-membership-mapper, oidc-audience-mapper",
  ),
  config: z.record(z.string(), z.string()).default({}).describe(
    'Mapper settings, e.g. {"user.attribute": "dept", "claim.name": "dept", "access.token.claim": "true"}. Settings not named are kept',
  ),
});

const RemoveMapperArgs = z.object({ client: clientRef, name: z.string().min(1), allowSelf });

// ---------------------------------------------------------------- helpers

const clientInstance = (clientId: string) => `client-${name1(clientId)}`;

async function findClient(client: KeycloakClient, ref: string, byId = true): Promise<ApiObject | null> {
  if (byId && looksLikeId(ref)) {
    try {
      return requireObject(await client.get(`/clients/${enc(ref)}`), "client");
    } catch (err) {
      if (!isApiStatus(err, 404)) throw err;
    }
  }
  const list = await client.get<ApiObject[]>("/clients", { clientId: ref, search: false });
  const hit = (Array.isArray(list) ? list : []).find((c) => c.clientId === ref);
  return hit ? requireObject(await client.get(`/clients/${enc(String(hit.id))}`), "client") : null;
}

async function resolveClientRep(client: KeycloakClient, ref: string): Promise<ApiObject> {
  const c = await findClient(client, ref);
  if (!c) throw new Error(`client "${ref}" not found in realm ${client.realm}`);
  return c;
}

async function reread(client: KeycloakClient, id: unknown): Promise<ApiObject> {
  return requireObject(await client.get(`/clients/${enc(String(id))}`), "client");
}

async function writeClient(ctx: Ctx, client: KeycloakClient, c: ApiObject) {
  let serviceAccount: ClientRecord["serviceAccount"] = null;
  if (c.serviceAccountsEnabled === true) {
    try {
      const u = requireObject(await client.get(`/clients/${enc(String(c.id))}/service-account-user`), "user");
      const roles = await roleMappings(client, `/users/${enc(String(u.id))}`);
      serviceAccount = { userId: String(u.id), username: String(u.username), ...roles };
    } catch (err) {
      ctx.logger.warning("Could not read the service account of {clientId}: {error}", {
        clientId: c.clientId,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }
  const record = toClient(c, serviceAccount, now());
  const handle = await ctx.writeResource("client", clientInstance(record.clientId), record);
  ctx.logger.info("Recorded client {clientId} (enabled: {enabled})", {
    clientId: record.clientId,
    enabled: record.enabled,
  });
  return handle;
}

/** True when `c` is the client this definition gets its tokens from. */
function isOwnClient(client: KeycloakClient, g: GlobalArgs, c: ApiObject): boolean {
  return client.realm === client.authRealm && c.clientId === (g.clientId ?? "admin-cli");
}

function refuseOwn(client: KeycloakClient, g: GlobalArgs, c: ApiObject, action: string, allow: boolean | undefined) {
  if (!allow && isOwnClient(client, g, c)) {
    throw new Error(
      `Refusing to ${action} ${c.clientId}: it is the client this definition signs in with, and the change could lock it out. Pass allowSelf: true to do it anyway`,
    );
  }
}

/** Builds the client representation fields from the shared settings arguments. */
function settingsBody(args: Partial<Record<keyof typeof settings, unknown>>, currentAttrs: Record<string, string>) {
  const attrs: Record<string, string> = { ...currentAttrs, ...(args.attributes as Record<string, string> | undefined) };
  if (args.postLogoutRedirectUris !== undefined) {
    attrs["post.logout.redirect.uris"] = (args.postLogoutRedirectUris as string[]).join("##");
  }
  if (args.pkceMethod !== undefined) {
    attrs["pkce.code.challenge.method"] = args.pkceMethod === "none" ? "" : String(args.pkceMethod);
  }
  if (args.deviceAuthorizationEnabled !== undefined) {
    attrs["oauth2.device.authorization.grant.enabled"] = String(args.deviceAuthorizationEnabled);
  }
  return {
    ...defined({
      name: args.name,
      description: args.description,
      enabled: args.enabled,
      publicClient: args.publicClient,
      standardFlowEnabled: args.standardFlowEnabled,
      implicitFlowEnabled: args.implicitFlowEnabled,
      directAccessGrantsEnabled: args.directAccessGrantsEnabled,
      serviceAccountsEnabled: args.serviceAccountsEnabled,
      rootUrl: args.rootUrl,
      baseUrl: args.baseUrl,
      adminUrl: args.adminUrl,
      redirectUris: args.redirectUris,
      webOrigins: args.webOrigins,
    }),
    attributes: attrs,
  };
}

async function scopeByName(client: KeycloakClient, name: string): Promise<ApiObject> {
  const list = await client.get<ApiObject[]>("/client-scopes");
  const hit = (Array.isArray(list) ? list : []).find((s) => s.name === name);
  if (!hit) throw new Error(`client scope "${name}" not found in realm ${client.realm}`);
  return hit;
}

// ---------------------------------------------------------------- behavior

/** The Keycloak clients behavior: applications, secrets, scopes and mappers of one realm. */
export const behavior = {
  type: "@dodgy-cloud/keycloak/clients",
  version: "2026.12.18.2",
  globalArguments: GlobalArgsSchema,
  resources: {
    client: { description: "A client, without its secret", schema: ClientSchema, ...LONG },
    clientList: { description: "A listing of clients", schema: ClientListSchema, ...LISTING },
    clientSecret: {
      description: "A client secret, kept in the vault",
      schema: ClientSecretSchema,
      lifetime: "infinite" as const,
      garbageCollection: 3,
    },
    deletion: {
      description: "A note that a client was deleted",
      schema: ClientDeletionSchema,
      lifetime: "infinite" as const,
      garbageCollection: 1,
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
    list_clients: {
      description: "List clients, optionally those whose clientId contains a search string",
      kind: "list",
      arguments: ListClientsArgs,
      execute: async (args: z.infer<typeof ListClientsArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const lim = args.limit ?? 1000;
        const { items, truncated } = await client.paginate<ApiObject>("/clients", {
          clientId: args.search,
          search: args.search ? true : undefined,
        }, lim);
        if (truncated) ctx.logger.warning("Stopped at {limit} clients; raise limit to read more", { limit: lim });
        const clients = items.map((c) => ({
          id: String(c.id),
          clientId: String(c.clientId),
          name: str(c.name),
          protocol: str(c.protocol) ?? "openid-connect",
          enabled: c.enabled === true,
          publicClient: c.publicClient === true,
          builtIn: isBuiltIn(c),
        }));
        const handle = await ctx.writeResource("clientList", "clients-list", {
          search: args.search ?? null,
          count: clients.length,
          truncated,
          clients,
          fetchedAt: now(),
        });
        ctx.logger.info("Found {count} clients", { count: clients.length });
        return { dataHandles: [handle] };
      },
    },
    get_client: {
      description: "Read a client: flows, URIs, scopes, mappers and service-account roles (never its secret)",
      kind: "read",
      arguments: ClientArgs,
      execute: async (args: z.infer<typeof ClientArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        return { dataHandles: [await writeClient(ctx, client, await resolveClientRep(client, args.client))] };
      },
    },
    create_client: {
      description: "Create an OpenID Connect or SAML client; an existing clientId is recorded unchanged",
      arguments: CreateClientArgs,
      execute: async (args: z.infer<typeof CreateClientArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        // Only by clientId: a new clientId that happens to equal another client's internal id is not that client.
        const existing = await findClient(client, args.client, false);
        if (existing) {
          ctx.logger.info("Client {clientId} already exists; not creating it (use update_client to change it)", {
            clientId: args.client,
          });
          if (existing.protocol !== args.protocol) {
            ctx.logger.warning("Existing client {clientId} uses {protocol}, not {wanted}", {
              clientId: args.client,
              protocol: existing.protocol,
              wanted: args.protocol,
            });
          }
          return { dataHandles: [await writeClient(ctx, client, existing)] };
        }
        if (args.publicClient && args.serviceAccountsEnabled) {
          throw new Error("create_client: a public client cannot have service accounts; set publicClient: false");
        }
        ctx.logger.info("Creating {protocol} client {clientId}", { protocol: args.protocol, clientId: args.client });
        const res = await client.post("/clients", {
          clientId: args.client,
          protocol: args.protocol ?? "openid-connect",
          ...settingsBody(args, {}),
        });
        const id = createdId(res.headers) ?? (await findClient(client, args.client, false))?.id;
        if (!id) throw new Error(`Keycloak created client ${args.client} but did not say where`);
        return { dataHandles: [await writeClient(ctx, client, await reread(client, id))] };
      },
    },
    update_client: {
      description: "Change a client's name, flows, URIs, PKCE and other attributes; only the settings named change",
      arguments: UpdateClientArgs,
      execute: async (args: z.infer<typeof UpdateClientArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const { client: _ref, addRedirectUris, removeRedirectUris, removeAttributes, allowSelf: allow, ...given } =
          args;
        const named = Object.entries(given).filter(([, v]) => v !== undefined).map(([k]) => k);
        if (!named.length && !addRedirectUris?.length && !removeRedirectUris?.length && !removeAttributes?.length) {
          throw new Error(`Nothing to update on client ${args.client}: pass at least one setting to change`);
        }
        const current = await resolveClientRep(client, args.client);
        const turnsOff = (k: string) => (given as Record<string, unknown>)[k] === false;
        if (
          turnsOff("enabled") ||
          (given.publicClient !== undefined && given.publicClient !== (current.publicClient === true)) ||
          (client.grant === "client_credentials" && turnsOff("serviceAccountsEnabled")) ||
          (client.grant === "password" && turnsOff("directAccessGrantsEnabled"))
        ) {
          refuseOwn(client, ctx.globalArgs, current, "change sign-in settings of", allow);
        }
        const body = settingsBody(given, attrsOf(current));
        // Keycloak keeps attributes that are not sent and removes those sent empty.
        for (const k of removeAttributes ?? []) body.attributes[k] = "";
        if (addRedirectUris?.length || removeRedirectUris?.length) {
          const base = (body.redirectUris as string[] | undefined) ?? strings(current.redirectUris);
          const out = [...new Set([...base, ...(addRedirectUris ?? [])])].filter((u) =>
            !(removeRedirectUris ?? []).includes(u)
          );
          (body as ApiObject).redirectUris = out;
        }
        // Keycloak applies the fields it is sent; the current client is sent back around them so nothing is lost.
        const { access: _a, secret: _s, protocolMappers: _m, ...rest } = current;
        ctx.logger.info("Updating client {clientId}: {fields}", {
          clientId: current.clientId,
          fields: [
            ...named,
            ...(addRedirectUris || removeRedirectUris ? ["redirectUris"] : []),
            ...(removeAttributes ? ["attributes"] : []),
          ]
            .join(", "),
        });
        await client.put(`/clients/${enc(String(current.id))}`, { ...rest, ...body });
        return { dataHandles: [await writeClient(ctx, client, await reread(client, current.id))] };
      },
    },
    delete_client: {
      description: "Delete a client permanently; needs confirm set to its clientId. Keycloak's own clients are refused",
      arguments: DeleteClientArgs,
      execute: async (args: z.infer<typeof DeleteClientArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const c = await resolveClientRep(client, args.client);
        if (isBuiltIn(c)) {
          throw new Error(
            `Refusing to delete ${c.clientId}: it is one of Keycloak's own clients, which the realm depends on`,
          );
        }
        requireConfirm(args.confirm, String(c.clientId), "client");
        refuseOwn(client, ctx.globalArgs, c, "delete", args.allowSelf);
        ctx.logger.warning("Deleting client {clientId} ({id})", { clientId: c.clientId, id: c.id });
        await client.delete(`/clients/${enc(String(c.id))}`);
        const handle = await ctx.writeResource("deletion", `deleted-${clientInstance(String(c.clientId))}`, {
          id: String(c.id),
          clientId: String(c.clientId),
          realm: client.realm,
          deletedAt: now(),
        });
        return { dataHandles: [handle] };
      },
    },
    get_secret: {
      description: "Read a confidential client's secret into the vault, for other definitions to use",
      kind: "read",
      arguments: ClientArgs,
      execute: async (args: z.infer<typeof ClientArgs>, ctx: Ctx) => await secretMethod(args, ctx, false),
    },
    rotate_secret: {
      description: "Make a new secret for a confidential client (the old one stops working) and store it in the vault",
      arguments: RotateSecretArgs,
      execute: async (args: z.infer<typeof RotateSecretArgs>, ctx: Ctx) => await secretMethod(args, ctx, true),
    },
    set_client_scope: {
      description: "Make a client scope default or optional for a client, or remove it",
      arguments: SetScopeArgs,
      execute: async (args: z.infer<typeof SetScopeArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const c = await resolveClientRep(client, args.client);
        const scope = await scopeByName(client, args.scope);
        const current: "default" | "optional" | "none" = strings(c.defaultClientScopes).includes(args.scope)
          ? "default"
          : strings(c.optionalClientScopes).includes(args.scope)
          ? "optional"
          : "none";
        if (current === args.type) {
          ctx.logger.info("{scope} is already {type} on {clientId}", {
            scope: args.scope,
            type: args.type,
            clientId: c.clientId,
          });
        } else {
          // The scopes of the definition's own client shape the token it signs in with.
          refuseOwn(client, ctx.globalArgs, c, "change the client scopes of", args.allowSelf);
          const path = (t: string) => `/clients/${enc(String(c.id))}/${t}-client-scopes/${enc(String(scope.id))}`;
          // Keycloak ignores adding a scope the client already has the other way, so remove it first.
          if (current !== "none") await client.delete(path(current));
          if (args.type !== "none") {
            try {
              await client.put(path(args.type));
            } catch (err) {
              if (current === "none") throw err;
              // Put it back the way it was, so a failed move does not silently drop the scope.
              const restored = await client.put(path(current)).then(() => true, () => false);
              throw new Error(
                `Could not make ${args.scope} ${args.type} on ${c.clientId}: ${
                  err instanceof Error ? err.message : err
                }. ` +
                  (restored ? `It is ${current} again.` : `It is now off the client; it was ${current}.`),
              );
            }
          }
          ctx.logger.info("Made {scope} {type} on {clientId} (was {current})", {
            scope: args.scope,
            type: args.type,
            clientId: c.clientId,
            current,
          });
        }
        return { dataHandles: [await writeClient(ctx, client, await reread(client, c.id))] };
      },
    },
    set_protocol_mapper: {
      description: "Add a protocol mapper to a client, or update the named settings of an existing one",
      arguments: SetMapperArgs,
      execute: async (args: z.infer<typeof SetMapperArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const c = await resolveClientRep(client, args.client);
        refuseOwn(client, ctx.globalArgs, c, "change the protocol mappers of", args.allowSelf);
        const base = `/clients/${enc(String(c.id))}/protocol-mappers/models`;
        const config = args.config ?? {};
        const existing = (Array.isArray(c.protocolMappers) ? c.protocolMappers as ApiObject[] : [])
          .find((m) => m.name === args.name);
        try {
          if (!existing) {
            ctx.logger.info("Adding mapper {name} ({type}) to {clientId}", {
              name: args.name,
              type: args.mapperType,
              clientId: c.clientId,
            });
            await client.post(base, { name: args.name, protocol: c.protocol, protocolMapper: args.mapperType, config });
          } else {
            if (existing.protocolMapper !== args.mapperType) {
              throw new Error(
                `Mapper ${args.name} on ${c.clientId} is a ${existing.protocolMapper}, not a ${args.mapperType}; remove it first to change its type`,
              );
            }
            const have = isObject(existing.config) ? existing.config as Record<string, string> : {};
            const differs = Object.entries(config).some(([k, v]) => have[k] !== v);
            if (!differs) {
              ctx.logger.info("Mapper {name} on {clientId} already has these settings", {
                name: args.name,
                clientId: c.clientId,
              });
            } else {
              // Keycloak replaces the whole config on update, so merge with what is there.
              ctx.logger.info("Updating mapper {name} on {clientId}: {keys}", {
                name: args.name,
                clientId: c.clientId,
                keys: Object.keys(config).join(", "),
              });
              await client.put(`${base}/${enc(String(existing.id))}`, { ...existing, config: { ...have, ...config } });
            }
          }
        } catch (err) {
          if (err instanceof KeycloakApiError && err.status === 404 && /provider not found/i.test(err.message)) {
            throw new Error(
              `${err.message} — "${args.mapperType}" is not a mapper type this server knows; the server info page in the admin console lists them`,
            );
          }
          throw err;
        }
        return { dataHandles: [await writeClient(ctx, client, await reread(client, c.id))] };
      },
    },
    remove_protocol_mapper: {
      description: "Remove a protocol mapper from a client",
      arguments: RemoveMapperArgs,
      execute: async (args: z.infer<typeof RemoveMapperArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const c = await resolveClientRep(client, args.client);
        const existing = (Array.isArray(c.protocolMappers) ? c.protocolMappers as ApiObject[] : [])
          .find((m) => m.name === args.name);
        if (!existing) {
          ctx.logger.info("{clientId} has no mapper {name}", { clientId: c.clientId, name: args.name });
        } else {
          refuseOwn(client, ctx.globalArgs, c, "change the protocol mappers of", args.allowSelf);
          ctx.logger.info("Removing mapper {name} from {clientId}", { name: args.name, clientId: c.clientId });
          await client.delete(`/clients/${enc(String(c.id))}/protocol-mappers/models/${enc(String(existing.id))}`);
        }
        return { dataHandles: [await writeClient(ctx, client, await reread(client, c.id))] };
      },
    },
  },
};

async function secretMethod(args: { client: string; allowSelf?: boolean }, ctx: Ctx, rotate: boolean) {
  const client = clientFor(ctx);
  const c = await resolveClientRep(client, args.client);
  if (c.publicClient === true) {
    throw new Error(`Client ${c.clientId} is a public client; it has no secret`);
  }
  if (rotate) {
    // The definition's own secret sits in a vault; rotating it here would leave that copy stale.
    refuseOwn(client, ctx.globalArgs, c, "rotate the secret of", args.allowSelf);
  }
  const path = `/clients/${enc(String(c.id))}/client-secret`;
  if (rotate) {
    ctx.logger.warning("Rotating the secret of {clientId}; the old secret stops working now", { clientId: c.clientId });
  }
  const res = rotate ? (await client.post<ApiObject>(path)).body : await client.get<ApiObject>(path);
  const value = isObject(res) && typeof res.value === "string" ? res.value : null;
  if (!value) throw new Error(`Keycloak returned no secret for client ${c.clientId}`);
  const handle = await ctx.writeResource("clientSecret", `secret-${name1(String(c.clientId))}`, {
    clientId: String(c.clientId),
    secret: value,
    rotated: rotate,
    fetchedAt: now(),
  });
  ctx.logger.info("Stored the secret of {clientId} in the vault", { clientId: c.clientId });
  return { dataHandles: [handle] };
}
