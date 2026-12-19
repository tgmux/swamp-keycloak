/**
 * Manage the identity providers of one Keycloak realm through the Admin REST
 * API: OpenID Connect, SAML and social logins (Google, GitHub, Microsoft and
 * others) that let users sign in with an account elsewhere, the mappers that
 * turn the provider's claims into user attributes, roles and groups, and the
 * users linked through each provider.
 *
 * One definition targets one realm. A provider's client secret is taken
 * from a vault-backed argument and never recorded. Keycloak replaces the
 * whole provider on update, so updates read it first and send it back with
 * only the named settings changed. Each record carries the redirect URI to
 * register with the upstream provider.
 *
 * @module
 */
import { z } from "npm:zod@4";
import { enc, isApiStatus, KeycloakApiError, type KeycloakClient, serverRoot } from "./_lib/client.ts";
import {
  checkCredentials,
  clientFor,
  type Ctx,
  defined,
  GlobalArgsSchema,
  LISTING,
  LONG,
  name1,
  now,
  requireConfirm,
} from "./_lib/common.ts";
import { type ApiObject, isObject, requireObject } from "./_lib/records.ts";

// ---------------------------------------------------------------- records

const str = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);
/** A string map; Keycloak drops null values, so they are left out rather than turned into "null". */
const stringMap = (v: unknown): Record<string, string> =>
  isObject(v)
    ? Object.fromEntries(
      Object.entries(v).filter(([, x]) => x !== null && x !== undefined).map(([k, x]) => [k, String(x)]),
    )
    : {};

/** Config keys whose values are secrets. */
const SECRET_KEY = /secret|password|private[._]?key/i;

const SYNC_MODES = ["IMPORT", "LEGACY", "FORCE"] as const;

const MapperSchema = z.object({
  id: z.string(),
  name: z.string(),
  mapperType: z.string().describe("Mapper provider id, e.g. oidc-user-attribute-idp-mapper"),
  config: z.record(z.string(), z.string()),
});

/** An identity provider, without its secret. */
export const IdpSchema = z.object({
  alias: z.string(),
  internalId: z.string().nullable(),
  providerId: z.string().describe("oidc, keycloak-oidc, saml, or a social provider such as google or github"),
  displayName: z.string().nullable(),
  enabled: z.boolean(),
  trustEmail: z.boolean().describe("Treat email addresses from this provider as verified"),
  storeToken: z.boolean(),
  linkOnly: z.boolean().describe("Only for linking existing accounts, not for signing in"),
  hideOnLogin: z.boolean(),
  syncMode: z.string().nullable().describe("IMPORT, LEGACY or FORCE: when user details are copied from the provider"),
  firstBrokerLoginFlow: z.string().nullable().describe("null means the realm's default, first broker login"),
  postBrokerLoginFlow: z.string().nullable(),
  providerClientId: z.string().nullable().describe("Client id this realm uses at the provider"),
  hasClientSecret: z.boolean().describe("A client secret is stored (its value is never read back)"),
  redirectUri: z.string().describe(
    "Register this as the redirect / callback URI at the provider. Built from the realm's frontend URL when it has one, else from url; if Keycloak serves users on another hostname than the admin API, use that hostname",
  ),
  samlDescriptorUrl: z.string().nullable().describe("SAML service provider metadata to give the provider"),
  config: z.record(z.string(), z.string()).describe("Provider settings; secrets are [redacted]"),
  mappers: z.array(MapperSchema),
  fetchedAt: z.string(),
});

type IdpRecord = z.infer<typeof IdpSchema>;

const IdpListSchema = z.object({
  search: z.string().nullable(),
  count: z.number(),
  truncated: z.boolean(),
  providers: z.array(z.object({
    alias: z.string(),
    providerId: z.string(),
    displayName: z.string().nullable(),
    enabled: z.boolean(),
    hideOnLogin: z.boolean(),
  })),
  fetchedAt: z.string(),
});

const LinkedUsersSchema = z.object({
  alias: z.string(),
  count: z.number(),
  truncated: z.boolean(),
  users: z.array(z.object({
    id: z.string(),
    username: z.string(),
    email: z.string().nullable(),
    enabled: z.boolean(),
  })),
  fetchedAt: z.string(),
});

const IdpDeletionSchema = z.object({
  alias: z.string(),
  providerId: z.string(),
  realm: z.string(),
  unlinkedUsers: z.number().describe("Users whose link to this provider was removed (the users themselves remain)"),
  unlinkedTruncated: z.boolean(),
  deletedAt: z.string(),
});

function toIdp(p: ApiObject, mappers: ApiObject[], base: string, realm: string, fetchedAt: string): IdpRecord {
  const config = stringMap(p.config);
  const alias = String(p.alias);
  const broker = `${base}/realms/${encodeURIComponent(realm)}/broker/${encodeURIComponent(alias)}/endpoint`;
  return {
    alias,
    internalId: str(p.internalId),
    providerId: String(p.providerId),
    displayName: str(p.displayName),
    enabled: p.enabled === true,
    trustEmail: p.trustEmail === true,
    storeToken: p.storeToken === true,
    linkOnly: p.linkOnly === true,
    hideOnLogin: p.hideOnLogin === true || config.hideOnLoginPage === "true",
    syncMode: str(config.syncMode),
    firstBrokerLoginFlow: str(p.firstBrokerLoginFlowAlias),
    postBrokerLoginFlow: str(p.postBrokerLoginFlowAlias),
    providerClientId: str(config.clientId),
    hasClientSecret: typeof config.clientSecret === "string" && config.clientSecret !== "",
    redirectUri: broker,
    samlDescriptorUrl: p.providerId === "saml" ? `${broker}/descriptor` : null,
    config: Object.fromEntries(
      Object.entries(config).sort().map(([k, v]) => [k, SECRET_KEY.test(k) && v !== "" ? "[redacted]" : v]),
    ),
    mappers: mappers.map((m) => ({
      id: String(m.id),
      name: String(m.name),
      mapperType: String(m.identityProviderMapper),
      config: stringMap(m.config),
    })).sort((a, b) => a.name.localeCompare(b.name)),
    fetchedAt,
  };
}

// ---------------------------------------------------------------- arguments

const alias = z.string().min(1).describe("The provider's alias, e.g. google or corp-sso");
const flow = z.string();

/** Settings that create_idp and update_idp share. */
const settings = {
  displayName: z.string().optional().describe("Name on the login button"),
  enabled: z.boolean().optional(),
  providerClientId: z.string().min(1).optional().describe("Client id this realm was given by the provider"),
  providerClientSecret: z.string().min(1).optional().meta({ sensitive: true }).describe(
    "Client secret this realm was given by the provider; pass it from a vault: ${{ vault.get(<vault>, <key>) }}",
  ),
  discoveryUrl: z.string().url().optional().describe(
    "OpenID Connect discovery URL (…/.well-known/openid-configuration) or SAML metadata URL to read endpoints from; Keycloak fetches it, so it must be reachable from the Keycloak server",
  ),
  defaultScope: z.string().optional().describe(
    'Scopes to ask the provider for, space separated, e.g. "openid email profile"',
  ),
  syncMode: z.enum(SYNC_MODES).optional().describe(
    "When to copy user details from the provider: IMPORT (first login only), FORCE (every login), LEGACY",
  ),
  trustEmail: z.boolean().optional().describe("Treat email addresses from this provider as verified"),
  storeToken: z.boolean().optional(),
  linkOnly: z.boolean().optional().describe("Only for linking existing accounts, not for signing in"),
  hideOnLogin: z.boolean().optional().describe("Leave the provider's button off the login page"),
  firstBrokerLoginFlow: flow.optional().describe(
    "Authentication flow for a user's first login through this provider; \"\" for the realm's default",
  ),
  postBrokerLoginFlow: flow.optional().describe(
    'Authentication flow to run after each login through this provider; "" for none',
  ),
  config: z.record(z.string(), z.string()).optional().describe(
    'Other provider settings, e.g. {"clientAuthMethod": "client_secret_post", "pkceEnabled": "true"}; others are kept',
  ),
};

const ListIdpsArgs = z.object({
  search: z.string().optional().describe("Only providers whose alias contains this"),
  limit: z.number().int().positive().max(100_000).default(1000),
});

const AliasArgs = z.object({ alias });

const CreateIdpArgs = z.object({
  alias,
  providerId: z.string().min(1).describe(
    "Provider kind: oidc, keycloak-oidc, saml, or a social provider (google, github, gitlab, microsoft, facebook, …)",
  ),
  ...settings,
  enabled: settings.enabled.default(true),
});

const UpdateIdpArgs = z.object({
  alias,
  ...settings,
  removeConfig: z.array(z.string().min(1)).optional().describe("Provider settings to remove"),
});

const DeleteIdpArgs = z.object({
  alias,
  confirm: z.string().optional().describe("Repeat the alias to confirm; users lose their link to this provider"),
});

const LinkedUsersArgs = z.object({
  alias,
  limit: z.number().int().positive().max(100_000).default(1000),
});

const SetMapperArgs = z.object({
  alias,
  name: z.string().min(1).describe("Mapper name, unique on the provider"),
  mapperType: z.string().min(1).describe(
    "Mapper provider id, e.g. oidc-user-attribute-idp-mapper, oidc-role-idp-mapper, oidc-advanced-group-idp-mapper, saml-user-attribute-idp-mapper, hardcoded-attribute-idp-mapper",
  ),
  config: z.record(z.string(), z.string()).default({}).describe(
    'Mapper settings, e.g. {"claim": "department", "user.attribute": "department", "syncMode": "INHERIT"}. Settings not named are kept',
  ),
});

const RemoveMapperArgs = z.object({ alias, name: z.string().min(1) });

// ---------------------------------------------------------------- helpers

const idpInstance = (a: string) => `idp-${name1(a)}`;
const instancePath = (a: string) => `/identity-provider/instances/${enc(a)}`;

async function getIdp(client: KeycloakClient, a: string): Promise<ApiObject | null> {
  try {
    return requireObject(await client.get(instancePath(a)), "identity provider");
  } catch (err) {
    if (isApiStatus(err, 404)) return null;
    throw err;
  }
}

async function requireIdp(client: KeycloakClient, a: string): Promise<ApiObject> {
  const p = await getIdp(client, a);
  if (!p) throw new Error(`identity provider "${a}" not found in realm ${client.realm}`);
  return p;
}

async function mappersOf(client: KeycloakClient, a: string): Promise<ApiObject[]> {
  const list = await client.get<ApiObject[]>(`${instancePath(a)}/mappers`);
  return Array.isArray(list) ? list : [];
}

async function writeIdp(ctx: Ctx, client: KeycloakClient, a: string) {
  const p = await requireIdp(client, a);
  const record = toIdp(p, await mappersOf(client, a), await publicBase(ctx, client), client.realm, now());
  const handle = await ctx.writeResource("identityProvider", idpInstance(record.alias), record);
  ctx.logger.info("Recorded identity provider {alias} ({providerId}, enabled: {enabled})", {
    alias: record.alias,
    providerId: record.providerId,
    enabled: record.enabled,
  });
  return handle;
}

/** Where users reach this realm: its frontend URL when set, else the server URL. */
async function publicBase(ctx: Ctx, client: KeycloakClient): Promise<string> {
  const base = serverRoot(ctx.globalArgs.url);
  try {
    const realm = await client.get<ApiObject>("");
    const front = isObject(realm) && isObject(realm.attributes) ? str(realm.attributes.frontendUrl) : null;
    return front ? serverRoot(front) : base;
  } catch (err) {
    // An identity-provider admin may not be allowed to read the realm; the server URL is the next best answer.
    if (isApiStatus(err, 403)) return base;
    throw err;
  }
}

/** Reads endpoints from a discovery or metadata URL, through Keycloak. */
async function discover(client: KeycloakClient, providerId: string, url: string): Promise<Record<string, string>> {
  try {
    const res = await client.post<ApiObject>("/identity-provider/import-config", { providerId, fromUrl: url });
    return stringMap(res.body);
  } catch (err) {
    if (err instanceof KeycloakApiError && err.status >= 500) {
      throw new Error(
        `Keycloak could not read ${url}: ${
          err.message.replace(/\.+$/, "")
        }. The Keycloak server fetches this URL itself, so it must be reachable from there, and be an OpenID Connect discovery document or SAML metadata`,
      );
    }
    throw err;
  }
}

/** Keycloak answers an unknown flow with a bare 500, so check flow names first. */
async function checkFlows(client: KeycloakClient, names: Array<string | undefined>) {
  const wanted = names.filter((n): n is string => !!n);
  if (!wanted.length) return;
  const flows = await client.get<ApiObject[]>("/authentication/flows");
  const known = new Set((Array.isArray(flows) ? flows : []).map((f) => String(f.alias)));
  for (const n of wanted) {
    if (!known.has(n)) {
      throw new Error(
        `authentication flow "${n}" not found in realm ${client.realm}; known flows: ${[...known].sort().join(", ")}`,
      );
    }
  }
}

type Settings = Partial<{ [K in keyof typeof settings]: z.infer<(typeof settings)[K]> }>;

/** Secrets belong in providerClientSecret, which swamp keeps in the vault; config is stored as given. */
function refuseSecretsInConfig(config: Record<string, string> | undefined) {
  const bad = Object.keys(config ?? {}).filter((k) => SECRET_KEY.test(k));
  if (bad.length) {
    throw new Error(
      `config must not hold secrets (${
        bad.join(", ")
      }): method arguments are stored as given. Pass the client secret as providerClientSecret, from a vault`,
    );
  }
}

/** Runs a write, keeping a provider secret out of any error it raises. */
async function withoutSecret<T>(secret: string | undefined, write: () => Promise<T>): Promise<T> {
  try {
    return await write();
  } catch (err) {
    if (secret && secret.length >= 4 && err instanceof Error && err.message.includes(secret)) {
      throw new Error(err.message.split(secret).join("[redacted]"));
    }
    throw err;
  }
}

/** Applies the shared settings to a provider representation, in place. */
function applySettings(rep: ApiObject, args: Settings, discovered: Record<string, string>) {
  const config: Record<string, string> = { ...stringMap(rep.config), ...discovered, ...(args.config ?? {}) };
  Object.assign(
    config,
    defined({
      clientId: args.providerClientId,
      clientSecret: args.providerClientSecret,
      defaultScope: args.defaultScope,
      syncMode: args.syncMode,
    }),
  );
  // Keycloak 26 has a top-level hideOnLogin and moves the older config key into it; older servers read only the key.
  if (args.hideOnLogin !== undefined) config.hideOnLoginPage = String(args.hideOnLogin);
  Object.assign(
    rep,
    defined({
      displayName: args.displayName,
      enabled: args.enabled,
      trustEmail: args.trustEmail,
      storeToken: args.storeToken,
      linkOnly: args.linkOnly,
      hideOnLogin: args.hideOnLogin,
    }),
  );
  // An empty flow name means none (or, for the first login, the realm's default); Keycloak takes null for that.
  if (args.firstBrokerLoginFlow !== undefined) rep.firstBrokerLoginFlowAlias = args.firstBrokerLoginFlow || null;
  if (args.postBrokerLoginFlow !== undefined) rep.postBrokerLoginFlowAlias = args.postBrokerLoginFlow || null;
  rep.config = config;
  return rep;
}

async function linkedUsers(client: KeycloakClient, a: string, limit: number) {
  return await client.paginate<ApiObject>("/users", { idpAlias: a, briefRepresentation: true }, limit);
}

/** Mapper types this provider accepts; Keycloak itself stores any name, which then fails at login. */
async function mapperTypes(client: KeycloakClient, a: string): Promise<string[]> {
  const types = await client.get<ApiObject>(`${instancePath(a)}/mapper-types`);
  return isObject(types) ? Object.keys(types).sort() : [];
}

// ---------------------------------------------------------------- behavior

/** The Keycloak identity providers behavior: external logins of one realm and their mappers. */
export const behavior = {
  type: "@dodgy-cloud/keycloak/identity-providers",
  version: "2026.12.18.3",
  globalArguments: GlobalArgsSchema,
  resources: {
    identityProvider: { description: "An identity provider, without its secret", schema: IdpSchema, ...LONG },
    identityProviderList: { description: "A listing of identity providers", schema: IdpListSchema, ...LISTING },
    linkedUsers: { description: "Users linked through an identity provider", schema: LinkedUsersSchema, ...LISTING },
    deletion: {
      description: "A note that an identity provider was deleted",
      schema: IdpDeletionSchema,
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
    list_idps: {
      description: "List identity providers, optionally those whose alias contains a search string",
      kind: "list",
      arguments: ListIdpsArgs,
      execute: async (args: z.infer<typeof ListIdpsArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const lim = args.limit ?? 1000;
        // Keycloak matches a bare search term as a prefix; wrap it so it matches anywhere.
        const search = args.search && !/[*"]/.test(args.search) ? `*${args.search}*` : args.search;
        const { items, truncated } = await client.paginate<ApiObject>("/identity-provider/instances", {
          search,
          // The brief representation always reports hideOnLogin as false.
          briefRepresentation: false,
        }, lim);
        if (truncated) ctx.logger.warning("Stopped at {limit} providers; raise limit to read more", { limit: lim });
        const providers = items.map((p) => ({
          alias: String(p.alias),
          providerId: String(p.providerId),
          displayName: str(p.displayName),
          enabled: p.enabled === true,
          hideOnLogin: p.hideOnLogin === true || stringMap(p.config).hideOnLoginPage === "true",
        }));
        const handle = await ctx.writeResource("identityProviderList", "identity-providers-list", {
          search: args.search ?? null,
          count: providers.length,
          truncated,
          providers,
          fetchedAt: now(),
        });
        ctx.logger.info("Found {count} identity providers", { count: providers.length });
        return { dataHandles: [handle] };
      },
    },
    get_idp: {
      description:
        "Read an identity provider: settings, mappers and the redirect URI to give the provider (never its secret)",
      kind: "read",
      arguments: AliasArgs,
      execute: async (args: z.infer<typeof AliasArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        return { dataHandles: [await writeIdp(ctx, client, args.alias)] };
      },
    },
    create_idp: {
      description: "Add an OpenID Connect, SAML or social identity provider; an existing alias is recorded unchanged",
      arguments: CreateIdpArgs,
      execute: async (args: z.infer<typeof CreateIdpArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const existing = await getIdp(client, args.alias);
        if (existing) {
          ctx.logger.info("Identity provider {alias} already exists; not creating it (use update_idp to change it)", {
            alias: args.alias,
          });
          if (existing.providerId !== args.providerId) {
            ctx.logger.warning("Existing provider {alias} is a {have}, not a {want}", {
              alias: args.alias,
              have: existing.providerId,
              want: args.providerId,
            });
          }
          return { dataHandles: [await writeIdp(ctx, client, args.alias)] };
        }
        refuseSecretsInConfig(args.config);
        await checkFlows(client, [args.firstBrokerLoginFlow, args.postBrokerLoginFlow]);
        const discovered = args.discoveryUrl ? await discover(client, args.providerId, args.discoveryUrl) : {};
        const rep = applySettings({ alias: args.alias, providerId: args.providerId, config: {} }, args, discovered);
        ctx.logger.info("Creating {providerId} identity provider {alias}", {
          providerId: args.providerId,
          alias: args.alias,
        });
        try {
          await withoutSecret(args.providerClientSecret, () => client.post("/identity-provider/instances", rep));
        } catch (err) {
          if (
            err instanceof KeycloakApiError && err.status === 400 && /Invalid identity provider id/i.test(err.message)
          ) {
            throw new Error(
              `${err.message} — "${args.providerId}" is not a provider kind this server knows; use oidc, keycloak-oidc, saml, or a social provider such as google or github`,
            );
          }
          throw err;
        }
        return { dataHandles: [await writeIdp(ctx, client, args.alias)] };
      },
    },
    update_idp: {
      description: "Change an identity provider's settings or client secret; only the settings named change",
      arguments: UpdateIdpArgs,
      execute: async (args: z.infer<typeof UpdateIdpArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const { alias: a, removeConfig, ...given } = args;
        const named = Object.entries(given).filter(([, v]) => v !== undefined).map(([k]) => k);
        if (!named.length && !removeConfig?.length) {
          throw new Error(`Nothing to update on identity provider ${a}: pass at least one setting to change`);
        }
        refuseSecretsInConfig(given.config);
        if (given.providerClientSecret && removeConfig?.includes("clientSecret")) {
          throw new Error(
            "Pass either providerClientSecret (to set a new secret) or removeConfig clientSecret, not both",
          );
        }
        const current = await requireIdp(client, a);
        await checkFlows(client, [given.firstBrokerLoginFlow, given.postBrokerLoginFlow]);
        const discovered = given.discoveryUrl
          ? await discover(client, String(current.providerId), given.discoveryUrl)
          : {};
        // Keycloak replaces the whole provider, so send all of it back. The masked secret it
        // returns ("**********") is kept as the stored secret when sent back; leaving it out deletes it.
        const before = stringMap(current.config);
        const rep = applySettings(structuredClone(current), given, discovered);
        const config = rep.config as Record<string, string>;
        for (const k of removeConfig ?? []) delete config[k];
        // Discovery can overwrite settings that were tuned by hand; say which.
        const overwritten = Object.keys(discovered).filter((k) =>
          k in before && before[k] !== config[k] && !(k in (given.config ?? {}))
        );
        if (overwritten.length) {
          ctx.logger.warning("Discovery changed existing settings of {alias}: {keys}", {
            alias: a,
            keys: overwritten.sort().join(", "),
          });
        }
        if (realmIsAuthRealm(client) && (given.enabled === false || given.linkOnly === true)) {
          ctx.logger.warning(
            "{alias} is in the realm this definition signs in to; anyone who signs in to the admin console through it will no longer be able to",
            { alias: a },
          );
        }
        ctx.logger.info("Updating identity provider {alias}: {fields}", {
          alias: a,
          fields: [
            ...named.map((k) => k === "providerClientSecret" ? "client secret" : k),
            ...(removeConfig?.length ? ["removeConfig"] : []),
          ]
            .join(", "),
        });
        await withoutSecret(given.providerClientSecret, () => client.put(instancePath(a), rep));
        return { dataHandles: [await writeIdp(ctx, client, a)] };
      },
    },
    delete_idp: {
      description: "Delete an identity provider; needs confirm set to its alias. Linked users stay but lose the link",
      arguments: DeleteIdpArgs,
      execute: async (args: z.infer<typeof DeleteIdpArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const p = await requireIdp(client, args.alias);
        requireConfirm(args.confirm, args.alias, "identity provider");
        const { items, truncated } = await linkedUsers(client, args.alias, 10_000);
        if (realmIsAuthRealm(client)) {
          ctx.logger.warning(
            "{alias} is in the realm this definition signs in to; anyone who signs in to the admin console through it will no longer be able to",
            { alias: args.alias },
          );
        }
        ctx.logger.warning("Deleting identity provider {alias}; {count} linked users lose their link", {
          alias: args.alias,
          count: truncated ? `${items.length}+` : items.length,
        });
        await client.delete(instancePath(args.alias));
        const handle = await ctx.writeResource("deletion", `deleted-${idpInstance(args.alias)}`, {
          alias: args.alias,
          providerId: String(p.providerId),
          realm: client.realm,
          unlinkedUsers: items.length,
          unlinkedTruncated: truncated,
          deletedAt: now(),
        });
        return { dataHandles: [handle] };
      },
    },
    list_linked_users: {
      description: "List the users linked to an account at an identity provider",
      kind: "list",
      arguments: LinkedUsersArgs,
      execute: async (args: z.infer<typeof LinkedUsersArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        await requireIdp(client, args.alias);
        const lim = args.limit ?? 1000;
        const { items, truncated } = await linkedUsers(client, args.alias, lim);
        if (truncated) ctx.logger.warning("Stopped at {limit} users; raise limit to read more", { limit: lim });
        const users = items.map((u) => ({
          id: String(u.id),
          username: String(u.username),
          email: str(u.email),
          enabled: u.enabled === true,
        }));
        const handle = await ctx.writeResource("linkedUsers", `linked-${idpInstance(args.alias)}`, {
          alias: args.alias,
          count: users.length,
          truncated,
          users,
          fetchedAt: now(),
        });
        ctx.logger.info("{count} users are linked through {alias}", { count: users.length, alias: args.alias });
        return { dataHandles: [handle] };
      },
    },
    set_idp_mapper: {
      description: "Add a mapper to an identity provider, or update the named settings of an existing one",
      arguments: SetMapperArgs,
      execute: async (args: z.infer<typeof SetMapperArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        await requireIdp(client, args.alias);
        const types = await mapperTypes(client, args.alias);
        if (!types.includes(args.mapperType)) {
          throw new Error(
            `"${args.mapperType}" is not a mapper type identity provider ${args.alias} accepts; it accepts ${
              types.join(", ")
            }`,
          );
        }
        const config = args.config ?? {};
        const existing = (await mappersOf(client, args.alias)).find((m) => m.name === args.name);
        const base = `${instancePath(args.alias)}/mappers`;
        if (!existing) {
          ctx.logger.info("Adding mapper {name} ({type}) to {alias}", {
            name: args.name,
            type: args.mapperType,
            alias: args.alias,
          });
          await client.post(base, {
            name: args.name,
            identityProviderAlias: args.alias,
            identityProviderMapper: args.mapperType,
            // Without a sync mode Keycloak treats the mapper as legacy; the admin console sets INHERIT.
            config: { syncMode: "INHERIT", ...config },
          });
        } else {
          if (existing.identityProviderMapper !== args.mapperType) {
            throw new Error(
              `Mapper ${args.name} on ${args.alias} is a ${existing.identityProviderMapper}, not a ${args.mapperType}; remove it first to change its type`,
            );
          }
          const have = stringMap(existing.config);
          if (!Object.entries(config).some(([k, v]) => have[k] !== v)) {
            ctx.logger.info("Mapper {name} on {alias} already has these settings", {
              name: args.name,
              alias: args.alias,
            });
          } else {
            // Keycloak replaces the whole config on update, so merge with what is there.
            ctx.logger.info("Updating mapper {name} on {alias}: {keys}", {
              name: args.name,
              alias: args.alias,
              keys: Object.keys(config).join(", "),
            });
            await client.put(`${base}/${enc(String(existing.id))}`, { ...existing, config: { ...have, ...config } });
          }
        }
        return { dataHandles: [await writeIdp(ctx, client, args.alias)] };
      },
    },
    remove_idp_mapper: {
      description: "Remove a mapper from an identity provider",
      arguments: RemoveMapperArgs,
      execute: async (args: z.infer<typeof RemoveMapperArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        await requireIdp(client, args.alias);
        const existing = (await mappersOf(client, args.alias)).find((m) => m.name === args.name);
        if (!existing) {
          ctx.logger.info("{alias} has no mapper {name}", { alias: args.alias, name: args.name });
        } else {
          ctx.logger.info("Removing mapper {name} from {alias}", { name: args.name, alias: args.alias });
          await client.delete(`${instancePath(args.alias)}/mappers/${enc(String(existing.id))}`);
        }
        return { dataHandles: [await writeIdp(ctx, client, args.alias)] };
      },
    },
  },
};

function realmIsAuthRealm(client: KeycloakClient): boolean {
  return client.realm === client.authRealm;
}
