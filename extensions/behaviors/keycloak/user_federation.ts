/**
 * Manage the user federation of one Keycloak realm through the Admin REST
 * API: LDAP and Active Directory providers that let users of a directory
 * sign in, the mappers that copy their attributes, groups and roles, and
 * the syncs that import them.
 *
 * One definition targets one realm. The bind password is taken from a
 * vault-backed argument and never recorded. Keycloak saves a provider
 * update before checking it, so updates send the whole provider back with
 * only the named settings changed, and new connection settings are tested
 * against the directory before they are saved.
 *
 * @module
 */
import { z } from "npm:zod@4";
import { createdId, enc, isApiStatus, KeycloakApiError, type KeycloakClient } from "./_lib/client.ts";
import {
  checkCredentials,
  clientFor,
  type Ctx,
  GlobalArgsSchema,
  LISTING,
  LONG,
  name1,
  now,
  requireConfirm,
  seg,
} from "./_lib/common.ts";
import { type ApiObject, isObject, requireObject } from "./_lib/records.ts";
import { findSelf } from "./_lib/resolve.ts";

const USER_STORAGE = "org.keycloak.storage.UserStorageProvider";
const LDAP_MAPPER = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper";

// ---------------------------------------------------------------- config maps

/** Keycloak component config: each key maps to a list of values. */
type Multi = Record<string, string[]>;

function multi(v: unknown): Multi {
  if (!isObject(v)) return {};
  return Object.fromEntries(
    Object.entries(v).map(([k, x]) => [k, Array.isArray(x) ? x.map(String) : x == null ? [] : [String(x)]]),
  );
}

/** A key's first non-empty value. */
const first = (c: Multi, k: string): string | null => c[k]?.find((x) => x !== "") ?? null;
const flag = (c: Multi, k: string, dflt: boolean): boolean => {
  const v = first(c, k);
  return v === null ? dflt : v === "true";
};
const int = (c: Multi, k: string): number | null => {
  const v = first(c, k);
  return v !== null && /^-?\d+$/.test(v) ? Number(v) : null;
};

/** Config keys whose values are secrets. */
const SECRET_KEYS = new Set(["bindCredential"]);

/** A config map as a record shows it: single values unwrapped, secrets redacted, keys sorted. */
function view(c: Multi): Record<string, string | string[]> {
  return Object.fromEntries(
    Object.entries(c).filter(([, v]) => v.length).sort(([a], [b]) => a.localeCompare(b)).map((
      [k, v],
    ) => [k, SECRET_KEYS.has(k) ? "[redacted]" : v.length === 1 ? v[0] : v]),
  );
}

/** Settings without which an LDAP provider cannot find or read users; Keycloak lets an update remove them. */
const REQUIRED = [
  "connectionUrl",
  "usersDn",
  "usernameLDAPAttribute",
  "rdnLDAPAttribute",
  "uuidLDAPAttribute",
  "userObjectClasses",
  "editMode",
];

/** Settings that decide whether Keycloak can reach and bind to the directory. */
/**
 * Settings that decide which directory entry an imported user is. Keycloak deletes an imported user it
 * can no longer find with them (and re-imports a new one, without its roles, groups or credentials).
 */
const IDENTITY_KEYS = [
  "uuidLDAPAttribute",
  "usernameLDAPAttribute",
  "usersDn",
  "customUserSearchFilter",
  "searchScope",
  "userObjectClasses",
];

const CONNECTION_KEYS = ["connectionUrl", "bindDn", "bindCredential", "authType", "startTls", "useTruststoreSpi"];

// ---------------------------------------------------------------- records

const ConfigViewSchema = z.record(z.string(), z.union([z.string(), z.array(z.string())]));

const MapperSchema = z.object({
  id: z.string(),
  name: z.string(),
  mapperType: z.string().describe("e.g. user-attribute-ldap-mapper, group-ldap-mapper, role-ldap-mapper"),
  config: ConfigViewSchema,
});

/** A user federation provider, without its bind password. */
export const FederationSchema = z.object({
  name: z.string(),
  id: z.string(),
  providerId: z.string().describe("ldap or kerberos"),
  enabled: z.boolean(),
  priority: z.number().nullable().describe("Lower is asked first when several providers know a user"),
  vendor: z.string().nullable().describe("ad, rhds, tivoli, edirectory or other"),
  connectionUrl: z.string().nullable(),
  bindDn: z.string().nullable().describe("null for an anonymous bind"),
  hasBindCredential: z.boolean().describe("A bind password is stored (its value is never read back)"),
  usersDn: z.string().nullable(),
  userFilter: z.string().nullable(),
  searchScope: z.enum(["one", "subtree"]).nullable(),
  usernameAttribute: z.string().nullable(),
  rdnAttribute: z.string().nullable(),
  uuidAttribute: z.string().nullable(),
  userObjectClasses: z.array(z.string()),
  editMode: z.string().nullable().describe("READ_ONLY, WRITABLE or UNSYNCED"),
  importUsers: z.boolean().describe("Users are copied into Keycloak's database"),
  syncRegistrations: z.boolean().describe("Users created in Keycloak are created in the directory too"),
  trustEmail: z.boolean(),
  startTls: z.boolean(),
  fullSyncPeriodSeconds: z.number().nullable().describe("null when periodic full sync is off"),
  changedSyncPeriodSeconds: z.number().nullable().describe("null when periodic changed-users sync is off"),
  lastSyncAt: z.string().nullable(),
  config: ConfigViewSchema.describe("All provider settings; the bind password is [redacted]"),
  mappers: z.array(MapperSchema),
  fetchedAt: z.string(),
});

type FederationRecord = z.infer<typeof FederationSchema>;

const FederationListSchema = z.object({
  count: z.number(),
  providers: z.array(z.object({
    name: z.string(),
    id: z.string(),
    providerId: z.string(),
    enabled: z.boolean(),
    vendor: z.string().nullable(),
    connectionUrl: z.string().nullable(),
    editMode: z.string().nullable(),
    lastSyncAt: z.string().nullable(),
  })),
  fetchedAt: z.string(),
});

const StepSchema = z.object({ ok: z.boolean(), error: z.string().nullable() });

const LdapTestSchema = z.object({
  provider: z.string(),
  connectionUrl: z.string(),
  connection: StepSchema,
  authentication: StepSchema.nullable().describe("null for an anonymous bind"),
  ok: z.boolean(),
  testedAt: z.string(),
});

const SyncSchema = z.object({
  provider: z.string(),
  mapper: z.string().nullable().describe("Set for a mapper sync"),
  kind: z.string().describe("full or changed for a user sync; fromLdap or toLdap for a mapper sync"),
  ignored: z.boolean(),
  added: z.number(),
  updated: z.number(),
  removed: z.number(),
  failed: z.number(),
  status: z.string().describe("Keycloak's summary"),
  ranAt: z.string(),
});

const FederationDeletionSchema = z.object({
  name: z.string(),
  id: z.string(),
  providerId: z.string(),
  realm: z.string(),
  usersKept: z.boolean().describe("Imported users were unlinked into local users before the delete"),
  importedUsers: z.number().describe("Users imported from the provider: deleted with it, unless usersKept"),
  importedTruncated: z.boolean(),
  deletedAt: z.string(),
});

function toFederation(p: ApiObject, mappers: ApiObject[], fetchedAt: string): FederationRecord {
  const c = multi(p.config);
  const scope = first(c, "searchScope");
  const lastSync = int(c, "lastSync");
  const period = (k: string) => {
    const n = int(c, k);
    return n !== null && n > 0 ? n : null;
  };
  return {
    name: String(p.name),
    id: String(p.id),
    providerId: String(p.providerId),
    enabled: flag(c, "enabled", true),
    priority: int(c, "priority"),
    vendor: first(c, "vendor"),
    connectionUrl: first(c, "connectionUrl"),
    bindDn: first(c, "bindDn"),
    hasBindCredential: first(c, "bindCredential") !== null,
    usersDn: first(c, "usersDn"),
    userFilter: first(c, "customUserSearchFilter"),
    searchScope: scope === "2" ? "subtree" : scope === "1" ? "one" : null,
    usernameAttribute: first(c, "usernameLDAPAttribute"),
    rdnAttribute: first(c, "rdnLDAPAttribute"),
    uuidAttribute: first(c, "uuidLDAPAttribute"),
    userObjectClasses: (first(c, "userObjectClasses") ?? "").split(",").map((s) => s.trim()).filter(Boolean),
    editMode: first(c, "editMode"),
    importUsers: flag(c, "importEnabled", true),
    syncRegistrations: flag(c, "syncRegistrations", false),
    trustEmail: flag(c, "trustEmail", false),
    startTls: flag(c, "startTls", false),
    fullSyncPeriodSeconds: period("fullSyncPeriod"),
    changedSyncPeriodSeconds: period("changedSyncPeriod"),
    lastSyncAt: lastSync && lastSync > 0 ? new Date(lastSync * 1000).toISOString() : null,
    config: view(c),
    mappers: mappers.map((m) => ({
      id: String(m.id),
      name: String(m.name),
      mapperType: String(m.providerId),
      config: view(multi(m.config)),
    })).sort((a, b) => a.name.localeCompare(b.name)),
    fetchedAt,
  };
}

// ---------------------------------------------------------------- arguments

const provider = z.string().min(1).describe(
  "The provider's name, as the admin console shows it under User federation (e.g. corp-ldap), or its id",
);
const VENDORS = ["other", "ad", "rhds", "tivoli", "edirectory"] as const;
const EDIT_MODES = ["READ_ONLY", "WRITABLE", "UNSYNCED"] as const;
const ldapUrl = z.string().regex(/^ldaps?:\/\/\S+(\s+ldaps?:\/\/\S+)*$/i, {
  message: "connectionUrl must be ldap://host[:port] or ldaps://host[:port]; several may be given, space separated",
});
const allowSelf = z.boolean().default(false).describe(
  "Go ahead even when the account this definition signs in with comes from this provider",
);

/** Settings that create_ldap and update_ldap share. */
const settings = {
  enabled: z.boolean().optional(),
  priority: z.number().int().optional().describe("Lower is asked first when several providers know a user"),
  connectionUrl: ldapUrl.optional().describe(
    "Directory address, e.g. ldaps://ldap.example.com; Keycloak connects to it itself, so it must be reachable from the Keycloak server",
  ),
  bindDn: z.string().optional().describe(
    'DN to bind as, e.g. cn=keycloak,ou=services,dc=example,dc=org; "" for an anonymous bind',
  ),
  bindCredential: z.string().min(1).optional().meta({ sensitive: true }).describe(
    "Password of bindDn; pass it from a vault: ${{ vault.get(<vault>, <key>) }}",
  ),
  usersDn: z.string().min(1).optional().describe("Where users are, e.g. ou=people,dc=example,dc=org"),
  userFilter: z.string().optional().describe(
    'Extra LDAP filter users must match, in parentheses, e.g. (memberOf=cn=staff,ou=groups,dc=example,dc=org); "" for none',
  ),
  searchScope: z.enum(["one", "subtree"]).optional().describe(
    "one: only users directly under usersDn; subtree: also those in sub-trees",
  ),
  usernameAttribute: z.string().min(1).optional().describe("LDAP attribute used as the username, e.g. uid"),
  rdnAttribute: z.string().min(1).optional().describe("LDAP attribute that names user entries, e.g. uid or cn"),
  uuidAttribute: z.string().min(1).optional().describe("LDAP attribute that never changes, e.g. entryUUID"),
  userObjectClasses: z.array(z.string().min(1)).min(1).optional().describe(
    'Object classes of user entries, e.g. ["inetOrgPerson", "organizationalPerson"]',
  ),
  editMode: z.enum(EDIT_MODES).optional().describe(
    "READ_ONLY: the directory is not changed; WRITABLE: changes made in Keycloak are written to it; UNSYNCED: changes stay in Keycloak",
  ),
  importUsers: z.boolean().optional().describe("Copy users into Keycloak's database (needed for sync)"),
  syncRegistrations: z.boolean().optional().describe("Create users made in Keycloak in the directory too (WRITABLE)"),
  trustEmail: z.boolean().optional().describe("Treat email addresses from the directory as verified"),
  startTls: z.boolean().optional(),
  connectionTimeoutMs: z.number().int().positive().optional(),
  pagination: z.boolean().optional().describe("Read the directory in pages (the server must support it)"),
  batchSize: z.number().int().positive().optional().describe("Users per transaction during sync"),
  fullSyncPeriodSeconds: z.number().int().min(0).optional().describe("Run a full sync this often; 0 for never"),
  changedSyncPeriodSeconds: z.number().int().min(0).optional().describe(
    "Sync users changed in the directory this often; 0 for never",
  ),
  config: z.record(z.string(), z.string()).optional().describe(
    'Other provider settings by their Keycloak names, e.g. {"useTruststoreSpi": "always", "connectionPooling": "true"}; others are kept',
  ),
};

type Settings = Partial<{ [K in keyof typeof settings]: z.infer<(typeof settings)[K]> }>;

const test = z.boolean().default(true).describe(
  "Test the connection and bind before saving connection settings, and refuse them if the test fails",
);

const CreateLdapArgs = z.object({
  provider: z.string().min(1).describe("Name for the provider, e.g. corp-ldap"),
  vendor: z.enum(VENDORS).default("other").describe(
    "Directory kind; it sets the default username, RDN and UUID attributes and object classes",
  ),
  ...settings,
  connectionUrl: ldapUrl.describe(settings.connectionUrl.description!),
  usersDn: settings.usersDn.unwrap(),
  editMode: settings.editMode.default("READ_ONLY"),
  test,
});

const UpdateLdapArgs = z.object({
  provider,
  newName: z.string().min(1).optional().describe("Rename the provider"),
  ...settings,
  removeConfig: z.array(z.string().min(1)).optional().describe("Provider settings to remove"),
  confirm: z.string().optional().describe(
    "Repeat provider, exactly as given, to change the settings that decide which entry a user is (uuidAttribute, usernameAttribute, usersDn, userFilter, searchScope, userObjectClasses): imported users can be renamed, or deleted and imported again",
  ),
  test,
  allowSelf,
});

const ProviderArgs = z.object({ provider });

const TestLdapArgs = z.object({
  provider,
  failOnError: z.boolean().default(false).describe("Fail the run after recording a failed test"),
});

const SyncUsersArgs = z.object({
  provider,
  mode: z.enum(["full", "changed"]).default("changed").describe(
    "full: read every user; changed: only users changed since the last sync",
  ),
});

const DeleteArgs = z.object({
  provider,
  confirm: z.string().optional().describe("Repeat provider, exactly as given, to confirm"),
  keepUsers: z.boolean().default(false).describe(
    "Unlink imported users into local Keycloak users first, instead of deleting them with the provider. They keep their roles and groups but have no password until one is set",
  ),
  allowSelf,
});

const SetMapperArgs = z.object({
  provider,
  mapper: z.string().min(1).describe("Mapper name, e.g. email or groups"),
  mapperType: z.string().min(1).describe(
    "user-attribute-ldap-mapper, group-ldap-mapper, role-ldap-mapper, full-name-ldap-mapper, hardcoded-ldap-role-mapper, hardcoded-ldap-group-mapper, hardcoded-attribute-mapper, hardcoded-ldap-attribute-mapper, certificate-ldap-mapper, msad-user-account-control-mapper, msad-lds-user-account-control-mapper",
  ),
  config: z.record(z.string(), z.string()).default({}).describe(
    'Mapper settings, e.g. {"groups.dn": "ou=groups,dc=example,dc=org"} or {"ldap.attribute": "departmentNumber", "user.model.attribute": "department"}. New mappers get the type\'s defaults for settings not named; settings not named are kept on update',
  ),
});

const MapperArgs = z.object({ provider, mapper: z.string().min(1) });

const SyncMapperArgs = z.object({
  provider,
  mapper: z.string().min(1).describe("Name of a group-ldap-mapper or role-ldap-mapper"),
  confirm: z.string().optional().describe(
    "Repeat mapper to confirm a sync that deletes: needed when the mapper drops groups missing from the directory (drop.non.existing.groups.during.sync)",
  ),
  direction: z.enum(["fromLdap", "toLdap"]).default("fromLdap").describe(
    "fromLdap: import the directory's groups or roles into Keycloak; toLdap: write Keycloak's into the directory (needs mode LDAP_ONLY and a WRITABLE provider)",
  ),
});

// ---------------------------------------------------------------- helpers

const fedInstance = (n: string) => `federation-${name1(n)}`;

/** Finds a provider by name, or else by id; refuses a name several providers share. */
async function findProvider(client: KeycloakClient, ref: string): Promise<ApiObject | null> {
  const list = await client.get<ApiObject[]>("/components", { type: USER_STORAGE, name: ref });
  const hits = (Array.isArray(list) ? list : []).filter((c) => c.name === ref);
  if (hits.length > 1) {
    throw new Error(
      `${hits.length} user federation providers are named "${ref}" in realm ${client.realm} (ids ${
        hits.map((h) => h.id).join(", ")
      }); pass one of the ids as provider instead`,
    );
  }
  if (hits.length === 1) return hits[0];
  try {
    const c = await client.get<ApiObject>(`/components/${enc(ref)}`);
    return isObject(c) && c.providerType === USER_STORAGE ? c : null;
  } catch (err) {
    if (isApiStatus(err, 404) || isApiStatus(err, 400)) return null;
    throw err;
  }
}

async function requireProvider(client: KeycloakClient, ref: string): Promise<ApiObject> {
  const p = await findProvider(client, ref);
  if (!p) throw new Error(`user federation provider "${ref}" not found in realm ${client.realm}`);
  return requireObject(p, "component");
}

async function requireLdap(client: KeycloakClient, ref: string): Promise<ApiObject> {
  const p = await requireProvider(client, ref);
  if (p.providerId !== "ldap") {
    throw new Error(`user federation provider "${ref}" is a ${p.providerId} provider, not LDAP`);
  }
  return p;
}

async function mappersOf(client: KeycloakClient, id: string): Promise<ApiObject[]> {
  const list = await client.get<ApiObject[]>("/components", { parent: id, type: LDAP_MAPPER });
  return Array.isArray(list) ? list : [];
}

async function findMapper(client: KeycloakClient, p: ApiObject, name: string): Promise<ApiObject | null> {
  return (await mappersOf(client, String(p.id))).find((m) => m.name === name) ?? null;
}

async function writeProvider(ctx: Ctx, client: KeycloakClient, id: string) {
  const p = requireObject(await client.get(`/components/${enc(id)}`), "component");
  const record = toFederation(p, await mappersOf(client, id), now());
  const handle = await ctx.writeResource("federation", fedInstance(record.name), record);
  ctx.logger.info("Recorded user federation provider {name} ({providerId}, enabled: {enabled})", {
    name: record.name,
    providerId: record.providerId,
    enabled: record.enabled,
  });
  return handle;
}

/** Attribute defaults per directory kind, as the admin console fills them in. */
const VENDOR_DEFAULTS: Record<(typeof VENDORS)[number], Record<string, string>> = {
  ad: {
    usernameLDAPAttribute: "cn",
    rdnLDAPAttribute: "cn",
    uuidLDAPAttribute: "objectGUID",
    userObjectClasses: "person, organizationalPerson, user",
    krbPrincipalAttribute: "userPrincipalName",
  },
  other: {
    usernameLDAPAttribute: "uid",
    rdnLDAPAttribute: "uid",
    uuidLDAPAttribute: "entryUUID",
    userObjectClasses: "inetOrgPerson, organizationalPerson",
    krbPrincipalAttribute: "krb5PrincipalName",
  },
  rhds: {
    usernameLDAPAttribute: "uid",
    rdnLDAPAttribute: "uid",
    uuidLDAPAttribute: "nsuniqueid",
    userObjectClasses: "inetOrgPerson, organizationalPerson",
  },
  tivoli: {
    usernameLDAPAttribute: "uid",
    rdnLDAPAttribute: "uid",
    uuidLDAPAttribute: "uniqueidentifier",
    userObjectClasses: "inetOrgPerson, organizationalPerson",
  },
  edirectory: {
    usernameLDAPAttribute: "uid",
    rdnLDAPAttribute: "uid",
    uuidLDAPAttribute: "guid",
    userObjectClasses: "inetOrgPerson, organizationalPerson",
  },
};

/** The rest of what the admin console sets on a new provider. */
const CREATE_DEFAULTS: Record<string, string> = {
  enabled: "true",
  priority: "0",
  importEnabled: "true",
  syncRegistrations: "false",
  searchScope: "1",
  pagination: "true",
  connectionPooling: "true",
  useTruststoreSpi: "always",
  trustEmail: "false",
  startTls: "false",
  batchSizeForSync: "1000",
  fullSyncPeriod: "-1",
  changedSyncPeriod: "-1",
  cachePolicy: "DEFAULT",
};

/** Config keys the dedicated arguments set; config must not set them too. */
const ARG_KEYS: Record<string, keyof Settings> = {
  enabled: "enabled",
  priority: "priority",
  connectionUrl: "connectionUrl",
  bindDn: "bindDn",
  bindCredential: "bindCredential",
  usersDn: "usersDn",
  customUserSearchFilter: "userFilter",
  searchScope: "searchScope",
  usernameLDAPAttribute: "usernameAttribute",
  rdnLDAPAttribute: "rdnAttribute",
  uuidLDAPAttribute: "uuidAttribute",
  userObjectClasses: "userObjectClasses",
  editMode: "editMode",
  importEnabled: "importUsers",
  syncRegistrations: "syncRegistrations",
  trustEmail: "trustEmail",
  startTls: "startTls",
  connectionTimeout: "connectionTimeoutMs",
  pagination: "pagination",
  batchSizeForSync: "batchSize",
  fullSyncPeriod: "fullSyncPeriodSeconds",
  changedSyncPeriod: "changedSyncPeriodSeconds",
};

function checkSettings(a: Settings) {
  const config = a.config ?? {};
  const secret = Object.keys(config).filter((k) => SECRET_KEYS.has(k));
  if (secret.length) {
    throw new Error(
      "config must not hold the bind password: method arguments are stored as given. Pass it as bindCredential, from a vault",
    );
  }
  const dup = Object.keys(config).filter((k) => k in ARG_KEYS);
  if (dup.length) {
    throw new Error(
      `Set ${dup.map((k) => `${k} with the ${ARG_KEYS[k]} argument`).join(", ")}, not through config`,
    );
  }
  if (a.userFilter && !/^\(.*\)$/s.test(a.userFilter.trim())) {
    throw new Error(`userFilter must be an LDAP filter in parentheses, e.g. (objectClass=person); got ${a.userFilter}`);
  }
  if (a.bindDn === "" && a.bindCredential) {
    throw new Error('bindDn "" means an anonymous bind, which takes no bindCredential');
  }
}

/** Applies the shared settings to a config map, in place. An empty list makes Keycloak remove a key. */
function applySettings(c: Multi, a: Settings) {
  const set = (k: string, v: string | number | boolean | undefined) => {
    if (v !== undefined) c[k] = [String(v)];
  };
  for (const [k, v] of Object.entries(a.config ?? {})) c[k] = [v];
  set("enabled", a.enabled);
  set("priority", a.priority);
  set("connectionUrl", a.connectionUrl?.trim());
  if (a.bindDn !== undefined) {
    if (a.bindDn === "") {
      c.bindDn = [];
      c.bindCredential = [];
      c.authType = ["none"];
    } else {
      c.bindDn = [a.bindDn];
      c.authType = ["simple"];
    }
  }
  set("bindCredential", a.bindCredential);
  set("usersDn", a.usersDn);
  if (a.userFilter !== undefined) c.customUserSearchFilter = a.userFilter === "" ? [] : [a.userFilter.trim()];
  if (a.searchScope !== undefined) c.searchScope = [a.searchScope === "subtree" ? "2" : "1"];
  set("usernameLDAPAttribute", a.usernameAttribute);
  set("rdnLDAPAttribute", a.rdnAttribute);
  set("uuidLDAPAttribute", a.uuidAttribute);
  if (a.userObjectClasses) c.userObjectClasses = [a.userObjectClasses.join(", ")];
  set("editMode", a.editMode);
  set("importEnabled", a.importUsers);
  set("syncRegistrations", a.syncRegistrations);
  set("trustEmail", a.trustEmail);
  set("startTls", a.startTls);
  set("connectionTimeout", a.connectionTimeoutMs);
  set("pagination", a.pagination);
  set("batchSizeForSync", a.batchSize);
  const period = (n: number | undefined) => n === undefined ? undefined : n === 0 ? -1 : n;
  set("fullSyncPeriod", period(a.fullSyncPeriodSeconds));
  set("changedSyncPeriod", period(a.changedSyncPeriodSeconds));
  return c;
}

/** Why a test step failed, in words, from Keycloak's short error codes. */
const TEST_HINTS: Record<string, string> = {
  AuthenticationFailure: "the directory refused the bind DN or password",
  UnknownHost: "the host name does not resolve from the Keycloak server",
  MalformedURL: "the connection URL is malformed",
  ConnectionRefused: "nothing listens at that address",
  CommunicationError: "the directory could not be reached from the Keycloak server",
};

/** Runs Keycloak's connection and bind tests. A stored password is used when the config holds only its mask. */
async function testLdap(client: KeycloakClient, c: Multi, componentId: string | undefined, secret?: string) {
  const body = (action: string) => ({
    action,
    connectionUrl: first(c, "connectionUrl"),
    bindDn: first(c, "bindDn"),
    bindCredential: secret ?? first(c, "bindCredential"),
    authType: first(c, "authType") ?? (first(c, "bindDn") ? "simple" : "none"),
    startTls: first(c, "startTls"),
    useTruststoreSpi: first(c, "useTruststoreSpi"),
    connectionTimeout: first(c, "connectionTimeout"),
    componentId,
  });
  const step = async (action: string) => {
    try {
      await client.post("/testLDAPConnection", body(action));
      return { ok: true, error: null };
    } catch (err) {
      if (!(err instanceof KeycloakApiError) || err.status !== 400) throw err;
      const code = err.message.replace(/^.*failed \(HTTP \d+\): /s, "");
      let text = TEST_HINTS[code] ? `${code}: ${TEST_HINTS[code]}` : code;
      if (secret && secret.length >= 4) text = text.split(secret).join("[redacted]");
      return { ok: false, error: text };
    }
  };
  const connection = await step("testConnection");
  const anonymous = (first(c, "authType") ?? (first(c, "bindDn") ? "simple" : "none")) === "none";
  const authentication = anonymous
    ? null
    : connection.ok
    ? await step("testAuthentication")
    : { ok: false, error: "not tried: the connection failed" };
  return { connection, authentication, ok: connection.ok && (authentication?.ok ?? true) };
}

type TestResult = Awaited<ReturnType<typeof testLdap>>;

const testFailure = (r: TestResult) =>
  [
    !r.connection.ok && `connection: ${r.connection.error}`,
    r.authentication && !r.authentication.ok && r.connection.ok && `bind: ${r.authentication.error}`,
  ].filter(Boolean).join("; ");

/** True when the account this definition signs in with was imported from the provider. */
async function isOwnProvider(client: KeycloakClient, p: ApiObject): Promise<boolean> {
  const self = await findSelf(client);
  return !!self && self.federationLink === p.id;
}

async function refuseOwn(client: KeycloakClient, p: ApiObject, action: string, allow: boolean | undefined) {
  if (!allow && await isOwnProvider(client, p)) {
    throw new Error(
      `Refusing to ${action} ${p.name}: the account this definition signs in with comes from it, and the change could lock it out. Pass allowSelf: true to do it anyway`,
    );
  }
}

/** Users imported from a provider (each listing may also look users up in the directory). */
async function importedUsers(client: KeycloakClient, id: string, limit: number) {
  const { items, truncated } = await client.paginate<ApiObject>("/users", { briefRepresentation: true }, limit);
  return { users: items.filter((u) => u.federationLink === id && !String(u.id).startsWith("f:")), truncated };
}

function toSync(p: ApiObject, mapper: string | null, kind: string, body: unknown, ranAt: string) {
  const r = isObject(body) ? body : {};
  const n = (k: string) => (typeof r[k] === "number" ? r[k] as number : 0);
  return {
    provider: String(p.name),
    mapper,
    kind,
    ignored: r.ignored === true,
    added: n("added"),
    updated: n("updated"),
    removed: n("removed"),
    failed: n("failed"),
    status: typeof r.status === "string" ? r.status : "",
    ranAt,
  };
}

/** A sync that outlives the request timeout keeps running in Keycloak; say so. */
async function runSync<T>(ctx: Ctx, what: string, call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (err) {
    if (err instanceof KeycloakApiError && err.status === 0) {
      throw new Error(
        `${err.message}. The ${what} may still be running in Keycloak; raise timeoutMs (now ${
          ctx.globalArgs.timeoutMs ?? 30_000
        } ms) for large directories, and check lastSyncAt with get_federation`,
      );
    }
    throw err;
  }
}

/** Mapper types a provider accepts, with their settings. */
async function mapperTypes(client: KeycloakClient, id: string): Promise<ApiObject[]> {
  const list = await client.get<ApiObject[]>(`/components/${enc(id)}/sub-component-types`, { type: LDAP_MAPPER });
  return Array.isArray(list) ? list : [];
}

type Property = { name: string; type: string; defaultValue: unknown; options: string[] | null; required: boolean };

function propertiesOf(t: ApiObject): Property[] {
  return (Array.isArray(t.properties) ? t.properties : []).filter(isObject).map((p) => ({
    name: String(p.name),
    type: String(p.type),
    defaultValue: p.defaultValue,
    options: Array.isArray(p.options) ? p.options.map(String) : null,
    required: p.required === true,
  }));
}

const SYNCABLE_MAPPERS = new Set(["group-ldap-mapper", "role-ldap-mapper"]);
/** A group mapper setting that makes a sync delete Keycloak groups missing from the directory. */
const DROP_GROUPS = "drop.non.existing.groups.during.sync";

// ---------------------------------------------------------------- behavior

/** The Keycloak user federation behavior: LDAP providers of one realm, their mappers and syncs. */
export const behavior = {
  type: "@dodgy-cloud/keycloak/user-federation",
  version: "2026.12.19.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    federation: {
      description: "A user federation provider and its mappers, without the bind password",
      schema: FederationSchema,
      ...LONG,
    },
    federationList: { description: "A listing of user federation providers", schema: FederationListSchema, ...LISTING },
    ldapTest: {
      description: "The result of testing a provider's connection and bind",
      schema: LdapTestSchema,
      ...LISTING,
    },
    sync: { description: "The result of a user or mapper sync", schema: SyncSchema, ...LISTING },
    deletion: {
      description: "A note that a user federation provider was deleted",
      schema: FederationDeletionSchema,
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
    list_federation: {
      description: "List the realm's user federation providers (LDAP and Kerberos)",
      kind: "list",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const list = await client.get<ApiObject[]>("/components", { type: USER_STORAGE });
        const providers = (Array.isArray(list) ? list : []).map((p) => {
          const r = toFederation(p, [], "");
          return {
            name: r.name,
            id: r.id,
            providerId: r.providerId,
            enabled: r.enabled,
            vendor: r.vendor,
            connectionUrl: r.connectionUrl,
            editMode: r.editMode,
            lastSyncAt: r.lastSyncAt,
          };
        }).sort((a, b) => a.name.localeCompare(b.name));
        const handle = await ctx.writeResource("federationList", "federation-list", {
          count: providers.length,
          providers,
          fetchedAt: now(),
        });
        ctx.logger.info("Found {count} user federation providers", { count: providers.length });
        return { dataHandles: [handle] };
      },
    },
    get_federation: {
      description: "Read a user federation provider: settings, mappers and last sync (never its bind password)",
      kind: "read",
      arguments: ProviderArgs,
      execute: async (args: z.infer<typeof ProviderArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const p = await requireProvider(client, args.provider);
        return { dataHandles: [await writeProvider(ctx, client, String(p.id))] };
      },
    },
    create_ldap: {
      description:
        "Add an LDAP or Active Directory provider, after testing its connection and bind; an existing name is recorded unchanged",
      arguments: CreateLdapArgs,
      execute: async (args: z.infer<typeof CreateLdapArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const existing = await findProvider(client, args.provider);
        if (existing) {
          ctx.logger.info(
            "User federation provider {name} already exists; not creating it (use update_ldap to change it)",
            { name: args.provider },
          );
          if (existing.providerId !== "ldap") {
            ctx.logger.warning("Existing provider {name} is a {have} provider, not LDAP", {
              name: args.provider,
              have: existing.providerId,
            });
          }
          return { dataHandles: [await writeProvider(ctx, client, String(existing.id))] };
        }
        checkSettings(args);
        if (args.bindDn && !args.bindCredential) {
          throw new Error(`bindDn ${args.bindDn} needs a bindCredential; pass bindDn "" for an anonymous bind`);
        }
        if (!args.bindDn && args.bindCredential) {
          throw new Error("bindCredential needs the bindDn it belongs to");
        }
        const config = applySettings(
          multi({ ...CREATE_DEFAULTS, ...VENDOR_DEFAULTS[args.vendor ?? "other"], vendor: args.vendor ?? "other" }),
          { ...args, bindDn: args.bindDn ?? "" },
        );
        if (args.test ?? true) {
          const r = await testLdap(client, config, undefined, args.bindCredential);
          if (!r.ok) {
            throw new Error(
              `Not creating ${args.provider}: the LDAP test failed (${
                testFailure(r)
              }). Pass test: false to create it anyway`,
            );
          }
          ctx.logger.info("Connected and bound to {url}", { url: first(config, "connectionUrl") });
        }
        // Keycloak takes an empty list as "unset"; leave those keys out of a new provider.
        const clean = Object.fromEntries(Object.entries(config).filter(([, v]) => v.length));
        ctx.logger.info("Creating LDAP provider {name} ({vendor}, {mode})", {
          name: args.provider,
          vendor: args.vendor ?? "other",
          mode: first(config, "editMode"),
        });
        const res = await client.post("/components", {
          name: args.provider,
          providerId: "ldap",
          providerType: USER_STORAGE,
          config: clean,
        });
        const madeId = createdId(res.headers) ?? String((await requireProvider(client, args.provider)).id);
        if (first(config, "importEnabled") === "true") {
          ctx.logger.info("Run sync_users with mode full to import the directory's users now", {});
        }
        return { dataHandles: [await writeProvider(ctx, client, madeId)] };
      },
    },
    update_ldap: {
      description:
        "Change an LDAP provider's settings or bind password; only the settings named change, and new connection settings are tested first",
      arguments: UpdateLdapArgs,
      execute: async (args: z.infer<typeof UpdateLdapArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const { provider: ref, newName, removeConfig, confirm, test: doTest, allowSelf: allow, ...given } = args;
        const named = Object.entries(given).filter(([, v]) => v !== undefined).map(([k]) => k);
        if (!named.length && !removeConfig?.length && !newName) {
          throw new Error(`Nothing to update on ${ref}: pass at least one setting to change`);
        }
        checkSettings(given);
        const blocked = (removeConfig ?? []).filter((k) => REQUIRED.includes(k) || SECRET_KEYS.has(k));
        if (blocked.length) {
          throw new Error(
            `Refusing to remove ${
              blocked.join(", ")
            }: the provider cannot find users without it (Keycloak would accept the change and break sign-in). Set a new value instead${
              blocked.includes("bindCredential") ? ', or bindDn "" for an anonymous bind' : ""
            }`,
          );
        }
        const p = await requireLdap(client, ref);
        if (newName && newName !== p.name && await findProvider(client, newName)) {
          throw new Error(`Another user federation provider is already named ${newName}; Keycloak would allow both`);
        }
        const before = multi(p.config);
        const config = applySettings(structuredClone(before), given);
        for (const k of removeConfig ?? []) config[k] = [];
        const changed = (k: string) => JSON.stringify(config[k] ?? []) !== JSON.stringify(before[k] ?? []);
        const connectionChanged = CONNECTION_KEYS.some(changed);
        const anonymous = (first(config, "authType") ?? (first(config, "bindDn") ? "simple" : "none")) === "none";
        if (given.bindCredential && anonymous) {
          throw new Error(`${p.name} binds anonymously; pass bindDn with the bindCredential`);
        }
        if (!anonymous && !first(config, "bindCredential")) {
          throw new Error(`${p.name} has no bind password stored; pass bindCredential with bindDn`);
        }
        // Keycloak tests with the stored password only when the URL is unchanged, and the password belongs to the DN.
        if (!anonymous && !given.bindCredential && (changed("connectionUrl") || changed("bindDn"))) {
          throw new Error(
            `Pass bindCredential too: Keycloak does not reuse the stored bind password for a new connectionUrl or bindDn`,
          );
        }
        const identityChanged = IDENTITY_KEYS.filter(changed);
        if (identityChanged.length) {
          if (confirm !== ref) {
            const effects = [
              identityChanged.includes("uuidLDAPAttribute") &&
              "a new uuidAttribute makes Keycloak delete every imported user (with roles, groups and credentials) and import it again as a new user",
              identityChanged.includes("usernameLDAPAttribute") &&
              "a new usernameAttribute renames every user to the new attribute's value, so they sign in with a new name",
              identityChanged.some((k) => k !== "uuidLDAPAttribute" && k !== "usernameLDAPAttribute") &&
              "imported users the new usersDn, userFilter, searchScope or userObjectClasses no longer match are deleted",
            ].filter(Boolean).join("; ");
            throw new Error(
              `Changing ${identityChanged.join(", ")} of ${p.name}: ${effects}. Pass confirm: ${
                JSON.stringify(ref)
              } to go ahead`,
            );
          }
          await refuseOwn(client, p, `change ${identityChanged.join(", ")} of`, allow);
          ctx.logger.warning("Changing {keys} of {name}; imported users that no longer match are renamed or deleted", {
            keys: identityChanged.join(", "),
            name: p.name,
          });
        }
        if (given.enabled === false) await refuseOwn(client, p, "disable", allow);
        if (connectionChanged && doTest === false) {
          await refuseOwn(client, p, "change, untested, the connection of", allow);
        }
        if (connectionChanged && (doTest ?? true)) {
          // With componentId, Keycloak uses the stored password when it is sent the mask.
          const r = await testLdap(client, config, String(p.id), given.bindCredential);
          if (!r.ok) {
            throw new Error(
              `Not updating ${p.name}: the LDAP test of the new connection settings failed (${
                testFailure(r)
              }). Nothing was changed. Pass test: false to save them anyway`,
            );
          }
          ctx.logger.info("Connected and bound to {url} with the new settings", {
            url: first(config, "connectionUrl"),
          });
        }
        if (given.editMode === "WRITABLE" && first(before, "editMode") !== "WRITABLE") {
          ctx.logger.warning(
            "{name} is now WRITABLE: changes to users in Keycloak are written to the directory",
            { name: p.name },
          );
        }
        ctx.logger.info("Updating LDAP provider {name}: {fields}", {
          name: p.name,
          fields: [
            ...(newName ? ["name"] : []),
            ...named.map((k) => k === "bindCredential" ? "bind password" : k),
            ...(removeConfig?.length ? ["removeConfig"] : []),
          ].join(", "),
        });
        // Keycloak saves an update before it fails on a missing providerId or providerType, so send the whole component.
        const rep = { ...structuredClone(p), name: newName ?? p.name, config };
        try {
          await client.put(`/components/${enc(String(p.id))}`, rep);
        } catch (err) {
          if (given.bindCredential && err instanceof Error && err.message.includes(given.bindCredential)) {
            throw new Error(err.message.split(given.bindCredential).join("[redacted]"));
          }
          throw err;
        }
        return { dataHandles: [await writeProvider(ctx, client, String(p.id))] };
      },
    },
    test_ldap: {
      description: "Test that Keycloak can reach an LDAP provider's directory and bind with its stored password",
      kind: "read",
      arguments: TestLdapArgs,
      execute: async (args: z.infer<typeof TestLdapArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const p = await requireLdap(client, args.provider);
        const c = multi(p.config);
        const r = await testLdap(client, c, String(p.id));
        const handle = await ctx.writeResource("ldapTest", `ldap-test-${name1(String(p.name))}`, {
          provider: String(p.name),
          connectionUrl: first(c, "connectionUrl") ?? "",
          ...r,
          testedAt: now(),
        });
        if (r.ok) {
          ctx.logger.info("{name}: connected and bound to {url}", { name: p.name, url: first(c, "connectionUrl") });
        } else {
          const why = testFailure(r);
          ctx.logger.warning("{name}: LDAP test failed: {why}", { name: p.name, why });
          if (args.failOnError) throw new Error(`LDAP test of ${p.name} failed: ${why}`);
        }
        return { dataHandles: [handle] };
      },
    },
    sync_users: {
      description:
        "Import users from an LDAP provider's directory now: all of them, or those changed since the last sync",
      arguments: SyncUsersArgs,
      execute: async (args: z.infer<typeof SyncUsersArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const p = await requireLdap(client, args.provider);
        const c = multi(p.config);
        // Keycloak answers both of these with "ignored as it's already in progress", which misleads.
        if (!flag(c, "enabled", true)) throw new Error(`${p.name} is disabled; enable it with update_ldap to sync`);
        if (!flag(c, "importEnabled", true)) {
          throw new Error(`${p.name} does not import users (importUsers is false), so there is nothing to sync`);
        }
        const mode = args.mode ?? "changed";
        ctx.logger.info("Running a {mode} user sync of {name}", { mode, name: p.name });
        const res = await runSync(ctx, "sync", () =>
          client.post(`/user-storage/${enc(String(p.id))}/sync`, undefined, {
            action: mode === "full" ? "triggerFullSync" : "triggerChangedUsersSync",
          }));
        const record = toSync(p, null, mode, res.body, now());
        const handle = await ctx.writeResource("sync", `sync-${name1(String(p.name))}`, record);
        if (record.ignored) {
          ctx.logger.warning("Keycloak skipped the sync of {name}: {status}", { name: p.name, status: record.status });
        } else {
          ctx.logger.info("{name}: {added} added, {updated} updated, {removed} removed, {failed} failed", {
            name: p.name,
            ...record,
          });
        }
        if (record.failed) {
          ctx.logger.warning(
            "{failed} users failed to sync; the Keycloak server log says why. Common causes: a local Keycloak user holds the same username (for example one unlinked earlier), or a mapper reads an attribute the entries lack",
            { failed: record.failed },
          );
        }
        return { dataHandles: [handle] };
      },
    },
    delete_federation: {
      description:
        "Delete a user federation provider; needs confirm set to its name. Users imported from it are deleted with it unless keepUsers is set",
      arguments: DeleteArgs,
      execute: async (args: z.infer<typeof DeleteArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const p = await requireProvider(client, args.provider);
        const name = String(p.name);
        requireConfirm(args.confirm, args.provider, "user federation provider");
        await refuseOwn(client, p, "delete", args.allowSelf);
        // Listing users makes Keycloak search an enabled provider's directory and import every match,
        // which would count (and, with keepUsers, keep) users who never signed in. A disabled provider
        // is not searched, so disable it first; its imported users are still listed and unlinked.
        const path = `/components/${enc(String(p.id))}`;
        const wasEnabled = flag(multi(p.config), "enabled", true);
        if (wasEnabled) {
          ctx.logger.info("Disabling {name} before the delete, so listing users does not import more", { name });
          await client.put(path, { ...structuredClone(p), config: { ...multi(p.config), enabled: ["false"] } });
        }
        let users: ApiObject[];
        let truncated: boolean;
        try {
          // Count even with import off now: users imported earlier are still linked, and are deleted.
          ({ users, truncated } = await importedUsers(client, String(p.id), 10_000));
          const count = truncated ? `${users.length}+` : users.length;
          if (args.keepUsers) {
            ctx.logger.info("Unlinking {count} users imported from {name} into local users", { count, name });
            await client.post(`/user-storage/${enc(String(p.id))}/unlink-users`);
          } else if (users.length) {
            ctx.logger.warning("Deleting {name} also deletes the {count} users imported from it", { count, name });
          }
          ctx.logger.warning("Deleting user federation provider {name}", { name });
          await client.delete(path);
        } catch (err) {
          if (wasEnabled) {
            try {
              await client.put(path, { ...structuredClone(p), config: { ...multi(p.config), enabled: ["true"] } });
            } catch {
              ctx.logger.warning("{name} was left disabled; enable it with update_ldap", { name });
            }
          }
          throw err;
        }
        const handle = await ctx.writeResource("deletion", `deleted-${fedInstance(name)}`, {
          name,
          id: String(p.id),
          providerId: String(p.providerId),
          realm: client.realm,
          usersKept: args.keepUsers ?? false,
          importedUsers: users.length,
          importedTruncated: truncated,
          deletedAt: now(),
        });
        return { dataHandles: [handle] };
      },
    },
    set_ldap_mapper: {
      description:
        "Add a mapper to an LDAP provider (with the type's defaults filled in), or update the named settings of an existing one",
      arguments: SetMapperArgs,
      execute: async (args: z.infer<typeof SetMapperArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const p = await requireLdap(client, args.provider);
        const types = await mapperTypes(client, String(p.id));
        const type = types.find((t) => t.id === args.mapperType);
        if (!type) {
          throw new Error(
            `"${args.mapperType}" is not an LDAP mapper type; Keycloak offers ${
              types.map((t) => String(t.id)).sort().join(", ")
            }`,
          );
        }
        const props = propertiesOf(type);
        const given = args.config ?? {};
        for (const [k, v] of Object.entries(given)) {
          const prop = props.find((x) => x.name === k);
          if (prop?.options && prop.type === "List" && !prop.options.includes(v)) {
            throw new Error(`${k} must be one of ${prop.options.join(", ")}; got ${v}`);
          }
          if (prop?.type === "boolean" && v !== "true" && v !== "false") {
            throw new Error(`${k} must be "true" or "false"; got ${v}`);
          }
        }
        const unknown = Object.keys(given).filter((k) => !props.some((x) => x.name === k));
        if (unknown.length && props.length) {
          ctx.logger.warning("{type} has no setting {keys}; check the spelling (known: {known})", {
            type: args.mapperType,
            keys: unknown.join(", "),
            known: props.map((x) => x.name).join(", "),
          });
        }
        if (given[DROP_GROUPS] === "true") {
          ctx.logger.warning(
            "{mapper} will delete Keycloak groups under {under} that the directory lacks, whenever it is synced",
            { mapper: args.mapper, under: given["groups.path"] ?? "its groups.path" },
          );
        }
        const existing = await findMapper(client, p, args.mapper);
        if (!existing) {
          // Keycloak applies no defaults and refuses some of the missing ones; the admin console sends them all.
          const config: Record<string, string> = Object.fromEntries(
            props.filter((x) => x.defaultValue !== null && x.defaultValue !== undefined && x.defaultValue !== "")
              .map((x) => [x.name, String(x.defaultValue)]),
          );
          Object.assign(config, given);
          const missing = props.filter((x) => x.required && !config[x.name]).map((x) => x.name);
          if (missing.length) {
            throw new Error(`A ${args.mapperType} needs ${missing.join(", ")} in config`);
          }
          ctx.logger.info("Adding mapper {mapper} ({type}) to {name}", {
            mapper: args.mapper,
            type: args.mapperType,
            name: p.name,
          });
          await client.post("/components", {
            name: args.mapper,
            providerId: args.mapperType,
            providerType: LDAP_MAPPER,
            parentId: p.id,
            config: multi(config),
          });
          if (SYNCABLE_MAPPERS.has(args.mapperType)) {
            ctx.logger.info("Run sync_ldap_mapper to import the directory's {what} now", {
              what: args.mapperType === "group-ldap-mapper" ? "groups" : "roles",
            });
          }
        } else {
          if (existing.providerId !== args.mapperType) {
            throw new Error(
              `Mapper ${args.mapper} on ${p.name} is a ${existing.providerId}, not a ${args.mapperType}; remove it first to change its type`,
            );
          }
          const have = multi(existing.config);
          if (
            first(have, "user.model.attribute") === "username" && given["user.model.attribute"] !== undefined &&
            given["user.model.attribute"] !== "username"
          ) {
            throw new Error(
              `Refusing to point ${args.mapper} away from the username: without a username mapper nobody can sign in through ${p.name}`,
            );
          }
          const usernameAttr = first(multi(p.config), "usernameLDAPAttribute");
          if (
            first(have, "user.model.attribute") === "username" && given["ldap.attribute"] !== undefined &&
            given["ldap.attribute"] !== usernameAttr
          ) {
            throw new Error(
              `Refusing to set ${args.mapper}'s ldap.attribute to ${
                given["ldap.attribute"]
              }: it must match the provider's usernameAttribute (${usernameAttr}), or users read as having no username and listing users fails. Change usernameAttribute with update_ldap instead; Keycloak keeps this mapper in step`,
            );
          }
          if (!Object.entries(given).some(([k, v]) => first(have, k) !== v || (have[k]?.length ?? 0) !== 1)) {
            ctx.logger.info("Mapper {mapper} on {name} already has these settings", {
              mapper: args.mapper,
              name: p.name,
            });
          } else {
            ctx.logger.info("Updating mapper {mapper} on {name}: {keys}", {
              mapper: args.mapper,
              name: p.name,
              keys: Object.keys(given).join(", "),
            });
            // As with providers, send the whole component so Keycloak checks it before saving.
            await client.put(`/components/${enc(String(existing.id))}`, {
              ...existing,
              config: { ...have, ...multi(given) },
            });
          }
        }
        return { dataHandles: [await writeProvider(ctx, client, String(p.id))] };
      },
    },
    remove_ldap_mapper: {
      description: "Remove a mapper from an LDAP provider; the username mapper cannot be removed",
      arguments: MapperArgs,
      execute: async (args: z.infer<typeof MapperArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const p = await requireLdap(client, args.provider);
        const existing = await findMapper(client, p, args.mapper);
        if (!existing) {
          ctx.logger.info("{name} has no mapper {mapper}", { name: p.name, mapper: args.mapper });
        } else {
          if (
            existing.providerId === "user-attribute-ldap-mapper" &&
            first(multi(existing.config), "user.model.attribute") === "username"
          ) {
            throw new Error(
              `Refusing to remove ${args.mapper}: it maps the username, and without it nobody can sign in through ${p.name}. Change it with set_ldap_mapper instead`,
            );
          }
          ctx.logger.info("Removing mapper {mapper} from {name}", { mapper: args.mapper, name: p.name });
          await client.delete(`/components/${enc(String(existing.id))}`);
        }
        return { dataHandles: [await writeProvider(ctx, client, String(p.id))] };
      },
    },
    sync_ldap_mapper: {
      description:
        "Sync a group or role mapper: import the directory's groups or roles into Keycloak, or write Keycloak's to the directory",
      arguments: SyncMapperArgs,
      execute: async (args: z.infer<typeof SyncMapperArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const p = await requireLdap(client, args.provider);
        const m = await findMapper(client, p, args.mapper);
        if (!m) throw new Error(`${p.name} has no mapper ${args.mapper}`);
        if (!SYNCABLE_MAPPERS.has(String(m.providerId))) {
          throw new Error(`${args.mapper} is a ${m.providerId}; only group-ldap-mapper and role-ldap-mapper sync`);
        }
        if (!flag(multi(p.config), "enabled", true)) {
          throw new Error(`${p.name} is disabled; enable it with update_ldap to sync`);
        }
        const direction = args.direction ?? "fromLdap";
        const mc = multi(m.config);
        if (direction === "fromLdap" && flag(mc, DROP_GROUPS, false)) {
          const under = first(mc, "groups.path") ?? "/";
          if (args.confirm !== args.mapper) {
            throw new Error(
              `${args.mapper} drops groups missing from the directory: this sync deletes every Keycloak group under ${under}${
                under === "/" ? " (the whole realm's top level)" : ""
              } that the directory does not have, with its members and roles. Pass confirm: ${
                JSON.stringify(args.mapper)
              } to go ahead`,
            );
          }
          ctx.logger.warning("Groups under {under} that the directory lacks will be deleted", { under });
        }
        if (direction === "toLdap") {
          const mode = first(multi(m.config), "mode");
          // Keycloak reports success and writes nothing in either case.
          if (mode !== "LDAP_ONLY") {
            throw new Error(
              `${args.mapper} has mode ${mode}; only an LDAP_ONLY mapper writes to the directory (set it with set_ldap_mapper)`,
            );
          }
          if (first(multi(p.config), "editMode") !== "WRITABLE") {
            throw new Error(`${p.name} is not WRITABLE, so Keycloak does not write to its directory`);
          }
        }
        ctx.logger.info("Syncing mapper {mapper} of {name} {direction}", {
          mapper: args.mapper,
          name: p.name,
          direction: direction === "fromLdap" ? "from the directory" : "to the directory",
        });
        const res = await runSync(
          ctx,
          "mapper sync",
          () =>
            client.post(`/user-storage/${enc(String(p.id))}/mappers/${enc(String(m.id))}/sync`, undefined, {
              direction: direction === "fromLdap" ? "fedToKeycloak" : "keycloakToFed",
            }),
        );
        const record = toSync(p, args.mapper, direction, res.body, now());
        const handle = await ctx.writeResource(
          "sync",
          `mapper-sync-${seg(String(p.name))}.${seg(args.mapper)}`,
          record,
        );
        if (record.ignored) {
          ctx.logger.warning("Keycloak skipped the sync: {status}", { status: record.status });
        } else {
          ctx.logger.info("{status}", { status: record.status });
        }
        return { dataHandles: [handle] };
      },
    },
  },
};
