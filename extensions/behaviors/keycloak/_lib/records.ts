/**
 * The records the Keycloak behaviors store, and the mappers that turn
 * Keycloak's representations into them.
 *
 * @module
 */
import { z } from "npm:zod@4";

/** A JSON object from the API. */
export type ApiObject = Record<string, unknown>;

/** True for a plain JSON object. */
export function isObject(v: unknown): v is ApiObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Checks that an API answer is an object. */
export function requireObject(v: unknown, what: string): ApiObject {
  if (!isObject(v)) throw new Error(`Keycloak returned something other than a ${what} object`);
  return v;
}

const str = (v: unknown): string | null => (typeof v === "string" ? v : null);
const bool = (v: unknown): boolean => v === true;
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const msIso = (v: unknown): string | null => (typeof v === "number" && v > 0 ? new Date(v).toISOString() : null);

/** Keycloak attributes: each name maps to a list of values. */
export const AttributesSchema = z.record(z.string(), z.array(z.string()));

/** Normalises an attributes map (values may arrive as a single string). */
export function toAttributes(v: unknown): Record<string, string[]> {
  if (!isObject(v)) return {};
  return Object.fromEntries(
    Object.entries(v).map(([k, val]) => [k, Array.isArray(val) ? val.map(String) : val == null ? [] : [String(val)]]),
  );
}

/** Client role names per clientId. */
export const ClientRolesSchema = z.record(z.string(), z.array(z.string()));

// ------------------------------------------------------------------ users

/** A user account, with its direct group memberships and role mappings. */
export const UserSchema = z.object({
  id: z.string(),
  username: z.string(),
  email: z.string().nullable(),
  firstName: z.string().nullable(),
  lastName: z.string().nullable(),
  enabled: z.boolean(),
  emailVerified: z.boolean(),
  totp: z.boolean(),
  attributes: AttributesSchema,
  requiredActions: z.array(z.string()),
  federationLink: z.string().nullable().describe("User storage provider id, for LDAP/Kerberos-backed accounts"),
  serviceAccountClientId: z.string().nullable().describe("Set for a client's service-account user"),
  createdAt: z.string().nullable(),
  groups: z.array(z.string()).describe("Paths of the groups the user is a direct member of"),
  realmRoles: z.array(z.string()).describe("Realm roles mapped directly to the user"),
  clientRoles: ClientRolesSchema.describe("Client roles mapped directly to the user, by clientId"),
  sessionCount: z.number().nullable(),
  fetchedAt: z.string(),
});

/** A stored user record. */
export type UserRecord = z.infer<typeof UserSchema>;

/** Extra facts about a user gathered from other endpoints. */
export interface UserExtras {
  groups: string[];
  realmRoles: string[];
  clientRoles: Record<string, string[]>;
  sessionCount: number | null;
}

/** Maps a UserRepresentation (and its memberships) to a record. */
export function toUser(u: ApiObject, extras: UserExtras, fetchedAt: string): UserRecord {
  return {
    id: String(u.id),
    username: String(u.username),
    email: str(u.email),
    firstName: str(u.firstName),
    lastName: str(u.lastName),
    enabled: bool(u.enabled),
    emailVerified: bool(u.emailVerified),
    totp: bool(u.totp),
    attributes: toAttributes(u.attributes),
    requiredActions: strings(u.requiredActions),
    federationLink: str(u.federationLink),
    serviceAccountClientId: str(u.serviceAccountClientId),
    createdAt: msIso(u.createdTimestamp),
    groups: [...extras.groups].sort(),
    realmRoles: [...extras.realmRoles].sort(),
    clientRoles: sortRecord(extras.clientRoles),
    sessionCount: extras.sessionCount,
    fetchedAt,
  };
}

/** One line of a user listing. */
export const UserSummarySchema = z.object({
  id: z.string(),
  username: z.string(),
  email: z.string().nullable(),
  firstName: z.string().nullable(),
  lastName: z.string().nullable(),
  enabled: z.boolean(),
  emailVerified: z.boolean(),
  federated: z.boolean(),
});

/** Maps a UserRepresentation to a listing line. */
export function toUserSummary(u: ApiObject): z.infer<typeof UserSummarySchema> {
  return {
    id: String(u.id),
    username: String(u.username),
    email: str(u.email),
    firstName: str(u.firstName),
    lastName: str(u.lastName),
    enabled: bool(u.enabled),
    emailVerified: bool(u.emailVerified),
    federated: typeof u.federationLink === "string",
  };
}

/** The result of `list_users`. */
export const UserListSchema = z.object({
  filter: z.object({ search: z.string().nullable(), enabled: z.boolean().nullable() }),
  count: z.number(),
  truncated: z.boolean(),
  users: z.array(UserSummarySchema),
  fetchedAt: z.string(),
});

// ------------------------------------------------------------------ groups

/** A group, with its attributes and direct role mappings. */
export const GroupSchema = z.object({
  id: z.string(),
  name: z.string(),
  path: z.string(),
  parentId: z.string().nullable(),
  subGroupCount: z.number().nullable(),
  attributes: AttributesSchema,
  realmRoles: z.array(z.string()),
  clientRoles: ClientRolesSchema,
  fetchedAt: z.string(),
});

/** A stored group record. */
export type GroupRecord = z.infer<typeof GroupSchema>;

/** Maps a GroupRepresentation (and its role mappings) to a record. */
export function toGroup(
  g: ApiObject,
  roles: { realmRoles: string[]; clientRoles: Record<string, string[]> },
  fetchedAt: string,
): GroupRecord {
  return {
    id: String(g.id),
    name: String(g.name),
    path: String(g.path),
    parentId: str(g.parentId),
    subGroupCount: num(g.subGroupCount),
    attributes: toAttributes(g.attributes),
    realmRoles: [...roles.realmRoles].sort(),
    clientRoles: sortRecord(roles.clientRoles),
    fetchedAt,
  };
}

/** One line of a group listing. */
export const GroupSummarySchema = z.object({
  id: z.string(),
  name: z.string(),
  path: z.string(),
  depth: z.number(),
});

/** The result of `list_groups`. */
export const GroupListSchema = z.object({
  filter: z.object({ search: z.string().nullable(), under: z.string().nullable() }),
  count: z.number(),
  truncated: z.boolean(),
  groups: z.array(GroupSummarySchema),
  fetchedAt: z.string(),
});

/** The result of `list_group_members`. */
export const GroupMembersSchema = z.object({
  group: z.string(),
  groupId: z.string(),
  count: z.number(),
  truncated: z.boolean(),
  members: z.array(UserSummarySchema),
  fetchedAt: z.string(),
});

// ------------------------------------------------------------------ roles

/** A realm or client role. */
export const RoleSchema = z.object({
  id: z.string(),
  name: z.string(),
  description: z.string().nullable(),
  client: z.string().nullable().describe("clientId of the owning client; null for a realm role"),
  composite: z.boolean(),
  composites: z.object({ realm: z.array(z.string()), client: ClientRolesSchema }).nullable().describe(
    "Roles this composite role includes",
  ),
  attributes: AttributesSchema,
  fetchedAt: z.string(),
});

/** A stored role record. */
export type RoleRecord = z.infer<typeof RoleSchema>;

/** Maps a RoleRepresentation to a record. */
export function toRole(
  r: ApiObject,
  client: string | null,
  composites: RoleRecord["composites"],
  fetchedAt: string,
): RoleRecord {
  return {
    id: String(r.id),
    name: String(r.name),
    description: str(r.description),
    client,
    composite: bool(r.composite),
    composites,
    attributes: toAttributes(r.attributes),
    fetchedAt,
  };
}

/** The result of `list_roles`. */
export const RoleListSchema = z.object({
  client: z.string().nullable(),
  search: z.string().nullable(),
  count: z.number(),
  truncated: z.boolean(),
  roles: z.array(z.object({
    id: z.string(),
    name: z.string(),
    description: z.string().nullable(),
    composite: z.boolean(),
  })),
  fetchedAt: z.string(),
});

// ------------------------------------------------------------------ realms

/** A realm's main settings, plus its whole representation with secrets removed. */
export const RealmSchema = z.object({
  id: z.string(),
  realm: z.string(),
  displayName: z.string().nullable(),
  enabled: z.boolean(),
  sslRequired: z.string().nullable().describe("none, external or all"),
  login: z.object({
    registrationAllowed: z.boolean(),
    registrationEmailAsUsername: z.boolean(),
    loginWithEmailAllowed: z.boolean(),
    duplicateEmailsAllowed: z.boolean(),
    resetPasswordAllowed: z.boolean(),
    rememberMe: z.boolean(),
    verifyEmail: z.boolean(),
    editUsernameAllowed: z.boolean(),
  }),
  bruteForce: z.object({
    protected: z.boolean(),
    permanentLockout: z.boolean(),
    failureFactor: z.number().nullable(),
    waitIncrementSeconds: z.number().nullable(),
    maxFailureWaitSeconds: z.number().nullable(),
    maxDeltaTimeSeconds: z.number().nullable(),
  }),
  // A policy expression such as length(12), not a secret.
  // swamp-quality-ignore credentials-sensitive-field
  passwordPolicy: z.string().nullable(),
  otpPolicy: z.object({
    type: z.string().nullable(),
    algorithm: z.string().nullable(),
    digits: z.number().nullable(),
    period: z.number().nullable(),
  }),
  tokens: z.object({
    accessTokenLifespan: z.number().nullable(),
    ssoSessionIdleTimeout: z.number().nullable(),
    ssoSessionMaxLifespan: z.number().nullable(),
    offlineSessionIdleTimeout: z.number().nullable(),
    revokeRefreshToken: z.boolean(),
    refreshTokenMaxReuse: z.number().nullable(),
  }),
  smtp: z.object({
    configured: z.boolean(),
    host: z.string().nullable(),
    port: z.string().nullable(),
    from: z.string().nullable(),
    auth: z.boolean(),
    ssl: z.boolean(),
    starttls: z.boolean(),
  }),
  events: z.object({
    eventsEnabled: z.boolean(),
    eventsExpiration: z.number().nullable(),
    eventsListeners: z.array(z.string()),
    enabledEventTypeCount: z.number(),
    adminEventsEnabled: z.boolean(),
    adminEventsDetailsEnabled: z.boolean(),
  }),
  settings: z.record(z.string(), z.unknown()).describe(
    "The full realm representation, with passwords and secrets replaced by [redacted]",
  ),
  fetchedAt: z.string(),
});

/** A stored realm record. */
export type RealmRecord = z.infer<typeof RealmSchema>;

/** Keys whose values are secrets: names ending in password, secret, credential(s) or private key. */
const SECRET_KEY = /(password|secret|credentials?|private_?key)$/i;

/** A deep copy of `v` with values under secret-looking keys replaced. */
export function redactSecrets(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(redactSecrets);
  if (!isObject(v)) return v;
  return Object.fromEntries(
    Object.entries(v).map(([k, val]) => [
      k,
      SECRET_KEY.test(k) && val !== null && val !== "" && typeof val !== "object" ? "[redacted]" : redactSecrets(val),
    ]),
  );
}

/** Maps a RealmRepresentation and its events config to a record. */
export function toRealm(r: ApiObject, events: ApiObject | null, fetchedAt: string): RealmRecord {
  const smtp = isObject(r.smtpServer) ? r.smtpServer : {};
  const ev = events ?? r;
  const t = (k: string) => str(smtp[k]) === "true";
  return {
    id: String(r.id),
    realm: String(r.realm),
    displayName: str(r.displayName),
    enabled: bool(r.enabled),
    sslRequired: str(r.sslRequired),
    login: {
      registrationAllowed: bool(r.registrationAllowed),
      registrationEmailAsUsername: bool(r.registrationEmailAsUsername),
      loginWithEmailAllowed: bool(r.loginWithEmailAllowed),
      duplicateEmailsAllowed: bool(r.duplicateEmailsAllowed),
      resetPasswordAllowed: bool(r.resetPasswordAllowed),
      rememberMe: bool(r.rememberMe),
      verifyEmail: bool(r.verifyEmail),
      editUsernameAllowed: bool(r.editUsernameAllowed),
    },
    bruteForce: {
      protected: bool(r.bruteForceProtected),
      permanentLockout: bool(r.permanentLockout),
      failureFactor: num(r.failureFactor),
      waitIncrementSeconds: num(r.waitIncrementSeconds),
      maxFailureWaitSeconds: num(r.maxFailureWaitSeconds),
      maxDeltaTimeSeconds: num(r.maxDeltaTimeSeconds),
    },
    passwordPolicy: str(r.passwordPolicy),
    otpPolicy: {
      type: str(r.otpPolicyType),
      algorithm: str(r.otpPolicyAlgorithm),
      digits: num(r.otpPolicyDigits),
      period: num(r.otpPolicyPeriod),
    },
    tokens: {
      accessTokenLifespan: num(r.accessTokenLifespan),
      ssoSessionIdleTimeout: num(r.ssoSessionIdleTimeout),
      ssoSessionMaxLifespan: num(r.ssoSessionMaxLifespan),
      offlineSessionIdleTimeout: num(r.offlineSessionIdleTimeout),
      revokeRefreshToken: bool(r.revokeRefreshToken),
      refreshTokenMaxReuse: num(r.refreshTokenMaxReuse),
    },
    smtp: {
      configured: typeof smtp.host === "string" && smtp.host.length > 0,
      host: str(smtp.host),
      port: str(smtp.port),
      from: str(smtp.from),
      auth: t("auth"),
      ssl: t("ssl"),
      starttls: t("starttls"),
    },
    events: {
      eventsEnabled: bool(ev.eventsEnabled),
      eventsExpiration: num(ev.eventsExpiration),
      eventsListeners: strings(ev.eventsListeners),
      enabledEventTypeCount: strings(ev.enabledEventTypes).length,
      adminEventsEnabled: bool(ev.adminEventsEnabled),
      adminEventsDetailsEnabled: bool(ev.adminEventsDetailsEnabled),
    },
    settings: redactSecrets(r) as Record<string, unknown>,
    fetchedAt,
  };
}

/** The result of `list_realms`. */
export const RealmListSchema = z.object({
  count: z.number(),
  realms: z.array(
    z.object({ id: z.string(), realm: z.string(), displayName: z.string().nullable(), enabled: z.boolean() }),
  ),
  fetchedAt: z.string(),
});

/** What a realm patch changed (or would change), secrets redacted. */
export const RealmChangeSchema = z.object({
  realm: z.string(),
  dryRun: z.boolean(),
  changed: z.boolean(),
  changes: z.array(z.object({ path: z.string(), before: z.unknown(), after: z.unknown() })),
  notKept: z.array(z.string()).describe("Settings Keycloak did not keep as sent (secrets are not checked)"),
  fetchedAt: z.string(),
});

/** Server and realm health. */
export const HealthSchema = z.object({
  healthy: z.boolean(),
  url: z.string(),
  realm: z.string(),
  discovery: z.object({ ok: z.boolean(), issuer: z.string().nullable(), error: z.string().nullable() }),
  token: z.object({ ok: z.boolean(), grant: z.string(), error: z.string().nullable() }),
  admin: z.object({ ok: z.boolean(), error: z.string().nullable() }),
  ready: z.object({ checked: z.boolean(), status: z.string().nullable(), error: z.string().nullable() }).describe(
    "The management interface's /health/ready, when managementUrl is given",
  ),
  version: z.string().nullable().describe("Server version from /admin/serverinfo (needs a master-realm admin)"),
  responseTimeMs: z.number().nullable(),
  checkedAt: z.string(),
});

/** One login (user) event. */
export const UserEventSchema = z.object({
  time: z.string().nullable(),
  type: z.string().nullable(),
  clientId: z.string().nullable(),
  userId: z.string().nullable(),
  ipAddress: z.string().nullable(),
  error: z.string().nullable(),
  details: z.record(z.string(), z.string()),
});

/** One admin event. */
export const AdminEventSchema = z.object({
  time: z.string().nullable(),
  operationType: z.string().nullable(),
  resourceType: z.string().nullable(),
  resourcePath: z.string().nullable(),
  authUserId: z.string().nullable(),
  authClientId: z.string().nullable(),
  authRealmId: z.string().nullable(),
  ipAddress: z.string().nullable(),
  error: z.string().nullable(),
});

/** Maps an EventRepresentation. */
export function toUserEvent(e: ApiObject): z.infer<typeof UserEventSchema> {
  const details = isObject(e.details)
    ? Object.fromEntries(Object.entries(e.details).map(([k, v]) => [k, String(v)]))
    : {};
  return {
    time: msIso(e.time),
    type: str(e.type),
    clientId: str(e.clientId),
    userId: str(e.userId),
    ipAddress: str(e.ipAddress),
    error: str(e.error),
    details,
  };
}

/** Maps an AdminEventRepresentation (without the representation it carried). */
export function toAdminEvent(e: ApiObject): z.infer<typeof AdminEventSchema> {
  const auth = isObject(e.authDetails) ? e.authDetails : {};
  return {
    time: msIso(e.time),
    operationType: str(e.operationType),
    resourceType: str(e.resourceType),
    resourcePath: str(e.resourcePath),
    authUserId: str(auth.userId),
    authClientId: str(auth.clientId),
    authRealmId: str(auth.realmId),
    ipAddress: str(auth.ipAddress),
    error: str(e.error),
  };
}

/** The result of `list_events`. */
export const EventListSchema = z.object({
  realm: z.string(),
  kind: z.enum(["user", "admin"]),
  filter: z.record(z.string(), z.unknown()),
  count: z.number(),
  truncated: z.boolean(),
  userEvents: z.array(UserEventSchema),
  adminEvents: z.array(AdminEventSchema),
  fetchedAt: z.string(),
});

function sortRecord(r: Record<string, string[]>): Record<string, string[]> {
  return Object.fromEntries(Object.keys(r).sort().map((k) => [k, [...r[k]].sort()]));
}
