/**
 * Manage the people side of one Keycloak realm through the Admin REST API:
 * users, groups and group membership, realm and client roles, role
 * mappings, passwords, required-action emails and sessions.
 *
 * One definition targets one realm. Every method records what it read or
 * changed, so workflows can read results through CEL. Creating something
 * that exists, adding a member twice, or granting a role already held is a
 * no-op that still records the current state. Deletes need a `confirm`
 * argument that repeats the name of what is deleted.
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
  DeletionSchema,
  GlobalArgsSchema,
  LISTING,
  LONG,
  name1,
  now,
  requireConfirm,
  seg,
} from "./_lib/common.ts";
import {
  type ApiObject,
  GroupListSchema,
  GroupMembersSchema,
  GroupSchema,
  requireObject,
  RoleListSchema,
  type RoleRecord,
  RoleSchema,
  toAttributes,
  toGroup,
  toRole,
  toUser,
  toUserSummary,
  UserListSchema,
  UserSchema,
} from "./_lib/records.ts";
import {
  ClientCache,
  findGroupByPath,
  findRole,
  findSelf,
  findUserByUsername,
  groupPath,
  resolveGroup,
  resolveUser,
  roleMappings,
  userExtras,
  userGroupPaths,
} from "./_lib/resolve.ts";

// ---------------------------------------------------------------- arguments

const userRef = z.string().min(1).describe("User id, username, or email address (when only one user has it)");
const groupRef = z.string().min(1).describe(
  "Group path such as /engineering/platform (a bare name is a top-level group), or id",
);
const limit = z.number().int().positive().max(100_000).default(1000).describe(
  "Most items to read; the record's truncated flag says when more were left",
);
const attributes = z.record(z.string(), z.array(z.string())).describe(
  'Attributes to set, each a list of values, e.g. {"department": ["platform"]}. Other attributes are kept',
);
const removeAttributes = z.array(z.string().min(1)).describe("Attribute names to remove");
const allowSelf = z.boolean().default(false).describe(
  "Allow the change on the account these credentials sign in as, which can lock this definition out",
);
const confirm = (what: string) =>
  z.string().optional().describe(`Repeat the ${what} to confirm; deletion cannot be undone`);
const roleNames = z.array(z.string().min(1));
const clientRoles = z.record(z.string(), roleNames).describe(
  'Client roles by clientId, e.g. {"realm-management": ["view-users"], "my-app": ["editor"]}',
);

const ListUsersArgs = z.object({
  search: z.string().optional().describe(
    'Text matched anywhere in username, email, first or last name. Use * yourself for other wildcards, or "quotes" for an exact match',
  ),
  enabled: z.boolean().optional().describe("Only enabled (true) or disabled (false) accounts"),
  limit,
});

const UserArgs = z.object({ user: userRef });

const CreateUserArgs = z.object({
  user: z.string().min(1).describe("Username of the account to create (Keycloak stores it in lower case)"),
  email: z.string().email().optional(),
  firstName: z.string().optional(),
  lastName: z.string().optional(),
  enabled: z.boolean().default(true),
  emailVerified: z.boolean().default(false),
  attributes: attributes.optional(),
  requiredActions: z.array(z.string().min(1)).optional().describe(
    'Actions the user must take at next login, e.g. ["UPDATE_PASSWORD", "VERIFY_EMAIL", "CONFIGURE_TOTP"]',
  ),
  groups: z.array(groupRef).optional().describe("Groups to add the new user to; each must exist"),
  initialPassword: z.string().min(1).optional().meta({ sensitive: true }).describe(
    "Initial password. Supply it as ${{ vault.get(<vault>, <key>) }}; never the literal value",
  ),
  temporaryPassword: z.boolean().default(true).describe("Make the user change the initial password at first login"),
});

const UpdateUserArgs = z.object({
  user: userRef,
  newUsername: z.string().min(1).optional().describe("New username (the realm must allow editing usernames)"),
  email: z.string().optional().describe("New email address; an empty string removes it"),
  firstName: z.string().optional(),
  lastName: z.string().optional(),
  emailVerified: z.boolean().optional(),
  attributes: attributes.optional(),
  removeAttributes: removeAttributes.optional(),
  requiredActions: z.array(z.string()).optional().describe("Replaces the user's required actions; [] clears them"),
  allowSelf,
});

const SetEnabledArgs = z.object({ user: userRef, allowSelf });

const SetPasswordArgs = z.object({
  user: userRef,
  newPassword: z.string().min(1).meta({ sensitive: true }).describe(
    "New password. Supply it as ${{ vault.get(<vault>, <key>) }}; never the literal value",
  ),
  temporary: z.boolean().default(true).describe("Make the user change it at next login"),
  allowSelf,
});

const SendActionsEmailArgs = z.object({
  user: userRef,
  actions: z.array(z.string().min(1)).min(1).describe(
    'Required actions the email links to, e.g. ["UPDATE_PASSWORD"] or ["VERIFY_EMAIL"]',
  ),
  lifespanSeconds: z.number().int().positive().optional().describe(
    "How long the link works; the realm default otherwise",
  ),
  client: z.string().optional().describe("clientId of the application to send the user to afterwards"),
  redirectUri: z.string().url().optional().describe("Where to send the user afterwards; needs client"),
});

const LogoutUserArgs = z.object({ user: userRef, allowSelf });
const DeleteUserArgs = z.object({ user: userRef, confirm: confirm("username"), allowSelf });

const ListGroupsArgs = z.object({
  search: z.string().optional().describe("Only groups whose name contains this"),
  under: groupRef.optional().describe("Only this group's subgroups (all levels)"),
  limit,
});

const GroupArgs = z.object({ group: groupRef });

const CreateGroupArgs = z.object({
  path: z.string().min(2).regex(/^(\/[^/]+)+$/, "a path like /engineering or /engineering/platform").describe(
    "Path of the group to create, e.g. /engineering/platform",
  ),
  attributes: attributes.optional(),
  createParents: z.boolean().default(false).describe("Also create missing parent groups"),
});

const UpdateGroupArgs = z.object({
  group: groupRef,
  name: z.string().min(1).optional().describe("New name (moves the path)"),
  attributes: attributes.optional(),
  removeAttributes: removeAttributes.optional(),
});

const DeleteGroupArgs = z.object({ group: groupRef, confirm: confirm("group path"), allowSelf });
const GroupMembersArgs = z.object({ group: groupRef, limit });
const MembershipArgs = z.object({ user: userRef, group: groupRef });
const RemoveMembershipArgs = MembershipArgs.extend({ allowSelf });

const ListRolesArgs = z.object({
  client: z.string().optional().describe("clientId whose roles to list; realm roles when left out"),
  search: z.string().optional(),
  limit,
});

const RoleArgs = z.object({
  name: z.string().min(1),
  client: z.string().optional().describe("clientId of the owning client; a realm role when left out"),
});

const CreateRoleArgs = RoleArgs.extend({
  description: z.string().optional(),
  attributes: attributes.optional(),
  composites: z.object({
    realmRoles: roleNames.default([]),
    clientRoles: clientRoles.default({}),
  }).optional().describe("Roles this role includes, making it composite"),
});

const DeleteRoleArgs = RoleArgs.extend({ confirm: confirm("role name"), allowSelf });

const RoleMappingArgs = z.object({
  user: userRef.optional().describe("User to grant to or revoke from; give user or group"),
  group: groupRef.optional().describe("Group to grant to or revoke from; give user or group"),
  realmRoles: roleNames.default([]).describe('Realm roles, e.g. ["offline_access", "app-admin"]'),
  clientRoles: clientRoles.default({}),
  allowSelf,
});

// ---------------------------------------------------------------- helpers

const userInstance = (username: unknown) => `user-${name1(String(username))}`;
const groupInstance = (path: string) => `group-${groupPath(path).split("/").filter(Boolean).map(seg).join(".")}`;
const roleInstance = (name: string, client: string | null) =>
  client ? `role-client.${seg(client)}.${seg(name)}` : `role-realm.${seg(name)}`;

async function writeUser(ctx: Ctx, client: KeycloakClient, u: ApiObject) {
  const record = toUser(u, await userExtras(client, u), now());
  const handle = await ctx.writeResource("user", userInstance(record.username), record);
  ctx.logger.info("Recorded user {username} (enabled: {enabled})", {
    username: record.username,
    enabled: record.enabled,
  });
  return handle;
}

async function rereadUser(client: KeycloakClient, id: unknown): Promise<ApiObject> {
  return requireObject(await client.get(`/users/${enc(String(id))}`), "user");
}

async function writeGroup(ctx: Ctx, client: KeycloakClient, g: ApiObject) {
  const record = toGroup(g, await roleMappings(client, `/groups/${enc(String(g.id))}`), now());
  const handle = await ctx.writeResource("group", groupInstance(record.path), record);
  ctx.logger.info("Recorded group {path}", { path: record.path });
  return handle;
}

async function writeRole(ctx: Ctx, client: KeycloakClient, r: ApiObject, clientId: string | null) {
  let composites: RoleRecord["composites"] = null;
  if (r.composite === true) {
    const list = await client.get<ApiObject[]>(`/roles-by-id/${enc(String(r.id))}/composites`);
    const realm: string[] = [];
    const byClient: Record<string, string[]> = {};
    const clientIds = new Map<string, string>();
    for (const c of Array.isArray(list) ? list : []) {
      if (c.clientRole === true) {
        const container = String(c.containerId);
        if (!clientIds.has(container)) {
          const cl = requireObject(await client.get(`/clients/${enc(container)}`), "client");
          clientIds.set(container, String(cl.clientId));
        }
        (byClient[clientIds.get(container)!] ??= []).push(String(c.name));
      } else {
        realm.push(String(c.name));
      }
    }
    composites = { realm: realm.sort(), client: byClient };
  }
  const record = toRole(r, clientId, composites, now());
  const handle = await ctx.writeResource("role", roleInstance(record.name, clientId), record);
  ctx.logger.info("Recorded {kind} role {name}", {
    kind: clientId ? `${clientId} client` : "realm",
    name: record.name,
  });
  return handle;
}

/** Records a deletion under `deleted-<the deleted record's name>`, so names never collide across kinds. */
async function writeDeletion(
  ctx: Ctx,
  kind: "user" | "group" | "role",
  id: string,
  name: string,
  instance: string,
  realm: string,
) {
  return await ctx.writeResource("deletion", `deleted-${instance}`, { kind, id, name, realm, deletedAt: now() });
}

const selfHint = "Pass allowSelf: true to do it anyway";

/** Throws unless `allowSelf`, when `user` is the account the credentials sign in as. */
async function guardSelf(client: KeycloakClient, user: ApiObject, action: string, allow: boolean | undefined) {
  if (allow) return;
  const self = await findSelf(client);
  if (self && self.id === user.id) {
    throw new Error(
      `Refusing to ${action} ${user.username}: it is the account this definition signs in as, and the change could lock it out. ${selfHint}`,
    );
  }
}

/** Throws unless `allowSelf`, when the signed-in account is in `group` or one of its subgroups (and so gets its roles). */
async function guardSelfGroup(client: KeycloakClient, group: ApiObject, action: string, allow: boolean | undefined) {
  if (allow) return;
  const self = await findSelf(client);
  if (!self) return;
  const path = String(group.path);
  const paths = await userGroupPaths(client, String(self.id));
  if (paths.some((p) => p === path || p.startsWith(`${path}/`))) {
    throw new Error(
      `Refusing to ${action} ${path}: the account this definition signs in as (${self.username}) gets roles through it, and the change could lock it out. ${selfHint}`,
    );
  }
}

/** Throws unless `allowSelf`, when the signed-in account holds `role`, directly or through groups and composites. */
async function guardSelfRole(
  client: KeycloakClient,
  role: ApiObject,
  clientInternalId: string | null,
  allow: boolean | undefined,
) {
  if (allow) return;
  const self = await findSelf(client);
  if (!self) return;
  const base = `/users/${enc(String(self.id))}/role-mappings`;
  const effective = await client.get<ApiObject[]>(
    clientInternalId ? `${base}/clients/${enc(clientInternalId)}/composite` : `${base}/realm/composite`,
  );
  if ((Array.isArray(effective) ? effective : []).some((r) => r.id === role.id)) {
    throw new Error(
      `Refusing to delete role ${role.name}: the account this definition signs in as (${self.username}) holds it, and losing it could lock the definition out. ${selfHint}`,
    );
  }
}

/** A user representation ready to PUT back: Keycloak replaces the whole user, so start from what it has. */
function userBody(u: ApiObject): ApiObject {
  const { access: _a, userProfileMetadata: _p, ...rest } = u;
  return rest;
}

function mergeAttributes(
  current: unknown,
  set: Record<string, string[]> | undefined,
  remove: string[] | undefined,
): Record<string, string[]> {
  const out = toAttributes(current);
  for (const [k, v] of Object.entries(set ?? {})) out[k] = v;
  for (const k of remove ?? []) delete out[k];
  return out;
}

/**
 * Fails before writing when attributes would be dropped: since Keycloak 24
 * the user profile discards attributes it does not declare unless
 * unmanaged attributes are enabled for admins.
 */
async function checkAttributesKept(client: KeycloakClient, names: string[]): Promise<void> {
  if (names.length === 0) return;
  let profile: ApiObject;
  try {
    profile = requireObject(await client.get("/users/profile"), "user profile");
  } catch (err) {
    // Before Keycloak 24 there is no user profile, and every attribute is kept. Any other failure
    // leaves the question open, so it stops the change rather than risk a silent drop.
    if (isApiStatus(err, 404)) return;
    throw err;
  }
  const policy = typeof profile.unmanagedAttributePolicy === "string" ? profile.unmanagedAttributePolicy : null;
  if (policy === "ENABLED" || policy === "ADMIN_EDIT") return;
  const declared = new Set(
    (Array.isArray(profile.attributes) ? profile.attributes : []).map((a) => String((a as ApiObject).name)),
  );
  const missing = names.filter((n) => !declared.has(n));
  if (missing.length) {
    throw new Error(
      `Keycloak would silently drop attribute(s) ${
        missing.join(", ")
      }: realm ${client.realm}'s user profile does not declare them and unmanaged attributes are ${
        policy ?? "disabled"
      }. Declare them in Realm settings > User profile, or set "Unmanaged attributes" to "Admin can edit"`,
    );
  }
}

/** Throws unless exactly one of user and group is given. */
function oneTarget(args: { user?: string; group?: string }): void {
  if (!!args.user === !!args.group) throw new Error("Give either user or group, not both or neither");
}

/** Looks up every role named in `args`; throws listing all that do not exist. */
async function resolveRoles(
  client: KeycloakClient,
  clients: ClientCache,
  realmRoles: string[],
  clientRolesArg: Record<string, string[]>,
): Promise<{ realm: ApiObject[]; byClient: Array<{ id: string; clientId: string; roles: ApiObject[] }> }> {
  const missing: string[] = [];
  const realm: ApiObject[] = [];
  for (const name of new Set(realmRoles)) {
    const r = await findRole(client, name);
    if (r) realm.push(r);
    else missing.push(`realm role ${name}`);
  }
  const byClient: Array<{ id: string; clientId: string; roles: ApiObject[] }> = [];
  for (const [clientId, names] of Object.entries(clientRolesArg)) {
    const cl = await clients.get(clientId);
    const roles: ApiObject[] = [];
    for (const name of new Set(names)) {
      const r = await findRole(client, name, cl.id);
      if (r) roles.push(r);
      else missing.push(`${clientId} client role ${name}`);
    }
    if (roles.length) byClient.push({ ...cl, roles });
  }
  if (missing.length) throw new Error(`Not found in realm ${client.realm}: ${missing.join(", ")}`);
  return { realm, byClient };
}

const roleRef = (r: ApiObject) => ({ id: r.id, name: r.name });

/** Walks the group tree breadth first from `roots`, reading children where Keycloak did not inline them. */
async function walkGroups(
  client: KeycloakClient,
  roots: ApiObject[],
  limitN: number,
  include: (g: ApiObject) => boolean,
): Promise<{ groups: Array<{ id: string; name: string; path: string; depth: number }>; truncated: boolean }> {
  const out: Array<{ id: string; name: string; path: string; depth: number }> = [];
  const queue = [...roots];
  while (queue.length) {
    const g = queue.shift()!;
    const path = String(g.path);
    if (include(g)) {
      if (out.length === limitN) return { groups: out, truncated: true };
      out.push({ id: String(g.id), name: String(g.name), path, depth: path.split("/").length - 1 });
    }
    const inline = Array.isArray(g.subGroups) ? g.subGroups as ApiObject[] : [];
    const count = typeof g.subGroupCount === "number" ? g.subGroupCount : null;
    if (inline.length && (count === null || inline.length >= count)) {
      queue.push(...inline);
    } else if (count !== null && count > 0) {
      const { items } = await client.paginate<ApiObject>(`/groups/${enc(String(g.id))}/children`, {
        briefRepresentation: true,
      }, 1_000_000);
      queue.push(...items);
    }
  }
  return { groups: out, truncated: false };
}

// ---------------------------------------------------------------- behavior

/** The Keycloak identity behavior: users, groups and roles of one realm. */
export const behavior = {
  type: "@dodgy-cloud/keycloak/identity",
  version: "2026.12.18.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    user: { description: "A user, with direct groups and role mappings", schema: UserSchema, ...LONG },
    userList: { description: "A listing of users", schema: UserListSchema, ...LISTING },
    group: { description: "A group, with attributes and role mappings", schema: GroupSchema, ...LONG },
    groupList: { description: "A listing of groups", schema: GroupListSchema, ...LISTING },
    groupMembers: { description: "A group's direct members", schema: GroupMembersSchema, ...LISTING },
    role: { description: "A realm or client role", schema: RoleSchema, ...LONG },
    roleList: { description: "A listing of realm or client roles", schema: RoleListSchema, ...LISTING },
    deletion: {
      description: "A note that a user, group or role was deleted",
      schema: DeletionSchema,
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
    // ------------------------------------------------------------ users
    list_users: {
      description: "List users, optionally matching a search string or only enabled or disabled ones",
      kind: "list",
      arguments: ListUsersArgs,
      execute: async (args: z.infer<typeof ListUsersArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        ctx.logger.info("Listing users in {realm}", { realm: client.realm });
        // Keycloak matches a bare search term as a prefix; wrap it so it matches anywhere.
        const search = args.search && !/[*"]/.test(args.search) ? `*${args.search}*` : args.search;
        const { items, truncated } = await client.paginate<ApiObject>("/users", {
          search,
          enabled: args.enabled,
          briefRepresentation: true,
        }, args.limit ?? 1000);
        if (truncated) ctx.logger.warning("Stopped at {limit} users; raise limit to read more", { limit: args.limit });
        const users = items.map(toUserSummary);
        const handle = await ctx.writeResource("userList", "users-list", {
          filter: { search: args.search ?? null, enabled: args.enabled ?? null },
          count: users.length,
          truncated,
          users,
          fetchedAt: now(),
        });
        ctx.logger.info("Found {count} users", { count: users.length });
        return { dataHandles: [handle] };
      },
    },
    get_user: {
      description: "Read a user with their direct groups, role mappings and session count",
      kind: "read",
      arguments: UserArgs,
      execute: async (args: z.infer<typeof UserArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        return { dataHandles: [await writeUser(ctx, client, await resolveUser(client, args.user))] };
      },
    },
    create_user: {
      description:
        "Create a user, optionally with an initial password and groups; for an existing user, only missing groups are added",
      arguments: CreateUserArgs,
      execute: async (args: z.infer<typeof CreateUserArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const groups = [];
        for (const g of args.groups ?? []) groups.push(await resolveGroup(client, g));
        // With "email as username", Keycloak stores the email in place of the username given.
        const existing = await findUserByUsername(client, args.user) ??
          (args.email ? await findUserByUsername(client, args.email.toLowerCase()) : null);
        if (existing) {
          ctx.logger.info("User {username} already exists; not creating it", { username: args.user });
          if (args.email && String(existing.email ?? "").toLowerCase() !== args.email.toLowerCase()) {
            ctx.logger.warning("Existing user {username} has a different email address than requested", {
              username: args.user,
            });
          }
          if (existing.enabled !== true) {
            ctx.logger.warning("Existing user {username} is disabled; run enable_user to enable it", {
              username: args.user,
            });
          }
          // Finish what an earlier, interrupted run started: add the groups it did not get to.
          const have = new Set(await userGroupPaths(client, String(existing.id)));
          for (const g of groups.filter((g) => !have.has(String(g.path)))) {
            ctx.logger.info("Adding {username} to {group}", { username: existing.username, group: g.path });
            await client.put(`/users/${enc(String(existing.id))}/groups/${enc(String(g.id))}`);
          }
          return { dataHandles: [await writeUser(ctx, client, existing)] };
        }
        await checkAttributesKept(client, Object.keys(args.attributes ?? {}));
        ctx.logger.info("Creating user {username}", { username: args.user });
        const res = await client.post(
          "/users",
          defined({
            username: args.user,
            email: args.email,
            firstName: args.firstName,
            lastName: args.lastName,
            enabled: args.enabled ?? true,
            emailVerified: args.emailVerified ?? false,
            attributes: args.attributes,
            requiredActions: args.requiredActions,
            credentials: args.initialPassword
              ? [{ type: "password", value: args.initialPassword, temporary: args.temporaryPassword ?? true }]
              : undefined,
          }),
        );
        const id = createdId(res.headers) ?? (await findUserByUsername(client, args.user))?.id;
        if (!id) throw new Error(`Keycloak created user ${args.user} but did not say where`);
        for (const g of groups) {
          ctx.logger.info("Adding {username} to {group}", { username: args.user, group: g.path });
          await client.put(`/users/${enc(String(id))}/groups/${enc(String(g.id))}`);
        }
        return { dataHandles: [await writeUser(ctx, client, await rereadUser(client, id))] };
      },
    },
    update_user: {
      description: "Change a user's username, email, names, email-verified flag, attributes or required actions",
      arguments: UpdateUserArgs,
      execute: async (args: z.infer<typeof UpdateUserArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const fields = defined({
          username: args.newUsername,
          email: args.email,
          firstName: args.firstName,
          lastName: args.lastName,
          emailVerified: args.emailVerified,
          requiredActions: args.requiredActions,
        });
        if (!Object.keys(fields).length && !args.attributes && !args.removeAttributes?.length) {
          throw new Error(`Nothing to update on user ${args.user}: pass at least one field to change`);
        }
        const user = await resolveUser(client, args.user);
        if (args.newUsername !== undefined || args.email !== undefined || args.requiredActions?.length) {
          // A new username or email can break the configured login; a required action blocks token requests.
          await guardSelf(client, user, "change the login or required actions of", args.allowSelf);
        }
        await checkAttributesKept(client, Object.keys(args.attributes ?? {}));
        const body = {
          ...userBody(user),
          ...fields,
          attributes: mergeAttributes(user.attributes, args.attributes, args.removeAttributes),
        };
        ctx.logger.info("Updating user {username}: {fields}", {
          username: user.username,
          fields: [...Object.keys(fields), ...(args.attributes || args.removeAttributes ? ["attributes"] : [])].join(
            ", ",
          ),
        });
        try {
          await client.put(`/users/${enc(String(user.id))}`, body);
        } catch (err) {
          if (args.newUsername && err instanceof KeycloakApiError && /read-only/.test(err.message)) {
            throw new Error(
              `${err.message} — realm ${client.realm} does not allow editing usernames; turn on editUsernameAllowed with the realm type's patch_realm first`,
            );
          }
          throw err;
        }
        return { dataHandles: [await writeUser(ctx, client, await rereadUser(client, user.id))] };
      },
    },
    enable_user: {
      description: "Enable a user account",
      arguments: UserArgs,
      execute: async (args: z.infer<typeof UserArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const user = await resolveUser(client, args.user);
        if (user.enabled === true) {
          ctx.logger.info("User {username} is already enabled", { username: user.username });
        } else {
          ctx.logger.info("Enabling user {username}", { username: user.username });
          await client.put(`/users/${enc(String(user.id))}`, { ...userBody(user), enabled: true });
        }
        return { dataHandles: [await writeUser(ctx, client, await rereadUser(client, user.id))] };
      },
    },
    disable_user: {
      description: "Disable a user account so it cannot sign in, and end its sessions (reversible with enable_user)",
      arguments: SetEnabledArgs,
      execute: async (args: z.infer<typeof SetEnabledArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const user = await resolveUser(client, args.user);
        if (user.enabled !== true) {
          ctx.logger.info("User {username} is already disabled", { username: user.username });
        } else {
          await guardSelf(client, user, "disable", args.allowSelf);
          ctx.logger.info("Disabling user {username}", { username: user.username });
          await client.put(`/users/${enc(String(user.id))}`, { ...userBody(user), enabled: false });
          await client.post(`/users/${enc(String(user.id))}/logout`);
        }
        return { dataHandles: [await writeUser(ctx, client, await rereadUser(client, user.id))] };
      },
    },
    set_password: {
      description: "Set a user's password, by default as a temporary one they must change at next login",
      arguments: SetPasswordArgs,
      execute: async (args: z.infer<typeof SetPasswordArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const user = await resolveUser(client, args.user);
        await guardSelf(client, user, "change the password of", args.allowSelf);
        ctx.logger.info("Setting {kind} password for {username}", {
          kind: args.temporary ?? true ? "a temporary" : "a",
          username: user.username,
        });
        await client.put(`/users/${enc(String(user.id))}/reset-password`, {
          type: "password",
          value: args.newPassword,
          temporary: args.temporary ?? true,
        });
        return { dataHandles: [await writeUser(ctx, client, await rereadUser(client, user.id))] };
      },
    },
    send_actions_email: {
      description:
        "Email a user a link to carry out required actions, such as setting a password or verifying their email",
      arguments: SendActionsEmailArgs,
      execute: async (args: z.infer<typeof SendActionsEmailArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        if (args.redirectUri && !args.client) throw new Error("send_actions_email: redirectUri needs client");
        const user = await resolveUser(client, args.user);
        if (typeof user.email !== "string" || !user.email) {
          throw new Error(`User ${user.username} has no email address to send to`);
        }
        ctx.logger.info("Emailing {username} a link for {actions}", {
          username: user.username,
          actions: args.actions.join(", "),
        });
        await client.request("PUT", client.realmPath(`/users/${enc(String(user.id))}/execute-actions-email`), {
          body: args.actions,
          query: { lifespan: args.lifespanSeconds, client_id: args.client, redirect_uri: args.redirectUri },
        });
        return { dataHandles: [await writeUser(ctx, client, user)] };
      },
    },
    logout_user: {
      description: "End all of a user's sessions",
      arguments: LogoutUserArgs,
      execute: async (args: z.infer<typeof LogoutUserArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const user = await resolveUser(client, args.user);
        await guardSelf(client, user, "log out", args.allowSelf);
        ctx.logger.info("Ending sessions of {username}", { username: user.username });
        await client.post(`/users/${enc(String(user.id))}/logout`);
        return { dataHandles: [await writeUser(ctx, client, user)] };
      },
    },
    delete_user: {
      description: "Delete a user permanently (prefer disable_user); needs confirm set to the username",
      arguments: DeleteUserArgs,
      execute: async (args: z.infer<typeof DeleteUserArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const user = await resolveUser(client, args.user);
        requireConfirm(args.confirm, String(user.username), "user");
        await guardSelf(client, user, "delete", args.allowSelf);
        ctx.logger.warning("Deleting user {username} ({id})", { username: user.username, id: user.id });
        await client.delete(`/users/${enc(String(user.id))}`);
        return {
          dataHandles: [
            await writeDeletion(
              ctx,
              "user",
              String(user.id),
              String(user.username),
              userInstance(user.username),
              client.realm,
            ),
          ],
        };
      },
    },

    // ------------------------------------------------------------ groups
    list_groups: {
      description: "List groups at every level with their paths, optionally matching a name or under one group",
      kind: "list",
      arguments: ListGroupsArgs,
      execute: async (args: z.infer<typeof ListGroupsArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const lim = args.limit ?? 1000;
        let roots: ApiObject[];
        let under: string | null = null;
        if (args.under) {
          const parent = await resolveGroup(client, args.under);
          under = String(parent.path);
          roots = [{ ...parent, subGroups: [] }];
        } else {
          // Keycloak's own search pages over matches but folds them under their top-level
          // groups, which breaks paging; walk the whole tree and match names here instead.
          roots = (await client.paginate<ApiObject>("/groups", { briefRepresentation: true }, 1_000_000)).items;
        }
        const needle = args.search?.toLowerCase();
        const { groups, truncated } = await walkGroups(
          client,
          roots,
          lim,
          (g) => String(g.path) !== under && (!needle || String(g.name).toLowerCase().includes(needle)),
        );
        if (truncated) ctx.logger.warning("Stopped at {limit} groups; raise limit to read more", { limit: lim });
        const handle = await ctx.writeResource("groupList", "groups-list", {
          filter: { search: args.search ?? null, under },
          count: groups.length,
          truncated,
          groups,
          fetchedAt: now(),
        });
        ctx.logger.info("Found {count} groups", { count: groups.length });
        return { dataHandles: [handle] };
      },
    },
    get_group: {
      description: "Read a group with its attributes and role mappings",
      kind: "read",
      arguments: GroupArgs,
      execute: async (args: z.infer<typeof GroupArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        return { dataHandles: [await writeGroup(ctx, client, await resolveGroup(client, args.group))] };
      },
    },
    create_group: {
      description: "Create a group at a path, optionally with its parents; an existing group is recorded unchanged",
      arguments: CreateGroupArgs,
      execute: async (args: z.infer<typeof CreateGroupArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const ensure = async (path: string, attrs: Record<string, string[]> | undefined): Promise<ApiObject> => {
          const found = await findGroupByPath(client, path);
          if (found) return found;
          const parts = path.split("/").filter(Boolean);
          const name = parts.pop()!;
          let createPath = "/groups";
          if (parts.length) {
            const parentPath = `/${parts.join("/")}`;
            let parent = await findGroupByPath(client, parentPath);
            if (!parent) {
              if (!args.createParents) {
                throw new Error(`Parent group ${parentPath} does not exist; pass createParents: true to create it`);
              }
              parent = await ensure(parentPath, undefined);
            }
            createPath = `/groups/${enc(String(parent.id))}/children`;
          }
          ctx.logger.info("Creating group {path}", { path });
          const res = await client.post(createPath, defined({ name, attributes: attrs }));
          const id = createdId(res.headers);
          return id ? requireObject(await client.get(`/groups/${enc(id)}`), "group") : await (async () => {
            const g = await findGroupByPath(client, path);
            if (!g) throw new Error(`Keycloak created group ${path} but it cannot be found`);
            return g;
          })();
        };
        const path = groupPath(args.path);
        const existing = await findGroupByPath(client, path);
        if (existing) {
          ctx.logger.info("Group {path} already exists; not creating it", { path });
          if (args.attributes) {
            const have = toAttributes(existing.attributes);
            const differs = Object.entries(args.attributes).some(([k, v]) =>
              JSON.stringify(have[k]) !== JSON.stringify(v)
            );
            if (differs) {
              ctx.logger.warning("Existing group {path} has different attributes; use update_group to change them", {
                path,
              });
            }
          }
          return { dataHandles: [await writeGroup(ctx, client, existing)] };
        }
        return { dataHandles: [await writeGroup(ctx, client, await ensure(path, args.attributes))] };
      },
    },
    update_group: {
      description: "Rename a group or change its attributes",
      arguments: UpdateGroupArgs,
      execute: async (args: z.infer<typeof UpdateGroupArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        if (!args.name && !args.attributes && !args.removeAttributes?.length) {
          throw new Error(`Nothing to update on group ${args.group}: pass name, attributes or removeAttributes`);
        }
        const group = await resolveGroup(client, args.group);
        const { subGroups: _s, access: _a, subGroupCount: _c, ...rest } = group;
        ctx.logger.info("Updating group {path}", { path: group.path });
        // Keycloak needs the name on every update, so the whole group is sent back.
        await client.put(`/groups/${enc(String(group.id))}`, {
          ...rest,
          name: args.name ?? group.name,
          attributes: mergeAttributes(group.attributes, args.attributes, args.removeAttributes),
        });
        const updated = requireObject(await client.get(`/groups/${enc(String(group.id))}`), "group");
        return { dataHandles: [await writeGroup(ctx, client, updated)] };
      },
    },
    delete_group: {
      description: "Delete a group and its subgroups permanently; needs confirm set to the group's path",
      arguments: DeleteGroupArgs,
      execute: async (args: z.infer<typeof DeleteGroupArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const group = await resolveGroup(client, args.group);
        requireConfirm(args.confirm === undefined ? undefined : groupPath(args.confirm), String(group.path), "group");
        await guardSelfGroup(client, group, "delete group", args.allowSelf);
        ctx.logger.warning("Deleting group {path} and its subgroups", { path: group.path });
        await client.delete(`/groups/${enc(String(group.id))}`);
        return {
          dataHandles: [
            await writeDeletion(
              ctx,
              "group",
              String(group.id),
              String(group.path),
              groupInstance(String(group.path)),
              client.realm,
            ),
          ],
        };
      },
    },
    list_group_members: {
      description: "List a group's direct members",
      kind: "list",
      arguments: GroupMembersArgs,
      execute: async (args: z.infer<typeof GroupMembersArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const group = await resolveGroup(client, args.group);
        const { items, truncated } = await client.paginate<ApiObject>(`/groups/${enc(String(group.id))}/members`, {
          briefRepresentation: true,
        }, args.limit ?? 1000);
        if (truncated) {
          ctx.logger.warning("Stopped at {limit} members; raise limit to read more", { limit: args.limit });
        }
        const members = items.map(toUserSummary);
        const handle = await ctx.writeResource(
          "groupMembers",
          `members-${groupInstance(String(group.path)).slice(6)}`,
          {
            group: String(group.path),
            groupId: String(group.id),
            count: members.length,
            truncated,
            members,
            fetchedAt: now(),
          },
        );
        ctx.logger.info("{path} has {count} direct members", { path: group.path, count: members.length });
        return { dataHandles: [handle] };
      },
    },
    add_user_to_group: {
      description: "Add a user to a group",
      arguments: MembershipArgs,
      execute: async (args: z.infer<typeof MembershipArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const [user, group] = await Promise.all([resolveUser(client, args.user), resolveGroup(client, args.group)]);
        const { groups } = await userExtras(client, user);
        if (groups.includes(String(group.path))) {
          ctx.logger.info("{username} is already in {path}", { username: user.username, path: group.path });
        } else {
          ctx.logger.info("Adding {username} to {path}", { username: user.username, path: group.path });
          await client.put(`/users/${enc(String(user.id))}/groups/${enc(String(group.id))}`);
        }
        return { dataHandles: [await writeUser(ctx, client, user)] };
      },
    },
    remove_user_from_group: {
      description: "Remove a user from a group",
      arguments: RemoveMembershipArgs,
      execute: async (args: z.infer<typeof RemoveMembershipArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const [user, group] = await Promise.all([resolveUser(client, args.user), resolveGroup(client, args.group)]);
        const { groups } = await userExtras(client, user);
        if (!groups.includes(String(group.path))) {
          ctx.logger.info("{username} is not in {path}", { username: user.username, path: group.path });
        } else {
          await guardSelf(client, user, `remove from ${group.path}`, args.allowSelf);
          ctx.logger.info("Removing {username} from {path}", { username: user.username, path: group.path });
          await client.delete(`/users/${enc(String(user.id))}/groups/${enc(String(group.id))}`);
        }
        return { dataHandles: [await writeUser(ctx, client, user)] };
      },
    },

    // ------------------------------------------------------------ roles
    list_roles: {
      description: "List realm roles, or a client's roles",
      kind: "list",
      arguments: ListRolesArgs,
      execute: async (args: z.infer<typeof ListRolesArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const base = args.client
          ? `/clients/${enc((await new ClientCache(client).get(args.client)).id)}/roles`
          : "/roles";
        const { items, truncated } = await client.paginate<ApiObject>(base, {
          search: args.search,
          briefRepresentation: true,
        }, args.limit ?? 1000);
        if (truncated) ctx.logger.warning("Stopped at {limit} roles; raise limit to read more", { limit: args.limit });
        const roles = items.map((r) => ({
          id: String(r.id),
          name: String(r.name),
          description: typeof r.description === "string" ? r.description : null,
          composite: r.composite === true,
        }));
        const handle = await ctx.writeResource(
          "roleList",
          args.client ? `roles-list-client.${seg(args.client)}` : "roles-list",
          {
            client: args.client ?? null,
            search: args.search ?? null,
            count: roles.length,
            truncated,
            roles,
            fetchedAt: now(),
          },
        );
        ctx.logger.info("Found {count} roles", { count: roles.length });
        return { dataHandles: [handle] };
      },
    },
    get_role: {
      description: "Read a realm or client role, with the roles it includes when it is composite",
      kind: "read",
      arguments: RoleArgs,
      execute: async (args: z.infer<typeof RoleArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const cl = args.client ? await new ClientCache(client).get(args.client) : null;
        const role = await findRole(client, args.name, cl?.id);
        if (!role) {
          throw new Error(
            `${args.client ? `${args.client} client` : "realm"} role "${args.name}" not found in realm ${client.realm}`,
          );
        }
        return { dataHandles: [await writeRole(ctx, client, role, args.client ?? null)] };
      },
    },
    create_role: {
      description:
        "Create a realm or client role, optionally composite; for an existing role, only missing composites are added",
      arguments: CreateRoleArgs,
      execute: async (args: z.infer<typeof CreateRoleArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const clients = new ClientCache(client);
        const cl = args.client ? await clients.get(args.client) : null;
        const base = cl ? `/clients/${enc(cl.id)}/roles` : "/roles";
        const what = `${args.client ? `${args.client} client` : "realm"} role ${args.name}`;
        const composites = args.composites
          ? await resolveRoles(client, clients, args.composites.realmRoles ?? [], args.composites.clientRoles ?? {})
          : null;
        const wantedComposites = composites
          ? [...composites.realm, ...composites.byClient.flatMap((c) => c.roles)]
          : [];
        const existing = await findRole(client, args.name, cl?.id);
        if (existing) {
          ctx.logger.info("{what} already exists; not creating it", { what });
          if (args.description !== undefined && existing.description !== args.description) {
            ctx.logger.warning("Existing {what} has a different description", { what });
          }
          // Finish what an earlier, interrupted run started: add the composites it did not get to.
          if (wantedComposites.length) {
            const have = await client.get<ApiObject[]>(`/roles-by-id/${enc(String(existing.id))}/composites`);
            const haveIds = new Set((Array.isArray(have) ? have : []).map((r) => r.id));
            const missing = wantedComposites.filter((r) => !haveIds.has(r.id));
            if (missing.length) {
              ctx.logger.info("Adding {roles} to {what}", { roles: missing.map((r) => r.name).join(", "), what });
              await client.post(`/roles-by-id/${enc(String(existing.id))}/composites`, missing.map(roleRef));
            }
          }
          const current = await findRole(client, args.name, cl?.id) ?? existing;
          return { dataHandles: [await writeRole(ctx, client, current, args.client ?? null)] };
        }
        ctx.logger.info("Creating {what}", { what });
        await client.post(
          base,
          defined({ name: args.name, description: args.description, attributes: args.attributes }),
        );
        if (wantedComposites.length) {
          await client.post(`${base}/${enc(args.name)}/composites`, wantedComposites.map(roleRef));
        }
        const created = await findRole(client, args.name, cl?.id);
        if (!created) throw new Error(`Keycloak created ${what} but it cannot be found`);
        return { dataHandles: [await writeRole(ctx, client, created, args.client ?? null)] };
      },
    },
    delete_role: {
      description:
        "Delete a realm or client role permanently, removing it from everyone; needs confirm set to the role name",
      arguments: DeleteRoleArgs,
      execute: async (args: z.infer<typeof DeleteRoleArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const cl = args.client ? await new ClientCache(client).get(args.client) : null;
        const role = await findRole(client, args.name, cl?.id);
        if (!role) throw new Error(`role "${args.name}" not found in realm ${client.realm}`);
        requireConfirm(args.confirm, args.name, "role");
        await guardSelfRole(client, role, cl?.id ?? null, args.allowSelf);
        ctx.logger.warning("Deleting role {name}", { name: args.name, client: args.client ?? null });
        await client.delete(`/roles-by-id/${enc(String(role.id))}`);
        const label = args.client ? `${args.client}/${args.name}` : args.name;
        const instance = roleInstance(args.name, args.client ?? null);
        return { dataHandles: [await writeDeletion(ctx, "role", String(role.id), label, instance, client.realm)] };
      },
    },
    grant_roles: {
      description: "Map realm and client roles directly to a user or group; roles already held are left alone",
      arguments: RoleMappingArgs,
      execute: async (args: z.infer<typeof RoleMappingArgs>, ctx: Ctx) => await changeRoles(args, ctx, "grant"),
    },
    revoke_roles: {
      description: "Remove directly mapped realm and client roles from a user or group (inherited ones stay)",
      arguments: RoleMappingArgs,
      execute: async (args: z.infer<typeof RoleMappingArgs>, ctx: Ctx) => await changeRoles(args, ctx, "revoke"),
    },
  },
};

async function changeRoles(args: z.infer<typeof RoleMappingArgs>, ctx: Ctx, mode: "grant" | "revoke") {
  oneTarget(args);
  const realmRoles = args.realmRoles ?? [];
  const clientRolesArg = args.clientRoles ?? {};
  if (!realmRoles.length && !Object.values(clientRolesArg).some((r) => r.length)) {
    throw new Error(`${mode}_roles: name at least one realm or client role`);
  }
  const client = clientFor(ctx);
  const target = args.user ? await resolveUser(client, args.user) : await resolveGroup(client, args.group!);
  const label = String(args.user ? target.username : target.path);
  const base = `/${args.user ? "users" : "groups"}/${enc(String(target.id))}`;
  if (mode === "revoke") {
    if (args.user) await guardSelf(client, target, "revoke roles from", args.allowSelf);
    else await guardSelfGroup(client, target, "revoke roles from group", args.allowSelf);
  }
  const roles = await resolveRoles(client, new ClientCache(client), realmRoles, clientRolesArg);
  const current = await roleMappings(client, base);
  const has = (name: unknown, clientId?: string) =>
    (clientId ? current.clientRoles[clientId] ?? [] : current.realmRoles).includes(String(name));
  const pick = (list: ApiObject[], clientId?: string) =>
    list.filter((r) => (mode === "grant" ? !has(r.name, clientId) : has(r.name, clientId)));
  const send = (path: string, list: ApiObject[]) =>
    mode === "grant" ? client.post(path, list.map(roleRef)) : client.delete(path, list.map(roleRef));

  let changed = 0;
  const realmChange = pick(roles.realm);
  if (realmChange.length) {
    ctx.logger.info(
      `${mode === "grant" ? "Granting" : "Revoking"} realm roles {roles} ${mode === "grant" ? "to" : "from"} {who}`,
      {
        roles: realmChange.map((r) => r.name).join(", "),
        who: label,
      },
    );
    await send(`${base}/role-mappings/realm`, realmChange);
    changed += realmChange.length;
  }
  for (const c of roles.byClient) {
    const list = pick(c.roles, c.clientId);
    if (!list.length) continue;
    ctx.logger.info(
      `${mode === "grant" ? "Granting" : "Revoking"} {client} roles {roles} ${mode === "grant" ? "to" : "from"} {who}`,
      {
        client: c.clientId,
        roles: list.map((r) => r.name).join(", "),
        who: label,
      },
    );
    await send(`${base}/role-mappings/clients/${enc(c.id)}`, list);
    changed += list.length;
  }
  if (!changed) ctx.logger.info("Nothing to {mode}: {who} already matches", { mode, who: label });
  const handle = args.user ? await writeUser(ctx, client, target) : await writeGroup(ctx, client, target);
  return { dataHandles: [handle] };
}
