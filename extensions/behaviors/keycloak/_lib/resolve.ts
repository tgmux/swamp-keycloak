/**
 * Finds users, groups, clients and roles from the references method
 * arguments accept, and reads their memberships and role mappings.
 *
 * @module
 */
import { enc, isApiStatus, type KeycloakClient } from "./client.ts";
import { type ApiObject, isObject, requireObject, type UserExtras } from "./records.ts";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** True for something shaped like a Keycloak id (a UUID, or `f:<provider>:<name>` for federated users). */
export function looksLikeId(ref: string): boolean {
  return UUID.test(ref) || /^f:[^:]+:.+/.test(ref);
}

async function getOrNull(client: KeycloakClient, path: string): Promise<ApiObject | null> {
  try {
    return requireObject(await client.get(path), "Keycloak");
  } catch (err) {
    if (isApiStatus(err, 404)) return null;
    throw err;
  }
}

// ------------------------------------------------------------------ users

/** The user with exactly this username, or null. */
export async function findUserByUsername(client: KeycloakClient, username: string): Promise<ApiObject | null> {
  const list = await client.get<ApiObject[]>("/users", { username, exact: true, briefRepresentation: false });
  const hit = (Array.isArray(list) ? list : []).find((u) =>
    String(u.username).toLowerCase() === username.toLowerCase()
  );
  return hit ? await getOrNull(client, `/users/${enc(String(hit.id))}`) ?? hit : null;
}

/** Finds a user by id, username or (when it is unique) email address. */
export async function resolveUser(client: KeycloakClient, ref: string): Promise<ApiObject> {
  if (looksLikeId(ref)) {
    const u = await getOrNull(client, `/users/${enc(ref)}`);
    if (u) return u;
  }
  const byName = await findUserByUsername(client, ref);
  if (byName) return byName;
  if (ref.includes("@")) {
    const list = await client.get<ApiObject[]>("/users", { email: ref, exact: true });
    const hits = (Array.isArray(list) ? list : []).filter((u) =>
      String(u.email ?? "").toLowerCase() === ref.toLowerCase()
    );
    if (hits.length > 1) {
      throw new Error(
        `${hits.length} users in realm ${client.realm} have email ${ref}; name the user by username or id`,
      );
    }
    if (hits.length === 1) return requireObject(await client.get(`/users/${enc(String(hits[0].id))}`), "user");
  }
  throw new Error(`user "${ref}" not found in realm ${client.realm} (looked up as id, username and email)`);
}

/** Group paths, role mappings and session count of a user. */
export async function userExtras(client: KeycloakClient, user: ApiObject): Promise<UserExtras> {
  const id = enc(String(user.id));
  const [groups, roles, sessions] = await Promise.all([
    userGroupPaths(client, String(user.id)),
    roleMappings(client, `/users/${id}`),
    client.get<unknown[]>(`/users/${id}/sessions`).catch(() => null),
  ]);
  return {
    groups,
    ...roles,
    sessionCount: Array.isArray(sessions) ? sessions.length : null,
  };
}

/** Paths of every group a user is a direct member of. */
export async function userGroupPaths(client: KeycloakClient, userId: string): Promise<string[]> {
  const { items } = await client.paginate<ApiObject>(
    `/users/${enc(userId)}/groups`,
    { briefRepresentation: true },
    1_000_000,
  );
  return items.map((g) => String(g.path));
}

/**
 * The account the credentials sign in as, when it lives in the realm being
 * managed; null otherwise. Found by the token's `sub` when it has one, else
 * by the configured username (which may be an email address, since Keycloak
 * accepts email logins).
 */
export async function findSelf(client: KeycloakClient): Promise<ApiObject | null> {
  if (client.authRealm !== client.realm) return null;
  const me = await client.identity();
  if (me.userId) {
    const u = await getOrNull(client, `/users/${enc(me.userId)}`);
    if (u) return u;
  }
  const byName = await findUserByUsername(client, me.username);
  if (byName) return byName;
  if (me.username.includes("@")) {
    const list = await client.get<ApiObject[]>("/users", { email: me.username, exact: true });
    const hits = (Array.isArray(list) ? list : []).filter((u) => String(u.email ?? "").toLowerCase() === me.username);
    if (hits.length === 1) return hits[0];
  }
  return null;
}

// ------------------------------------------------------------------ groups

/** Turns a group reference into a path: `/a/b` stays, a bare name means a top-level group. */
export function groupPath(ref: string): string {
  const p = ref.startsWith("/") ? ref : `/${ref}`;
  return p.length > 1 ? p.replace(/\/+$/, "") : p;
}

/** The group at `path`, or null. */
export async function findGroupByPath(client: KeycloakClient, path: string): Promise<ApiObject | null> {
  const segments = groupPath(path).split("/").filter(Boolean);
  if (segments.length === 0) return null;
  return await getOrNull(client, `/group-by-path/${segments.map(enc).join("/")}`);
}

/** Finds a group by id or path (`/parent/child`; a bare name is a top-level group). */
export async function resolveGroup(client: KeycloakClient, ref: string): Promise<ApiObject> {
  if (UUID.test(ref)) {
    const g = await getOrNull(client, `/groups/${enc(ref)}`);
    if (g) return g;
  }
  const g = await findGroupByPath(client, ref);
  if (g) return g;
  throw new Error(`group "${ref}" not found in realm ${client.realm} (a path like /parent/child, or an id)`);
}

// ------------------------------------------------------------------ clients and roles

/** Finds a client by its clientId (not its internal id). */
export async function resolveClient(
  client: KeycloakClient,
  clientId: string,
): Promise<{ id: string; clientId: string }> {
  const list = await client.get<ApiObject[]>("/clients", { clientId, search: false });
  const hit = (Array.isArray(list) ? list : []).find((c) => c.clientId === clientId);
  if (!hit) throw new Error(`client "${clientId}" not found in realm ${client.realm}`);
  return { id: String(hit.id), clientId };
}

/** Caches client lookups for one method run. */
export class ClientCache {
  readonly #map = new Map<string, Promise<{ id: string; clientId: string }>>();
  constructor(private readonly client: KeycloakClient) {}

  /** The client with this clientId. */
  get(clientId: string): Promise<{ id: string; clientId: string }> {
    let p = this.#map.get(clientId);
    if (!p) {
      p = resolveClient(this.client, clientId);
      this.#map.set(clientId, p);
    }
    return p;
  }
}

/** Reads a realm role, or a client role when `clientInternalId` is given; null when it does not exist. */
export async function findRole(
  client: KeycloakClient,
  name: string,
  clientInternalId?: string,
): Promise<ApiObject | null> {
  const base = clientInternalId ? `/clients/${enc(clientInternalId)}/roles` : "/roles";
  return await getOrNull(client, `${base}/${enc(name)}`);
}

/** Direct role mappings of a user or group (`base` is `/users/<id>` or `/groups/<id>`). */
export async function roleMappings(
  client: KeycloakClient,
  base: string,
): Promise<{ realmRoles: string[]; clientRoles: Record<string, string[]> }> {
  const m = requireObject(await client.get(`${base}/role-mappings`), "role mappings");
  const realmRoles = Array.isArray(m.realmMappings) ? m.realmMappings.map((r) => String((r as ApiObject).name)) : [];
  const clientRoles: Record<string, string[]> = {};
  if (isObject(m.clientMappings)) {
    for (const [clientId, entry] of Object.entries(m.clientMappings)) {
      const mappings = isObject(entry) && Array.isArray(entry.mappings) ? entry.mappings : [];
      const names = mappings.map((r) => String((r as ApiObject).name));
      if (names.length) {
        clientRoles[isObject(entry) && typeof entry.client === "string" ? entry.client : clientId] = names;
      }
    }
  }
  return { realmRoles, clientRoles };
}
