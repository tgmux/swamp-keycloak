/**
 * An in-memory stand-in for the parts of the Keycloak Admin API the
 * behaviors call, for unit tests. Pass {@link FakeKeycloak.handle} to
 * `withMockedFetch`. It mimics the quirks that matter: a user PUT replaces
 * the whole user, a group PUT needs the name, undeclared user attributes are
 * dropped, and secrets come back masked.
 *
 * @module
 */

type Obj = Record<string, unknown>;

const json = (body: unknown, status = 200) =>
  body === null ? new Response(null, { status }) : Response.json(body, { status });
const err = (status: number, errorMessage: string) => json({ errorMessage }, status);
const created = (location: string) => new Response(null, { status: 201, headers: { Location: location } });

let seq = 0;
/** Makes a UUID-shaped id. */
export function fakeId(): string {
  seq++;
  return `00000000-0000-4000-8000-${seq.toString(16).padStart(12, "0")}`;
}

/** Builds an unsigned JWT with the given claims. */
export function fakeJwt(claims: Obj): string {
  const b64 = (o: unknown) => btoa(JSON.stringify(o)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
  return `${b64({ alg: "none" })}.${b64(claims)}.sig`;
}

const USER_STORAGE = "org.keycloak.storage.UserStorageProvider";
const LDAP_MAPPER = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper";
const prop = (
  name: string,
  label: string,
  type = "String",
  defaultValue: unknown = null,
  options: string[] | null = null,
  required = false,
) => ({ name, label, type, defaultValue, options, required });
/** A few LDAP mapper types, as sub-component-types describes them. */
const FAKE_MAPPER_TYPES = [
  {
    id: "user-attribute-ldap-mapper",
    properties: [
      prop("user.model.attribute", "User Model Attribute", "String", null, null, true),
      prop("ldap.attribute", "LDAP Attribute", "String", null, null, true),
      prop("read.only", "Read Only", "boolean", "false"),
    ],
  },
  {
    id: "group-ldap-mapper",
    properties: [
      prop("groups.dn", "LDAP Groups DN", "String", null, null, true),
      prop("group.name.ldap.attribute", "Group Name LDAP Attribute", "String", "cn"),
      prop("mode", "Mode", "List", "READ_ONLY", ["LDAP_ONLY", "IMPORT", "READ_ONLY"]),
      prop("preserve.group.inheritance", "Preserve Group Inheritance", "boolean", "true"),
    ],
  },
  { id: "hardcoded-ldap-role-mapper", properties: [prop("role", "Role", "String", null, null, true)] },
];

/** A fake Keycloak with one realm (`demo`) plus `master`. */
export class FakeKeycloak {
  base = "https://sso.example.com";
  /** Users by id. */
  users = new Map<string, Obj>();
  /** Groups by id (with `parentId`). */
  groups = new Map<string, Obj>();
  /** Realm roles by name. */
  roles = new Map<string, Obj>();
  /** Clients by internal id, each with `roles`. */
  clients = new Map<string, Obj & { roles: Map<string, Obj> }>();
  /** userId -> group ids. */
  memberships = new Map<string, Set<string>>();
  /** "users/<id>" or "groups/<id>" -> role ids. */
  mappings = new Map<string, Set<string>>();
  /** The demo realm representation. */
  realm: Obj = {
    id: "realm-demo",
    realm: "demo",
    enabled: true,
    sslRequired: "external",
    bruteForceProtected: false,
    passwordPolicy: null,
    registrationAllowed: false,
    accessTokenLifespan: 300,
    smtpServer: { host: "smtp.example.com", from: "sso@example.com", auth: "true", user: "u", password: "**********" },
    attributes: { frontendUrl: "" },
  };
  eventsConfig: Obj = {
    eventsEnabled: false,
    eventsListeners: ["jboss-logging"],
    enabledEventTypes: [],
    adminEventsEnabled: false,
  };
  /** The user profile's declared attributes and unmanaged-attribute policy. */
  profile: Obj = { attributes: ["username", "email", "firstName", "lastName"].map((name) => ({ name })) };
  /** When set, the user profile endpoint fails with this status. */
  profileStatus = 0;
  /** Claims of the tokens issued. */
  tokenClaims: Obj = { sub: "svc-account-id", preferred_username: "service-account-swamp", azp: "swamp" };
  /** Tokens issued so far. */
  tokensIssued = 0;
  /** When set, the next admin request answers 401 once. */
  expireNextToken = false;
  /** Every request received, as `METHOD /path?query`. */
  log: string[] = [];
  /** Bodies of requests other than GET, in order. */
  bodies: Array<{ line: string; body: unknown }> = [];

  constructor() {
    for (const name of ["offline_access", "uma_authorization", "default-roles-demo"]) this.addRole(name);
    this.addClient("account", ["view-profile", "manage-account"]);
    this.addClient("realm-management", ["view-users", "manage-users"]);
  }

  /** Adds a user and returns it. */
  addUser(username: string, extra: Obj = {}): Obj {
    const u: Obj = {
      id: fakeId(),
      username,
      email: `${username}@example.com`,
      firstName: null,
      lastName: null,
      enabled: true,
      emailVerified: false,
      totp: false,
      attributes: {},
      requiredActions: [],
      createdTimestamp: 1_700_000_000_000,
      ...extra,
    };
    this.users.set(String(u.id), u);
    return u;
  }

  /** Adds a group under `parent` (a group object) or at the top. */
  addGroup(name: string, parent?: Obj, extra: Obj = {}): Obj {
    const g: Obj = {
      id: fakeId(),
      name,
      path: `${parent ? parent.path : ""}/${name}`,
      parentId: parent ? parent.id : undefined,
      attributes: {},
      ...extra,
    };
    this.groups.set(String(g.id), g);
    return g;
  }

  /** Adds a realm role. */
  addRole(name: string, extra: Obj = {}): Obj {
    const r: Obj = {
      id: fakeId(),
      name,
      description: null,
      composite: false,
      clientRole: false,
      containerId: "realm-demo",
      ...extra,
    };
    this.roles.set(name, r);
    return r;
  }

  /** Adds a client with roles. */
  addClient(clientId: string, roleNames: string[] = [], extra: Obj = {}): Obj {
    const id = fakeId();
    const roles = new Map<string, Obj>();
    for (const name of roleNames) {
      roles.set(name, { id: fakeId(), name, composite: false, clientRole: true, containerId: id });
    }
    const c = {
      id,
      clientId,
      protocol: "openid-connect",
      enabled: true,
      // Keycloak's REST defaults for a new client.
      publicClient: true,
      directAccessGrantsEnabled: true,
      standardFlowEnabled: true,
      serviceAccountsEnabled: false,
      redirectUris: [],
      webOrigins: [],
      attributes: {},
      defaultClientScopes: ["profile", "email"],
      optionalClientScopes: ["address", "phone"],
      secret: `secret-of-${clientId}-${id}`,
      ...extra,
      roles,
    };
    this.clients.set(id, c);
    return c;
  }

  /** Realm client scopes. */
  clientScopes: Obj[] = ["profile", "email", "address", "phone", "offline_access"].map((name) => ({
    id: fakeId(),
    name,
  }));
  /** Mapper types the server knows. */
  mapperTypes = new Set(["oidc-usermodel-attribute-mapper", "oidc-hardcoded-claim-mapper"]);

  /** Requests other than GET. */
  writes(): string[] {
    return this.log.filter((l) => !l.startsWith("GET "));
  }

  #groupView(g: Obj): Obj {
    const children = [...this.groups.values()].filter((c) => c.parentId === g.id);
    return { ...g, subGroupCount: children.length, subGroups: [] };
  }

  #allRoles(): Obj[] {
    return [...this.roles.values(), ...[...this.clients.values()].flatMap((c) => [...c.roles.values()])];
  }

  #mappingsOf(key: string): Obj {
    const ids = this.mappings.get(key) ?? new Set();
    const all = this.#allRoles().filter((r) => ids.has(String(r.id)));
    const realmMappings = all.filter((r) => !r.clientRole);
    const clientMappings: Obj = {};
    for (const c of this.clients.values()) {
      const mine = all.filter((r) => r.containerId === c.id);
      if (mine.length) clientMappings[c.clientId as string] = { id: c.id, client: c.clientId, mappings: mine };
    }
    return {
      ...(realmMappings.length ? { realmMappings } : {}),
      ...(Object.keys(clientMappings).length ? { clientMappings } : {}),
    };
  }

  /** Identity providers by alias; their real secrets are kept apart, as Keycloak only shows a mask. */
  idps = new Map<string, Obj>();
  idpSecrets = new Map<string, string>();
  idpMappers = new Map<string, Obj[]>();
  /** Discovery documents Keycloak can fetch, by URL. */
  discovery = new Map<string, Obj>();
  flows = ["browser", "direct grant", "first broker login", "registration"];
  /** User ids linked through each identity provider alias. */
  idpLinks = new Map<string, string[]>();

  /** Adds an identity provider directly. */
  addIdp(alias: string, providerId = "oidc", extra: Obj = {}, secret?: string): Obj {
    const p: Obj = {
      alias,
      internalId: fakeId(),
      providerId,
      enabled: true,
      trustEmail: false,
      storeToken: false,
      linkOnly: false,
      hideOnLogin: false,
      config: {},
      ...extra,
    };
    this.idps.set(alias, p);
    if (secret) this.idpSecrets.set(alias, secret);
    this.idpMappers.set(alias, []);
    return p;
  }

  /** Components (user federation providers and their mappers) by id; bind passwords are kept apart. */
  components = new Map<string, Obj>();
  componentSecrets = new Map<string, string>();
  /** The one directory the fake LDAP server serves, and the users in it. */
  directory = {
    url: "ldap://ldap.example.com:389",
    bindDn: "cn=admin,dc=example,dc=org",
    password: "ldap-pw",
    users: ["alice", "bob", "carol"],
  };

  /** Adds an LDAP provider directly (config values as plain strings), with Keycloak's default username mapper. */
  addLdap(name: string, config: Record<string, string> = {}, secret = "ldap-pw"): Obj {
    const id = fakeId();
    const cfg: Record<string, string[]> = {
      vendor: ["other"],
      connectionUrl: [this.directory.url],
      bindDn: [this.directory.bindDn],
      authType: ["simple"],
      usersDn: ["ou=people,dc=example,dc=org"],
      usernameLDAPAttribute: ["uid"],
      rdnLDAPAttribute: ["uid"],
      uuidLDAPAttribute: ["entryUUID"],
      userObjectClasses: ["inetOrgPerson, organizationalPerson"],
      editMode: ["READ_ONLY"],
    };
    for (const [k, v] of Object.entries(config)) cfg[k] = [v];
    const p: Obj = { id, name, providerId: "ldap", providerType: USER_STORAGE, parentId: "realm-demo", config: cfg };
    this.components.set(id, p);
    if (secret) this.componentSecrets.set(id, secret);
    this.#defaultMappers(id);
    return p;
  }

  #defaultMappers(parentId: string) {
    for (const [name, attr, model] of [["username", "uid", "username"], ["email", "mail", "email"]]) {
      const id = fakeId();
      this.components.set(id, {
        id,
        name,
        providerId: "user-attribute-ldap-mapper",
        providerType: LDAP_MAPPER,
        parentId,
        config: { "ldap.attribute": [attr], "user.model.attribute": [model], "read.only": ["true"] },
      });
    }
  }

  #component(p: Obj): Obj {
    const out = structuredClone(p);
    if (this.componentSecrets.has(String(p.id))) (out.config as Obj).bindCredential = ["**********"];
    return out;
  }

  /** Fail the next request whose line starts with prefix. */
  failNext: { prefix: string; status: number; message?: string } | null = null;

  /** The fetch handler. */
  handle = async (req: Request): Promise<Response> => {
    const url = new URL(req.url);
    const m = req.method;
    const line = `${m} ${url.pathname}${url.search}`;
    this.log.push(line);
    const raw = m === "GET" ? "" : await req.text();
    let body: unknown = null;
    if (raw) {
      try {
        body = JSON.parse(raw);
      } catch {
        body = raw;
      }
    }
    if (m !== "GET") this.bodies.push({ line, body });
    if (this.failNext && line.startsWith(this.failNext.prefix)) {
      const { status, message } = this.failNext;
      this.failNext = null;
      return err(status, message ?? "injected failure");
    }
    const b = body as Obj;
    const q = url.searchParams;
    const page = (items: unknown[]) => {
      const first = Number(q.get("first") ?? 0);
      const max = Number(q.get("max") ?? 100);
      return json(items.slice(first, first + max));
    };

    // ---- token
    if (/^\/realms\/[^/]+\/protocol\/openid-connect\/token$/.test(url.pathname)) {
      const form = new URLSearchParams(raw);
      if (form.get("client_secret") === "wrong" || form.get("password") === "wrong") {
        return json(
          { error: "unauthorized_client", error_description: "Invalid client or Invalid client credentials" },
          401,
        );
      }
      this.tokensIssued++;
      return json({ access_token: fakeJwt({ ...this.tokenClaims, n: this.tokensIssued }), expires_in: 300 });
    }
    if (url.pathname === "/realms/demo/.well-known/openid-configuration") {
      return json({ issuer: `${this.base}/realms/demo` });
    }

    if (!url.pathname.startsWith("/admin/")) return json({ error: "not found" }, 404);
    if (this.expireNextToken) {
      this.expireNextToken = false;
      return json({ error: "HTTP 401 Unauthorized" }, 401);
    }
    if (url.pathname === "/admin/serverinfo") return json({ systemInfo: { version: "26.4.7" } });
    if (url.pathname === "/admin/realms" && m === "GET") {
      return json([{ id: "realm-master", realm: "master", enabled: true }, {
        id: "realm-demo",
        realm: "demo",
        enabled: true,
      }]);
    }
    const rm = url.pathname.match(/^\/admin\/realms\/([^/]+)(\/.*)?$/);
    if (!rm) return json({ error: "not found" }, 404);
    if (rm[1] !== "demo") return json({ error: "Realm not found." }, 404);
    const path = rm[2] ?? "";
    const seg = path.split("/").filter(Boolean).map(decodeURIComponent);

    // ---- realm
    if (path === "") {
      if (m === "GET") return json(structuredClone(this.realm));
      if (m === "PUT") {
        for (const [k, v] of Object.entries(b)) {
          if (k === "smtpServer" && typeof v === "object" && v) {
            const smtp = { ...(v as Obj) };
            if (smtp.password && smtp.password !== "**********") smtp.password = "**********";
            this.realm.smtpServer = smtp;
          } else if (v !== null) {
            this.realm[k] = v;
          }
        }
        return json(null, 204);
      }
    }
    if (path === "/events/config") {
      if (m === "GET") return json(this.eventsConfig);
      this.eventsConfig = b;
      return json(null, 204);
    }
    if (path === "/users/profile") {
      return this.profileStatus ? json({ error: "nope" }, this.profileStatus) : json(this.profile);
    }

    // ---- identity providers
    if (path === "/authentication/flows") return json(this.flows.map((alias) => ({ alias, topLevel: true })));
    if (path === "/identity-provider/import-config" && m === "POST") {
      const doc = this.discovery.get(String(b.fromUrl));
      return doc
        ? json(doc)
        : json({ error: "unknown_error", error_description: "For more on this error consult the server log." }, 500);
    }
    if (seg[0] === "identity-provider" && seg[1] === "instances") {
      const show = (p: Obj) => {
        const out = structuredClone(p);
        const config = out.config as Obj;
        if (this.idpSecrets.has(String(p.alias))) config.clientSecret = "**********";
        return out;
      };
      if (seg.length === 2 && m === "GET") {
        const term = q.get("search");
        const re = term
          ? new RegExp(
            `^${term.split("*").map((x) => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}${
              term.includes("*") ? "" : ".*"
            }$`,
          )
          : null;
        const brief = q.get("briefRepresentation") !== "false";
        const list = [...this.idps.values()].filter((p) => !re || re.test(String(p.alias)))
          .sort((x, y) => String(x.alias).localeCompare(String(y.alias)))
          // Keycloak's brief representation drops config and always says hideOnLogin is false.
          .map((p) => (brief ? { ...show(p), config: {}, hideOnLogin: false } : show(p)));
        return page(list);
      }
      if (seg.length === 2 && m === "POST") {
        if (this.idps.has(String(b.alias))) return err(409, `Identity Provider ${b.alias} already exists`);
        if (!["oidc", "keycloak-oidc", "saml", "google", "github"].includes(String(b.providerId))) {
          return err(400, `Invalid identity provider id [${b.providerId}]`);
        }
        const { config, ...rest } = b;
        const cfg = { ...(config as Obj ?? {}) };
        const secret = cfg.clientSecret;
        delete cfg.clientSecret;
        this.addIdp(
          String(b.alias),
          String(b.providerId),
          { ...rest, config: cfg },
          secret ? String(secret) : undefined,
        );
        return created(`${this.base}/admin/realms/demo/identity-provider/instances/${b.alias}`);
      }
      const p = this.idps.get(seg[2]);
      if (!p) return json({ error: "HTTP 404 Not Found" }, 404);
      const a = String(p.alias);
      if (seg.length === 3) {
        if (m === "GET") return json(show(p));
        if (m === "DELETE") {
          this.idps.delete(a);
          this.idpLinks.delete(a);
          return json(null, 204);
        }
        if (m === "PUT") {
          if (!b.alias || !b.providerId) return err(400, "Invalid identity provider id [null]");
          // The whole provider is replaced. A masked secret keeps the stored one; no secret removes it.
          const cfg = { ...(b.config as Obj ?? {}) };
          if (cfg.clientSecret === undefined) this.idpSecrets.delete(a);
          else if (cfg.clientSecret !== "**********") this.idpSecrets.set(a, String(cfg.clientSecret));
          delete cfg.clientSecret;
          // Keycloak 26 moves the older config key to the top-level field, and drops null values.
          if (cfg.hideOnLoginPage !== undefined) b.hideOnLogin = cfg.hideOnLoginPage === "true";
          delete cfg.hideOnLoginPage;
          for (const [k, v] of Object.entries(cfg)) if (v === null) delete cfg[k];
          this.idps.set(a, { ...b, internalId: p.internalId, config: cfg });
          return json(null, 204);
        }
      }
      if (seg[3] === "mapper-types") {
        const types = p.providerId === "saml"
          ? ["saml-user-attribute-idp-mapper", "hardcoded-attribute-idp-mapper"]
          : ["oidc-user-attribute-idp-mapper", "oidc-role-idp-mapper", "hardcoded-attribute-idp-mapper"];
        return json(Object.fromEntries(types.map((t) => [t, { id: t }])));
      }
      if (seg[3] === "mappers") {
        const list = this.idpMappers.get(a)!;
        if (seg.length === 4 && m === "GET") return json(structuredClone(list));
        if (seg.length === 4 && m === "POST") {
          if (!b.identityProviderAlias) return err(409, "conflict");
          if (list.some((x) => x.name === b.name)) {
            return err(400, `Failed to add mapper '${b.name}' to identity provider [${p.providerId}].`);
          }
          list.push({ ...b, id: fakeId() }); // Keycloak accepts any mapper type here.
          return created(`${this.base}/x`);
        }
        const mapper = list.find((x) => x.id === seg[4]);
        if (!mapper) return json({ error: "not found" }, 404);
        if (m === "PUT") {
          if (!b.id) return json({ error: "unknown_error" }, 500);
          mapper.config = b.config; // The whole config is replaced.
        }
        if (m === "DELETE") this.idpMappers.set(a, list.filter((x) => x !== mapper));
        return json(null, 204);
      }
    }

    // ---- user federation
    if (seg[0] === "components") {
      if (seg.length === 1 && m === "GET") {
        const list = [...this.components.values()].filter((c) =>
          (!q.get("type") || c.providerType === q.get("type")) &&
          (q.get("parent") ? c.parentId === q.get("parent") : c.parentId === "realm-demo") &&
          (!q.get("name") || c.name === q.get("name"))
        );
        return json(list.map((c) => this.#component(c)));
      }
      if (seg.length === 1 && m === "POST") {
        const known = b.providerType === USER_STORAGE
          ? ["ldap", "kerberos"]
          : b.providerType === LDAP_MAPPER
          ? FAKE_MAPPER_TYPES.map((t) => t.id)
          : [];
        if (!known.includes(String(b.providerId))) {
          return json({ error: "Invalid provider type or no such provider" }, 400);
        }
        const cfg = structuredClone((b.config ?? {}) as Record<string, string[]>);
        if (b.providerId === "ldap" && !cfg.editMode?.length) return err(400, "Edit Mode is mandatory");
        if (b.providerType === LDAP_MAPPER) {
          const t = FAKE_MAPPER_TYPES.find((x) => x.id === b.providerId)!;
          for (const prop of t.properties.filter((x) => x.required || x.name === "mode")) {
            if (!cfg[prop.name]?.length) return err(400, `Missing configuration for ${prop.label}`);
          }
        }
        const id = fakeId();
        if (cfg.bindCredential?.length) {
          this.componentSecrets.set(id, cfg.bindCredential[0]);
          delete cfg.bindCredential;
        }
        this.components.set(id, {
          id,
          name: b.name,
          providerId: b.providerId,
          providerType: b.providerType,
          parentId: b.parentId ?? "realm-demo",
          config: cfg,
        });
        if (b.providerId === "ldap") this.#defaultMappers(id);
        return created(`${this.base}/admin/realms/demo/components/${id}`);
      }
      const c = this.components.get(seg[1]);
      if (!c) return json({ error: "Could not find component" }, 404);
      if (seg[2] === "sub-component-types") return json(FAKE_MAPPER_TYPES);
      if (m === "GET") return json(this.#component(c));
      if (m === "DELETE") {
        for (const [id, x] of this.components) if (x.parentId === c.id) this.components.delete(id);
        for (const [id, u] of this.users) if (u.federationLink === c.id) this.users.delete(id);
        this.components.delete(String(c.id));
        this.componentSecrets.delete(String(c.id));
        return json(null, 204);
      }
      if (m === "PUT") {
        // Keycloak merges config key by key (an empty list removes a key), keeps a masked password,
        // and saves the change before it fails on a missing providerId or providerType.
        const cfg = c.config as Record<string, string[]>;
        for (const [k, v] of Object.entries((b.config ?? {}) as Record<string, string[]>)) {
          if (!v.length) {
            delete cfg[k];
            if (k === "bindCredential") this.componentSecrets.delete(String(c.id));
          } else if (k === "bindCredential") {
            if (v[0] !== "**********") this.componentSecrets.set(String(c.id), v[0]);
          } else cfg[k] = v;
        }
        if (cfg.bindCredential === undefined && !this.componentSecrets.has(String(c.id))) delete cfg.bindCredential;
        if (b.name) c.name = b.name;
        if (!b.providerType || !b.providerId) {
          return json(
            { error: "unknown_error", error_description: "For more on this error consult the server log." },
            500,
          );
        }
        return json(null, 204);
      }
    }
    if (path === "/testLDAPConnection" && m === "POST") {
      const d = this.directory;
      // Keycloak swaps the stored password in for the mask only while the URL is the stored one.
      const stored = b.componentId ? this.components.get(String(b.componentId)) : undefined;
      const storedUrl = ((stored?.config as Obj | undefined)?.connectionUrl as string[] | undefined)?.[0];
      const pw = b.bindCredential === "**********" && stored && storedUrl === b.connectionUrl
        ? this.componentSecrets.get(String(b.componentId))
        : b.bindCredential;
      if (!/^ldaps?:\/\//.test(String(b.connectionUrl))) return err(400, "MalformedURL");
      if (b.connectionUrl !== d.url) return err(400, "UnknownHost");
      if (b.action === "testAuthentication" && (b.bindDn !== d.bindDn || pw !== d.password)) {
        return err(400, "AuthenticationFailure");
      }
      return json(null, 204);
    }
    if (seg[0] === "user-storage") {
      const c = this.components.get(seg[1]);
      if (!c) return json({ error: "Could not find component" }, 404);
      const cfg = c.config as Record<string, string[]>;
      if (seg[2] === "unlink-users") {
        for (const u of this.users.values()) if (u.federationLink === c.id) u.federationLink = null;
        return json(null, 204);
      }
      if (seg[2] === "sync") {
        if (cfg.enabled?.[0] === "false" || cfg.importEnabled?.[0] === "false") {
          return json({
            ignored: true,
            added: 0,
            updated: 0,
            removed: 0,
            failed: 0,
            status: "Synchronization ignored as it's already in progress",
          });
        }
        let added = 0, updated = 0, failed = 0;
        for (const name of this.directory.users) {
          const u = [...this.users.values()].find((x) => x.username === name);
          if (!u) {
            this.addUser(name, { federationLink: c.id });
            added++;
          } else if (u.federationLink === c.id) updated++;
          else failed++;
        }
        return json({
          ignored: false,
          added,
          updated,
          removed: 0,
          failed,
          status: `${added} imported users, ${updated} updated users`,
        });
      }
      if (seg[2] === "mappers") {
        const mp = this.components.get(seg[3]);
        if (!mp || mp.parentId !== c.id) return json({ error: "Mapper model not found" }, 404);
        return json({
          ignored: false,
          added: 1,
          updated: 0,
          removed: 0,
          failed: 0,
          status: "1 imported groups, 0 updated groups, 0 removed groups",
        });
      }
    }

    // ---- users
    if (seg[0] === "users") {
      if (seg.length === 1 && m === "GET") {
        // Keycloak answers a plain listing by also searching each enabled, importing LDAP provider,
        // importing every directory user it finds.
        if (!["username", "email", "search", "idpAlias", "q"].some((k) => q.has(k))) {
          for (const c of this.components.values()) {
            const cfg = c.config as Record<string, string[]>;
            if (c.providerId !== "ldap" || cfg.enabled?.[0] === "false" || cfg.importEnabled?.[0] === "false") continue;
            for (const name of this.directory.users) {
              if (![...this.users.values()].some((u) => u.username === name)) {
                this.addUser(name, { federationLink: c.id });
              }
            }
          }
        }
        let list = [...this.users.values()];
        const exact = q.get("exact") === "true";
        if (q.get("username")) {
          const n = q.get("username")!.toLowerCase();
          list = list.filter((u) => (exact ? u.username === n : String(u.username).includes(n)));
        }
        if (q.get("email")) list = list.filter((u) => String(u.email).toLowerCase() === q.get("email")!.toLowerCase());
        if (q.get("search")) {
          // Keycloak: a bare term matches as a prefix; * is a wildcard.
          const term = q.get("search")!;
          const re = new RegExp(
            `^${term.split("*").map((p) => p.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}${
              term.includes("*") ? "" : ".*"
            }$`,
          );
          list = list.filter((u) => re.test(String(u.username)));
        }
        if (q.get("enabled")) list = list.filter((u) => String(u.enabled) === q.get("enabled"));
        if (q.get("idpAlias")) {
          const ids = this.idpLinks.get(q.get("idpAlias")!) ?? [];
          list = list.filter((u) => ids.includes(String(u.id)));
        }
        return page(list);
      }
      if (seg.length === 1 && m === "POST") {
        if ([...this.users.values()].some((u) => u.username === b.username)) {
          return err(409, "User exists with same username");
        }
        const { credentials: _c, ...rest } = b;
        const u = this.addUser(String(b.username), {
          email: null,
          ...rest,
          attributes: this.#keptAttributes(rest.attributes),
        });
        if (Array.isArray(_c) && _c.some((c) => (c as Obj).temporary)) u.requiredActions = ["UPDATE_PASSWORD"];
        return created(`${this.base}/admin/realms/demo/users/${u.id}`);
      }
      const u = this.users.get(seg[1]);
      if (!u) return json({ error: "User not found" }, 404);
      if (seg.length === 2) {
        if (m === "GET") return json(structuredClone(u));
        if (m === "DELETE") {
          this.users.delete(seg[1]);
          return json(null, 204);
        }
        if (m === "PUT") {
          // Keycloak 24+: the whole user is replaced; leaving a field out clears it.
          for (const k of ["email", "firstName", "lastName"]) u[k] = b[k] ?? null;
          for (const k of ["enabled", "emailVerified", "requiredActions", "username"]) if (k in b) u[k] = b[k];
          u.attributes = this.#keptAttributes(b.attributes);
          return json(null, 204);
        }
      }
      if (seg[2] === "groups") {
        const set = this.memberships.get(String(u.id)) ?? new Set<string>();
        this.memberships.set(String(u.id), set);
        if (seg.length === 3) return json([...set].map((id) => this.groups.get(id)!).filter(Boolean));
        if (m === "PUT") set.add(seg[3]);
        if (m === "DELETE") set.delete(seg[3]);
        return json(null, 204);
      }
      if (seg[2] === "sessions") return json([]);
      if (seg[2] === "logout" || seg[2] === "reset-password" || seg[2] === "execute-actions-email") {
        if (seg[2] === "reset-password" && (b as Obj).temporary) u.requiredActions = ["UPDATE_PASSWORD"];
        return json(null, 204);
      }
      if (seg[2] === "role-mappings") return this.#roleMappings(`users/${u.id}`, seg.slice(3), m, b);
    }

    // ---- groups
    if (seg[0] === "group-by-path") {
      const p = "/" + seg.slice(1).join("/");
      const g = [...this.groups.values()].find((x) => x.path === p);
      return g ? json(this.#groupView(g)) : json({ error: "Group path does not exist" }, 404);
    }
    if (seg[0] === "groups") {
      if (seg.length === 1 && m === "GET") {
        const top = [...this.groups.values()].filter((g) => !g.parentId).map((g) => this.#groupView(g));
        return page(top);
      }
      if (seg.length === 1 && m === "POST") {
        if ([...this.groups.values()].some((g) => !g.parentId && g.name === b.name)) {
          return err(409, `Top level group named '${b.name}' already exists.`);
        }
        const g = this.addGroup(String(b.name), undefined, { attributes: b.attributes ?? {} });
        return created(`${this.base}/admin/realms/demo/groups/${g.id}`);
      }
      const g = this.groups.get(seg[1]);
      if (!g) return json({ error: "Could not find group by id" }, 404);
      if (seg.length === 2) {
        if (m === "GET") return json(this.#groupView(g));
        if (m === "DELETE") {
          this.groups.delete(seg[1]);
          return json(null, 204);
        }
        if (m === "PUT") {
          if (!b.name) return err(400, "Group name is missing");
          g.name = b.name;
          g.attributes = b.attributes ?? {};
          return json(null, 204);
        }
      }
      if (seg[2] === "children") {
        if (m === "POST") {
          const c = this.addGroup(String(b.name), g, { attributes: b.attributes ?? {} });
          return created(`${this.base}/admin/realms/demo/groups/${c.id}`);
        }
        return page([...this.groups.values()].filter((c) => c.parentId === g.id).map((c) => this.#groupView(c)));
      }
      if (seg[2] === "members") {
        return page([...this.users.values()].filter((u) => this.memberships.get(String(u.id))?.has(String(g.id))));
      }
      if (seg[2] === "role-mappings") return this.#roleMappings(`groups/${g.id}`, seg.slice(3), m, b);
    }

    // ---- roles and clients
    if (seg[0] === "roles") {
      if (seg.length === 1 && m === "GET") return page([...this.roles.values()]);
      if (seg.length === 1 && m === "POST") {
        if (this.roles.has(String(b.name))) return err(409, `Role with name ${b.name} already exists`);
        this.addRole(String(b.name), { description: b.description ?? null });
        return created(`${this.base}/admin/realms/demo/roles/${b.name}`);
      }
      const r = this.roles.get(seg[1]);
      if (!r) return json({ error: "Could not find role" }, 404);
      if (seg[2] === "composites" && m === "POST") {
        r.composite = true;
        r.composites = (b as unknown as Obj[]).map((x) => x.id);
        return json(null, 204);
      }
      return json(r);
    }
    if (seg[0] === "roles-by-id") {
      const r = this.#allRoles().find((x) => x.id === seg[1]);
      if (!r) return json({ error: "Could not find role" }, 404);
      if (m === "DELETE") {
        this.roles.delete(String(r.name));
        return json(null, 204);
      }
      if (seg[2] === "composites" && m === "POST") {
        r.composite = true;
        r.composites = [
          ...((r.composites as string[] | undefined) ?? []),
          ...(b as unknown as Obj[]).map((x) => String(x.id)),
        ];
        return json(null, 204);
      }
      if (seg[2] === "composites") {
        const ids = (r.composites as string[] | undefined) ?? [];
        return json(this.#allRoles().filter((x) => ids.includes(String(x.id))));
      }
      return json(r);
    }
    if (seg[0] === "client-scopes") return json(this.clientScopes);
    if (seg[0] === "clients") {
      const view = ({ roles: _r, ...c }: Obj & { roles: unknown }) => structuredClone(c);
      if (seg.length === 1 && m === "GET") {
        const want = q.get("clientId");
        const fuzzy = q.get("search") === "true";
        return page(
          [...this.clients.values()].filter((c) =>
            !want || (fuzzy ? String(c.clientId).includes(want) : c.clientId === want)
          ).map(view),
        );
      }
      if (seg.length === 1 && m === "POST") {
        if ([...this.clients.values()].some((c) => c.clientId === b.clientId)) {
          return err(409, `Client ${b.clientId} already exists`);
        }
        const { clientId, ...rest } = b;
        const c = this.addClient(String(clientId), [], rest);
        return created(`${this.base}/admin/realms/demo/clients/${c.id}`);
      }
      const c = this.clients.get(seg[1]);
      if (!c) return json({ error: "Could not find client" }, 404);
      if (seg.length === 2) {
        if (m === "GET") return json(view(c));
        if (m === "DELETE") {
          this.clients.delete(seg[1]);
          return json(null, 204);
        }
        if (m === "PUT") {
          // Keycloak applies the fields sent; attributes are merged key by key, and empty ones removed.
          const { attributes, ...rest } = b;
          Object.assign(c, rest);
          c.attributes = Object.fromEntries(
            Object.entries({ ...(c.attributes as Obj), ...(attributes as Obj ?? {}) }).filter(([, v]) => v !== ""),
          );
          return json(null, 204);
        }
      }
      if (seg[2] === "client-secret") {
        if (m === "POST") c.secret = `rotated-${fakeId()}`;
        return json({ type: "secret", value: c.secret });
      }
      if (seg[2] === "service-account-user") {
        if (!c.serviceAccountsEnabled) return err(400, `Service account not enabled for the client '${c.clientId}'`);
        const u = [...this.users.values()].find((x) => x.username === `service-account-${c.clientId}`) ??
          this.addUser(`service-account-${c.clientId}`, { email: null });
        return json(u);
      }
      if (seg[2] === "default-client-scopes" || seg[2] === "optional-client-scopes") {
        const key = seg[2] === "default-client-scopes" ? "defaultClientScopes" : "optionalClientScopes";
        const other = key === "defaultClientScopes" ? "optionalClientScopes" : "defaultClientScopes";
        const scope = this.clientScopes.find((x) => x.id === seg[3]);
        if (!scope) return json({ error: "Client scope not found" }, 404);
        const list = c[key] as string[];
        if (m === "PUT" && !list.includes(String(scope.name)) && !(c[other] as string[]).includes(String(scope.name))) {
          list.push(String(scope.name)); // Keycloak ignores a scope the client already has the other way.
        }
        if (m === "DELETE") c[key] = list.filter((n) => n !== scope.name);
        return json(null, 204);
      }
      if (seg[2] === "protocol-mappers") {
        const mappers = (c.protocolMappers ??= []) as Obj[];
        if (seg.length === 4 && m === "POST") {
          if (mappers.some((x) => x.name === b.name)) return err(409, "Protocol mapper exists with same name");
          if (!this.mapperTypes.has(String(b.protocolMapper))) {
            return json({ error: "ProtocolMapper provider not found" }, 404);
          }
          // Keycloak adds default settings on create.
          mappers.push({ ...b, id: fakeId(), config: { "introspection.token.claim": "true", ...(b.config as Obj) } });
          return created(`${this.base}/x`);
        }
        const mapper = mappers.find((x) => x.id === seg[4]);
        if (!mapper) return json({ error: "Model not found" }, 404);
        if (m === "PUT") {
          if (!b.id) return json({ error: "unknown_error" }, 500);
          mapper.config = b.config; // The whole config is replaced.
        }
        if (m === "DELETE") c.protocolMappers = mappers.filter((x) => x !== mapper);
        return json(null, 204);
      }
      if (seg[2] === "roles") {
        if (seg.length === 3) return page([...c.roles.values()]);
        const r = c.roles.get(seg[3]);
        return r ? json(r) : json({ error: "Could not find role" }, 404);
      }
    }
    if (seg[0] === "events" || seg[0] === "admin-events") return page([]);
    if (seg[0] === "partial-export") return json({ realm: "demo", groups: [], roles: { realm: [] } });
    return json({ error: `fake server has no route for ${m} ${path}` }, 501);
  };

  #keptAttributes(attrs: unknown): Obj {
    if (!attrs || typeof attrs !== "object") return {};
    const policy = this.profile.unmanagedAttributePolicy;
    if (policy === "ENABLED" || policy === "ADMIN_EDIT") return { ...(attrs as Obj) };
    const declared = new Set((this.profile.attributes as Obj[]).map((a) => a.name));
    return Object.fromEntries(Object.entries(attrs as Obj).filter(([k]) => declared.has(k)));
  }

  #roleMappings(key: string, rest: string[], m: string, b: unknown): Response {
    if (rest.length === 0) return json(this.#mappingsOf(key));
    if (rest[rest.length - 1] === "composite") {
      // Effective roles: direct ones plus those of the user's groups (no composite expansion here).
      const ids = new Set(this.mappings.get(key) ?? []);
      for (const gid of this.memberships.get(key.split("/")[1]) ?? []) {
        for (const id of this.mappings.get(`groups/${gid}`) ?? []) ids.add(id);
      }
      const container = rest[0] === "clients" ? rest[1] : "realm-demo";
      return json(this.#allRoles().filter((r) => ids.has(String(r.id)) && r.containerId === container));
    }
    const set = this.mappings.get(key) ?? new Set<string>();
    this.mappings.set(key, set);
    for (const r of (b as Obj[]) ?? []) {
      if (m === "POST") set.add(String(r.id));
      if (m === "DELETE") set.delete(String(r.id));
    }
    return json(null, 204);
  }
}
