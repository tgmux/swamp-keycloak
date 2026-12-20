import { assert, assertEquals, assertRejects, assertStringIncludes } from "@std/assert";
import { createModelTestContext, withMockedFetch } from "@swamp-club/swamp-testing";
import { behavior } from "./identity.ts";
import { behavior as realmBehavior } from "./realm.ts";
import { behavior as clientsBehavior } from "./clients.ts";
import { behavior as idpBehavior } from "./identity_providers.ts";
import { behavior as federationBehavior } from "./user_federation.ts";
import { behavior as authBehavior } from "./authentication.ts";
import { GlobalArgsSchema } from "./_lib/common.ts";
import { FakeKeycloak } from "./_lib/fake_server_test_util.ts";

const globalArgs = GlobalArgsSchema.parse({
  url: "https://sso.example.com",
  realm: "demo",
  clientId: "swamp",
  clientSecret: "test-client-secret",
  maxRetries: 0,
});

// deno-lint-ignore no-explicit-any
type AnyMethod = { arguments: { parse: (a: unknown) => any }; execute: (args: any, ctx: any) => Promise<unknown> };
const methods = behavior.methods as unknown as Record<string, AnyMethod>;

async function run(server: FakeKeycloak, method: string, args: Record<string, unknown> = {}, ga = globalArgs) {
  const t = createModelTestContext({ globalArgs: ga, methodName: method });
  const parsed = methods[method].arguments.parse(args);
  const { calls } = await withMockedFetch(server.handle, () => methods[method].execute(parsed, t.context));
  return { ...t, calls };
}

/** The resources a run wrote, each checked against its resource schema (strictly: no extra fields). */
function written(t: { getWrittenResources: () => Array<{ specName: string; name: string; data: unknown }> }) {
  // deno-lint-ignore no-explicit-any
  const specs = behavior.resources as Record<string, { schema: any }>;
  return t.getWrittenResources().map((r) => {
    specs[r.specName].schema.strict().parse(r.data);
    return { spec: r.specName, name: r.name, data: r.data as Record<string, unknown> };
  });
}

Deno.test("no method argument shares a name with a global argument", () => {
  // swamp routes --input values between global and method arguments by name,
  // so a shared name could, say, send the admin password as a user's password.
  const globals = new Set(Object.keys(GlobalArgsSchema.shape));
  for (const b of [behavior, realmBehavior, clientsBehavior, idpBehavior, federationBehavior, authBehavior]) {
    for (const [name, m] of Object.entries(b.methods as Record<string, { arguments: { shape: object } }>)) {
      const clash = Object.keys(m.arguments.shape).filter((k) => globals.has(k));
      assertEquals(clash, [], `${b.type} ${name} reuses global argument name(s)`);
    }
  }
});

// ------------------------------------------------------------------ users

Deno.test("create_user creates the user, joins groups, and never records the password", async () => {
  const server = new FakeKeycloak();
  server.addGroup("eng");
  const t = await run(server, "create_user", {
    user: "alice",
    email: "alice@example.com",
    initialPassword: "very-secret-pw",
    groups: ["/eng"],
  });
  const [rec] = written(t);
  assertEquals(rec.spec, "user");
  assertEquals(rec.name, "user-alice");
  assertEquals(rec.data.groups, ["/eng"]);
  assertEquals(rec.data.requiredActions, ["UPDATE_PASSWORD"]);
  assert(!JSON.stringify(t.getWrittenResources()).includes("very-secret-pw"));
  const post = server.bodies.find((b) => b.line.endsWith("/users"))!.body as Record<string, unknown>;
  assertEquals(post.credentials, [{ type: "password", value: "very-secret-pw", temporary: true }]);
});

Deno.test("create_user leaves an existing user alone and warns about differences", async () => {
  const server = new FakeKeycloak();
  server.addUser("alice", { email: "other@example.com", enabled: false });
  const t = await run(server, "create_user", { user: "alice", email: "alice@example.com" });
  assertEquals(server.writes().filter((w) => !w.includes("/token")), []);
  const warnings = t.getLogsByLevel("warning").map((l) => l.message).join("\n");
  assertStringIncludes(warnings, "different email");
  assertStringIncludes(warnings, "disabled");
});

Deno.test("create_user refuses attributes the user profile would drop", async () => {
  const server = new FakeKeycloak();
  await assertRejects(
    () => run(server, "create_user", { user: "bob", attributes: { dept: ["eng"] } }),
    Error,
    "silently drop attribute(s) dept",
  );
  server.profile.unmanagedAttributePolicy = "ADMIN_EDIT";
  const t = await run(server, "create_user", { user: "bob", attributes: { dept: ["eng"] } });
  assertEquals(written(t)[0].data.attributes, { dept: ["eng"] });
});

Deno.test("update_user sends the whole user back, so other fields survive", async () => {
  const server = new FakeKeycloak();
  server.addUser("carol", { firstName: "Carol", attributes: {} });
  const t = await run(server, "update_user", { user: "carol", lastName: "Jones" });
  const data = written(t)[0].data;
  assertEquals(data.email, "carol@example.com");
  assertEquals(data.firstName, "Carol");
  assertEquals(data.lastName, "Jones");
});

Deno.test("update_user needs something to change", async () => {
  const server = new FakeKeycloak();
  server.addUser("carol");
  await assertRejects(() => run(server, "update_user", { user: "carol" }), Error, "Nothing to update");
});

Deno.test("users are found by id, username and unique email", async () => {
  const server = new FakeKeycloak();
  const u = server.addUser("dave");
  for (const ref of [String(u.id), "dave", "dave@example.com"]) {
    const t = await run(server, "get_user", { user: ref });
    assertEquals(written(t)[0].data.id, u.id);
  }
  await assertRejects(() => run(server, "get_user", { user: "nobody" }), Error, 'user "nobody" not found');
});

Deno.test("disable_user refuses the account the definition signs in as", async () => {
  const server = new FakeKeycloak();
  const admin = server.addUser("admin");
  server.tokenClaims = { sub: admin.id, preferred_username: "admin", azp: "admin-cli" };
  const ga = GlobalArgsSchema.parse({ ...globalArgs, realm: "demo", authRealm: "demo" });
  await assertRejects(() => run(server, "disable_user", { user: "admin" }, ga), Error, "signs in as");
  const t = await run(server, "disable_user", { user: "admin", allowSelf: true }, ga);
  assertEquals(written(t)[0].data.enabled, false);
});

Deno.test("disable_user also refuses when the token is lightweight (no sub or username claims)", async () => {
  // Keycloak 25+ gives admin-cli lightweight tokens; the guard must still recognise the account.
  const server = new FakeKeycloak();
  server.addUser("admin");
  server.tokenClaims = { azp: "admin-cli" };
  const ga = GlobalArgsSchema.parse({
    url: "https://sso.example.com",
    realm: "demo",
    authRealm: "demo",
    username: "Admin",
    password: "admin-password",
    maxRetries: 0,
  });
  await assertRejects(() => run(server, "disable_user", { user: "admin" }, ga), Error, "signs in as");
  await assertRejects(() => run(server, "delete_user", { user: "admin", confirm: "admin" }, ga), Error, "signs in as");
  // A service account is recognised by its service-account-<clientId> name.
  server.addUser("service-account-swamp");
  const svc = GlobalArgsSchema.parse({ ...globalArgs, authRealm: "demo" });
  await assertRejects(() => run(server, "logout_user", { user: "service-account-swamp" }, svc), Error, "signs in as");
});

Deno.test("disable_user then enable_user, each a no-op the second time", async () => {
  const server = new FakeKeycloak();
  server.addUser("erin");
  const adminWrites = () => server.writes().filter((w) => !w.includes("/token"));
  await run(server, "disable_user", { user: "erin" });
  const before = adminWrites().length;
  await run(server, "disable_user", { user: "erin" });
  assertEquals(adminWrites().length, before);
  const t = await run(server, "enable_user", { user: "erin" });
  assertEquals(written(t)[0].data.enabled, true);
});

Deno.test("delete_user needs confirm to repeat the username", async () => {
  const server = new FakeKeycloak();
  server.addUser("frank");
  await assertRejects(() => run(server, "delete_user", { user: "frank" }), Error, 'confirm: "frank"');
  await assertRejects(() => run(server, "delete_user", { user: "frank", confirm: "fran" }), Error, "Refusing");
  const t = await run(server, "delete_user", { user: "frank", confirm: "frank" });
  assertEquals(written(t)[0].spec, "deletion");
  assertEquals(server.users.size, 0);
});

// ------------------------------------------------------------------ groups

Deno.test("create_group needs existing parents unless createParents", async () => {
  const server = new FakeKeycloak();
  await assertRejects(() => run(server, "create_group", { path: "/eng/platform" }), Error, "createParents");
  const t = await run(server, "create_group", { path: "/eng/platform", createParents: true });
  assertEquals(written(t)[0].data.path, "/eng/platform");
  assertEquals(written(t)[0].name, "group-eng.platform");
  assertEquals([...server.groups.values()].map((g) => g.path).sort(), ["/eng", "/eng/platform"]);
});

Deno.test("update_group sends the name along with new attributes", async () => {
  const server = new FakeKeycloak();
  server.addGroup("eng", undefined, { attributes: { a: ["1"] } });
  const t = await run(server, "update_group", { group: "eng", attributes: { b: ["2"] } });
  assertEquals(written(t)[0].data.attributes, { a: ["1"], b: ["2"] });
});

Deno.test("list_groups walks subgroups and filters by name", async () => {
  const server = new FakeKeycloak();
  const eng = server.addGroup("eng");
  const platform = server.addGroup("platform", eng);
  server.addGroup("sre", platform);
  server.addGroup("sales");
  const all = written(await run(server, "list_groups"))[0].data;
  assertEquals((all.groups as Array<{ path: string }>).map((g) => g.path), [
    "/eng",
    "/sales",
    "/eng/platform",
    "/eng/platform/sre",
  ]);
  const under = written(await run(server, "list_groups", { under: "/eng" }))[0].data;
  assertEquals((under.groups as Array<{ path: string }>).map((g) => g.path), ["/eng/platform", "/eng/platform/sre"]);
  const limited = written(await run(server, "list_groups", { limit: 2 }))[0].data;
  assertEquals(limited.truncated, true);
});

Deno.test("add_user_to_group and remove_user_from_group are idempotent", async () => {
  const server = new FakeKeycloak();
  server.addUser("gina");
  server.addGroup("eng");
  let t = await run(server, "add_user_to_group", { user: "gina", group: "/eng" });
  assertEquals(written(t)[0].data.groups, ["/eng"]);
  const puts = server.writes().filter((w) => w.startsWith("PUT")).length;
  await run(server, "add_user_to_group", { user: "gina", group: "/eng" });
  assertEquals(server.writes().filter((w) => w.startsWith("PUT")).length, puts);
  t = await run(server, "remove_user_from_group", { user: "gina", group: "/eng" });
  assertEquals(written(t)[0].data.groups, []);
});

// ------------------------------------------------------------------ roles

Deno.test("grant_roles sends only missing roles, and revoke_roles removes them", async () => {
  const server = new FakeKeycloak();
  server.addUser("hank");
  server.addRole("app-admin");
  let t = await run(server, "grant_roles", {
    user: "hank",
    realmRoles: ["app-admin"],
    clientRoles: { "realm-management": ["view-users"] },
  });
  assertEquals(written(t)[0].data.realmRoles, ["app-admin"]);
  assertEquals(written(t)[0].data.clientRoles, { "realm-management": ["view-users"] });
  const posts = server.writes().filter((w) => w.includes("role-mappings")).length;
  await run(server, "grant_roles", { user: "hank", realmRoles: ["app-admin"] });
  assertEquals(server.writes().filter((w) => w.includes("role-mappings")).length, posts);
  t = await run(server, "revoke_roles", { user: "hank", clientRoles: { "realm-management": ["view-users"] } });
  assertEquals(written(t)[0].data.clientRoles, {});
});

Deno.test("grant_roles lists every role that does not exist", async () => {
  const server = new FakeKeycloak();
  server.addGroup("eng");
  const e = await assertRejects(
    () =>
      run(server, "grant_roles", { group: "/eng", realmRoles: ["nope", "nada"], clientRoles: { account: ["zip"] } }),
    Error,
  );
  assertStringIncludes(e.message, "realm role nope");
  assertStringIncludes(e.message, "realm role nada");
  assertStringIncludes(e.message, "account client role zip");
});

Deno.test("grant_roles needs exactly one of user and group", async () => {
  const server = new FakeKeycloak();
  await assertRejects(() => run(server, "grant_roles", { realmRoles: ["x"] }), Error, "either user or group");
  await assertRejects(
    () => run(server, "grant_roles", { user: "a", group: "b", realmRoles: ["x"] }),
    Error,
    "either user or group",
  );
});

Deno.test("create_role makes a composite role and records what it includes", async () => {
  const server = new FakeKeycloak();
  server.addRole("viewer");
  const t = await run(server, "create_role", {
    name: "app-admin",
    composites: { realmRoles: ["viewer"], clientRoles: { account: ["view-profile"] } },
  });
  const data = written(t)[0].data;
  assertEquals(data.composite, true);
  assertEquals(data.composites, { realm: ["viewer"], client: { account: ["view-profile"] } });
  assertEquals(written(t)[0].name, "role-realm.app%2Dadmin");
});

Deno.test("a 401 gets one retry with a new token", async () => {
  const server = new FakeKeycloak();
  server.addUser("ivy");
  server.expireNextToken = true;
  const t = await run(server, "get_user", { user: "ivy" });
  assertEquals(written(t)[0].data.username, "ivy");
  assertEquals(server.tokensIssued, 2);
});

Deno.test("records never contain the client secret", async () => {
  const server = new FakeKeycloak();
  server.addUser("jo");
  const t = await run(server, "get_user", { user: "jo" });
  assert(!JSON.stringify(t.getWrittenResources()).includes("test-client-secret"));
  assert(!JSON.stringify(t.getLogs()).includes("test-client-secret"));
});

// ------------------------------------------------------------------ regressions from review

/** Definition settings that sign in to the demo realm itself as `username`, with a lightweight token. */
function selfArgs(server: FakeKeycloak, username: string) {
  server.tokenClaims = { azp: "admin-cli" };
  return GlobalArgsSchema.parse({
    url: "https://sso.example.com",
    realm: "demo",
    authRealm: "demo",
    username,
    password: "admin-password",
    maxRetries: 0,
  });
}

Deno.test("the self guard recognises an email login", async () => {
  const server = new FakeKeycloak();
  server.addUser("admin", { email: "boss@example.com" });
  const ga = selfArgs(server, "boss@example.com");
  await assertRejects(() => run(server, "disable_user", { user: "admin" }, ga), Error, "signs in as");
});

Deno.test("update_user refuses to change the signed-in account's login or required actions", async () => {
  const server = new FakeKeycloak();
  server.addUser("admin");
  const ga = selfArgs(server, "admin");
  await assertRejects(
    () => run(server, "update_user", { user: "admin", newUsername: "root" }, ga),
    Error,
    "signs in as",
  );
  await assertRejects(
    () => run(server, "update_user", { user: "admin", requiredActions: ["UPDATE_PASSWORD"] }, ga),
    Error,
    "signs in as",
  );
  const t = await run(server, "update_user", { user: "admin", firstName: "Ada" }, ga);
  assertEquals(written(t)[0].data.firstName, "Ada");
});

Deno.test("group and role changes that would strip the signed-in account are refused", async () => {
  const server = new FakeKeycloak();
  const admin = server.addUser("admin");
  const admins = server.addGroup("admins");
  const ops = server.addGroup("ops", admins);
  server.memberships.set(String(admin.id), new Set([String(ops.id)]));
  const role = server.addRole("ops-admin");
  server.mappings.set(`groups/${ops.id}`, new Set([String(role.id)]));
  const ga = selfArgs(server, "admin");
  await assertRejects(
    () => run(server, "remove_user_from_group", { user: "admin", group: "/admins/ops" }, ga),
    Error,
    "signs in as",
  );
  await assertRejects(
    () => run(server, "delete_group", { group: "/admins", confirm: "/admins" }, ga),
    Error,
    "gets roles through it",
  );
  await assertRejects(
    () => run(server, "revoke_roles", { group: "/admins/ops", realmRoles: ["ops-admin"] }, ga),
    Error,
    "gets roles through it",
  );
  await assertRejects(
    () => run(server, "delete_role", { name: "ops-admin", confirm: "ops-admin" }, ga),
    Error,
    "holds it",
  );
  // With a master-realm admin managing demo, none of these touch the definition's own account.
  await run(server, "delete_role", { name: "ops-admin", confirm: "ops-admin" });
});

Deno.test("create_user on a rerun adds the groups an interrupted run did not", async () => {
  const server = new FakeKeycloak();
  server.addGroup("eng");
  server.addGroup("ops");
  server.addUser("kim");
  const t = await run(server, "create_user", { user: "kim", groups: ["/eng", "/ops"] });
  assertEquals(written(t)[0].data.groups, ["/eng", "/ops"]);
});

Deno.test("create_user finds an existing user stored under their email (email as username)", async () => {
  const server = new FakeKeycloak();
  server.addUser("lee@example.com", { email: "lee@example.com" });
  await run(server, "create_user", { user: "lee", email: "Lee@example.com" });
  assertEquals(server.writes().filter((w) => w.startsWith("POST /admin/realms/demo/users")), []);
});

Deno.test("create_role on a rerun adds missing composites", async () => {
  const server = new FakeKeycloak();
  server.addRole("viewer");
  server.addRole("app-admin");
  const t = await run(server, "create_role", { name: "app-admin", composites: { realmRoles: ["viewer"] } });
  assertEquals(written(t)[0].data.composites, { realm: ["viewer"], client: {} });
});

Deno.test("deletion records of a realm role and a client role never share a name", async () => {
  const server = new FakeKeycloak();
  server.addRole("account/view-profile");
  const a = await run(server, "delete_role", { name: "account/view-profile", confirm: "account/view-profile" });
  const b = await run(server, "delete_role", { name: "view-profile", client: "account", confirm: "view-profile" });
  assert(written(a)[0].name !== written(b)[0].name);
});

Deno.test("list_users matches the search text anywhere, not just as a prefix", async () => {
  const server = new FakeKeycloak();
  server.addUser("john.smith");
  const t = await run(server, "list_users", { search: "smith" });
  assertEquals(written(t)[0].data.count, 1);
  assert(server.log.some((l) => l.includes("search=*smith*")));
});

Deno.test("list_groups search walks the tree itself and finds deep matches", async () => {
  const server = new FakeKeycloak();
  const org = server.addGroup("org");
  for (let i = 0; i < 150; i++) server.addGroup(`team-x${i}`, org);
  const t = await run(server, "list_groups", { search: "x" });
  assertEquals(written(t)[0].data.count, 150);
  assertEquals(written(t)[0].data.truncated, false);
  assert(!server.log.some((l) => l.includes("/groups?") && l.includes("search=")));
});

Deno.test("an unreadable user profile stops attribute changes instead of risking a silent drop", async () => {
  const server = new FakeKeycloak();
  server.profileStatus = 403;
  await assertRejects(() => run(server, "create_user", { user: "max", attributes: { dept: ["x"] } }), Error, "403");
  server.profileStatus = 404; // Before Keycloak 24: no user profile, every attribute is kept.
  server.profile.unmanagedAttributePolicy = "ENABLED";
  await run(server, "create_user", { user: "max", attributes: { dept: ["x"] } });
});
