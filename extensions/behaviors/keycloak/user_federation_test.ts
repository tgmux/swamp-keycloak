import { assert, assertEquals, assertRejects } from "@std/assert";
import { createModelTestContext, withMockedFetch } from "@swamp-club/swamp-testing";
import { behavior } from "./user_federation.ts";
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
  await withMockedFetch(server.handle, () => methods[method].execute(parsed, t.context));
  return t;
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

const writes = (server: FakeKeycloak, prefix: string) => server.writes().filter((w) => w.includes(prefix));
const logText = (t: { getLogs: () => unknown[] }) => JSON.stringify(t.getLogs());
const NEW = {
  provider: "corp",
  connectionUrl: "ldap://ldap.example.com:389",
  bindDn: "cn=admin,dc=example,dc=org",
  bindCredential: "ldap-pw",
  usersDn: "ou=people,dc=example,dc=org",
};
const providerConfig = (server: FakeKeycloak, name: string) =>
  [...server.components.values()].find((c) => c.name === name)?.config as Record<string, string[]>;

Deno.test("create_ldap tests the bind, stores the password at Keycloak, never in the record", async () => {
  const server = new FakeKeycloak();
  const t = await run(server, "create_ldap", NEW);
  const p = [...server.components.values()].find((c) => c.name === "corp")!;
  assertEquals(server.componentSecrets.get(String(p.id)), "ldap-pw");
  assert(server.log.some((l) => l.startsWith("POST /admin/realms/demo/testLDAPConnection")));
  const rec = written(t)[0];
  assertEquals(rec.name, "federation-corp");
  assertEquals(rec.data.hasBindCredential, true);
  assertEquals((rec.data.config as Record<string, string>).bindCredential, "[redacted]");
  assertEquals(rec.data.editMode, "READ_ONLY");
  assertEquals(rec.data.usernameAttribute, "uid");
  assertEquals((rec.data.mappers as unknown[]).length, 2);
  assert(!JSON.stringify(t.getWrittenResources()).includes("ldap-pw"));
  assert(!logText(t).includes("ldap-pw"));
  assertEquals(behavior.methods.create_ldap.arguments.shape.bindCredential.meta()?.sensitive, true);
  assertEquals(behavior.methods.update_ldap.arguments.shape.bindCredential.meta()?.sensitive, true);
});

Deno.test("create_ldap refuses settings the directory rejects, unless test is false", async () => {
  const server = new FakeKeycloak();
  await assertRejects(
    () => run(server, "create_ldap", { ...NEW, bindCredential: "wrong" }),
    Error,
    "AuthenticationFailure: the directory refused the bind DN or password",
  );
  await assertRejects(
    () => run(server, "create_ldap", { ...NEW, connectionUrl: "ldap://elsewhere:389" }),
    Error,
    "UnknownHost",
  );
  assertEquals(server.components.size, 0);
  await run(server, "create_ldap", { ...NEW, bindCredential: "wrong", test: false });
  assertEquals(server.components.size, 3); // the provider and its two default mappers
});

Deno.test("create_ldap fills the vendor's defaults and leaves an existing provider alone", async () => {
  const server = new FakeKeycloak();
  await run(server, "create_ldap", { ...NEW, vendor: "ad", searchScope: "subtree", fullSyncPeriodSeconds: 86400 });
  const c = providerConfig(server, "corp");
  assertEquals(c.usernameLDAPAttribute, ["cn"]);
  assertEquals(c.uuidLDAPAttribute, ["objectGUID"]);
  assertEquals(c.userObjectClasses, ["person, organizationalPerson, user"]);
  assertEquals(c.searchScope, ["2"]);
  assertEquals(c.fullSyncPeriod, ["86400"]);
  assertEquals(c.changedSyncPeriod, ["-1"]);
  const before = writes(server, "/admin/").length;
  const t = await run(server, "create_ldap", { ...NEW, vendor: "other" });
  assertEquals(writes(server, "/admin/").length, before);
  assertEquals(written(t)[0].data.vendor, "ad");
  assertEquals(written(t)[0].data.fullSyncPeriodSeconds, 86400);
  assertEquals(written(t)[0].data.searchScope, "subtree");
});

Deno.test("create_ldap checks the bind arguments and keeps secrets out of config", async () => {
  const server = new FakeKeycloak();
  await assertRejects(
    () => run(server, "create_ldap", { ...NEW, bindCredential: undefined }),
    Error,
    "needs a bindCredential",
  );
  await assertRejects(() => run(server, "create_ldap", { ...NEW, bindDn: undefined }), Error, "needs the bindDn");
  await assertRejects(
    () => run(server, "create_ldap", { ...NEW, config: { bindCredential: "x" } }),
    Error,
    "must not hold the bind password",
  );
  await assertRejects(
    () => run(server, "create_ldap", { ...NEW, config: { editMode: "WRITABLE" } }),
    Error,
    "editMode with the editMode argument",
  );
  await assertRejects(
    () => run(server, "create_ldap", { ...NEW, userFilter: "objectClass=person" }),
    Error,
    "parentheses",
  );
  await run(server, "create_ldap", { ...NEW, bindDn: "", bindCredential: undefined });
  assertEquals(providerConfig(server, "corp").authType, ["none"]);
  assertEquals(providerConfig(server, "corp").bindDn, undefined);
});

Deno.test("update_ldap sends the whole provider back, keeps the password, changes only what is named", async () => {
  const server = new FakeKeycloak();
  const p = server.addLdap("corp", { pagination: "true", batchSizeForSync: "500" });
  const t = await run(server, "update_ldap", { provider: "corp", editMode: "WRITABLE", removeConfig: ["pagination"] });
  const put = server.bodies.find((b) => b.line.startsWith("PUT /admin/realms/demo/components/"))!.body as Record<
    string,
    unknown
  >;
  assertEquals(put.providerId, "ldap");
  assertEquals(put.providerType, "org.keycloak.storage.UserStorageProvider");
  assertEquals((put.config as Record<string, string[]>).pagination, []);
  const c = providerConfig(server, "corp");
  assertEquals(c.editMode, ["WRITABLE"]);
  assertEquals(c.batchSizeForSync, ["500"]);
  assertEquals(c.pagination, undefined);
  assertEquals(server.componentSecrets.get(String(p.id)), "ldap-pw");
  // No connection setting changed, so nothing was tested.
  assert(!server.log.some((l) => l.includes("testLDAPConnection")));
  assert(logText(t).includes("now WRITABLE"));
});

Deno.test("update_ldap tests new connection settings first, and needs the password for a new address", async () => {
  const server = new FakeKeycloak();
  const p = server.addLdap("corp");
  await assertRejects(
    () => run(server, "update_ldap", { provider: "corp", connectionUrl: "ldap://ldap2.example.com:389" }),
    Error,
    "Pass bindCredential too",
  );
  await assertRejects(
    () =>
      run(server, "update_ldap", {
        provider: "corp",
        connectionUrl: "ldap://ldap2.example.com:389",
        bindCredential: "ldap-pw",
      }),
    Error,
    "Nothing was changed",
  );
  assertEquals(writes(server, "/components/").length, 0);
  // A connection setting changed, the password not: the mask and componentId are sent.
  await run(server, "update_ldap", { provider: "corp", startTls: false });
  const test = server.bodies.filter((b) =>
    b.line.includes("testLDAPConnection") && (b.body as { action: string }).action === "testAuthentication"
  ).at(-1)!.body as Record<string, unknown>;
  assertEquals(test.bindCredential, "**********");
  assertEquals(test.componentId, p.id);
  server.directory.password = "rotated-pw";
  await run(server, "update_ldap", { provider: "corp", bindCredential: "rotated-pw" });
  assertEquals(server.componentSecrets.get(String(p.id)), "rotated-pw");
});

Deno.test("update_ldap checks bind arguments and can switch to an anonymous bind", async () => {
  const server = new FakeKeycloak();
  const p = server.addLdap("corp");
  const t = await run(server, "update_ldap", { provider: "corp", bindDn: "" });
  assertEquals(written(t)[0].data.hasBindCredential, false);
  assertEquals(written(t)[0].data.bindDn, null);
  assertEquals(server.componentSecrets.has(String(p.id)), false);
  await assertRejects(
    () => run(server, "update_ldap", { provider: "corp", bindCredential: "x-pass" }),
    Error,
    "binds anonymously",
  );
  await assertRejects(
    () => run(server, "update_ldap", { provider: "corp", bindDn: "cn=admin,dc=example,dc=org", test: false }),
    Error,
    "no bind password stored",
  );
});

Deno.test("changing which entry a user is needs confirm, as imported users can be deleted", async () => {
  const server = new FakeKeycloak();
  server.addLdap("corp");
  for (
    const change of [{ uuidAttribute: "nsuniqueid" }, { usersDn: "ou=staff,dc=example,dc=org" }, {
      userFilter: "(x=y)",
    }]
  ) {
    await assertRejects(() => run(server, "update_ldap", { provider: "corp", ...change }), Error, 'confirm: "corp"');
  }
  assertEquals(writes(server, "/components/").length, 0);
  const t = await run(server, "update_ldap", { provider: "corp", uuidAttribute: "nsuniqueid", confirm: "corp" });
  assertEquals(written(t)[0].data.uuidAttribute, "nsuniqueid");
  assert(JSON.stringify(t.getLogsByLevel("warning")).includes("renamed or deleted"));
});

Deno.test("update_ldap does not rename onto another provider's name", async () => {
  const server = new FakeKeycloak();
  server.addLdap("corp");
  server.addLdap("other");
  await assertRejects(() => run(server, "update_ldap", { provider: "corp", newName: "other" }), Error, "already named");
  const t = await run(server, "update_ldap", { provider: "corp", newName: "corp-ldap" });
  assertEquals(written(t)[0].name, "federation-corp-ldap");
});

Deno.test("update_ldap refuses to remove settings the provider cannot work without", async () => {
  const server = new FakeKeycloak();
  server.addLdap("corp");
  for (const key of ["usernameLDAPAttribute", "usersDn", "bindCredential"]) {
    await assertRejects(
      () => run(server, "update_ldap", { provider: "corp", removeConfig: [key] }),
      Error,
      "Refusing to remove",
    );
  }
  await assertRejects(() => run(server, "update_ldap", { provider: "corp" }), Error, "Nothing to update");
  assertEquals(writes(server, "/components/").length, 0);
});

Deno.test("providers are found by name or id, and a shared name is refused", async () => {
  const server = new FakeKeycloak();
  const a = server.addLdap("corp");
  server.addLdap("corp");
  await assertRejects(() => run(server, "get_federation", { provider: "corp" }), Error, "pass one of the ids");
  const t = await run(server, "get_federation", { provider: String(a.id) });
  assertEquals(written(t)[0].data.id, a.id);
  await assertRejects(() => run(server, "get_federation", { provider: "nope" }), Error, "not found");
});

Deno.test("sync_users refuses what Keycloak would silently skip, and records counts", async () => {
  const server = new FakeKeycloak();
  server.addLdap("off", { enabled: "false" });
  server.addLdap("noimport", { importEnabled: "false" });
  await assertRejects(() => run(server, "sync_users", { provider: "off" }), Error, "is disabled");
  await assertRejects(() => run(server, "sync_users", { provider: "noimport" }), Error, "does not import");
  const p = server.addLdap("corp");
  server.addUser("carol"); // a local user with a directory user's name
  const t = await run(server, "sync_users", { provider: "corp", mode: "full" });
  assert(server.log.some((l) => l.includes(`/user-storage/${p.id}/sync?action=triggerFullSync`)));
  const rec = written(t)[0];
  assertEquals(rec.name, "sync-corp");
  assertEquals(rec.data.added, 2);
  assertEquals(rec.data.failed, 1);
  assert(JSON.stringify(t.getLogsByLevel("warning")).includes("failed to sync"));
});

Deno.test("delete_federation needs confirm, says how many users go with it, and can keep them", async () => {
  const server = new FakeKeycloak();
  const p = server.addLdap("corp");
  for (const u of ["alice", "bob"]) server.addUser(u, { federationLink: p.id });
  server.addUser("local");
  await assertRejects(() => run(server, "delete_federation", { provider: "corp" }), Error, "Pass confirm");
  const t = await run(server, "delete_federation", { provider: "corp", confirm: "corp" });
  assertEquals(written(t)[0].data.importedUsers, 2);
  assertEquals(written(t)[0].data.usersKept, false);
  assertEquals([...server.users.values()].map((u) => u.username), ["local"]);
  assertEquals(server.components.size, 0);

  // Users imported before import was turned off are still deleted, and counted.
  const off = server.addLdap("off", { importEnabled: "false" });
  server.addUser("erin", { federationLink: off.id });
  const o = await run(server, "delete_federation", { provider: "off", confirm: "off" });
  assertEquals(written(o)[0].data.importedUsers, 1);

  const q = server.addLdap("corp2");
  server.addUser("dave", { federationLink: q.id });
  const k = await run(server, "delete_federation", { provider: "corp2", confirm: "corp2", keepUsers: true });
  assertEquals(written(k)[0].data.usersKept, true);
  const dave = [...server.users.values()].find((u) => u.username === "dave")!;
  assertEquals(dave.federationLink, null);
  // Only dave was imported: listing users to count them must not import the rest of the directory.
  assertEquals(written(k)[0].data.importedUsers, 1);
  assertEquals([...server.users.values()].map((u) => u.username).sort(), ["dave", "local"]);
});

Deno.test("the provider the definition's own account comes from is not disabled or deleted by accident", async () => {
  const server = new FakeKeycloak();
  const p = server.addLdap("corp");
  const me = server.addUser("alice", { federationLink: p.id });
  server.tokenClaims = { sub: me.id, preferred_username: "alice", azp: "admin-cli" };
  const ga = GlobalArgsSchema.parse({
    url: "https://sso.example.com",
    realm: "demo",
    authRealm: "demo",
    username: "alice",
    password: "pw",
    maxRetries: 0,
  });
  await assertRejects(
    () => run(server, "delete_federation", { provider: "corp", confirm: "corp" }, ga),
    Error,
    "comes from it",
  );
  await assertRejects(
    () => run(server, "update_ldap", { provider: "corp", enabled: false }, ga),
    Error,
    "comes from it",
  );
  await run(server, "update_ldap", { provider: "corp", enabled: false, allowSelf: true }, ga);
  assertEquals(providerConfig(server, "corp").enabled, ["false"]);
});

Deno.test("set_ldap_mapper fills the type's defaults, checks settings, and merges on update", async () => {
  const server = new FakeKeycloak();
  server.addLdap("corp");
  await assertRejects(
    () => run(server, "set_ldap_mapper", { provider: "corp", mapper: "g", mapperType: "nope-mapper" }),
    Error,
    "Keycloak offers group-ldap-mapper",
  );
  await assertRejects(
    () => run(server, "set_ldap_mapper", { provider: "corp", mapper: "g", mapperType: "group-ldap-mapper" }),
    Error,
    "needs groups.dn",
  );
  await assertRejects(
    () =>
      run(server, "set_ldap_mapper", {
        provider: "corp",
        mapper: "g",
        mapperType: "group-ldap-mapper",
        config: { "groups.dn": "ou=groups", mode: "BOGUS" },
      }),
    Error,
    "mode must be one of",
  );
  const t = await run(server, "set_ldap_mapper", {
    provider: "corp",
    mapper: "groups",
    mapperType: "group-ldap-mapper",
    config: { "groups.dn": "ou=groups,dc=example,dc=org" },
  });
  const mapper = (written(t)[0].data.mappers as Array<{ name: string; config: Record<string, string> }>).find((m) =>
    m.name === "groups"
  )!;
  assertEquals(mapper.config.mode, "READ_ONLY");
  assertEquals(mapper.config["group.name.ldap.attribute"], "cn");
  assert(logText(t).includes("sync_ldap_mapper"));

  await run(server, "set_ldap_mapper", {
    provider: "corp",
    mapper: "groups",
    mapperType: "group-ldap-mapper",
    config: { mode: "LDAP_ONLY" },
  });
  const put = server.bodies.filter((b) => b.line.startsWith("PUT ")).at(-1)!.body as Record<string, unknown>;
  assertEquals(put.providerId, "group-ldap-mapper");
  const cfg = put.config as Record<string, string[]>;
  assertEquals(cfg.mode, ["LDAP_ONLY"]);
  assertEquals(cfg["groups.dn"], ["ou=groups,dc=example,dc=org"]);
  const typo = await run(server, "set_ldap_mapper", {
    provider: "corp",
    mapper: "groups",
    mapperType: "group-ldap-mapper",
    config: { "group.dn": "x" },
  });
  const typoWarnings = JSON.stringify(typo.getLogsByLevel("warning"));
  assert(typoWarnings.includes("has no setting") && typoWarnings.includes("group.dn"));
  await assertRejects(
    () =>
      run(server, "set_ldap_mapper", {
        provider: "corp",
        mapper: "username",
        mapperType: "user-attribute-ldap-mapper",
        config: { "user.model.attribute": "email" },
      }),
    Error,
    "away from the username",
  );
  await assertRejects(
    () =>
      run(server, "set_ldap_mapper", { provider: "corp", mapper: "groups", mapperType: "hardcoded-ldap-role-mapper" }),
    Error,
    "remove it first",
  );
});

Deno.test("remove_ldap_mapper keeps the username mapper", async () => {
  const server = new FakeKeycloak();
  server.addLdap("corp");
  await assertRejects(
    () => run(server, "remove_ldap_mapper", { provider: "corp", mapper: "username" }),
    Error,
    "maps the username",
  );
  const t = await run(server, "remove_ldap_mapper", { provider: "corp", mapper: "email" });
  assertEquals((written(t)[0].data.mappers as Array<{ name: string }>).map((m) => m.name), ["username"]);
  await run(server, "remove_ldap_mapper", { provider: "corp", mapper: "email" });
});

Deno.test("sync_ldap_mapper syncs group mappers, and refuses writes Keycloak would silently skip", async () => {
  const server = new FakeKeycloak();
  server.addLdap("corp");
  await run(server, "set_ldap_mapper", {
    provider: "corp",
    mapper: "groups",
    mapperType: "group-ldap-mapper",
    config: { "groups.dn": "ou=groups,dc=example,dc=org" },
  });
  await assertRejects(
    () => run(server, "sync_ldap_mapper", { provider: "corp", mapper: "email" }),
    Error,
    "only group-ldap-mapper",
  );
  await assertRejects(
    () => run(server, "sync_ldap_mapper", { provider: "corp", mapper: "groups", direction: "toLdap" }),
    Error,
    "only an LDAP_ONLY mapper",
  );
  const t = await run(server, "sync_ldap_mapper", { provider: "corp", mapper: "groups" });
  assert(server.log.some((l) => l.includes("/sync?direction=fedToKeycloak")));
  const rec = written(t)[0];
  assertEquals(rec.name, "mapper-sync-corp.groups");
  assertEquals(rec.data.added, 1);
});

Deno.test("test_ldap records a failed test, and fails the run only when asked", async () => {
  const server = new FakeKeycloak();
  server.addLdap("corp");
  const ok = await run(server, "test_ldap", { provider: "corp" });
  assertEquals(written(ok)[0].data.ok, true);
  server.directory.password = "changed-at-the-directory";
  const bad = await run(server, "test_ldap", { provider: "corp" });
  const rec = written(bad)[0].data;
  assertEquals(rec.ok, false);
  assertEquals((rec.connection as { ok: boolean }).ok, true);
  assert(String((rec.authentication as { error: string }).error).startsWith("AuthenticationFailure"));
  await assertRejects(
    () => run(server, "test_ldap", { provider: "corp", failOnError: true }),
    Error,
    "LDAP test of corp failed",
  );
});

Deno.test("list_federation lists providers but not their mappers", async () => {
  const server = new FakeKeycloak();
  server.addLdap("b-ldap", { lastSync: "1797718038" });
  server.addLdap("a-ldap", { enabled: "false" });
  const t = await run(server, "list_federation");
  const rec = written(t)[0].data;
  assertEquals(rec.count, 2);
  const list = rec.providers as Array<{ name: string; enabled: boolean; lastSyncAt: string | null }>;
  assertEquals(list.map((p) => p.name), ["a-ldap", "b-ldap"]);
  assertEquals(list[0].enabled, false);
  assertEquals(list[1].lastSyncAt, "2026-12-19T22:07:18.000Z");
});

Deno.test("delete_federation puts a provider back to enabled when the delete fails", async () => {
  const server = new FakeKeycloak();
  const p = server.addLdap("corp");
  server.failNext = { prefix: `DELETE /admin/realms/demo/components/${p.id}`, status: 500 };
  await assertRejects(() => run(server, "delete_federation", { provider: "corp", confirm: "corp" }));
  assertEquals(providerConfig(server, "corp").enabled, ["true"]);
});

Deno.test("the username mapper's LDAP attribute stays the provider's usernameAttribute", async () => {
  const server = new FakeKeycloak();
  server.addLdap("corp");
  await assertRejects(
    () =>
      run(server, "set_ldap_mapper", {
        provider: "corp",
        mapper: "username",
        mapperType: "user-attribute-ldap-mapper",
        config: { "ldap.attribute": "cn" },
      }),
    Error,
    "must match the provider's usernameAttribute (uid)",
  );
  await run(server, "set_ldap_mapper", {
    provider: "corp",
    mapper: "username",
    mapperType: "user-attribute-ldap-mapper",
    config: { "ldap.attribute": "uid", "read.only": "true" },
  });
});

Deno.test("a group sync that deletes groups needs confirm", async () => {
  const server = new FakeKeycloak();
  server.addLdap("corp");
  const t = await run(server, "set_ldap_mapper", {
    provider: "corp",
    mapper: "groups",
    mapperType: "group-ldap-mapper",
    config: { "groups.dn": "ou=groups,dc=example,dc=org", "drop.non.existing.groups.during.sync": "true" },
  });
  assert(JSON.stringify(t.getLogsByLevel("warning")).includes("will delete Keycloak groups"));
  await assertRejects(
    () => run(server, "sync_ldap_mapper", { provider: "corp", mapper: "groups" }),
    Error,
    "the whole realm's top level",
  );
  assert(!server.log.some((l) => l.includes("/sync?direction=")));
  await run(server, "sync_ldap_mapper", { provider: "corp", mapper: "groups", confirm: "groups" });
  assert(server.log.some((l) => l.includes("/sync?direction=fedToKeycloak")));
});
