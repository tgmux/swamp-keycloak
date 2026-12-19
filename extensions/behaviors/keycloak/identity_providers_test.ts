import { assert, assertEquals, assertRejects } from "@std/assert";
import { createModelTestContext, withMockedFetch } from "@swamp-club/swamp-testing";
import { behavior } from "./identity_providers.ts";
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

const writes = (server: FakeKeycloak, prefix: string) => server.writes().filter((w) => w.startsWith(prefix));
const DISCOVERY = "https://corp.example.com/.well-known/openid-configuration";

Deno.test("create_idp stores the secret at Keycloak but never in the record", async () => {
  const server = new FakeKeycloak();
  const t = await run(server, "create_idp", {
    alias: "corp",
    providerId: "oidc",
    providerClientId: "kc",
    providerClientSecret: "s3cret-value",
  });
  assertEquals(server.idpSecrets.get("corp"), "s3cret-value");
  const rec = written(t)[0];
  assertEquals(rec.name, "idp-corp");
  assertEquals(rec.data.hasClientSecret, true);
  assertEquals(rec.data.providerClientId, "kc");
  assert(!JSON.stringify(t.getWrittenResources()).includes("s3cret-value"));
  assert(!JSON.stringify(t.getLogs()).includes("s3cret-value"));
  assertEquals(behavior.methods.create_idp.arguments.shape.providerClientSecret.meta()?.sensitive, true);
  assertEquals(behavior.methods.update_idp.arguments.shape.providerClientSecret.meta()?.sensitive, true);
});

Deno.test("records carry the redirect URI to register, and SAML's descriptor URL", async () => {
  const server = new FakeKeycloak();
  server.addIdp("corp");
  server.addIdp("adfs", "saml");
  const oidc = written(await run(server, "get_idp", { alias: "corp" }))[0].data;
  assertEquals(oidc.redirectUri, "https://sso.example.com/realms/demo/broker/corp/endpoint");
  assertEquals(oidc.samlDescriptorUrl, null);
  const saml = written(await run(server, "get_idp", { alias: "adfs" }))[0].data;
  assertEquals(saml.samlDescriptorUrl, "https://sso.example.com/realms/demo/broker/adfs/endpoint/descriptor");
});

Deno.test("update_idp sends the whole provider back, so settings and the stored secret survive", async () => {
  const server = new FakeKeycloak();
  server.addIdp("corp", "oidc", {
    trustEmail: true,
    config: { clientId: "kc", tokenUrl: "https://t", syncMode: "IMPORT" },
  }, "kept");
  const t = await run(server, "update_idp", { alias: "corp", displayName: "Corp" });
  assertEquals(server.idpSecrets.get("corp"), "kept");
  const data = written(t)[0].data;
  assertEquals(data.displayName, "Corp");
  assertEquals(data.trustEmail, true);
  assertEquals((data.config as Record<string, string>).tokenUrl, "https://t");
  // A new secret replaces it; removeConfig takes it away.
  await run(server, "update_idp", { alias: "corp", providerClientSecret: "new-one" });
  assertEquals(server.idpSecrets.get("corp"), "new-one");
  const t2 = await run(server, "update_idp", { alias: "corp", removeConfig: ["clientSecret", "tokenUrl"] });
  assertEquals(server.idpSecrets.has("corp"), false);
  assertEquals((written(t2)[0].data.config as Record<string, string>).tokenUrl, undefined);
  await assertRejects(() => run(server, "update_idp", { alias: "corp" }), Error, "Nothing to update");
});

Deno.test("create_idp leaves an existing alias alone", async () => {
  const server = new FakeKeycloak();
  server.addIdp("corp");
  await run(server, "create_idp", { alias: "corp", providerId: "saml" });
  assertEquals(writes(server, "POST /admin/realms/demo/identity-provider/instances"), []);
});

Deno.test("discovery fills in endpoints; explicit settings win over it", async () => {
  const server = new FakeKeycloak();
  server.discovery.set(DISCOVERY, {
    tokenUrl: "https://corp/token",
    authorizationUrl: "https://corp/auth",
    issuer: "https://corp",
  });
  const t = await run(server, "create_idp", {
    alias: "corp",
    providerId: "oidc",
    discoveryUrl: DISCOVERY,
    config: { issuer: "https://override" },
  });
  const config = written(t)[0].data.config as Record<string, string>;
  assertEquals(config.tokenUrl, "https://corp/token");
  assertEquals(config.issuer, "https://override");
  await assertRejects(
    () => run(server, "create_idp", { alias: "x", providerId: "oidc", discoveryUrl: "https://nowhere/.well-known/x" }),
    Error,
    "reachable from there",
  );
});

Deno.test("unknown flows and provider kinds get clear errors before Keycloak's bare 500", async () => {
  const server = new FakeKeycloak();
  await assertRejects(
    () => run(server, "create_idp", { alias: "x", providerId: "oidc", firstBrokerLoginFlow: "nope" }),
    Error,
    'authentication flow "nope" not found',
  );
  assertEquals(writes(server, "POST"), writes(server, "POST /realms/master")); // nothing but tokens
  await assertRejects(
    () => run(server, "create_idp", { alias: "x", providerId: "nope" }),
    Error,
    "not a provider kind",
  );
  const t = await run(server, "create_idp", {
    alias: "y",
    providerId: "oidc",
    firstBrokerLoginFlow: "first broker login",
  });
  assertEquals(written(t)[0].data.firstBrokerLoginFlow, "first broker login");
});

Deno.test("set_idp_mapper checks the type, creates, merges and skips no-ops", async () => {
  const server = new FakeKeycloak();
  server.addIdp("corp");
  const mapper = { alias: "corp", name: "dept", mapperType: "oidc-user-attribute-idp-mapper" };
  await assertRejects(
    () => run(server, "set_idp_mapper", { ...mapper, mapperType: "nope" }),
    Error,
    "not a mapper type",
  );
  assertEquals(server.idpMappers.get("corp"), []);
  await run(server, "set_idp_mapper", {
    ...mapper,
    config: { claim: "dept", "user.attribute": "dept", syncMode: "INHERIT" },
  });
  const t = await run(server, "set_idp_mapper", { ...mapper, config: { claim: "department" } });
  const [m] = written(t)[0].data.mappers as Array<{ config: Record<string, string> }>;
  assertEquals(m.config, { claim: "department", "user.attribute": "dept", syncMode: "INHERIT" });
  const puts = writes(server, "PUT").length;
  await run(server, "set_idp_mapper", { ...mapper, config: { claim: "department" } });
  assertEquals(writes(server, "PUT").length, puts);
  await assertRejects(
    () => run(server, "set_idp_mapper", { ...mapper, mapperType: "oidc-role-idp-mapper" }),
    Error,
    "remove it first",
  );
  const t2 = await run(server, "remove_idp_mapper", { alias: "corp", name: "dept" });
  assertEquals(written(t2)[0].data.mappers, []);
});

Deno.test("list_idps reads full representations, so hideOnLogin is right, and searches anywhere", async () => {
  const server = new FakeKeycloak();
  server.addIdp("corp-sso", "oidc", { hideOnLogin: true });
  server.addIdp("google", "google");
  const all = written(await run(server, "list_idps"))[0].data;
  const corp = (all.providers as Array<{ alias: string; hideOnLogin: boolean }>).find((p) => p.alias === "corp-sso");
  assertEquals(corp?.hideOnLogin, true);
  const found = written(await run(server, "list_idps", { search: "sso" }))[0].data;
  assertEquals((found.providers as Array<{ alias: string }>).map((p) => p.alias), ["corp-sso"]);
});

Deno.test("delete_idp needs confirm and records how many users lost their link", async () => {
  const server = new FakeKeycloak();
  server.addIdp("corp");
  const alice = server.addUser("alice");
  server.idpLinks.set("corp", [String(alice.id)]);
  const linked = written(await run(server, "list_linked_users", { alias: "corp" }))[0];
  assertEquals(linked.name, "linked-idp-corp");
  assertEquals((linked.data.users as Array<{ username: string }>).map((u) => u.username), ["alice"]);
  await assertRejects(() => run(server, "delete_idp", { alias: "corp" }), Error, 'confirm: "corp"');
  const t = await run(server, "delete_idp", { alias: "corp", confirm: "corp" });
  const rec = written(t)[0];
  assertEquals(rec.name, "deleted-idp-corp");
  assertEquals(rec.data.unlinkedUsers, 1);
  assertEquals(server.idps.has("corp"), false);
  await assertRejects(() => run(server, "get_idp", { alias: "corp" }), Error, "not found");
});

Deno.test("login flows can be set back to none, or to the realm's default", async () => {
  const server = new FakeKeycloak();
  server.addIdp("corp", "oidc", { firstBrokerLoginFlowAlias: "browser", postBrokerLoginFlowAlias: "browser" });
  const t = await run(server, "update_idp", { alias: "corp", firstBrokerLoginFlow: "", postBrokerLoginFlow: "" });
  const data = written(t)[0].data;
  assertEquals(data.firstBrokerLoginFlow, null);
  assertEquals(data.postBrokerLoginFlow, null);
});

Deno.test("hideOnLogin is sent both ways, so it works before and after Keycloak 26", async () => {
  const server = new FakeKeycloak();
  server.addIdp("corp");
  await run(server, "update_idp", { alias: "corp", hideOnLogin: true });
  const [put] = server.bodies.filter((x) => x.line.startsWith("PUT")).map((x) =>
    x.body as { hideOnLogin: boolean; config: Record<string, string> }
  );
  assertEquals(put.hideOnLogin, true);
  assertEquals(put.config.hideOnLoginPage, "true");
  assertEquals(written(await run(server, "list_idps"))[0].data.providers, [
    { alias: "corp", providerId: "oidc", displayName: null, enabled: true, hideOnLogin: true },
  ]);
});

Deno.test("secrets are refused in config and never echoed in errors", async () => {
  const server = new FakeKeycloak();
  server.addIdp("corp");
  await assertRejects(
    () => run(server, "create_idp", { alias: "x", providerId: "oidc", config: { clientSecret: "plain" } }),
    Error,
    "must not hold secrets",
  );
  await assertRejects(
    () =>
      run(server, "update_idp", { alias: "corp", providerClientSecret: "abcd1234", removeConfig: ["clientSecret"] }),
    Error,
    "not both",
  );
  server.failNext = { prefix: "PUT /admin/realms/demo/identity-provider", status: 400, message: "bad value abcd1234" };
  const e = await assertRejects(() => run(server, "update_idp", { alias: "corp", providerClientSecret: "abcd1234" }));
  assert(!(e as Error).message.includes("abcd1234"));
  assert((e as Error).message.includes("[redacted]"));
});

Deno.test("discovery on update warns about the hand-tuned settings it changes", async () => {
  const server = new FakeKeycloak();
  server.addIdp("corp", "oidc", { config: { validateSignature: "false", tokenUrl: "https://old/token", foo: null } });
  server.discovery.set(DISCOVERY, { validateSignature: "true", tokenUrl: "https://new/token" });
  const t = await run(server, "update_idp", {
    alias: "corp",
    discoveryUrl: DISCOVERY,
    config: { tokenUrl: "https://mine" },
  });
  const warnings = JSON.stringify(t.getLogsByLevel("warning"));
  assert(warnings.includes("Discovery changed"));
  assert(warnings.includes("validateSignature"));
  assert(!warnings.includes("tokenUrl"));
  const config = written(t)[0].data.config as Record<string, string>;
  assertEquals(config.tokenUrl, "https://mine");
  assertEquals(config.foo, undefined); // a null is not sent back as "null"
});

Deno.test("the redirect URI follows the realm's frontend URL", async () => {
  const server = new FakeKeycloak();
  server.realm.attributes = { frontendUrl: "https://login.example.com/" };
  server.addIdp("corp");
  const data = written(await run(server, "get_idp", { alias: "corp" }))[0].data;
  assertEquals(data.redirectUri, "https://login.example.com/realms/demo/broker/corp/endpoint");
});

Deno.test("new mappers inherit the provider's sync mode unless told otherwise", async () => {
  const server = new FakeKeycloak();
  server.addIdp("corp");
  await run(server, "set_idp_mapper", { alias: "corp", name: "a", mapperType: "hardcoded-attribute-idp-mapper" });
  await run(server, "set_idp_mapper", {
    alias: "corp",
    name: "b",
    mapperType: "hardcoded-attribute-idp-mapper",
    config: { syncMode: "FORCE" },
  });
  const sync = Object.fromEntries(
    server.idpMappers.get("corp")!.map((m) => [m.name, (m.config as Record<string, string>).syncMode]),
  );
  assertEquals(sync, { a: "INHERIT", b: "FORCE" });
});
