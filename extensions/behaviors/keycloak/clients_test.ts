import { assert, assertEquals, assertRejects, assertStringIncludes } from "@std/assert";
import { createModelTestContext, withMockedFetch } from "@swamp-club/swamp-testing";
import { behavior } from "./clients.ts";
import { GlobalArgsSchema } from "./_lib/common.ts";
import { FakeKeycloak } from "./_lib/fake_server_test_util.ts";

const globalArgs = GlobalArgsSchema.parse({
  url: "https://sso.example.com",
  realm: "demo",
  clientId: "swamp",
  clientSecret: "test-client-secret",
  maxRetries: 0,
});

/** Settings that sign in to the demo realm itself with the `swamp` client. */
const ownRealmArgs = GlobalArgsSchema.parse({ ...globalArgs, authRealm: "demo" });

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

const bodyOf = (server: FakeKeycloak, prefix: string) =>
  server.bodies.filter((b) => b.line.startsWith(prefix)).map((b) => b.body as Record<string, unknown>);

Deno.test("create_client states safe defaults instead of Keycloak's public-client ones", async () => {
  const server = new FakeKeycloak();
  const t = await run(server, "create_client", { client: "portal", redirectUris: ["https://p.example.com/*"] });
  const [post] = bodyOf(server, "POST /admin/realms/demo/clients");
  assertEquals(post.publicClient, false);
  assertEquals(post.directAccessGrantsEnabled, false);
  assertEquals(post.implicitFlowEnabled, false);
  assertEquals(post.standardFlowEnabled, true);
  const rec = written(t)[0];
  assertEquals(rec.name, "client-portal");
  assertEquals((rec.data.flows as Record<string, boolean>).directAccessGrantsEnabled, false);
});

Deno.test("client records never contain the secret Keycloak returns with every client", async () => {
  const server = new FakeKeycloak();
  const c = server.addClient("web", [], { publicClient: false, attributes: { "saml.signing.private.key": "PRIVATE" } });
  const t = await run(server, "get_client", { client: "web" });
  const text = JSON.stringify(t.getWrittenResources());
  assert(!text.includes(String(c.secret)));
  assert(!text.includes("PRIVATE"));
  assertEquals((written(t)[0].data.attributes as Record<string, string>)["saml.signing.private.key"], "[redacted]");
});

Deno.test("create_client leaves an existing client alone, and rejects a public client with a service account", async () => {
  const server = new FakeKeycloak();
  server.addClient("web");
  await run(server, "create_client", { client: "web" });
  assertEquals(bodyOf(server, "POST /admin/realms/demo/clients"), []);
  await assertRejects(
    () => run(server, "create_client", { client: "x", publicClient: true, serviceAccountsEnabled: true }),
    Error,
    "public client cannot have service accounts",
  );
});

Deno.test("update_client changes only what is named and edits redirect URI lists", async () => {
  const server = new FakeKeycloak();
  server.addClient("web", [], { redirectUris: ["https://a/*", "https://b/*"], description: "keep me" });
  const t = await run(server, "update_client", {
    client: "web",
    addRedirectUris: ["https://c/*"],
    removeRedirectUris: ["https://a/*"],
    postLogoutRedirectUris: ["https://a/out", "https://b/out"],
    pkceMethod: "S256",
  });
  const data = written(t)[0].data;
  assertEquals(data.redirectUris, ["https://b/*", "https://c/*"]);
  assertEquals(data.postLogoutRedirectUris, ["https://a/out", "https://b/out"]);
  assertEquals(data.pkceMethod, "S256");
  assertEquals(data.description, "keep me");
  const t2 = await run(server, "update_client", { client: "web", pkceMethod: "none" });
  assertEquals(written(t2)[0].data.pkceMethod, null);
  await assertRejects(() => run(server, "update_client", { client: "web" }), Error, "Nothing to update");
});

Deno.test("changes that would lock out the definition's own client are refused", async () => {
  const server = new FakeKeycloak();
  server.addClient("swamp", [], { publicClient: false, serviceAccountsEnabled: true });
  await assertRejects(
    () => run(server, "update_client", { client: "swamp", enabled: false }, ownRealmArgs),
    Error,
    "signs in with",
  );
  await assertRejects(
    () => run(server, "update_client", { client: "swamp", serviceAccountsEnabled: false }, ownRealmArgs),
    Error,
    "signs in with",
  );
  await assertRejects(() => run(server, "rotate_secret", { client: "swamp" }, ownRealmArgs), Error, "signs in with");
  await assertRejects(
    () => run(server, "delete_client", { client: "swamp", confirm: "swamp" }, ownRealmArgs),
    Error,
    "signs in with",
  );
  await assertRejects(
    () => run(server, "update_client", { client: "swamp", publicClient: true }, ownRealmArgs),
    Error,
    "signs in with",
  );
  await assertRejects(
    () => run(server, "set_client_scope", { client: "swamp", scope: "profile", type: "none" }, ownRealmArgs),
    Error,
    "signs in with",
  );
  await assertRejects(
    () =>
      run(server, "set_protocol_mapper", {
        client: "swamp",
        name: "x",
        mapperType: "oidc-hardcoded-claim-mapper",
      }, ownRealmArgs),
    Error,
    "signs in with",
  );
  // Harmless changes to it are fine, and so is everything from a definition signing in to another realm.
  await run(server, "update_client", { client: "swamp", description: "ok" }, ownRealmArgs);
  await run(server, "update_client", { client: "swamp", enabled: false });
});

Deno.test("delete_client refuses Keycloak's own clients and needs confirm", async () => {
  const server = new FakeKeycloak();
  server.addClient("web");
  server.addClient("acme-realm", [], { attributes: { realm_client: "true" } });
  await assertRejects(
    () => run(server, "delete_client", { client: "account", confirm: "account" }),
    Error,
    "Keycloak's own",
  );
  await assertRejects(
    () => run(server, "delete_client", { client: "acme-realm", confirm: "acme-realm" }),
    Error,
    "Keycloak's own",
  );
  await assertRejects(() => run(server, "delete_client", { client: "web" }), Error, 'confirm: "web"');
  const t = await run(server, "delete_client", { client: "web", confirm: "web" });
  assertEquals(written(t)[0].name, "deleted-client-web");
});

Deno.test("get_secret and rotate_secret write the secret to a vault-backed field", async () => {
  const server = new FakeKeycloak();
  const c = server.addClient("web", [], { publicClient: false });
  const t = await run(server, "get_secret", { client: "web" });
  const rec = written(t)[0];
  assertEquals(rec.spec, "clientSecret");
  assertEquals(rec.data.secret, c.secret);
  assertEquals(behavior.resources.clientSecret.schema.shape.secret.meta()?.sensitive, true);
  const t2 = await run(server, "rotate_secret", { client: "web" });
  assertEquals(written(t2)[0].data.rotated, true);
  assertStringIncludes(String(written(t2)[0].data.secret), "rotated-");
  server.addClient("spa", [], { publicClient: true });
  await assertRejects(() => run(server, "get_secret", { client: "spa" }), Error, "public client");
});

Deno.test("set_client_scope moves a scope between optional and default, and skips no-ops", async () => {
  const server = new FakeKeycloak();
  server.addClient("web");
  let t = await run(server, "set_client_scope", { client: "web", scope: "address", type: "default" });
  assertEquals(written(t)[0].data.defaultClientScopes, ["address", "email", "profile"]);
  assertEquals(written(t)[0].data.optionalClientScopes, ["phone"]);
  const adminWrites = () => server.writes().filter((w) => !w.includes("/token")).length;
  const before = adminWrites();
  await run(server, "set_client_scope", { client: "web", scope: "address", type: "default" });
  assertEquals(adminWrites(), before);
  t = await run(server, "set_client_scope", { client: "web", scope: "phone", type: "none" });
  assertEquals(written(t)[0].data.optionalClientScopes, []);
  await assertRejects(
    () => run(server, "set_client_scope", { client: "web", scope: "nope", type: "default" }),
    Error,
    "not found",
  );
});

Deno.test("set_protocol_mapper creates, then merges settings so Keycloak's defaults survive", async () => {
  const server = new FakeKeycloak();
  server.addClient("web");
  const mapper = { client: "web", name: "dept", mapperType: "oidc-usermodel-attribute-mapper" };
  await run(server, "set_protocol_mapper", { ...mapper, config: { "user.attribute": "dept", "claim.name": "dept" } });
  const t = await run(server, "set_protocol_mapper", { ...mapper, config: { "claim.name": "department" } });
  const [m] = written(t)[0].data.protocolMappers as Array<{ config: Record<string, string> }>;
  assertEquals(m.config, { "introspection.token.claim": "true", "user.attribute": "dept", "claim.name": "department" });
  const puts = server.writes().filter((w) => w.startsWith("PUT")).length;
  await run(server, "set_protocol_mapper", { ...mapper, config: { "claim.name": "department" } });
  assertEquals(server.writes().filter((w) => w.startsWith("PUT")).length, puts);
  await assertRejects(
    () => run(server, "set_protocol_mapper", { ...mapper, mapperType: "oidc-hardcoded-claim-mapper" }),
    Error,
    "remove it first",
  );
  await assertRejects(
    () => run(server, "set_protocol_mapper", { client: "web", name: "x", mapperType: "nope-mapper" }),
    Error,
    "not a mapper type",
  );
  const t2 = await run(server, "remove_protocol_mapper", { client: "web", name: "dept" });
  assertEquals(written(t2)[0].data.protocolMappers, []);
});

Deno.test("get_client records the service account's roles", async () => {
  const server = new FakeKeycloak();
  server.addClient("worker", [], { publicClient: false, serviceAccountsEnabled: true });
  const t = await run(server, "get_client", { client: "worker" });
  const sa = written(t)[0].data.serviceAccount as Record<string, unknown>;
  assertEquals(sa.username, "service-account-worker");
});

Deno.test("list_clients searches by clientId and flags Keycloak's own clients", async () => {
  const server = new FakeKeycloak();
  server.addClient("web-app");
  const all = written(await run(server, "list_clients"))[0].data;
  const ids = all.clients as Array<{ clientId: string; builtIn: boolean }>;
  assertEquals(ids.find((c) => c.clientId === "account")?.builtIn, true);
  assertEquals(ids.find((c) => c.clientId === "web-app")?.builtIn, false);
  const found = written(await run(server, "list_clients", { search: "web" }))[0].data;
  assertEquals(found.count, 1);
});

Deno.test("the password grant's public admin-cli cannot be made confidential", async () => {
  const server = new FakeKeycloak();
  const pw = GlobalArgsSchema.parse({
    url: "https://sso.example.com",
    realm: "demo",
    authRealm: "demo",
    username: "admin",
    password: "admin-password",
    maxRetries: 0,
  });
  server.clients.forEach((c) => c.clientId === "admin-cli" && (c.publicClient = true));
  if (![...server.clients.values()].some((c) => c.clientId === "admin-cli")) server.addClient("admin-cli");
  await assertRejects(
    () => run(server, "update_client", { client: "admin-cli", publicClient: false }, pw),
    Error,
    "signs in with",
  );
});

Deno.test("update_client removeAttributes sends the attribute empty, which Keycloak removes", async () => {
  const server = new FakeKeycloak();
  server.addClient("web", [], { attributes: { "access.token.lifespan": "600", keep: "yes" } });
  const t = await run(server, "update_client", { client: "web", removeAttributes: ["access.token.lifespan"] });
  const attrs = written(t)[0].data.attributes as Record<string, string>;
  assertEquals(attrs, { keep: "yes" });
});

Deno.test("create_client does not mistake a new clientId for another client's id", async () => {
  const server = new FakeKeycloak();
  const other = server.addClient("web");
  await run(server, "create_client", { client: String(other.id) });
  assertEquals(bodyOf(server, "POST /admin/realms/demo/clients").length, 1);
});

Deno.test("a failed scope move puts the scope back", async () => {
  const server = new FakeKeycloak();
  server.addClient("web");
  server.failNext = { prefix: "PUT /admin/realms/demo/clients/", status: 403 };
  await assertRejects(
    () => run(server, "set_client_scope", { client: "web", scope: "address", type: "default" }),
    Error,
    "It is optional again",
  );
  const t = await run(server, "get_client", { client: "web" });
  assertEquals(written(t)[0].data.optionalClientScopes, ["address", "phone"]);
});
