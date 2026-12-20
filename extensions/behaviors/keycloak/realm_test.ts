import { assert, assertEquals, assertRejects, assertStringIncludes } from "@std/assert";
import { createModelTestContext, withMockedFetch } from "@swamp-club/swamp-testing";
import { behavior } from "./realm.ts";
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

async function run(server: FakeKeycloak, method: string, args: Record<string, unknown> = {}) {
  const t = createModelTestContext({ globalArgs, methodName: method });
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

const realmPuts = (s: FakeKeycloak) => s.bodies.filter((b) => b.line === "PUT /admin/realms/demo");

Deno.test("get_realm summarises settings and redacts secrets", async () => {
  const server = new FakeKeycloak();
  server.realm.smtpServer = { host: "smtp.example.com", password: "real-smtp-pw" };
  const rec = written(await run(server, "get_realm"))[0];
  assertEquals(rec.name, "realm-demo");
  assertEquals((rec.data.smtp as Record<string, unknown>).configured, true);
  assert(!JSON.stringify(rec.data).includes("real-smtp-pw"));
  assertEquals((rec.data.settings as Record<string, Record<string, unknown>>).smtpServer.password, "[redacted]");
});

Deno.test("patch_realm changes settings, merges nested objects and records before/after", async () => {
  const server = new FakeKeycloak();
  const t = await run(server, "patch_realm", {
    patch: { bruteForceProtected: true, passwordPolicy: "length(12)", smtpServer: { host: "smtp2.example.com" } },
  });
  const change = written(t).find((r) => r.spec === "realmChange")!.data;
  assertEquals(change.changes, [
    { path: "bruteForceProtected", before: false, after: true },
    { path: "passwordPolicy", before: null, after: "length(12)" },
    { path: "smtpServer.host", before: "smtp.example.com", after: "smtp2.example.com" },
  ]);
  const sent = realmPuts(server)[0].body as Record<string, Record<string, unknown>>;
  // The whole SMTP block goes back, with Keycloak's mask, so the stored password is kept.
  assertEquals(sent.smtpServer.from, "sso@example.com");
  assertEquals(sent.smtpServer.password, "**********");
  assertEquals(server.realm.bruteForceProtected, true);
});

Deno.test("patch_realm refuses flow bindings, which bind_flow checks", async () => {
  const server = new FakeKeycloak();
  await assertRejects(
    () => run(server, "patch_realm", { patch: { browserFlow: "clients" } }),
    Error,
    "use bind_flow of @dodgy-cloud/keycloak/authentication",
  );
  assertEquals(realmPuts(server), []);
});

Deno.test("patch_realm dry run changes nothing", async () => {
  const server = new FakeKeycloak();
  const t = await run(server, "patch_realm", { patch: { registrationAllowed: true }, dryRun: true });
  assertEquals(realmPuts(server), []);
  const change = written(t)[0].data;
  assertEquals(change.dryRun, true);
  assertEquals(change.changed, false);
  assertEquals((change.changes as unknown[]).length, 1);
});

Deno.test("patch_realm with nothing to change sends nothing", async () => {
  const server = new FakeKeycloak();
  await run(server, "patch_realm", { patch: { accessTokenLifespan: 300 } });
  assertEquals(realmPuts(server), []);
});

Deno.test("patch_realm rejects unknown, forbidden and mistyped settings", async () => {
  const server = new FakeKeycloak();
  await assertRejects(
    () => run(server, "patch_realm", { patch: { bruteForceProtectd: true } }),
    Error,
    "does not report",
  );
  await assertRejects(() => run(server, "patch_realm", { patch: { users: [] } }), Error, "cannot change users");
  await assertRejects(() => run(server, "patch_realm", { patch: { realm: "x" } }), Error, "cannot change realm");
  await assertRejects(
    () => run(server, "patch_realm", { patch: { accessTokenLifespan: "300" } }),
    Error,
    "accessTokenLifespan is number, not string",
  );
  await run(server, "patch_realm", { patch: { brandNewSetting: 1 }, allowUnknownKeys: true });
  assertEquals(server.realm.brandNewSetting, 1);
});

Deno.test("patch_realm never records a new secret value", async () => {
  const server = new FakeKeycloak();
  const t = await run(server, "patch_realm", { patch: { smtpServer: { password: "new-smtp-password" } } });
  assert(!JSON.stringify(t.getWrittenResources()).includes("new-smtp-password"));
  const change = written(t).find((r) => r.spec === "realmChange")!.data;
  assertEquals(change.changes, [{ path: "smtpServer.password", before: "[redacted]", after: "[redacted]" }]);
});

Deno.test("set_events_config merges with the current config and skips no-ops", async () => {
  const server = new FakeKeycloak();
  await run(server, "set_events_config", { eventsEnabled: true, adminEventsEnabled: true });
  assertEquals(server.eventsConfig.eventsEnabled, true);
  assertEquals(server.eventsConfig.eventsListeners, ["jboss-logging"]);
  const puts = server.writes().filter((w) => w.includes("/events/config")).length;
  await run(server, "set_events_config", { eventsEnabled: true });
  assertEquals(server.writes().filter((w) => w.includes("/events/config")).length, puts);
});

Deno.test("list_events repeats the type filter and rejects mixed filters", async () => {
  const server = new FakeKeycloak();
  await run(server, "list_events", { types: ["LOGIN", "LOGIN_ERROR"] });
  assert(server.log.some((l) => l.includes("type=LOGIN&type=LOGIN_ERROR")));
  await assertRejects(() => run(server, "list_events", { kind: "admin", client: "x" }), Error, "kind: user");
});

Deno.test("export_realm writes a JSON file", async () => {
  const server = new FakeKeycloak();
  const t = await run(server, "export_realm");
  const [file] = t.getWrittenFiles();
  assertEquals(file.specName, "export");
  assertEquals(JSON.parse(new TextDecoder().decode(file.content)).realm, "demo");
});

Deno.test("health_check records a healthy realm with its version", async () => {
  const server = new FakeKeycloak();
  const rec = written(await run(server, "health_check"))[0].data;
  assertEquals(rec.healthy, true);
  assertEquals(rec.version, "26.4.7");
  assertEquals((rec.discovery as Record<string, unknown>).issuer, "https://sso.example.com/realms/demo");
});

Deno.test("health_check records bad credentials and can fail the run", async () => {
  const server = new FakeKeycloak();
  const bad = GlobalArgsSchema.parse({ ...globalArgs, clientSecret: "wrong" });
  const t = createModelTestContext({ globalArgs: bad, methodName: "health_check" });
  await withMockedFetch(
    server.handle,
    () => methods.health_check.execute(methods.health_check.arguments.parse({}), t.context),
  );
  const rec = t.getWrittenResources()[0].data as Record<string, Record<string, unknown>>;
  assertEquals(rec.healthy as unknown, false);
  assertStringIncludes(String(rec.token.error), "could not get an access token");
  assert(!JSON.stringify(rec).includes("wrong"));

  const t2 = createModelTestContext({ globalArgs: bad, methodName: "health_check" });
  await assertRejects(
    () =>
      withMockedFetch(
        server.handle,
        () => methods.health_check.execute(methods.health_check.arguments.parse({ failIfUnhealthy: true }), t2.context),
      ),
    Error,
    "unhealthy",
  );
});

Deno.test("create_realm records an existing realm without creating it", async () => {
  const server = new FakeKeycloak();
  await run(server, "create_realm", { realmName: "demo" });
  assertEquals(server.writes().filter((w) => w.startsWith("POST /admin/realms ")), []);
});

Deno.test("patch_realm refuses to clear settings it cannot clear", async () => {
  const server = new FakeKeycloak();
  await assertRejects(
    () => run(server, "patch_realm", { patch: { smtpServer: {} } }),
    Error,
    "cannot clear smtpServer",
  );
  await assertRejects(
    () => run(server, "patch_realm", { patch: { passwordPolicy: null } }),
    Error,
    "cannot clear passwordPolicy",
  );
});

Deno.test("patch_realm refuses to lock the definition out of its own realm", async () => {
  const server = new FakeKeycloak();
  const own = GlobalArgsSchema.parse({ ...globalArgs, url: "http://sso.internal", authRealm: "demo" });
  for (const patch of [{ enabled: false }, { sslRequired: "all" }]) {
    const t = createModelTestContext({ globalArgs: own, methodName: "patch_realm" });
    await assertRejects(
      () =>
        withMockedFetch(
          server.handle,
          () => methods.patch_realm.execute(methods.patch_realm.arguments.parse({ patch }), t.context),
        ),
      Error,
      "lock this definition out",
    );
  }
  // Managing another realm from master is fine.
  await run(server, "patch_realm", { patch: { enabled: false } });
  assertEquals(server.realm.enabled, false);
});

Deno.test("set_events_config treats event type lists as sets", async () => {
  const server = new FakeKeycloak();
  server.eventsConfig.enabledEventTypes = ["LOGIN", "LOGIN_ERROR"];
  await run(server, "set_events_config", { enabledEventTypes: ["LOGIN_ERROR", "LOGIN"] });
  assertEquals(server.writes().filter((w) => w.includes("/events/config")), []);
});
