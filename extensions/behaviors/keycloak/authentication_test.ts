import { assert, assertEquals, assertRejects, assertStringIncludes } from "@std/assert";
import { createModelTestContext, withMockedFetch } from "@swamp-club/swamp-testing";
import { behavior } from "./authentication.ts";
import { GlobalArgsSchema } from "./_lib/common.ts";
import { FakeKeycloak } from "./_lib/fake_server_test_util.ts";
import { FakeAuth } from "./_lib/fake_auth_test_util.ts";

const globalArgs = GlobalArgsSchema.parse({
  url: "https://sso.example.com",
  realm: "demo",
  clientId: "swamp",
  clientSecret: "test-client-secret",
  maxRetries: 0,
});
/** Signs in to the realm it manages, so its own client authentication flow is guarded. */
const selfArgs = { ...globalArgs, authRealm: "demo" };

// deno-lint-ignore no-explicit-any
type AnyMethod = { arguments: { parse: (a: unknown) => any }; execute: (args: any, ctx: any) => Promise<unknown> };
const methods = behavior.methods as unknown as Record<string, AnyMethod>;

function setup() {
  const server = new FakeKeycloak();
  return { server, auth: new FakeAuth(server) };
}

async function run(auth: FakeAuth, method: string, args: Record<string, unknown> = {}, ga = globalArgs) {
  const t = createModelTestContext({ globalArgs: ga, methodName: method });
  const parsed = methods[method].arguments.parse(args);
  await withMockedFetch(auth.handle, () => methods[method].execute(parsed, t.context));
  return t;
}

async function fails(auth: FakeAuth, method: string, args: Record<string, unknown>, msg: string, ga = globalArgs) {
  await assertRejects(() => run(auth, method, args, ga), Error, msg);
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

const logText = (t: { getLogs: () => unknown[] }) => JSON.stringify(t.getLogs());
const authWrites = (s: FakeKeycloak) => s.writes().filter((w) => w.includes("/authentication/"));
const adminWrites = (s: FakeKeycloak) => s.writes().filter((w) => w.includes("/admin/"));
type Step = { name: string; path: string; requirement: string; index: number; config: Record<string, string> | null };
const stepsOf = (rec: { data: Record<string, unknown> }) => rec.data.steps as Step[];
const step = (rec: { data: Record<string, unknown> }, name: string) => stepsOf(rec).find((s) => s.name === name)!;

/** A copy of direct grant, bound as the realm's direct grant flow. */
async function boundCopy(auth: FakeAuth, server: FakeKeycloak) {
  await run(auth, "copy_flow", { flow: "direct grant", newName: "dg" });
  server.realm.directGrantFlow = "dg";
}

Deno.test("list_flows records the realm's bindings and where each flow is used", async () => {
  const { server, auth } = setup();
  const f = auth.addFlow("app login");
  server.addClient("app", [], { authenticationFlowBindingOverrides: { browser: f.id } });
  server.addIdp("corp", "oidc", { firstBrokerLoginFlowAlias: "app login" });
  const rec = written(await run(auth, "list_flows"))[0];
  assertEquals(rec.name, "flow-list");
  assertEquals((rec.data.bindings as Record<string, string>).browser, "browser");
  const flows = rec.data.flows as Array<{ alias: string; usedBy: string[] }>;
  assertEquals(flows.find((x) => x.alias === "app login")!.usedBy, [
    "the browser flow of client app",
    "the first broker login flow of identity provider corp",
  ]);
  assertEquals(flows.find((x) => x.alias === "clients")!.usedBy, ["the realm's client authentication flow"]);
});

Deno.test("get_flow records the step tree, settings and a safe assessment", async () => {
  const { auth } = setup();
  const x = auth.exec("browser", "Identity Provider Redirector");
  auth.configs.set("c1", { id: "c1", alias: "redir", config: { defaultProvider: "corp", clientSecret: "s3cret" } });
  x.config = "c1";
  const rec = written(await run(auth, "get_flow", { flow: "browser" }))[0];
  assertEquals(rec.name, "flow-browser");
  assertEquals(step(rec, "OTP Form").path, "forms > Browser - Conditional OTP > OTP Form");
  assertEquals(step(rec, "Identity Provider Redirector").config, {
    clientSecret: "[redacted]",
    defaultProvider: "corp",
  });
  assertEquals(rec.data.assessment, { checkedAs: "browser", canSignIn: true, withoutProof: null });
  assertEquals((rec.data.usedBy as unknown[]).length, 1);
});

Deno.test("copy_flow copies with a description and is convergent", async () => {
  const { server, auth } = setup();
  const rec = written(await run(auth, "copy_flow", { flow: "browser", newName: "my browser", description: "Mine" }))[0];
  assertEquals(rec.data.alias, "my browser");
  assertEquals(rec.data.description, "Mine");
  assertEquals(rec.data.builtIn, false);
  assert(stepsOf(rec).some((s) => s.name === "my browser forms"));
  const before = authWrites(server).length;
  await run(auth, "copy_flow", { flow: "browser", newName: "my browser" });
  assertEquals(authWrites(server).length, before);
});

Deno.test("set_step refuses to let a flow in use sign users in without a password", async () => {
  const { server, auth } = setup();
  await boundCopy(auth, server);
  await fails(
    auth,
    "set_step",
    { flow: "dg", step: "Password", requirement: "DISABLED" },
    "a user could sign in by naming an account, without a password or any other proof, through: Username Validation",
  );
  assertEquals(auth.exec("dg", "Password").requirement, "REQUIRED");
  // Confirmed, it goes ahead.
  await run(auth, "set_step", { flow: "dg", step: "Password", requirement: "DISABLED", confirm: "dg" });
  assertEquals(auth.exec("dg", "Password").requirement, "DISABLED");
});

Deno.test("set_step on a flow nothing uses needs no confirm, and sends the whole step back", async () => {
  const { server, auth } = setup();
  await run(auth, "copy_flow", { flow: "direct grant", newName: "spare" });
  const priority = auth.exec("spare", "Password").priority;
  const rec = written(await run(auth, "set_step", { flow: "spare", step: "Password", requirement: "DISABLED" })).at(
    -1,
  )!;
  assertEquals((rec.data.assessment as { withoutProof: string[] }).withoutProof, ["Username Validation"]);
  // Keycloak sets a missing priority to 0, so it must be sent.
  assertEquals(auth.exec("spare", "Password").priority, priority);
  const put = server.bodies.find((b) => b.line.startsWith("PUT") && b.line.includes("/executions"))!;
  assertEquals((put.body as Record<string, unknown>).priority, priority);
});

Deno.test("set_step refuses a requirement the step does not offer, and an ambiguous name", async () => {
  const { server, auth } = setup();
  await fails(
    auth,
    "set_step",
    { flow: "browser", step: "OTP Form", requirement: "CONDITIONAL" },
    "accepts REQUIRED, ALTERNATIVE, DISABLED, not CONDITIONAL",
  );
  await run(auth, "copy_flow", { flow: "browser", newName: "b2" });
  const f = auth.flowByAlias("b2")!;
  auth.addExec(f, "auth-otp-form");
  await fails(
    auth,
    "set_step",
    { flow: "b2", step: "OTP Form", requirement: "ALTERNATIVE" },
    "matches 2 steps of flow b2",
  );
  await run(auth, "set_step", { flow: "b2", step: "OTP Form", parent: "", requirement: "ALTERNATIVE" });
  assertEquals(
    auth.execs.filter((e) => e.parentFlow === f.id && e.provider === "auth-otp-form")[0].requirement,
    "ALTERNATIVE",
  );
  assert(!authWrites(server).some((w) => w.includes("CONDITIONAL")));
});

Deno.test("a conditional sub-flow at the top of a flow in use is refused: its alternatives would stop running", async () => {
  const { server, auth } = setup();
  await run(auth, "copy_flow", { flow: "browser", newName: "b2" });
  server.realm.browserFlow = "b2";
  await run(auth, "add_step", { flow: "b2", subflow: "admins" });
  await run(auth, "add_step", { flow: "b2", parent: "admins", provider: "auth-otp-form", requirement: "REQUIRED" });
  await fails(
    auth,
    "set_step",
    { flow: "b2", step: "admins", requirement: "CONDITIONAL" },
    "nobody could sign in through it",
  );
});

Deno.test("set_step settings: checked before anything is written, merged, alias kept, secrets refused", async () => {
  const { server, auth } = setup();
  await run(auth, "copy_flow", { flow: "browser", newName: "b2" });
  const n = authWrites(server).length;
  await fails(auth, "set_step", { flow: "b2", step: "Cookie", config: { a: "b" } }, "has no settings");
  await fails(
    auth,
    "set_step",
    { flow: "b2", step: "Identity Provider Redirector", config: { clientSecret: "x" } },
    "must not hold secrets",
  );
  assertEquals(authWrites(server).length, n);
  await run(auth, "set_step", {
    flow: "b2",
    step: "Identity Provider Redirector",
    config: { defaultProvider: "corp" },
  });
  const x = auth.exec("b2", "Identity Provider Redirector");
  assertEquals(auth.configs.get(x.config!)!.alias, `b2 identity-provider-redirector ${x.id.slice(-12)}`);
  const t = await run(auth, "set_step", { flow: "b2", step: "Identity Provider Redirector", config: { other: "1" } });
  assertStringIncludes(logText(t), "does not declare settings");
  assertEquals(auth.configs.get(x.config!), {
    id: x.config,
    alias: `b2 identity-provider-redirector ${x.id.slice(-12)}`,
    config: { defaultProvider: "corp", other: "1" },
  });
  await run(auth, "set_step", { flow: "b2", step: "Identity Provider Redirector", removeConfig: ["other"] });
  assertEquals(auth.configs.get(x.config!)!.config, { defaultProvider: "corp" });
});

Deno.test("set_step moves a step to a position", async () => {
  const { auth } = setup();
  await run(auth, "copy_flow", { flow: "browser", newName: "b2" });
  const rec = written(await run(auth, "set_step", { flow: "b2", step: "b2 forms", position: 0 })).at(-1)!;
  assertEquals(stepsOf(rec).filter((s) => !s.path.includes(">")).map((s) => s.name), [
    "b2 forms",
    "Cookie",
    "Identity Provider Redirector",
  ]);
});

Deno.test("add_step adds a step turned on and placed; an existing one is changed instead", async () => {
  const { server, auth } = setup();
  await run(auth, "copy_flow", { flow: "browser", newName: "b2" });
  const rec = written(
    await run(auth, "add_step", {
      flow: "b2",
      parent: "b2 forms",
      provider: "auth-otp-form",
      requirement: "ALTERNATIVE",
      position: 1,
    }),
  ).at(-1)!;
  const forms = stepsOf(rec).filter((s) => s.path.startsWith("b2 forms > ") && s.path.split(" > ").length === 2);
  assertEquals(forms.map((s) => [s.name, s.requirement]), [
    ["Username Password Form", "REQUIRED"],
    ["OTP Form", "ALTERNATIVE"],
    ["b2 Browser - Conditional OTP", "CONDITIONAL"],
  ]);
  const posts = server.writes().filter((w) => w.endsWith("/executions/execution")).length;
  const t = await run(auth, "add_step", {
    flow: "b2",
    parent: "b2 forms",
    provider: "auth-otp-form",
    requirement: "DISABLED",
  });
  assertStringIncludes(logText(t), "changing it instead of adding another");
  assertEquals(server.writes().filter((w) => w.endsWith("/executions/execution")).length, posts);
});

Deno.test("add_step refuses built-in flows and unknown providers, and takes out a step it could not set up", async () => {
  const { server, auth } = setup();
  await fails(auth, "add_step", { flow: "browser", provider: "auth-otp-form" }, "built in");
  await run(auth, "copy_flow", { flow: "browser", newName: "b2" });
  await fails(auth, "add_step", { flow: "b2", provider: "nope" }, "not one of the authenticator providers");
  await fails(
    auth,
    "add_step",
    { flow: "b2", provider: "conditional-user-role", config: { negate: "maybe" } },
    '"true" or "false"',
  );
  assert(!server.writes().some((w) => w.endsWith("/executions/execution")));
  // Added, then refused by the safety check: the new step is removed again.
  server.realm.browserFlow = "b2";
  await fails(
    auth,
    "add_step",
    { flow: "b2", provider: "deny-access-authenticator", requirement: "REQUIRED" },
    "nobody could sign in",
  );
  assert(!auth.execs.some((e) => e.provider === "deny-access-authenticator"));
});

Deno.test("remove_step needs confirm for a sub-flow with steps, and refuses built-in flows", async () => {
  const { auth } = setup();
  await fails(auth, "remove_step", { flow: "browser", step: "Cookie" }, "built in");
  await run(auth, "copy_flow", { flow: "browser", newName: "b2" });
  await fails(auth, "remove_step", { flow: "b2", step: "b2 Browser - Conditional OTP" }, "its 2 steps go with it");
  await run(auth, "remove_step", {
    flow: "b2",
    step: "b2 Browser - Conditional OTP",
    confirm: "b2 Browser - Conditional OTP",
  });
  assert(!auth.flowByAlias("b2 Browser - Conditional OTP"));
});

Deno.test("remove_step is checked like any other change to a flow in use", async () => {
  const { server, auth } = setup();
  await boundCopy(auth, server);
  await fails(auth, "remove_step", { flow: "dg", step: "Password" }, "without a password or any other proof");
});

Deno.test("bind_flow checks the flow's kind and safety before binding it", async () => {
  const { server, auth } = setup();
  await fails(auth, "bind_flow", { binding: "browser", flow: "clients" }, "needs a basic-flow");
  await run(auth, "copy_flow", { flow: "direct grant", newName: "open" });
  auth.exec("open", "Password").requirement = "DISABLED";
  await fails(auth, "bind_flow", { binding: "directGrant", flow: "open" }, "without a password or any other proof");
  await fails(auth, "bind_flow", { binding: "browser", flow: "" }, "only for removing a client's override");
  await run(auth, "copy_flow", { flow: "direct grant", newName: "dg" });
  const rec = written(await run(auth, "bind_flow", { binding: "directGrant", flow: "dg" })).at(-1)!;
  assertEquals(server.realm.directGrantFlow, "dg");
  assertEquals(rec.data.usedBy, [{ kind: "realm", name: "demo", binding: "direct grant" }]);
  const n = adminWrites(server).length;
  await run(auth, "bind_flow", { binding: "directGrant", flow: "dg" });
  assertEquals(adminWrites(server).length, n);
});

Deno.test("bind_flow sets and removes a client's override without pinning it to the realm's flow", async () => {
  const { server, auth } = setup();
  const c = server.addClient("app");
  await run(auth, "copy_flow", { flow: "browser", newName: "app login" });
  await run(auth, "bind_flow", { binding: "browser", flow: "app login", client: "app" });
  assertEquals(c.authenticationFlowBindingOverrides, { browser: auth.flowByAlias("app login")!.id });
  const rec = written(await run(auth, "bind_flow", { binding: "browser", flow: "", client: "app" })).at(-1)!;
  assertEquals(c.authenticationFlowBindingOverrides, {});
  assertEquals(rec.data.alias, "browser");
  await fails(
    auth,
    "bind_flow",
    { binding: "registration", flow: "registration", client: "app" },
    "only the browser and directGrant",
  );
});

Deno.test("the client authentication flow keeps Client Id and Secret the one Keycloak runs", async () => {
  const { auth } = setup();
  await fails(
    auth,
    "set_step",
    { flow: "clients", step: "client-secret", requirement: "DISABLED" },
    "could no longer authenticate",
  );
  // Keycloak runs only the first REQUIRED client authenticator.
  await fails(
    auth,
    "set_step",
    { flow: "clients", step: "client-jwt", requirement: "REQUIRED" },
    "only the first REQUIRED",
  );
  await run(auth, "set_step", { flow: "clients", step: "client-secret", requirement: "REQUIRED" });
  await run(auth, "set_step", { flow: "clients", step: "client-jwt", requirement: "REQUIRED" });
});

Deno.test("changing this definition's own sign-in flow needs allowSelf, and is undone when it locks it out", async () => {
  const { auth } = setup();
  await fails(
    auth,
    "set_step",
    { flow: "clients", step: "client-jwt", requirement: "DISABLED" },
    "client swamp is authenticated through it",
    selfArgs,
  );
  await fails(
    auth,
    "set_step",
    { flow: "clients", step: "client-secret", requirement: "DISABLED", confirm: "clients", allowSelf: true },
    "it was undone",
    selfArgs,
  );
  assertEquals(auth.exec("clients", "Client Id and Secret").requirement, "ALTERNATIVE");
  // A change that keeps it working goes ahead.
  await run(
    auth,
    "set_step",
    { flow: "clients", step: "client-jwt", requirement: "DISABLED", allowSelf: true },
    selfArgs,
  );
  assertEquals(auth.exec("clients", "Signed Jwt").requirement, "DISABLED");
  // Signing in to master, the demo realm's flows are not its own.
  await run(auth, "set_step", { flow: "clients", step: "client-jwt", requirement: "ALTERNATIVE" });
});

Deno.test("a move on the definition's own flow is undone when it locks it out", async () => {
  const { auth } = setup();
  const f = auth.addFlow("my clients", "client-flow");
  auth.addExec(f, "client-secret", "REQUIRED");
  auth.addExec(f, "client-jwt", "REQUIRED");
  await run(auth, "bind_flow", { binding: "clientAuthentication", flow: "my clients", allowSelf: true }, selfArgs);
  await fails(
    auth,
    "set_step",
    { flow: "my clients", step: "client-jwt", position: 0, confirm: "my clients", allowSelf: true },
    "it was undone",
    selfArgs,
  );
  const order = auth.execs.filter((e) => e.parentFlow === f.id).sort((a, b) => a.priority - b.priority).map((e) =>
    e.provider
  );
  assertEquals(order, ["client-secret", "client-jwt"]);
});

Deno.test("a password-grant definition's own flows include the client authentication flow", async () => {
  const { auth } = setup();
  const pw = {
    ...globalArgs,
    authRealm: "demo",
    clientId: "admin-cli",
    clientSecret: undefined,
    username: "admin",
    password: "pw",
  };
  await fails(
    auth,
    "set_step",
    { flow: "clients", step: "client-jwt", requirement: "DISABLED" },
    "client admin-cli is authenticated through it",
    pw,
  );
  await fails(
    auth,
    "set_step",
    { flow: "direct grant", step: "Password", requirement: "DISABLED", confirm: "direct grant" },
    "signs in with a password through it",
    pw,
  );
});

Deno.test("bind_flow of the client authentication flow this definition uses is tested and undone", async () => {
  const { server, auth } = setup();
  const f = auth.addFlow("no secrets", "client-flow");
  auth.addExec(f, "client-jwt", "ALTERNATIVE");
  await fails(
    auth,
    "bind_flow",
    { binding: "clientAuthentication", flow: "no secrets" },
    "need Client Id and Secret",
    selfArgs,
  );
  await fails(
    auth,
    "bind_flow",
    { binding: "clientAuthentication", flow: "no secrets", confirm: "no secrets" },
    "signs in through it",
    selfArgs,
  );
  await fails(
    auth,
    "bind_flow",
    { binding: "clientAuthentication", flow: "no secrets", confirm: "no secrets", allowSelf: true },
    "it was undone",
    selfArgs,
  );
  assertEquals(server.realm.clientAuthenticationFlow, "clients");
});

Deno.test("add_step checks a step Keycloak adds already REQUIRED before adding it", async () => {
  const { server, auth } = setup();
  await run(auth, "copy_flow", { flow: "browser", newName: "b2" });
  const c = server.addClient("app");
  await run(auth, "bind_flow", { binding: "browser", flow: "b2", client: "app" });
  const f = auth.flowByAlias("b2")!;
  await fails(auth, "add_step", { flow: "b2", provider: "auth-username-form" }, "Keycloak adds it REQUIRED");
  assert(!auth.execs.some((e) => e.parentFlow === f.id && e.provider === "auth-username-form"));
  assert(!server.writes().some((w) => w.endsWith("/executions/execution")));
  assert(c.authenticationFlowBindingOverrides);
});

Deno.test("in a browser flow, a required OTP step is no proof: a user without OTP sets it up on the spot", async () => {
  const { auth } = setup();
  const f = auth.addFlow("id otp");
  auth.addExec(f, "auth-username-form", "REQUIRED");
  auth.addExec(f, "auth-otp-form", "REQUIRED");
  await fails(auth, "bind_flow", { binding: "browser", flow: "id otp" }, "through: Username Form");
  // As an alternative it offers no set-up, so for a user without OTP it fails rather than letting them in.
  const g = auth.addFlow("id otp alt");
  auth.addExec(g, "auth-username-form", "REQUIRED");
  const second = auth.addSubflow(g, "second", "REQUIRED");
  auth.addExec(second, "auth-otp-form", "ALTERNATIVE");
  const rec = written(await run(auth, "bind_flow", { binding: "browser", flow: "id otp alt" })).at(-1)!;
  assertEquals((rec.data.assessment as { withoutProof: unknown }).withoutProof, null);
});

Deno.test("a flow is checked the way its binding runs it", async () => {
  const { auth } = setup();
  await run(auth, "copy_flow", { flow: "browser", newName: "b2" });
  await fails(
    auth,
    "bind_flow",
    { binding: "directGrant", flow: "b2" },
    "run as a direct grant flow, no way through it identifies a user",
  );
});

Deno.test("moves are checked like any other change", async () => {
  const { server, auth } = setup();
  await boundCopy(auth, server);
  await fails(auth, "set_step", { flow: "dg", step: "Password", position: 0 }, "nobody could sign in");
  await fails(auth, "set_step", { flow: "browser", step: "Cookie", position: 2 }, "built in");
});

Deno.test("a flow used as a sub-flow of a flow in use is checked through it, and cannot be deleted", async () => {
  const { server, auth } = setup();
  const inner = auth.addFlow("inner");
  auth.addExec(inner, "auth-username-form", "REQUIRED");
  auth.addExec(inner, "auth-password-form", "REQUIRED");
  const outer = auth.addFlow("outer");
  auth.addRef(outer, inner, "REQUIRED");
  server.realm.browserFlow = "outer";
  const rec = written(await run(auth, "get_flow", { flow: "inner" }))[0];
  assertEquals(rec.data.usedBy, [{ kind: "flow", name: "outer", binding: "sub-flow" }]);
  await fails(
    auth,
    "set_step",
    { flow: "inner", step: "Password Form", requirement: "DISABLED" },
    "through flow outer, which uses it as a sub-flow",
  );
  await fails(auth, "delete_flow", { flow: "inner", confirm: "inner" }, "a sub-flow of flow outer");
});

Deno.test("a conditional sub-flow left with no enabled condition is reported as never running", async () => {
  const { auth } = setup();
  await run(auth, "copy_flow", { flow: "browser", newName: "b2" });
  const t = await run(auth, "set_step", { flow: "b2", step: "conditional-user-configured", requirement: "DISABLED" });
  assertStringIncludes(logText(t), "has no enabled condition, so it never runs");
  await run(auth, "copy_flow", { flow: "browser", newName: "b3" });
  const t2 = await run(auth, "set_step", { flow: "b3", step: "b3 Browser - Conditional OTP", requirement: "REQUIRED" });
  assertStringIncludes(logText(t2), "ignores its conditions");
  await run(auth, "copy_flow", { flow: "browser", newName: "b4" });
  await run(auth, "set_step", { flow: "b4", step: "OTP Form", requirement: "ALTERNATIVE" });
  const t3 = await run(auth, "set_step", { flow: "b4", step: "b4 Browser - Conditional OTP", requirement: "REQUIRED" });
  assertStringIncludes(logText(t3), "which offers no set-up");
});

Deno.test("create_flow refuses an existing flow of the other kind; settings names do not collide", async () => {
  const { auth } = setup();
  await fails(auth, "create_flow", { alias: "browser", kind: "client" }, "already exists as a basic-flow");
  const f = auth.addFlow("two");
  const a = auth.addSubflow(f, "a", "ALTERNATIVE");
  const b = auth.addSubflow(f, "b", "ALTERNATIVE");
  auth.addExec(a, "conditional-user-role", "REQUIRED");
  auth.addExec(b, "conditional-user-role", "REQUIRED");
  await run(auth, "set_step", {
    flow: "two",
    step: "conditional-user-role",
    parent: "a",
    config: { condUserRole: "x" },
  });
  await run(auth, "set_step", {
    flow: "two",
    step: "conditional-user-role",
    parent: "b",
    config: { condUserRole: "y" },
  });
  assertEquals(auth.configs.size, 2);
});

Deno.test("remove_step on the definition's own flow turns the step off and tests first", async () => {
  const { auth } = setup();
  const f = auth.addFlow("my clients", "client-flow");
  auth.addExec(f, "client-secret", "ALTERNATIVE");
  auth.addExec(f, "client-jwt", "ALTERNATIVE");
  await run(auth, "bind_flow", { binding: "clientAuthentication", flow: "my clients", allowSelf: true }, selfArgs);
  await fails(
    auth,
    "remove_step",
    { flow: "my clients", step: "client-secret", confirm: "my clients", allowSelf: true },
    "it was undone",
    selfArgs,
  );
  assertEquals(auth.exec("my clients", "Client Id and Secret").requirement, "ALTERNATIVE");
  await run(auth, "remove_step", { flow: "my clients", step: "client-jwt", allowSelf: true }, selfArgs);
  assert(!auth.execs.some((e) => e.parentFlow === f.id && e.provider === "client-jwt"));
});

Deno.test("delete_flow refuses built-in flows and flows in use, and needs confirm", async () => {
  const { server, auth } = setup();
  await fails(auth, "delete_flow", { flow: "browser", confirm: "browser" }, "built in");
  await boundCopy(auth, server);
  await fails(auth, "delete_flow", { flow: "dg", confirm: "dg" }, "in use, as the realm's direct grant flow");
  server.realm.directGrantFlow = "direct grant";
  await fails(auth, "delete_flow", { flow: "dg" }, "Pass confirm");
  const rec = written(await run(auth, "delete_flow", { flow: "dg", confirm: "dg" }))[0];
  assertEquals(rec.name, "deleted-flow-dg");
  assert(!auth.flowByAlias("dg") && !auth.flowByAlias("dg Direct Grant"));
});

Deno.test("update_flow renames (bindings follow) and refuses taken names and built-in flows", async () => {
  const { server, auth } = setup();
  await boundCopy(auth, server);
  await fails(auth, "update_flow", { flow: "dg", newName: "browser" }, "already exists");
  await fails(auth, "update_flow", { flow: "browser", newName: "x" }, "built in");
  const rec = written(await run(auth, "update_flow", { flow: "dg", newName: "dg2", description: "d" })).at(-1)!;
  assertEquals([rec.data.alias, rec.data.description], ["dg2", "d"]);
  assertEquals(server.realm.directGrantFlow, "dg2");
});

Deno.test("set_required_action sends the whole action, so Keycloak does not clear its alias", async () => {
  const { server, auth } = setup();
  await run(auth, "set_required_action", { action: "Terms and Conditions", enabled: true, defaultAction: true });
  const ra = auth.requiredActions.find((a) => a.providerId === "TERMS_AND_CONDITIONS")!;
  assertEquals([ra.alias, ra.name, ra.enabled, ra.defaultAction, ra.priority], [
    "TERMS_AND_CONDITIONS",
    "Terms and Conditions",
    true,
    true,
    20,
  ]);
  await fails(
    auth,
    "set_required_action",
    { action: "VERIFY_EMAIL", enabled: false, defaultAction: true },
    "while it is disabled",
  );
  ra.alias = null;
  await fails(auth, "set_required_action", { action: "TERMS_AND_CONDITIONS", enabled: false }, "lost its alias");
  assert(!server.writes().some((w) => w.includes("required-actions/null")));
});

Deno.test("set_required_action registers, moves and configures, and warns when a flow still needs it", async () => {
  const { server, auth } = setup();
  const rec = written(await run(auth, "set_required_action", { action: "delete_account", enabled: false })).at(-1)!;
  assert(server.writes().some((w) => w.endsWith("/register-required-action")));
  const actions = rec.data.actions as Array<{ alias: string; enabled: boolean }>;
  assertEquals(actions.find((a) => a.alias === "delete_account")!.enabled, false);
  assertEquals(rec.data.unregistered, []);
  const moved = written(await run(auth, "set_required_action", { action: "VERIFY_EMAIL", position: 0 })).at(-1)!;
  assertEquals((moved.data.actions as Array<{ alias: string }>)[0].alias, "VERIFY_EMAIL");
  await run(auth, "set_required_action", { action: "UPDATE_PASSWORD", config: { max_auth_age: "600" } });
  assertEquals(auth.requiredActionConfig.get("UPDATE_PASSWORD"), { max_auth_age: "600" });
  const t = await run(auth, "set_required_action", { action: "CONFIGURE_TOTP", enabled: false });
  assertStringIncludes(logText(t), "still asks for");
});

Deno.test("list_step_types lists what can be added, and a provider's settings", async () => {
  const { auth } = setup();
  const rec = written(await run(auth, "list_step_types", { provider: "conditional-user-role" }))[0];
  assert((rec.data.authenticators as Array<{ id: string }>).some((a) => a.id === "auth-otp-form"));
  assertEquals((rec.data.clientAuthenticators as unknown[]).length, 2);
  const props = (rec.data.provider as { properties: Array<{ name: string; type: string }> }).properties;
  assertEquals(props.map((p) => [p.name, p.type]), [["condUserRole", "Role"], ["negate", "boolean"]]);
  await fails(auth, "list_step_types", { provider: "nope" }, "not a provider this server offers");
});
