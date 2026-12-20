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
  assertEquals(rec.data.assessment, { canSignIn: true, withoutProof: null });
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
  assertEquals(auth.configs.get(x.config!)!.alias, "b2 identity-provider-redirector");
  const t = await run(auth, "set_step", { flow: "b2", step: "Identity Provider Redirector", config: { other: "1" } });
  assertStringIncludes(logText(t), "does not declare settings");
  assertEquals(auth.configs.get(x.config!), {
    id: x.config,
    alias: "b2 identity-provider-redirector",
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

Deno.test("changing this definition's own sign-in flow needs allowSelf, and is undone when it locks it out", async () => {
  const { auth } = setup();
  await fails(
    auth,
    "set_step",
    { flow: "clients", step: "client-secret", requirement: "DISABLED" },
    "this definition's client authenticates through it",
    selfArgs,
  );
  await fails(
    auth,
    "set_step",
    { flow: "clients", step: "client-secret", requirement: "DISABLED", allowSelf: true },
    "could no longer sign in",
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

Deno.test("bind_flow of the client authentication flow this definition uses is tested and undone", async () => {
  const { server, auth } = setup();
  const f = auth.addFlow("no secrets", "client-flow");
  auth.addExec(f, "client-jwt", "ALTERNATIVE");
  await fails(
    auth,
    "bind_flow",
    { binding: "clientAuthentication", flow: "no secrets" },
    "signs in through it",
    selfArgs,
  );
  await fails(
    auth,
    "bind_flow",
    { binding: "clientAuthentication", flow: "no secrets", allowSelf: true },
    "it was undone",
    selfArgs,
  );
  assertEquals(server.realm.clientAuthenticationFlow, "clients");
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
