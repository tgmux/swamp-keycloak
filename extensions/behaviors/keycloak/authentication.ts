/**
 * Manage how users of one Keycloak realm sign in, through the Admin REST
 * API: authentication flows (copy a built-in one, add, change, reorder and
 * remove its steps and sub-flows, set step settings), which flow the realm
 * and each client uses, and required actions (the steps users are asked to
 * complete, such as configuring OTP or accepting terms).
 *
 * Keycloak accepts many flow changes that break sign-in or open it up: a
 * flow whose password step is turned off lets anyone in by naming an
 * account, and one with nothing left to run lets nobody in. Every change to
 * a flow in use is checked for both, and refused unless confirmed. A change
 * to the flow this definition itself signs in through is refused unless
 * allowSelf is set; with it, the change is tested by signing in again and
 * undone if that fails.
 *
 * @module
 */
import { z } from "npm:zod@4";
import { createdId, enc, isApiStatus, KeycloakApiError, type KeycloakClient } from "./_lib/client.ts";
import {
  checkCredentials,
  clientFor,
  type Ctx,
  errorText,
  GlobalArgsSchema,
  LISTING,
  LONG,
  name1,
  now,
  requireConfirm,
} from "./_lib/common.ts";
import { type ApiObject, isObject, requireObject } from "./_lib/records.ts";

// ---------------------------------------------------------------- constants

const REQUIREMENTS = ["REQUIRED", "ALTERNATIVE", "CONDITIONAL", "DISABLED"] as const;
type Requirement = (typeof REQUIREMENTS)[number];

/** Where a realm can use a flow, and the realm setting that holds it. */
const REALM_BINDINGS = {
  browser: "browserFlow",
  directGrant: "directGrantFlow",
  registration: "registrationFlow",
  resetCredentials: "resetCredentialsFlow",
  clientAuthentication: "clientAuthenticationFlow",
  docker: "dockerAuthenticationFlow",
  firstBrokerLogin: "firstBrokerLoginFlow",
} as const;
type Binding = keyof typeof REALM_BINDINGS;
const BINDINGS = Object.keys(REALM_BINDINGS) as [Binding, ...Binding[]];

/** Bindings a client can override, and the key Keycloak keeps the override under. */
const CLIENT_OVERRIDES: Partial<Record<Binding, string>> = { browser: "browser", directGrant: "direct_grant" };

/** Bindings whose flow signs a user in to an existing account, so must ask for proof. */
const SIGN_IN: ReadonlySet<Binding> = new Set(["browser", "directGrant", "resetCredentials", "docker"]);

const BINDING_LABEL: Record<Binding, string> = {
  browser: "browser",
  directGrant: "direct grant",
  registration: "registration",
  resetCredentials: "reset credentials",
  clientAuthentication: "client authentication",
  docker: "docker",
  firstBrokerLogin: "first broker login",
};

/**
 * How the safety check treats each step. A step listed in none of these sets
 * (a custom authenticator, say) counts as one that both identifies the user
 * and proves it, so the check flags only what it knows to be unsafe.
 */
/** Steps that identify a user without proving anything. */
const IDENTIFY = new Set(["auth-username-form", "direct-grant-validate-username", "reset-credentials-choose-user"]);
/** First factors that check a user an earlier step identified, and fail when there is none. */
const PROVE_USER = new Set(["auth-password-form", "direct-grant-validate-password", "reset-credential-email"]);
/**
 * Second factors, which need an identified user. In a browser flow a REQUIRED
 * one lets a user who has not set it up yet do so on the spot, so it proves
 * nothing about who they are; auth-conditional-otp-form can skip itself.
 */
const SECOND = new Set([
  "auth-otp-form",
  "auth-conditional-otp-form",
  "webauthn-authenticator",
  "auth-recovery-authn-code-form",
  "direct-grant-validate-otp",
]);
/** Steps that neither identify a user nor prove anything. */
const NEUTRAL = new Set([
  "allow-access-authenticator",
  "reset-password",
  "reset-otp",
  "idp-review-profile",
  "idp-confirm-link",
  "idp-confirm-override-link",
  "idp-add-organization-member",
  "user-session-limits",
]);
/** Steps that always fail. */
const DENY = new Set(["deny-access-authenticator"]);
/** Steps that need a browser, and fail in a direct grant or docker flow (so do the idp-* broker steps). */
const BROWSER_ONLY = new Set([
  "auth-cookie",
  "auth-spnego",
  "identity-provider-redirector",
  "auth-username-password-form",
  "auth-username-form",
  "auth-password-form",
  "auth-otp-form",
  "auth-conditional-otp-form",
  "webauthn-authenticator",
  "webauthn-authenticator-passwordless",
  "auth-recovery-authn-code-form",
  "auth-x509-client-username-form",
  "organization",
  "reset-credentials-choose-user",
  "reset-credential-email",
  "reset-password",
  "reset-otp",
]);
/** Steps for direct grant only, which fail in a browser flow. */
const DIRECT_ONLY = new Set([
  "direct-grant-validate-username",
  "direct-grant-validate-password",
  "direct-grant-validate-otp",
  "direct-grant-auth-x509-username",
]);
/** Steps Keycloak adds already REQUIRED, since that is their only choice. */
const REQUIRED_ONLY = new Set([
  "auth-username-form",
  "auth-username-password-form",
  "direct-grant-validate-username",
  "reset-credentials-choose-user",
  "reset-credential-email",
  "docker-http-basic-authenticator",
  "idp-username-password-form",
  "direct-grant-auth-x509-username",
]);
/** Links a login through an identity provider to an existing account with the same email, with no proof of owning it. */
const AUTO_LINK = "idp-auto-link";
const isCondition = (provider: string | null) => !!provider && provider.startsWith("conditional-");

/** Required actions, and the steps that need them to set a credential up. */
const SETUP_ACTIONS: Record<string, string[]> = {
  CONFIGURE_TOTP: ["auth-otp-form", "direct-grant-validate-otp", "auth-conditional-otp-form"],
  "webauthn-register": ["webauthn-authenticator"],
  "webauthn-register-passwordless": ["webauthn-authenticator-passwordless"],
  CONFIGURE_RECOVERY_AUTHN_CODES: ["auth-recovery-authn-code-form"],
};

/** Config keys whose values are secrets. */
const SECRET_KEY = /secret|password|private[._]?key/i;

// ---------------------------------------------------------------- records

const str = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);
const stringMap = (v: unknown): Record<string, string> =>
  isObject(v)
    ? Object.fromEntries(
      Object.entries(v).filter(([, x]) => x !== null && x !== undefined).map(([k, x]) => [k, String(x)]),
    )
    : {};
const redact = (c: Record<string, string>) =>
  Object.fromEntries(Object.entries(c).sort().map(([k, v]) => [k, SECRET_KEY.test(k) && v !== "" ? "[redacted]" : v]));

const StepSchema = z.object({
  id: z.string().describe("Execution id"),
  path: z.string().describe('Where the step is, e.g. "forms > Username Password Form"'),
  parent: z.string().nullable().describe("The sub-flow holding it, or null at the top level"),
  level: z.number(),
  index: z.number().describe("Position among its siblings, from 0"),
  name: z.string().describe("Display name; for a sub-flow, its alias"),
  subflow: z.boolean(),
  provider: z.string().nullable().describe("Authenticator id, e.g. auth-otp-form; null for a plain sub-flow"),
  requirement: z.string(),
  requirementChoices: z.array(z.string()),
  configurable: z.boolean(),
  configAlias: z.string().nullable(),
  config: z.record(z.string(), z.string()).nullable().describe("Step settings; secrets are [redacted]"),
});

const UseSchema = z.object({
  kind: z.enum(["realm", "client", "identityProvider", "flow"]),
  name: z.string().describe(
    "The realm, the client's clientId, the provider's alias, or the flow using it as a sub-flow",
  ),
  binding: z.string().describe("e.g. browser, direct grant, first broker login, sub-flow"),
});

const AssessmentSchema = z.object({
  checkedAs: z.string().describe("How the flow was checked: as a browser, direct grant or client authentication flow"),
  canSignIn: z.boolean().describe(
    "Some way through the flow identifies a user; for client authentication, public clients and clients with a secret can still authenticate",
  ),
  withoutProof: z.array(z.string()).nullable().describe(
    "Steps of a way through that identifies a user without checking a password or other proof; null when there is none. Matters for browser, direct grant, reset credentials and docker flows",
  ),
});

/** A top-level flow with its steps, where it is used, and whether it is safe to sign in with. */
export const FlowSchema = z.object({
  alias: z.string(),
  id: z.string(),
  description: z.string().nullable(),
  kind: z.string().describe("basic-flow, or client-flow for client authentication"),
  builtIn: z.boolean().describe("Built-in flows cannot be deleted, nor steps added or removed; copy them instead"),
  usedBy: z.array(UseSchema),
  steps: z.array(StepSchema),
  assessment: AssessmentSchema,
  fetchedAt: z.string(),
});

const FlowListSchema = z.object({
  count: z.number(),
  bindings: z.record(z.string(), z.string().nullable()).describe("The realm's flow for each binding"),
  flows: z.array(z.object({
    alias: z.string(),
    id: z.string(),
    kind: z.string(),
    builtIn: z.boolean(),
    description: z.string().nullable(),
    usedBy: z.array(z.string()),
  })),
  fetchedAt: z.string(),
});

const RequiredActionsSchema = z.object({
  count: z.number(),
  actions: z.array(z.object({
    alias: z.string().nullable().describe("null for an action broken by an incomplete update; see the README"),
    name: z.string().nullable(),
    providerId: z.string(),
    enabled: z.boolean(),
    defaultAction: z.boolean().describe("Added to every new user"),
    priority: z.number(),
    config: z.record(z.string(), z.string()),
  })),
  unregistered: z.array(z.object({ providerId: z.string(), name: z.string() })).describe(
    "Actions the server offers that this realm has not registered; set_required_action registers them",
  ),
  fetchedAt: z.string(),
});

const PropertySchema = z.object({
  name: z.string(),
  label: z.string().nullable(),
  type: z.string().nullable(),
  defaultValue: z.string().nullable(),
  options: z.array(z.string()),
  required: z.boolean(),
  secret: z.boolean(),
  helpText: z.string().nullable(),
});

const TypeSchema = z.object({ id: z.string(), name: z.string().nullable(), description: z.string().nullable() });

const StepTypesSchema = z.object({
  authenticators: z.array(TypeSchema).describe("For browser, direct grant, reset and broker flows"),
  formActions: z.array(TypeSchema).describe("For form sub-flows, such as the registration form"),
  clientAuthenticators: z.array(TypeSchema).describe("For client authentication flows"),
  provider: z.object({ id: z.string(), properties: z.array(PropertySchema) }).nullable().describe(
    "Settings of the provider asked about",
  ),
  fetchedAt: z.string(),
});

const FlowDeletionSchema = z.object({ alias: z.string(), id: z.string(), realm: z.string(), deletedAt: z.string() });

// ---------------------------------------------------------------- flow trees

/** A step of a flow, as a tree node. */
interface Node {
  exec: ApiObject;
  id: string;
  name: string;
  subflow: boolean;
  provider: string | null;
  requirement: string;
  level: number;
  index: number;
  parent: Node | null;
  children: Node[];
}

/** Turns Keycloak's flattened execution list into a tree; returns the top-level nodes and all nodes in order. */
function buildTree(list: ApiObject[]): { top: Node[]; all: Node[] } {
  const top: Node[] = [];
  const all: Node[] = [];
  const stack: Node[] = [];
  for (const e of list) {
    const level = typeof e.level === "number" ? e.level : 0;
    stack.length = Math.min(stack.length, level);
    const parent = level > 0 ? stack[level - 1] ?? null : null;
    const n: Node = {
      exec: e,
      id: String(e.id),
      name: String(e.displayName ?? e.providerId ?? e.id),
      subflow: e.authenticationFlow === true,
      provider: str(e.providerId),
      requirement: String(e.requirement ?? "DISABLED"),
      level,
      index: typeof e.index === "number" ? e.index : (parent ? parent.children.length : top.length),
      parent,
      children: [],
    };
    (parent ? parent.children : top).push(n);
    all.push(n);
    stack[level] = n;
  }
  return { top, all };
}

const pathOf = (n: Node): string => (n.parent ? `${pathOf(n.parent)} > ${n.name}` : n.name);

/** How a flow is run: in a browser, by direct grant (or docker), or to authenticate a client. */
type Mode = "browser" | "direct" | "client";
const MODE_LABEL: Record<Mode, string> = {
  browser: "browser",
  direct: "direct grant",
  client: "client authentication",
};
const modeOf = (b: Binding): Mode =>
  b === "clientAuthentication" ? "client" : b === "directGrant" || b === "docker" ? "direct" : "browser";

/**
 * States a way through a flow can be in, each with the steps that led there:
 * bit 1 = a user is identified, bit 2 = something was proven.
 */
type Outcomes = Map<number, string[]>;
const START = (): Outcomes => new Map([[0, []]]);

function keep(out: Outcomes, k: number, w: string[]) {
  const have = out.get(k);
  if (!have || w.length < have.length) out.set(k, w);
}

function union(a: Outcomes, b: Outcomes): Outcomes {
  const out = new Map(a);
  for (const [k, w] of b) keep(out, k, w);
  return out;
}

function runLeaf(n: Node, states: Outcomes, mode: Mode, alternative: boolean): Outcomes {
  const p = n.provider ?? "";
  const out: Outcomes = new Map();
  if (DENY.has(p)) return out;
  if (mode === "direct" && (BROWSER_ONLY.has(p) || p.startsWith("idp-"))) return out;
  if (mode === "browser" && DIRECT_ONLY.has(p)) return out;
  for (const [s, w] of states) {
    const via = [...w, n.name];
    if (NEUTRAL.has(p)) keep(out, s, w);
    else if (IDENTIFY.has(p)) keep(out, s | 1, via);
    else if (PROVE_USER.has(p)) {
      if (s & 1) keep(out, s | 2, via);
    } else if (SECOND.has(p)) {
      if (!(s & 1)) continue; // needs a user identified first
      keep(out, s | 2, via); // a user who has it set up proves it
      // ...but in a browser a REQUIRED one lets a user without it set it up and carry on.
      if (mode === "browser" && (!alternative || p === "auth-conditional-otp-form")) keep(out, s, w);
    } else keep(out, s | 3, via);
  }
  return out;
}

const hasCondition = (n: Node) => n.children.some((c) => isCondition(c.provider) && c.requirement !== "DISABLED");

/**
 * Runs one level of a flow from the given states, following Keycloak's
 * rules: condition steps only decide whether their sub-flow runs, and a
 * conditional sub-flow with no enabled condition never runs; when a level
 * has required or conditional steps its alternatives are ignored, and those
 * steps run in order, a conditional sub-flow possibly skipped; otherwise one
 * alternative is enough. An empty sub-flow does nothing.
 */
function runLevel(children: Node[], states: Outcomes, mode: Mode): Outcomes {
  const live = children.filter((n) => n.requirement !== "DISABLED" && !isCondition(n.provider));
  const run = (n: Node, from: Outcomes, alt: boolean): Outcomes =>
    n.subflow ? runLevel(n.children, from, mode) : runLeaf(n, from, mode, alt);
  const seq = live.filter((n) => n.requirement === "REQUIRED" || n.requirement === "CONDITIONAL");
  if (seq.length) {
    let acc = states;
    for (const n of seq) {
      if (n.requirement !== "CONDITIONAL") acc = run(n, acc, false);
      else if (n.subflow && hasCondition(n)) acc = union(acc, run(n, acc, false));
    }
    return acc;
  }
  const alt = live.filter((n) => n.requirement === "ALTERNATIVE");
  if (alt.length) return alt.reduce((m, n) => union(m, run(n, states, true)), new Map() as Outcomes);
  return states;
}

/**
 * Keycloak authenticates a client by running only the first REQUIRED client
 * authenticator, or else the alternatives; public clients, and clients with
 * a secret, need "Client Id and Secret" (client-secret) to be the one run.
 */
function clientSecretRuns(top: Node[]): boolean {
  const live = top.filter((n) => !n.subflow && n.requirement !== "DISABLED");
  const req = live.filter((n) => n.requirement === "REQUIRED");
  if (req.length) return req[0].provider === "client-secret";
  return live.some((n) => n.requirement === "ALTERNATIVE" && n.provider === "client-secret");
}

type Assessment = z.infer<typeof AssessmentSchema>;

function assess(top: Node[], mode: Mode): Assessment {
  if (mode === "client") return { checkedAs: MODE_LABEL.client, canSignIn: clientSecretRuns(top), withoutProof: null };
  const out = runLevel(top, START(), mode);
  return {
    checkedAs: MODE_LABEL[mode],
    canSignIn: [...out.keys()].some((k) => (k & 1) === 1),
    withoutProof: out.get(1) ?? null,
  };
}

// ---------------------------------------------------------------- reading

const FLOWS = "/authentication/flows";
const execsPath = (alias: string) => `${FLOWS}/${enc(alias)}/executions`;

async function listFlows(client: KeycloakClient): Promise<ApiObject[]> {
  const list = await client.get<ApiObject[]>(FLOWS);
  return Array.isArray(list) ? list.filter((f) => f.topLevel !== false) : [];
}

/** Finds a top-level flow by alias or id. */
async function findFlow(client: KeycloakClient, ref: string): Promise<ApiObject | null> {
  const flows = await listFlows(client);
  return flows.find((f) => f.alias === ref) ?? flows.find((f) => f.id === ref) ?? null;
}

async function requireFlow(client: KeycloakClient, ref: string): Promise<ApiObject> {
  const f = await findFlow(client, ref);
  if (f) return f;
  const flows = await listFlows(client);
  throw new Error(
    `authentication flow "${ref}" not found in realm ${client.realm} (top-level flows: ${
      flows.map((x) => x.alias).sort().join(", ")
    })`,
  );
}

/** A flow to send back: the whole of it (Keycloak refuses one without its alias), without its steps. */
function flowRep(f: ApiObject, changes: ApiObject): ApiObject {
  const { authenticationExecutions: _steps, ...rest } = f;
  return { ...rest, ...changes };
}

async function readTree(client: KeycloakClient, alias: string) {
  const list = await client.get<ApiObject[]>(execsPath(alias));
  return buildTree(Array.isArray(list) ? list : []);
}

/** Where the realm, its clients, its identity providers and other flows use flows. */
interface Usage {
  realm: Partial<Record<Binding, string>>;
  clients: Array<{ id: string; clientId: string; overrides: Record<string, string> }>;
  idps: Array<{ alias: string; first: string | null; post: string | null }>;
  /** Top-level flows. */
  flows: ApiObject[];
  /** Each top-level flow's executions, flattened as Keycloak lists them (sub-flows included). */
  lists: Map<string, ApiObject[]>;
  /** For a top-level flow used as a sub-flow of others, the ids of those flows. */
  refs: Map<string, string[]>;
  /** Flows whose steps Keycloak could not list. */
  broken: string[];
}

async function readUsage(client: KeycloakClient): Promise<Usage> {
  const realm = requireObject(await client.get(""), "realm");
  const bindings: Partial<Record<Binding, string>> = {};
  for (const [b, key] of Object.entries(REALM_BINDINGS) as Array<[Binding, string]>) {
    const v = str(realm[key]);
    if (v) bindings[b] = v;
  }
  const { items: clients } = await client.paginate<ApiObject>("/clients", {}, 100_000);
  let idps: ApiObject[] = [];
  try {
    idps = (await client.paginate<ApiObject>("/identity-provider/instances", { briefRepresentation: false }, 100_000))
      .items;
  } catch (err) {
    if (!isApiStatus(err, 403)) throw err;
  }
  const flows = await listFlows(client);
  const ids = new Set(flows.map((f) => String(f.id)));
  const lists = new Map<string, ApiObject[]>();
  const refs = new Map<string, string[]>();
  const broken: string[] = [];
  for (const f of flows) {
    let list: ApiObject[] = [];
    try {
      const l = await client.get<ApiObject[]>(execsPath(String(f.alias)));
      list = Array.isArray(l) ? l : [];
    } catch (err) {
      // A flow holding a reference to a deleted flow cannot be listed; keep the rest usable.
      if (!(err instanceof KeycloakApiError) || err.status < 500) throw err;
      broken.push(String(f.alias));
    }
    lists.set(String(f.id), list);
    // Another top-level flow can be used as a sub-flow (realm imports and other tools do this).
    for (const e of list) {
      const inner = str(e.flowId);
      if (e.authenticationFlow === true && inner && ids.has(inner) && inner !== String(f.id)) {
        const r = refs.get(inner) ?? [];
        if (!r.includes(String(f.id))) r.push(String(f.id));
        refs.set(inner, r);
      }
    }
  }
  return {
    realm: bindings,
    clients: clients.map((c) => ({
      id: String(c.id),
      clientId: String(c.clientId),
      overrides: stringMap(c.authenticationFlowBindingOverrides),
    })).filter((c) => Object.keys(c.overrides).length),
    idps: idps.map((p) => ({
      alias: String(p.alias),
      first: str(p.firstBrokerLoginFlowAlias),
      post: str(p.postBrokerLoginFlowAlias),
    })),
    flows,
    lists,
    refs,
    broken,
  };
}

type Use = z.infer<typeof UseSchema> & { signIn: boolean; bindingKey: Binding | null };

/** Where a flow is used directly: realm bindings, client overrides, identity providers, and other flows. */
function usesOf(flow: ApiObject, usage: Usage, realm: string): Use[] {
  const alias = String(flow.alias);
  const id = String(flow.id);
  const out: Use[] = [];
  for (const [b, a] of Object.entries(usage.realm) as Array<[Binding, string]>) {
    if (a === alias) {
      out.push({ kind: "realm", name: realm, binding: BINDING_LABEL[b], signIn: SIGN_IN.has(b), bindingKey: b });
    }
  }
  for (const c of usage.clients) {
    for (const [b, key] of Object.entries(CLIENT_OVERRIDES) as Array<[Binding, string]>) {
      if (c.overrides[key] === id) {
        out.push({ kind: "client", name: c.clientId, binding: BINDING_LABEL[b], signIn: true, bindingKey: b });
      }
    }
  }
  for (const p of usage.idps) {
    for (const [which, a] of [["first broker login", p.first], ["post broker login", p.post]] as const) {
      if (a === alias) {
        out.push({ kind: "identityProvider", name: p.alias, binding: which, signIn: false, bindingKey: null });
      }
    }
  }
  for (const r of usage.refs.get(id) ?? []) {
    const outer = usage.flows.find((f) => String(f.id) === r);
    if (outer) {
      out.push({ kind: "flow", name: String(outer.alias), binding: "sub-flow", signIn: false, bindingKey: null });
    }
  }
  return out;
}

/** The flow and every top-level flow that uses it, directly or not, as a sub-flow. */
function reachedFlows(flow: ApiObject, usage: Usage): ApiObject[] {
  const seen = new Set<string>([String(flow.id)]);
  const queue = [String(flow.id)];
  while (queue.length) {
    for (const r of usage.refs.get(queue.shift()!) ?? []) {
      if (!seen.has(r)) {
        seen.add(r);
        queue.push(r);
      }
    }
  }
  return [...seen].map((id) => usage.flows.find((f) => String(f.id) === id) ?? (id === String(flow.id) ? flow : null))
    .filter((f): f is ApiObject => !!f);
}

const useText = (u: { kind: string; name: string; binding: string }) =>
  u.kind === "realm"
    ? `the realm's ${u.binding} flow`
    : u.kind === "client"
    ? `the ${u.binding} flow of client ${u.name}`
    : u.kind === "flow"
    ? `a sub-flow of flow ${u.name}`
    : `the ${u.binding} flow of identity provider ${u.name}`;

/**
 * The flows this definition's own sign-in goes through, when it signs in to
 * the realm it manages: Keycloak checks its client through the client
 * authentication flow on every grant, password grant included, and a
 * password sign-in also goes through the direct grant flow.
 */
function ownFlows(ctx: Ctx, client: KeycloakClient, usage: Usage): Array<{ id: string; why: string }> {
  if (client.realm !== client.authRealm) return [];
  const byAlias = (a: string | undefined) => usage.flows.find((f) => f.alias === a);
  const out: Array<{ id: string; why: string }> = [];
  const myClient = ctx.globalArgs.clientId ?? "admin-cli";
  const ca = byAlias(usage.realm.clientAuthentication);
  if (ca) out.push({ id: String(ca.id), why: `this definition's client ${myClient} is authenticated through it` });
  if (ctx.globalArgs.username) {
    const me = usage.clients.find((c) => c.clientId === myClient);
    const override = me?.overrides.direct_grant;
    const f = override ? usage.flows.find((x) => x.id === override) : byAlias(usage.realm.directGrant);
    if (f) out.push({ id: String(f.id), why: "this definition signs in with a password through it" });
  }
  return out;
}

/** The mode to record a flow's assessment in: how its uses run it. */
function recordMode(flow: ApiObject, uses: Use[], all: Node[]): Mode {
  if (flow.providerId === "client-flow") return "client";
  const modes = uses.filter((u) => u.bindingKey && SIGN_IN.has(u.bindingKey)).map((u) => modeOf(u.bindingKey!));
  if (modes.length) return modes.every((m) => m === "direct") ? "direct" : "browser";
  // Not used to sign in: judge it by its steps.
  return all.some((n) => DIRECT_ONLY.has(n.provider ?? "")) ? "direct" : "browser";
}

async function stepConfig(client: KeycloakClient, n: Node): Promise<ApiObject | null> {
  const id = str(n.exec.authenticationConfig);
  if (!id) return null;
  try {
    return requireObject(await client.get(`/authentication/config/${enc(id)}`), "authenticator config");
  } catch (err) {
    if (isApiStatus(err, 404)) return null;
    throw err;
  }
}

async function writeFlow(ctx: Ctx, client: KeycloakClient, ref: string) {
  const f = await requireFlow(client, ref);
  const { top, all } = await readTree(client, String(f.alias));
  const usage = await readUsage(client);
  const steps = [];
  for (const n of all) {
    const cfg = await stepConfig(client, n);
    steps.push({
      id: n.id,
      path: pathOf(n),
      parent: n.parent?.name ?? null,
      level: n.level,
      index: n.index,
      name: n.name,
      subflow: n.subflow,
      provider: n.provider,
      requirement: n.requirement,
      requirementChoices: Array.isArray(n.exec.requirementChoices) ? n.exec.requirementChoices.map(String) : [],
      configurable: n.exec.configurable === true,
      configAlias: cfg ? str(cfg.alias) : null,
      config: cfg ? redact(stringMap(cfg.config)) : null,
    });
  }
  const uses = usesOf(f, usage, client.realm);
  const assessment = assess(top, recordMode(f, uses, all));
  const usedBy = uses.map(({ kind, name, binding }) => ({ kind, name, binding }));
  const record = {
    alias: String(f.alias),
    id: String(f.id),
    description: str(f.description),
    kind: String(f.providerId ?? "basic-flow"),
    builtIn: f.builtIn === true,
    usedBy,
    steps,
    assessment,
    fetchedAt: now(),
  };
  const handle = await ctx.writeResource("flow", `flow-${name1(record.alias)}`, record);
  ctx.logger.info("Recorded flow {alias}: {steps} steps, used by {uses}", {
    alias: record.alias,
    steps: steps.length,
    uses: usedBy.length ? usedBy.map(useText).join("; ") : "nothing",
  });
  if (assessment.withoutProof && uses.some((u) => u.signIn)) {
    ctx.logger.warning(
      "Flow {alias} lets a user in by naming an account, with no password or other proof, through: {path}",
      { alias: record.alias, path: assessment.withoutProof.join(", ") },
    );
  }
  const autoLink = all.filter((n) => n.provider === AUTO_LINK && isOn(n));
  if (autoLink.length) {
    ctx.logger.warning(
      "Flow {alias} has {step} on: it links a login through an identity provider to the existing account with the same email, without asking for that account's password. Use it only with providers you trust to verify email addresses",
      { alias: record.alias, step: autoLink.map((n) => n.name).join(", ") },
    );
  }
  if (usage.broken.length) {
    ctx.logger.warning("Keycloak could not list the steps of flows {flows}; they may use a deleted flow", {
      flows: usage.broken.join(", "),
    });
  }
  return handle;
}

// ---------------------------------------------------------------- arguments

const flowArg = z.string().min(1).describe('A top-level flow\'s alias (e.g. "browser" or "my browser") or id');
const stepArg = z.string().min(1).describe(
  'The step: its display name (e.g. "OTP Form"), authenticator id (e.g. auth-otp-form), sub-flow alias, or execution id',
);
const parentArg = z.string().optional().describe(
  'The sub-flow the step is in, by alias; "" for the top level. Needed only when the step name is not unique in the flow',
);
const requirementArg = z.enum(REQUIREMENTS).optional().describe(
  "REQUIRED, ALTERNATIVE, DISABLED, or CONDITIONAL (sub-flows only); each step accepts some of these",
);
const positionArg = z.number().int().min(0).optional().describe(
  "Position among the step's siblings, from 0; past the end means last",
);
const configArg = z.record(z.string(), z.string()).optional().describe(
  'Step settings, e.g. {"defaultProvider": "corp-sso"}; settings not named are kept',
);
const confirmArg = z.string().optional().describe(
  "The flow's alias, to go ahead with a change that leaves a flow in use letting users in without proof, or letting nobody in",
);
const allowSelf = z.boolean().default(false).describe(
  "Allow changing the flow this definition itself signs in through. The change is tested by signing in again, and undone if that fails",
);

const ListFlowsArgs = z.object({});
const FlowArgs = z.object({ flow: flowArg });

const CopyFlowArgs = z.object({
  flow: flowArg.describe("The flow to copy, often a built-in one such as browser"),
  newName: z.string().min(1).describe("Alias of the copy; its sub-flows are named after it"),
  description: z.string().optional(),
});

const CreateFlowArgs = z.object({
  alias: z.string().min(1).describe("Alias of the new, empty top-level flow"),
  kind: z.enum(["basic", "client"]).default("basic").describe(
    "basic for user sign-in flows; client for client authentication",
  ),
  description: z.string().optional(),
});

const UpdateFlowArgs = z.object({
  flow: flowArg,
  newName: z.string().min(1).optional().describe(
    "New alias; Keycloak moves the realm's and providers' bindings with it",
  ),
  description: z.string().optional(),
});

const DeleteFlowArgs = z.object({
  flow: flowArg,
  confirm: z.string().optional().describe("Repeat the flow's alias to confirm"),
});

const AddStepArgs = z.object({
  flow: flowArg,
  parent: z.string().optional().describe("Sub-flow to add the step to, by alias; the top level when left out"),
  provider: z.string().min(1).optional().describe(
    "Authenticator to add, e.g. auth-otp-form or conditional-user-role; list_step_types lists them",
  ),
  subflow: z.string().min(1).optional().describe("Instead of provider: alias of a new sub-flow, unique in the realm"),
  subflowType: z.enum(["basic", "form"]).default("basic").describe(
    "form only for a registration-style form that holds form actions",
  ),
  description: z.string().optional().describe("The sub-flow's description"),
  requirement: requirementArg.describe("Keycloak adds steps DISABLED; set this to turn the step on"),
  position: positionArg,
  config: configArg,
  configAlias: z.string().min(1).optional().describe("Name of the step's settings, unique in the realm"),
  confirm: confirmArg,
  allowSelf,
});

const SetStepArgs = z.object({
  flow: flowArg,
  step: stepArg,
  parent: parentArg,
  requirement: requirementArg,
  position: positionArg,
  config: configArg,
  removeConfig: z.array(z.string().min(1)).optional().describe("Step settings to remove"),
  configAlias: z.string().min(1).optional().describe("Name for the step's settings when it has none yet"),
  confirm: confirmArg,
  allowSelf,
});

const RemoveStepArgs = z.object({
  flow: flowArg,
  step: stepArg,
  parent: parentArg,
  confirm: z.string().optional().describe(
    "Needed to remove a sub-flow with steps in it (its alias), or to leave a flow in use unsafe (the flow's alias)",
  ),
  allowSelf,
});

const BindFlowArgs = z.object({
  binding: z.enum(BINDINGS).describe(
    "browser, directGrant, registration, resetCredentials, clientAuthentication, docker or firstBrokerLogin",
  ),
  flow: z.string().describe('The flow to use, by alias or id; with client, "" removes the client\'s override'),
  client: z.string().min(1).optional().describe(
    "A clientId, to set that client's own browser or direct grant flow instead of the realm's",
  ),
  confirm: confirmArg,
  allowSelf,
});

const ListRequiredActionsArgs = z.object({});

const SetRequiredActionArgs = z.object({
  action: z.string().min(1).describe('The action\'s alias (e.g. CONFIGURE_TOTP) or name (e.g. "Configure OTP")'),
  enabled: z.boolean().optional(),
  defaultAction: z.boolean().optional().describe("Add the action to every new user (existing users are not changed)"),
  position: positionArg.describe("Position in the order users are asked, from 0"),
  config: configArg.describe('Action settings, e.g. {"max_auth_age": "600"}; settings not named are kept'),
});

const ListStepTypesArgs = z.object({
  provider: z.string().min(1).optional().describe("Also record this provider's settings"),
});

// ---------------------------------------------------------------- helpers

function findStep(all: Node[], ref: string, parent: string | undefined, flowAlias: string): Node {
  let hits = all.filter((n) => n.id === ref || n.name === ref || n.provider === ref);
  if (parent !== undefined) {
    hits = hits.filter((n) => (parent === "" || parent === flowAlias ? n.parent === null : n.parent?.name === parent));
  }
  if (hits.length === 1) return hits[0];
  if (!hits.length) {
    throw new Error(
      `flow ${flowAlias} has no step "${ref}"${
        parent !== undefined ? ` in ${parent || "its top level"}` : ""
      }; its steps: ${all.map(pathOf).join("; ")}`,
    );
  }
  throw new Error(
    `"${ref}" matches ${hits.length} steps of flow ${flowAlias}: ${
      hits.map((n) => `${pathOf(n)} (id ${n.id})`).join("; ")
    }. Pass parent, or the step's id`,
  );
}

function findSubflow(all: Node[], alias: string | undefined, flowAlias: string): Node | null {
  if (alias === undefined || alias === "" || alias === flowAlias) return null;
  const n = all.find((x) => x.subflow && x.name === alias);
  if (!n) {
    const subs = all.filter((x) => x.subflow).map((x) => x.name);
    throw new Error(
      `flow ${flowAlias} has no sub-flow "${alias}"${subs.length ? `; its sub-flows: ${subs.join(", ")}` : ""}`,
    );
  }
  return n;
}

/**
 * A change to a flow, applied to a copy of a tree for checking. `levels` are
 * the sibling lists that make up the changed flow's top level in that tree:
 * the tree's own top level, or, in a flow using it as a sub-flow, the
 * children of that sub-flow step.
 */
type Change = (tree: { top: Node[]; all: Node[] }, levels: Node[][]) => void;

const siblingsIn = (tree: { top: Node[] }, n: Node) => (n.parent ? n.parent.children : tree.top);

const setRequirement = (id: string, req: string): Change => (t) => {
  for (const n of t.all.filter((x) => x.id === id)) n.requirement = req;
};

const moveStep = (id: string, position: number): Change => (t) => {
  for (const n of t.all.filter((x) => x.id === id)) {
    const sibs = siblingsIn(t, n);
    sibs.splice(sibs.indexOf(n), 1);
    sibs.splice(Math.min(position, sibs.length), 0, n);
  }
};

const removeStep = (id: string): Change => (t) => {
  for (const n of t.all.filter((x) => x.id === id)) {
    const sibs = siblingsIn(t, n);
    sibs.splice(sibs.indexOf(n), 1);
  }
};

/** Adds a step, as Keycloak will (at the end), into the sub-flow with execution id `parentId`, or the top level. */
const insertStep = (parentId: string | null, provider: string, requirement: string): Change => (t, levels) => {
  const targets = parentId ? t.all.filter((x) => x.id === parentId).map((x) => x.children) : levels;
  for (const sibs of targets) {
    sibs.push({
      exec: { providerId: provider },
      id: "(new)",
      name: provider,
      subflow: false,
      provider,
      requirement,
      level: 0,
      index: sibs.length,
      parent: null,
      children: [],
    });
  }
};

const both = (...changes: Change[]): Change => (t, levels) => changes.forEach((c) => c(t, levels));

/**
 * Refuses a change that would leave a flow in use unsafe, wherever it is
 * used (directly, or as a sub-flow of a flow in use), checked the way each
 * use runs it; and one reaching this definition's own sign-in without
 * allowSelf. Returns whether it reaches the definition's own sign-in, so the
 * caller tests it. With `reverse`, the change is one already made, to undo.
 */
async function guard(
  ctx: Ctx,
  client: KeycloakClient,
  flow: ApiObject,
  change: Change,
  opts: { confirm?: string; allowSelf?: boolean; what: string; usage?: Usage; reverse?: boolean },
): Promise<{ own: boolean }> {
  const usage = opts.usage ?? await readUsage(client);
  const alias = String(flow.alias);
  const confirmed = opts.confirm === alias;
  const refuse = (why: string) => {
    throw new Error(
      `Refusing to ${opts.what}: ${why}. Pass confirm: ${JSON.stringify(alias)} if that is really wanted`,
    );
  };
  const reached = reachedFlows(flow, usage);
  for (const t of reached) {
    const list = usage.lists.get(String(t.id)) ?? [];
    const now = buildTree(list);
    const changed = buildTree(structuredClone(list));
    const levels = String(t.id) === String(flow.id)
      ? [changed.top]
      : changed.all.filter((n) => n.subflow && n.exec.flowId === flow.id).map((n) => n.children);
    change(changed, levels);
    const [before, after] = opts.reverse ? [changed.top, now.top] : [now.top, changed.top];
    const through = String(t.id) === String(flow.id) ? "" : `, through flow ${t.alias}, which uses it as a sub-flow,`;
    for (const u of usesOf(t, usage, client.realm)) {
      if (!u.bindingKey || !(SIGN_IN.has(u.bindingKey) || u.bindingKey === "clientAuthentication")) continue;
      const mode = modeOf(u.bindingKey);
      const a = assess(before, mode);
      const b = assess(after, mode);
      const where = `flow ${alias}${through} is ${useText(u)}`;
      if (mode === "client") {
        if (!b.canSignIn && a.canSignIn && !confirmed) {
          refuse(
            `${where}, and afterwards public clients and clients with a secret could no longer authenticate (Keycloak runs only the first REQUIRED client authenticator, and they need Client Id and Secret)`,
          );
        }
        continue;
      }
      if (b.withoutProof && !a.withoutProof && !confirmed) {
        refuse(
          `${where}, and afterwards a user could sign in by naming an account, without a password or any other proof, through: ${
            b.withoutProof.join(", ")
          }`,
        );
      }
      if (!b.canSignIn && a.canSignIn && !confirmed) {
        refuse(
          `${where}, and afterwards no way through it identifies a user when run as a ${b.checkedAs} flow, so nobody could sign in through it`,
        );
      }
      if (!b.canSignIn && !a.canSignIn) {
        ctx.logger.warning("Flow {alias} already lets nobody sign in as {use}", { alias: t.alias, use: useText(u) });
      }
      if (b.withoutProof && a.withoutProof) {
        ctx.logger.warning("Flow {alias} already lets users in without proof, through: {path}", {
          alias: t.alias,
          path: b.withoutProof.join(", "),
        });
      }
    }
  }
  const ids = new Set(reached.map((f) => String(f.id)));
  const own = ownFlows(ctx, client, usage).find((o) => ids.has(o.id));
  if (own && !opts.allowSelf) {
    throw new Error(
      `Refusing to ${opts.what}: ${own.why}${
        own.id === String(flow.id) ? "" : " (it uses this flow as a sub-flow)"
      }, and the change could lock it out. Pass allowSelf: true to go ahead; the change is then tested by signing in again, and undone if that fails`,
    );
  }
  return { own: !!own };
}

/** Signs in again with the definition's credentials; on failure undoes the change (with the token still held) and throws. */
async function proveSelf(ctx: Ctx, undo: () => Promise<void>, what: string) {
  try {
    await clientFor(ctx).token();
    ctx.logger.info("Signed in again after the change: this definition still gets tokens");
  } catch (err) {
    let undone = "it was undone";
    try {
      await undo();
    } catch (e) {
      undone = `undoing it failed too (${errorText(e)}); fix it in the admin console`;
    }
    throw new Error(
      `After the change to ${what}, this definition could no longer sign in (${errorText(err)}), so ${undone}`,
    );
  }
}

/** Warns about conditions a change leaves without effect. */
function warnConditions(ctx: Ctx, flowAlias: string, after: Node[]) {
  const walk = (nodes: Node[]) => {
    for (const n of nodes) {
      if (!n.subflow) continue;
      const conds = n.children.filter((c) => isCondition(c.provider));
      if (n.requirement === "CONDITIONAL" && !hasCondition(n)) {
        ctx.logger.warning("Conditional sub-flow {sub} of {flow} has no enabled condition, so it never runs", {
          sub: n.name,
          flow: flowAlias,
        });
      }
      if (
        (n.requirement === "REQUIRED" || n.requirement === "ALTERNATIVE") &&
        conds.some((c) => c.requirement !== "DISABLED")
      ) {
        ctx.logger.warning(
          "Sub-flow {sub} of {flow} is {req}, so Keycloak ignores its conditions and runs it for everyone; make it CONDITIONAL for them to apply",
          { sub: n.name, flow: flowAlias, req: n.requirement },
        );
      }
      walk(n.children);
    }
  };
  walk(after);
}

async function putExec(client: KeycloakClient, flowAlias: string, exec: ApiObject) {
  // Keycloak resets fields left out (a missing priority becomes 0), so send the whole execution back.
  await client.put(execsPath(flowAlias), exec);
}

async function moveTo<T>(
  items: T[],
  item: T,
  position: number,
  step: (direction: "raise" | "lower") => Promise<void>,
): Promise<boolean> {
  let at = items.indexOf(item);
  const target = Math.min(position, items.length - 1);
  if (at === target) return false;
  while (at > target) {
    await step("raise");
    at--;
  }
  while (at < target) {
    await step("lower");
    at++;
  }
  return true;
}

/** Settings a provider declares, for checking config before it is sent. */
async function propertiesOf(client: KeycloakClient, path: string): Promise<ApiObject[]> {
  try {
    const d = await client.get<ApiObject>(path);
    return isObject(d) && Array.isArray(d.properties) ? d.properties as ApiObject[] : [];
  } catch (err) {
    if (isApiStatus(err, 404)) return [];
    throw err;
  }
}

function checkConfig(ctx: Ctx, props: ApiObject[], config: Record<string, string>, what: string) {
  const secretKeys = Object.keys(config).filter((k) =>
    SECRET_KEY.test(k) || props.some((p) => p.name === k && p.secret === true)
  );
  if (secretKeys.length) {
    throw new Error(
      `config of ${what} must not hold secrets (${
        secretKeys.join(", ")
      }): method arguments are stored as given. Set secret settings in the admin console`,
    );
  }
  if (!props.length) return;
  const problems: string[] = [];
  const unknown: string[] = [];
  for (const [k, v] of Object.entries(config)) {
    const p = props.find((x) => x.name === k);
    if (!p) {
      unknown.push(k);
      continue;
    }
    const type = String(p.type ?? "");
    if (type === "boolean" && v !== "true" && v !== "false") problems.push(`${k} must be "true" or "false"`);
    if (type === "List" && Array.isArray(p.options) && p.options.length && !p.options.map(String).includes(v)) {
      problems.push(`${k} must be one of ${p.options.map(String).join(", ")}`);
    }
  }
  if (problems.length) throw new Error(`config of ${what}: ${problems.join("; ")}`);
  if (unknown.length) {
    ctx.logger.warning("{what} does not declare settings {keys}; they are sent anyway (known: {known})", {
      what,
      keys: unknown.join(", "),
      known: props.map((p) => p.name).join(", "),
    });
  }
}

/** Checks step settings before anything is written. */
async function validateStepConfig(
  ctx: Ctx,
  client: KeycloakClient,
  flowAlias: string,
  n: Node,
  config: Record<string, string>,
) {
  if (n.exec.configurable !== true) {
    throw new Error(`step ${pathOf(n)} of flow ${flowAlias} has no settings (Keycloak would store them, unused)`);
  }
  if (n.provider) {
    checkConfig(
      ctx,
      await propertiesOf(client, `/authentication/config-description/${enc(n.provider)}`),
      config,
      `step ${n.name}`,
    );
  }
}

async function setStepConfig(
  ctx: Ctx,
  client: KeycloakClient,
  flowAlias: string,
  n: Node,
  config: Record<string, string>,
  remove: string[],
  alias: string | undefined,
): Promise<{ undo: () => Promise<void> } | null> {
  const existing = await stepConfig(client, n);
  if (existing) {
    const have = stringMap(existing.config);
    const want = { ...have, ...config };
    for (const k of remove) delete want[k];
    if (JSON.stringify(Object.entries(want).sort()) === JSON.stringify(Object.entries(have).sort())) {
      ctx.logger.info("Step {step} already has these settings", { step: n.name });
      return null;
    }
    // Keycloak replaces the whole config, alias included, so send all of it.
    const id = String(existing.id);
    ctx.logger.info("Updating settings of step {step}: {keys}", {
      step: n.name,
      keys: [...Object.keys(config), ...remove.map((k) => `-${k}`)].join(", "),
    });
    await client.put(`/authentication/config/${enc(id)}`, { id, alias: existing.alias, config: want });
    return { undo: async () => void await client.put(`/authentication/config/${enc(id)}`, existing) };
  }
  if (!Object.keys(config).length) return null;
  // Config names are unique across the realm, so the default carries the step's id.
  const cfgAlias = alias ?? `${flowAlias} ${n.provider ?? n.name} ${n.id.slice(-12)}`;
  ctx.logger.info("Adding settings {alias} to step {step}", { alias: cfgAlias, step: n.name });
  const res = await client.post(`/authentication/executions/${enc(n.id)}/config`, { alias: cfgAlias, config });
  const id = createdId(res.headers);
  return {
    undo: async () => {
      if (id) await client.delete(`/authentication/config/${enc(id)}`);
    },
  };
}

const byPriority = (list: ApiObject[]) =>
  [...list].sort((a, b) => (Number(a.priority) || 0) - (Number(b.priority) || 0));

async function requiredActions(client: KeycloakClient): Promise<ApiObject[]> {
  const list = await client.get<ApiObject[]>("/authentication/required-actions");
  return Array.isArray(list) ? list : [];
}

async function writeRequiredActions(ctx: Ctx, client: KeycloakClient) {
  const list = await requiredActions(client);
  const unreg = await client.get<ApiObject[]>("/authentication/unregistered-required-actions");
  const actions = list.map((a) => ({
    alias: str(a.alias),
    name: str(a.name),
    providerId: String(a.providerId),
    enabled: a.enabled === true,
    defaultAction: a.defaultAction === true,
    priority: typeof a.priority === "number" ? a.priority : 0,
    config: redact(stringMap(a.config)),
  }));
  const broken = actions.filter((a) => !a.alias);
  if (broken.length) {
    ctx.logger.warning(
      "Required actions {ids} have no alias (an incomplete update cleared it); the admin API can no longer change them",
      { ids: broken.map((a) => a.providerId).join(", ") },
    );
  }
  const handle = await ctx.writeResource("requiredActions", "required-actions", {
    count: actions.length,
    actions,
    unregistered: (Array.isArray(unreg) ? unreg : []).map((u) => ({
      providerId: String(u.providerId),
      name: String(u.name ?? u.providerId),
    })),
    fetchedAt: now(),
  });
  ctx.logger.info("Recorded {count} required actions ({enabled} enabled)", {
    count: actions.length,
    enabled: actions.filter((a) => a.enabled).length,
  });
  return handle;
}

/** Sign-in flows in use, with their trees, for checks that look across them. */
async function signInTrees(client: KeycloakClient): Promise<Array<{ alias: string; all: Node[] }>> {
  const usage = await readUsage(client);
  const out: Array<{ alias: string; all: Node[] }> = [];
  for (const f of usage.flows) {
    const reached = reachedFlows(f, usage);
    if (reached.some((t) => usesOf(t, usage, client.realm).some((u) => u.signIn))) {
      out.push({ alias: String(f.alias), all: buildTree(usage.lists.get(String(f.id)) ?? []).all });
    }
  }
  return out;
}

/** A step is on when it and every sub-flow above it are enabled. */
const isOn = (n: Node): boolean => n.requirement !== "DISABLED" && (!n.parent || isOn(n.parent));

function typeList(v: unknown) {
  return (Array.isArray(v) ? v as ApiObject[] : []).map((t) => ({
    id: String(t.id),
    name: str(t.displayName) ?? str(t.name),
    description: str(t.description),
  })).sort((a, b) => a.id.localeCompare(b.id));
}

// ---------------------------------------------------------------- behavior

/** The Keycloak authentication behavior: sign-in flows, their bindings, and required actions of one realm. */
export const behavior = {
  type: "@dodgy-cloud/keycloak/authentication",
  version: "2026.12.20.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    flow: {
      description: "A top-level authentication flow, its steps and where it is used",
      schema: FlowSchema,
      ...LONG,
    },
    flowList: { description: "A realm's top-level flows and its flow bindings", schema: FlowListSchema, ...LISTING },
    requiredActions: { description: "A realm's required actions", schema: RequiredActionsSchema, ...LISTING },
    stepTypes: {
      description: "Authenticators, form actions and client authenticators the server offers",
      schema: StepTypesSchema,
      ...LISTING,
    },
    deletion: {
      description: "A note that a flow was deleted",
      schema: FlowDeletionSchema,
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
    list_flows: {
      description: "List the realm's top-level authentication flows, where each is used, and the realm's flow bindings",
      kind: "list",
      arguments: ListFlowsArgs,
      execute: async (_args: z.infer<typeof ListFlowsArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const flows = await listFlows(client);
        const usage = await readUsage(client);
        const list = flows.map((f) => ({
          alias: String(f.alias),
          id: String(f.id),
          kind: String(f.providerId ?? "basic-flow"),
          builtIn: f.builtIn === true,
          description: str(f.description),
          usedBy: usesOf(f, usage, client.realm).map(useText),
        })).sort((a, b) => a.alias.localeCompare(b.alias));
        const handle = await ctx.writeResource("flowList", "flow-list", {
          count: list.length,
          bindings: Object.fromEntries(BINDINGS.map((b) => [b, usage.realm[b] ?? null])),
          flows: list,
          fetchedAt: now(),
        });
        ctx.logger.info("Found {count} flows", { count: list.length });
        return { dataHandles: [handle] };
      },
    },
    get_flow: {
      description:
        "Read a flow: its steps and their settings, where it is used, and whether it lets users in without proof",
      kind: "read",
      arguments: FlowArgs,
      execute: async (args: z.infer<typeof FlowArgs>, ctx: Ctx) => {
        return { dataHandles: [await writeFlow(ctx, clientFor(ctx), args.flow)] };
      },
    },
    copy_flow: {
      description: "Copy a flow (often a built-in one) to change it; an existing newName is recorded unchanged",
      arguments: CopyFlowArgs,
      execute: async (args: z.infer<typeof CopyFlowArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const have = await findFlow(client, args.newName);
        if (have) {
          ctx.logger.info("Flow {alias} already exists; not copying {from} again (delete it first to copy afresh)", {
            alias: args.newName,
            from: args.flow,
          });
          if (args.description !== undefined && (have.description ?? "") !== args.description) {
            await client.put(`${FLOWS}/${enc(String(have.id))}`, flowRep(have, { description: args.description }));
          }
          return { dataHandles: [await writeFlow(ctx, client, args.newName)] };
        }
        const src = await requireFlow(client, args.flow);
        ctx.logger.info("Copying flow {from} to {to}", { from: src.alias, to: args.newName });
        try {
          await client.post(`${FLOWS}/${enc(String(src.alias))}/copy`, { newName: args.newName });
        } catch (err) {
          if (isApiStatus(err, 409)) {
            throw new Error(
              `${
                errorText(err)
              } — "${args.newName}" is taken, perhaps by a sub-flow (aliases are unique across all flows of the realm)`,
            );
          }
          throw err;
        }
        if (args.description !== undefined) {
          const f = await requireFlow(client, args.newName);
          await client.put(`${FLOWS}/${enc(String(f.id))}`, flowRep(f, { description: args.description }));
        }
        return { dataHandles: [await writeFlow(ctx, client, args.newName)] };
      },
    },
    create_flow: {
      description: "Create an empty top-level flow; an existing alias is recorded unchanged",
      arguments: CreateFlowArgs,
      execute: async (args: z.infer<typeof CreateFlowArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const providerId = args.kind === "client" ? "client-flow" : "basic-flow";
        const existing = await findFlow(client, args.alias);
        if (existing) {
          if (existing.providerId !== providerId) {
            throw new Error(`flow ${args.alias} already exists as a ${existing.providerId}, not a ${providerId}`);
          }
          ctx.logger.info("Flow {alias} already exists; not creating it", { alias: args.alias });
          if (args.description !== undefined && (existing.description ?? "") !== args.description) {
            await client.put(
              `${FLOWS}/${enc(String(existing.id))}`,
              flowRep(existing, { description: args.description }),
            );
          }
          return { dataHandles: [await writeFlow(ctx, client, args.alias)] };
        }
        ctx.logger.info("Creating {kind} flow {alias}", { kind: providerId, alias: args.alias });
        try {
          await client.post(FLOWS, {
            alias: args.alias,
            providerId,
            topLevel: true,
            builtIn: false,
            description: args.description ?? "",
          });
        } catch (err) {
          if (isApiStatus(err, 409)) {
            throw new Error(`${errorText(err)} — "${args.alias}" is taken, perhaps by a sub-flow`);
          }
          throw err;
        }
        return { dataHandles: [await writeFlow(ctx, client, args.alias)] };
      },
    },
    update_flow: {
      description: "Rename a flow or change its description; its bindings follow a rename",
      arguments: UpdateFlowArgs,
      execute: async (args: z.infer<typeof UpdateFlowArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        if (args.newName === undefined && args.description === undefined) {
          throw new Error(`Nothing to update on flow ${args.flow}: pass newName or description`);
        }
        const f = await requireFlow(client, args.flow);
        if (args.newName !== undefined && args.newName !== f.alias) {
          if (f.builtIn === true) throw new Error(`flow ${f.alias} is built in and cannot be renamed; copy it instead`);
          if (await findFlow(client, args.newName)) {
            throw new Error(`a flow named ${args.newName} already exists in realm ${client.realm}`);
          }
        }
        ctx.logger.info("Updating flow {alias}", { alias: f.alias });
        await client.put(
          `${FLOWS}/${enc(String(f.id))}`,
          flowRep(f, { alias: args.newName ?? f.alias, description: args.description ?? f.description ?? "" }),
        );
        return { dataHandles: [await writeFlow(ctx, client, String(f.id))] };
      },
    },
    delete_flow: {
      description: "Delete a flow that nothing uses; needs confirm set to its alias",
      arguments: DeleteFlowArgs,
      execute: async (args: z.infer<typeof DeleteFlowArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const f = await requireFlow(client, args.flow);
        const alias = String(f.alias);
        if (f.builtIn === true) throw new Error(`flow ${alias} is built in and cannot be deleted`);
        const uses = usesOf(f, await readUsage(client), client.realm);
        if (uses.length) {
          throw new Error(
            `flow ${alias} is in use, as ${
              uses.map(useText).join(", ")
            }; bind another flow there first (bind_flow; update_idp for identity providers; remove_step for a flow using it as a sub-flow)`,
          );
        }
        requireConfirm(args.confirm, alias, "flow");
        ctx.logger.warning("Deleting flow {alias}", { alias });
        await client.delete(`${FLOWS}/${enc(String(f.id))}`);
        const handle = await ctx.writeResource("deletion", `deleted-flow-${name1(alias)}`, {
          alias,
          id: String(f.id),
          realm: client.realm,
          deletedAt: now(),
        });
        return { dataHandles: [handle] };
      },
    },
    add_step: {
      description:
        "Add an authenticator or a sub-flow to a flow, optionally turned on, placed and configured; an existing one is changed instead",
      arguments: AddStepArgs,
      execute: async (args: z.infer<typeof AddStepArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        if (!args.provider === !args.subflow) throw new Error("add_step: pass either provider or subflow");
        const f = await requireFlow(client, args.flow);
        const alias = String(f.alias);
        if (f.builtIn === true) {
          throw new Error(`flow ${alias} is built in, so steps cannot be added to it; copy it with copy_flow first`);
        }
        const t = await readTree(client, alias);
        const parent = findSubflow(t.all, args.parent, alias);
        const siblings = parent ? parent.children : t.top;
        const target = parent ? parent.name : alias;
        const clientFlow = f.providerId === "client-flow";
        let existing = siblings.find((n) =>
          args.subflow ? n.subflow && n.name === args.subflow : !n.subflow && n.provider === args.provider
        );
        if (args.subflow && !existing && t.all.some((n) => n.subflow && n.name === args.subflow)) {
          throw new Error(`sub-flow ${args.subflow} is already elsewhere in flow ${alias}; aliases are unique`);
        }
        let added = false;
        let ownAdd = false;
        if (existing) {
          ctx.logger.info("{target} already has {step}; changing it instead of adding another", {
            target,
            step: existing.name,
          });
        } else {
          if (args.provider) {
            const parentProvider = parent?.provider ?? null;
            const kind = clientFlow
              ? "client-authenticator-providers"
              : parentProvider === "registration-page-form"
              ? "form-action-providers"
              : "authenticator-providers";
            const known = typeList(await client.get(`/authentication/${kind}`)).map((x) => x.id);
            if (!known.includes(args.provider)) {
              throw new Error(
                `"${args.provider}" is not one of the ${kind.replace(/-/g, " ")} this server offers for ${target}: ${
                  known.join(", ")
                }`,
              );
            }
            if (args.requirement === "CONDITIONAL") {
              throw new Error("only sub-flows can be CONDITIONAL; add the step to a conditional sub-flow instead");
            }
            if (args.config) {
              const props = await propertiesOf(client, `/authentication/config-description/${enc(args.provider)}`);
              if (!props.length) throw new Error(`${args.provider} has no settings; leave config out`);
              checkConfig(ctx, props, args.config, `step ${args.provider}`);
            }
            // Keycloak adds a step whose only choice is REQUIRED already turned on: check that first.
            const initial = REQUIRED_ONLY.has(args.provider) ? "REQUIRED" : "DISABLED";
            if (initial !== "DISABLED") {
              ownAdd = (await guard(ctx, client, f, insertStep(parent?.id ?? null, args.provider, initial), {
                confirm: args.confirm,
                allowSelf: args.allowSelf,
                what: `add ${args.provider} to ${target} (Keycloak adds it REQUIRED)`,
              })).own;
            }
            ctx.logger.info("Adding step {provider} to {target}", { provider: args.provider, target });
            await client.post(`${execsPath(target)}/execution`, { provider: args.provider });
          } else {
            ctx.logger.info("Adding sub-flow {sub} to {target}", { sub: args.subflow, target });
            try {
              await client.post(`${execsPath(target)}/flow`, {
                alias: args.subflow,
                type: args.subflowType === "form" ? "form-flow" : "basic-flow",
                // Keycloak needs a provider even for a basic sub-flow, where it is unused; the admin console sends this one.
                provider: "registration-page-form",
                description: args.description ?? "",
              });
            } catch (err) {
              if (isApiStatus(err, 409)) {
                throw new Error(
                  `${errorText(err)} — "${args.subflow}" is taken by another flow or sub-flow of the realm`,
                );
              }
              throw err;
            }
          }
          added = true;
          const fresh = await readTree(client, alias);
          const p2 = findSubflow(fresh.all, args.parent, alias);
          const sibs = p2 ? p2.children : fresh.top;
          existing = [...sibs].reverse().find((n) =>
            args.subflow ? n.subflow && n.name === args.subflow : !n.subflow && n.provider === args.provider
          );
          if (!existing) throw new Error(`Keycloak accepted the new step, but it is not in ${target}`);
        }
        const takeOut = async () => {
          try {
            await client.delete(`/authentication/executions/${enc(existing!.id)}`);
            ctx.logger.info("Took the new step {step} out again", { step: existing!.name });
          } catch (e) {
            ctx.logger.warning("Could not take the new step {step} out again: {err}", {
              step: existing!.name,
              err: errorText(e),
            });
          }
        };
        if (added && args.provider && existing.requirement !== "DISABLED" && !REQUIRED_ONLY.has(args.provider)) {
          // Keycloak turned on a step that was not expected to be: check it now, and take it out if refused.
          try {
            ownAdd = (await guard(ctx, client, f, removeStep(existing.id), {
              confirm: args.confirm,
              allowSelf: args.allowSelf,
              what: `add ${args.provider} to ${target} (Keycloak added it ${existing.requirement})`,
              reverse: true,
            })).own || ownAdd;
          } catch (err) {
            await takeOut();
            throw err;
          }
        }
        if (added && ownAdd) {
          const id = existing.id;
          await proveSelf(
            ctx,
            () => client.delete(`/authentication/executions/${enc(id)}`).then(() => {}),
            `flow ${alias}`,
          );
        }
        try {
          await changeStep(ctx, client, f, existing.id, {
            requirement: args.requirement,
            position: args.position,
            config: args.config,
            removeConfig: [],
            configAlias: args.configAlias,
            confirm: args.confirm,
            allowSelf: args.allowSelf,
          });
        } catch (err) {
          // A step this run added, then could not set up, is taken out again rather than left behind.
          if (added) await takeOut();
          throw err;
        }
        return { dataHandles: [await writeFlow(ctx, client, alias)] };
      },
    },
    set_step: {
      description: "Change a step of a flow: turn it on or off (its requirement), move it, or change its settings",
      arguments: SetStepArgs,
      execute: async (args: z.infer<typeof SetStepArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        if (
          args.requirement === undefined && args.position === undefined && args.config === undefined &&
          !args.removeConfig?.length
        ) {
          throw new Error("set_step: pass requirement, position, config or removeConfig");
        }
        const f = await requireFlow(client, args.flow);
        const t = await readTree(client, String(f.alias));
        const n = findStep(t.all, args.step, args.parent, String(f.alias));
        await changeStep(ctx, client, f, n.id, {
          requirement: args.requirement,
          position: args.position,
          config: args.config,
          removeConfig: args.removeConfig ?? [],
          configAlias: args.configAlias,
          confirm: args.confirm,
          allowSelf: args.allowSelf,
        });
        return { dataHandles: [await writeFlow(ctx, client, String(f.alias))] };
      },
    },
    remove_step: {
      description: "Remove a step or sub-flow (with everything in it) from a flow",
      arguments: RemoveStepArgs,
      execute: async (args: z.infer<typeof RemoveStepArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const f = await requireFlow(client, args.flow);
        const alias = String(f.alias);
        if (f.builtIn === true) {
          throw new Error(`flow ${alias} is built in, so its steps cannot be removed; copy it with copy_flow first`);
        }
        const t = await readTree(client, alias);
        const n = findStep(t.all, args.step, args.parent, alias);
        if (n.subflow && n.children.length && args.confirm !== n.name && args.confirm !== alias) {
          throw new Error(
            `Refusing to remove sub-flow ${n.name}: its ${n.children.length} steps go with it. Pass confirm: ${
              JSON.stringify(n.name)
            } to go ahead`,
          );
        }
        const { own } = await guard(ctx, client, f, removeStep(n.id), {
          confirm: args.confirm === n.name ? undefined : args.confirm,
          allowSelf: args.allowSelf,
          what: `remove ${pathOf(n)} from flow ${alias}`,
        });
        if (
          isCondition(n.provider) && n.parent?.requirement === "CONDITIONAL" &&
          !n.parent.children.some((c) => c.id !== n.id && isCondition(c.provider) && c.requirement !== "DISABLED")
        ) {
          ctx.logger.warning(
            "Conditional sub-flow {sub} of {flow} is left with no enabled condition, so it never runs",
            {
              sub: n.parent.name,
              flow: alias,
            },
          );
        }
        if (own && n.requirement !== "DISABLED") {
          // A removed step cannot be put back as it was, so on the definition's own flow it is turned off and
          // tested first.
          const choices = Array.isArray(n.exec.requirementChoices) ? n.exec.requirementChoices.map(String) : [];
          if (!choices.includes("DISABLED")) {
            throw new Error(
              `Refusing to remove ${
                pathOf(n)
              } from flow ${alias}: this definition signs in through the flow, and the step cannot be turned off first to test the change. Bind another flow, or remove it in the admin console`,
            );
          }
          ctx.logger.info("Turning {path} off first, to test signing in without it", { path: pathOf(n) });
          await putExec(client, alias, { ...n.exec, requirement: "DISABLED" });
          await proveSelf(ctx, () => putExec(client, alias, n.exec), `flow ${alias}`);
        }
        ctx.logger.info("Removing {path} from flow {alias}", { path: pathOf(n), alias });
        await client.delete(`/authentication/executions/${enc(n.id)}`);
        return { dataHandles: [await writeFlow(ctx, client, alias)] };
      },
    },
    bind_flow: {
      description:
        "Choose the flow the realm, or one client, uses for browser login, direct grant, registration and so on",
      arguments: BindFlowArgs,
      execute: async (args: z.infer<typeof BindFlowArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const b = args.binding;
        const flows = await listFlows(client);
        const usage = await readUsage(client);
        let target: ApiObject | null = null;
        if (args.flow !== "") {
          target = flows.find((f) => f.alias === args.flow) ?? flows.find((f) => f.id === args.flow) ?? null;
          if (!target) await requireFlow(client, args.flow);
        } else if (!args.client) {
          throw new Error(
            'bind_flow: flow "" (no flow) is only for removing a client\'s override; the realm always needs one',
          );
        }
        if (target) {
          const want = b === "clientAuthentication" ? "client-flow" : "basic-flow";
          if (String(target.providerId ?? "basic-flow") !== want) {
            throw new Error(
              `flow ${target.alias} is a ${target.providerId}, but the ${BINDING_LABEL[b]} binding needs a ${want}`,
            );
          }
        }
        const label = args.client
          ? `the ${BINDING_LABEL[b]} flow of client ${args.client}`
          : `the realm's ${BINDING_LABEL[b]} flow`;
        // Work out what changes, and how to put it back.
        let current: ApiObject | null;
        let apply: () => Promise<void>;
        let undo: () => Promise<void>;
        if (args.client) {
          const key = CLIENT_OVERRIDES[b];
          if (!key) throw new Error(`clients can override only the browser and directGrant flows, not ${b}`);
          const list = await client.get<ApiObject[]>("/clients", { clientId: args.client, search: false });
          const c = (Array.isArray(list) ? list : []).find((x) => x.clientId === args.client);
          if (!c) throw new Error(`client "${args.client}" not found in realm ${client.realm}`);
          const rep = requireObject(await client.get(`/clients/${enc(String(c.id))}`), "client");
          const overrides = stringMap(rep.authenticationFlowBindingOverrides);
          const had = overrides[key] ?? "";
          current = had ? flows.find((f) => f.id === had) ?? null : null;
          const realmFlow = flows.find((f) => f.alias === usage.realm[b]) ?? null;
          // Keycloak merges overrides key by key; "" removes one.
          const send = (v: string) =>
            client.put(`/clients/${enc(String(c.id))}`, { ...rep, authenticationFlowBindingOverrides: { [key]: v } });
          if ((target ? String(target.id) : "") === had) {
            ctx.logger.info("{label} is already {flow}", { label, flow: target?.alias ?? "the realm's" });
            return {
              dataHandles: [await writeFlow(ctx, client, String(target?.id ?? realmFlow?.id ?? usage.realm[b]))],
            };
          }
          const value = target ? String(target.id) : "";
          apply = () => send(value).then(() => {});
          undo = () => send(had).then(() => {});
          current = current ?? realmFlow;
          target = target ?? realmFlow;
        } else {
          const key = REALM_BINDINGS[b];
          current = flows.find((f) => f.alias === usage.realm[b]) ?? null;
          if (current && target && current.id === target.id) {
            ctx.logger.info("{label} is already {flow}", { label, flow: target.alias });
            return { dataHandles: [await writeFlow(ctx, client, String(target.id))] };
          }
          const old = usage.realm[b] ?? null;
          apply = () => client.put("", { [key]: target!.alias }).then(() => {});
          undo = async () => {
            if (old) await client.put("", { [key]: old });
          };
        }
        if (!target) throw new Error(`no flow to bind as ${label}`);
        // Check the flow that will be in effect, against the one there now, as this binding runs it.
        const mode = modeOf(b);
        const treeOf = (f: ApiObject) => buildTree(usage.lists.get(String(f.id)) ?? []).top;
        const a = current
          ? assess(treeOf(current), mode)
          : { checkedAs: MODE_LABEL[mode], canSignIn: true, withoutProof: null };
        const n = assess(treeOf(target), mode);
        const alias = String(target.alias);
        if (SIGN_IN.has(b) && n.withoutProof && !a.withoutProof && args.confirm !== alias) {
          throw new Error(
            `Refusing to make ${alias} ${label}: run as a ${n.checkedAs} flow, it lets a user sign in by naming an account, without a password or any other proof, through: ${
              n.withoutProof.join(", ")
            }. Pass confirm: ${JSON.stringify(alias)} if that is really wanted`,
          );
        }
        if ((SIGN_IN.has(b) || b === "clientAuthentication") && !n.canSignIn && args.confirm !== alias) {
          throw new Error(
            `Refusing to make ${alias} ${label}: ${
              b === "clientAuthentication"
                ? "public clients and clients with a secret could not authenticate through it (Keycloak runs only the first REQUIRED client authenticator, and they need Client Id and Secret)"
                : `run as a ${n.checkedAs} flow, no way through it identifies a user, so nobody could sign in through it`
            }. Pass confirm: ${JSON.stringify(alias)} to go ahead`,
          );
        }
        // The definition's own sign-in: its client is authenticated through the realm's client authentication
        // flow on every grant; a password sign-in also uses its client's direct grant override, or the realm's.
        const myClient = ctx.globalArgs.clientId ?? "admin-cli";
        const myOverride = usage.clients.some((c) => c.clientId === myClient && c.overrides.direct_grant);
        const self = client.realm === client.authRealm && (
          b === "clientAuthentication" ||
          (!!ctx.globalArgs.username && b === "directGrant" && (args.client ? args.client === myClient : !myOverride))
        );
        if (self && !args.allowSelf) {
          throw new Error(
            `Refusing to change ${label}: this definition signs in through it, and the change could lock it out. Pass allowSelf: true to go ahead; the change is then tested by signing in again, and undone if that fails`,
          );
        }
        ctx.logger.info("Making {flow} {label} (was {old})", { flow: alias, label, old: current?.alias ?? "none" });
        await apply();
        if (self) await proveSelf(ctx, undo, label);
        return { dataHandles: [await writeFlow(ctx, client, String(target.id))] };
      },
    },
    list_required_actions: {
      description:
        "List the realm's required actions (enabled, default for new users, order, settings) and unregistered ones",
      kind: "list",
      arguments: ListRequiredActionsArgs,
      execute: async (_args: z.infer<typeof ListRequiredActionsArgs>, ctx: Ctx) => {
        return { dataHandles: [await writeRequiredActions(ctx, clientFor(ctx))] };
      },
    },
    set_required_action: {
      description:
        "Turn a required action on or off, make it default for new users, move it, or change its settings; registers it first if needed",
      arguments: SetRequiredActionArgs,
      execute: async (args: z.infer<typeof SetRequiredActionArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        if (
          args.enabled === undefined && args.defaultAction === undefined && args.position === undefined &&
          args.config === undefined
        ) {
          throw new Error("set_required_action: pass enabled, defaultAction, position or config");
        }
        const match = (a: ApiObject) =>
          a.alias === args.action || a.providerId === args.action || a.name === args.action;
        let list = await requiredActions(client);
        let ra = list.find((a) => a.alias === args.action) ?? list.find(match);
        if (!ra) {
          const unreg = await client.get<ApiObject[]>("/authentication/unregistered-required-actions");
          const u = (Array.isArray(unreg) ? unreg : []).find(match);
          if (!u) {
            throw new Error(
              `required action "${args.action}" not found in realm ${client.realm}; it has ${
                list.map((a) => a.alias ?? a.providerId).join(", ")
              }`,
            );
          }
          ctx.logger.info("Registering required action {id}", { id: u.providerId });
          await client.post("/authentication/register-required-action", { providerId: u.providerId, name: u.name });
          list = await requiredActions(client);
          ra = list.find(match);
          if (!ra) throw new Error(`Keycloak registered ${u.providerId} but does not list it`);
        }
        const alias = str(ra.alias);
        if (!alias || !str(ra.name)) {
          throw new Error(
            `required action ${ra.providerId} has lost its alias or name (an earlier update sent only some fields), and the admin API cannot change it any more`,
          );
        }
        const enabled = args.enabled ?? ra.enabled === true;
        const defaultAction = args.defaultAction ?? (enabled ? ra.defaultAction === true : false);
        if (defaultAction && !enabled) {
          throw new Error(
            `required action ${alias} cannot be default for new users while it is disabled; pass enabled: true too`,
          );
        }
        const path = `/authentication/required-actions/${enc(alias)}`;
        if (enabled !== (ra.enabled === true) || defaultAction !== (ra.defaultAction === true)) {
          if (!enabled && SETUP_ACTIONS[alias]) {
            for (const t of await signInTrees(client)) {
              const users = t.all.filter((n) => n.provider && SETUP_ACTIONS[alias].includes(n.provider) && isOn(n));
              if (users.length) {
                ctx.logger.warning(
                  "Flow {flow} still asks for {steps}; with {action} off, users who have not set that up yet cannot do so at sign-in",
                  { flow: t.alias, steps: users.map((n) => n.name).join(", "), action: alias },
                );
              }
            }
          }
          ctx.logger.info("Setting required action {alias}: enabled {enabled}, default for new users {def}", {
            alias,
            enabled,
            def: defaultAction,
          });
          // Keycloak clears every field left out, alias and name included, which breaks the action for good: send all.
          await client.put(path, { ...ra, enabled, defaultAction });
        }
        if (args.config !== undefined) {
          checkConfig(
            ctx,
            await propertiesOf(client, `${path}/config-description`),
            args.config,
            `required action ${alias}`,
          );
          let have: Record<string, string> = {};
          try {
            const c = await client.get<ApiObject>(`${path}/config`);
            have = stringMap(isObject(c) ? c.config : {});
          } catch (err) {
            if (!isApiStatus(err, 404)) throw err;
          }
          const want = { ...have, ...args.config };
          if (JSON.stringify(Object.entries(want).sort()) !== JSON.stringify(Object.entries(have).sort())) {
            ctx.logger.info("Updating settings of required action {alias}: {keys}", {
              alias,
              keys: Object.keys(args.config).join(", "),
            });
            await client.put(`${path}/config`, { config: want });
          }
        }
        if (args.position !== undefined) {
          // Keycloak moves an action by swapping it with its neighbour, whichever that is, so count every action.
          const ordered = byPriority(await requiredActions(client));
          const me = ordered.find((a) => a.alias === alias)!;
          const target = Math.min(args.position, ordered.length - 1);
          const moved = await moveTo(ordered, me, args.position, async (d) => {
            await client.post(`${path}/${d}-priority`);
          });
          if (moved) {
            const at = byPriority(await requiredActions(client)).findIndex((a) => a.alias === alias);
            if (at !== target) {
              throw new Error(`Keycloak left required action ${alias} at position ${at}, not ${target}`);
            }
            ctx.logger.info("Moved required action {alias} to position {pos}", { alias, pos: target });
          }
        }
        return { dataHandles: [await writeRequiredActions(ctx, client)] };
      },
    },
    list_step_types: {
      description:
        "List the authenticators, form actions and client authenticators the server offers, optionally one's settings",
      kind: "list",
      arguments: ListStepTypesArgs,
      execute: async (args: z.infer<typeof ListStepTypesArgs>, ctx: Ctx) => {
        const client = clientFor(ctx);
        const [authenticators, formActions, clientAuthenticators] = await Promise.all([
          client.get("/authentication/authenticator-providers"),
          client.get("/authentication/form-action-providers"),
          client.get("/authentication/client-authenticator-providers"),
        ]).then((r) => r.map(typeList));
        let provider = null;
        if (args.provider) {
          const known = [...authenticators, ...formActions, ...clientAuthenticators].map((t) => t.id);
          if (!known.includes(args.provider)) {
            throw new Error(`"${args.provider}" is not a provider this server offers; it offers ${known.join(", ")}`);
          }
          const props = await propertiesOf(client, `/authentication/config-description/${enc(args.provider)}`);
          provider = {
            id: args.provider,
            properties: props.map((p) => ({
              name: String(p.name),
              label: str(p.label),
              type: str(p.type),
              defaultValue: p.defaultValue === undefined || p.defaultValue === null ? null : String(p.defaultValue),
              options: Array.isArray(p.options) ? p.options.map(String) : [],
              required: p.required === true,
              secret: p.secret === true,
              helpText: str(p.helpText),
            })),
          };
        }
        const handle = await ctx.writeResource("stepTypes", "step-types", {
          authenticators,
          formActions,
          clientAuthenticators,
          provider,
          fetchedAt: now(),
        });
        ctx.logger.info("Found {a} authenticators, {f} form actions, {c} client authenticators", {
          a: authenticators.length,
          f: formActions.length,
          c: clientAuthenticators.length,
        });
        return { dataHandles: [handle] };
      },
    },
  },
};

/** Changes one step: requirement, position, settings; checked, and for the definition's own flow tested and undone on failure. */
async function changeStep(
  ctx: Ctx,
  client: KeycloakClient,
  f: ApiObject,
  stepId: string,
  opts: {
    requirement?: Requirement;
    position?: number;
    config?: Record<string, string>;
    removeConfig: string[];
    configAlias?: string;
    confirm?: string;
    allowSelf?: boolean;
  },
) {
  const alias = String(f.alias);
  const t = await readTree(client, alias);
  const n = t.all.find((x) => x.id === stepId);
  if (!n) throw new Error(`step ${stepId} is not in flow ${alias}`);
  const choices = Array.isArray(n.exec.requirementChoices) ? n.exec.requirementChoices.map(String) : [];
  const req = opts.requirement;
  if (req !== undefined && choices.length && !choices.includes(req)) {
    // Keycloak stores a requirement the step does not support, which then behaves unpredictably.
    throw new Error(`step ${pathOf(n)} accepts ${choices.join(", ")}, not ${req}`);
  }
  const sibs = siblingsIn(t, n);
  const from = sibs.indexOf(n);
  const to = opts.position === undefined ? from : Math.min(opts.position, sibs.length - 1);
  const changesReq = req !== undefined && req !== n.requirement;
  const changesConfig = opts.config !== undefined || opts.removeConfig.length > 0;
  const changesPos = to !== from;
  if (changesPos && f.builtIn === true) {
    throw new Error(`flow ${alias} is built in, so Keycloak does not let its steps move; copy it with copy_flow first`);
  }
  if (changesConfig) await validateStepConfig(ctx, client, alias, n, opts.config ?? {});
  if (!changesReq && !changesConfig && !changesPos) {
    if (req !== undefined || opts.position !== undefined) {
      ctx.logger.info("Step {step} is already {req} at position {pos}", {
        step: pathOf(n),
        req: n.requirement,
        pos: from,
      });
    }
    return;
  }
  const changes: Change[] = [];
  if (changesReq) changes.push(setRequirement(n.id, req!));
  if (changesPos) changes.push(moveStep(n.id, to));
  const { own } = await guard(ctx, client, f, both(...changes), {
    confirm: opts.confirm,
    allowSelf: opts.allowSelf,
    what: [changesReq ? `make ${pathOf(n)} ${req}` : "", changesPos ? `move ${pathOf(n)} to position ${to}` : ""]
      .filter(Boolean).join(" and ") || `change the settings of ${pathOf(n)}`,
  });
  if (changesReq || changesPos) {
    const after = buildTree(structuredClone(t.all.map((x) => x.exec)));
    both(...changes)(after, [after.top]);
    warnConditions(
      ctx,
      alias,
      after.top.filter((x) => after.all.some((y) => y.id === n.id && (y === x || isUnder(y, x)))),
    );
    const factors = n.children.filter((c) => c.requirement !== "DISABLED" && !isCondition(c.provider));
    if (
      changesReq && req === "REQUIRED" && n.subflow && factors.length &&
      factors.every((c) => SECOND.has(c.provider ?? "") && c.requirement === "ALTERNATIVE")
    ) {
      ctx.logger.warning(
        "Sub-flow {sub} is now REQUIRED, but its {steps} are ALTERNATIVE, which offers no set-up: users who have not set one up cannot sign in. Make one of them REQUIRED to have them set it up at sign-in",
        { sub: n.name, steps: factors.map((c) => c.name).join(", ") },
      );
    }
    if (
      changesReq && req === "REQUIRED" &&
      sibs.some((x) => x.id !== n.id && x.requirement === "ALTERNATIVE")
    ) {
      ctx.logger.warning(
        "{parent} now has REQUIRED and ALTERNATIVE steps side by side; Keycloak ignores the ALTERNATIVE ones",
        { parent: n.parent?.name ?? alias },
      );
    }
  }
  const undo: Array<() => Promise<void>> = [];
  const moveBy = async (id: string, target: number) => {
    const fresh = await readTree(client, alias);
    const me = fresh.all.find((x) => x.id === id)!;
    await moveTo(siblingsIn(fresh, me), me, target, async (d) => {
      await client.post(`/authentication/executions/${enc(id)}/${d}-priority`);
    });
    const check = await readTree(client, alias);
    const at = siblingsIn(check, check.all.find((x) => x.id === id)!).findIndex((x) => x.id === id);
    if (at !== target) throw new Error(`Keycloak left ${pathOf(me)} at position ${at}, not ${target}`);
  };
  try {
    if (changesReq) {
      ctx.logger.info("Making {step} {req} (was {old})", { step: pathOf(n), req, old: n.requirement });
      await putExec(client, alias, { ...n.exec, requirement: req });
      undo.push(() => putExec(client, alias, n.exec));
    }
    if (changesConfig) {
      const c = await setStepConfig(ctx, client, alias, n, opts.config ?? {}, opts.removeConfig, opts.configAlias);
      if (c) undo.push(c.undo);
    }
    if (changesPos) {
      ctx.logger.info("Moving {step} from position {from} to {to}", { step: pathOf(n), from, to });
      undo.push(() => moveBy(n.id, from));
      await moveBy(n.id, to);
    }
  } catch (err) {
    if (err instanceof KeycloakApiError && undo.length) {
      ctx.logger.warning("A later part of the change failed; earlier parts were made: {err}", { err: errorText(err) });
    }
    throw err;
  }
  if (own) {
    await proveSelf(ctx, async () => {
      for (const u of undo.reverse()) await u();
    }, `flow ${alias}`);
  }
}

/** True when `n` is somewhere inside `ancestor`. */
function isUnder(n: Node, ancestor: Node): boolean {
  for (let p = n.parent; p; p = p.parent) if (p === ancestor) return true;
  return false;
}
