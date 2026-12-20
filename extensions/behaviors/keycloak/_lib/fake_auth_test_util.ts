/**
 * A fake of Keycloak's authentication admin API (flows, executions, step
 * settings, required actions), layered on {@link FakeKeycloak}. It copies
 * the quirks the behavior has to work around, as seen on Keycloak 26.4:
 * a step update without priority sets it to 0; a requirement the step does
 * not offer is stored anyway; config updates replace everything, alias
 * included; a required-action update clears every field left out; a flow
 * in use, or an unknown flow in a binding, is a bare 500.
 *
 * @module
 */
import { fakeId, FakeKeycloak } from "./fake_server_test_util.ts";

type Obj = Record<string, unknown>;

const json = (body: unknown, status = 200) =>
  new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
const created = (location: string) => new Response(null, { status: 201, headers: { Location: location } });
const e500 = () =>
  json({ error: "unknown_error", error_description: "For more on this error consult the server log." }, 500);

interface Flow {
  id: string;
  alias: string;
  description: string;
  providerId: string;
  topLevel: boolean;
  builtIn: boolean;
}

interface Exec {
  id: string;
  parentFlow: string;
  provider: string | null;
  subFlow: string | null;
  requirement: string;
  priority: number;
  config: string | null;
}

const AUTHENTICATORS: Record<string, string> = {
  "auth-cookie": "Cookie",
  "auth-username-password-form": "Username Password Form",
  "auth-username-form": "Username Form",
  "auth-password-form": "Password Form",
  "auth-otp-form": "OTP Form",
  "identity-provider-redirector": "Identity Provider Redirector",
  "direct-grant-validate-username": "Username Validation",
  "direct-grant-validate-password": "Password",
  "conditional-user-configured": "Condition - user configured",
  "conditional-user-role": "Condition - user role",
  "deny-access-authenticator": "Deny access",
};
const CLIENT_AUTHENTICATORS: Record<string, string> = {
  "client-secret": "Client Id and Secret",
  "client-jwt": "Signed Jwt",
};
const FORM_ACTIONS: Record<string, string> = { "registration-user-creation": "Registration User Profile Creation" };
const CONFIG_DESCRIPTIONS: Record<string, Obj[]> = {
  "identity-provider-redirector": [{ name: "defaultProvider", label: "Default Identity Provider", type: "String" }],
  "conditional-user-role": [
    { name: "condUserRole", label: "User role", type: "Role" },
    { name: "negate", label: "Negate output", type: "boolean" },
  ],
  "auth-otp-form": [],
};
/** Providers whose only requirement choice is REQUIRED; Keycloak adds them already REQUIRED. */
const REQUIRED_ONLY = new Set(["auth-username-form", "auth-username-password-form", "direct-grant-validate-username"]);
const CONFIGURABLE = new Set(["identity-provider-redirector", "conditional-user-role"]);

const displayName = (p: string) => AUTHENTICATORS[p] ?? CLIENT_AUTHENTICATORS[p] ?? FORM_ACTIONS[p] ?? p;

/** Builds the fake on top of a FakeKeycloak, seeding the realm's built-in flows. */
export class FakeAuth {
  flows = new Map<string, Flow>();
  execs: Exec[] = [];
  configs = new Map<string, Obj>();
  requiredActions: Obj[] = [
    {
      alias: "CONFIGURE_TOTP",
      name: "Configure OTP",
      providerId: "CONFIGURE_TOTP",
      enabled: true,
      defaultAction: false,
      priority: 10,
      config: {},
    },
    {
      alias: "TERMS_AND_CONDITIONS",
      name: "Terms and Conditions",
      providerId: "TERMS_AND_CONDITIONS",
      enabled: false,
      defaultAction: false,
      priority: 20,
      config: {},
    },
    {
      alias: "UPDATE_PASSWORD",
      name: "Update Password",
      providerId: "UPDATE_PASSWORD",
      enabled: true,
      defaultAction: false,
      priority: 30,
      config: {},
    },
    {
      alias: "VERIFY_EMAIL",
      name: "Verify Email",
      providerId: "VERIFY_EMAIL",
      enabled: true,
      defaultAction: false,
      priority: 40,
      config: {},
    },
  ];
  unregistered: Obj[] = [{ providerId: "delete_account", name: "Delete Account" }];
  requiredActionConfig = new Map<string, Record<string, string>>();

  constructor(readonly server: FakeKeycloak) {
    const browser = this.addFlow("browser", "basic-flow", true);
    this.addExec(browser, "auth-cookie", "ALTERNATIVE");
    this.addExec(browser, "identity-provider-redirector", "ALTERNATIVE");
    const forms = this.addSubflow(browser, "forms", "ALTERNATIVE");
    this.addExec(forms, "auth-username-password-form", "REQUIRED");
    const otp = this.addSubflow(forms, "Browser - Conditional OTP", "CONDITIONAL");
    this.addExec(otp, "conditional-user-configured", "REQUIRED");
    this.addExec(otp, "auth-otp-form", "REQUIRED");
    const dg = this.addFlow("direct grant", "basic-flow", true);
    this.addExec(dg, "direct-grant-validate-username", "REQUIRED");
    this.addExec(dg, "direct-grant-validate-password", "REQUIRED");
    const clients = this.addFlow("clients", "client-flow", true);
    this.addExec(clients, "client-secret", "ALTERNATIVE");
    this.addExec(clients, "client-jwt", "ALTERNATIVE");
    const reg = this.addFlow("registration", "basic-flow", true);
    const form = this.addSubflow(reg, "registration form", "REQUIRED", "form-flow");
    this.addExec(form, "registration-user-creation", "REQUIRED");
    Object.assign(server.realm, {
      browserFlow: "browser",
      directGrantFlow: "direct grant",
      registrationFlow: "registration",
      clientAuthenticationFlow: "clients",
    });
  }

  addFlow(alias: string, providerId = "basic-flow", builtIn = false, topLevel = true): Flow {
    const f = { id: fakeId(), alias, description: "", providerId, topLevel, builtIn };
    this.flows.set(f.id, f);
    return f;
  }

  addExec(flow: Flow, provider: string, requirement = "DISABLED"): Exec {
    const sibs = this.execs.filter((e) => e.parentFlow === flow.id);
    const x = {
      id: fakeId(),
      parentFlow: flow.id,
      provider,
      subFlow: null,
      requirement,
      priority: (sibs.length + 1) * 10,
      config: null,
    };
    this.execs.push(x);
    return x;
  }

  addSubflow(parent: Flow, alias: string, requirement = "DISABLED", providerId = "basic-flow"): Flow {
    const f = this.addFlow(alias, providerId, parent.builtIn, false);
    const x = this.addExec(parent, providerId === "form-flow" ? "registration-page-form" : "", requirement);
    x.provider = providerId === "form-flow" ? "registration-page-form" : null;
    x.subFlow = f.id;
    return f;
  }

  flowByAlias(alias: string): Flow | undefined {
    return [...this.flows.values()].find((f) => f.alias === alias);
  }

  /** The exec in `flow` (top-level alias) whose display name is `name`. */
  exec(flowAlias: string, name: string): Exec {
    const all = this.#flat(this.flowByAlias(flowAlias)!);
    const hit = all.find((e) => e.displayName === name);
    if (!hit) throw new Error(`no exec ${name} in ${flowAlias}`);
    return this.execs.find((x) => x.id === hit.id)!;
  }

  #children(flowId: string): Exec[] {
    return this.execs.filter((e) => e.parentFlow === flowId).sort((a, b) => a.priority - b.priority);
  }

  #topOf(flowId: string): Flow {
    if (this.flows.get(flowId)?.topLevel) return this.flows.get(flowId)!;
    const parentExec = this.execs.find((e) => e.subFlow === flowId);
    return parentExec ? this.#topOf(parentExec.parentFlow) : this.flows.get(flowId)!;
  }

  #flat(flow: Flow, level = 0): Obj[] {
    const out: Obj[] = [];
    this.#children(flow.id).forEach((e, index) => {
      const sub = e.subFlow ? this.flows.get(e.subFlow)! : null;
      const cfg = e.config ? this.configs.get(e.config) : null;
      const isCond = !!e.provider && e.provider.startsWith("conditional-");
      out.push({
        id: e.id,
        requirement: e.requirement,
        displayName: sub ? sub.alias : displayName(String(e.provider)),
        requirementChoices: sub
          ? ["REQUIRED", "ALTERNATIVE", "DISABLED", "CONDITIONAL"]
          : isCond
          ? ["REQUIRED", "DISABLED"]
          : REQUIRED_ONLY.has(String(e.provider))
          ? ["REQUIRED"]
          : ["REQUIRED", "ALTERNATIVE", "DISABLED"],
        configurable: !!e.provider && CONFIGURABLE.has(e.provider),
        ...(e.provider ? { providerId: e.provider } : {}),
        ...(sub ? { authenticationFlow: true, flowId: sub.id } : {}),
        ...(cfg ? { authenticationConfig: cfg.id, alias: cfg.alias } : {}),
        level,
        index,
        priority: e.priority,
      });
      if (sub) out.push(...this.#flat(sub, level + 1));
    });
    return out;
  }

  #inUse(f: Flow): boolean {
    const r = this.server.realm;
    if (Object.entries(r).some(([k, v]) => k.endsWith("Flow") && v === f.alias)) return true;
    if (
      [...this.server.clients.values()].some((c) =>
        Object.values((c.authenticationFlowBindingOverrides ?? {}) as Obj).includes(f.id)
      )
    ) return true;
    if (this.execs.some((e) => e.subFlow === f.id)) return true;
    return [...this.server.idps.values()].some((p) =>
      p.firstBrokerLoginFlowAlias === f.alias || p.postBrokerLoginFlowAlias === f.alias
    );
  }

  #deleteFlow(id: string) {
    for (const e of this.execs.filter((x) => x.parentFlow === id)) this.#deleteExec(e);
    this.flows.delete(id);
  }

  #deleteExec(e: Exec) {
    this.execs = this.execs.filter((x) => x !== e);
    if (e.config) this.configs.delete(e.config);
    if (e.subFlow) this.#deleteFlow(e.subFlow);
  }

  #copy(src: Flow, alias: string, prefix: string, topLevel: boolean): Flow {
    const f = this.addFlow(alias, src.providerId, false, topLevel);
    f.description = src.description;
    for (const e of this.#children(src.id)) {
      const x: Exec = { ...e, id: fakeId(), parentFlow: f.id, config: null };
      if (e.subFlow) {
        x.subFlow =
          this.#copy(this.flows.get(e.subFlow)!, `${prefix} ${this.flows.get(e.subFlow)!.alias}`, prefix, false).id;
      }
      if (e.config) {
        const c = this.configs.get(e.config)!;
        const id = fakeId();
        this.configs.set(id, { ...structuredClone(c), id, alias: `${prefix} ${c.alias}` });
        x.config = id;
      }
      this.execs.push(x);
    }
    return f;
  }

  /**
   * Whether the client authentication flow still lets a client in with its
   * secret (or a public client in at all): Keycloak runs only the first
   * REQUIRED client authenticator, or else the alternatives.
   */
  secretWorks(): boolean {
    const f = this.flowByAlias(String(this.server.realm.clientAuthenticationFlow))!;
    const live = this.#children(f.id).filter((e) => e.requirement !== "DISABLED");
    const req = live.filter((e) => e.requirement === "REQUIRED");
    return req.length ? req[0].provider === "client-secret" : live.some((e) => e.provider === "client-secret");
  }

  /** Uses top-level flow `inner` as a sub-flow of `outer`, as realm imports can. */
  addRef(outer: Flow, inner: Flow, requirement = "REQUIRED"): Exec {
    const sibs = this.#children(outer.id);
    const x: Exec = {
      id: fakeId(),
      parentFlow: outer.id,
      provider: null,
      subFlow: inner.id,
      requirement,
      priority: (sibs.at(-1)?.priority ?? 0) + 10,
      config: null,
    };
    this.execs.push(x);
    return x;
  }

  /** The fetch handler: authentication routes here, the rest to the FakeKeycloak. */
  handle = async (req: Request): Promise<Response> => {
    const url = new URL(req.url);
    const m = req.method;
    const raw = m === "GET" ? "" : await req.clone().text();
    let b: Obj = {};
    try {
      b = raw ? JSON.parse(raw) : {};
    } catch { /* form bodies */ }
    if (/\/protocol\/openid-connect\/token$/.test(url.pathname)) {
      // Every grant authenticates the client through the client authentication flow, password grants too.
      if (!this.secretWorks()) {
        return json(
          { error: "unauthorized_client", error_description: "Invalid client or Invalid client credentials" },
          401,
        );
      }
      return this.server.handle(req);
    }
    const rm = url.pathname.match(/^\/admin\/realms\/demo(\/.*)?$/);
    const path = rm?.[1] ?? "";
    if (rm && path === "" && m === "PUT") {
      for (const [k, v] of Object.entries(b)) {
        if (k.endsWith("Flow") && typeof v === "string" && !this.flowByAlias(v)) {
          this.server.log.push(`PUT ${url.pathname}`);
          return json({ errorMessage: "Failed to update realm" }, 500);
        }
      }
      return this.server.handle(req);
    }
    const cm = path.match(/^\/clients\/([^/]+)$/);
    if (rm && cm && m === "PUT" && b.authenticationFlowBindingOverrides !== undefined) {
      const c = this.server.clients.get(cm[1]);
      if (c) {
        const merged = { ...((c.authenticationFlowBindingOverrides ?? {}) as Obj) };
        for (const [k, v] of Object.entries(b.authenticationFlowBindingOverrides as Obj)) {
          if (v === "") delete merged[k];
          else if (!this.flows.has(String(v))) return e500();
          else merged[k] = v;
        }
        return this.server.handle(
          new Request(req.url, {
            method: "PUT",
            headers: req.headers,
            body: JSON.stringify({ ...b, authenticationFlowBindingOverrides: merged }),
          }),
        );
      }
    }
    if (!rm || !path.startsWith("/authentication/")) return this.server.handle(req);

    const line = `${m} ${url.pathname}${url.search}`;
    this.server.log.push(line);
    if (m !== "GET") this.server.bodies.push({ line, body: raw ? b : null });
    const seg = path.split("/").filter(Boolean).map(decodeURIComponent).slice(1);
    const base = `${this.server.base}/admin/realms/demo/authentication`;
    const flowView = (f: Flow) => ({ ...f, authenticationExecutions: [] });

    // ---- providers
    if (seg[0] === "authenticator-providers") {
      return json(Object.entries(AUTHENTICATORS).map(([id, displayName]) => ({ id, displayName, description: "" })));
    }
    if (seg[0] === "client-authenticator-providers") {
      return json(Object.entries(CLIENT_AUTHENTICATORS).map(([id, displayName]) => ({ id, displayName })));
    }
    if (seg[0] === "form-action-providers") {
      return json(Object.entries(FORM_ACTIONS).map(([id, displayName]) => ({ id, displayName })));
    }
    if (seg[0] === "config-description") {
      const props = CONFIG_DESCRIPTIONS[seg[1]];
      return props ? json({ providerId: seg[1], properties: props }) : json({ error: "Could not find provider" }, 404);
    }

    // ---- flows
    if (seg[0] === "flows") {
      if (seg.length === 1 && m === "GET") {
        return json([...this.flows.values()].filter((f) => f.topLevel).map(flowView));
      }
      if (seg.length === 1 && m === "POST") {
        if (this.flowByAlias(String(b.alias))) return json({ errorMessage: "Flow alias already exists" }, 409);
        const f = this.addFlow(String(b.alias), String(b.providerId), false, b.topLevel !== false);
        f.description = String(b.description ?? "");
        return created(`${base}/flows/${f.id}`);
      }
      if (seg[2] === "copy" && m === "POST") {
        const src = this.flowByAlias(seg[1]);
        if (!src) return json({ error: "Flow not found" }, 404);
        if (this.flowByAlias(String(b.newName))) {
          return json({ errorMessage: "New flow alias name already exists" }, 409);
        }
        const f = this.#copy(src, String(b.newName), String(b.newName), true);
        return created(`${base}/flows/${seg[1]}/copy/${f.id}`);
      }
      if (seg[2] === "executions") {
        const f = this.flowByAlias(seg[1]);
        if (!f) return json({ error: "Flow not found" }, 404);
        if (seg.length === 3 && m === "GET") return json(this.#flat(f));
        if (seg.length === 3 && m === "PUT") {
          const e = this.execs.find((x) => x.id === b.id);
          if (!e) return json({ error: "Illegal execution" }, 404);
          if (!["REQUIRED", "ALTERNATIVE", "DISABLED", "CONDITIONAL"].includes(String(b.requirement))) return e500();
          e.requirement = String(b.requirement); // stored even when the step does not offer it
          e.priority = typeof b.priority === "number" ? b.priority : 0; // a missing priority becomes 0
          return json(null, 204);
        }
        if (seg[3] === "execution" && m === "POST") {
          if (this.#topOf(f.id).builtIn) {
            return json({ error: "It is illegal to add execution to a built in flow" }, 400);
          }
          const p = String(b.provider);
          if (!AUTHENTICATORS[p] && !CLIENT_AUTHENTICATORS[p] && !FORM_ACTIONS[p]) {
            return json({ error: `No authentication provider found for id: ${p}` }, 400);
          }
          const sibs = this.#children(f.id);
          const x = this.addExec(f, p, REQUIRED_ONLY.has(p) ? "REQUIRED" : "DISABLED");
          x.priority = (sibs.at(-1)?.priority ?? 0) + 1;
          return created(`${base}/executions/${x.id}`);
        }
        if (seg[3] === "flow" && m === "POST") {
          if (this.flowByAlias(String(b.alias))) {
            return json({ errorMessage: "New flow alias name already exists" }, 409);
          }
          const sibs = this.#children(f.id);
          const sub = this.addSubflow(f, String(b.alias), "DISABLED", String(b.type));
          const x = this.execs.find((e) => e.subFlow === sub.id)!;
          x.priority = (sibs.at(-1)?.priority ?? 0) + 1;
          return created(`${base}/flows/${sub.id}`);
        }
      }
      const f = this.flows.get(seg[1]);
      if (!f) return json({ error: "Could not find flow with id" }, 404);
      if (m === "GET") return json(flowView(f));
      if (m === "PUT") {
        if (!b.alias) return json({ errorMessage: "Failed to update flow with empty alias name" }, 409);
        const old = f.alias;
        f.alias = String(b.alias);
        f.description = String(b.description ?? "");
        // Keycloak moves the realm's and providers' bindings along with a rename.
        for (const [k, v] of Object.entries(this.server.realm)) {
          if (k.endsWith("Flow") && v === old) this.server.realm[k] = f.alias;
        }
        return json(null, 204);
      }
      if (m === "DELETE") {
        if (f.builtIn) return json({ error: "Can't delete built in flow" }, 400);
        if (this.#inUse(f)) return e500();
        this.#deleteFlow(f.id);
        return json(null, 204);
      }
    }

    // ---- executions
    if (seg[0] === "executions") {
      const e = this.execs.find((x) => x.id === seg[1]);
      if (!e) return json({ error: "Illegal execution" }, 404);
      if (seg.length === 2 && m === "DELETE") {
        if (this.#topOf(e.parentFlow).builtIn) {
          return json({ error: "It is illegal to remove execution from a built in flow" }, 400);
        }
        this.#deleteExec(e);
        return json(null, 204);
      }
      if (seg[2] === "raise-priority" || seg[2] === "lower-priority") {
        if (this.#topOf(e.parentFlow).builtIn) {
          return json({ error: "It is illegal to modify execution in a built in flow" }, 400);
        }
        const sibs = this.#children(e.parentFlow);
        const i = sibs.indexOf(e);
        const j = seg[2] === "raise-priority" ? i - 1 : i + 1;
        if (j >= 0 && j < sibs.length) [e.priority, sibs[j].priority] = [sibs[j].priority, e.priority];
        return json(null, 204);
      }
      if (seg[2] === "config" && m === "POST") {
        if ([...this.configs.values()].some((c) => c.alias === b.alias)) {
          return json({ errorMessage: `Authentication execution configuration ${b.alias} already exists` }, 409);
        }
        if (e.config) this.configs.delete(e.config);
        const id = fakeId();
        this.configs.set(id, { id, alias: b.alias, config: b.config ?? {} });
        e.config = id;
        return created(`${base}/executions/${e.id}/config/${id}`);
      }
    }
    if (seg[0] === "config") {
      const c = this.configs.get(seg[1]);
      if (!c) return json({ error: "Could not find authenticator config" }, 404);
      if (m === "GET") return json(c);
      if (m === "PUT") {
        // The whole config is replaced; an alias left out is lost.
        this.configs.set(seg[1], {
          id: seg[1],
          ...(b.alias !== undefined ? { alias: b.alias } : {}),
          config: b.config ?? {},
        });
        return json(null, 204);
      }
      if (m === "DELETE") {
        this.configs.delete(seg[1]);
        for (const x of this.execs) if (x.config === seg[1]) x.config = null;
        return json(null, 204);
      }
    }

    // ---- required actions
    if (seg[0] === "required-actions") {
      if (seg.length === 1) {
        return json(structuredClone(this.requiredActions).sort((a, b) => Number(a.priority) - Number(b.priority)));
      }
      const ra = this.requiredActions.find((a) => a.alias === seg[1]);
      if (!ra) return json({ error: "Failed to find required action" }, 404);
      if (seg.length === 2 && m === "GET") return json(ra);
      if (seg.length === 2 && m === "PUT") {
        // Every field left out is cleared, alias and name included.
        for (const k of ["alias", "name", "enabled", "defaultAction", "priority", "config"]) {
          ra[k] = b[k] ?? (k === "enabled" || k === "defaultAction" ? false : k === "priority" ? 0 : null);
        }
        return json(null, 204);
      }
      if (seg[2] === "raise-priority" || seg[2] === "lower-priority") {
        const sorted = [...this.requiredActions].sort((a, b) => Number(a.priority) - Number(b.priority));
        const i = sorted.indexOf(ra);
        const j = seg[2] === "raise-priority" ? i - 1 : i + 1;
        if (j >= 0 && j < sorted.length) [ra.priority, sorted[j].priority] = [sorted[j].priority, ra.priority];
        return json(null, 204);
      }
      if (seg[2] === "config-description") {
        return json({ properties: seg[1] === "UPDATE_PASSWORD" ? [{ name: "max_auth_age", type: "String" }] : [] });
      }
      if (seg[2] === "config") {
        if (m === "GET") return json({ config: this.requiredActionConfig.get(seg[1]) ?? {} });
        if (m === "PUT") {
          this.requiredActionConfig.set(seg[1], b.config as Record<string, string>);
          return json(null, 204);
        }
      }
    }
    if (seg[0] === "unregistered-required-actions") return json(this.unregistered);
    if (seg[0] === "register-required-action" && m === "POST") {
      this.unregistered = this.unregistered.filter((u) => u.providerId !== b.providerId);
      const max = Math.max(...this.requiredActions.map((a) => Number(a.priority)));
      this.requiredActions.push({
        alias: b.providerId,
        name: b.name,
        providerId: b.providerId,
        enabled: true,
        defaultAction: false,
        priority: max + 10,
        config: {},
      });
      return json(null, 204);
    }
    return json({ error: `fake auth has no route for ${m} ${path}` }, 501);
  };
}
